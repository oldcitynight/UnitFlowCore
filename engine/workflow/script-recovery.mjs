// SPDX-License-Identifier: GPL-3.0-only
import { z } from 'zod'
import { digest } from 'unitflow-core/graph'
import { flowError } from 'unitflow-core/registry'

const originalSource = z.enum(['original-environment', 'release-copy'])
const fingerprint = z.string().regex(/^[0-9a-f]{64}$/)
export const defaultOfferDeadlineMs = 1000
export const legacyScriptRecovery = z
  .array(
    z
      .object({
        workflowId: z.string().trim().min(1),
        invocationId: fingerprint,
        archive: z.string().trim().min(1),
        sha256: fingerprint,
        extends: fingerprint.optional(),
        provenance: originalSource,
        sourceRef: z.string().trim().min(1)
      })
      .strict()
  )
  .superRefine((entries, ctx) => {
    const seen = new Set()
    entries.forEach((entry, index) => {
      const key = JSON.stringify([entry.workflowId, entry.invocationId])
      if (seen.has(key))
        ctx.addIssue({
          code: 'custom',
          path: [index],
          message: 'Duplicate recovery declaration for this workflow invocation'
        })
      seen.add(key)
    })
  })

function normalizePosix(input) {
  const isAbs = input.startsWith('/')
  const parts = []
  for (const seg of input.split('/')) {
    if (!seg || seg === '.') continue
    if (seg === '..') {
      if (parts.length && parts.at(-1) !== '..') parts.pop()
      else if (!isAbs) parts.push('..')
    } else {
      parts.push(seg)
    }
  }
  const joined = parts.join('/')
  return isAbs ? '/' + joined : joined || '.'
}

function defaultResolveArchivePath(root, archive) {
  const value = String(archive ?? '')
  if (!value) return value
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(value) || value.startsWith('/')) return value
  const rel = value.replaceAll('\\', '/')
  if (!root || root === '.') return normalizePosix(rel)
  const base = String(root).replaceAll('\\', '/').replace(/\/+$/, '')
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(base)) {
    const idx = base.indexOf('://')
    const scheme = base.slice(0, idx + 3)
    const rest = base.slice(idx + 3)
    const slash = rest.indexOf('/')
    const hostPart = slash === -1 ? rest : rest.slice(0, slash)
    const pathPart = slash === -1 ? '' : rest.slice(slash)
    return scheme + hostPart + normalizePosix((pathPart || '/') + '/' + rel)
  }
  return normalizePosix(base + '/' + rel)
}

export function recoveryLookup(entries, root, resolvePath) {
  const resolve = typeof resolvePath === 'function' ? resolvePath : defaultResolveArchivePath
  const options = new Map(
    (entries ?? []).map((entry) => [
      JSON.stringify([entry.workflowId, entry.invocationId]),
      Object.freeze({ ...entry, archive: resolve(root, entry.archive) })
    ])
  )
  return (workflowId, invocationId) => options.get(JSON.stringify([workflowId, invocationId]))
}

// Old direct checkpoints and supervision receipts included the raw settings.
// A directive introduced solely to recover scripts did not exist in that format.
export function priorScriptSettings(config) {
  if (!config.workflowFlows?.legacyScriptRecovery) return config
  const { legacyScriptRecovery, ...workflowFlows } = config.workflowFlows
  return { ...config, workflowFlows }
}

export function priorScriptVariants(config) {
  const prior = priorScriptSettings(config)
  if (!prior.workflowFlows || Object.keys(prior.workflowFlows.scripts ?? {}).length) return [prior]
  if (prior === config && (prior.workflowFlows.deadlineMs ?? defaultOfferDeadlineMs) !== defaultOfferDeadlineMs) return [prior]
  // Installation can materialize the default, or introduce the section solely
  // for an archive recovery declaration. Historical settings omitted it.
  const { workflowFlows, ...omitted } = prior
  return [prior, omitted]
}

export async function restoreWorkflowInstance(runtime, row, signal) {
  const { registry, runner } = runtime
  const binding = row.binding
  if (binding.kind !== 'script' || Object.hasOwn(binding, 'dependencies'))
    return registry.restore(binding, signal)
  const origin = row.origin ?? row.id,
    db = runtime.journal,
    bindingHash = digest(binding)
  const saved = db.scriptRecovery(origin)
  if (saved && saved.bindingHash !== bindingHash) throw flowError('FLOW_SCRIPT_RECOVERY_CONFLICT', origin)
  if (saved && (!saved.sourceRef || !originalSource.safeParse(saved.provenance).success))
    throw flowError('FLOW_LEGACY_SCRIPT_ORIGINAL_ENVIRONMENT_REQUIRED', origin)
  const declaration = registry.legacyScriptFor?.(runner.workflowId, origin)
  const extending = Boolean(declaration?.extends && declaration.sha256 !== saved?.sha256)
  if (extending && (declaration.extends !== saved?.sha256 || declaration.sourceRef !== saved?.sourceRef))
    throw flowError('FLOW_SCRIPT_RECOVERY_CONFLICT', origin)
  const selected = extending ? declaration : (saved ?? declaration)
  if (!selected) {
    try {
      return await registry.restore(binding, signal)
    } catch (error) {
      if (!['FLOW_LEGACY_SCRIPT_ARCHIVE_REQUIRED', 'FLOW_BOUND_SCRIPT_CHANGED'].includes(error.code))
        throw error
      const detail = {
        workflowId: runner.workflowId,
        invocationId: origin,
        scopeId: row.scope,
        hook: binding.hook,
        file: binding.file,
        entryHash: binding.hash,
        resolution: 'resume-in-original-environment-or-restore-its-verified-source-copy'
      }
      db.event(origin, 'legacy-script-recovery-required', row.scope, detail)
      throw Object.assign(flowError(error.code, JSON.stringify(detail)), { recovery: detail })
    }
  }
  let bytes = saved?.body
  if (!saved || extending) {
    signal?.throwIfAborted()
    const readArchive = runner.host?.env?.readScriptArchive
    if (typeof readArchive !== 'function') {
      throw flowError('FLOW_SCRIPT_ARCHIVE_UNAVAILABLE', selected.archive)
    }
    try {
      bytes = await readArchive(selected.archive, signal)
    } catch (error) {
      signal?.throwIfAborted()
      throw Object.assign(flowError('FLOW_SCRIPT_ARCHIVE_UNAVAILABLE', selected.archive), { cause: error })
    }
    if (!bytes) throw flowError('FLOW_SCRIPT_ARCHIVE_UNAVAILABLE', selected.archive)
  }
  return registry.restore(binding, signal, {
    bytes,
    sha256: selected.sha256,
    ...(extending ? { previous: { bytes: saved.body, sha256: saved.sha256 } } : {}),
    onVerified(files) {
      signal?.throwIfAborted()
      if (runner.closed) throw flowError('FLOW_WORKFLOW_NOT_MOUNTED')
      const validate = () => {
        const current = runtime.live(db.get(row.id))
        if (
          !current ||
          !['waiting', 'running'].includes(current.status) ||
          digest(current.binding) !== bindingHash
        )
          throw flowError('FLOW_SCRIPT_RECOVERY_STALE', row.id)
      }
      if (saved && !extending) return validate()
      db.tx(() => {
        validate()
        db.recordScriptRecovery(origin, bindingHash, bytes, {
          workflowId: runner.workflowId,
          invocationId: origin,
          scopeId: row.scope,
          file: binding.file,
          entryHash: binding.hash,
          sha256: selected.sha256,
          provenance: selected.provenance,
          sourceRef: selected.sourceRef,
          files,
          ...(extending ? { extends: saved.sha256 } : {})
        })
      })
    }
  })
}
