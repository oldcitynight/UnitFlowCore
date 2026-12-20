// SPDX-License-Identifier: GPL-3.0-only
// Independent final-audit observations. Project bytes are never written or run.
import { z } from 'zod'
import { digest } from 'unitflow-core/graph'
import { diagnostic, located, parseModelJSON } from 'unitflow-core/validation'
import { fail } from '../core.mjs'
import { auditEvidence, isAuditReference, AUDIT_FRAME_PREFIX, auditFrameDirectory } from './audit-artifacts.mjs'

export { WORKSPACE_AUDIT_MARKER } from '../work-quality.mjs'
export const WORKSPACE_TOOLS = Object.freeze({ list: 'dynamic_context_workspace_list', read: 'dynamic_context_workspace_read', zip: 'dynamic_context_workspace_zip' })
export { AUDIT_FRAME_PREFIX, auditFrameDirectory }

const encoder = new TextEncoder()
const reject = (code, at, reason, extra = {}) => { throw located(code, { path: at, reason, ...extra }) }
const pageSchema = z.object({ path: z.string().trim().min(1), start: z.number().int().nonnegative().default(0), end: z.number().int().positive().optional() }).strict()
const parameters = { type: 'object', properties: { path: { type: 'string', minLength: 1 }, start: { type: 'integer', minimum: 0 }, end: { type: 'integer', minimum: 1 } }, required: ['path'], additionalProperties: false }
const citationInstruction = 'Evidence references use source and sourceSha256 from the result envelope, but path is relative to the returned value: /text, /fileSha256 or /entries/0/path, never /value/text. fileSha256 is a top-level value field, not /image/fileSha256; image contains attachment metadata only. The returned citationExamples show exact identity/text references; identity alone does not prove visual or semantic correctness.'
const wire = (name, description) => ({ type: 'function', function: { name, description: description + '\n' + citationInstruction, parameters } })
const qualification = 'HOST_READ_ONLY_OBSERVATION_NOT_RUNTIME_OR_SEMANTIC_ACCEPTANCE'

function joinKey(...parts) {
  return parts
    .filter(part => typeof part === 'string' && part.length > 0)
    .map(part => part.replaceAll('\\', '/').replace(/^\/+|\/+$/g, ''))
    .filter(Boolean)
    .join('/')
}

function scopeBaseName(scopePrefix) {
  const cleaned = String(scopePrefix ?? '').replaceAll('\\', '/').replace(/\/+$/, '')
  const parts = cleaned.split('/').filter(Boolean)
  return parts.at(-1) || 'audit'
}

function receiptPrefix(scopePrefix) {
  return joinKey(scopePrefix, 'workspace-tool-results')
}

function saveSigned(blobs, key, value) {
  const stored = JSON.parse(JSON.stringify(value))
  const body = { value: stored, checksum: digest(stored) }
  blobs.writeBytes(key, encoder.encode(JSON.stringify(body)), { replace: true })
}

function readSigned(blobs, key) {
  if (!blobs?.exists(key)) return null
  const { value, checksum } = JSON.parse(blobs.readText(key))
  if (digest(value) !== checksum) fail('BLOCKAGE_JOURNAL_CHANGED')
  return value
}

function register(catalog, stored) {
  if (stored?.value?.source) catalog.set(stored.value.source, { kind: 'workspace', load: () => structuredClone(stored.value.value) })
}

// A pause application can cite the original observations without opening a new
// filesystem capability. Only the host's recorded trigger run is passed here.
export function registerWorkspaceReceipts(hostOrBlobs, scopePrefix, catalog) {
  const blobs = hostOrBlobs?.storage?.blobs ?? hostOrBlobs?.blobs ?? hostOrBlobs
  if (!blobs) return
  const folder = receiptPrefix(scopePrefix)
  for (const name of blobs.list(folder).filter(name => /^\d+\.json$/.test(name))) {
    register(catalog, readSigned(blobs, joinKey(folder, name)))
  }
}

function pageOf(textOrRows, args, maximum) {
  const count = textOrRows.length, isText = typeof textOrRows === 'string'
  const split = n => isText && n > 0 && n < count && /[\uD800-\uDBFF]/.test(textOrRows[n - 1]) && /[\uDC00-\uDFFF]/.test(textOrRows[n])
  if (args.start > count || split(args.start) || args.end !== undefined && (args.end <= args.start || split(args.end))) {
    reject('WORKSPACE_PAGE_RANGE_INVALID', args.end !== undefined && (args.end <= args.start || split(args.end)) ? '/end' : '/start', 'Use an in-range start and a greater end; do not split a UTF-16 character.', { count })
  }
  let end = Math.min(args.end ?? args.start + maximum, args.start + maximum, count)
  if (split(end)) end--
  return { start: args.start, end, count, next: end < count ? end : null,
    ...(isText ? { text: textOrRows.slice(args.start, end), offsets: 'UTF-16' } : { entries: textOrRows.slice(args.start, end), offsets: 'entries' }) }
}

function normalizeIdentityPath(rawPath, requested) {
  const value = String(rawPath ?? requested ?? '').replaceAll('\\', '/').replace(/^\/+|\/+$/g, '') || '.'
  return isAuditReference(value) ? './' + value : value
}

export function workspaceAuditTools(runner, scopePrefix, catalog, signal, { images = false, imagesOnly = false, evidencePrefix = scopePrefix, visualEvidenceToolId } = {}) {
  const host = runner?.host ?? runner
  const workspace = host?.workspace
  const blobs = host?.storage?.blobs
  if (!workspace) fail('WORKSPACE_HOST_PORT_REQUIRED')
  const toolCatalog = host?.tools?.catalog?.() ?? {}
  const imageToolId = visualEvidenceToolId ?? toolCatalog.visualEvidenceToolId ?? null
  const imageDescription = toolCatalog.visualEvidenceToolDescription ?? 'Read an image file in the workspace for visual inspection.'
  const imageEnabled = Boolean(imageToolId && (images || imagesOnly) && typeof workspace.readAuditImage === 'function')

  let ordinal = 0
  const observations = new Map()
  const resolveInput = requested => {
    signal?.throwIfAborted()
    return workspace.resolvePublicPath(requested)
  }
  const evidence = auditEvidence(host, evidencePrefix, resolveInput)

  function normalizeDirResult(requested, raw) {
    const rawEntries = Array.isArray(raw?.entries) ? raw.entries : []
    const entries = rawEntries.map(entry => typeof entry === 'string'
      ? { name: entry, kind: 'entry', bytes: 0 }
      : { name: entry.name, kind: entry.kind ?? 'entry', bytes: entry.bytes ?? 0 })
    if (raw?.start === undefined) entries.sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0)
    const identity = {
      path: raw?.path !== undefined ? (String(raw.path) || '.') : requested,
      kind: 'directory',
      listingSha256: raw?.listingSha256 ?? digest(entries),
      excludedPrivateEntries: raw?.excludedPrivateEntries ?? 0,
      coverage: raw?.coverage ?? 'shallow-visible-entry-names-types-sizes-not-recursive-file-content',
    }
    return { entries, identity, prePaged: raw?.start !== undefined ? raw : null }
  }

  function fileStatObservation(requested) {
    signal?.throwIfAborted()
    const issued = evidence.resolve(requested)
    if (issued) {
      const stat = blobs?.stat(issued.key)
      if (!stat || stat.isDirectory) reject('ENOENT', '/path', 'Audit evidence artifact is missing.', { item: requested })
      return { path: requested, kind: 'file', fileSha256: issued.sha256, bytes: stat.size }
    }
    workspace.resolvePublicPath(requested)
    const stat = workspace.statFile(requested)
    return {
      path: normalizeIdentityPath(stat.path, requested),
      kind: 'file',
      fileSha256: stat.fileSha256 ?? stat.sha256,
      bytes: stat.bytes ?? stat.size,
      ...(stat.mode !== undefined ? { mode: stat.mode } : {}),
    }
  }

  async function inspect(name, args, paginationRequested) {
    signal?.throwIfAborted()
    if (name === WORKSPACE_TOOLS.list) {
      workspace.resolvePublicPath(args.path)
      const raw = await workspace.listDirectory(args.path, { start: args.start, end: args.end })
      const { entries, identity, prePaged } = normalizeDirResult(args.path, raw)
      if (entries.length > 100000) reject('WORKSPACE_DIRECTORY_TOO_LARGE', '/path', 'Choose a more specific directory; this shallow listing exceeds 100000 entries.')
      const page = prePaged
        ? { start: prePaged.start, end: prePaged.end, count: prePaged.count, next: prePaged.next, entries, offsets: 'entries' }
        : pageOf(entries, args, 200)
      return { identity, value: { ...identity, ...page, qualification } }
    }
    if (name === WORKSPACE_TOOLS.read) {
      workspace.resolvePublicPath(args.path)
      if (args.end !== undefined && args.end <= args.start) {
        reject('WORKSPACE_PAGE_RANGE_INVALID', '/end', 'Use an in-range start and a greater end; do not split a UTF-16 character.')
      }
      const limit = Math.min((args.end ?? args.start + 16000) - args.start, 16000)
      const page = await workspace.readTextPage(args.path, { offset: args.start, start: args.start, end: args.end, limit, paginationRequested })
      const fileSha256 = page.fileSha256 ?? page.sha256
      const byteSize = page.bytes ?? page.size ?? workspace.statFile(args.path).size
      const identity = {
        path: normalizeIdentityPath(page.path, args.path),
        kind: 'file',
        fileSha256,
        bytes: byteSize,
        ...(page.mode !== undefined ? { mode: page.mode } : {}),
      }
      if (page.content === 'binary-identity-only' || page.content === 'large-file-identity-only') {
        const content = {
          content: page.content,
          next: null,
          ...(paginationRequested ? { pagination: page.pagination ?? { applied: false, reason: 'Text pagination is unavailable for this file. Only the whole-file SHA-256 and byte size were verified.' } } : {}),
        }
        return { identity, value: { ...identity, ...content, qualification } }
      }
      const text = page.text ?? ''
      const count = page.count ?? page.totalLength ?? (args.start + text.length)
      if (args.start > count) {
        reject('WORKSPACE_PAGE_RANGE_INVALID', '/start', 'Use an in-range start and a greater end; do not split a UTF-16 character.', { count })
      }
      const end = page.end ?? (args.start + text.length)
      const next = page.next !== undefined ? page.next : (end < count ? end : null)
      return { identity, value: { ...identity, start: args.start, end, count, next, text, offsets: 'UTF-16', qualification } }
    }
    if (name !== WORKSPACE_TOOLS.zip) fail('WORKSPACE_TOOL_UNKNOWN')
    workspace.resolvePublicPath(args.path)
    const raw = await workspace.inspectZip(args.path, signal)
    const entries = Array.isArray(raw) ? raw : raw?.entries ?? []
    const stat = raw?.identity ?? workspace.statFile(args.path)
    const identity = {
      path: normalizeIdentityPath(stat.path ?? raw?.path, args.path),
      kind: 'file',
      fileSha256: stat.fileSha256 ?? stat.sha256 ?? raw?.fileSha256 ?? raw?.sha256,
      bytes: stat.bytes ?? stat.size ?? raw?.bytes ?? raw?.size,
      ...(stat.mode !== undefined ? { mode: stat.mode } : {}),
    }
    return { identity, value: { ...identity, archive: 'ZIP32', ...pageOf(entries, args, 200), qualification,
      coverage: 'validated-member-paths-and-byte-hashes-not-execution-or-archive-member-text' } }
  }

  async function inspectImage(args, modelConfig) {
    if (typeof workspace.readAuditImage !== 'function') {
      reject('IMAGE_READ_UNSUPPORTED', '/file_path', 'Host workspace does not support audit image reading.')
    }
    const issued = evidence.resolve(args.path)
    const targetPath = issued ? issued.ref : (workspace.resolvePublicPath(args.path), args.path)
    const route = {
      provider: modelConfig?.provider,
      model: modelConfig?.model,
      ...(issued ? { expectedSha256: issued.sha256, blobKey: issued.key, identityPath: args.path } : { identityPath: normalizeIdentityPath(args.path, args.path) }),
    }
    const result = await workspace.readAuditImage(targetPath, route, signal)
    const identity = result.identity
    return { identity, value: { ...identity, image: result.image, qualification, ...(result.display !== undefined ? { display: result.display } : {}) } }
  }

  const readImageHint = imageToolId
    ? ` Use ${imageToolId} for image pixels and dynamic_context_workspace_zip for ZIP members.`
    : ' Use dynamic_context_workspace_zip for ZIP members.'
  const tools = [
    ...(imagesOnly ? [] : [
      wire(WORKSPACE_TOOLS.list, 'Read a shallow directory listing inside the workflow workspace. No writes or symlink traversal. Excluded private entries are counted; this is not a recursive directory identity. Follow next to paginate. Example: {"path":".","start":0,"end":100}.'),
      wire(WORKSPACE_TOOLS.read, 'Verify the SHA-256 and byte size of any file using only its path, e.g. {"path":"delivery/output.bin"}. Omit start and end for file identity. Binary or oversized files return identity only; pagination.applied=false means no text page was read. For UTF-8 text up to 16 MiB, e.g. {"path":"delivery/README.md","start":0,"end":8000}, start is a zero-based UTF-16 offset and end is optional, exclusive and greater than start.' + readImageHint),
      wire(WORKSPACE_TOOLS.zip, 'Inspect a ZIP32 delivery without extracting or executing it; stream member bytes to validate paths, CRC and hashes. No compressed-file or expanded-byte quota. Other formats return a located limitation. Follow next to paginate entries. Example: {"path":"delivery.zip","start":0,"end":100}.'),
    ]),
    ...(imageEnabled ? [{ type: 'function', function: { name: imageToolId, description: imageDescription + '\nUse a workspace path or a reference returned by a tool in this audit.\n' + citationInstruction,
      parameters: { type: 'object', properties: { file_path: { type: 'string', minLength: 1 } }, required: ['file_path'], additionalProperties: false } } }] : []),
  ]

  const runBase = scopeBaseName(scopePrefix)
  return {
    tools,
    resolveInput,
    auditArtifacts: evidence.host,
    close() {},
    index() {
      const latest = new Map()
      for (const [source, observation] of observations) {
        latest.set(observation.path, { source, sourceSha256: digest(catalog.get(source).load()), ...observation })
      }
      return { protocol: 'workspace-readonly-v1', qualification, observations: [...latest.values()] }
    },
    execute(tool, modelConfig = runner?.config) {
      signal?.throwIfAborted()
      const isImageCall = Boolean(imageToolId && tool.function.name === imageToolId)
      const identity = { ordinal: ++ordinal, name: tool.function.name, id: tool.id, arguments: tool.function.arguments }
      const key = joinKey(receiptPrefix(scopePrefix), ordinal + '.json')
      const stored = blobs ? readSigned(blobs, key) : null
      if (stored) {
        if (digest(stored.identity) !== digest(identity)) fail('WORKSPACE_TOOL_RECEIPT_CHANGED')
        register(catalog, stored)
        if (stored.observation) observations.set(stored.value.source, stored.observation)
        return stored.value
      }
      const persist = (value, observation) => {
        const saved = { identity, value, ...(observation ? { observation } : {}) }
        if (blobs) saveSigned(blobs, key, saved)
        register(catalog, saved)
        if (observation) observations.set(value.source, observation)
        return value
      }
      const accept = result => {
        const source = `workspace:${runBase}:${identity.ordinal}`, sourceSha256 = digest(result.value), value = result.value
        const citationExamples = [], example = (pointer, text) => {
          if (typeof text === 'string' && text) {
            let quote = text.slice(0, 240)
            if (/[\uD800-\uDBFF]$/.test(quote)) quote = quote.slice(0, -1)
            citationExamples.push({ source, sha256: sourceSha256, path: pointer, quote })
          }
        }
        example('/fileSha256', value.fileSha256)
        example('/text', value.text)
        if (value.entries?.length) example('/entries/0/' + (value.entries[0].path ? 'path' : 'name'), value.entries[0].path ?? value.entries[0].name)
        if (!citationExamples.length) example('/path', value.path)
        return persist({ source, sourceSha256, hashFormat: 'canonical-json-object', value,
          citationRoot: 'value (omit the /value envelope prefix)', citationExamples }, result.identity)
      }
      let raw, args
      const rejected = error => {
        if (signal?.aborted) throw error
        if (error?.code === 'ENOENT' && args && !isImageCall) {
          workspace.resolvePublicPath(args.path)
          const missingIdentity = { path: normalizeIdentityPath(args.path, args.path), kind: 'missing' }
          return accept({ identity: missingIdentity, value: { ...missingIdentity, qualification } })
        }
        const details = diagnostic(error, { stage: 'workspace-audit', path: args ? (isImageCall ? '/file_path' : '/path') : '' })
        if (isImageCall) {
          const remap = value => {
            if (!value || typeof value !== 'object') return
            if (typeof value.path === 'string') value.path = value.path.replace(/^\/path(?=\/|$)/, '/file_path')
            Object.values(value).forEach(remap)
          }
          remap(details)
        }
        const retryPath = raw && typeof raw.path === 'string' ? raw.path.trim() : ''
        const retryWithPathOnly = tool.function.name === WORKSPACE_TOOLS.read && retryPath &&
          details.issues.length && details.issues.every(issue => issue.path === '/start' || issue.path === '/end')
        if (retryWithPathOnly) {
          details.repair = 'Retry with only path to verify file identity or read the first page of UTF-8 text. Supply offsets only for text.'
        }
        return persist({ error: details.code, diagnostic: details, ...(retryWithPathOnly ? { retryArguments: { path: retryPath } } : {}) })
      }
      try {
        raw = parseModelJSON(tool.function.arguments).value
        args = isImageCall
          ? { path: z.object({ file_path: z.string().min(1) }).strict().parse(raw).file_path, start: 0 }
          : pageSchema.parse(raw)
        const result = isImageCall
          ? inspectImage(args, modelConfig)
          : inspect(tool.function.name, args, Object.hasOwn(raw, 'start') || Object.hasOwn(raw, 'end'))
        return result?.then ? result.then(accept, rejected) : accept(result)
      } catch (error) { return rejected(error) }
    },
    checkCurrent(result) {
      // Verify each latest observation and every cited observation. An older,
      // explicitly reread page is historical, never silently updated in place.
      const latest = new Map(), checks = new Map()
      for (const [source, observation] of observations) latest.set(observation.path, { source, observation, at: '/workspaceObservations' })
      if (result.action === 'PASS' || result.action === 'COMPLETE') {
        for (const row of latest.values()) checks.set(row.source, row)
      }
      const visit = (value, at = '') => {
        if (!value || typeof value !== 'object') return
        if (typeof value.source === 'string' && observations.has(value.source)) {
          checks.set(value.source, { source: value.source, observation: observations.get(value.source), at })
        } else {
          for (const [key, item] of Object.entries(value)) visit(item, at + '/' + key.replaceAll('~', '~0').replaceAll('/', '~1'))
        }
      }
      visit(result)
      const current = new Map()
      for (const { source, observation, at } of checks.values()) {
        let now
        try {
          if (!current.has(observation.path)) {
            if (observation.kind === 'missing') {
              workspace.resolvePublicPath(observation.path)
              try {
                workspace.statFile(observation.path)
                current.set(observation.path, { path: observation.path, kind: 'present' })
              } catch (error) {
                if (error?.code !== 'ENOENT') throw error
                current.set(observation.path, observation)
              }
            } else if (observation.kind === 'directory') {
              workspace.resolvePublicPath(observation.path)
              current.set(observation.path, normalizeDirResult(observation.path, workspace.listDirectory(observation.path)).identity)
            } else {
              current.set(observation.path, fileStatObservation(observation.path))
            }
          }
          now = current.get(observation.path)
        } catch (error) {
          if (signal?.aborted) throw error
          reject('WORKSPACE_OBSERVATION_STALE', at, 'A previously inspected artifact is no longer readable. Inspect the current state and revise this audit, preserving historical reports.', { source, item: observation.path, cause: error?.code ?? error?.name })
        }
        if (digest(now) !== digest(observation)) {
          reject('WORKSPACE_OBSERVATION_STALE', at, 'The inspected artifact changed before audit submission. Read it again and revise affected conclusions and citations; do not replace hashes in historical reports.', { source, item: observation.path })
        }
      }
    },
  }
}
