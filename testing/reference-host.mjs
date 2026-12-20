// SPDX-License-Identifier: GPL-3.0-only
import { createHash } from 'node:crypto'
import { HOST_PROTOCOL, bindHost } from '../protocol.mjs'
import { installedGraphRelease } from '../graph/workflow-compatibility.mjs'
import { digest, copy } from '../graph/core.mjs'
import { MemoryFlowJournalStore } from '../engine/workflow/memory-journal-store.mjs'

const encoder = new TextEncoder()
const decoder = new TextDecoder()
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex')

function normKey(key) {
  return String(key ?? '').replaceAll('\\', '/').replace(/^\/+/, '').replace(/\/+/g, '/')
}

/**
 * Pure in-memory BlobStore implementing Host Protocol v1 storage.blobs.
 */
export class MemoryBlobStore {
  #files = new Map() // key -> { bytes: Uint8Array, mtimeMs: number }
  #prefix
  #mutationSeq = 0

  constructor(prefix = 'mem://ledger') {
    this.#prefix = prefix.replace(/\/+$/, '')
  }

  generation() {
    return this.#mutationSeq
  }

  exists(key) {
    const k = normKey(key)
    if (this.#files.has(k)) return true
    const dirPrefix = k ? k + '/' : ''
    for (const name of this.#files.keys()) if (name.startsWith(dirPrefix)) return true
    return false
  }

  stat(key) {
    const k = normKey(key)
    const hit = this.#files.get(k)
    if (hit) return { size: hit.bytes.byteLength, mtimeMs: hit.mtimeMs, isDirectory: false }
    const dirPrefix = k ? k + '/' : ''
    for (const name of this.#files.keys()) {
      if (name.startsWith(dirPrefix)) return { size: 0, mtimeMs: Date.now(), isDirectory: true }
    }
    return null
  }

  list(prefix = '') {
    const p = normKey(prefix).replace(/\/+$/, '')
    const dirPrefix = p ? p + '/' : ''
    const names = new Set()
    for (const key of this.#files.keys()) {
      if (!key.startsWith(dirPrefix)) continue
      const rest = key.slice(dirPrefix.length)
      const head = rest.split('/')[0]
      if (head) names.add(head)
    }
    return [...names].sort()
  }

  readBytes(key) {
    const k = normKey(key)
    const hit = this.#files.get(k)
    if (!hit) throw Object.assign(new Error('ENOENT: ' + k), { code: 'ENOENT' })
    return new Uint8Array(hit.bytes)
  }

  readText(key) {
    return decoder.decode(this.readBytes(key))
  }

  readRange(key, start = 0, end) {
    const bytes = this.readBytes(key)
    return bytes.subarray(start, end)
  }

  writeBytes(key, bytes, { exclusive = false } = {}) {
    const k = normKey(key)
    const buf = bytes instanceof Uint8Array ? new Uint8Array(bytes) : encoder.encode(String(bytes))
    if (exclusive && this.#files.has(k)) {
      throw Object.assign(new Error('EEXIST: ' + k), { code: 'EEXIST' })
    }
    this.#files.set(k, { bytes: buf, mtimeMs: Date.now() })
    this.#mutationSeq++
    return { kind: 'artifact', ref: this.refFor(k), sha256: sha256(buf) }
  }

  delete(key) {
    this.#files.delete(normKey(key))
    this.#mutationSeq++
  }

  usageBytes(prefix = '') {
    const p = normKey(prefix).replace(/\/+$/, '')
    const dirPrefix = p ? p + '/' : ''
    let total = 0
    for (const [k, v] of this.#files.entries()) {
      if (!p || k === p || k.startsWith(dirPrefix)) total += v.bytes.byteLength
    }
    return total
  }

  refFor(key) {
    return `${this.#prefix}/${normKey(key)}`
  }

  keyFromRef(ref) {
    if (typeof ref !== 'string') return null
    if (ref.startsWith(this.#prefix + '/')) return normKey(ref.slice(this.#prefix.length + 1))
    return normKey(ref)
  }

  keys() {
    return [...this.#files.keys()].sort()
  }
}

/**
 * Pure in-memory CAS LedgerStore implementing Host Protocol v1 storage.openLedger.
 */
export class MemoryLedgerStore {
  #doc = null
  #validate
  #validateUpdate

  constructor({ validate, validateUpdate } = {}) {
    this.#validate = validate ?? (v => v)
    this.#validateUpdate = validateUpdate ?? (() => {})
  }

  read() {
    return this.#doc ? copy(this.#doc) : null
  }

  hydrate(doc) {
    if (doc == null) {
      this.#doc = null
      return null
    }
    this.#validate(doc)
    this.#doc = copy(doc)
    return this.read()
  }

  compareAndSwap(expectedRevision, update) {
    return this.compareAndSwapPrepared(expectedRevision, update)
  }

  compareAndSwapPrepared(expectedRevision, update, prepare) {
    const previous = this.read()
    if ((previous?.revision ?? 0) !== expectedRevision) {
      throw Object.assign(new Error('CAS_CONFLICT'), { code: 'CAS_CONFLICT' })
    }
    const next = update(previous ? copy(previous) : null)
    if (next && typeof next.then === 'function') {
      throw Object.assign(new Error('ASYNC_STORE_UPDATE_FORBIDDEN'), { code: 'ASYNC_STORE_UPDATE_FORBIDDEN' })
    }
    this.#validate(next)
    this.#validateUpdate(previous, next)
    if (prepare) {
      const prepared = prepare(copy(previous), copy(next))
      if (prepared && typeof prepared.then === 'function') {
        throw Object.assign(new Error('ASYNC_STORE_COMMIT_PREPARATION'), { code: 'ASYNC_STORE_COMMIT_PREPARATION' })
      }
    }
    this.#doc = copy(next)
    return this.read()
  }

  inspect() {
    return { present: this.#doc !== null, state: this.#doc ? 'PRESENT' : 'NEVER_CREATED' }
  }

  recoveryPlan(inspection = this.inspect()) {
    return {
      state: inspection.present ? 'PRESENT' : 'NEVER_CREATED',
      previouslyCommitted: inspection.present,
      recoveryRequired: false,
      canRestore: false,
    }
  }
}

/**
 * Create a complete, zero-DSH, zero-SQLite, zero-FS Reference Host Protocol v1
 * implementation for UnitFlowCore contract tests and host-adapter reference.
 */
export function createReferenceHost({
  id = 'reference-memory-host',
  version = '1.0.0',
  platform = 'memory',
  protocol = HOST_PROTOCOL,
  capabilities = {},
  workspaceFiles = {},
  nativeTools = [],
  nativeRoleDefaults = {},
  defaultToolErrorRules = [],
  visualEvidenceToolId = null,
  llmComplete,
  llmResolveRoute,
  toolExecutor,
  sessionHistory = [],
  sessionUserMessages = [],
  authority = { cwd: '/workspace', sandboxMode: 'workspace-write', approvalPolicy: 'auto', planMode: false },
  storageIdentity = 'memory://default',
  installedRelease = installedGraphRelease,
  readPolicyFile,
  readLiveUnitLimit,
  askUser,
  recoverChildSession,
  runPreplanner,
  backupAtBoundary,
  inspectZip,
  readAuditImage,
  ledgerStore,
  journalStore,
  blobStore,
  roleHandoff,
  assurance,
} = {}) {
  const blobs = blobStore ?? new MemoryBlobStore('mem://ledger')
  const wsBlobs = new MemoryBlobStore('mem://workspace')
  for (const [k, v] of Object.entries(workspaceFiles)) {
    wsBlobs.writeBytes(k, typeof v === 'string' ? encoder.encode(v) : v)
  }
  const journal = journalStore ?? new MemoryFlowJournalStore()
  const sessionRecords = new Map() // `${sessionId}\0${type}` -> [{ seq, data }]
  const notifications = []
  const publishedTexts = []
  const activities = []
  const leases = new Set()
  let recordSeq = 0
  let activeLedger = ledgerStore ?? null

  const storeForScope = scope => (scope === 'workspace' ? wsBlobs : blobs)

  const host = {
    id,
    version,
    platform,
    protocol,
    capabilities: {
      durableLease: true,
      processIsolation: 'full',
      nativeCompaction: false,
      visualEvidence: Boolean(visualEvidenceToolId),
      ...capabilities,
    },
    storage: {
      identity: () => storageIdentity,
      openLedger(opts) {
        if (!activeLedger) activeLedger = new MemoryLedgerStore(opts)
        return activeLedger
      },
      openJournal: () => journal,
      blobs,
      evidence: {
        verify(scope, ref) {
          if (!ref || ref.kind !== 'artifact' || typeof ref.ref !== 'string' || typeof ref.sha256 !== 'string') {
            throw Object.assign(new Error('INVALID_EVIDENCE_REF'), { code: 'INVALID_EVIDENCE_REF' })
          }
          const store = storeForScope(scope)
          const key = store.keyFromRef(ref.ref)
          if (!key || !store.exists(key)) {
            throw Object.assign(new Error('EVIDENCE_NOT_FOUND: ' + ref.ref), { code: 'EVIDENCE_NOT_FOUND' })
          }
          const bytes = store.readBytes(key)
          const actual = sha256(bytes)
          if (actual !== ref.sha256) {
            throw Object.assign(new Error('EVIDENCE_CHECKSUM_MISMATCH: ' + ref.ref), { code: 'EVIDENCE_CHECKSUM_MISMATCH' })
          }
          return { kind: 'artifact', ref: ref.ref, path: ref.ref, sha256: actual, bytes: bytes.byteLength }
        },
        current(scope, ref) {
          const store = storeForScope(scope)
          const key = store.keyFromRef(ref.ref)
          if (!key || !store.exists(key)) {
            return { ref: ref.ref, acceptedSha256: ref.sha256, status: 'MISSING', currentSha256: null }
          }
          const actual = sha256(store.readBytes(key))
          return {
            ref: ref.ref,
            acceptedSha256: ref.sha256,
            status: actual === ref.sha256 ? 'UNCHANGED' : 'CHANGED',
            currentSha256: actual,
          }
        },
        same(scope, a, b) {
          const store = storeForScope(scope)
          return store.keyFromRef(a) === store.keyFromRef(b)
        },
        readText(scope, ref) {
          const store = storeForScope(scope)
          const key = store.keyFromRef(ref)
          return store.readText(key)
        },
      },
      async acquireLease(scopeKey) {
        if (leases.has(scopeKey)) {
          throw Object.assign(new Error('DIRECT_EXECUTION_LEASE_HELD'), { code: 'DIRECT_EXECUTION_LEASE_HELD' })
        }
        leases.add(scopeKey)
        let released = false
        return {
          check() {
            if (released || !leases.has(scopeKey)) {
              throw Object.assign(new Error('LOCK_OWNERSHIP_CHANGED'), { code: 'LOCK_OWNERSHIP_CHANGED' })
            }
          },
          release() {
            released = true
            leases.delete(scopeKey)
          },
        }
      },
      ...(typeof backupAtBoundary === 'function' ? { backupAtBoundary } : {}),
    },
    llm: {
      resolveRoute(req) {
        if (typeof llmResolveRoute === 'function') return llmResolveRoute(req)
        const provider = req?.baseConfig?.provider ?? 'reference'
        const model = req?.baseConfig?.model ?? 'reference-model'
        return {
          provider,
          model,
          transportKind: 'direct',
          contextWindow: 131072,
          reasoningEffort: 'auto',
          supportsImages: Boolean(visualEvidenceToolId),
          receipt: { provider, model, transport: 'direct' },
        }
      },
      async complete(request, options) {
        if (typeof llmComplete === 'function') return llmComplete(request, options)
        throw Object.assign(new Error('REFERENCE_LLM_COMPLETE_NOT_CONFIGURED'), { code: 'REFERENCE_LLM_COMPLETE_NOT_CONFIGURED' })
      },
    },
    tools: {
      catalog() {
        return {
          nativeTools,
          nativeRoleDefaults,
          defaultToolErrorRules,
          visualEvidenceToolId,
          nativeLeafImageAvailable: Boolean(visualEvidenceToolId),
          toolAliases: {},
        }
      },
      async createExecutionScope(spec) {
        const coreMap = new Map((spec.coreTools ?? []).map(t => [t.name, t]))
        const nativeMap = new Map(nativeTools.map(t => [t.name, t]))
        const schemas = [...(spec.allowedTools ?? [])].map(name => {
          const def = coreMap.get(name) ?? nativeMap.get(name)
          return def ? { name: def.name, description: def.description ?? '', parameters: def.parameters ?? { type: 'object', properties: {} } } : null
        }).filter(Boolean)
        return {
          scopeId: `scope_${spec.sessionId ?? 'ref'}`,
          toolSchemas: schemas,
          systemPromptAdditions: [],
          permissionsSnapshot: copy(authority),
          checkPermissionsChanged: () => null,
          onToolSurfaceInvalidated: () => () => {},
          async executeTool(call, ctx) {
            const coreTool = coreMap.get(call.name)
            if (coreTool) {
              const out = await coreTool.execute(call.args, ctx)
              return { content: typeof out === 'string' ? out : JSON.stringify(out), value: out, isError: false }
            }
            if (typeof toolExecutor === 'function') return toolExecutor(call, ctx)
            throw Object.assign(new Error('UNKNOWN_TOOL: ' + call.name), { code: 'UNKNOWN_TOOL' })
          },
          snapshotChildEvents: () => [],
          async complete() {},
          async dispose() {},
        }
      },
      ...(typeof runPreplanner === 'function' ? { runPreplanner } : {}),
    },
    workspace: {
      resolvePublicPath(relPath) {
        const k = normKey(relPath)
        if (k.split('/').includes('..')) throw Object.assign(new Error('WORKSPACE_ESCAPE'), { code: 'WORKSPACE_ESCAPE' })
        return wsBlobs.refFor(k)
      },
      statFile(relPath) {
        const k = normKey(relPath)
        const st = wsBlobs.stat(k)
        if (!st || st.isDirectory) throw Object.assign(new Error('ENOENT: ' + k), { code: 'ENOENT' })
        const bytes = wsBlobs.readBytes(k)
        return { path: k, ref: wsBlobs.refFor(k), size: bytes.byteLength, sha256: sha256(bytes) }
      },
      readTextPage(relPath, { offset = 0, limit = 8192 } = {}) {
        const k = normKey(relPath)
        const text = wsBlobs.readText(k)
        const slice = text.slice(offset, offset + limit)
        return {
          path: k,
          ref: wsBlobs.refFor(k),
          sha256: sha256(wsBlobs.readBytes(k)),
          offset,
          next: offset + slice.length < text.length ? offset + slice.length : null,
          totalLength: text.length,
          text: slice,
        }
      },
      listDirectory(relPath = '') {
        const k = normKey(relPath)
        return { path: k, entries: wsBlobs.list(k) }
      },
      async snapshotDirectory(relPath = '') {
        const prefix = normKey(relPath).replace(/\/+$/, '')
        const entries = []
        for (const k of wsBlobs.keys()) {
          if (prefix && k !== prefix && !k.startsWith(prefix + '/')) continue
          const rel = prefix ? k.slice(prefix.length + 1) : k
          const bytes = wsBlobs.readBytes(k)
          entries.push({ path: rel, size: bytes.byteLength, sha256: sha256(bytes) })
        }
        return { path: prefix, entries }
      },
      async inspectZip(relPath, signal) {
        if (typeof inspectZip === 'function') return inspectZip(relPath, signal, { workspaceBlobs: wsBlobs, sha256 })
        throw Object.assign(new Error('ZIP_NOT_SUPPORTED_IN_MEMORY_HOST: ' + relPath), { code: 'ZIP_NOT_SUPPORTED' })
      },
      ...(typeof readAuditImage === 'function' ? { readAuditImage } : {}),
    },
    session: {
      history: () => copy(sessionHistory),
      userMessages: () => copy(sessionUserMessages),
      appendRecord(sessionId, recordType, data) {
        const key = `${sessionId}\0${recordType}`
        const list = sessionRecords.get(key) ?? []
        list.push({ seq: ++recordSeq, data: copy(data) })
        sessionRecords.set(key, list)
      },
      listRecords(sessionId, recordType) {
        return copy(sessionRecords.get(`${sessionId}\0${recordType}`) ?? [])
      },
      async flush() { return true },
      authority: () => copy(authority),
      authorityHash: () => digest(authority),
      isController: () => true,
      isPlanOnly: () => Boolean(authority.planMode),
      ...(typeof recoverChildSession === 'function' ? { recoverChildSession } : {}),
      ...(typeof askUser === 'function' ? { askUser } : {}),
    },
    ui: {
      notify(event) { notifications.push(copy(event)) },
      async publishText(sessionId, text, meta) { publishedTexts.push({ sessionId, text, meta: copy(meta ?? {}) }) },
      recordActivity(activity) { activities.push(copy(activity)) },
    },
    env: {
      installedRelease,
      ...(typeof readPolicyFile === 'function' ? { readPolicyFile } : {}),
      ...(typeof readLiveUnitLimit === 'function' ? { readLiveUnitLimit } : {}),
    },
    ...(roleHandoff ? { roleHandoff } : {}),
    ...(assurance ? { assurance } : {}),
  }

  return {
    host: bindHost(host),
    blobs,
    workspaceBlobs: wsBlobs,
    journal,
    leases,
    getLedger: () => activeLedger,
    notifications,
    publishedTexts,
    activities,
    sessionRecords,
  }
}
