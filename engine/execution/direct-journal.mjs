// SPDX-License-Identifier: GPL-3.0-only
// Hash-chained durable continuation journal backed 100% by Host Protocol v1 storage.blobs.
// Host-independent and platform-independent: uses POSIX logical keys only.
import { randomUUID, createHash } from 'node:crypto'
import { setImmediate as yieldToLoop } from 'node:timers/promises'
import { canonical, digest } from 'unitflow-core/graph'
import { fail } from '../core.mjs'
import { searchEvidence, SEARCH_PARAMETERS, SEARCH_DESCRIPTION } from '../evidence/evidence-search.mjs'

export { searchEvidence, SEARCH_PARAMETERS, SEARCH_DESCRIPTION }

const encoder = new TextEncoder()
const decoder = new TextDecoder('utf-8', { fatal: true })

const clean = value => JSON.parse(JSON.stringify(value))
const sha = value => createHash('sha256').update(value).digest('hex')
const seal = value => { const body = clean(value); return { ...body, checksum: digest(body) } }

export const JOURNAL_PHASES = Object.freeze({
  READY: 'READY',
  PAUSED: 'PAUSED',
  REPORT_READY: 'REPORT_READY',
  MODEL_PENDING: 'MODEL_PENDING',
  TOOL_PENDING: 'TOOL_PENDING',
  BLOCKED: 'BLOCKED',
  RECONCILE_PENDING: 'RECONCILE_PENDING',
  RECONCILED: 'RECONCILED',
})

export const CHECKPOINT_PHASES = Object.freeze(['READY', 'PAUSED', 'REPORT_READY'])
const checkpointPhases = new Set(CHECKPOINT_PHASES)

function normKey(key) {
  return String(key ?? '').replaceAll('\\', '/').replace(/^\/+/, '').replace(/\/+$/, '').replace(/\/+/g, '/')
}

function joinKey(...parts) {
  return normKey(parts.filter(part => part !== undefined && part !== null && part !== '').join('/'))
}

function dirnameKey(key) {
  const normalized = normKey(key)
  const index = normalized.lastIndexOf('/')
  return index === -1 ? '' : normalized.slice(0, index)
}

function basenameKey(key) {
  const normalized = normKey(key)
  const index = normalized.lastIndexOf('/')
  return index === -1 ? normalized : normalized.slice(index + 1)
}

function resolveBlobs(source) {
  const blobs = source?.storage?.blobs ?? source?.blobs ?? source
  if (!blobs || typeof blobs.exists !== 'function' || typeof blobs.readBytes !== 'function' || typeof blobs.writeBytes !== 'function') {
    fail('DIRECT_JOURNAL_STORAGE_REQUIRED')
  }
  return blobs
}

function decode(bytes) {
  let value
  try { value = JSON.parse(decoder.decode(bytes)) } catch { fail('DIRECT_JOURNAL_INVALID_JSON') }
  const { checksum, ...body } = value
  if (value.schema !== 1 || checksum !== digest(body)) fail('DIRECT_JOURNAL_CHECKSUM')
  return value
}

const encode = value => encoder.encode(JSON.stringify(seal(value)) + '\n')

function readBlob(blobs, key) {
  const info = blobs.stat(key)
  if (!info || info.isDirectory || info.isSymbolicLink || (info.nlink !== undefined && Number(info.nlink) !== 1) || info.size < 1) {
    fail('DIRECT_JOURNAL_FILE_INVALID')
  }
  const bytes = blobs.readBytes(key)
  if (!bytes || bytes.byteLength < 1) fail('DIRECT_JOURNAL_FILE_INVALID')
  const after = blobs.stat(key)
  if (after && (after.size !== info.size || (info.mtimeMs !== undefined && after.mtimeMs !== undefined && after.mtimeMs !== info.mtimeMs))) {
    fail('DIRECT_JOURNAL_FILE_CHANGED')
  }
  return bytes
}

function writeBlobBytes(blobs, key, bytes, { replace = false } = {}) {
  const saved = blobs.writeBytes(key, bytes, { exclusive: !replace, replace })
  return { ref: saved?.ref ?? blobs.refFor(key), sha256: saved?.sha256 ?? sha(bytes) }
}

function writeBlobJson(blobs, key, value, options) {
  return writeBlobBytes(blobs, key, encode(value), options)
}

/**
 * Immutable hash-chained records + atomic head backed by Host Protocol v1 BlobStore.
 * Effects begin only after their intent is durable.
 *
 * Relative key layout under `runPrefix`:
 * - `${runPrefix}/continuation/head.json`
 * - `${runPrefix}/continuation/record-${seq}.json`
 * - `${runPrefix}/continuation/snapshot-${uuid}.json`
 * - `${runPrefix}/continuation/request-${bodySha256}.json`
 * - `${runPrefix}/continuation/archive-${uuid}.json`
 * - `${runPrefix}/trace.json`
 */
export class DirectJournal {
  #inTx = false
  #txPendingVerified = null
  #txNonRecordWrite = false
  #verifiedHead = null
  #verifiedRecordsCount = 0
  #verifiedRevision = null
  #verifiedGeneration = null

  static open(blobsOrHost, runPrefix, expected, options = {}) {
    const blobs = resolveBlobs(blobsOrHost)
    const normalizedRun = normKey(runPrefix)
    const key = joinKey(normalizedRun, 'continuation', 'record-1.json')
    if (!blobs.exists(key)) fail('DIRECT_NO_SAFE_CHECKPOINT')
    const { identity } = decode(readBlob(blobs, key))
    for (const [field, value] of Object.entries(expected ?? {})) {
      if (canonical(identity?.[field]) !== canonical(value)) fail('DIRECT_CHECKPOINT_SCOPE_MISMATCH')
    }
    return new DirectJournal(blobs, normalizedRun, identity, options)
  }

  constructor(blobsOrHost, runPrefix, identity, options = {}) {
    this.blobs = resolveBlobs(blobsOrHost)
    this.runPrefix = normKey(runPrefix)
    this.continuationPrefix = joinKey(this.runPrefix, 'continuation')
    this.identity = clean(identity)
    this.tx = typeof options.tx === 'function'
      ? options.tx
      : typeof this.blobs.tx === 'function'
        ? this.blobs.tx.bind(this.blobs)
        : null
    this.archives = new Map()
    this.payloadFiles = new Map()
  }

  #withTx(fn) {
    if (!this.tx || this.#inTx) return fn()
    const beforeTxGen = this.#currentGeneration()
    const startedTrusted = this.#verifiedHead !== null
      && beforeTxGen !== null
      && this.#verifiedGeneration !== null
      && beforeTxGen === this.#verifiedGeneration
    this.#inTx = true
    this.#txPendingVerified = null
    this.#txNonRecordWrite = false
    try {
      const value = this.tx(fn)
      const afterTxGen = this.#currentGeneration()
      if (this.#txPendingVerified) {
        const pending = this.#txPendingVerified
        this.#txPendingVerified = null
        // Require generation() to strictly advance across our committed write; if
        // afterTxGen === beforeTxGen, we ran inside an outer transaction whose commit
        // is still deferred (so external writes in that outer tx would not bump
        // generation), so we must invalidate the verified cache and verify in full.
        if (pending.trusted && beforeTxGen !== null && afterTxGen !== null && afterTxGen !== beforeTxGen) {
          this.#verifiedHead = pending.head
          this.#verifiedRecordsCount = pending.recordsCount
          this.#verifiedRevision = pending.revision
          this.#verifiedGeneration = afterTxGen
        } else {
          this.#invalidateVerifiedCache()
        }
      } else if (this.#txNonRecordWrite) {
        if (startedTrusted && beforeTxGen !== null && afterTxGen !== null && afterTxGen !== beforeTxGen) {
          this.#verifiedGeneration = afterTxGen
        } else if (this.#verifiedHead !== null) {
          this.#invalidateVerifiedCache()
        }
      }
      return value
    } catch (error) {
      this.#invalidateVerifiedCache()
      throw error
    } finally {
      this.#inTx = false
      this.#txPendingVerified = null
      this.#txNonRecordWrite = false
    }
  }

  key(...parts) {
    return joinKey(this.continuationPrefix, ...parts)
  }

  traceKey() {
    return joinKey(this.runPrefix, 'trace.json')
  }

  check() {
    const info = this.blobs.stat(this.continuationPrefix)
    if (info && info.isSymbolicLink) fail('DIRECT_JOURNAL_DIRECTORY_CHANGED')
    if (info && info.isDirectory === false) fail('DIRECT_JOURNAL_DIRECTORY_INVALID')
  }

  #currentGeneration() {
    if (!this.#inTx) {
      const externalTx = typeof this.blobs.inTransaction === 'function'
        ? this.blobs.inTransaction()
        : Boolean(this.blobs.inTransaction)
      if (externalTx) return null
    }
    if (typeof this.blobs.generation !== 'function') return null
    const gen = this.blobs.generation()
    return gen === null || gen === undefined ? null : gen
  }

  #invalidateVerifiedCache() {
    this.#verifiedHead = null
    this.#verifiedRecordsCount = 0
    this.#verifiedRevision = null
    this.#verifiedGeneration = null
  }

  #writeOwnedNonRecordBlob(writeFn) {
    const beforeGen = this.#currentGeneration()
    const cacheWasAligned = this.#verifiedHead !== null
      && beforeGen !== null
      && this.#verifiedGeneration !== null
      && beforeGen === this.#verifiedGeneration
    try {
      const result = writeFn()
      if (this.#inTx) {
        this.#txNonRecordWrite = true
        if (cacheWasAligned) {
          const afterGen = this.#currentGeneration()
          if (afterGen !== null) this.#verifiedGeneration = afterGen
          else this.#invalidateVerifiedCache()
        } else if (this.#verifiedHead !== null) {
          this.#invalidateVerifiedCache()
        }
      } else if (cacheWasAligned) {
        const afterGen = this.#currentGeneration()
        if (afterGen !== null && afterGen !== beforeGen) {
          this.#verifiedGeneration = afterGen
        } else {
          this.#invalidateVerifiedCache()
        }
      } else if (this.#verifiedHead !== null) {
        this.#invalidateVerifiedCache()
      }
      return result
    } catch (error) {
      this.#invalidateVerifiedCache()
      throw error
    }
  }

  inspectHead({ collectRecords = false, forceFull = false } = {}) {
    this.check()
    const headKey = this.key('head.json')
    const records = collectRecords ? [] : undefined
    if (!this.blobs.exists(headKey)) {
      this.#invalidateVerifiedCache()
      if (this.blobs.list(this.continuationPrefix).some(name => /^record-/.test(name))) {
        fail('DIRECT_JOURNAL_UNCOMMITTED_TAIL')
      }
      return { head: null, checkpoint: null, records }
    }
    const head = decode(readBlob(this.blobs, headKey))
    if (!Number.isSafeInteger(head.sequence) || head.sequence < 1) fail('DIRECT_JOURNAL_SEQUENCE')
    const identity = canonical(this.identity)
    const gen = this.#currentGeneration()
    // O(1) verified head fast path: ONLY valid when the BlobStore supplies a
    // non-null mutation generation that matches our last verified generation
    // (proving zero external blob mutations occurred since last full verification
    // or this journal's own writes) AND head identity matches.
    if (
      !collectRecords
      && !forceFull
      && gen !== null
      && this.#verifiedHead
      && this.#verifiedGeneration !== null
      && gen === this.#verifiedGeneration
      && head.checksum === this.#verifiedHead.checksum
      && head.sequence === this.#verifiedRecordsCount
      && head.record === this.#verifiedRevision
    ) {
      if (this.blobs.exists(this.key(`record-${head.sequence + 1}.json`))) {
        this.#invalidateVerifiedCache()
        fail('DIRECT_JOURNAL_UNCOMMITTED_TAIL')
      }
      return {
        head: clean(this.#verifiedHead.record),
        checkpoint: this.#verifiedHead.checkpoint ? clean(this.#verifiedHead.checkpoint) : null,
        records,
      }
    }
    const scanStartGen = this.#currentGeneration()
    let previous = null, last, checkpoint = null
    for (let sequence = 1; sequence <= head.sequence; sequence++) {
      last = decode(readBlob(this.blobs, this.key(`record-${sequence}.json`)))
      if (last.sequence !== sequence || last.previous !== previous || canonical(last.identity) !== identity) {
        this.#invalidateVerifiedCache()
        fail('DIRECT_JOURNAL_CHAIN')
      }
      previous = last.checksum
      if (checkpointPhases.has(last.phase)) checkpoint = last
      records?.push(last)
    }
    if (head.record !== last.checksum || this.blobs.exists(this.key(`record-${head.sequence + 1}.json`))) {
      this.#invalidateVerifiedCache()
      fail('DIRECT_JOURNAL_UNCOMMITTED_TAIL')
    }
    const scanEndGen = this.#currentGeneration()
    if (scanStartGen !== null && scanEndGen === scanStartGen) {
      this.#verifiedHead = { checksum: head.checksum, record: clean(last), checkpoint: checkpoint ? clean(checkpoint) : null }
      this.#verifiedRecordsCount = head.sequence
      this.#verifiedRevision = head.record
      this.#verifiedGeneration = scanEndGen
    } else {
      this.#invalidateVerifiedCache()
    }
    return { head: last, checkpoint, records }
  }

  latest() { return this.inspectHead().head }

  assertHeadUnchanged(record) {
    this.check()
    const head = decode(readBlob(this.blobs, this.key('head.json')))
    if (head.sequence !== record.sequence || head.record !== record.checksum
        || this.blobs.exists(this.key(`record-${head.sequence + 1}.json`))) {
      fail('DIRECT_RESUME_CHECKPOINT_CHANGED')
    }
  }

  append(phase, data = {}) {
    return this.#withTx(() => {
      const { head: previous, checkpoint: previousCheckpoint } = this.inspectHead()
      const beforeGen = this.#currentGeneration()
      const sequence = (previous?.sequence ?? 0) + 1
      if (!Number.isSafeInteger(sequence)) fail('DIRECT_JOURNAL_RECORD_LIMIT')
      const value = { schema: 1, sequence, identity: this.identity, previous: previous?.checksum ?? null, phase, data }
      try {
        writeBlobJson(this.blobs, this.key(`record-${sequence}.json`), value)
        const record = seal(value)
        const headBody = { schema: 1, sequence, record: record.checksum }
        const sealedHead = seal(headBody)
        writeBlobJson(this.blobs, this.key('head.json'), headBody, { replace: true })
        const trustedBefore = beforeGen !== null
          && (previous === null || (this.#verifiedGeneration !== null && beforeGen === this.#verifiedGeneration))
        const nextVerified = {
          head: {
            checksum: sealedHead.checksum,
            record: clean(record),
            checkpoint: checkpointPhases.has(phase)
              ? clean(record)
              : (previousCheckpoint ? clean(previousCheckpoint) : null),
          },
          recordsCount: sequence,
          revision: record.checksum,
          trusted: trustedBefore,
        }
        if (this.#inTx) {
          // Defer updating #verifiedGeneration until the outermost #withTx commits so
          // transactional commit-time generation counters capture the post-commit generation.
          this.#txPendingVerified = nextVerified
          this.#invalidateVerifiedCache()
        } else {
          const afterGen = this.#currentGeneration()
          if (trustedBefore && afterGen !== null && afterGen !== beforeGen) {
            this.#verifiedHead = nextVerified.head
            this.#verifiedRecordsCount = nextVerified.recordsCount
            this.#verifiedRevision = nextVerified.revision
            this.#verifiedGeneration = afterGen
          } else {
            this.#invalidateVerifiedCache()
          }
        }
        return record
      } catch (error) {
        this.#invalidateVerifiedCache()
        throw error
      }
    })
  }

  checkpoint(phase, state) {
    return this.#withTx(() => {
      if (!checkpointPhases.has(phase)) fail('DIRECT_CHECKPOINT_PHASE')
      // Keep the exact wire body once per request. This is lossless storage
      // deduplication; resident model history and its source roles do not change.
      const requests = state.trace?.requests?.map(request => this.referenceRequest(request))
      const stored = requests
        ? { ...state, trace: { ...state.trace, requests }, payloadReferences: requests.map(r => r.savedPayload) }
        : state
      const body = { schema: 1, identity: this.identity, ...(requests ? { payloadEncoding: 'request-files-v1' } : {}), state: stored }
      const reference = this.#writeOwnedNonRecordBlob(() => writeBlobJson(this.blobs, this.key(`snapshot-${randomUUID()}.json`), body))
      return this.append(phase, { snapshot: reference })
    })
  }

  referenceRequest(request) {
    const { payload, savedPayload, ...receipt } = request
    if (payload) {
      if (sha(JSON.stringify(payload)) !== request.bodySha256) fail('DIRECT_REQUEST_PAYLOAD_MISMATCH')
      return { ...receipt, savedPayload: this.savePayload(payload, request.bodySha256) }
    }
    const key = this.ownedReference(savedPayload, /^request-[a-f0-9]{64}\.json$/)
    const cached = this.payloadFiles.get(request.bodySha256)
    if (!cached || canonical(cached.reference) !== canonical(savedPayload)) this.loadPayload(savedPayload, request.bodySha256)
    else if (this.payloadSignature(key) !== cached.signature) fail('DIRECT_REQUEST_PAYLOAD_CHANGED')
    return { ...receipt, savedPayload }
  }

  /** Preserve each wire body exactly once. Keep only the latest body resident
   * for the usage anchor; old bodies remain hash-bound, never summarized. */
  externalizeTrace(trace) {
    const requests = trace.requests.map(request => this.referenceRequest(request))
    for (let i = 0; i < trace.requests.length; i++) {
      trace.requests[i].savedPayload = requests[i].savedPayload
      if (i < trace.requests.length - 1) delete trace.requests[i].payload
    }
    return { ...trace, schema: 3, payloadEncoding: 'request-files-v1', requests }
  }

  readCheckpoint(record) {
    if (!checkpointPhases.has(record?.phase)) fail('DIRECT_RESUME_UNCERTAIN_EFFECT')
    const reference = record.data.snapshot
    const key = this.ownedReference(reference, /^snapshot-[a-f0-9-]+\.json$/)
    const bytes = readBlob(this.blobs, key)
    if (sha(bytes) !== reference.sha256) fail('DIRECT_CHECKPOINT_HASH_MISMATCH')
    const value = decode(bytes)
    if (canonical(value.identity) !== canonical(this.identity)) fail('DIRECT_CHECKPOINT_SCOPE_MISMATCH')
    if (value.payloadEncoding !== undefined) {
      if (value.payloadEncoding !== 'request-files-v1' || !Array.isArray(value.state.trace?.requests)
          || canonical(value.state.payloadReferences) !== canonical(value.state.trace.requests.map(r => r.savedPayload))) {
        fail('DIRECT_CHECKPOINT_ENCODING_INVALID')
      }
    }
    return value
  }

  restoreRequest(request, hydratePayloads, last) {
    const { savedPayload, ...receipt } = request
    if (receipt.payload !== undefined) fail('DIRECT_CHECKPOINT_ENCODING_INVALID')
    if (!hydratePayloads && !last) return this.referenceRequest(request)
    const payload = this.loadPayload(savedPayload, receipt.bodySha256)
    return hydratePayloads ? { ...receipt, payload } : { ...receipt, savedPayload, payload }
  }

  loadCheckpoint(record, { hydratePayloads = true } = {}) {
    const { state, payloadEncoding } = this.readCheckpoint(record)
    if (payloadEncoding) {
      state.trace.requests = state.trace.requests.map((request, index, all) =>
        this.restoreRequest(request, hydratePayloads, index === all.length - 1))
    }
    return state
  }

  async loadResumeCheckpoint(record, { hydratePayloads = true, signal } = {}) {
    signal?.throwIfAborted()
    const { state, payloadEncoding } = this.readCheckpoint(record)
    if (!payloadEncoding) return state
    const requests = state.trace.requests, restored = []
    // A restart still verifies the exact recorded bodies. Yield between
    // bodies so a long history cannot monopolize the host event loop.
    for (const [index, request] of requests.entries()) {
      await yieldToLoop()
      signal?.throwIfAborted()
      restored.push(this.restoreRequest(request, hydratePayloads, index === requests.length - 1))
    }
    // An earlier entry must still match what was checked before a later yield.
    for (const request of requests) this.referenceRequest(request)
    state.trace.requests = restored
    return state
  }

  records() { return this.inspectHead({ collectRecords: true }).records }

  latestCheckpoint() { return this.inspectHead().checkpoint }

  readTrace() {
    return JSON.parse(decoder.decode(readBlob(this.blobs, this.traceKey())))
  }

  writeTrace(trace) {
    return this.#writeOwnedNonRecordBlob(() =>
      writeBlobBytes(this.blobs, this.traceKey(), encoder.encode(JSON.stringify(trace) + '\n'), { replace: true }))
  }

  payloadSignature(key) {
    const stat = this.blobs.stat(key)
    if (!stat || stat.isDirectory || stat.isSymbolicLink || (stat.nlink !== undefined && Number(stat.nlink) !== 1)) {
      fail('DIRECT_JOURNAL_FILE_INVALID')
    }
    return [stat.dev ?? '', stat.ino ?? '', stat.size, stat.mtimeNs ?? stat.mtimeMs ?? '', stat.ctimeNs ?? ''].map(String).join(':')
  }

  savePayload(payload, bodySha256) {
    this.check()
    const cached = this.payloadFiles.get(bodySha256)
    if (cached) {
      const cachedKey = this.ownedReference(cached.reference, /^request-[a-f0-9]{64}\.json$/)
      if (this.payloadSignature(cachedKey) !== cached.signature) fail('DIRECT_REQUEST_PAYLOAD_CHANGED')
      return cached.reference
    }
    const key = this.key(`request-${bodySha256}.json`)
    let reference
    if (this.blobs.exists(key)) {
      reference = { ref: this.blobs.refFor(key), sha256: sha(readBlob(this.blobs, key)) }
      this.loadPayload(reference, bodySha256)
    } else {
      const body = { schema: 1, identity: this.identity, bodySha256, payload }
      reference = this.#writeOwnedNonRecordBlob(() => writeBlobJson(this.blobs, key, body))
    }
    this.payloadFiles.set(bodySha256, { reference, signature: this.payloadSignature(key) })
    return reference
  }

  loadPayload(reference, bodySha256) {
    const key = this.ownedReference(reference, /^request-[a-f0-9]{64}\.json$/)
    const signature = this.payloadSignature(key)
    const bytes = readBlob(this.blobs, key)
    if (basenameKey(key) !== `request-${bodySha256}.json` || sha(bytes) !== reference.sha256) {
      fail('DIRECT_REQUEST_PAYLOAD_HASH_OR_SCOPE_MISMATCH')
    }
    const value = decode(bytes)
    if (canonical(value.identity) !== canonical(this.identity) || value.bodySha256 !== bodySha256
        || sha(JSON.stringify(value.payload)) !== bodySha256) {
      fail('DIRECT_REQUEST_PAYLOAD_HASH_OR_SCOPE_MISMATCH')
    }
    if (this.payloadSignature(key) !== signature) fail('DIRECT_REQUEST_PAYLOAD_CHANGED')
    this.payloadFiles.set(bodySha256, { reference, signature })
    return value.payload
  }

  ownedReference(reference, pattern) {
    this.check()
    if (!reference || typeof reference.ref !== 'string' || !/^[a-f0-9]{64}$/.test(reference.sha256 ?? '')) {
      fail('DIRECT_JOURNAL_REFERENCE_INVALID')
    }
    const rawKey = typeof this.blobs.keyFromRef === 'function' ? this.blobs.keyFromRef(reference.ref) : reference.ref
    if (typeof rawKey !== 'string' || !rawKey) fail('DIRECT_JOURNAL_REFERENCE_INVALID')
    const key = normKey(rawKey)
    if (dirnameKey(key) !== this.continuationPrefix || !pattern.test(basenameKey(key))) {
      fail('DIRECT_JOURNAL_REFERENCE_INVALID')
    }
    return key
  }

  archive(messages, admit) {
    this.check()
    const bytes = encode({ schema: 1, identity: this.identity, messages })
    if (admit) {
      const id = sha(bytes)
      if (!admit(id)) return null
      const saved = this.archives.get(id)
      if (saved) return { id, ...saved }
    }
    const reference = this.#writeOwnedNonRecordBlob(() =>
      writeBlobBytes(this.blobs, this.key(`archive-${randomUUID()}.json`), bytes))
    this.archives.set(reference.sha256, reference)
    return { id: reference.sha256, ...reference }
  }

  restoreArchives(references) {
    for (const reference of references) {
      const key = this.ownedReference(reference, /^archive-[a-f0-9-]+\.json$/)
      const bytes = readBlob(this.blobs, key)
      if (sha(bytes) !== reference.sha256 || canonical(decode(bytes).identity) !== canonical(this.identity)) {
        fail('DIRECT_ARCHIVE_HASH_OR_SCOPE_MISMATCH')
      }
      this.archives.set(reference.sha256, reference)
    }
  }

  usage() {
    this.check()
    return this.blobs.usageBytes(this.continuationPrefix)
  }

  orphans(protectedReferences = []) {
    const head = this.latest(), retained = new Set(['head.json'])
    const protect = references => {
      for (const reference of references ?? []) {
        if (reference?.kind !== 'artifact' || typeof reference.ref !== 'string') continue
        const rawKey = typeof this.blobs.keyFromRef === 'function' ? this.blobs.keyFromRef(reference.ref) : reference.ref
        if (typeof rawKey !== 'string' || !rawKey) continue
        const key = normKey(rawKey)
        if (dirnameKey(key) === this.continuationPrefix) retained.add(basenameKey(key))
      }
    }
    protect(protectedReferences)
    for (let sequence = 1; sequence <= (head?.sequence ?? 0); sequence++) {
      const file = `record-${sequence}.json`
      const record = decode(readBlob(this.blobs, this.key(file)))
      retained.add(file)
      protect(record.data.evidence)
      if (record.data.snapshot) {
        const reference = record.data.snapshot
        retained.add(basenameKey(this.ownedReference(reference, /^snapshot-[a-f0-9-]+\.json$/)))
        const snapshot = this.loadCheckpoint(record)
        for (const reqRef of snapshot.payloadReferences ?? []) {
          retained.add(basenameKey(this.ownedReference(reqRef, /^request-[a-f0-9]{64}\.json$/)))
        }
        for (const archive of snapshot.archives ?? []) {
          this.restoreArchives([archive])
          retained.add(basenameKey(this.ownedReference(archive, /^archive-[a-f0-9-]+\.json$/)))
        }
      }
    }
    const result = []
    for (const file of this.blobs.list(this.continuationPrefix).sort()) {
      if (retained.has(file)) continue
      if (!/^(?:snapshot|archive)-[a-f0-9-]+\.json$|^request-[a-f0-9]{64}\.json$|^\.journal-[a-f0-9-]+\.tmp$/.test(file)) {
        fail('DIRECT_MAINTENANCE_UNKNOWN_FILE')
      }
      const key = this.key(file), info = this.blobs.stat(key)
      if (!info || info.isDirectory || info.isSymbolicLink || (info.nlink !== undefined && Number(info.nlink) !== 1)) {
        fail('DIRECT_JOURNAL_FILE_INVALID')
      }
      result.push({ ref: this.blobs.refFor(key), key, bytes: info.size, ino: info.ino, mtimeMs: info.mtimeMs })
    }
    return result
  }

  loadArchive(archive_id) {
    const reference = this.archives.get(archive_id)
    if (!reference) fail('DIRECT_ARCHIVE_NOT_OWNED')
    const key = this.ownedReference(reference, /^archive-[a-f0-9-]+\.json$/)
    const bytes = readBlob(this.blobs, key)
    if (sha(bytes) !== reference.sha256) fail('DIRECT_ARCHIVE_HASH_OR_SCOPE_MISMATCH')
    const archive = decode(bytes)
    if (canonical(archive.identity) !== canonical(this.identity)) fail('DIRECT_ARCHIVE_HASH_OR_SCOPE_MISMATCH')
    return archive
  }

  searchSources(args) {
    const journal = this
    function* documents() {
      for (const [archive_id, reference] of journal.archives) {
        const archive = journal.loadArchive(archive_id)
        for (const [message_index, message] of archive.messages.entries()) {
          for (const field of ['content', 'tool_calls', 'reasoning_content']) {
            const text = field === 'tool_calls' ? JSON.stringify(message.tool_calls ?? []) : message[field] ?? ''
            if (typeof text !== 'string') fail('DIRECT_ARCHIVE_READ_RANGE')
            yield {
              archive_id,
              message_index,
              field,
              role: message.role,
              tool_call_id: message.tool_call_id ?? null,
              archiveSha256: reference.sha256,
              sourceSha256: digest(text),
              text,
              reader: (start, end) => ({
                tool: 'dynamic_context_source_read',
                arguments: { archive_id, message_index, field, offset: start, length: end - start },
              }),
            }
          }
        }
      }
    }
    return searchEvidence(documents(), { identity: this.identity, archives: [...this.archives.keys()] }, args)
  }

  readSource({ archive_id, message_index, offset = 0, length = 4096, field = 'content' }) {
    const archive = this.loadArchive(archive_id)
    if (!Number.isSafeInteger(message_index) || message_index < 0 || message_index >= archive.messages.length
        || !Number.isSafeInteger(offset) || offset < 0 || !Number.isSafeInteger(length) || length < 1
        || !['content', 'tool_calls', 'reasoning_content'].includes(field)) {
      fail('DIRECT_ARCHIVE_READ_RANGE')
    }
    const message = archive.messages[message_index]
    const source = field === 'tool_calls' ? JSON.stringify(message.tool_calls ?? []) : message[field] ?? ''
    if (typeof source !== 'string' || offset > source.length) fail('DIRECT_ARCHIVE_READ_RANGE')
    return {
      archive_id,
      message_index,
      role: message.role,
      tool_call_id: message.tool_call_id ?? null,
      sourceKind: message.role === 'user' ? 'generated-checkpoint' : message.role === 'assistant' ? 'model' : 'tool',
      field,
      offset,
      sourceSha256: digest(source),
      archiveSha256: this.archives.get(archive_id).sha256,
      totalCharacters: source.length,
      text: source.slice(offset, offset + length),
      nextOffset: offset + length < source.length ? offset + length : null,
      authority: 'archived source; no new permission or current verification',
    }
  }
}
