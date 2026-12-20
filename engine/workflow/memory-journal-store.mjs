// SPDX-License-Identifier: GPL-3.0-only
import { flowError } from '../../graph/flow-error.mjs'

const clone = value => structuredClone(value)

function getField(obj, field) {
  let cursor = obj
  for (const part of String(field).split('.')) {
    if (cursor == null || typeof cursor !== 'object') return undefined
    cursor = cursor[part]
  }
  return cursor
}

/**
 * Pure in-memory transactional FlowJournalStore implementation.
 * Zero SQLite, zero filesystem, zero host dependencies.
 * Provides full re-entrant transactions with rollback on throw so Core tests
 * and memory-backed hosts run identically to SQLite-backed hosts.
 */
export class MemoryFlowJournalStore {
  #state = {
    invocations: new Map(), // id -> { seq, hook, scope, profile, data }
    invSeq: 0,
    steps: new Map(),       // `${inv}\0${k}` -> { inv, k, hash, phase, value }
    events: [],             // [{ seq, id, scope, kind, value }]
    eventIds: new Set(),
    materials: [],          // [{ seq, id, scope, kind, preview, body }]
    materialById: new Map(),
    owners: new Map(),      // scope -> { scope, owner, generation }
    sources: new Map(),     // id -> scope
    indexes: new Map(),     // scope -> version
    bindings: new Map(),    // hash -> profile
    scriptArchives: new Map(),   // hash -> Uint8Array
    scriptRecoveries: new Map(), // origin -> { bindingHash, sha256, provenance }
  }
  #txDepth = 0

  tx(fn) {
    if (this.#txDepth > 0) return fn()
    const snapshot = clone(this.#state)
    this.#txDepth++
    try {
      const value = fn()
      if (value && typeof value.then === 'function') {
        throw flowError('FLOW_ASYNC_TRANSACTION')
      }
      return value
    } catch (error) {
      this.#state = snapshot
      throw error
    } finally {
      this.#txDepth--
    }
  }

  getInvocation(id) {
    const entry = this.#state.invocations.get(id)
    return entry ? clone(entry.data) : undefined
  }

  bindInvocation(row, profile) {
    return this.tx(() => {
      const saved = this.getInvocation(row.id)
      if (saved) return saved
      if (!this.#state.bindings.has(row.profile)) {
        this.#state.bindings.set(row.profile, clone(profile))
      }
      this.#state.invocations.set(row.id, {
        seq: ++this.#state.invSeq,
        hook: row.hook,
        scope: row.scope,
        profile: row.profile,
        data: clone(row),
      })
      return clone(row)
    })
  }

  saveInvocation(row) {
    return this.tx(() => {
      const existing = this.#state.invocations.get(row.id)
      if (existing) existing.data = clone(row)
      return clone(row)
    })
  }

  findLatestActiveInvocation(hook, scope) {
    let best = null
    for (const entry of this.#state.invocations.values()) {
      if (entry.hook === hook && entry.scope === scope
          && (entry.data.status === 'running' || entry.data.status === 'waiting')) {
        if (!best || entry.seq > best.seq) best = entry
      }
    }
    return best ? clone(best.data) : undefined
  }

  findDetachedBoundaries() {
    return [...this.#state.invocations.values()]
      .filter(entry =>
        (entry.hook === 'betweenUnits' || entry.hook === 'onBlockage')
        && (entry.data.status === 'running' || entry.data.status === 'waiting')
        && entry.data.event?.kind !== 'stage')
      .sort((a, b) => a.seq - b.seq)
      .map(entry => clone(entry.data))
  }

  findInvocationByField(hook, scope, field, value) {
    let best = null
    for (const entry of this.#state.invocations.values()) {
      if (entry.hook === hook && entry.scope === scope && getField(entry.data, field) === value) {
        if (!best || entry.seq > best.seq) best = entry
      }
    }
    return best ? clone(best.data) : undefined
  }

  findLatestInvocationWithField(hook, scope, field) {
    let best = null
    for (const entry of this.#state.invocations.values()) {
      const candidate = getField(entry.data, field)
      if (entry.hook === hook && entry.scope === scope
          && candidate !== undefined && candidate !== null) {
        if (!best || entry.seq > best.seq) best = entry
      }
    }
    return best ? clone(best.data) : undefined
  }

  findLatestActiveStageInvocation(scope, stage) {
    let best = null
    for (const entry of this.#state.invocations.values()) {
      if (entry.hook === 'betweenUnits' && entry.scope === scope
          && (entry.data.status === 'running' || entry.data.status === 'waiting')
          && entry.data.event?.stage === stage) {
        if (!best || entry.seq > best.seq) best = entry
      }
    }
    return best ? clone(best.data) : undefined
  }

  findReadyWaitingInputInvocation() {
    for (const entry of this.#state.invocations.values()) {
      if (entry.hook === 'onUserInput'
          && entry.data.status === 'waiting'
          && entry.data.waitKind === 'event'
          && entry.data.wake?.step !== undefined
          && entry.data.wake?.step === entry.data.waitStep) {
        return clone(entry.data)
      }
    }
    return undefined
  }

  listRunningInvocations({ hook, excludeHooks = [] } = {}) {
    const excluded = new Set(excludeHooks)
    return [...this.#state.invocations.values()]
      .filter(entry =>
        (!hook || entry.hook === hook)
        && !excluded.has(entry.hook)
        && (entry.data.status === 'running' || entry.data.status === 'waiting'))
      .sort((a, b) => a.seq - b.seq)
      .map(entry => clone(entry.data))
  }

  getBindingProfile(hash) {
    const profile = this.#state.bindings.get(hash)
    return profile ? clone(profile) : undefined
  }

  getStep(invId, key) {
    const row = this.#state.steps.get(`${invId}\0${key}`)
    return row ? { hash: row.hash, phase: row.phase, value: clone(row.value) } : undefined
  }

  listStepKeys(invId) {
    const keys = []
    for (const row of this.#state.steps.values()) if (row.inv === invId) keys.push(row.k)
    return keys
  }

  listStepsOrdered(invId) {
    const rows = []
    for (const row of this.#state.steps.values()) {
      if (row.inv === invId) rows.push({ k: row.k, hash: row.hash, phase: row.phase, value: clone(row.value) })
    }
    return rows.sort((a, b) => {
      const na = a.k === '' ? NaN : Number(a.k)
      const nb = b.k === '' ? NaN : Number(b.k)
      if (Number.isFinite(na) && Number.isFinite(nb) && na !== nb) return na - nb
      return String(a.k).localeCompare(String(b.k))
    })
  }

  startStep(invId, key, hash) {
    this.tx(() => {
      const k = `${invId}\0${key}`
      if (this.#state.steps.has(k)) throw flowError('FLOW_STEP_DUPLICATE', key)
      this.#state.steps.set(k, { inv: invId, k: String(key), hash, phase: 'started', value: null })
    })
  }

  finishStep(invId, key, hash, value) {
    return this.tx(() => {
      const row = this.#state.steps.get(`${invId}\0${key}`)
      if (!row || row.hash !== hash || row.phase !== 'started') return false
      row.phase = 'done'
      row.value = clone(value)
      return true
    })
  }

  copyStep(toInvId, step) {
    this.tx(() => {
      this.#state.steps.set(`${toInvId}\0${step.k}`, {
        inv: toInvId, k: String(step.k), hash: step.hash, phase: step.phase, value: clone(step.value),
      })
    })
  }

  countSteps(invId) {
    let n = 0
    for (const row of this.#state.steps.values()) if (row.inv === invId) n++
    return n
  }

  appendEvent(id, scope, kind, value) {
    this.tx(() => {
      if (this.#state.eventIds.has(id)) return
      this.#state.eventIds.add(id)
      this.#state.events.push({
        seq: this.#state.events.length + 1,
        id,
        scope,
        kind,
        value: clone(value),
      })
    })
  }

  hasWaitEvent(scope, invocationId, name) {
    const hit = this.#state.events.find(row =>
      row.scope === scope && row.kind === 'wait'
      && row.value?.invocation === invocationId && row.value?.name === name)
    return hit ? { step: hit.value.step } : null
  }

  putMaterial(id, scope, kind, preview, body) {
    this.tx(() => {
      if (this.#state.materialById.has(id)) return
      const entry = { seq: this.#state.materials.length + 1, id, scope, kind, preview, body }
      this.#state.materials.push(entry)
      this.#state.materialById.set(id, entry)
    })
  }

  queryEntries(table, scopes, { cursor = 0, through, limit = 32, kinds } = {}) {
    const list = table === 'event' ? this.#state.events : this.#state.materials
    const scopeSet = new Set(scopes)
    const kindSet = kinds ? new Set(kinds) : null
    const max = through ?? (list.at(-1)?.seq ?? 0)
    const rows = []
    for (const row of list) {
      if (row.seq <= cursor) continue
      if (row.seq > max) break
      if (!scopeSet.has(row.scope)) continue
      if (kindSet && !kindSet.has(row.kind)) continue
      if (table === 'event') {
        rows.push({ seq: row.seq, id: row.id, scope: row.scope, kind: row.kind, value: clone(row.value) })
      } else {
        rows.push({ seq: row.seq, id: row.id, scope: row.scope, kind: row.kind, preview: row.preview })
      }
      if (rows.length >= limit) break
    }
    return { rows, cursor: rows.at(-1)?.seq ?? cursor, through: max }
  }

  readMaterial(id, scopes) {
    const entry = this.#state.materialById.get(id)
    if (!entry || !scopes.includes(entry.scope)) return undefined
    return { body: entry.body, kind: entry.kind }
  }

  getOwner(scope) {
    const row = this.#state.owners.get(scope)
    return row ? clone(row) : undefined
  }

  setOwner(scope, owner, generation) {
    this.tx(() => {
      this.#state.owners.set(scope, { scope, owner, generation })
    })
  }

  hasSource(id) {
    return this.#state.sources.has(id)
  }

  markSource(id, scope) {
    this.tx(() => {
      if (!this.#state.sources.has(id)) this.#state.sources.set(id, scope)
    })
  }

  getIndexVersion(scope) {
    return this.#state.indexes.get(scope)
  }

  setIndexVersion(scope, version) {
    this.tx(() => {
      this.#state.indexes.set(scope, version)
    })
  }

  getScriptRecovery(origin, eventId) {
    const rec = this.#state.scriptRecoveries.get(origin)
    if (!rec) return undefined
    const body = this.#state.scriptArchives.get(rec.sha256)
    const event = this.#state.events.find(e => e.id === eventId)
    return {
      bindingHash: rec.bindingHash,
      sha256: rec.sha256,
      provenance: rec.provenance,
      body: body ? new Uint8Array(body) : undefined,
      sourceRef: event?.value?.sourceRef ?? null,
    }
  }

  recordScriptRecovery(origin, bindingHash, body, receipt, eventId) {
    this.tx(() => {
      const prior = this.getScriptRecovery(origin, eventId)
      if (prior?.bindingHash === bindingHash && prior.sha256 === receipt.sha256
          && prior.provenance === receipt.provenance && prior.sourceRef === receipt.sourceRef) return
      if (prior?.sha256 !== receipt.extends
          || (prior && (prior.bindingHash !== bindingHash || prior.sourceRef !== receipt.sourceRef))) {
        throw flowError('FLOW_SCRIPT_RECOVERY_CONFLICT', origin)
      }
      if (!this.#state.scriptArchives.has(receipt.sha256)) {
        this.#state.scriptArchives.set(receipt.sha256, new Uint8Array(body))
      }
      this.#state.scriptRecoveries.set(origin, {
        bindingHash,
        sha256: receipt.sha256,
        provenance: receipt.provenance,
      })
    })
  }

  exportSnapshot() {
    return {
      version: 1,
      invSeq: this.#state.invSeq,
      invocations: [...this.#state.invocations.entries()].map(([k, v]) => [k, clone(v)]),
      steps: [...this.#state.steps.entries()].map(([k, v]) => [k, clone(v)]),
      events: clone(this.#state.events),
      eventIds: [...this.#state.eventIds],
      materials: clone(this.#state.materials),
      owners: [...this.#state.owners.entries()].map(([k, v]) => [k, clone(v)]),
      sources: [...this.#state.sources.entries()],
      indexes: [...this.#state.indexes.entries()],
      bindings: [...this.#state.bindings.entries()].map(([k, v]) => [k, clone(v)]),
      scriptArchives: [...this.#state.scriptArchives.entries()].map(([k, v]) => [k, Buffer.from(v).toString('base64')]),
      scriptRecoveries: [...this.#state.scriptRecoveries.entries()].map(([k, v]) => [k, clone(v)]),
    }
  }

  importSnapshot(snap) {
    if (!snap || typeof snap !== 'object') return
    this.tx(() => {
      this.#state.invSeq = Number.isSafeInteger(snap.invSeq) ? snap.invSeq : 0
      this.#state.invocations = new Map((snap.invocations ?? []).map(([k, v]) => [k, clone(v)]))
      this.#state.steps = new Map((snap.steps ?? []).map(([k, v]) => [k, clone(v)]))
      this.#state.events = clone(snap.events ?? [])
      this.#state.eventIds = new Set(snap.eventIds ?? [])
      this.#state.materials = clone(snap.materials ?? [])
      this.#state.materialById = new Map(this.#state.materials.map(m => [m.id, m]))
      this.#state.owners = new Map((snap.owners ?? []).map(([k, v]) => [k, clone(v)]))
      this.#state.sources = new Map(snap.sources ?? [])
      this.#state.indexes = new Map(snap.indexes ?? [])
      this.#state.bindings = new Map((snap.bindings ?? []).map(([k, v]) => [k, clone(v)]))
      this.#state.scriptArchives = new Map(
        (snap.scriptArchives ?? []).map(([k, b64]) => [k, new Uint8Array(Buffer.from(b64, 'base64'))]),
      )
      this.#state.scriptRecoveries = new Map((snap.scriptRecoveries ?? []).map(([k, v]) => [k, clone(v)]))
    })
  }

  close() {}
}
