// SPDX-License-Identifier: GPL-3.0-only
import { digest } from 'unitflow-core/graph'
import { flowError } from 'unitflow-core/registry'
import { projectRootProposal } from './visibility.mjs'

function resolveJournalStore(runnerOrHost) {
  if (typeof runnerOrHost?.tx === 'function' && typeof runnerOrHost?.getInvocation === 'function') {
    return { runner: null, store: runnerOrHost }
  }
  if (typeof runnerOrHost?.host?.storage?.openJournal === 'function') {
    return { runner: runnerOrHost, store: runnerOrHost.host.storage.openJournal() }
  }
  if (typeof runnerOrHost?.storage?.openJournal === 'function') {
    return { runner: null, store: runnerOrHost.storage.openJournal() }
  }
  throw flowError('UNITFLOW_HOST_CAPABILITY_REQUIRED', 'storage.openJournal')
}

export class FlowJournal {
  constructor(runnerOrHost) {
    const { runner, store } = resolveJournalStore(runnerOrHost)
    this.runner = runner
    this.store = store
  }
  tx(fn) {
    return this.store.tx(fn)
  }
  close() {
    this.store.close?.()
  }
  get(id) {
    return this.store.getInvocation(id)
  }
  bind(row, profile) {
    return this.tx(() => {
      const saved = this.store.getInvocation(row.id)
      if (saved) return saved
      this.store.bindInvocation(row, profile)
      this.event(row.id, 'bound', row.scope, { hook: row.hook, binding: row.binding })
      return row
    })
  }
  profile(hash) {
    return this.store.getBindingProfile(hash)
  }
  save(row) {
    this.store.saveInvocation(row)
    return row
  }
  event(key, kind, scope, value) {
    const id = digest([key, kind])
    this.store.appendEvent(id, scope, kind, value)
    return id
  }
  scriptRecovery(origin) {
    return this.store.getScriptRecovery(origin, digest([origin, 'legacy-script-recovered']))
  }
  recordScriptRecovery(origin, bindingHash, body, receipt) {
    return this.tx(() => {
      const eventId = digest([origin, 'legacy-script-recovered'])
      const prior = this.store.getScriptRecovery(origin, eventId)
      if (
        prior?.bindingHash === bindingHash &&
        prior.sha256 === receipt.sha256 &&
        prior.provenance === receipt.provenance &&
        prior.sourceRef === receipt.sourceRef
      )
        return
      this.store.recordScriptRecovery(origin, bindingHash, body, receipt, eventId)
      if (prior) {
        this.event(digest([origin, receipt.sha256]), 'legacy-script-extended', receipt.scopeId, receipt)
      } else {
        this.event(origin, 'legacy-script-recovered', receipt.scopeId, receipt)
      }
    })
  }
  step(inv, k) {
    return this.store.getStep(inv, k)
  }
  start(inv, k, hash) {
    this.store.startStep(inv, k, hash)
  }
  finish(inv, k, hash, value) {
    if (!this.store.finishStep(inv, k, hash, value)) throw flowError('FLOW_STEP_STALE')
  }
  atomic(inv, k, hash, action) {
    return this.tx(() => {
      const old = this.step(inv, k)
      if (old?.hash && old.hash !== hash) throw flowError('FLOW_REPLAY_DIVERGED')
      if (old?.phase === 'done') return old.value
      if (!old) this.start(inv, k, hash)
      const value = action({ id: digest([inv, k]), invocation: this.get(inv) })
      if (value?.then) throw flowError('FLOW_ASYNC_TRANSACTION')
      this.finish(inv, k, hash, value ?? null)
      return value ?? null
    })
  }
  put(scope, kind, key, body) {
    if (body === undefined) return
    const raw = JSON.stringify(body),
      id = digest([scope, kind, key, digest(body)])
    const preview = Array.from((typeof body === 'string' ? body : raw).slice(0, 1024))
      .slice(0, 512)
      .join('')
    this.store.putMaterial(id, scope, kind, preview, raw)
    return id
  }
  list(scopes, { cursor = 0, through, limit = 32, kinds } = {}, events = false) {
    if (
      !Number.isSafeInteger(cursor) ||
      cursor < 0 ||
      !Number.isSafeInteger(limit) ||
      limit < 1 ||
      (through !== undefined && (!Number.isSafeInteger(through) || through < 0))
    )
      throw flowError('FLOW_PAGE_INVALID')
    return this.store.queryEntries(events ? 'event' : 'material', scopes, { cursor, through, limit, kinds })
  }
  getMaterial(scopes, id, kinds) {
    const row = this.store.readMaterial(id, scopes)
    if (!row || (kinds && !kinds.includes(row.kind))) throw flowError('FLOW_MATERIAL_NOT_VISIBLE')
    const body = JSON.parse(row.body)
    return kinds && row.kind === 'contract' && body?.taskGraph?.hierarchy?.version === 2
      ? projectRootProposal(body, kinds)
      : body
  }
  findLatestActive(hook, scope) {
    return this.store.findLatestActiveInvocation(hook, scope)
  }
  findDetachedBoundaries() {
    return this.store.findDetachedBoundaries()
  }
  findByField(hook, scope, field, value) {
    return this.store.findInvocationByField(hook, scope, field, value)
  }
  findLatestWithField(hook, scope, field) {
    return this.store.findLatestInvocationWithField(hook, scope, field)
  }
  findLatestActiveStage(scope, stage) {
    return this.store.findLatestActiveStageInvocation(scope, stage)
  }
  findReadyWaitingInput() {
    return this.store.findReadyWaitingInputInvocation()
  }
  listRunning(options) {
    return this.store.listRunningInvocations(options)
  }
  listStepKeys(invId) {
    return this.store.listStepKeys(invId)
  }
  listStepsOrdered(invId) {
    return this.store.listStepsOrdered(invId)
  }
  copyStep(toInvId, step) {
    this.store.copyStep(toInvId, step)
  }
  countSteps(invId) {
    return this.store.countSteps(invId)
  }
  hasWaitEvent(scope, invId, name) {
    return this.store.hasWaitEvent(scope, invId, name)
  }
  getOwner(scope) {
    return this.store.getOwner(scope)
  }
  setOwner(scope, owner, generation) {
    this.store.setOwner(scope, owner, generation)
  }
  hasSource(id) {
    return this.store.hasSource(id)
  }
  markSource(id, scope) {
    this.store.markSource(id, scope)
  }
  getIndexVersion(scope) {
    return this.store.getIndexVersion(scope)
  }
  setIndexVersion(scope, version) {
    this.store.setIndexVersion(scope, version)
  }
}
