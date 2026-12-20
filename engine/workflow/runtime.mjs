// SPDX-License-Identifier: GPL-3.0-only
import { AsyncLocalStorage } from 'node:async_hooks'
import { z } from 'zod'
import { digest } from 'unitflow-core/graph'
import {
  FlowRegistry,
  ManagedSteps,
  flowError,
  immutable,
  jsonValue,
  hooks
} from 'unitflow-core/registry'
import flowManifest from '../flows/manifest.json' with { type: 'json' }
import * as defaults from '../flows/default.mjs'
import { enterRoot } from '../flows/enter-root.mjs'
import { bindRoleModel, nativeRouteFields } from '../policies/role-models.mjs'
import { managedRoleRunId, directRevisionRole, readRoleRecord } from '../runtime/revision-runtime.mjs'
import { isRoleHandoffSuspended, buildRoleHandoffPause } from '../runtime/role-handoff.mjs'
import { FlowJournal } from './journal.mjs'
import { defaultOfferDeadlineMs, legacyScriptRecovery, recoveryLookup, restoreWorkflowInstance } from './script-recovery.mjs'
import { visibleUnits, indexState, indexHistory } from './materials.mjs'
import { withRoleBinding, withoutRoleBinding } from './roles.mjs'
import { applyControl, preparedAttempt, prepareCommitResult } from './state-control.mjs'
export { profileDeclaration } from './profile.mjs'

export const FLOW_SERVICE = 'unitFlowWorkflows'
export const LEGACY_FLOW_SERVICE = 'dynamicContextWorkflows'

export const flowSettings = z
  .object({
    scripts: z.partialRecord(z.enum(hooks), z.string().min(1)).default({}),
    deadlineMs: z.number().int().positive().default(defaultOfferDeadlineMs),
    legacyScriptRecovery: legacyScriptRecovery.optional()
  })
  .strict()

export const flowSignal = (kind, result) => Object.assign(flowError('FLOW_YIELD'), { kind, result })

export function stableUuid(key) {
  const h = digest(key)
  return [h.slice(0, 8), h.slice(8, 12), '4' + h.slice(13, 16), '8' + h.slice(17, 20), h.slice(20, 32)].join('-')
}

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

function resolveScriptLocation(root, target, resolvePath) {
  if (typeof resolvePath === 'function') return resolvePath(root, target)
  const value = String(target ?? '')
  if (!value) return value
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(value) || value.startsWith('/')) return value
  const rel = value.replaceAll('\\', '/')
  if (!root || root === '.') return normalizePosix(rel)
  const base = String(root).replaceAll('\\', '/').replace(/\/+$/, '')
  return normalizePosix(base + '/' + rel)
}

function storageIdentityOf(runtime) {
  return runtime.runner.host?.storage?.identity?.() ?? runtime.runner.config?.directory ?? null
}

export function createFlowRegistry(config = {}, { loadScript, resolvePath } = {}) {
  const {
    scripts,
    deadlineMs,
    legacyScriptRecovery: recovery
  } = flowSettings.parse(config.workflowFlows ?? {})
  const version = flowManifest.default
  // Both archived rc.11 development packages have the identical four hook programs.
  // Their old hashes also covered host policies that were outside the program.
  const compatibleVersions =
    version === '7664ee1d35b1458b7ca882ef5bdbb6235ddf92f70c2c88b78c4e4d9eeb9ec6e9'
      ? [
          '6bc01e349a09aa809dcf323396d788e22bcffe32c600636b8dccf38346fb6648',
          'f43606d6184d01a14c4370f4538345bb1a688afd32f58eb5166118b8e4d82244'
        ]
      : []
  const projectRoot = config.projectRoot ?? '.'
  const registry = new FlowRegistry({
    defaults: {
      ...defaults,
      enterRoot,
      version,
      compatibleVersions,
      versions: { enterRoot: flowManifest.enterRoot }
    },
    deadlineMs,
    scripts: Object.fromEntries(
      Object.entries(scripts).map(([k, v]) => [k, resolveScriptLocation(projectRoot, v, resolvePath)])
    ),
    ...(typeof loadScript === 'function' ? { loadScript } : {})
  })
  registry.legacyScriptFor = recoveryLookup(recovery, projectRoot, resolvePath)
  const attached = new Map()
  registry.attach = (runtime) => {
    const id = runtime.runner.workflowId
    const mounts = attached.get(id) ?? new Set()
    const existing = mounts.values().next().value
    if (existing && storageIdentityOf(existing) !== storageIdentityOf(runtime))
      throw flowError('FLOW_WORKFLOW_ALREADY_MOUNTED', id)
    mounts.add(runtime)
    attached.set(id, mounts)
    return () => {
      mounts.delete(runtime)
      if (!mounts.size && attached.get(id) === mounts) attached.delete(id)
    }
  }
  registry.forWorkflow = (id) => {
    const rt = Array.from(attached.get(id) ?? []).find((item) => item.runner.graph && !item.runner.closed)
    if (!rt) throw flowError('FLOW_WORKFLOW_NOT_MOUNTED')
    return Object.freeze({
      inspect: rt.inspect.bind(rt),
      claim: rt.claim.bind(rt),
      submit: rt.submit.bind(rt),
      subscribe: rt.subscribe.bind(rt)
    })
  }
  return registry
}

const mutableHooks = {
  requestChange: ['betweenUnits', 'onBlockage', 'onUserInput', 'runUnit'],
  requestRebaseline: ['betweenUnits', 'onBlockage', 'onUserInput', 'runUnit'],
  reopen: ['onBlockage', 'betweenUnits'],
  updateFact: ['onUserInput'],
  commit: ['betweenUnits'],
  returnProposal: ['betweenUnits'],
  commitGate: ['betweenUnits']
}

function version(state) {
  return state?.checksum ?? null
}

function decisionBase(state) {
  if (!state) return null
  // Issuing a durable model ticket only changes the roleRunId. A new approval,
  // graph edit, fact, attempt or submission always invalidates the decision.
  const { checksum, supervision, ...body } = state
  const { roleRunId, ...control } = supervision ?? {}
  return digest({ ...body, supervision: control })
}

function controllerSessionIdOf(runner) {
  if (typeof runner.controllerSessionId === 'function') return runner.controllerSessionId()
  if (typeof runner.controller === 'string') return runner.controller
  return runner.controller?.session?.id ?? runner.controller?.id ?? null
}

async function bindProfileRoles(runner, roles, { hook, ...scope }, signal) {
  const sessionId = controllerSessionIdOf(runner)
  const roleScope = { ...scope, ...(sessionId ? { sessionId } : {}) }
  for (const def of Object.values(roles)) {
    if (def.id === 'compaction') continue
    let base = runner.config
    if (def.id === 'controller' || def.id === 'preplanning') {
      const choice = runner.roleModels?.resolve(def.id, roleScope) ?? null
      if (choice?.backend?.provider && choice.backend.provider !== base.provider && !choice.backend.direct)
        base = { ...base, transport: 'native-guarded' }
      if (hook === 'enterRoot' && def.id === 'preplanning') {
        def.nativeModelChoice = choice
        const owner = await runner.host.llm.resolveRoute({
          role: 'controller',
          hook,
          scope: roleScope,
          baseConfig: base,
          sourceSessionId: sessionId,
          signal
        })
        if (owner?.provider && owner?.model) def.nativeOwnerRoute = nativeRouteFields(owner)
      }
    }
    def.modelRoute = bindRoleModel(runner, def.id, roleScope, base).receipt
  }
}

export class WorkflowRuntime {
  #journal
  #running = new Set()
  #native = new AsyncLocalStorage()

  constructor(runner, registry) {
    this.runner = runner
    this.registry = registry
  }

  get journal() {
    return (this.#journal ??= new FlowJournal(this.runner))
  }

  close() {
    this.detach?.()
    this.#journal?.close()
  }

  active(hook, scope) {
    const row = this.journal.findLatestActive(hook, scope)
    const found = row && this.live(row)
    return found?.status === 'superseded' ? this.active(hook, scope) : found
  }

  detachedBoundary(state) {
    if (state?.graph.state.plan.hierarchy?.version !== 2) return
    const rows = this.journal.findDetachedBoundaries()
    for (const row of rows) {
      const { event } = row
      if (this.#running.has(row.id) || this.live(row, state).status === 'superseded') continue
      const s = state.supervision
      const gate = state.graph.state.hierarchy.pending
      if (
        event.kind === 'proposal' &&
        s.phase === 'CHECK_RESULT' &&
        digest(s.pending.report) === event.proposal
      )
        continue
      if (
        event.kind === 'gate' &&
        s.phase === 'HIERARCHY' &&
        gate?.kind === event.gate &&
        gate.scopeId === row.scope &&
        (!s.hierarchy ||
          (s.hierarchy.stage === 'GATE' &&
            (!s.hierarchy.workflowEventId || s.hierarchy.workflowEventId === row.key)))
      )
        continue
      if (
        event.kind === 'blockage' &&
        s.hierarchy?.stage === 'BLOCKAGE' &&
        s.hierarchy.scopeId === row.scope &&
        s.hierarchy.workflowEventId === row.key
      )
        continue
      return row
    }
  }

  observeReviewRole(runId) {
    const id = this.#native.getStore()
    if (id) this.journal.save({ ...this.journal.get(id), nativeRole: runId })
  }

  boundaryProgress(row, state) {
    const db = this.journal
    const receipts = state.flowReceipts ?? []
    const keys = new Set(db.listStepKeys(row.id).map((k) => digest([row.id, k])))
    if (receipts.some((r) => keys.has(r.id))) return true
    if (!row.nativeRequest) return false
    if (row.nativeCompleted === row.nativeRequest) return true
    const s = state.supervision
    const e = row.event
    if (e.kind === 'proposal')
      return (
        s.outcomes.some((r) => r.check?.submissionHash === e.proposal) ||
        (['REPAIR_RESULT', 'REWORK_RESULT'].includes(s.phase) && digest(s.pending.report) === e.proposal) ||
        receipts.some(
          (r) =>
            r.id === digest([row.nativeRequest, 'settle']) || r.id === digest([row.nativeRequest, 'return'])
        )
      )
    return Boolean(
      row.nativeRole &&
        (s.hierarchy?.triggerRunId === row.nativeRole ||
          state.graph.events.some(
            (r) =>
              r.data?.runId === row.nativeRole ||
              (r.type === 'REOPENED' &&
                r.data.evidence?.some((ref) =>
                  ref.ref?.endsWith('/' + row.nativeRole + '/rework-decision.json')
                ))
          ))
    )
  }

  async finishBoundaries(state, signal) {
    for (let row; (row = this.detachedBoundary(state)); state = this.runner.graph.read()) {
      const operation = { proposal: 'reviewResult', gate: 'reviewGate', blockage: 'reviewBlockage' }[
        row.event.kind
      ]
      const db = this.journal
      // An already transitioned boundary may replay its recorded native port. Never start a new
      // native review against a different report or gate.
      const replayNative = async (requestId) => {
        if (row.nativeRequest !== requestId) throw flowError('FLOW_BOUNDARY_CLOSED')
        return { value: null }
      }
      if (!this.boundaryProgress(row, state)) throw flowError('FLOW_STATE_CHANGED')
      if (row.version !== version(state)) db.save({ ...row, version: version(state) })
      const result = await this.invoke(
        row.hook,
        row.scope,
        row.key,
        row.event,
        {
          [operation]: replayNative,
          requireProgress: () => true
        },
        signal
      )
      if (result.pending) return result.result
      if (result.result?.paused) {
        const returned = result.result
        const pending = this.runner.graph.read()?.supervision.pending
        if (
          returned.reason !== 'WORKFLOW_PROPOSAL_RETURNED' ||
          (pending && digest(pending.report) === returned.proposal)
        )
          return returned
      }
    }
  }

  completedWorker(scope, attempt) {
    return this.journalRow('runUnit', scope, 'workerAttempt', attempt)
  }

  completedParent(scope, gate) {
    return this.journalRow('runUnit', scope, 'parentGate', gate)
  }

  journalRow(hook, scope, field, value) {
    const found = this.journal.findByField(hook, scope, field, value)
    const row = found && this.live(found)
    return row?.status === 'done' ? row : undefined
  }

  // Bind another evaluation of the same unit. Effects before execute/children
  // belong to the original invocation. Its result-dependent suffix is a new round.
  unitRound(previous, port, round, state) {
    const store = this.journal
    const origin = previous.origin ?? previous.id
    const key = 'round:' + digest([origin, port, round])
    const id = digest([this.runner.workflowId, 'runUnit', previous.scope, key])
    return store.tx(() => {
      const existing = store.get(id)
      if (existing) return existing
      // Start from the initial prefix so successive rounds never replay an old suffix.
      const source = store.get(origin)
      const steps = store.listStepsOrdered(origin)
      const split = steps.findIndex((step) => step.hash === digest([Number(step.k), port, []]))
      if (split < 0) throw flowError('FLOW_UNIT_ROUND_BOUNDARY_MISSING', port)
      const row = {
        id,
        key,
        origin,
        round,
        hook: source.hook,
        scope: source.scope,
        event: source.event,
        scopes: source.scopes,
        profile: source.profile,
        binding: source.binding,
        diagnostics: source.diagnostics,
        status: 'waiting',
        waitKind: port,
        version: version(state),
        decisionBase: decisionBase(state),
        generation: this.generation(source.scope)
      }
      if (source.prefixDraft) row.draft = source.prefixDraft
      for (const step of steps.slice(0, split)) {
        if (step.phase !== 'done') throw flowError('FLOW_UNIT_ROUND_PREFIX_INCOMPLETE')
        store.copyStep(id, step)
        if (source.roleRuns?.[step.k]) (row.roleRuns ??= {})[step.k] = source.roleRuns[step.k]
        if (
          !source.prefixDraft &&
          source.draft &&
          step.hash === digest([Number(step.k), 'report', [source.draft]])
        )
          row.draft = source.draft
      }
      return store.bind(row, store.profile(source.profile))
    })
  }

  generation(scope) {
    return this.journal.getOwner(scope)?.generation ?? 0
  }

  workerFor(state) {
    const task = state.graph.state.active
    if (!task) return
    const active = this.active('runUnit', task.nodeId)
    const saved = active ?? this.completedWorker(task.nodeId, task.attemptId)
    const correction = state.supervision?.correction
    if (correction && saved && saved.round !== correction.id && saved.status === 'done')
      return this.unitRound(saved, 'execute', correction.id, state)
    return saved
  }

  #assertOpen() {
    if (this.runner.closed) throw flowError('FLOW_WORKFLOW_NOT_MOUNTED')
  }

  inspect(scope, { descendants = false } = {}) {
    this.#assertOpen()
    const state = this.runner.graph.read()
    if (scope !== 'session' && !state?.graph.state.plan.nodes.some((n) => n.id === scope))
      throw flowError('FLOW_SCOPE_UNKNOWN')
    const scopes = visibleUnits(state, scope, descendants)
    const db = this.journal
    db.tx(() => indexState(db, state, scopes))
    return Object.freeze({
      version: version(state),
      scope,
      list: (options = {}) => {
        this.#assertOpen()
        if (!options.kinds || options.kinds.some((k) => ['role', 'tool', 'reasoning'].includes(k)))
          db.tx(() => indexHistory(db, state, scopes))
        return db.list(scopes, options)
      },
      read: (id) => {
        this.#assertOpen()
        return db.getMaterial(scopes, id)
      },
      events: (options = {}) => {
        this.#assertOpen()
        return db.list(scopes, options, true)
      }
    })
  }

  async *subscribe(scope, { cursor = 0, descendants = false, signal, intervalMs = 100, limit = 32 } = {}) {
    this.#assertOpen()
    if (scope !== 'session' && !this.runner.graph.read()?.graph.state.plan.nodes.some((n) => n.id === scope))
      throw flowError('FLOW_SCOPE_UNKNOWN')
    if (!Number.isSafeInteger(intervalMs) || intervalMs < 1) throw flowError('FLOW_INTERVAL_INVALID')
    while (!this.runner.closed && !signal?.aborted) {
      const scopes = visibleUnits(this.runner.graph.read(), scope, descendants)
      const page = this.journal.list(scopes, { cursor, limit }, true)
      for (const row of page.rows) {
        if (this.runner.closed || signal?.aborted) return
        cursor = row.seq
        yield row
      }
      if (!page.rows.length) await this.runner.host.env.clock.sleep(intervalMs, signal)
    }
  }

  async invoke(
    hook,
    scope,
    key,
    event,
    ports = {},
    signal,
    { deferCustom = false, continuation = false, nativeStage = false } = {}
  ) {
    const runner = this.runner
    const store = this.journal
    const id = digest([runner.workflowId, hook, scope, key])
    if (this.#running.has(id)) throw flowError('FLOW_INVOCATION_BUSY')
    this.#running.add(id)
    try {
      let row = store.get(id)
      let instance
      if (!row) {
        const state = runner.graph.read()
        const scopes = visibleUnits(state, scope, hook !== 'runUnit')
        const roles = runner.roleDirectory.profile()
        const view = {
          workflowId: runner.workflowId,
          scopeId: scope,
          version: version(state),
          hook,
          event: jsonValue(event),
          roles: Object.keys(roles),
          units: scopes
        }
        let indexed = false
        const reader = {
          list: (options = {}) => {
            if (!indexed) {
              store.tx(() => {
                indexState(store, state, scopes)
                indexHistory(store, state, scopes)
              })
              indexed = true
            }
            return store.list(scopes, options)
          },
          read: (materialId) => store.getMaterial(scopes, materialId),
          events: (options = {}) => store.list(scopes, options, true)
        }
        const choice = await this.registry.select(hook, view, signal, reader)
        if (choice.roles?.some((role) => !Object.hasOwn(roles, role)))
          throw flowError(
            'FLOW_PROFILE_ROLE_UNKNOWN',
            choice.roles.find((role) => !Object.hasOwn(roles, role))
          )
        if (version(runner.graph.read()) !== view.version) throw flowError('FLOW_STATE_CHANGED')
        if (nativeStage && choice.binding.kind === 'bundle') {
          if (choice.diagnostics.length)
            store.event(id, 'stage-offer-failed', scope, {
              stage: event.stage,
              diagnostics: choice.diagnostics
            })
          return { nativeStage: true }
        }
        await withoutRoleBinding(() =>
          bindProfileRoles(
            runner,
            roles,
            { hook, workflowId: runner.workflowId, scopeId: scope, taskId: event.unitId ?? scope },
            signal
          )
        )
        if (version(runner.graph.read()) !== view.version) throw flowError('FLOW_STATE_CHANGED')
        row = store.bind(
          {
            id,
            scope,
            hook,
            key,
            event: view.event,
            scopes,
            profile: digest(roles),
            binding: choice.binding,
            diagnostics: choice.diagnostics,
            generation: store.getOwner(scope)?.generation ?? 0,
            version: view.version,
            decisionBase: decisionBase(state),
            status: 'running'
          },
          roles
        )
        if (digest(row.binding) === digest(choice.binding)) instance = choice.instance
      }
      if (this.live(row).status === 'superseded') throw flowError('FLOW_INVOCATION_SUPERSEDED')
      if (nativeStage && row.binding.kind === 'bundle') {
        if (row.status !== 'done') store.save({ ...row, status: 'done', nativeStage: true })
        return { nativeStage: true }
      }
      if (deferCustom && row.binding.kind !== 'bundle')
        return { pending: 'approval', result: { status: 'UNIT_READY' } }
      if (row.status === 'done') return { value: row.value, result: row.result }
      if (row.status === 'waiting' && row.waitKind === 'event' && row.wake?.step !== row.waitStep)
        return {
          pending: 'event',
          result: {
            status: 'WAITING_USER',
            paused: true,
            reason: 'WORKFLOW_AWAITING_EVENT',
            invocation: id,
            name: row.waitName,
            step: row.waitStep
          }
        }
      if (
        row.status === 'waiting' &&
        (row.waitKind === 'handoff' ||
          row.waitKind === 'roleHandoff' ||
          (continuation && ['execute', 'review', 'children'].includes(row.waitKind)))
      ) {
        // The host has admitted the durable worker report or terminal result under its lease.
        // A transfer used to wake a different hook in this scope must not strand its parent.
        const generation = store.getOwner(scope)?.generation ?? 0
        row = store.save({ ...row, version: version(runner.graph.read()), generation })
      }
      instance ??= await restoreWorkflowInstance(this, row, signal)
      const profile = store.profile(row.profile)
      const steps = new ManagedSteps(store, id)
      let nativeResult
      const assertFence = () => {
        const current = store.get(id)
        const generation = store.getOwner(scope)?.generation ?? 0
        if (this.live(current).status === 'superseded') throw flowError('FLOW_INVOCATION_SUPERSEDED')
        if (generation !== (current.generation ?? 0)) throw flowError('FLOW_OWNER_STALE')
      }
      const read = (name, args, fn) => steps.perform(name, args, fn, { managed: true })
      const port =
        (name) =>
        async (...args) => {
          return steps.perform(
            name,
            args,
            async (requestId) => {
              assertFence()
              const current = runner.graph.read()
              const saved = store.get(id)
              if (saved.version !== version(current)) {
                const isAssuranceBoundaryPort = ['reviewResult', 'inspectResult', 'partitionEvidence', 'requestReview', 'evaluateGates', 'resolve'].includes(name)
                if (
                  !current?.flowReceipts?.some((r) => r.id === requestId) &&
                  (!isAssuranceBoundaryPort || saved.decisionBase !== decisionBase(current))
                )
                  throw flowError('FLOW_STATE_CHANGED')
                store.save({ ...saved, version: version(current) })
              }
              if (!ports[name]) throw flowError('FLOW_OPERATION_UNAVAILABLE', name)
              const isReview = ['reviewResult', 'reviewGate', 'reviewBlockage', 'requestReview'].includes(name)
              if (isReview) store.save({ ...store.get(id), nativeRequest: requestId })
              const result = await (isReview
                ? this.#native.run(id, () => ports[name](...args, requestId))
                : ports[name](...args, requestId))
              if (result?.hostResult !== undefined) nativeResult = result.hostResult
              const latest = store.get(id)
              store.save({
                ...latest,
                version: version(runner.graph.read()),
                ...(isReview ? { nativeCompleted: requestId } : {}),
                ...(nativeResult !== undefined ? { result: nativeResult } : {})
              })
              return result?.value ?? null
            },
            { managed: true }
          )
        }
      const command = async (name, args = {}) => {
        if (!mutableHooks[name]?.includes(hook)) throw flowError('FLOW_CONTROL_NOT_AUTHORIZED', name)
        const preparedCommit =
          name === 'commit'
            ? await prepareCommitResult(runner, runner.graph.read(), {
                hook,
                scope,
                event: store.get(id).event,
                args,
                signal
              })
            : undefined
        const result = await steps.perform(
          name,
          args,
          (_requestId, tx) => {
            assertFence()
            const latest = store.get(id)
            const value = this.control(
              hook,
              scope,
              tx.id,
              name,
              args,
              latest.version,
              latest.event,
              signal,
              preparedCommit
            )
            const returned =
              name === 'returnProposal'
                ? {
                    status: 'WAITING_USER',
                    paused: true,
                    reason: 'WORKFLOW_PROPOSAL_RETURNED',
                    proposal: value.returned,
                    feedback: value.reason,
                    issues: value.issues
                  }
                : undefined
            store.save({
              ...latest,
              version: version(runner.graph.read()),
              ...(returned ? { result: returned } : {})
            })
            return value
          },
          { atomic: true }
        )
        if (
          hook === 'runUnit' &&
          ['requestChange', 'requestRebaseline'].includes(name) &&
          !continuation &&
          runner.graph.read().supervision.phase === 'HIERARCHY'
        )
          throw flowSignal('handoff', { status: 'UNIT_PLAN_REQUESTED', scopeId: scope })
        return result
      }
      const sdk = {
        id,
        scopeId: scope,
        event: immutable(structuredClone(row.event)),
        signal,
        list: (options = {}) =>
          read('list', options, () => {
            const state = runner.graph.read()
            store.tx(() => {
              indexState(store, state, row.scopes)
              if (!options.kinds || options.kinds.some((k) => ['role', 'tool', 'reasoning'].includes(k)))
                indexHistory(store, state, row.scopes)
            })
            return store.list(row.scopes, options)
          }),
        read: (ref) => read('read', ref, () => store.getMaterial(row.scopes, ref)),
        events: (options = {}) => read('events', options, () => store.list(row.scopes, options, true)),
        role: (role, input = {}, options = {}) =>
          steps.perform(
            'role',
            [role, input, options],
            async (requestId) => {
              assertFence()
              if (store.get(id).version !== version(runner.graph.read()))
                throw flowError('FLOW_STATE_CHANGED')
              const def = profile[role]
              if (!def) throw flowError('ROLE_NOT_BOUND', role)
              if (options.materials && !Array.isArray(options.materials))
                throw flowError('FLOW_MATERIAL_IDS_REQUIRED')
              const materials = (options.materials ?? []).map((ref) =>
                store.getMaterial(row.scopes, ref, def.information)
              )
              const messages = [
                { role: 'system', content: 'Return one JSON value.' },
                { role: 'user', content: JSON.stringify({ scopeId: scope, input, materials }) }
              ]
              const runId = managedRoleRunId(runner, role, requestId, messages)
              const value = await directRevisionRole(runner, {
                role,
                runId,
                workflowInvocation: id,
                sourceAgent: runner.current?.sourceAgent ?? runner.controller,
                messages,
                signal,
                validateResult: jsonValue,
                validateOutput: true
              })
              const record = readRoleRecord(runner, runId)
              const latest = store.get(id)
              const stepKey = String(steps.count - 1)
              store.save({
                ...latest,
                roleRuns: { ...latest.roleRuns, [stepKey]: { runId, role, hash: digest(record) } }
              })
              return value
            },
            { managed: true }
          ),
        deliver: (target, data) =>
          steps.perform(
            'deliver',
            [target, data],
            async (requestId) => {
              assertFence()
              const transport = this.registry.external(target)
              const prior = store.step('outbox', requestId)
              const request = immutable({
                id: requestId,
                scope,
                workflowId: runner.workflowId,
                payload: jsonValue(data)
              })
              let response
              if (prior?.phase === 'done') return prior.value
              if (prior) {
                const checked = await transport.reconcile?.(request, signal)
                if (checked?.state === 'complete') response = { value: checked.value }
                else if (!transport.idempotent && checked?.state !== 'absent')
                  throw flowError('FLOW_EFFECT_UNKNOWN', requestId)
              } else
                store.tx(() => {
                  store.start('outbox', requestId, requestId)
                  store.event(requestId, 'outbox', scope, { target, invocation: id })
                })
              if (!response) response = { value: await transport.send(request, signal) }
              const value = jsonValue(response.value)
              store.tx(() => {
                store.finish('outbox', requestId, requestId, value)
                store.event(requestId, 'ack', scope, { target })
              })
              return value
            },
            { managed: true }
          ),
        wait: (name) =>
          steps.perform(
            'wait',
            name,
            (requestId) => {
              if (typeof name !== 'string' || !name.trim()) throw flowError('FLOW_WAIT_NAME_REQUIRED')
              const latest = store.get(id)
              if (latest.wake?.step !== requestId)
                throw flowSignal('event', {
                  status: 'WAITING_USER',
                  name,
                  step: requestId,
                  invocation: id,
                  paused: true,
                  reason: 'WORKFLOW_AWAITING_EVENT'
                })
              return latest.wake.value
            },
            { managed: true }
          )
      }
      for (const name of Object.keys(ports)) if (name !== 'requireProgress') sdk[name] = port(name)
      for (const name of Object.keys(mutableHooks))
        if (row.event.kind !== 'stage' && mutableHooks[name].includes(hook))
          sdk[name] = (args) => command(name, args)
      try {
        const value = await withRoleBinding(runner.roleDirectory, profile, () =>
          instance.run(Object.freeze(sdk), sdk.event)
        )
        signal?.throwIfAborted()
        assertFence()
        if (store.get(id).version !== version(runner.graph.read())) throw flowError('FLOW_STATE_CHANGED')
        const recorded = store.countSteps(id)
        if (steps.count !== recorded) throw flowError('FLOW_REPLAY_DIVERGED')
        if (hook === 'runUnit' ? typeof value !== 'boolean' : value !== undefined)
          throw flowError('FLOW_RETURN_CONTRACT', hook)
        if (hook !== 'runUnit' && ports.requireProgress && !ports.requireProgress())
          throw flowError('FLOW_CONTROL_REQUIRED', hook)
        const latest = store.get(id)
        const result = nativeResult ?? latest.result ?? null
        store.tx(() => {
          store.save({ ...latest, status: 'done', value: value ?? null, result })
          store.event(id, 'done', scope, { hook, value: value ?? null })
        })
        return { value, result }
      } catch (error) {
        if (isRoleHandoffSuspended(error)) {
          assertFence()
          const latest = store.get(id)
          const pauseResult = buildRoleHandoffPause(error.details?.handoff)
          store.tx(() => {
            store.save({
              ...latest,
              status: 'waiting',
              waitKind: 'roleHandoff',
              result: pauseResult,
              version: version(runner.graph.read()),
            })
          })
          return { pending: 'roleHandoff', result: pauseResult }
        }
        if (error?.code !== 'FLOW_YIELD') {
          if (error?.code || signal?.aborted) throw error
          throw Object.assign(flowError('FLOW_SCRIPT_FAILED', error?.message ?? String(error)), {
            cause: error
          })
        }
        assertFence()
        const latest = store.get(id)
        store.tx(() => {
          let wait
          if (error.kind === 'event') {
            const { name, step } = error.result
            const prior = store.hasWaitEvent(scope, id, name)
            wait = {
              waitName: name,
              waitStep: step,
              waitNeedsStep: Boolean(prior && prior.step !== step)
            }
            store.event(step, 'wait', scope, { invocation: id, name, step })
          }
          store.save({
            ...latest,
            status: 'waiting',
            waitKind: error.kind,
            ...(['execute', 'children'].includes(error.kind) && latest.draft
              ? { prefixDraft: latest.draft }
              : {}),
            ...wait,
            version: version(runner.graph.read())
          })
        })
        return { pending: error.kind, result: error.result }
      }
    } finally {
      this.#running.delete(id)
    }
  }

  live(row, state = this.runner.graph.read()) {
    if (!row || !['running', 'waiting'].includes(row.status)) return row
    const handoff = state?.flowReceipts?.find((r) => r.value?.superseded?.includes(row.id))
    if (!handoff) return row
    return this.journal.tx(() => {
      this.journal.event(row.id, 'superseded', row.scope, { control: handoff.id })
      return this.journal.save({ ...row, status: 'superseded', supersededBy: handoff.id })
    })
  }

  displaced(name, target, before, after) {
    const reopened =
      name === 'reopen' ? new Set(after.graph.events.at(-1)?.data?.attempts?.map((x) => x.nodeId)) : null
    const previous = before.supervision.hierarchy?.scopeId
    return this.journal
      .listRunning({ excludeHooks: ['onUserInput'] })
      .filter((r) => {
        if (name === 'propose') return r.hook === 'runUnit' && r.scope === target
        if (reopened) return reopened.has(r.scope) || (r.hook === 'onBlockage' && r.scope === target)
        if (r.scope !== target && !(previous && r.scope === previous && r.hook !== 'runUnit')) return false
        if (r.hook === 'runUnit') return r.waitKind !== 'children'
        return !this.boundaryProgress(r, before)
      })
      .map((r) => r.id)
  }

  control(hook, scope, id, name, args, base, event, signal = new AbortController().signal, preparedCommit) {
    signal.throwIfAborted()
    const graph = this.runner.graph
    const store = this.journal
    const hash = digest([hook, scope, name, jsonValue(args), event])
    const state = graph.read()
    const attempt =
      name === 'propose' && state?.checksum === base
        ? preparedAttempt(this.runner, id, args.unitId ?? scope, state)
        : undefined
    const result = graph.flowCommand(
      id,
      hash,
      base,
      (local) => {
        if (name === 'commit') {
          applyControl(local, this.runner, {
            hook,
            scope,
            id,
            name: 'nominate',
            args: { ...args, runId: 'flow_' + id },
            event,
            signal
          })
        }
        const before = hook === 'external' && local.read()
        const value = applyControl(local, this.runner, {
          hook,
          scope,
          id,
          name,
          args,
          event,
          signal,
          preparedCommit
        })
        if (before) {
          const affected = this.displaced(name, args.unitId ?? args.scopeId ?? scope, before, local.read())
          if (affected.length) value.superseded = affected
        }
        signal.throwIfAborted()
        return value
      },
      attempt
    )
    for (const retired of result.superseded ?? []) this.live(store.get(retired))
    store.event(id, name, scope, { args, value: result })
    return result
  }

  claim(scope, owner, { previousGeneration = 0 } = {}) {
    if (typeof owner !== 'string' || !owner.trim()) throw flowError('FLOW_OWNER_REQUIRED')
    this.inspect(scope)
    return this.journal.tx(() => {
      const old = this.journal.getOwner(scope)
      if ((old?.generation ?? 0) !== previousGeneration) throw flowError('FLOW_OWNER_STALE')
      const generation = previousGeneration + 1
      this.journal.setOwner(scope, owner, generation)
      return { scope, owner, generation }
    })
  }

  submit(token, { eventId, version: base, action, args = {} }) {
    this.#assertOpen()
    if (typeof eventId !== 'string' || !eventId.trim()) throw flowError('FLOW_EVENT_ID_REQUIRED')
    const db = this.journal
    const { scope, owner, generation } = token
    const returned = db.tx(() => {
      const binding = db.getOwner(scope)
      if (!binding || binding.owner !== owner || binding.generation !== generation)
        throw flowError('FLOW_OWNER_STALE')
      const id = digest([scope, owner, eventId])
      const key = digest([action, args, base])
      const prior = db.step('external', id)
      if (prior && prior.hash !== key) throw flowError('FLOW_EVENT_CONFLICT')
      if (prior?.phase === 'done') return prior.value
      return db.atomic('external', id, key, () => {
        if (action === 'wake') {
          const row = this.live(db.get(args.invocation))
          if (
            !row ||
            row.scope !== scope ||
            row.status !== 'waiting' ||
            row.waitKind !== 'event' ||
            row.waitName !== args.name ||
            row.wake?.step === row.waitStep ||
            ((args.step !== undefined || row.waitNeedsStep) && args.step !== row.waitStep)
          )
            throw flowError('FLOW_WAIT_MISMATCH')
          if (version(this.runner.graph.read()) !== base) throw flowError('FLOW_STATE_CHANGED')
          db.save({
            ...row,
            generation,
            wake: { name: args.name, step: row.waitStep, value: jsonValue(args.value) },
            version: base
          })
          db.event(id, 'wake', scope, { invocation: row.id })
          return { invocation: row.id }
        }
        if (!['propose', 'requestChange', 'requestRebaseline', 'reopen'].includes(action))
          throw flowError('FLOW_CONTROL_NOT_AUTHORIZED', action)
        if (
          scope === 'session' &&
          !this.runner.graph.read()?.graph.state.plan.nodes.some((n) => n.id === scope)
        )
          throw flowError('FLOW_SCOPE_UNKNOWN')
        return this.control('external', scope, id, action, args, base, { owner, generation, eventId })
      })
    })
    if (action === 'wake' || action === 'propose' || returned.superseded?.length) {
      const notification = {
        type: 'workflow-control',
        workflowId: this.runner.workflowId,
        action,
        invocation: args.invocation ?? null,
        superseded: returned.superseded ?? []
      }
      queueMicrotask(() => {
        try {
          this.runner.host.ui.notify(notification)
        } catch {}
        try {
          this.runner.notifyWorkflowControl?.(notification)
        } catch {}
      })
    }
    return returned
  }
}
