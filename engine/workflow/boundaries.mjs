// SPDX-License-Identifier: GPL-3.0-only
import { digest, legalNext } from 'unitflow-core/graph'
import { runtimeRules } from 'unitflow-core/rules'
import { stalledUnitScope, scopeSignature } from 'unitflow-core/hierarchy'
import { flowError } from 'unitflow-core/registry'
import { parseExecutionDisposition } from '../evidence/report-evidence.mjs'
import { routeReadyUnit, advanceHierarchy } from '../runtime/hierarchy-runtime.mjs'
import { advanceUnderLease, assertAuthority, executionFacts } from '../runtime/supervision-runtime.mjs'
import { directRevisionRole, managedRoleRunId } from '../runtime/revision-runtime.mjs'
import { reviewFeedback } from '../runtime/review-feedback.mjs'
import { flowSignal } from './runtime.mjs'
import { prepareCommitResult } from './state-control.mjs'
import { bindUnitDelivery, createAssuranceLayerPorts } from './assurance-ports.mjs'

export const isUnitFlow = (runner, state) =>
  Boolean(runner.workflow && state?.unitRoleVersion && state.graph.state.plan.hierarchy?.version === 2)

const unitKey = (state, id) => state.revision + ':' + id

async function unitFlow(
  runner,
  { state, target, key, expectedRevision, choice, authority, signal, assert, report, terminal, routeOnly }
) {
  let dispatched
  const event = { kind: 'unit', unitId: target }
  const ports = {
    route: async () => {
      if (terminal !== undefined) return { value: 'planned' }
      const before = runner.graph.read()
      const result = await routeReadyUnit(runner, before, expectedRevision, choice, authority, signal, assert)
      dispatched = result
      return { value: result ? 'planned' : 'execute', ...(result ? { hostResult: result } : {}) }
    },
    plan: async (requestId) => {
      if (terminal !== undefined) return { value: 'planned' }
      const current = runner.graph.read()
      const scope = current.graph.state.plan.nodes.find((n) => n.id === target)
      if (scope?.kind === 'container') return { value: 'planned' }
      const saved = runner.workflow.active('runUnit', target)
      runner.workflow.control('runUnit', target, requestId, 'plan', {}, saved.version, event, signal)
      dispatched = await advanceHierarchy(runner, signal, assert)
      return { value: 'planned', hostResult: dispatched }
    },
    bindDelivery: async (spec = {}) => {
      const current = runner.graph.read()
      const bound = bindUnitDelivery({
        runner,
        state: current,
        taskId: target,
        ...(spec && typeof spec === 'object' ? spec : {}),
      })
      return { value: bound }
    },
    report: async (value) => {
      if (!value || typeof value.summary !== 'string' || !value.summary.trim())
        throw flowError('FLOW_REPORT_REQUIRED')
      const db = runner.workflow.journal
      const row = runner.workflow.active('runUnit', target)
      db.save({ ...row, draft: structuredClone(value) })
      return { value: null }
    },
    execute: async (requestId) => {
      if (report) {
        let result
        try {
          result = parseExecutionDisposition(report.text).value
        } catch {}
        if (!['PASS', 'FAILED'].includes(result?.outcome))
          throw flowSignal('review', { status: 'RESULT_REVIEW_REQUIRED' })
        return { value: result.outcome === 'PASS' }
      }
      if (!dispatched && terminal === undefined) {
        const current = runner.graph.read()
        if (
          current.supervision.routedUnit?.taskId !== target ||
          current.supervision.routedUnit.authorityHash !== authority
        ) {
          const saved = runner.workflow.active('runUnit', target)
          runner.workflow.control(
            'runUnit',
            target,
            requestId,
            'admit',
            { authority },
            saved.version,
            event,
            signal
          )
        }
      }
      throw flowSignal('execute', routeOnly ? { status: 'UNIT_READY' } : null)
    },
    children: async () => {
      if (terminal !== undefined) return { value: terminal }
      throw flowSignal(
        'children',
        dispatched ?? runner.workflow.active('runUnit', target)?.result ?? { status: 'UNIT_PLANNED' }
      )
    }
  }
  return runner.workflow.invoke('runUnit', target, key, event, ports, signal, {
    deferCustom: routeOnly,
    continuation: Boolean(report) || terminal !== undefined
  })
}

export async function enterUnit(
  runner,
  state,
  expectedRevision,
  choice,
  authority,
  signal,
  assert,
  routeOnly
) {
  const target = legalNext(state.graph.state)[choice]
  if (!target || expectedRevision !== state.revision || stalledUnitScope(state.graph.state))
    return routeReadyUnit(runner, state, expectedRevision, choice, authority, signal, assert)
  let prior = runner.workflow.active('runUnit', target.id)
  if (
    prior?.waitKind === 'execute' &&
    prior.version !== state.checksum &&
    state.supervision.routedUnit?.taskId !== target.id
  ) {
    runner.workflow.journal.save({ ...prior, status: 'superseded' })
    runner.workflow.journal.event(prior.id, 'superseded', target.id, { revision: state.revision })
    prior = null
  }
  const key = prior?.key ?? unitKey(state, target.id)
  const outcome = await unitFlow(runner, {
    state,
    target: target.id,
    key,
    expectedRevision,
    choice,
    authority,
    signal,
    assert,
    routeOnly
  })
  assert()
  if (outcome.pending === 'execute') return routeOnly ? { status: 'UNIT_READY' } : undefined
  if (outcome.pending) return outcome.result
  return propose(runner, target.id, key, outcome.value, signal)
}

async function propose(runner, scope, key, pass, signal, original) {
  const db = runner.workflow.journal
  const row = db.get(digest([runner.workflowId, 'runUnit', scope, key]))
  const id = digest([scope, key, 'proposal'])
  const generation = db.getOwner(scope)?.generation ?? 0
  if (generation !== (row.generation ?? 0)) throw flowError('FLOW_OWNER_STALE')
  const args = {
    pass,
    ...(row.draft ? { report: row.draft, summary: row.draft.summary } : {}),
    ...(original
      ? { original, summary: row.draft?.summary ?? 'Workflow evaluated the executor report.' }
      : {})
  }
  runner.workflow.control(
    'runUnit',
    scope,
    id,
    'propose',
    args,
    row.version,
    { key, invocation: row.id },
    signal
  )
  return advanceUnderLease(runner, runner.current?.sourceAgent ?? runner.controller, signal)
}

async function workerReturn(runner, report, signal) {
  const target = report.taskId
  let prior =
    runner.workflow.active('runUnit', target) ?? runner.workflow.completedWorker(target, report.attemptId)
  if (!prior) return
  const reportHash = digest(report)
  if (report.repairRunId && prior.status === 'done' && prior.workerReport !== reportHash)
    prior = runner.workflow.unitRound(prior, 'execute', reportHash, runner.graph.read())
  runner.workflow.journal.save({ ...prior, workerAttempt: report.attemptId, workerReport: reportHash })
  const result = await unitFlow(runner, { target, key: prior.key, report, signal })
  if (result.pending === 'review') return
  if (result.pending) return result.result
  let parsed
  try {
    parsed = parseExecutionDisposition(report.text).value
  } catch {}
  if (runner.workflow.journal.get(prior.id).draft || parsed?.outcome !== (result.value ? 'PASS' : 'FAILED'))
    return propose(runner, target, prior.key, result.value, signal, report)
}

export async function parentReturn(runner, state, scope, signal) {
  const gate = scopeSignature(state.graph.state, scope)
  let prior = runner.workflow.active('runUnit', scope) ?? runner.workflow.completedParent(scope, gate)
  if (!prior) {
    const previous = runner.workflow.journal.findLatestWithField('runUnit', scope, 'parentGate')
    if (!previous) return
    prior = runner.workflow.unitRound(previous, 'children', gate, state)
  }
  runner.workflow.journal.save({
    ...prior,
    parentGate: gate,
    ...(prior.status === 'running' ? { version: state.checksum } : {}),
  })
  const node = state.graph.state.plan.nodes.find((n) => n.id === scope)
  const terminal = node?.terminal && runtimeRules(state.graph.state).outcome(node.terminal)
  if (!['PASS', 'FAILED'].includes(terminal)) throw flowError('FLOW_TERMINAL_OUTCOME_REQUIRED')
  return unitFlow(runner, { target: scope, key: prior.key, terminal: terminal === 'PASS', signal })
}

export async function resultBoundary(runner, state, sourceAgent, signal, review) {
  const report = state.supervision.pending.report
  const scope = state.graph.state.plan.nodes.find((n) => n.id === report.taskId).parent ?? report.taskId
  const proposal = digest(report)
  const repairSuffix = state.supervision.pending.selectedCandidateRepairRunId
    ? ':' + state.supervision.pending.selectedCandidateRepairRunId
    : ''
  const key = 'result:' + report.attemptId + ':' + proposal + repairSuffix
  assertAuthority(runner, state.supervision.pending.authorityHash, sourceAgent, signal)
  const active = state.graph.state.active
  if (active && active.owner !== runner.graph.owner) {
    if (active.nodeId !== report.taskId || active.attemptId !== report.attemptId)
      throw flowError('FLOW_EVIDENCE_SCOPE')
    if (report.acceptance === 'UNVERIFIED_FLOW_PROPOSAL') {
      const receipt = state.flowReceipts?.find((r) => 'workflow:' + r.id === report.sessionId)
      if (receipt?.value?.attemptId !== active.attemptId || receipt.value.proposal !== proposal)
        throw flowError('FLOW_EVIDENCE_CHANGED')
    } else executionFacts(runner, report, signal, state)
    // The host holds the direct lease. Only the already submitted attempt is adopted.
    runner.graph.adoptCheckpoint({
      expectedRevision: state.revision,
      attemptId: active.attemptId,
      owner: active.owner
    })
  }
  let outcome = null
  try {
    const value = parseExecutionDisposition(report.text).value
    if (['PASS', 'FAILED'].includes(value?.outcome)) outcome = value.outcome
  } catch {}
  if (report.acceptance === 'UNVERIFIED_MODEL_REPORT') {
    const adjusted = await workerReturn(runner, report, signal)
    if (adjusted) return adjusted
  }
  const event = {
    kind: 'proposal',
    unitId: report.taskId,
    proposal,
    outcome,
    reworkStrategy: runner.config?.v3Dynamics?.reworkStrategy ?? 'in-place',
    request: outcome === 'PASS' ? 'Require_PASS' : outcome === 'FAILED' ? 'Require_Failed' : null
  }
  const priorFacts = report.acceptance !== 'UNVERIFIED_FLOW_PROPOSAL'
    ? (() => { try { return executionFacts(runner, report, signal, state) } catch { return null } })()
    : null
  const assurancePorts = report.acceptance !== 'UNVERIFIED_FLOW_PROPOSAL'
    ? createAssuranceLayerPorts({
        runner,
        state,
        scope,
        report,
        proposal,
        event,
        sourceAgent,
        signal,
        priorWorkReturns: Array.isArray(priorFacts?.precedingSegments) ? priorFacts.precedingSegments.length : 0,
      })
    : {}
  const flow = await runner.workflow.invoke(
    'betweenUnits',
    scope,
    key,
    event,
    {
      ...assurancePorts,
      reviewResult: async (requestId) => {
        if (report.acceptance !== 'UNVERIFIED_FLOW_PROPOSAL') return { hostResult: await review() }
        const messages = [
          {
            role: 'system',
            content:
              'FLOW_PROPOSAL_AUDIT_V1\nAudit the proposed binary outcome and source evidence. Return JSON with verdict ACCEPT or RETURN, a reason and an issues array. For ACCEPT use an empty array. For RETURN identify each issue with path (a JSON Pointer into this input, e.g. /report/text), item and reason.'
          },
          {
            role: 'user',
            content: JSON.stringify({
              scopeId: scope,
              taskId: report.taskId,
              report,
              contract: state.contexts.bindings.find((b) => b.taskId === report.taskId)
            })
          }
        ]
        const result = await directRevisionRole(runner, {
          role: 'result_check',
          runId: managedRoleRunId(runner, 'result_check', requestId, messages),
          sourceAgent,
          signal,
          validateOutput: true,
          messages,
          validateResult: (r) => {
            if (!['ACCEPT', 'RETURN'].includes(r?.verdict) || !r.reason?.trim())
              throw flowError('FLOW_AUDIT_INVALID')
            return r
          }
        })
        assertAuthority(runner, state.supervision.pending.authorityHash, sourceAgent, signal)
        if (result.verdict !== 'ACCEPT') {
          runner.workflow.control(
            'betweenUnits',
            scope,
            digest([requestId, 'return']),
            'returnProposal',
            { proposal, reason: reviewFeedback(result, 'result_check'), issues: result.issues },
            state.checksum,
            event,
            signal
          )
          return {
            hostResult: {
              status: 'WAITING_USER',
              paused: true,
              reason: 'WORKFLOW_PROPOSAL_RETURNED',
              proposal,
              feedback: result.reason,
              issues: result.issues
            }
          }
        }
        const commitArgs = { proposal, reason: result.reason }
        const preparedCommit = await prepareCommitResult(runner, state, {
          hook: 'betweenUnits',
          scope,
          event,
          args: commitArgs,
          signal
        })
        runner.workflow.control(
          'betweenUnits',
          scope,
          digest([requestId, 'settle']),
          'commit',
          commitArgs,
          state.checksum,
          event,
          signal,
          preparedCommit
        )
        return { value: null }
      },
      requireProgress: () => {
        const next = runner.graph.read()
        return (
          next.supervision.phase !== 'CHECK_RESULT' ||
          Boolean(next.supervision.feedback && next.checksum !== state.checksum)
        )
      }
    },
    signal
  )
  return flow.result
}
