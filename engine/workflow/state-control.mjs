// SPDX-License-Identifier: GPL-3.0-only
import { digest, legalNext, reworkClosure } from 'unitflow-core/graph'
import { scopeSignature, childrenOf, groupRouting, childUnitResult } from 'unitflow-core/hierarchy'
import { flowError } from 'unitflow-core/registry'
import { acceptanceEnabled } from '../acceptance-protocol.mjs'
import { dispositionSchema } from '../supervision-state.mjs'
import { parseExecutionDisposition } from '../evidence/report-evidence.mjs'
import { executionFacts, inspectResult, supervisionAuthority } from '../runtime/supervision-runtime.mjs'
import { hierarchyContext } from '../runtime/hierarchy-context.mjs'
import { validateGroup } from '../runtime/hierarchy-runtime.mjs'
import { visibleUnits } from './materials.mjs'
import { readProposal, proposalDocument } from './proposals.mjs'
import { managedTools } from './managed-evidence.mjs'

export function admitRoute(graph, scope, authority, runId) {
  let state = graph.read()
  if (
    state.supervision.routedUnit?.taskId === scope &&
    state.supervision.routedUnit.authorityHash === authority
  )
    return
  if (
    state.supervision.phase !== 'READY' ||
    state.graph.state.active ||
    !legalNext(state.graph.state).some((n) => n.id === scope)
  )
    throw flowError('FLOW_UNIT_NOT_READY')
  state = graph.updateSupervision(state, {
    phase: 'HIERARCHY',
    outcomes: state.supervision.outcomes,
    roleRunId: runId,
    hierarchy: { scopeId: scope, routeTaskId: scope, routeAuthority: authority, stage: 'UNIT_ROUTE' }
  })
  graph.updateSupervision(state, {
    phase: 'READY',
    outcomes: state.supervision.outcomes,
    routedUnit: { taskId: scope, revision: state.revision, runId, authorityHash: authority }
  })
}

// A release predating deterministic attempt IDs may have prepared a private
// envelope before its graph transaction failed. Its full contents are compared
// again by proposalDocument before the retry can commit.
export function preparedAttempt(runner, id, unitId, state) {
  if (state?.supervision.phase !== 'READY' || state.graph.state.active) return
  const old = readProposal(runner, id)
  if (!old) return
  const attempt = old.attemptId
  if (
    old.unitId !== unitId ||
    typeof attempt !== 'string' ||
    !/^attempt_(?:[0-9a-f]{32}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$/.test(attempt) ||
    state.graph.events.some((e) => e.data?.attemptId === attempt)
  )
    throw flowError('FLOW_REPLAY_DIVERGED')
  return attempt
}

function currentAuthority(runner) {
  return supervisionAuthority(runner, runner.current?.sourceAgent ?? runner.controller)
}

/**
 * Pre-compute the potentially async inspectResult() verification before entering
 * the synchronous CAS / journal transaction for a 'commit' command.
 */
export async function prepareCommitResult(runner, state, { hook, scope, event, args, signal }) {
  const s = state?.supervision
  const report = s?.pending?.report
  if (
    !s ||
    state.graph.state.plan.hierarchy?.version !== 2 ||
    hook !== 'betweenUnits' ||
    s.phase !== 'CHECK_RESULT' ||
    !report ||
    event.proposal !== digest(report) ||
    args?.proposal !== event.proposal ||
    typeof args?.reason !== 'string' ||
    !args.reason.trim()
  )
    return undefined
  if (!visibleUnits(state, scope, true).includes(report.taskId)) return undefined
  if (state.flowReceipts?.some((r) => r.value?.returned === event.proposal)) return undefined
  const evidencePort = runner.host.storage.evidence
  let inspected
  if (report.acceptance === 'UNVERIFIED_FLOW_PROPOSAL') {
    const source = report.evidence[0]
    evidencePort.verify('ledger', source, signal, runner.graph?.artifactOptions)
    const original = JSON.parse(evidencePort.readText('ledger', source.ref))
    const parsed = dispositionSchema.parse(JSON.parse(report.text))
    if (
      digest(original.result) !== digest(parsed) ||
      original.unitId !== report.taskId ||
      original.attemptId !== report.attemptId
    )
      throw flowError('FLOW_EVIDENCE_CHANGED')
    const facts = original.original
      ? executionFacts(runner, original.original, signal, state)
      : { trace: source, tools: [], localContext: { inheritedReports: [], contexts: [] } }
    facts.tools.push(...managedTools(runner, original.invocation?.invocation, report.taskId))
    inspected = await inspectResult(runner, state, facts, signal, { synthetic: true })
  } else {
    inspected = await inspectResult(runner, state, executionFacts(runner, report, signal, state), signal)
  }
  return {
    revision: state.revision,
    proposalHash: digest(report),
    submission: inspected.submission
  }
}

export function applyControl(graph, runner, { hook, scope, id, name, args, event, signal, preparedCommit }) {
  let state = graph.read()
  let s = state.supervision
  let active = state.graph.state.active
  const nodes = state.graph.state.plan.nodes
  const evidencePort = runner.host.storage.evidence
  if (!s || state.graph.state.plan.hierarchy?.version !== 2 || !nodes.some((n) => n.id === scope))
    throw flowError('FLOW_SCOPE_UNKNOWN')
  const find = (scopeId = scope) => {
    if (!visibleUnits(state, scope, hook !== 'runUnit').includes(scopeId))
      throw flowError('FLOW_SCOPE_DENIED')
    return scopeId
  }
  if (name === 'admit') {
    if (hook !== 'runUnit' || !args.authority) throw flowError('FLOW_UNIT_NOT_READY')
    admitRoute(graph, scope, args.authority, 'flow_route_' + id.slice(0, 32))
    return { admitted: scope }
  }
  if (name === 'plan') {
    if (
      hook !== 'runUnit' ||
      active ||
      s.phase !== 'READY' ||
      !legalNext(state.graph.state).some((n) => n.id === scope)
    )
      throw flowError('FLOW_UNIT_NOT_READY')
    graph.updateSupervision(state, {
      phase: 'HIERARCHY',
      outcomes: s.outcomes,
      hierarchy: {
        stage: 'UPDATE',
        scopeId: scope,
        routeTaskId: scope,
        routeRunId: 'flow_plan_' + id,
        workflowPlanId: id,
        routeAuthority: currentAuthority(runner)
      }
    })
    return { scope, action: 'PLAN' }
  }
  if (name === 'propose') {
    if (typeof args.pass !== 'boolean') throw flowError('FLOW_BINARY_OUTCOME_REQUIRED')
    const taskId = find(args.unitId)
    if (!active && s.phase === 'READY') {
      const choices = legalNext(state.graph.state)
      const choice = choices.findIndex((node) => node.id === taskId)
      if (choice < 0) throw flowError('FLOW_UNIT_NOT_READY')
      admitRoute(
        graph,
        taskId,
        currentAuthority(runner),
        'flow_route_' + id.slice(0, 32)
      )
      state = graph.begin({ expectedRevision: state.revision, choice })
      s = state.supervision
      active = state.graph.state.active
    }
    const replace =
      s.phase === 'CHECK_RESULT' &&
      s.pending &&
      ((hook === 'runUnit' && args.original && digest(args.original) === digest(s.pending.report)) ||
        (s.feedback && state.flowReceipts?.some((r) => r.value?.returned === digest(s.pending.report))))
    if (active?.nodeId !== taskId || (s.phase !== 'READY' && !replace))
      throw flowError('FLOW_PROPOSAL_NOT_ADMISSIBLE')
    let original = args.original
    if (
      original &&
      (hook !== 'runUnit' || original.taskId !== taskId || original.attemptId !== active.attemptId)
    )
      throw flowError('FLOW_ORIGINAL_REPORT_MISMATCH')
    let invocation = hook === 'runUnit' ? event.invocation : undefined
    let inherited
    if (replace && !original) {
      const prior = s.pending.report
      if (prior.acceptance === 'UNVERIFIED_FLOW_PROPOSAL') {
        const ref = prior.evidence[0]
        evidencePort.verify('ledger', ref, signal, graph.artifactOptions)
        const previous = JSON.parse(evidencePort.readText('ledger', ref.ref))
        if (
          previous.attemptId !== active.attemptId ||
          previous.unitId !== taskId ||
          digest(previous.result) !== digest(JSON.parse(prior.text))
        )
          throw flowError('FLOW_EVIDENCE_SCOPE')
        invocation = previous.invocation?.invocation
        original = previous.original
        inherited = previous.result
      } else original = prior
    }
    if (original) {
      executionFacts(runner, original, signal, state)
      // A correction may replace an invalid worker declaration in full.
      try {
        inherited ??= parseExecutionDisposition(original.text).value
      } catch {}
    }
    const result = dispositionSchema.parse({
      ...inherited,
      ...args.report,
      summary:
        args.summary ??
        args.report?.summary ??
        inherited?.summary ??
        (args.pass ? 'Workflow requested PASS.' : 'Workflow requested FAILED.'),
      outcome: args.pass ? 'PASS' : 'FAILED'
    })
    if (invocation) {
      const row = runner.workflow.journal.get(invocation)
      if (
        row?.hook !== 'runUnit' ||
        row.status !== 'done' ||
        row.scope !== taskId ||
        state.flowReceipts?.some(
          (r) => r.value?.invocation === invocation && r.value.attemptId !== active.attemptId
        )
      )
        throw flowError('FLOW_EVIDENCE_SCOPE')
    }
    const ref = proposalDocument(runner, id, {
      invocation: { ...event, ...(invocation ? { invocation } : {}) },
      unitId: taskId,
      attemptId: active.attemptId,
      result,
      ...(original ? { original } : {})
    })
    const report = {
      taskId,
      attemptId: active.attemptId,
      contextVersion: state.contexts.version,
      sessionId: 'workflow:' + id,
      text: JSON.stringify(result),
      acceptance: 'UNVERIFIED_FLOW_PROPOSAL',
      evidence: [ref]
    }
    graph.updateSupervision(state, {
      phase: 'CHECK_RESULT',
      outcomes: s.outcomes,
      pending: {
        report,
        authorityHash: currentAuthority(runner)
      }
    })
    return {
      proposal: digest(report),
      ...(invocation ? { invocation } : {}),
      outcome: result.outcome,
      request: args.pass ? 'Require_PASS' : 'Require_Failed',
      attemptId: active.attemptId
    }
  }
  if (name === 'updateFact') {
    find(args.scopeId)
    if (hook !== 'onUserInput' || !event.message?.id) throw flowError('USER_FACT_ORIGINAL_REQUIRED')
    graph.applyUserFact(args, event.message, event.guidanceId)
    return { scopeId: args.scopeId, factId: args.id }
  }
  if (name === 'requestChange' || name === 'requestRebaseline') {
    const scopeId = find(args.scopeId)
    if (
      active ||
      !['READY', 'HIERARCHY'].includes(s.phase) ||
      typeof args.reason !== 'string' ||
      !args.reason.trim()
    )
      throw flowError('FLOW_CHANGE_NOT_ADMISSIBLE')
    graph.updateSupervision(state, {
      phase: 'HIERARCHY',
      outcomes: s.outcomes,
      hierarchy: {
        scopeId,
        stage: name === 'requestChange' ? 'UPDATE' : 'BASELINE_WRITE',
        feedback: args.reason
      }
    })
    return { scopeId, requested: name }
  }
  if (name === 'reopen') {
    if (
      !Array.isArray(args.unitIds) ||
      !args.unitIds.length ||
      !Array.isArray(args.evidence) ||
      !args.evidence.length
    )
      throw flowError('FLOW_REOPEN_EVIDENCE_REQUIRED')
    for (const unitId of reworkClosure(state.graph.state, args.unitIds)) find(unitId)
    const next = graph.reopenReports({
      expectedRevision: state.revision,
      baseChecksum: state.checksum,
      nodeIds: args.unitIds,
      decisionId: 'flow_' + id,
      evidence: args.evidence
    })
    return { revision: next.revision }
  }
  if (name === 'commitGate') {
    const gate = state.graph.state.hierarchy.pending
    if (
      hook !== 'betweenUnits' ||
      s.phase !== 'HIERARCHY' ||
      s.hierarchy?.stage !== 'GATE' ||
      !gate ||
      gate.scopeId !== scope ||
      gate.kind !== event.gate ||
      typeof args.reason !== 'string' ||
      !args.reason.trim()
    )
      throw flowError('FLOW_GATE_STALE')
    let report
    if (gate.kind === 'GROUP_REVIEW') {
      const { input, catalog } = hierarchyContext(runner, state, scope, { signal })
      const audit = validateGroup(args.decision ?? args.report?.audit, state, scope, catalog)
      if (!['PASS', 'FAILED'].includes(audit.action)) throw flowError('FLOW_BINARY_OUTCOME_REQUIRED')
      const routing = groupRouting(state.graph.state)
      const children = childrenOf(state.graph.state.plan, scope)
      report = {
        outcome: audit.action,
        summary: audit.summary,
        audit,
        children: children.map((node) => ({
          id: node.id,
          sha256: digest(childUnitResult(state.graph.state, node, routing))
        }))
      }
      if (acceptanceEnabled(state)) {
        report.verification = input.publicEvidence.flatMap((r) => r.verification)
        report.deliveries =
          input.publicEvidence.find((r) => r.taskId === nodes.find((n) => n.id === scope).terminal)
            ?.deliveries ?? []
      }
    }
    state = graph.updateSupervision(state, { ...s, roleRunId: 'flow_' + id })
    const next = graph.reviewHierarchy({
      state,
      scopeId: scope,
      inputHash: scopeSignature(state.graph.state, scope),
      runId: 'flow_' + id,
      kind: gate.kind,
      report
    })
    return { revision: next.revision }
  }
  if (name === 'returnProposal') {
    const report = s.pending?.report
    if (
      hook !== 'betweenUnits' ||
      s.phase !== 'CHECK_RESULT' ||
      !report ||
      event.proposal !== digest(report) ||
      args.proposal !== event.proposal ||
      typeof args.reason !== 'string' ||
      !args.reason.trim()
    )
      throw flowError('FLOW_PROPOSAL_STALE')
    find(report.taskId)
    if (state.flowReceipts?.some((r) => r.value?.returned === event.proposal))
      throw flowError('FLOW_PROPOSAL_ALREADY_RETURNED')
    if (
      args.issues !== undefined &&
      (!Array.isArray(args.issues) ||
        args.issues.some(
          (i) =>
            !i ||
            typeof i.path !== 'string' ||
            (i.path !== '' && !i.path.startsWith('/')) ||
            typeof i.reason !== 'string' ||
            !i.reason.trim()
        ))
    )
      throw flowError('FLOW_RETURN_ISSUES_INVALID')
    graph.updateSupervision(state, { ...s, feedback: args.reason })
    return { returned: event.proposal, reason: args.reason, issues: args.issues ?? [] }
  }
  if (name === 'nominate' || name === 'commit') {
    const report = s.pending?.report
    if (
      hook !== 'betweenUnits' ||
      s.phase !== 'CHECK_RESULT' ||
      !report ||
      event.proposal !== digest(report) ||
      args.proposal !== event.proposal ||
      typeof args.reason !== 'string' ||
      !args.reason.trim()
    )
      throw flowError('FLOW_PROPOSAL_STALE')
    find(report.taskId)
    if (state.flowReceipts?.some((r) => r.value?.returned === event.proposal))
      throw flowError('FLOW_PROPOSAL_ALREADY_RETURNED')
    if (name === 'nominate') {
      graph.updateSupervision(state, { ...s, roleRunId: args.runId })
      return { runId: args.runId }
    }
    const proposalHash = digest(report)
    const prechecked =
      preparedCommit &&
      preparedCommit.revision === state.revision &&
      preparedCommit.proposalHash === proposalHash
        ? preparedCommit.submission
        : null
    let result
    if (report.acceptance === 'UNVERIFIED_FLOW_PROPOSAL') {
      const source = report.evidence[0]
      evidencePort.verify('ledger', source, signal, graph.artifactOptions)
      const original = JSON.parse(evidencePort.readText('ledger', source.ref))
      result = dispositionSchema.parse(JSON.parse(report.text))
      if (
        digest(original.result) !== digest(result) ||
        original.unitId !== report.taskId ||
        original.attemptId !== report.attemptId
      )
        throw flowError('FLOW_EVIDENCE_CHANGED')
      if (prechecked) {
        result = prechecked
      } else {
        const facts = original.original
          ? executionFacts(runner, original.original, signal, state)
          : { trace: source, tools: [], localContext: { inheritedReports: [], contexts: [] } }
        facts.tools.push(...managedTools(runner, original.invocation?.invocation, report.taskId))
        const inspected = inspectResult(runner, state, facts, signal, { synthetic: true })
        if (inspected && typeof inspected.then === 'function') throw flowError('FLOW_COMMIT_PREPARATION_REQUIRED')
        result = inspected.submission
      }
      const completion = state.contexts.bindings.find((b) => b.taskId === report.taskId).completion
      if (
        result.outcome === 'PASS' &&
        ((completion.kind === 'artifact' &&
          !result.artifacts.some((ref) => evidencePort.same('workspace', ref.ref, completion.path))) ||
          (acceptanceEnabled(state) && !result.executionReport?.verification?.length))
      )
        throw flowError('FLOW_EXECUTION_EVIDENCE_REQUIRED')
    } else if (prechecked) {
      result = prechecked
    } else {
      const inspected = inspectResult(runner, state, executionFacts(runner, report, signal, state), signal)
      if (inspected && typeof inspected.then === 'function') throw flowError('FLOW_COMMIT_PREPARATION_REQUIRED')
      result = inspected.submission
    }
    const check = {
      runId: s.roleRunId,
      requestHash: digest(event),
      resultHash: digest(args),
      submissionHash: proposalHash
    }
    const next = graph.finishSupervised({ state, result, check })
    return { revision: next.revision, outcome: result.outcome }
  }
  throw flowError('FLOW_COMMAND_UNKNOWN', name)
}
