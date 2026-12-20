// SPDX-License-Identifier: GPL-3.0-only
import { scopedCurrentFacts } from '../acceptance-protocol.mjs'
import { attemptEvidence } from '../runtime/blockage-evidence.mjs'
import { readRoleRecord, roleRecordValue, listRoleRecordIds } from '../runtime/revision-runtime.mjs'

export function visibleUnits(state, scope, children) {
  const nodes = state?.graph.state.plan.nodes ?? []
  const visible = new Set([scope])
  if (children) {
    const byParent = new Map()
    for (const node of nodes) {
      if (!byParent.has(node.parent)) byParent.set(node.parent, [])
      byParent.get(node.parent).push(node.id)
    }
    for (const id of visible) for (const child of byParent.get(id) ?? []) visible.add(child)
  }
  return [...visible]
}

export function indexState(journal, state, scopes) {
  if (!state) return
  const ids = new Set(scopes.filter((scope) => journal.getIndexVersion(scope) !== state.checksum))
  if (!ids.size) return
  const nodes = new Map(state.graph.state.plan.nodes.map((n) => [n.id, n]))
  for (const binding of state.contexts.bindings)
    if (ids.has(binding.taskId)) {
      const id = binding.taskId
      journal.put(id, 'contract', id, {
        unit: nodes.get(id),
        instruction: binding.instruction,
        baseline: binding.baseline ?? null,
        completion: binding.completion ?? null
      })
      for (const fact of scopedCurrentFacts(state, [id])) journal.put(id, 'shared', fact.id, fact)
    }
  for (const receipt of state.flowReceipts ?? []) {
    const runId = receipt.value?.stageRunId
    if (!runId) continue
    const row = journal.get(runId.slice('flow_stage_'.length))
    if (!row || !ids.has(row.scope)) continue
    const record = readRoleRecord(journal.runner, runId)
    const reportId = journal.put(row.scope, 'report', runId, {
      kind: 'stageDecision',
      runId,
      stage: record.stage,
      actor: record.actor,
      duty: record.duty,
      decision: record.submittedReport
    })
    journal.put(row.scope, 'event', runId, {
      kind: 'stageDecision',
      runId,
      stage: record.stage,
      actor: record.actor,
      reportId
    })
  }
  for (const report of [...state.reports, ...(state.reportArchive ?? [])])
    if (ids.has(report.taskId)) journal.put(report.taskId, 'report', report.attemptId, report)
  for (const entry of state.supervision?.outcomes ?? [])
    if (ids.has(entry.taskId)) journal.put(entry.taskId, 'report', entry.attemptId, entry.result)
  for (const scope of ids) journal.setIndexVersion(scope, state.checksum)
}

function exchanges(journal, scope, key, messages) {
  for (const [i, message] of (messages ?? []).entries()) {
    if (message.reasoning_content) journal.put(scope, 'reasoning', [key, i], message.reasoning_content)
    if (message.tool_calls?.length) journal.put(scope, 'tool', [key, i, 'request'], message.tool_calls)
    if (message.role === 'tool')
      journal.put(scope, 'tool', [key, message.tool_call_id ?? i, 'result'], message.content)
  }
}

export function indexRole(runner, role, runId, input, result, invocation) {
  const flow = runner.workflow
  const state = runner.graph?.read?.()
  if (!state && flow && invocation && flow.journal.get(invocation)?.hook === 'enterRoot') {
    const db = flow.journal
    db.tx(() => indexRoleRecord(db, 'session', readRoleRecord(runner, runId), role, runId, result))
    return
  }
  if (!flow || state?.graph.state.plan.hierarchy?.version !== 2) return
  const scope =
    input.unit?.id ??
    input.task?.id ??
    input.taskId ??
    input.scopeId ??
    state.graph.state.active?.nodeId ??
    state.supervision.hierarchy?.scopeId ??
    state.graph.state.plan.nodes.find((n) => n.parent === null).id
  if (!state.graph.state.plan.nodes.some((n) => n.id === scope)) return
  const record = readRoleRecord(runner, runId)
  flow.journal.tx(() => {
    indexRoleRecord(flow.journal, scope, record, role, runId, result)
  })
}

function indexRoleRecord(db, scope, record, role, runId, result) {
  db.put(scope, 'role', runId, { role, runId, result })
  for (const call of record?.calls ?? []) {
    exchanges(
      db,
      scope,
      runId,
      call.payload?.messages?.filter((m) => m.role === 'tool')
    )
    exchanges(db, scope, [runId, call.sequence], [call.response?.message ?? {}])
  }
  if (record?.phase === 'COMPLETE') db.markSource(runId, scope)
}

export function indexHistory(journal, state, scopes) {
  if (!state) return
  const runner = journal.runner
  const wanted = new Set(scopes)
  const seen = (id) => journal.hasSource(id)
  for (const outcome of state.supervision?.outcomes ?? []) {
    const scope = outcome.taskId
    const ref = outcome.evidence[0]
    if (!wanted.has(scope) || !ref || seen(ref.sha256)) continue
    const refs = [ref]
    const visited = new Set()
    for (const item of refs) {
      if (visited.has(item.sha256)) throw Error('BLOCKAGE_TRACE_CHAIN_CYCLE')
      visited.add(item.sha256)
      if (seen(item.sha256)) continue
      const evidence = attemptEvidence(runner, outcome, item)
      if (evidence.worker) workerExchanges(journal, scope, outcome.attemptId, evidence.value)
      if (evidence.previous) {
        if (evidence.previous.taskId !== scope || evidence.previous.attemptId !== outcome.attemptId)
          throw Error('BLOCKAGE_TRACE_SCOPE_MISMATCH')
        refs.push(...evidence.previous.evidence)
      }
      journal.markSource(item.sha256, scope)
    }
  }
  const revisions = listRoleRecordIds(runner)
  const nodes = state.graph.state.plan.nodes
  const attempts = new Map((state.supervision?.outcomes ?? []).map((r) => [r.attemptId, r.taskId]))
  const root = nodes.find((n) => n.parent === null)?.id
  for (const id of revisions) {
    if (!/^revision_[a-zA-Z][a-zA-Z0-9_.-]*_[a-f0-9-]{36}$/.test(id) || seen(id)) continue
    const r = readRoleRecord(runner, id)
    if (r?.phase !== 'COMPLETE') continue
    let input
    try {
      input = JSON.parse(r.payload.messages[1].content)
    } catch {
      continue
    }
    const scope =
      input.unit?.id ??
      input.task?.id ??
      input.taskId ??
      input.scopeId ??
      attempts.get(input.attemptId) ??
      nodes.find((n) => n.key === input.task?.key)?.id ??
      (id === state.supervision?.finalReport?.runId ? root : null)
    if (wanted.has(scope)) indexRoleRecord(journal, scope, r, r.role, id, roleRecordValue(r))
  }
}

export function indexWorker(runner, report, trace, journal) {
  if (!runner.workflow || runner.graph.read()?.graph.state.plan.hierarchy?.version !== 2) return
  const db = runner.workflow.journal
  const scope = report.taskId
  db.tx(() => {
    db.put(scope, 'report', report.attemptId, report)
    workerExchanges(db, scope, report.attemptId, trace)
    const source = report.evidence[0]
    if (source) db.markSource(source.sha256, scope)
    for (const id of journal?.archives?.keys() ?? [])
      exchanges(db, scope, [report.attemptId, id], journal.loadArchive(id).messages)
  })
}

function workerExchanges(db, scope, attemptId, trace) {
  for (const [i, request] of (trace?.requests ?? []).entries()) {
    exchanges(db, scope, [attemptId, i], request.payload?.messages)
    exchanges(db, scope, [attemptId, i, 'answer'], [request.response?.message ?? {}])
  }
  for (const [i, event] of (trace?.events ?? []).entries()) {
    if (event.type === 'assistant/response') exchanges(db, scope, [attemptId, i], [event.data?.message ?? {}])
    if (event.type?.startsWith('tool/')) db.put(scope, 'tool', [attemptId, i], event.data)
    if (event.type === 'message/added')
      for (const part of event.data?.message?.content ?? []) {
        if (part.type === 'thinking' && part.thinking)
          db.put(scope, 'reasoning', [attemptId, i], part.thinking)
      }
  }
}
