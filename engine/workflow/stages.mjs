// SPDX-License-Identifier: GPL-3.0-only
import { digest } from 'unitflow-core/graph'
import { flowError, stages } from 'unitflow-core/registry'
import { layerRuleTools, ruleTools } from '../rules/rule-editor.mjs'
import { blockageTools } from '../runtime/blockage-evidence.mjs'
import { directRevisionRole, managedRoleRunId } from '../runtime/revision-runtime.mjs'
import { flowSignal } from './runtime.mjs'

const prefix = 'flow_stage_'

export function stageRecord(runner, runId) {
  const row = runner.workflow?.journal.get(runId.slice(prefix.length))
  if (
    row?.event.kind !== 'stage' ||
    !row.decision ||
    row.status !== 'done' ||
    digest([runner.workflowId, 'betweenUnits', row.scope, row.key]) !== row.id ||
    digest([row.id, row.event, row.decision, row.binding]) !== row.decisionHash
  )
    throw flowError('FLOW_STAGE_RECEIPT_INVALID')
  const { value, actor } = row.decision
  return {
    runId,
    phase: 'COMPLETE',
    role: actor.role ?? null,
    duty: row.event.role,
    stage: row.event.stage,
    authority: 'workflow-stage',
    actor,
    binding: row.binding,
    resultHash: digest(value),
    submittedReport: value,
    payload: {
      messages: [
        { role: 'system', content: row.event.stage },
        { role: 'user', content: JSON.stringify(row.event.input) }
      ]
    }
  }
}

export async function stageDecision(
  runner,
  state,
  stage,
  role,
  instruction,
  input,
  validate,
  signal,
  catalog
) {
  const rt = runner.workflow
  if (!rt || state.graph.state.plan.hierarchy?.version !== 2 || !stages.includes(stage)) return
  const root = state.graph.state.plan.nodes.find((n) => n.parent === null).id
  const scope =
    stage === 'FINAL_REPORT'
      ? root
      : (state.supervision.hierarchy?.scopeId ?? state.supervision.pending?.report.taskId ?? root)
  const ticket = state.supervision.roleRunId
  if (ticket?.startsWith(prefix)) {
    const record = stageRecord(runner, ticket)
    if (record.stage === stage && record.duty === role) {
      const receipt = state.flowReceipts?.find((r) => r.value?.stageRunId === ticket)
      if (
        !receipt ||
        record.binding?.stage !== stage ||
        rt.journal.get(ticket.slice(prefix.length))?.scope !== scope
      )
        throw flowError('FLOW_STAGE_INPUT_CHANGED')
      return { state, runId: ticket, record, value: validate(record.submittedReport, state) }
    }
  }
  const controlScope = state.supervision.hierarchy
  const boundary = digest([
    stage,
    state.revision,
    scope,
    state.supervision.phase,
    controlScope?.workflowEventId ?? null,
    controlScope?.triggerRunId ?? null,
    controlScope?.feedback ?? null,
    controlScope?.candidate ?? null,
    state.supervision.pending?.report ?? null
  ])
  const found = rt.journal.findLatestActiveStage(scope, stage)
  let active = found && rt.live(found, state)
  if (
    active &&
    active.status !== 'superseded' &&
    active.event.boundary &&
    active.event.boundary !== boundary
  ) {
    rt.journal.save({ ...active, status: 'superseded' })
    rt.journal.event(active.id, 'superseded', scope, { stage, boundary })
    active = null
  }
  if (active?.status === 'superseded') active = null
  const key = active?.key ?? 'stage:' + digest([stage, scope, state.checksum])
  const id = digest([runner.workflowId, 'betweenUnits', scope, key])
  const existing = rt.journal.get(id)
  if (
    !existing &&
    (ticket?.slice(0, -37) === 'revision_' + role ||
      !(await rt.registry.hasStage(stage, { workflowId: runner.workflowId, scopeId: scope }, signal)))
  )
    return
  const event = existing?.event ?? { kind: 'stage', stage, role, scopeId: scope, input, boundary }
  // A waiting call owns its original inputs. New graph mutations are still checked by
  // the stage validator and the CAS when its decision is submitted.
  input = event.input
  const control = state.supervision
  const draftState =
    stage === 'UPDATE'
      ? {
          ...state,
          supervision: { ...control, hierarchy: { ...control.hierarchy, ruleDraftRunId: prefix + id } }
        }
      : state
  const editor = stage === 'UPDATE' ? layerRuleTools(runner, draftState, scope) : null
  const decide = (raw, actor) => {
    const row = rt.journal.get(id)
    if (row.decision) {
      if (row.decision.actor.request !== actor.request || digest(row.decision.actor) !== digest(actor))
        throw flowError('FLOW_STAGE_ALREADY_SUBMITTED')
      if (digest(validate(raw, draftState)) !== digest(row.decision.value))
        throw flowError('FLOW_REPLAY_DIVERGED')
      return { value: row.decision.value }
    }
    const decision = { value: validate(raw, draftState), actor }
    rt.journal.save({ ...row, decision, decisionHash: digest([id, row.event, decision, row.binding]) })
    return { value: decision.value }
  }
  const result = await rt.invoke(
    'betweenUnits',
    scope,
    key,
    event,
    {
      ...(editor
        ? {
            editRules: (name, args, request) => {
              if (!Object.hasOwn(ruleTools, name)) throw flowError('FLOW_RULE_TOOL_UNKNOWN', name)
              const value = editor.execute(
                { id: request, function: { name, arguments: JSON.stringify(args) } },
                request
              )
              return { value }
            }
          }
        : {}),
      submitStage: (value, request) => decide(value, { kind: 'script', request }),
      runStage: async (...args) => {
        const request = args.pop()
        const selected = args[0] ?? role
        const messages = [
          { role: 'system', content: instruction },
          { role: 'user', content: JSON.stringify(input) }
        ]
        const runId = managedRoleRunId(runner, selected, request, messages)
        const row = rt.journal.get(id)
        if (!Object.hasOwn(rt.journal.profile(row.profile), selected))
          throw flowError('ROLE_NOT_BOUND', selected)
        const records = catalog && blockageTools(catalog, 'revisions/' + runId, signal, runner)
        const tools = [...(records?.tools ?? []), ...(editor?.tools ?? [])]
        const value = await directRevisionRole(runner, {
          role: selected,
          sourceAgent: runner.current?.sourceAgent ?? runner.controller,
          runId,
          signal,
          ...(tools.length
            ? {
                readOnlyTools: {
                  tools,
                  execute: (call, _config, ordinal) =>
                    editor && Object.hasOwn(ruleTools, call.function.name)
                      ? editor.execute(call, [request, ordinal])
                      : records.execute(call)
                }
              }
            : {}),
          messages,
          validateOutput: true,
          validateResult: (v) => validate(v, draftState)
        })
        return decide(value, { kind: 'role', role: selected, runId, request })
      },
      requireProgress: () => Boolean(rt.journal.get(id).decision)
    },
    signal,
    { nativeStage: true }
  )
  if (result.nativeStage) return
  if (result.pending) throw flowSignal(result.pending, result.result)
  const runId = prefix + id
  const record = stageRecord(runner, runId)
  const verified = validate(record.submittedReport, draftState)
  if (digest(verified) !== record.resultHash) throw flowError('FLOW_STAGE_RECEIPT_INVALID')
  signal.throwIfAborted()
  runner.graph.flowCommand(
    digest([id, 'stage-ticket']),
    digest([id, record.resultHash]),
    state.checksum,
    (local) => {
      local.updateSupervision(state, { ...draftState.supervision, roleRunId: runId })
      return { stageRunId: runId }
    }
  )
  return { state: runner.graph.read(), value: record.submittedReport, runId, record }
}
