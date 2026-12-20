// SPDX-License-Identifier: GPL-3.0-only
import { digest } from 'unitflow-core/graph'
import { flowError } from 'unitflow-core/registry'
import { planningAcceptanceVersion, checkPlanningAcceptance } from '../acceptance-protocol.mjs'
import { proposalSchema } from '../core.mjs'
import { blueprintAuditMessages, blueprintDecision } from '../rules/rule-audit.mjs'
import { draftsFor } from '../rules/rule-editor.mjs'
import { runPreplanning, recoverPlannerReceipt, extractUserTaskContract } from '../runtime/preplanning-core.mjs'
import { directRevisionRole, managedRoleRunId } from '../runtime/revision-runtime.mjs'
import { flowSignal } from './runtime.mjs'

const hook = 'enterRoot'
const scope = 'session'
const key = 'initial-contract'

export const rootEntryId = (runner) => digest([runner.workflowId, hook, scope, key])

function sessionIdOf(agentOrSessionId) {
  if (typeof agentOrSessionId === 'string') return agentOrSessionId
  return agentOrSessionId?.session?.id ?? agentOrSessionId?.id ?? null
}

function entryEvent(runner, agent, lifecycle) {
  const db = runner.workflow.journal
  const sessionId = sessionIdOf(agent)
  const commandId = runner.interaction?.record?.(agent)?.evidence?.commandId ?? lifecycle?.commandId
  const rawHistory = runner.host.session.history(sessionId, commandId)
  const records = Array.isArray(rawHistory) ? rawHistory : (rawHistory?.records ?? [])
  const throughSeq = Array.isArray(rawHistory)
    ? (records.at(-1)?.seq ?? 0)
    : (rawHistory?.throughSeq ?? records.at(-1)?.seq ?? 0)
  const taskContract = extractUserTaskContract(runner, sessionId, commandId)
  return db.tx(() => {
    const contractId = db.put(scope, 'contract', 'user-task', runner.config.revision.policy)
    const taskContractId = taskContract
      ? db.put(scope, 'contract', 'user-task-original', taskContract)
      : null
    for (const row of records) {
      const kind = row.kind?.startsWith('tool_') ? 'tool' : row.kind === 'user' ? 'contract' : 'event'
      db.put(scope, kind, ['pre-activation', row.seq], { source: 'pre-activation-discussion-v1', ...row })
    }
    return {
      kind: 'rootEntry',
      input: {
        contractId,
        ...(taskContractId ? { taskContractId } : {}),
        historyThrough: throughSeq,
        afterPlanning: lifecycle.afterPlanning,
        acceptanceVersion: planningAcceptanceVersion(runner.config, lifecycle)
      }
    }
  })
}

function rootDraft(runner, input, acceptanceVersion) {
  if (
    input?.taskGraph?.hierarchy?.version !== 2 ||
    input.taskGraph.nodes?.length !== 1 ||
    !['leaf', 'unit'].includes(input.taskGraph.nodes[0]?.kind)
  )
    throw flowError(
      'UNIT_ROOT_SEED_REQUIRED',
      'Root entry requires taskGraph.hierarchy.version=2 with exactly one direct leaf/unit node (omit parent and terminal).'
    )
  const raw = proposalSchema.parse({
    ...input,
    taskGraph: { ruleVersion: 1, ...input.taskGraph }
  })
  if (raw.taskGraph.nodes.length !== 1 || raw.taskGraph.nodes[0]?.kind !== 'leaf')
    throw flowError(
      'UNIT_ROOT_SEED_REQUIRED',
      'Root entry requires one unexpanded root node (kind: "leaf" or kind: "unit" without terminal or mode: "planned").'
    )
  checkPlanningAcceptance(acceptanceVersion, raw)
  const proposal = proposalSchema.parse(draftsFor(runner).bind(raw))
  runner.checkSubmissionPolicy(proposal)
  runner.graph.validateDraftContexts(proposal)
  return proposal
}

// Called inside the graph's revision-zero compare-and-swap.
export function rootApproval(runner, id, proposal) {
  const row = runner.workflow.journal.get(id)
  const review = row?.rootReview
  if (
    id !== rootEntryId(runner) ||
    row?.status !== 'done' ||
    review?.verdict !== 'APPROVE' ||
    row.reviewHash !== digest([id, row.binding, review]) ||
    review.proposalHash !== digest(proposal)
  )
    throw flowError('FLOW_ROOT_APPROVAL_MISMATCH')
  const { verdict, reason, runId, proposalHash } = review
  return { verdict, reason, runId, proposalHash }
}

export async function runRootEntry(options) {
  const { runner, agent, orchestrator, signal } = options
  const rt = runner.workflow
  const db = rt.journal
  const id = rootEntryId(runner)
  const sessionId = sessionIdOf(agent)
  const lifecycle = orchestrator.record(agent)
  if (lifecycle.rootEntryId && lifecycle.rootEntryId !== id) throw flowError('FLOW_ROOT_ENTRY_MISMATCH')
  if (!lifecycle.rootEntryId) await orchestrator.save(agent, { rootEntryId: id })
  const prior = db.get(id)
  const event = prior?.event ?? entryEvent(runner, agent, lifecycle)
  const prepare = (input) => rootDraft(runner, input, event.input.acceptanceVersion)
  const recordReview = (proposal, raw, actor, request, runId) => {
    const parsed = blueprintDecision.safeParse(raw)
    if (!parsed.success)
      throw flowError('FLOW_ROOT_REVIEW_INVALID', 'Expected APPROVE or REJECT and a nonempty reason')
    const decision = parsed.data
    signal.throwIfAborted()
    runner.workflowControl?.beforeRequest?.()
    return db.tx(() => {
      const row = db.get(id)
      if (row.generation !== rt.generation(scope)) throw flowError('FLOW_OWNER_STALE')
      const proposalHash = digest(proposal)
      const material = db.put(scope, 'contract', 'root-candidate', proposal)
      const review = { ...decision, proposalHash, material, actor, request, runId }
      db.save({ ...row, rootReview: review, reviewHash: digest([id, row.binding, review]) })
      db.event(request, 'root-review', scope, { invocation: id, ...review })
      return { value: decision }
    })
  }
  if (!runner.graph.read()) {
    const flow = await rt.invoke(
      hook,
      scope,
      key,
      event,
      {
        design: async (...args) => {
          const request = args.pop()
          const [feedback = ''] = args
          if (typeof feedback !== 'string') throw flowError('FLOW_ROOT_FEEDBACK_INVALID')
          runner.roleDirectory.resolve('preplanning', true)
          const previous = db.get(id).rootReview
          const draft = {
            id: request,
            feedback,
            ...(feedback && previous?.verdict === 'REJECT' && previous.material
              ? { previousProposal: db.getMaterial([scope], previous.material) }
              : {}),
            prepare(input) {
              const proposal = prepare(input)
              if (feedback && previous?.verdict === 'REJECT' && previous.proposalHash === digest(proposal))
                throw flowError('FLOW_ROOT_DRAFT_UNCHANGED', previous.reason)
              return proposal
            }
          }
          const plannerSession = orchestrator.record(agent)?.plannerSessionId
          const found =
            plannerSession &&
            (await recoverPlannerReceipt(runner, plannerSession, agent, signal, draft))
          const plan = found || (await runPreplanning({ ...options, draft }))
          if (!plan.proposal) throw flowSignal('planning', plan)
          db.tx(() => {
            const row = db.get(id)
            if (row.generation !== rt.generation(scope)) throw flowError('FLOW_OWNER_STALE')
            const material = db.put(scope, 'contract', 'root-candidate', plan.proposal)
            db.event(request, 'root-draft', scope, {
              invocation: id,
              material,
              sessionId: plan.receipt.sessionId
            })
            db.save({ ...row, plannerReceipt: plan.receipt, rootReview: null, reviewHash: null })
          })
          return { value: plan.proposal }
        },
        review: async (...args) => {
          const request = args.pop()
          const [input, role = 'reviewer'] = args
          runner.roleDirectory.resolve(role, true)
          const proposal = prepare(input)
          const taskContract = event.input.taskContractId
            ? db.getMaterial([scope], event.input.taskContractId)
            : null
          const messages = blueprintAuditMessages(db.getMaterial([scope], event.input.contractId), proposal, scope, taskContract)
          const runId = managedRoleRunId(runner, role, request, messages)
          const decision = await directRevisionRole(runner, {
            role,
            runId,
            workflowInvocation: id,
            sourceAgent: agent,
            signal,
            messages,
            validateResult: (raw) => blueprintDecision.parse(raw)
          })
          return recordReview(proposal, decision, { kind: 'role', role }, request, runId)
        },
        submitReview: (proposal, decision, request) =>
          recordReview(prepare(proposal), decision, { kind: 'workflow' }, request, 'flow_root_' + request),
        requireProgress: () => {
          const review = db.get(id).rootReview
          if (review?.verdict === 'REJECT') throw flowError('FLOW_ROOT_REVIEW_REJECTED', review.reason)
          return review?.verdict === 'APPROVE'
        }
      },
      signal
    )
    if (flow.pending) return flow.result
  }
  const row = db.get(id)
  if (!row?.rootReview) throw flowError('FLOW_ROOT_APPROVAL_MISMATCH')
  const proposal = db.getMaterial([scope], row.rootReview.material)
  const audit = rootApproval(runner, id, proposal)
  signal.throwIfAborted()
  runner.workflowControl?.beforeRequest?.()
  const graph = runner.graph.read()
  if (graph) {
    if (digest(graph.ruleAudit ?? null) !== digest(audit)) throw flowError('FLOW_ROOT_APPROVAL_MISMATCH')
  } else {
    runner.submit(proposal, { sourceAgent: agent, rootEntryId: id })
  }
  if (!(await runner.host.session.flush(sessionId)))
    throw flowError('DYNAMIC_CONTEXT_GRAPH_RECEIPT_NOT_DURABLE')
  return {
    committed: true,
    receipt: row.plannerReceipt,
    rootEntryReceipt: { invocation: id, runId: audit.runId, proposalHash: audit.proposalHash }
  }
}
