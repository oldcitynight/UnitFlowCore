// SPDX-License-Identifier: GPL-3.0-only
import { z } from 'zod'
import { digest } from 'unitflow-core/graph'
import { runtimeRules } from 'unitflow-core/rules'
import { located } from 'unitflow-core/validation'
import presetText from './policies/context-templates.json' with { type: 'json' }
import {
  DELIVERY_PRESET_SPECS,
  acceptanceEnabled,
  acceptancePlan,
  criteriaInstruction,
  criteriaReportSources,
  goalDeliveryMappingSchema,
  scopedCurrentFacts,
} from './acceptance-protocol.mjs'
import { verifyReference, lookupPointer } from './blockage-protocol.mjs'

const encoder = new TextEncoder()

export const unitRouteSchema = z.object({
  action: z.enum(['EXECUTE', 'PLAN']),
  reason: z.string().trim().min(1),
  goalDeliveryMap: z.array(goalDeliveryMappingSchema).optional(),
  omittedUserClauses: z.array(z.string().trim().min(1)).optional(),
}).strict()

export const UNIT_ROUTE_PROMPT = presetText.UNIT_ROUTE_PROMPT

export const BASELINE_AUDIT_PROMPT = presetText.BASELINE_AUDIT_PROMPT

export function originalUserTaskContract(runner) {
  try {
    const journal = runner?.workflow?.journal
    if (!journal || typeof journal.getMaterial !== 'function') return null
    if (runner?.workflowId && typeof journal.get === 'function') {
      const entryId = digest([runner.workflowId, 'enterRoot', 'session', 'initial-contract'])
      const taskContractId = journal.get(entryId)?.event?.input?.taskContractId
      if (taskContractId) {
        const mat = journal.getMaterial(['session'], taskContractId)
        if (mat && typeof mat === 'object') return mat
      }
    }
    if (typeof journal.list === 'function') {
      const page = journal.list(['session'], { cursor: 0, limit: 16, kinds: ['contract'] })
      const rows = Array.isArray(page?.entries)
        ? page.entries
        : Array.isArray(page?.items)
          ? page.items
          : Array.isArray(page)
            ? page
            : []
      for (const row of rows) {
        if (!row?.id) continue
        const mat = journal.getMaterial(['session'], row.id)
        if (mat && typeof mat === 'object' && mat.protocol === 'user-task-contract-v1') return mat
      }
    }
  } catch {}
  return null
}

function routePlanKey(taskId) {
  return `route-plans/${taskId}.json`
}

export function saveRouteDeliveryPlan(runner, taskId, plan) {
  const blobs = runner?.host?.storage?.blobs
  if (!blobs || !taskId || !plan) return false
  const hasContent = (Array.isArray(plan.goalDeliveryMap) && plan.goalDeliveryMap.length > 0)
    || (Array.isArray(plan.omittedUserClauses) && plan.omittedUserClauses.length > 0)
  if (!hasContent) return false
  const bytes = encoder.encode(JSON.stringify(plan))
  if (typeof blobs.writeBytes === 'function') {
    blobs.writeBytes(routePlanKey(taskId), bytes, { replace: true })
    return true
  }
  return false
}

export function readRouteDeliveryPlan(runnerOrGraph, taskId) {
  try {
    const blobs = runnerOrGraph?.host?.storage?.blobs
    if (!blobs || !taskId) return null
    const key = routePlanKey(taskId)
    if (!blobs.exists(key)) return null
    const parsed = JSON.parse(blobs.readText(key))
    if (!parsed || typeof parsed !== 'object') return null
    return parsed
  } catch {
    return null
  }
}

export function validateUnitRouteDecision(value, routeInput) {
  const decision = unitRouteSchema.parse(value)
  if (!routeInput.capacity.allowedActions.includes(decision.action)) {
    throw located('UNIT_EXPANSION_CAPACITY_EXHAUSTED', {
      path: '/action',
      reason: `Action ${decision.action} is not allowed under current capacity.`,
      allowedActions: routeInput.capacity.allowedActions,
    })
  }
  const reqs = routeInput.verificationPlan?.requirements ?? []
  if (decision.goalDeliveryMap?.length && reqs.length) {
    const known = new Set(reqs.map(r => r.id))
    const seen = new Set()
    for (const [index, row] of decision.goalDeliveryMap.entries()) {
      if (!known.has(row.requirementId)) {
        throw located('UNIT_ROUTE_UNKNOWN_REQUIREMENT_ID', {
          path: `/goalDeliveryMap/${index}/requirementId`,
          item: row.requirementId,
          reason: 'goalDeliveryMap requirementId must match an existing verificationPlan requirement ID.',
          allowedRequirementIds: [...known],
        })
      }
      if (seen.has(row.requirementId)) {
        throw located('UNIT_ROUTE_DUPLICATE_REQUIREMENT_ID', {
          path: `/goalDeliveryMap/${index}/requirementId`,
          item: row.requirementId,
          reason: 'Map each requirementId at most once in goalDeliveryMap. Combine file anchors (contractChecklist) and behavior checks (evidenceCondition) into ONE entry using optional secondaryPresets if both FILE_SHA and BEHAVIOR_CLAIM apply.',
        })
      }
      seen.add(row.requirementId)
      if (
        row.preset === 'INDEPENDENT_HANDOFF'
        && decision.action === 'EXECUTE'
        && routeInput.capacity.allowedActions.includes('PLAN')
        && !routeInput.parentTopology?.alreadyHasSeparateTerminal
      ) {
        throw located('UNIT_ROUTE_PRESET_ACTION_CONFLICT', {
          path: `/goalDeliveryMap/${index}/preset`,
          item: row.requirementId,
          reason: 'INDEPENDENT_HANDOFF on an unsplit unit requires action="PLAN"; if this unit only delivers its own work without an internal split handoff, choose FILE_SHA, BEHAVIOR_CLAIM, or FACTUAL_EXPLANATION.',
        })
      }
    }
  }
  return decision
}

export function unitRouteInput(runner, state, task) {
  const plan = state.graph.state.plan
  const parents = new Map(plan.nodes.map(node => [node.id, node.parent]))
  let depth = 0
  for (let id = task.parent; id; id = parents.get(id)) depth++
  const remainingDepth = Math.max(0, runner.graph.workflowLimits.maxDepth - depth)
  const remainingUnits = Math.max(0, runner.graph.unitLimit(state).configured - plan.nodes.length)
  const splitsDisabled = runner.config?.v3Dynamics?.maxWorkflowSplits === 0
  const allowedActions = !splitsDisabled && remainingDepth && remainingUnits ? ['EXECUTE', 'PLAN'] : ['EXECUTE']
  const parent = state.graph.state.plan.nodes.find(node => node.id === task.parent) ?? task
  const binding = state.contexts.bindings.find(row => row.taskId === task.id)
  const results = runtimeRules(state.graph.state)
  const inherited = criteriaReportSources(state, binding).map(unitId => {
    const group = state.graph.state.hierarchy.groups[unitId]
    const accepted = state.supervision.outcomes.findLast(row => row.taskId === unitId)
    return { unitId, outcome: results.outcome(unitId), summary: group?.summary ?? accepted?.result.summary ?? null }
  })
  const vPlan = acceptanceEnabled(state) ? acceptancePlan(state) : null
  const userTaskContract = originalUserTaskContract(runner)
  const parentTopology = task.parent
    ? {
        parentKey: parent.key,
        parentTerminalKey: plan.nodes.find(node => node.id === parent.terminal)?.key ?? null,
        siblingKeys: plan.nodes.filter(node => node.parent === task.parent).map(node => node.key),
        alreadyHasSeparateTerminal: Boolean(parent.terminal && parent.terminal !== task.id),
      }
    : { parentKey: null, isRoot: true, alreadyHasSeparateTerminal: false }
  return { protocol: 'unit-route-v1',
    contract: runner.config.revision.policy,
    ...(userTaskContract ? { userTaskContract } : {}),
    ...(vPlan ? { verificationPlan: vPlan, deliveryPresets: DELIVERY_PRESET_SPECS } : {}),
    parentTopology,
    unit: { key: task.key, label: task.label,
      ...(binding.baseline ? { baseline: binding.baseline, root: task.parent === null } : {}), instruction: criteriaInstruction(state, binding), completion: binding.completion, rules: task.rules ?? [] },
    scope: { key: parent.key, acceptance: parent.acceptance, terminalUnit: parent.terminal === task.id },
    capacity: { remainingDepth, remainingUnits, allowedActions },
    boundTools: binding.tools,
    facts: scopedCurrentFacts(state, [task.id]),
    inherited,
    revision: state.revision, contextVersion: state.contexts.version, taskId: task.id, scopeId: parent.id }
}

// New units have an initial plan. Only an existing unit has a previous baseline.
export function changedUnitBaselines(state, scopeId, candidate) {
  return candidate.changes.flatMap(({ before, after, path }) => {
    if (!before || !after) return []
    const field = path.startsWith('/contextGraph/bindings/') ? before.baseline && digest(before.baseline) !== digest(after.baseline) ? 'baseline' : 'instruction'
      : path.startsWith('/taskGraph/nodes/') && before.kind === 'container' ? 'acceptance' : null
    if (!field || before[field] === after[field]) return []
    const key = before.task ?? before.key
    const unit = state.graph.state.plan.nodes.find(node => node.key === key)
    const baseline = { unitId: unit.id, key, kind: unit.kind, field, before: before[field], after: after[field] }
    return [{ baseline, hash: digest({ scopeId, baseline }), modification: candidate.proposal.modifications.find(row => row.path === path) }]
  })
}

export function baselineAuditInput(runner, state, scopeId, { baseline, hash, modification }, catalog, candidate = null) {
  const scopeNode = state.graph.state.plan.nodes.find(node => node.id === scopeId)
  const targetBinding = candidate?.proposal?.contextGraph?.bindings?.find(row => (row.task ?? row.unit) === baseline.key)
  return { protocol: 'unit-baseline-audit-v1', revision: state.revision, editingScopeId: scopeId,
    scopeId: baseline.kind === 'container' ? baseline.unitId : scopeId,
    ...(baseline.kind === 'leaf' ? { taskId: baseline.unitId } : {}), contract: runner.config.revision.policy,
    baseline, baselineHash: hash, reason: modification.reason,
    ...(candidate?.proposal ? {
      proposedTopology: {
        status: 'PROPOSED_NOT_YET_EXECUTED',
        scopeKey: scopeNode?.key ?? scopeId,
        terminal: candidate.proposal.terminal,
        nodes: (candidate.proposal.nodes ?? []).map(node => ({
          key: node.key,
          kind: node.retainSubtree ? 'retained_group' : (node.kind ?? 'unit'),
          ...(node.label ? { label: node.label } : {}),
          ...(Array.isArray(node.rules) && node.rules.length ? { rules: node.rules } : {}),
        })),
        ...(targetBinding ? {
          targetBinding: {
            task: targetBinding.task ?? targetBinding.unit,
            inheritReports: targetBinding.inheritReports ?? [],
            contexts: targetBinding.contexts ?? [],
          },
        } : {}),
        note: 'Proposed candidate topology for this revision. Predecessor units or gates newly introduced here have not executed yet and do not require prior execution receipts to be valid future prerequisites; verify that the proposed gate preserves original user acceptance and does not fabricate already-observed facts.',
      },
    } : {}),
    evidence: modification.evidence.map((ref, i) => {
      verifyReference(ref, catalog, '/evidence/' + i)
      return { ...ref, value: lookupPointer(catalog.get(ref.source).load(), ref.path) }
    }) }
}
