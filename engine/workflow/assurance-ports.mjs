// SPDX-License-Identifier: GPL-3.0-only
// Kernel v2 Domain-Agnostic Workflow SDK Assurance Ports.
// Exposes:
//   - bindUnitDelivery() for runUnit (`unit.bindDelivery(...)`) so single-leaf scripts
//     can establish canonical delivery mappings without burning a unit_router LLM turn.
//   - createAssuranceLayerPorts() for betweenUnits (`layer.inspectResult`,
//     `layer.partitionEvidence`, `layer.requestReview`, `layer.evaluateGates`,
//     `layer.resolve`), all enforcing Kernel v2 AssuranceContext & CommitPermit invariants.

import { digest } from 'unitflow-core/graph'
import { flowError } from 'unitflow-core/registry'
import { located, feedbackText } from 'unitflow-core/validation'
import {
  acceptanceEnabled,
  acceptancePlan,
  acceptanceSnapshot,
  goalDeliveryMappingSchema,
  ACCEPTANCE_REVIEW,
} from '../acceptance-protocol.mjs'
import { createAssuranceContext } from '../evidence/evidence-ledger.mjs'
import { resultReviewInstruction } from '../evidence/report-evidence.mjs'
import { binaryInstruction } from '../rules/rule-protocol.mjs'
import { originalUserTaskContract, saveRouteDeliveryPlan } from '../unit-roles.mjs'
import { directRevisionRole, managedRoleRunId, readRoleRecord } from '../runtime/revision-runtime.mjs'
import { resultCheckSchema, reviewFeedback, REVIEW_FEEDBACK_INSTRUCTION } from '../runtime/review-feedback.mjs'
import {
  assertAuthority,
  executionFacts,
  inspectResult,
  buildLeafReviewInput,
  buildExhaustedFailureResult,
  attemptW2StrictRegressionRollback,
  reconcileArtifactsAfterRestore,
  prepareWorkHandoff,
  returnSupervisedResult,
  commitWithPermit,
} from '../runtime/supervision-runtime.mjs'

/**
 * Validate and persist a canonical route delivery mapping for a unit without requiring
 * an LLM unit_router call. Ensures downstream executor, report verification, and result_check
 * see the exact same delivery contract as a routed unit.
 */
export function bindUnitDelivery({
  runner,
  state,
  taskId,
  requirements = null,
  deliveries = null,
  unresolvedClauses = [],
  requireFullCoverage = true,
  reason = 'Workflow script bound delivery contract.',
} = {}) {
  const plan = state && acceptanceEnabled(state) ? acceptancePlan(state) : null
  const planReqs = plan?.requirements ?? []
  const knownIds = new Set(planReqs.map(r => r.id))

  let rawEntries = []
  if (Array.isArray(deliveries) && deliveries.length > 0) {
    rawEntries = deliveries
  } else if (Array.isArray(requirements) && requirements.length > 0) {
    rawEntries = requirements.map(entry => {
      if (typeof entry === 'string') {
        const matched = planReqs.find(r => r.id === entry)
        return {
          requirementId: entry,
          preset: 'BEHAVIOR_CLAIM',
          deliverable: matched?.statement ?? matched?.summary ?? `Deliverable for ${entry}`,
          evidenceCondition: matched?.verification ?? matched?.statement ?? `Satisfy requirement ${entry}`,
        }
      }
      return entry
    })
  } else if (planReqs.length > 0) {
    rawEntries = planReqs.map(r => ({
      requirementId: r.id,
      preset: 'BEHAVIOR_CLAIM',
      deliverable: r.statement ?? r.summary ?? `Deliverable for ${r.id}`,
      evidenceCondition: r.verification ?? r.statement ?? `Satisfy requirement ${r.id}`,
    }))
  }

  const seen = new Set()
  const goalDeliveryMap = []
  for (const [index, entry] of rawEntries.entries()) {
    const parsed = goalDeliveryMappingSchema.parse(entry)
    if (knownIds.size > 0 && !knownIds.has(parsed.requirementId)) {
      throw located('UNIT_DELIVERY_UNKNOWN_REQUIREMENT_ID', {
        path: `/deliveries/${index}/requirementId`,
        item: parsed.requirementId,
        reason: 'Bound delivery requirementId must match an active acceptancePlan requirement ID.',
        allowedRequirementIds: [...knownIds],
      })
    }
    if (seen.has(parsed.requirementId)) {
      throw located('UNIT_DELIVERY_DUPLICATE_REQUIREMENT_ID', {
        path: `/deliveries/${index}/requirementId`,
        item: parsed.requirementId,
        reason: 'Each requirementId may appear at most once in bindDelivery.',
      })
    }
    seen.add(parsed.requirementId)
    goalDeliveryMap.push(parsed)
  }

  const cleanUnresolved = Array.isArray(unresolvedClauses)
    ? unresolvedClauses.map(c => String(c ?? '').trim()).filter(Boolean)
    : []

  if (requireFullCoverage && knownIds.size > 0) {
    const missing = [...knownIds].filter(id => !seen.has(id))
    if (missing.length > 0) {
      throw located('UNIT_DELIVERY_INCOMPLETE_COVERAGE', {
        path: '/deliveries',
        missingRequirementIds: missing,
        reason: `bindDelivery must cover every frozen acceptancePlan requirement ID: missing ${missing.join(', ')}.`,
      })
    }
  }

  const routePlan = {
    protocol: 'unit-route-delivery-v2',
    boundBy: 'workflow-script',
    taskId,
    revision: state?.revision ?? 0,
    reason: String(reason),
    goalDeliveryMap,
    ...(cleanUnresolved.length ? { omittedUserClauses: cleanUnresolved } : {}),
  }
  const saved = saveRouteDeliveryPlan(runner, taskId, routePlan)
  return {
    bound: saved || goalDeliveryMap.length === 0,
    taskId,
    requirementCount: goalDeliveryMap.length,
    unresolvedClauseCount: cleanUnresolved.length,
    planHash: digest(routePlan),
  }
}

/**
 * Create fine-grained Workflow SDK v2 `betweenUnits` ports for a pending unit result.
 * Preserves full backward compatibility with `layer.reviewResult()` while enabling scripts
 * to compose `inspectResult -> partitionEvidence -> requestReview -> evaluateGates -> resolve`.
 */
export function createAssuranceLayerPorts({
  runner,
  state,
  scope,
  report,
  proposal,
  event,
  sourceAgent,
  signal,
  priorWorkReturns = 0,
}) {
  const cache = {
    facts: null,
    snapshot: null,
    inspected: null,
    inspectionHash: null,
    inspectionError: null,
    workspaceAuditSnapshot: null,
    context: null,
    partitionResult: null,
    lastReview: null,
    lastAssessment: null,
  }

  const buildContext = (currentState, workspaceSnap) => {
    const snapDigest = workspaceSnap?.snapshotDigest
      ?? workspaceSnap?.headDigest
      ?? digest(workspaceSnap ?? { revision: currentState.revision, proposal })
    const userContract = originalUserTaskContract(runner)
    return createAssuranceContext({
      workflowId: runner.workflowId,
      unitId: report.taskId,
      attemptId: report.attemptId,
      branchId: scope,
      authorityHash: currentState.supervision?.pending?.authorityHash ?? null,
      immutableContractHash: userContract ? digest(userContract) : null,
      contractRev: Number.isInteger(currentState.contexts?.version) && currentState.contexts.version >= 1 ? currentState.contexts.version : 1,
      acceptanceRev: Number.isInteger(currentState.revision) && currentState.revision >= 1 ? currentState.revision : 1,
      snapshotDigest: snapDigest,
      environmentDigest: runner.host?.id ?? 'default-host',
      policyDigest: runner.assuranceKernel?.pack?.digest ?? digest(runner.config?.revision?.policy ?? {}),
    })
  }

  const ensureInspected = async () => {
    if (cache.inspected || cache.inspectionError) return cache
    const current = runner.graph.read()
    assertAuthority(runner, current.supervision.pending.authorityHash, sourceAgent, signal)
    cache.facts = executionFacts(runner, report, signal, current)
    cache.snapshot = acceptanceEnabled(current) ? acceptanceSnapshot(current, report, cache.facts) : null
    cache.workspaceAuditSnapshot = typeof runner.host.workspace?.auditDiffSnapshot === 'function'
      ? runner.host.workspace.auditDiffSnapshot()
      : null
    cache.context = buildContext(current, cache.workspaceAuditSnapshot)
    try {
      cache.inspected = await inspectResult(runner, current, cache.facts, signal)
      cache.inspectionHash = digest(cache.inspected)
    } catch (error) {
      signal.throwIfAborted()
      const immutableBinding = Boolean(error.detail?.immutableBindingDefect)
      cache.inspectionError = {
        code: error.code ?? 'RESULT_INSPECTION_FAILED',
        feedback: feedbackText(error, { stage: 'result-program-check' }),
        route: immutableBinding ? 'PLAN' : 'REPORT',
      }
    }
    return cache
  }

  return {
    inspectResult: async () => {
      await ensureInspected()
      if (cache.inspectionError) {
        return {
          value: {
            ok: false,
            unitId: report.taskId,
            attemptId: report.attemptId,
            proposalHash: proposal,
            errorCode: cache.inspectionError.code,
            feedback: cache.inspectionError.feedback,
            recommendedRoute: cache.inspectionError.route,
          },
        }
      }
      const configuredMaxWorkReturns = runner.config?.maxWorkReturns !== undefined
        ? runner.config.maxWorkReturns
        : null
      return {
        value: {
          ok: true,
          unitId: report.taskId,
          attemptId: report.attemptId,
          proposalHash: proposal,
          inspectionHash: cache.inspectionHash,
          outcome: cache.inspected.submission.outcome,
          summary: cache.inspected.submission.summary,
          context: cache.context,
          provenanceValid: cache.workspaceAuditSnapshot?.provenanceValid !== false,
          changedFileCount: typeof cache.workspaceAuditSnapshot?.changedFileCount === 'number'
            ? cache.workspaceAuditSnapshot.changedFileCount
            : null,
          priorWorkReturns,
          maxWorkReturns: configuredMaxWorkReturns,
          workReturnsRemaining: configuredMaxWorkReturns !== null
            ? Math.max(0, configuredMaxWorkReturns - priorWorkReturns)
            : null,
        },
      }
    },

    partitionEvidence: async (...args) => {
      const options = (args.length >= 2 && args[0] && typeof args[0] === 'object') ? args[0] : {}
      await ensureInspected()
      if (cache.inspectionError) {
        throw located('FLOW_INSPECTION_FAILED', { path: '/proposal', reason: cache.inspectionError.feedback })
      }
      const current = runner.graph.read()
      const reqs = acceptanceEnabled(current) ? (acceptancePlan(current)?.requirements ?? []) : []
      if (runner.assuranceKernel?.hasPack()) {
        cache.partitionResult = runner.assuranceKernel.partitionEvidence({
          context: cache.context,
          snapshot: cache.workspaceAuditSnapshot,
          receipts: cache.facts.tools,
          requirements: reqs,
          policy: options?.policy ?? {},
        })
      } else {
        cache.partitionResult = {
          packId: null,
          contextDigest: cache.context.contextDigest,
          partition: null,
          partitionDigest: digest({}),
          appendedFacts: [],
          evidenceRoot: runner.assuranceKernel?.ledger?.evidenceRoot?.() ?? digest([]),
          unresolvedFailures: [],
        }
      }
      return {
        value: {
          packId: cache.partitionResult.packId,
          partitionDigest: cache.partitionResult.partitionDigest,
          partition: cache.partitionResult.partition,
          evidenceRoot: cache.partitionResult.evidenceRoot,
          unresolvedFailureCount: cache.partitionResult.unresolvedFailures.length,
        },
      }
    },

    requestReview: async (...args) => {
      const options = (args.length >= 2 && args[0] && typeof args[0] === 'object') ? args[0] : {}
      const requestId = String(args.at(-1) ?? 'req_review')
      await ensureInspected()
      if (cache.inspectionError) {
        throw located('FLOW_INSPECTION_FAILED', { path: '/proposal', reason: cache.inspectionError.feedback })
      }
      const current = runner.graph.read()
      assertAuthority(runner, current.supervision.pending.authorityHash, sourceAgent, signal)
      const profile = options?.profile && typeof options.profile === 'object' ? options.profile : {}
      const duty = profile.duty ?? 'result_check'
      if (duty !== 'result_check') {
        throw located('FLOW_REVIEW_DUTY_DENIED', {
          path: '/profile/duty',
          item: duty,
          reason: 'ReviewProfile duty is fixed to result_check and cannot escalate to another role duty.',
        })
      }
      const routeAlias = typeof profile.routeAlias === 'string' && profile.routeAlias.trim()
        ? profile.routeAlias.trim()
        : undefined
      const partition = options?.partition ?? cache.partitionResult?.partition ?? null
      const maxWorkReturns = options?.maxWorkReturns ?? runner.config.maxWorkReturns
      const workReturnsRemaining = maxWorkReturns !== undefined ? Math.max(0, maxWorkReturns - priorWorkReturns) : 1
      const { local, input } = buildLeafReviewInput({
        runner,
        state: current,
        facts: cache.facts,
        snapshot: cache.snapshot,
        inspected: cache.inspected,
        workspaceAuditSnapshot: cache.workspaceAuditSnapshot,
        auditTaintPartition: partition,
        priorWorkReturns,
        maxWorkReturns,
      })
      const basePrompt = (profile.promptOverride && typeof profile.promptOverride === 'string'
        ? profile.promptOverride
        : resultReviewInstruction)
        + '\n' + REVIEW_FEEDBACK_INSTRUCTION
        + (cache.snapshot ? '\n' + ACCEPTANCE_REVIEW : '')
      const instruction = current.graph.state.plan.ruleVersion
        ? binaryInstruction(basePrompt, 'result_check')
        : basePrompt
      const messages = [
        { role: 'system', content: instruction },
        { role: 'user', content: JSON.stringify(input) },
      ]
      const runId = managedRoleRunId(runner, 'result_check', requestId, messages)
      if (current.supervision.roleRunId !== runId) {
        runner.graph.updateSupervision(current, { ...current.supervision, roleRunId: runId })
      }
      const observedCtx = { executedTools: [], availableTools: [] }
      const enforceGatesInline = options?.enforceGates !== false && runner.assuranceKernel?.hasPack()
      const userContractText = typeof local.userTaskContract?.text === 'string' ? local.userTaskContract.text : ''
      const value = await directRevisionRole(runner, {
        role: 'result_check',
        ...(routeAlias ? { routeAlias } : {}),
        runId,
        sourceAgent,
        signal,
        validateOutput: true,
        messages,
        validateResult: (item, ctx = {}) => {
          const parsed = resultCheckSchema.parse(item)
          if (Array.isArray(ctx.executedTools)) observedCtx.executedTools = ctx.executedTools
          if (Array.isArray(ctx.availableTools)) observedCtx.availableTools = ctx.availableTools
          if (enforceGatesInline) {
            const assessment = runner.assuranceKernel.evaluateGates({
              context: cache.context,
              partition,
              proposal: cache.inspected.submission,
              proposalHash: proposal,
              review: parsed,
              remaining: workReturnsRemaining,
              priorWorkReturns,
              executedTools: observedCtx.executedTools,
              availableTools: observedCtx.availableTools,
              userTaskContractText: userContractText,
              changedFileCount: typeof cache.workspaceAuditSnapshot?.changedFileCount === 'number'
                ? cache.workspaceAuditSnapshot.changedFileCount
                : null,
              provenanceValid: cache.workspaceAuditSnapshot?.provenanceValid !== false,
            })
            cache.lastAssessment = assessment
            if (!assessment.allowed && assessment.blockingFinding) {
              throw located(assessment.blockingFinding.code, {
                path: '/verdict',
                reason: assessment.blockingFinding.reason,
              })
            }
          }
          return parsed
        },
      })
      const record = readRoleRecord(runner, runId)
      cache.lastReview = {
        ...value,
        runId,
        routeAlias: routeAlias ?? null,
        reviewReceiptHash: record?.resultHash ?? digest(value),
        requestHash: record?.requestHash ?? digest(messages),
        executedTools: observedCtx.executedTools,
        availableTools: observedCtx.availableTools,
      }
      return {
        value: {
          verdict: cache.lastReview.verdict,
          reason: cache.lastReview.reason,
          issues: cache.lastReview.issues,
          runId: cache.lastReview.runId,
          routeAlias: cache.lastReview.routeAlias,
          reviewReceiptHash: cache.lastReview.reviewReceiptHash,
        },
      }
    },

    evaluateGates: async (...args) => {
      const options = (args.length >= 2 && args[0] && typeof args[0] === 'object') ? args[0] : {}
      await ensureInspected()
      if (cache.inspectionError) {
        throw located('FLOW_INSPECTION_FAILED', { path: '/proposal', reason: cache.inspectionError.feedback })
      }
      const review = options?.review ?? cache.lastReview
      const partition = options?.partition ?? cache.partitionResult?.partition ?? null
      const maxWorkReturns = options?.maxWorkReturns ?? runner.config.maxWorkReturns
      const remaining = options?.remaining ?? (maxWorkReturns !== undefined ? Math.max(0, maxWorkReturns - priorWorkReturns) : 1)
      const userContract = originalUserTaskContract(runner)
      const assessment = runner.assuranceKernel.evaluateGates({
        context: cache.context,
        partition,
        proposal: cache.inspected.submission,
        proposalHash: proposal,
        review,
        remaining,
        priorWorkReturns: options?.priorWorkReturns ?? priorWorkReturns,
        executedTools: options?.executedTools ?? cache.lastReview?.executedTools ?? [],
        availableTools: options?.availableTools ?? cache.lastReview?.availableTools ?? [],
        userTaskContractText: typeof userContract?.text === 'string' ? userContract.text : '',
        changedFileCount: typeof cache.workspaceAuditSnapshot?.changedFileCount === 'number'
          ? cache.workspaceAuditSnapshot.changedFileCount
          : null,
        provenanceValid: cache.workspaceAuditSnapshot?.provenanceValid !== false,
        ...(options?.maxSoftBlocks !== undefined ? { maxSoftBlocks: options.maxSoftBlocks } : {}),
        ...(options?.recordSoftBlock !== undefined ? { recordSoftBlock: options.recordSoftBlock } : {}),
      })
      cache.lastAssessment = assessment
      return { value: assessment }
    },

    resolve: async (...args) => {
      const options = (args.length >= 2 && args[0] && typeof args[0] === 'object') ? args[0] : {}
      const requestId = String(args.at(-1) ?? 'req_resolve')
      const action = String(options?.action ?? '').toUpperCase()
      if (!['COMMIT', 'REWORK', 'REPAIR_REPORT', 'REPLAN', 'ESCALATE'].includes(action)) {
        throw flowError('FLOW_RESOLVE_ACTION_INVALID', action)
      }
      await ensureInspected()
      const current = runner.graph.read()
      assertAuthority(runner, current.supervision.pending.authorityHash, sourceAgent, signal)

      if (action === 'REWORK' || action === 'REPAIR_REPORT' || action === 'REPLAN') {
        const route = action === 'REWORK' ? 'WORK' : action === 'REPLAN' ? 'PLAN' : 'REPORT'
        if (action === 'REWORK' && runner.config?.v3Dynamics?.reworkStrategy === 'clean-slate-select') {
          throw located('FLOW_CLEAN_SLATE_REQUIRES_NATIVE_REVIEW', {
            path: '/action',
            reason: 'reworkStrategy="clean-slate-select" must delegate betweenUnits proposals to layer.reviewResult() so S0 freeze, w_0 restore, and blinded pairwise selection execute.',
          })
        }
        // A3 / B6 kernel invariant: never allow a workflow script to issue REWORK once maxWorkReturns is exhausted!
        if (action === 'REWORK' && runner.config?.maxWorkReturns !== undefined && priorWorkReturns >= runner.config.maxWorkReturns) {
          throw located('FLOW_REWORK_BUDGET_EXHAUSTED', {
            path: '/action',
            reason: `Rework budget exhausted (${priorWorkReturns}/${runner.config.maxWorkReturns}); commit truthfully as FAILED with reworkLimitExhausted:true instead of requesting REWORK.`,
          })
        }
        const review = options?.review ?? cache.lastReview
        let fb = typeof options?.reason === 'string' && options.reason.trim()
          ? options.reason.trim()
          : (review ? reviewFeedback(review, 'result_check') : cache.inspectionError?.feedback ?? `Workflow script resolved ${action}.`)
        // W1 / B7 + W2 fix: wire shared FalsificationLedger & W2 pre-rework checkpoint handoff identically on scripted REWORK!
        if (action === 'REWORK') {
          fb = prepareWorkHandoff({
            runner,
            report,
            facts: cache.facts,
            signal,
            review,
            baseFeedback: fb,
            auditTaintPartition: cache.partitionResult?.partition ?? null,
            executedAuditTools: cache.lastReview?.executedTools ?? [],
            priorWorkReturns,
            workspaceAuditSnapshot: cache.workspaceAuditSnapshot,
            v3Telemetry: runner.v3Telemetry ?? null,
          })
        }
        const hostResult = returnSupervisedResult(runner, current, fb, route)
        return { value: { action, route, settled: true }, hostResult }
      }

      if (action === 'ESCALATE') {
        const reason = typeof options?.reason === 'string' && options.reason.trim()
          ? options.reason.trim()
          : 'Workflow script escalated unit result for external attention.'
        const issues = Array.isArray(options?.issues) ? options.issues : (cache.lastReview?.issues ?? [])
        runner.workflow.control(
          'betweenUnits',
          scope,
          digest([requestId, 'escalate']),
          'returnProposal',
          { proposal, reason, issues },
          current.checksum,
          event,
          signal,
        )
        return {
          value: { action: 'ESCALATE', settled: true },
          hostResult: {
            status: 'WAITING_USER',
            paused: true,
            reason: 'WORKFLOW_PROPOSAL_RETURNED',
            proposal,
            feedback: reason,
            issues,
          },
        }
      }

      // action === 'COMMIT' — MUST pass live re-inspection, Kernel gates, and unified CommitPermit!
      if (cache.inspectionError) {
        throw located('KERNEL_COMMIT_INSPECTION_FAILED', { path: '/proposal', reason: cache.inspectionError.feedback })
      }
      const verified = await inspectResult(runner, current, executionFacts(runner, report, signal, current), signal)
      if (digest(verified) !== cache.inspectionHash) {
        throw located('SUPERVISION_RESULT_EVIDENCE_CHANGED', {
          path: '/proposal',
          reason: 'Acceptance evidence changed before commit; re-inspect and re-evaluate gates.',
        })
      }
      let assessment = options?.assessment ?? cache.lastAssessment
      if (!assessment) {
        assessment = runner.assuranceKernel.evaluateGates({
          context: cache.context,
          partition: cache.partitionResult?.partition ?? null,
          proposal: cache.inspected.submission,
          proposalHash: proposal,
          review: options?.review ?? cache.lastReview ?? { verdict: 'ACCEPT', reason: options?.reason ?? 'Committed via workflow script', issues: [] },
          remaining: 0,
          executedTools: cache.lastReview?.executedTools ?? [],
          availableTools: cache.lastReview?.availableTools ?? [],
          provenanceValid: cache.workspaceAuditSnapshot?.provenanceValid !== false,
          recordSoftBlock: false,
        })
      }
      const review = options?.review ?? cache.lastReview
      let committedResult = cache.inspected.submission
      let commitProvenanceValid = cache.workspaceAuditSnapshot?.provenanceValid !== false
      let w2RollbackReceipt = null
      if (options?.reworkLimitExhausted === true) {
        const effMaxWorkReturns = options?.maxWorkReturns ?? runner.config?.maxWorkReturns ?? priorWorkReturns
        const w2Rollback = await attemptW2StrictRegressionRollback({
          runner,
          report,
          auditTaintPartition: cache.partitionResult?.partition ?? null,
          executedAuditTools: review?.executedTools ?? cache.lastReview?.executedTools ?? [],
          v3Telemetry: runner.v3Telemetry ?? null,
        })
        const provenanceFailed = !commitProvenanceValid || w2Rollback.provenanceFailed === true
        if (provenanceFailed) commitProvenanceValid = false
        if (w2Rollback.rollbackReceipt) w2RollbackReceipt = w2Rollback.rollbackReceipt
        committedResult = buildExhaustedFailureResult({
          result: committedResult,
          issues: review?.issues ?? [],
          reason: review?.reason ?? (typeof options?.reason === 'string' ? options.reason : ''),
          priorWorkReturns,
          maxWorkReturns: effMaxWorkReturns,
          ruleVersion: current.graph.state.plan.ruleVersion,
          provenanceFailed,
        })
        if (w2Rollback.rolledBack) {
          committedResult = {
            ...committedResult,
            artifacts: reconcileArtifactsAfterRestore(runner, committedResult.artifacts),
          }
        }
        if (w2Rollback.note) {
          committedResult = {
            ...committedResult,
            summary: `${committedResult.summary} ${w2Rollback.note}`,
            ...(committedResult.executionReport ? {
              executionReport: {
                ...committedResult.executionReport,
                limitations: [...(committedResult.executionReport.limitations ?? []), w2Rollback.note],
              },
            } : {}),
          }
        }
      } else if (options?.outcome && ['PASS', 'FAILED', 'COMPLETE', 'BLOCKED'].includes(options.outcome) && options.outcome !== committedResult.outcome) {
        // Scripts may ONLY downgrade PASS/COMPLETE -> FAILED/BLOCKED (e.g. rework limit exhausted), NEVER upgrade FAILED -> PASS!
        if (['PASS', 'COMPLETE'].includes(options.outcome) && ['FAILED', 'BLOCKED'].includes(committedResult.outcome)) {
          throw located('KERNEL_COMMIT_OUTCOME_UPGRADE_FORBIDDEN', {
            path: '/outcome',
            reason: 'Workflow scripts cannot coerce a FAILED/BLOCKED submission into PASS/COMPLETE.',
          })
        }
        committedResult = {
          ...committedResult,
          outcome: options.outcome,
          summary: typeof options?.reason === 'string' && options.reason.trim() ? options.reason.trim() : committedResult.summary,
        }
      }
      const commitRunId = review?.runId ?? ('flow_' + requestId)
      let commitState = runner.graph.read()
      if (commitState.supervision.roleRunId !== commitRunId) {
        commitState = runner.graph.updateSupervision(commitState, { ...commitState.supervision, roleRunId: commitRunId })
      }
      const permit = runner.assuranceKernel.authorizeCommit({
        context: cache.context,
        proposalHash: proposal,
        inspectionHash: cache.inspectionHash,
        evidenceRoot: assessment.evidenceRoot,
        gateReceiptHash: assessment.gateReceiptHash,
        reviewReceiptHash: review?.reviewReceiptHash ?? null,
        expectedGraphRevision: commitState.revision,
        outcome: committedResult.outcome,
        gateAssessment: assessment,
        provenanceValid: commitProvenanceValid,
      })
      commitWithPermit({
        runner,
        state: commitState,
        report,
        committedResult,
        permit,
        checkMeta: {
          runId: commitRunId,
          requestHash: review?.requestHash ?? digest(event),
          resultHash: review?.reviewReceiptHash ?? digest(options),
          submissionHash: proposal,
          ...(cache.snapshot ? { acceptanceSnapshotHash: cache.snapshot.snapshotHash } : {}),
          ...(options?.reworkLimitExhausted ? { reworkLimitExhausted: true } : {}),
          ...(w2RollbackReceipt ? { w2RollbackReceipt, deliveredTreeDigest: w2RollbackReceipt.postRollbackIntegrityDigest } : {}),
        },
      })
      return {
        value: {
          action: 'COMMIT',
          settled: true,
          outcome: committedResult.outcome,
          permitId: permit.permitId,
          gateReceiptHash: assessment.gateReceiptHash,
        },
        hostResult: null,
      }
    },
  }
}
