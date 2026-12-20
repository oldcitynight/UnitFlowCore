// SPDX-License-Identifier: GPL-3.0-only
import { randomUUID } from 'node:crypto'
import { setImmediate as yieldToLoop } from 'node:timers/promises'
import { z } from 'zod'
import { copy, digest, GraphError } from 'unitflow-core/graph'
import { feedbackText, located, validationBoundary } from 'unitflow-core/validation'
import presetText from '../policies/context-templates.json' with { type: 'json' }
import {
  currentPlanningRecord,
  criteriaInstruction,
  acceptanceEnabled,
  acceptancePlan,
  acceptanceSnapshot,
  ACCEPTANCE_REVIEW,
} from '../acceptance-protocol.mjs'
import { permissionAuthorityVariants, permissionConfigVariants } from '../execution/checkpoints.mjs'
import { isToolReportTrace } from '../evidence/execution-report-tools.mjs'
import { roleMessagesMatch, roleInputsMatch } from '../policies/role-policy.mjs'
import { hostExecutionConfig } from '../policies/role-configuration.mjs'
import { stageDecision } from '../workflow/stages.mjs'
import { isUnitFlow, resultBoundary } from '../workflow/boundaries.mjs'
import { priorScriptVariants } from '../workflow/script-recovery.mjs'
import { fail } from '../core.mjs'
import { dispositionSchema } from '../supervision-state.mjs'
import { semanticsFor } from '../supervision-semantics.mjs'
import { checkOutcome, binaryInstruction } from '../rules/rule-protocol.mjs'
import {
  inspectExecutionReport,
  executionReportHistory,
  EXECUTION_REPORT_INSTRUCTION,
  LEGACY_DISPOSITION_INSTRUCTION,
  resultReviewInstruction,
  planReviewInstruction,
  parseExecutionDisposition,
} from '../evidence/report-evidence.mjs'
import { withUserGuidance, guidanceRecords, guidanceInputVariants } from './guidance-state.mjs'
import { isRoleHandoffSuspended, buildRoleHandoffPause } from './role-handoff.mjs'
import { advanceHierarchy } from './hierarchy-runtime.mjs'
import { originalUserTaskContract, readRouteDeliveryPlan } from '../unit-roles.mjs'
import { buildPreAuditTaintPartition, evaluateHardAuditGate } from '../compat/v1-swe-compat.mjs'
import { createAssuranceContext } from '../evidence/evidence-ledger.mjs'
import {
  evaluateSixStateTerminalGate,
  evaluateMechanicalCandidateDominance,
  extractSnapshotIdentity,
  computeS0DeclarationDigest,
  computeS0BundleSeal,
  hasAnyFrozenS1BundleField,
  validateCleanSlateS0Bundle,
  validateFrozenTournamentBundle,
  validateCleanSlateAuthorityMatch,
  TERMINAL_STATES,
} from './candidate-snapshot-store.mjs'
import { FalsificationLedger, shouldUseWarmPrefixRework } from './falsification-ledger.mjs'
import { resultCheckSchema, reviewFeedback, REVIEW_FEEDBACK_INSTRUCTION } from './review-feedback.mjs'
import {
  NON_VERIFICATION_RUNTIME_BUILTINS,
  isCoreRuntimeNonVerificationTool,
  associateCanonicalToolEvents,
  directRevisionRole,
  isPositiveVerificationEvidence,
  normalizeExecutedTool,
  readRoleRecord,
  resolveRegisteredExecutableTools,
  resolveVerificationCapableTools,
  roleRecordValue,
  revisionRecoveryState,
  revisionSnapshot,
  runJointRevision,
  warmRevisionRecovery,
} from './revision-runtime.mjs'

const resultCheck = resultCheckSchema
const planCheck = z.object({ verdict: z.enum(['CURRENT', 'REVIEW_REQUIRED']) }).strict()
const dispositionFeedback = error => feedbackText(error, { stage: 'result-program-check' })
const resultInstruction = presetText.resultInstruction
const planInstruction = presetText.planInstruction
const repairInstruction = presetText.repairInstruction

const resolveSessionId = target => (typeof target === 'string' ? target : target?.session?.id ?? target?.id ?? null)
const normKey = key => String(key ?? '').replaceAll('\\', '/').replace(/^\/+/, '').replace(/\/+$/, '').replace(/\/+/g, '/')

const SENSITIVE_PATH_PARTS = new Set(['.dsh', '.git', '.agents', 'credentials', 'secrets'])

function assertPublicWorkspaceRef(refText) {
  const normalized = String(refText ?? '').replaceAll('\\', '/')
  const parts = normalized.split('/').filter(Boolean)
  const base = parts.at(-1) ?? ''
  if (parts.some(part => SENSITIVE_PATH_PARTS.has(part.toLowerCase()))
      || /^(?:\.env.*|credentials\.json|auth\.json|tokens?\.json)$/i.test(base)
      || /\.(?:key|pem|p12)$/i.test(base)) {
    throw new GraphError('REVISION_PRIVATE_EVIDENCE_DENIED')
  }
}

function readWorkspaceFacts(runner, references, signal) {
  if (!Array.isArray(references) || !references.length || references.some(ref => ref?.kind !== 'artifact')) {
    throw new GraphError('REVISION_ARTIFACT_EVIDENCE_REQUIRED')
  }
  const workspace = runner.host.workspace
  const evidence = runner.host.storage.evidence
  return references.map((ref, index) => {
    assertPublicWorkspaceRef(ref.ref)
    try { workspace.resolvePublicPath(ref.ref) } catch { throw new GraphError('REVISION_PRIVATE_EVIDENCE_DENIED') }
    const proof = evidence.verify('workspace', ref, signal, runner.graph?.artifactOptions)
    const targetRef = proof?.path ?? proof?.ref ?? ref.ref
    assertPublicWorkspaceRef(targetRef)
    const text = evidence.readText('workspace', targetRef)
    evidence.verify('workspace', ref, signal, runner.graph?.artifactOptions)
    return { id: `fact_${index}`, text, source: { ...copy(ref), ref: targetRef } }
  })
}

export function supervisionAuthority(runner, sourceAgent) {
  const sid = resolveSessionId(sourceAgent)
  const controller = sid ? runner.host.session.authority(sid) : null
  return digest({ config: hostExecutionConfig(runner.config), controller })
}

export function assertAuthority(runner, expected, sourceAgent, signal) {
  signal?.throwIfAborted()
  const sid = resolveSessionId(sourceAgent)
  const current = sid ? runner.host.session.authority(sid) : null
  const matches = controller => [
    hostExecutionConfig(runner.config),
    hostExecutionConfig(runner.config, true),
    ...priorScriptVariants(runner.config),
  ].flatMap(config => permissionConfigVariants(config)).some(config =>
    permissionAuthorityVariants(controller).some(candidate => digest({ config, controller: candidate }) === expected))
  if (matches(current)) return
  if (sid && typeof runner.host.session.matchesHistoricalAuthority === 'function') {
    const matched = runner.host.session.matchesHistoricalAuthority(
      sid,
      expected,
      current,
      controller => matches(controller) ? expected : digest({ config: runner.config, controller }),
    )
    if (matched) return
  }
  if (sid && Array.isArray(current?.input)) {
    for (const input of guidanceInputVariants(runner, current.input, sid)) {
      if (matches({ ...current, input })) return
    }
  }
  fail('SUPERVISION_AUTHORITY_CHANGED')
}

const ready = control => ({ phase: 'READY', outcomes: control.outcomes })
const summary = (runner, state, status, details = {}) => ({
  status,
  revision: state.revision,
  supervision: runner.supervisionStatus(state),
  semanticAcceptance: 'NOT_EVALUATED',
  goalReached: false,
  ...details,
})

function proof(runner, ref, signal) {
  return runner.host.storage.evidence.verify('ledger', ref, signal, runner.graph?.artifactOptions)
}

export function executionFacts(runner, report, signal, state = runner.graph.read()) {
  return collectExecutionFacts(runner, report, signal, acceptanceEnabled(state), new Set())
}

function collectExecutionFacts(runner, report, signal, scopedReceipts, seen) {
  const [ref] = report.evidence
  if (seen.has(ref.sha256)) fail('SUPERVISION_TRACE_CHAIN_CYCLE')
  seen.add(ref.sha256)
  const source = proof(runner, ref, signal)
  const trace = JSON.parse(runner.host.storage.evidence.readText('ledger', source?.ref ?? source?.path ?? ref.ref))
  proof(runner, ref, signal)
  // F15 fix: support first-class `external-role-v1` proofs alongside `provider-trace-v1` without faking provider traces.
  if (trace.proofType === 'external-role-v1') {
    const h = trace.handoff
    if (!h || typeof h !== 'object'
        || typeof h.leaseId !== 'string' || !h.leaseId
        || typeof h.intentHash !== 'string' || !/^[a-f0-9]{64}$/.test(h.intentHash)
        || !Number.isSafeInteger(h.generation) || h.generation < 1
        || trace.assembly?.task?.id !== report.taskId
        || trace.assembly?.task?.attemptId !== report.attemptId
        || trace.assembly?.contextVersion !== report.contextVersion
        || trace.status !== 'EXTERNAL_SUBMITTED') {
      fail('SUPERVISION_EXTERNAL_ROLE_PROOF_INVALID')
    }
    const extResults = (trace.events ?? []).filter(event => ['tool/result', 'tool/deferred'].includes(event.type))
    const extResultIds = new Set(extResults.map(row => row.data?.callId))
    if ((trace.events ?? []).some(event => event.type === 'tool/call' && !extResultIds.has(event.data?.callId))) {
      fail('SUPERVISION_TOOL_OUTCOME_UNKNOWN')
    }
    const prevExt = trace.previousReport ? collectExecutionFacts(runner, trace.previousReport, signal, scopedReceipts, seen) : null
    if (prevExt && (trace.previousReport.taskId !== report.taskId || trace.previousReport.attemptId !== report.attemptId || trace.previousReport.contextVersion !== report.contextVersion)) {
      fail('SUPERVISION_TRACE_CHAIN_SCOPE')
    }
    // Astra Stage-0 Pass-8/Pass-9 (P7-NEW-P0-04 + P8-NEW-P0-04 + P8-NEW-P0-05):
    // Use ONE canonical typed event association with the active registered executable tool registry,
    // preserve explicit exitCodeSynthesized faithfully, and NEVER grant plainTextCommandFallback to synthesized exits!
    const hasToolRegistry = typeof runner?.host?.tools?.catalog === 'function' || Boolean(runner?.roleTools)
    const extRoles = [trace.handoff?.role, 'executor', 'result_work'].filter(Boolean)
    const extAllowedTools = hasToolRegistry ? resolveRegisteredExecutableTools(runner, extRoles) : []
    const extVerifTools = hasToolRegistry ? resolveVerificationCapableTools(runner, extRoles) : []
    const currentExtTools = associateCanonicalToolEvents(trace.events ?? [], {
      allowedToolNames: extAllowedTools,
      verificationCapableToolNames: extVerifTools,
      includeDeferred: true,
    }).map(rec => {
      const effectiveFailed = !rec.deferred && Boolean(rec.isError)
      const explicitSynthesized = Boolean(rec.explicitExitCodeSynthesized)
      const hasNonEmptyContent = typeof rec.content === 'string'
        ? rec.content.trim().length > 0
        : (Array.isArray(rec.content) && rec.content.some(b => typeof (b?.text ?? b) === 'string' && String(b?.text ?? b).trim().length > 0))
      const isPlainTextCmd = !rec.deferred && !effectiveFailed && rec.callBound
        && rec.canonicalReceipt.registeredTool !== false
        && rec.canonicalReceipt.verificationCapable === true
        && !rec.explicitNonPositiveMeta
        && !rec.explicitCapabilityDenied
        && !rec.exitCodeConflict && !rec.candidateConflict
        && !explicitSynthesized && !rec.hasExplicitExitCode
        && !rec.normalizationIncomplete && !rec.structuredVerification
        && rec.value?.provenanceTier !== 'SYNTHETIC_PROBE'
        && rec.value?.ok !== false && rec.value?.timedOut !== true && rec.value?.provenanceValid !== false
        && hasNonEmptyContent
      return {
        callId: rec.callId,
        name: rec.name,
        arguments: rec.arguments,
        content: rec.content,
        callBound: rec.callBound,
        ...(explicitSynthesized ? { exitCodeSynthesized: true } : {}),
        outcome: rec.deferred ? 'NOT_RUN' : effectiveFailed ? 'FAILED' : 'RETURNED',
        normalizedVerification: {
          positive: rec.canonicalReceipt.positive,
          callBound: rec.callBound,
          registeredTool: rec.canonicalReceipt.registeredTool,
          verificationCapable: rec.canonicalReceipt.verificationCapable,
          normalizationIncomplete: rec.canonicalReceipt.normalizationIncomplete,
          isError: effectiveFailed,
          ...(rec.exitCodeConflict ? { exitCodeConflict: true } : {}),
          ...(rec.candidateConflict ? { candidateConflict: true } : {}),
          exitCode: typeof rec.value?.exitCode === 'number' ? rec.value.exitCode : null,
          ...(explicitSynthesized ? { exitCodeSynthesized: true } : {}),
          ok: typeof rec.value?.ok === 'boolean' ? rec.value.ok : null,
          timedOut: Boolean(rec.value?.timedOut),
          provenanceValid: rec.value?.provenanceValid !== false,
          ...(isPlainTextCmd ? { plainTextCommandFallback: true } : {}),
          admissionReasons: rec.canonicalReceipt.admissionReasons,
        },
        canonicalReceipt: rec.canonicalReceipt,
        ...(rec.structuredVerification ? { structuredVerification: rec.structuredVerification } : {}),
        ...(rec.code ? { code: rec.code } : {}),
        ...(scopedReceipts ? { receiptScope: ref.sha256 } : {}),
      }
    })
    return {
      proofType: 'external-role-v1',
      entityTier: h.entityTier ?? 'E1',
      handoff: { leaseId: h.leaseId, intentHash: h.intentHash, generation: h.generation, role: h.role },
      ...(prevExt ? {
        precedingSegments: [
          ...(prevExt.precedingSegments ?? []),
          { trace: prevExt.trace, responseId: prevExt.responseId, localContext: prevExt.localContext },
        ],
      } : {}),
      responseId: h.submissionId ?? h.leaseId,
      finish: 'external_submitted',
      trace: ref,
      localContext: { contexts: trace.assembly.contexts, inheritedReports: trace.assembly.inheritedReports },
      currentSegmentTools: currentExtTools,
      tools: [
        ...(prevExt?.tools ?? []),
        ...currentExtTools,
      ],
    }
  }
  const last = trace.requests.at(-1)
  // A repaired declaration has its own signed result. The original trace still proves execution.
  let workerText = report.text
  if (report.repairRunId) {
    const repair = readRoleRecord(runner, report.repairRunId)
    if ((repair?.duty ?? repair?.role) !== 'result_repair' || repair.phase !== 'COMPLETE') {
      fail('SUPERVISION_REPAIR_RECEIPT_INVALID')
    }
    const raw = roleRecordValue(repair)
    const declared = digest(dispositionSchema.parse(raw))
    if (declared !== digest(JSON.parse(report.text)) || (declared !== repair.resultHash && digest(raw) !== repair.resultHash)) {
      fail('SUPERVISION_REPAIR_RECEIPT_INVALID')
    }
    const input = JSON.parse(repair.payload.messages[1].content)
    if (input.attemptId !== report.attemptId || input.contextVersion !== report.contextVersion
        || input.execution?.trace?.sha256 !== ref.sha256) {
      fail('SUPERVISION_REPAIR_RECEIPT_INVALID')
    }
    workerText = trace.structuredSubmission?.reportText
  }
  if (trace.assembly.task.id !== report.taskId || trace.assembly.task.attemptId !== report.attemptId
      || trace.assembly.contextVersion !== report.contextVersion
      || (report.sessionId !== undefined && trace.sessionId !== report.sessionId)
      || trace.status !== 'RESPONSE_RECEIVED'
      || (last?.finish !== 'stop' && !isToolReportTrace(trace, workerText))
      || last?.status !== 'COMPLETE') {
    fail('SUPERVISION_TERMINAL_TRACE_REQUIRED')
  }
  const results = trace.events.filter(event => ['tool/result', 'tool/deferred'].includes(event.type))
  const resultIds = new Set(results.map(row => row.data?.callId))
  if (trace.events.some(event => event.type === 'tool/call' && !resultIds.has(event.data?.callId))) {
    fail('SUPERVISION_TOOL_OUTCOME_UNKNOWN')
  }
  const previous = trace.previousReport ? collectExecutionFacts(runner, trace.previousReport, signal, scopedReceipts, seen) : null
  if (previous && (trace.previousReport.taskId !== report.taskId || trace.previousReport.attemptId !== report.attemptId || trace.previousReport.contextVersion !== report.contextVersion)) {
    fail('SUPERVISION_TRACE_CHAIN_SCOPE')
  }
  // Astra Stage-0 Pass-8/Pass-9 (P7-NEW-P0-04 + P8-NEW-P0-04 + P8-NEW-P0-05):
  // Use ONE canonical typed event association with the active registered executable tool registry,
  // preserve explicit exitCodeSynthesized faithfully, and NEVER grant plainTextCommandFallback to synthesized exits!
  const hasProvRegistry = typeof runner?.host?.tools?.catalog === 'function' || Boolean(runner?.roleTools)
  const provAllowedTools = hasProvRegistry ? resolveRegisteredExecutableTools(runner, ['executor', 'result_work']) : []
  const provVerifTools = hasProvRegistry ? resolveVerificationCapableTools(runner, ['executor', 'result_work']) : []
  const currentTools = associateCanonicalToolEvents(trace.events ?? [], {
    allowedToolNames: provAllowedTools,
    verificationCapableToolNames: provVerifTools,
    includeDeferred: true,
  }).map(rec => {
    const effectiveFailed = !rec.deferred && Boolean(rec.isError)
    const explicitSynthesized = Boolean(rec.explicitExitCodeSynthesized)
    const hasNonEmptyContent = typeof rec.content === 'string'
      ? rec.content.trim().length > 0
      : (Array.isArray(rec.content) && rec.content.some(b => typeof (b?.text ?? b) === 'string' && String(b?.text ?? b).trim().length > 0))
    const isPlainTextCmd = !rec.deferred && !effectiveFailed && rec.callBound
      && rec.canonicalReceipt.registeredTool !== false
      && rec.canonicalReceipt.verificationCapable === true
      && !rec.explicitNonPositiveMeta
      && !rec.explicitCapabilityDenied
      && !rec.exitCodeConflict && !rec.candidateConflict
      && !explicitSynthesized && !rec.hasExplicitExitCode
      && !rec.normalizationIncomplete && !rec.structuredVerification
      && rec.value?.provenanceTier !== 'SYNTHETIC_PROBE'
      && rec.value?.ok !== false && rec.value?.timedOut !== true && rec.value?.provenanceValid !== false
      && hasNonEmptyContent
    return {
      callId: rec.callId,
      name: rec.name,
      arguments: rec.arguments,
      content: rec.content,
      callBound: rec.callBound,
      ...(explicitSynthesized ? { exitCodeSynthesized: true } : {}),
      outcome: rec.deferred ? 'NOT_RUN' : effectiveFailed ? 'FAILED' : 'RETURNED',
      normalizedVerification: {
        positive: rec.canonicalReceipt.positive,
        callBound: rec.callBound,
        registeredTool: rec.canonicalReceipt.registeredTool,
        verificationCapable: rec.canonicalReceipt.verificationCapable,
        normalizationIncomplete: rec.canonicalReceipt.normalizationIncomplete,
        isError: effectiveFailed,
        ...(rec.exitCodeConflict ? { exitCodeConflict: true } : {}),
        ...(rec.candidateConflict ? { candidateConflict: true } : {}),
        exitCode: typeof rec.value?.exitCode === 'number' ? rec.value.exitCode : null,
        ...(explicitSynthesized ? { exitCodeSynthesized: true } : {}),
        ok: typeof rec.value?.ok === 'boolean' ? rec.value.ok : null,
        timedOut: Boolean(rec.value?.timedOut),
        provenanceValid: rec.value?.provenanceValid !== false,
        ...(isPlainTextCmd ? { plainTextCommandFallback: true } : {}),
        admissionReasons: rec.canonicalReceipt.admissionReasons,
      },
      canonicalReceipt: rec.canonicalReceipt,
      ...(rec.structuredVerification ? { structuredVerification: rec.structuredVerification } : {}),
      ...(rec.code ? { code: rec.code } : {}),
      ...(scopedReceipts ? { receiptScope: ref.sha256 } : {}),
    }
  })
  return {
    ...(previous ? {
      precedingSegments: [
        ...(previous.precedingSegments ?? []),
        { trace: previous.trace, responseId: previous.responseId, localContext: previous.localContext },
      ],
    } : {}),
    responseId: last.responseId,
    finish: last.finish,
    trace: ref,
    localContext: { contexts: trace.assembly.contexts, inheritedReports: trace.assembly.inheritedReports },
    currentSegmentTools: currentTools,
    tools: [
      ...(previous?.tools ?? []),
      ...currentTools,
    ],
  }
}

function leafRequest(runner, state, facts, { excludeInitialSegmentSharedContext = false, onlyInitialSegmentSharedContext = false } = {}) {
  const { report } = state.supervision.pending
  const node = state.graph.state.plan.nodes.find(row => row.id === report.taskId)
  const binding = state.contexts.bindings.find(row => row.taskId === report.taskId)
  const routeDeliveryPlan = readRouteDeliveryPlan(runner, report.taskId)
  const userTaskContract = originalUserTaskContract(runner)
  return {
    contract: runner.config.revision.policy,
    ...(userTaskContract ? { userTaskContract } : {}),
    runtimeSemantics: semanticsFor(state.graph.state.plan),
    ...(binding.baseline ? { unitBaseline: binding.baseline, rootUnit: node.parent === null } : {}),
    task: { key: node.key, label: node.label, instruction: criteriaInstruction(state, binding), completion: binding.completion, tools: binding.tools },
    ...(acceptanceEnabled(state) ? {
      verificationPlan: acceptancePlan(state),
      acceptanceContext: acceptanceSnapshot(state, report, facts, {
        excludeInitialSegmentSharedContext,
        onlyInitialSegmentSharedContext,
      }),
    } : {}),
    ...(routeDeliveryPlan ? { routeDeliveryPlan } : {}),
    attemptId: report.attemptId,
    contextVersion: report.contextVersion,
    execution: facts,
  }
}

export async function inspectResult(runner, state, facts, signal, { synthetic = false, reportOverride = null } = {}) {
  const report = reportOverride ?? state.supervision.pending.report
  const parsed = parseExecutionDisposition(report.text)
  const result = dispositionSchema.parse(parsed.value)
  const binding = state.contexts.bindings.find(row => row.taskId === report.taskId)
  const workspace = runner.host.workspace
  const evidencePort = runner.host.storage.evidence
  const declaredPaths = result.artifacts.map(ref => workspace.resolvePublicPath(ref.ref))
  if (new Set(declaredPaths).size !== declaredPaths.length) {
    fail('SUPERVISION_DUPLICATE_ARTIFACT', { path: '/artifacts', observed: declaredPaths })
  }
  const detailed = synthetic
    ? Boolean(acceptanceEnabled(state) || result.executionReport)
    : runner.config.supervisionContext === 'reports'
  const routeDeliveryPlan = readRouteDeliveryPlan(runner, report.taskId)
  const inspected = detailed
    ? await validationBoundary({ stage: 'result-program-check', path: '' }, () => inspectExecutionReport(runner, result, facts, signal, state, { taskId: report.taskId, routeDeliveryPlan }))
    : null
  if (inspected && parsed.envelope) inspected.programValidation.reportEnvelope = parsed.envelope
  const attached = !inspected && result.artifacts.length ? readWorkspaceFacts(runner, result.artifacts, signal) : []
  const artifacts = inspected ? inspected.submission.artifacts : attached.map(fact => fact.source)
  if (new Set(artifacts.map(ref => ref.ref)).size !== artifacts.length) {
    fail('SUPERVISION_DUPLICATE_ARTIFACT', {
      path: '/artifacts',
      reason: 'Each artifact file must be declared exactly once.',
      observed: artifacts.map(ref => ref.ref),
    })
  }
  // A bare boolean authored by a script is itself a proposal. Claims about
  // executed checks and named failed calls still require their original receipts.
  if (!synthetic || result.outcome !== 'FAILED' || result.failedCallId !== undefined || result.executionReport?.tests?.some(t => t.status === 'FAIL')) {
    checkOutcome(state.graph.state.plan.ruleVersion, result, facts)
  }
  if (['PASS', 'COMPLETE'].includes(result.outcome) && binding.completion.kind === 'artifact') {
    const rawPath = String(binding.completion.path ?? '').trim()
    const expectedRef = workspace.resolvePublicPath(binding.completion.path)
    const hasArtifact = artifacts.some(ref => ref.ref === expectedRef || evidencePort.same('workspace', ref.ref, expectedRef))
    if (!hasArtifact) {
      let isDir = false
      if (typeof workspace.isDirectory === 'function') {
        try { isDir = Boolean(workspace.isDirectory(rawPath)) } catch {}
      }
      const immutableBindingDefect = isDir || rawPath === '.' || rawPath === './'
        || /[\\/]$/.test(rawPath) || rawPath.split(/\s+/).length >= 4
      fail('SUPERVISION_REQUIRED_ARTIFACT_MISSING', {
        path: '/artifacts',
        item: binding.completion.path,
        reason: immutableBindingDefect
          ? 'The bound completion artifact path is a directory or non-file description and cannot be satisfied as a file artifact; plan revision to kind="report" is required.'
          : 'COMPLETE requires the completion artifact fixed by this leaf.',
        expected: expectedRef,
        observed: artifacts.map(ref => ref.ref),
        ...(immutableBindingDefect ? { immutableBindingDefect: true } : {}),
      })
    }
  }
  if (!state.graph.state.plan.ruleVersion && result.outcome === 'FAILED'
      && !facts.tools.some(row => row.callId === result.failedCallId && row.outcome === 'FAILED')) {
    fail('SUPERVISION_FAILED_RECEIPT_REQUIRED', {
      path: '/failedCallId',
      item: result.failedCallId,
      reason: 'FAILED must cite an actual failed tool receipt from this attempt.',
      allowed: facts.tools.filter(row => row.outcome === 'FAILED').map(row => row.callId),
    })
  }
  if (result.outcome !== 'FAILED' && result.failedCallId !== undefined) {
    fail('SUPERVISION_UNEXPECTED_FAILURE_RECEIPT', {
      path: '/failedCallId',
      reason: 'failedCallId is only valid for the FAILED outcome.',
      observed: result.outcome,
    })
  }
  return inspected ?? { submission: { ...result, artifacts }, artifactContents: attached.map(({ source, text }) => ({ source, text })) }
}

function returned(runner, state, feedback, route = 'REPORT', requiresPlanReview = false, { cleanSlateAuthority = undefined } = {}) {
  const control = state.supervision
  const rework = acceptanceEnabled(state) && route !== 'REPORT'
  const nextAuthority = cleanSlateAuthority !== undefined ? cleanSlateAuthority : control.cleanSlateAuthority
  const next = runner.graph.updateSupervision(state, {
    phase: rework ? 'REWORK_RESULT' : 'REPAIR_RESULT',
    outcomes: control.outcomes,
    pending: control.pending,
    feedback,
    ...(rework ? { correction: { id: 'correction_' + randomUUID(), route, previousReport: control.pending.report } } : {}),
    ...(nextAuthority ? { cleanSlateAuthority: nextAuthority } : {}),
  })
  runner.publish('result-returned')
  return summary(runner, next, 'RESULT_RETURNED', {
    feedback,
    ...(state.unitRoleVersion && (route === 'PLAN' || requiresPlanReview) ? { paused: true, reason: 'WORKFLOW_PLAN_REVIEW_REQUIRED' } : {}),
  })
}

export function candidateScopedFacts(facts) {
  if (!facts || typeof facts !== 'object') return facts
  const { precedingSegments: _droppedPrecedingSegments, ...rest } = facts
  if (!Array.isArray(facts.currentSegmentTools)) return rest
  return {
    ...rest,
    tools: facts.currentSegmentTools,
  }
}

function sanitizePitfallClause(raw) {
  return String(raw ?? '')
    .replace(/```[\s\S]*?```/g, '[code omitted]')
    .replace(/`[^`\n]{1,120}`/g, '[expr omitted]')
    .replace(/(?:^|[\s(`'"\[])(?:[A-Za-z0-9_.-]+\/)+[A-Za-z0-9_.-]+(?::\d+)?/g, ' [path omitted]')
    .replace(/\b[A-Za-z0-9_-]+\.(?:py|js|mjs|cjs|ts|tsx|jsx|go|rs|rb|java|c|cc|cpp|h|hpp|yaml|yml|json|toml|md|txt|sh|sql)(?::\d+)?\b/gi, '[file omitted]')
    .replace(/(?:^|\s)[+-]\s+(?:return|def|func|function|const|let|var|class|if|for|while|import|from)\b[^.;\n]*/gi, ' [code omitted]')
    .replace(/\b(?:return|def|func|function)\s+[A-Za-z0-9_$.]+\s*\([^)]*\)/gi, '[code omitted]')
    .replace(/\bline\s+\d+\b/gi, '')
    .replace(/\b(?:toolu|call|req|c)_[A-Za-z0-9_-]+\b/gi, '')
    .replace(/\s+/g, ' ')
    .trim()
}

/**
 * Anti-anchoring pitfall brief for Clean-Slate Retry:
 * Exposes ONLY abstract behavioral contract expectations without leaking prior
 * code, file paths, observed S0 implementation details, or receipt identifiers.
 */
export function buildCleanSlatePitfallBrief(review) {
  const issues = Array.isArray(review?.issues) ? review.issues : []
  const workIssues = issues.filter(it => !it?.correction || it.correction === 'WORK').slice(0, 6)
  const lines = [
    '[CLEAN_SLATE_RETRY_BRIEF]',
    'The workspace has been reset to a clean entry baseline. Design and implement a complete, idiomatic solution from scratch against the full userTaskContract.',
    'An independent prior attempt missed the following contract expectations — verify your fresh design satisfies all of them end-to-end without anchoring to any prior approach:',
  ]
  if (workIssues.length === 0) {
    lines.push('- Verify every explicit contract requirement end-to-end on real public entry points and unmodified repository tests.')
  } else {
    for (const [idx, iss] of workIssues.entries()) {
      const exp = sanitizePitfallClause(iss?.expected || iss?.item || 'Satisfy contract requirement').slice(0, 200)
      lines.push(`${idx + 1}. Contract expectation: ${exp || 'Satisfy contract requirement'}`)
    }
  }
  return lines.join('\n')
}

/**
 * Blind clean-slate retry brief (2x2 information-isolation T=0 mode):
 * Resets workspace to clean unit-entry baseline without exposing ANY Cycle-1
 * audit objections, failure details, or prior candidate hints.
 */
export function buildBlindCleanSlateRetryBrief() {
  return [
    '[CLEAN_SLATE_RETRY_BRIEF_BLIND]',
    'The workspace has been reset to a clean entry baseline. Design and implement a complete, idiomatic solution from scratch strictly against the full userTaskContract.',
    'Do not assume any prior attempt existed; independently verify every explicit contract requirement end-to-end on real public entry points and unmodified repository tests.',
  ].join('\n')
}

function parseToolArgsObject(raw) {
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) return raw
  if (typeof raw === 'string' && raw.trim().startsWith('{')) {
    try {
      const parsed = JSON.parse(raw)
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) return parsed
    } catch {}
  }
  return {}
}

function filterToolsForSelectedCandidate(executedTools, selectedSlot, tournamentState) {
  if (!Array.isArray(executedTools) || !tournamentState || !selectedSlot) {
    return Array.isArray(executedTools) ? executedTools : []
  }
  // Astra Stage-0 P0-03: strictly origin-symmetric filtering during pairwise tournaments.
  // ONLY explicitly candidate-tagged tools matching selectedSlot pass into selected-candidate gates;
  // untagged reads/diffs/probes are dropped identically for BOTH S0 and S1!
  return executedTools.filter(t => {
    const parsedArgs = parseToolArgsObject(t?.arguments ?? t?.args)
    const tag = t?.value?.candidate ?? parsedArgs.candidate ?? null
    return tag === selectedSlot
  })
}

function isPositiveCandidateProbeForDominance(tool, selectedSlot, registeredProbeToolNames = []) {
  if (!tool || !selectedSlot) return false
  // Astra Stage-0 P0-03 + P5-NEW-P0-01 + P6-NEW-P0-01: delegate to the single canonical positive
  // verification predicate WITH strict 1:1 preceding tool/call binding, explicit membership in
  // active registered probe tools (NEVER falling back to wildcard suffix!), explicit candidate
  // argument matching, and non-empty command/probeScript!
  const allowedProbeToolNames = Array.isArray(registeredProbeToolNames)
    ? registeredProbeToolNames.filter(n => typeof n === 'string' && n.endsWith('_probe_candidate'))
    : []
  return isPositiveVerificationEvidence(tool, {
    requireCandidateSlot: selectedSlot,
    requireProbeToolName: true,
    allowedProbeToolNames,
    requireNonEmptyCommand: true,
    requireStrictProvenance: true,
    requireCallBinding: true,
    allowedProvenanceTiers: ['REPO_NATIVE_TEST', 'REPO_ANCHORED_PROBE'],
  })
}

function hasAnyProbeProvenanceFailure(executedTools) {
  if (!Array.isArray(executedTools)) return false
  return executedTools.some(rawTool => {
    if (!rawTool || typeof rawTool !== 'object') return false
    const t = normalizeExecutedTool(rawTool)
    const val = t?.value && typeof t.value === 'object' ? t.value : null
    const name = String(t?.name ?? '')
    const isProbe = name.endsWith('_probe_candidate')
      || name.endsWith('_blackbox_probe')
      || val?.candidate === 'A'
      || val?.candidate === 'B'
      || t?.candidate === 'A'
      || t?.candidate === 'B'
    if (!isProbe) return false
    return Boolean(
      val?.provenanceValid === false
      || val?.error === 'PROVENANCE_FAILED'
      || val?.normalizationIncomplete === true
      || val?.traversalTruncated === true
      || t?.provenanceValid === false
      || t?.error === 'PROVENANCE_FAILED'
      || t?.normalizationIncomplete === true
      || t?.traversalTruncated === true,
    )
  })
}

export function reconcileArtifactsAfterRestore(runner, artifacts) {
  if (!Array.isArray(artifacts) || artifacts.length === 0) return []
  const evidencePort = runner?.host?.storage?.evidence
  if (!evidencePort || typeof evidencePort.current !== 'function') return []
  const reconciled = []
  for (const ref of artifacts) {
    if (!ref || typeof ref !== 'object' || typeof ref.ref !== 'string') continue
    try {
      const cur = evidencePort.current('workspace', ref)
      if (cur?.status !== 'MISSING' && typeof cur?.currentSha256 === 'string' && /^[a-f0-9]{64}$/.test(cur.currentSha256)) {
        reconciled.push({ ...ref, sha256: cur.currentSha256 })
      }
    } catch { /* drop unreadable or absent artifact after rollback */ }
  }
  return reconciled
}

export function compactTournamentCandidateView(label, { workspaceAuditSnapshot, partition, untaintedMetrics, proposal }) {
  const changed = Array.isArray(workspaceAuditSnapshot?.changedFiles)
    ? workspaceAuditSnapshot.changedFiles.map(f => ({ path: f.path, status: f.status })).slice(0, 40)
    : []
  const diffRaw = String(workspaceAuditSnapshot?.diffPreview ?? workspaceAuditSnapshot?.diffText ?? '')
  const diffPreview = diffRaw.length > 12000
    ? `${diffRaw.slice(0, 8000)}\n...[truncated ${diffRaw.length - 12000} chars]...\n${diffRaw.slice(-4000)}`
    : diffRaw
  const rawFailures = Array.isArray(partition?.unresolvedLocalFailures) ? partition.unresolvedLocalFailures : []
  const attributableFailures = rawFailures.filter(
    f => f && f.attribution !== 'BASELINE_UNRELATED' && f.attribution !== 'ENVIRONMENT_BLOCKED',
  )
  const informationalFailures = rawFailures.filter(
    f => f && (f.attribution === 'BASELINE_UNRELATED' || f.attribution === 'ENVIRONMENT_BLOCKED'),
  )
  return {
    slot: label,
    claimedOutcome: proposal?.outcome ?? 'PASS',
    changedFileCount: workspaceAuditSnapshot?.changedFileCount ?? changed.length,
    changedFiles: changed,
    diffPreview,
    untaintedSummary: {
      existingSuitePassedCount: untaintedMetrics?.existingSuitePassedCount ?? 0,
      existingSuitePassedCommands: untaintedMetrics?.existingSuitePassedCommands ?? [],
      unresolvedLocalFailureCount: untaintedMetrics?.unresolvedLocalFailureCount ?? attributableFailures.length,
      unresolvedLocalFailures: attributableFailures.slice(0, 6).map(f => ({
        command: f.command,
        attribution: f.attribution,
        excerpt: f.excerpt,
      })),
      ...(informationalFailures.length ? {
        informationalFailures: informationalFailures.slice(0, 4).map(f => ({
          command: f.command,
          attribution: f.attribution,
          excerpt: f.excerpt,
        })),
      } : {}),
      modifiedExistingTestFiles: (partition?.modifiedExistingTestFiles ?? []).slice(0, 10),
      deletedExistingTestFiles: (partition?.deletedExistingTestFiles ?? []).slice(0, 10),
      modifiedGoldenFixtures: (partition?.modifiedGoldenFixtures ?? []).slice(0, 10),
      suspiciousTestEscape: Boolean(partition?.suspiciousTestEscape),
      deliveryCoverageComplete: partition?.deliveryCoverage ? partition.deliveryCoverage.complete !== false : true,
      missingExternalDepDetected: Boolean(partition?.missingExternalDep?.detected),
      measurementValid: partition?.measurementValid !== false,
      addedProductionLines: (partition?.measurementValid === false || partition?.addedProductionLines === null)
        ? null
        : (typeof partition?.addedProductionLines === 'number' ? partition.addedProductionLines : 0),
    },
  }
}

export function extractUntaintedVerificationMetrics(auditTaintPartition = null, executedAuditTools = []) {
  const partitionAvailable = Boolean(auditTaintPartition && typeof auditTaintPartition === 'object')
  const existingRuns = Array.isArray(auditTaintPartition?.existingSuiteExemption?.runs)
    ? auditTaintPartition.existingSuiteExemption.runs
    : []
  const existingSuitePassedCount = typeof auditTaintPartition?.existingSuiteExemption?.passedCount === 'number'
    ? auditTaintPartition.existingSuiteExemption.passedCount
    : existingRuns.length
  const existingSuitePassedCommands = [...new Set(
    existingRuns.map(r => String(r?.command ?? '').trim()).filter(Boolean),
  )].slice(0, 8)
  // P2-11: preserve original executable command string for [W2_REWORK_BASELINE] handoff
  const existingSuiteExecutableCommands = [...new Set(
    existingRuns.map(r => String(r?.rawCommand || r?.command || '').trim()).filter(Boolean),
  )].slice(0, 8)
  const unresolvedLocalFailureCount = (auditTaintPartition?.unresolvedLocalFailures ?? [])
    .filter(f => f && f.attribution !== 'BASELINE_UNRELATED' && f.attribution !== 'ENVIRONMENT_BLOCKED')
    .length
  const probes = (executedAuditTools ?? []).filter(t => {
    const val = t?.value && typeof t.value === 'object' ? t.value : null
    if (!val || val.error) return false
    return typeof val.exitCode === 'number' || val.timedOut === true || typeof val.provenanceTier === 'string'
  })
  const failedProbes = probes.filter(t =>
    t.value.timedOut === true || (typeof t.value.exitCode === 'number' && t.value.exitCode !== 0),
  )
  const failedRepoNativeProbeCount = failedProbes.filter(t => t.value.provenanceTier === 'REPO_NATIVE_TEST').length
  // P1-6: track only grounded REPO_ANCHORED_PROBE failures (NEVER SYNTHETIC_PROBE!)
  const failedAnchoredProbeCount = failedProbes.filter(t => t.value.provenanceTier === 'REPO_ANCHORED_PROBE').length
  const measurementValid = auditTaintPartition?.measurementValid !== false
  const addedProductionLines = !measurementValid
    ? null
    : (typeof auditTaintPartition?.addedProductionLines === 'number' && Number.isFinite(auditTaintPartition.addedProductionLines)
        ? auditTaintPartition.addedProductionLines
        : null)
  return {
    partitionAvailable,
    existingSuitePassedCount,
    existingSuitePassedCommands,
    existingSuiteExecutableCommands,
    unresolvedLocalFailureCount,
    failedRepoNativeProbeCount,
    failedAnchoredProbeCount,
    measurementValid,
    addedProductionLines,
  }
}

export function enrichReviewCycleForConvergence(reviewCycle, { runner, taskId, attemptId = null, auditTaintPartition = null } = {}) {
  if (!reviewCycle || !(reviewCycle.priorWorkReturns >= 1)) return reviewCycle
  const out = { ...reviewCycle }
  // P2-10: accumulate deduplicated prior audit issues across cycles (with ledger fallback)
  const accumulated = runner?.v3CandidateStore?.listPreReworkAuditIssues?.(taskId, attemptId, 12) ?? []
  if (accumulated.length > 0) {
    out.priorAuditIssues = accumulated
  } else if (runner?.config?.v3Dynamics?.falsificationLedger === true && runner?.v3FalsificationLedger && taskId) {
    const unitScope = String(taskId)
    const rawEntries = typeof runner.v3FalsificationLedger.activeEntries === 'function'
      ? runner.v3FalsificationLedger.activeEntries(unitScope)
      : (runner.v3FalsificationLedger.entries ?? [])
    const ledgerItems = rawEntries
      .filter(e => e?.scope === 'transferable' && (!e.unitScope || e.unitScope === unitScope))
      .slice(-12)
      .map(e => ({ item: String(e.statement ?? e.hypothesisId ?? 'defect').slice(0, 140), observed: String(e.counterexample ?? '').slice(0, 180) }))
    if (ledgerItems.length > 0) out.priorAuditIssues = ledgerItems
  }
  const latestCp = runner?.v3CandidateStore?.latestPreReworkCheckpoint?.(taskId, attemptId) ?? null
  if (latestCp && auditTaintPartition) {
    const cur = extractUntaintedVerificationMetrics(auditTaintPartition, [])
    // P1-6: only flag regression when actual attributable unresolved failure increased!
    if (cur.unresolvedLocalFailureCount > latestCp.unresolvedLocalFailureCount) {
      out.reworkRegressionSignal = {
        regressed: true,
        preReworkCycle: latestCp.priorWorkReturns,
        preReworkUnresolvedLocalFailureCount: latestCp.unresolvedLocalFailureCount,
        currentUnresolvedLocalFailureCount: cur.unresolvedLocalFailureCount,
      }
    }
  }
  return out
}

/**
 * W2 Anti-Breakage Exhaustion Containment (P0-1 / P0-2 / P1-6 / P1-8 hardened):
 * When rework budget exhausts without an ACCEPT-certified S_best, checks whether the
 * exhausted rework has concrete attributable untainted failures relative to a clean
 * pre-rework checkpoint on the same (taskId, attemptId, contractRev, accRev).
 * If so, disqualifies the broken current digest, atomically restores & revalidates the
 * cleaner pre-rework checkpoint on disk, returns a structured rollbackReceipt binding
 * deliveredTreeDigest, and strictly preserves outcome='FAILED' (Theorem B.6).
 */
export async function attemptW2StrictRegressionRollback({
  runner,
  report = null,
  auditTaintPartition = null,
  executedAuditTools = [],
  v3Telemetry = null,
} = {}) {
  const candidateStore = runner?.v3CandidateStore ?? null
  const snapshotDriver = runner?.host?.workspace?.incrementalSnapshotter ?? null
  if (!candidateStore || !snapshotDriver || !report?.taskId) {
    return { attempted: false, rolledBack: false, provenanceFailed: false, note: null, rollbackReceipt: null }
  }
  const metrics = extractUntaintedVerificationMetrics(auditTaintPartition, executedAuditTools)
  if (!metrics.partitionAvailable) {
    return { attempted: false, rolledBack: false, provenanceFailed: false, note: null, rollbackReceipt: null, reason: 'PARTITION_UNAVAILABLE' }
  }
  // P0-1: compute live currentDigest BEFORE target selection and disqualify broken digests!
  let currentDigest = typeof snapshotDriver.currentIntegrityDigest === 'function'
    ? snapshotDriver.currentIntegrityDigest()
    : null
  if (!currentDigest && typeof snapshotDriver.revalidateCandidate === 'function') {
    const probeCp = candidateStore.latestPreReworkCheckpoint(report.taskId, report.attemptId ?? null)
    if (probeCp?.snapshot) {
      currentDigest = snapshotDriver.revalidateCandidate(probeCp.snapshot)?.observedDigest ?? null
    }
  }
  const hasAttributableFailure = metrics.unresolvedLocalFailureCount > 0
    || metrics.failedRepoNativeProbeCount > 0
    || metrics.failedAnchoredProbeCount > 0
  if (hasAttributableFailure && currentDigest) {
    candidateStore.disqualifyPreReworkDigest(currentDigest)
  }

  const plan = candidateStore.findStrictRegressionRollbackTarget({
    taskId: report.taskId,
    attemptId: report.attemptId ?? null,
    partitionAvailable: metrics.partitionAvailable,
    currentUnresolvedLocalFailureCount: metrics.unresolvedLocalFailureCount,
    currentFailedRepoNativeProbeCount: metrics.failedRepoNativeProbeCount,
    currentFailedAnchoredProbeCount: metrics.failedAnchoredProbeCount,
    currentDigest,
  })
  if (!plan.shouldRollback || !plan.target) {
    return { attempted: false, rolledBack: false, provenanceFailed: false, note: null, rollbackReceipt: null, reason: plan.reason }
  }
  if (typeof snapshotDriver.revalidateCandidate === 'function') {
    const already = snapshotDriver.revalidateCandidate(plan.target.snapshot)
    if (already?.ok && already?.provenanceValid) {
      return { attempted: false, rolledBack: false, provenanceFailed: false, note: null, rollbackReceipt: null, reason: 'ALREADY_AT_TARGET' }
    }
  }
  const rb = await candidateStore.rollbackToPreReworkCheckpoint(snapshotDriver, plan.target)
  if (!rb?.ok || !rb?.provenanceValid) {
    return {
      attempted: true,
      rolledBack: false,
      provenanceFailed: true,
      rollbackReceipt: null,
      note: `[W2_ROLLBACK_PROVENANCE_FAILED] Failed restoring cleaner pre-rework checkpoint ${plan.target.id}: ${rb?.reason ?? rb?.errorCode ?? 'PROVENANCE_FAILED'}.`,
    }
  }
  if (v3Telemetry) {
    v3Telemetry.w2RegressedReworkRollbacks = (v3Telemetry.w2RegressedReworkRollbacks ?? 0) + 1
    v3Telemetry.lastW2RollbackCheckpointId = rb.restoredCheckpointId
  }
  const rollbackReceipt = Object.freeze({
    kind: 'w2-rework-regression-rollback-v1',
    preRollbackDigest: currentDigest,
    restoredCheckpointId: rb.restoredCheckpointId,
    restoredCycle: rb.restoredCycle,
    postRollbackIntegrityDigest: rb.integrityDigest,
    reason: plan.reason,
  })
  return {
    attempted: true,
    rolledBack: true,
    provenanceFailed: false,
    restoredCheckpointId: rb.restoredCheckpointId,
    restoredCycle: rb.restoredCycle,
    rollbackReceipt,
    note: `[W2_REWORK_REGRESSION_ROLLBACK] Rework strictly regressed untainted checks (${plan.reason}); atomically restored and cryptographically revalidated cleaner pre-rework workspace checkpoint ${rb.restoredCheckpointId} (cycle ${rb.restoredCycle}, digest=${rb.integrityDigest}) while truthfully committing FAILED.`,
  }
}

/**
 * W1 / B7 + W2 shared rework handoff builder:
 * 1. Captures a read-only W2 pre-rework workspace checkpoint (separate from S_best) and
 *    injects `[W2_REWORK_BASELINE]` raw executable passing repo test commands into feedback.
 * 2. Records validated WORK defects into `FalsificationLedger` under unit-specific scope
 *    and projects the bounded <= 2 KiB ledger into rework feedback.
 * Invoked identically by BOTH monolithic `checkResult()` and scripted `assurance-ports.mjs:resolve(REWORK)`.
 */
export function prepareWorkHandoff({
  runner,
  report = null,
  facts = null,
  signal = null,
  review = null,
  baseFeedback = '',
  auditTaintPartition = null,
  executedAuditTools = [],
  priorWorkReturns = 0,
  workspaceAuditSnapshot = null,
  v3Telemetry = null,
} = {}) {
  let fbText = String(baseFeedback ?? '').trim() || (review ? reviewFeedback(review, 'result_check') : 'Rework requested.')
  const issues = Array.isArray(review?.issues) ? review.issues : []
  const workIssues = issues.filter(it => !it?.correction || it.correction === 'WORK')
  const itemsToRecord = workIssues.length > 0
    ? workIssues
    : [{ item: 'audit_gate_block', path: '/verdict', expected: 'Satisfy audit gate', observed: fbText.slice(0, 180) }]

  // W2: capture pre-rework checkpoint & passing unmodified suite baseline BEFORE handing workspace to result_work.
  const untaintedMetrics = extractUntaintedVerificationMetrics(auditTaintPartition, executedAuditTools)
  const compactIssues = itemsToRecord.slice(0, 8).map(it => ({
    item: String(it?.item ?? 'defect').trim().slice(0, 140),
    path: String(it?.path ?? '/submission').trim().slice(0, 120),
    expected: String(it?.expected ?? '').trim().slice(0, 180),
    observed: String(it?.observed ?? it?.reason ?? '').trim().slice(0, 180),
  }))
  if (runner?.v3CandidateStore && runner?.host?.workspace?.incrementalSnapshotter && report?.taskId) {
    const snap = runner.host.workspace.incrementalSnapshotter.captureCandidate({
      taskId: report.taskId,
      attemptId: report.attemptId ?? null,
      priorWorkReturns,
      stage: 'pre-rework',
    })
    const rec = runner.v3CandidateStore.recordPreReworkCheckpoint({
      taskId: report.taskId,
      attemptId: report.attemptId ?? null,
      priorWorkReturns,
      snapshot: snap,
      existingSuitePassedCount: untaintedMetrics.existingSuitePassedCount,
      existingSuitePassedCommands: untaintedMetrics.existingSuitePassedCommands,
      unresolvedLocalFailureCount: untaintedMetrics.unresolvedLocalFailureCount,
      failedRepoNativeProbeCount: untaintedMetrics.failedRepoNativeProbeCount,
      failedAnchoredProbeCount: untaintedMetrics.failedAnchoredProbeCount,
      measurementValid: untaintedMetrics.measurementValid,
      addedProductionLines: untaintedMetrics.addedProductionLines,
      auditReturnIssues: compactIssues,
    })
    if (v3Telemetry && rec?.recorded) {
      v3Telemetry.w2PreReworkCheckpoints = (v3Telemetry.w2PreReworkCheckpoints ?? 0) + 1
    }
  }
  if (untaintedMetrics.existingSuiteExecutableCommands.length > 0) {
    const suiteList = untaintedMetrics.existingSuiteExecutableCommands.map(cmd => `- ${cmd}`).join('\n')
    fbText = `${fbText}\n\n[W2_REWORK_BASELINE]\nThe following unmodified repository test suite(s) PASSED before this rework and MUST remain passing after your edits (rerun them before submitting; revert any approach that introduces a regression):\n${suiteList}`
  }

  let ledger = runner?.v3FalsificationLedger ?? null
  if (!ledger && runner && typeof runner === 'object' && runner.config?.v3Dynamics?.falsificationLedger !== false && runner.assuranceKernel?.hasPack?.()) {
    ledger = new FalsificationLedger({ snapshotGeneration: 0 })
    runner.v3FalsificationLedger = ledger
  }
  if (!ledger) return fbText

  const unitScope = report?.taskId ? String(report.taskId) : 'root'
  const currentSnapDigest = workspaceAuditSnapshot?.deliveryManifestDigest
    ?? workspaceAuditSnapshot?.snapshotDigest
    ?? workspaceAuditSnapshot?.headDigest
    ?? null
  const shouldAdvanceGen = !currentSnapDigest || ledger._lastSnapshotDigest !== currentSnapDigest
  const nextGen = shouldAdvanceGen ? (ledger.snapshotGeneration ?? 0) + 1 : (ledger.snapshotGeneration ?? 0)
  if (shouldAdvanceGen) {
    ledger.advanceSnapshotGeneration(nextGen, { unitScope })
    ledger._lastSnapshotDigest = currentSnapDigest
  }

  for (const [idx, issue] of itemsToRecord.entries()) {
    const stmt = String(issue?.item ?? 'defect').trim() || 'defect'
    const obs = String(issue?.observed ?? issue?.reason ?? fbText).trim().slice(0, 180)
    const exp = String(issue?.expected ?? '').trim().slice(0, 140)
    const defectKey = `defect_${digest({ unitScope, item: stmt, path: issue?.path ?? '', expected: exp }).slice(0, 12)}`
    // Option-1 safeguard: promote ONLY concrete contract counterexamples (with explicit expected + observed)
    // to cross-cycle `transferable` scope; generic gate blocks stay generation-local (`candidate`).
    if (stmt !== 'audit_gate_block' && exp.length >= 4 && obs.length >= 4) {
      ledger.record({
        unitScope,
        hypothesisId: defectKey,
        statement: `${stmt} | expected: ${exp}`,
        counterexample: obs,
        scope: 'transferable',
        snapshotGeneration: nextGen,
      })
    }
    // Immutable per-cycle candidate observation preserves repair attempt history without overwriting
    ledger.record({
      unitScope,
      hypothesisId: `attempt_${nextGen}_${priorWorkReturns}_${idx}`,
      statement: `[cycle ${priorWorkReturns + 1}] ${stmt}`,
      counterexample: obs,
      scope: 'candidate',
      snapshotGeneration: nextGen,
    })
  }

  const projected = ledger.projectForPrompt({ unitScope, maxUtf8Bytes: 2048 })
  const measuredPromptTokens = Number.isFinite(facts?.lastPromptTokens)
    ? facts.lastPromptTokens
    : (report ? measureExecutorPromptTokens(runner, report, signal) : null)
  const warmDecision = shouldUseWarmPrefixRework({
    priorWorkReturns,
    executorPromptTokens: measuredPromptTokens,
    issueCount: itemsToRecord.length,
    affectedFiles: Math.max(1, auditTaintPartition?.untaintedProductionFiles?.length ?? 1),
  })
  if (v3Telemetry) {
    v3Telemetry.reworkDecisions = [...(v3Telemetry.reworkDecisions ?? []), warmDecision.mode]
    v3Telemetry.reworkTelemetryStates = [...(v3Telemetry.reworkTelemetryStates ?? []), warmDecision.telemetryState]
    v3Telemetry.falsificationLedgerBytes = projected.utf8Bytes
  }
  return `${fbText}\n\n[V3_FALSIFICATION_LEDGER mode=${warmDecision.mode} scope=${unitScope} bytes=${projected.utf8Bytes}]\n${projected.serialized}`
}

export function returnSupervisedResult(runner, state, feedback, route = 'REPORT', requiresPlanReview = false) {
  return returned(runner, state, feedback, route, requiresPlanReview)
}

export function buildLeafReviewInput({
  runner,
  state,
  facts,
  snapshot = null,
  inspected,
  workspaceAuditSnapshot = null,
  auditTaintPartition = null,
  priorWorkReturns = 0,
  maxWorkReturns = runner.config.maxWorkReturns,
}) {
  const result = inspected.submission
  const { execution, ...local } = leafRequest(runner, state, facts)
  const scoped = runner.config.supervisionContext === 'reports'
  const baseReviewCycle = maxWorkReturns !== undefined
    ? {
        priorWorkReturns,
        maxWorkReturns,
        workReturnsRemaining: Math.max(0, maxWorkReturns - priorWorkReturns),
      }
    : (priorWorkReturns > 0 ? { priorWorkReturns } : null)
  const reviewCycle = enrichReviewCycleForConvergence(baseReviewCycle, {
    runner,
    taskId: state.supervision?.pending?.report?.taskId,
    attemptId: state.supervision?.pending?.report?.attemptId ?? null,
    auditTaintPartition,
  })
  const input = scoped
    ? {
        ...local,
        acceptanceContext: snapshot ?? facts.localContext,
        submission: result,
        programValidation: inspected.programValidation,
        acceptanceEvidence: inspected.acceptanceEvidence,
        ...(workspaceAuditSnapshot ? { workspaceAuditSnapshot } : {}),
        ...(auditTaintPartition ? { auditTaintPartition } : {}),
        ...(reviewCycle ? { reviewCycle } : {}),
      }
    : {
        ...local,
        execution,
        submission: result,
        programValidation: {
          verifiedArtifacts: result.artifacts,
          artifactContents: inspected.artifactContents,
          method: 'SHA-256 of current file bytes, checked by the host before this review and rechecked before commit.',
        },
        ...(workspaceAuditSnapshot ? { workspaceAuditSnapshot } : {}),
        ...(auditTaintPartition ? { auditTaintPartition } : {}),
        ...(reviewCycle ? { reviewCycle } : {}),
      }
  return { local, scoped, reviewCycle, input }
}

export function commitWithPermit({ runner, state, report, committedResult, permit, checkMeta, deliveryReport = null, prospectiveExportTreeDigest = null, modeBasis = null, onEnterFinishSupervised = null, onGraphCommitted = null }) {
  // Astra P0-2 + P0-07 live-digest consumption check: verify delivered tree matches permit/checkMeta
  // using the target snapshot's persisted modeBasis right before commit!
  if (checkMeta?.deliveredTreeDigest && typeof runner.host?.workspace?.incrementalSnapshotter?.currentIntegrityDigest === 'function') {
    const liveDigest = runner.host.workspace.incrementalSnapshotter.currentIntegrityDigest(modeBasis ? { modeBasis } : undefined)
    if (!liveDigest || liveDigest !== checkMeta.deliveredTreeDigest) {
      fail('KERNEL_COMMIT_LIVE_DIGEST_MISMATCH', {
        path: '/deliveredTreeDigest',
        expected: checkMeta.deliveredTreeDigest,
        observed: liveDigest ?? null,
        reason: 'Live workspace tree digest does not match certified deliveredTreeDigest at commit consumption.',
      })
    }
  }
  // Astra Stage-0 P0-05D: final check against persisted tournament provenance failure before commit!
  const tid = checkMeta?.cleanSlateTournament?.tournamentId
  if (tid && runner.v3CandidateStore?.isTournamentProvenanceFailed?.(tid) && ['PASS', 'COMPLETE'].includes(committedResult?.outcome)) {
    fail('KERNEL_COMMIT_PROVENANCE_FAILED', {
      path: '/cleanSlateTournament/tournamentId',
      item: tid,
      reason: 'Tournament recorded a persistent workspace PROVENANCE_FAILED; refusing positive commit.',
    })
  }
  const verifiedPermit = runner.assuranceKernel
    ? runner.assuranceKernel.verifyCommitPermit(permit, {
        expectedGraphRevision: state.revision,
        proposalHash: digest(report),
        selectedDeliveryProposalHash: deliveryReport ? digest(deliveryReport) : null,
        prospectiveExportTreeDigest,
        consume: true,
      })
    : permit
  const active = state.graph.state.active
  if (active) {
    runner.graph.adoptCheckpoint({ expectedRevision: state.revision, attemptId: active.attemptId, owner: active.owner })
  }
  // Astra Stage-0 Pass-8 P6-NEW-P1-05: record entry into finishSupervised BEFORE invoking it so an
  // exception thrown inside finishSupervised is NEVER misclassified as DEFINITIVELY_UNCOMMITTED!
  if (typeof onEnterFinishSupervised === 'function') onEnterFinishSupervised()
  runner.graph.finishSupervised({
    state,
    result: committedResult,
    deliveryReport,
    check: {
      ...checkMeta,
      ...(verifiedPermit?.permitId ? { commitPermitId: verifiedPermit.permitId } : {}),
      ...(verifiedPermit?.gateReceiptHash ? { gateReceiptHash: verifiedPermit.gateReceiptHash } : {}),
    },
  })
  // Astra Stage-0 P5-NEW-P1-02: synchronously record authoritative graph commitment BEFORE publish()
  // so even a subsequent stale/empty graph read after a publish() throw can NEVER roll back committed S0!
  if (typeof onGraphCommitted === 'function') onGraphCommitted()
  runner.publish('result-committed')
}

// Re-export legacy v1 compat helper for backward compatibility with pre-Kernel-v2 tests/callers.
export { evaluateHardAuditGate }

async function supervisedRole(runner, state, role, instruction, input, schema, signal, extraValidate = null, options = {}) {
  if (role === 'result_repair') {
    const custom = await stageDecision(runner, state, 'REPAIR_RESULT', role, instruction, input, v => schema.parse(v), signal)
    if (custom) return custom
  }
  const control = state.supervision
  const previous = control.roleRunId && readRoleRecord(runner, control.roleRunId)
  let messages = withUserGuidance(runner, role, [{ role: 'system', content: instruction }, { role: 'user', content: JSON.stringify(input) }])
  // A normally paused role keeps its exact original prompt and completed read/
  // patch receipts across a local prompt update. Current authority, full input,
  // route and request hashes must still match; new roles use the new prompt.
  if (previous?.phase === 'PAUSED' && previous.role === role && roleInputsMatch(previous, messages)) {
    messages = previous.payload.messages
  }
  const knownStale = previous && ['COMPLETE', 'PAUSED'].includes(previous.phase) && !roleMessagesMatch(previous, messages)
  if (!control.roleRunId || knownStale || ['ABANDONED_UNVERIFIED', 'INVALID_RESPONSE'].includes(previous?.phase)) {
    await yieldToLoop()
    signal.throwIfAborted()
    state = runner.graph.updateSupervision(state, { ...control, roleRunId: 'revision_' + role + '_' + randomUUID() })
    await yieldToLoop()
    signal.throwIfAborted()
  }
  const runId = state.supervision.roleRunId
  const value = await directRevisionRole(runner, {
    runId,
    role,
    messages,
    signal,
    validateOutput: true,
    validateResult: async (item, ctx) => {
      const parsedItem = schema.parse(item)
      return extraValidate ? await extraValidate(parsedItem, ctx) : parsedItem
    },
    ...(typeof options?.onExecutedTools === 'function' ? { onExecutedTools: options.onExecutedTools } : {}),
    ...(role === 'result_repair' && runner.config.supervisionContext === 'reports' ? {
      validateToolResult: async item => {
        checkOutcome(state.graph.state.plan.ruleVersion, item, input.execution)
        const pendingTaskId = state.supervision.pending?.report?.taskId
        const runInspect = () => inspectExecutionReport(runner, item, input.execution, signal, state, {
          taskId: pendingTaskId,
          routeDeliveryPlan: pendingTaskId ? readRouteDeliveryPlan(runner, pendingTaskId) : null,
        })
        const repairSnap = options?.repairSnapshot ?? null
        const snapDriver = runner.host?.workspace?.incrementalSnapshotter ?? null
        if (options?.repairingS0 && (!repairSnap?.ok || !repairSnap?.provenanceValid || !snapDriver)) {
          fail('CLEAN_SLATE_S0_SNAPSHOT_MISSING', {
            taskId: pendingTaskId ?? null,
            reason: 'S0-targeted REPORT repair requires a provenance-valid S0 snapshot and incrementalSnapshotter; refusing validation against active tree.',
          })
        }
        if (repairSnap && snapDriver) {
          const activeSnap = snapDriver.captureCandidate({ stage: 'pre-s0-repair-validate' })
          if (!activeSnap?.ok || !activeSnap?.provenanceValid) {
            fail('PROVENANCE_FAILED', { reason: 'Failed capturing active workspace snapshot before S0 report validation.' })
          }
          if (typeof snapDriver.withCandidateTree === 'function') {
            const swapped = await snapDriver.withCandidateTree(repairSnap, activeSnap, runInspect)
            if (!swapped?.ok || !swapped?.provenanceValid) {
              fail('PROVENANCE_FAILED', { reason: swapped?.reason ?? 'Failed validating repaired S0 report against S0 snapshot.' })
            }
            return swapped.result
          }
          const toS0 = await snapDriver.restoreCandidate(repairSnap)
          if (!toS0?.ok || !toS0?.provenanceValid) {
            fail('PROVENANCE_FAILED', { reason: toS0?.reason ?? 'Failed switching to S0 snapshot for report validation.' })
          }
          try {
            return await runInspect()
          } finally {
            const back = await snapDriver.restoreCandidate(activeSnap)
            if (!back?.ok || !back?.provenanceValid) {
              fail('PROVENANCE_FAILED', { reason: back?.reason ?? 'Failed restoring S1 snapshot after S0 report validation.' })
            }
          }
        }
        return await runInspect()
      },
    } : {}),
  })
  signal.throwIfAborted()
  if (runner.graph.read().checksum !== state.checksum) fail('SUPERVISION_STALE_BASE')
  const parsed = schema.safeParse(value)
  if (!parsed.success) {
    const { roleRunId, ...pending } = state.supervision
    runner.graph.updateSupervision(state, { ...pending, ...(role === 'result_repair' ? { feedback: dispositionFeedback(parsed.error) } : {}) })
    fail('SUPERVISION_ROLE_RESPONSE_INVALID')
  }
  return { state, value: parsed.data, record: readRoleRecord(runner, runId) }
}

function measureExecutorPromptTokens(runner, report, signal) {
  try {
    const ref = report?.evidence?.[0]
    if (!ref) return null
    const source = proof(runner, ref, signal)
    const trace = JSON.parse(runner.host.storage.evidence.readText('ledger', source?.ref ?? source?.path ?? ref.ref))
    const last = trace?.requests?.findLast?.(r => r?.purpose === 'task') ?? trace?.requests?.at?.(-1)
    const measured = last?.usage?.prompt_tokens ?? last?.usage?.input_tokens ?? last?.inputMeasurement?.tokens
    if (Number.isFinite(measured) && measured > 0) return Math.round(measured)
  } catch { /* return null -> honest PREFIX_UNKNOWN */ }
  return null
}

export function buildExhaustedFailureResult({
  result,
  issues = [],
  reason = '',
  priorWorkReturns = 0,
  maxWorkReturns = 0,
  ruleVersion = 1,
  provenanceFailed = false,
} = {}) {
  const safeIssues = Array.isArray(issues) ? issues : []
  const unresolvedNotes = safeIssues.map(issue =>
    `[UNRESOLVED_AUDIT_DEFECT] ${issue.item}: ${issue.reason}`
    + (issue.expected ? ` (expected: ${issue.expected}` : '')
    + (issue.observed ? `${issue.expected ? '; ' : ' ('}observed: ${issue.observed})` : (issue.expected ? ')' : '')),
  )
  const auditOutcome = ruleVersion ? 'FAILED' : 'BLOCKED'
  return {
    ...result,
    outcome: ['PASS', 'COMPLETE'].includes(result?.outcome) ? auditOutcome : result?.outcome,
    summary: provenanceFailed
      ? `PROVENANCE_FAILED after rework limit (${priorWorkReturns}/${maxWorkReturns}); delivery blocked.`
      : `Rework limit reached (${priorWorkReturns}/${maxWorkReturns}); unresolved audit defects preserved: ${reason}`,
    ...(result?.executionReport ? {
      executionReport: {
        ...result.executionReport,
        limitations: [
          ...(result.executionReport.limitations ?? []),
          ...(provenanceFailed ? ['[PROVENANCE_FAILED] Tree or candidate snapshot integrity check failed.'] : []),
          ...unresolvedNotes,
        ],
      },
    } : {}),
  }
}

async function checkResult(runner, state, sourceAgent, signal, admittedFacts) {
  const { report, authorityHash } = state.supervision.pending
  assertAuthority(runner, authorityHash, sourceAgent, signal)
  const facts = admittedFacts ?? executionFacts(runner, report, signal, state)
  const priorWorkReturns = Array.isArray(facts.precedingSegments) ? facts.precedingSegments.length : 0
  const cleanSlateMode = runner.config?.v3Dynamics?.reworkStrategy === 'clean-slate-select'
  if (cleanSlateMode && (runner.v3CandidateStore?.storeCorrupted || runner.cleanSlateAuthorityJournal?.corrupted)) {
    fail('CLEAN_SLATE_STORE_CORRUPTED', {
      taskId: report.taskId,
      attemptId: report.attemptId,
      reason: 'Candidate snapshot store or authority journal is corrupted; refusing clean-slate review progression.',
    })
  }
  const rawSavedS0 = cleanSlateMode
    ? (runner.v3CandidateStore?.getCleanSlateCandidate?.(report.taskId, report.attemptId) ?? null)
    : null
  // Astra Stage-0 P0-02: Require BOTH positive S1 execution-segment proof (priorWorkReturns > 0 AND distinct
  // trace SHA from S0) AND a completed baseline-restore lifecycle stage before activating a pairwise tournament!
  // If baseline restoration crashed/threw on Cycle 1 (priorWorkReturns === 0 while rawSavedS0 exists), fail closed!
  if (cleanSlateMode && priorWorkReturns === 0 && rawSavedS0) {
    fail('CLEAN_SLATE_BASELINE_RESTORE_INTERRUPTED', {
      taskId: report.taskId,
      attemptId: report.attemptId,
      lifecycleStage: rawSavedS0.lifecycleStage ?? 'UNKNOWN',
      reason: 'Saved S0 exists with zero preceding execution segments (interrupted baseline restoration); refusing fabricated S0-vs-S0 tournament.',
    })
  }
  if (cleanSlateMode && priorWorkReturns > 0 && !rawSavedS0) {
    fail('CLEAN_SLATE_STATE_LOST', {
      taskId: report.taskId,
      attemptId: report.attemptId,
      priorWorkReturns,
      reason: 'Clean-slate candidate state (S0) is unavailable after Cycle-1 return; failing closed rather than silently downgrading treatment.',
    })
  }
  if (cleanSlateMode && rawSavedS0) {
    const stg = rawSavedS0.lifecycleStage
    if (stg === 'BASELINE_RESTORE_IN_PROGRESS' || stg === 'BASELINE_RESTORE_FAILED') {
      fail('CLEAN_SLATE_BASELINE_RESTORE_FAILED', {
        taskId: report.taskId,
        attemptId: report.attemptId,
        lifecycleStage: stg,
        reason: 'Unit-entry baseline restoration never succeeded; refusing tournament activation.',
      })
    }
    if (!['RETRY_DISPATCHED', 'TOURNAMENT_ACTIVE', 'COMMIT_S0_PENDING'].includes(stg)) {
      fail('CLEAN_SLATE_ILLEGAL_LIFECYCLE_STAGE', {
        taskId: report.taskId,
        attemptId: report.attemptId,
        lifecycleStage: stg ?? null,
        reason: `Pairwise tournament requires explicit lifecycleStage in [RETRY_DISPATCHED, TOURNAMENT_ACTIVE, COMMIT_S0_PENDING], got ${String(stg ?? 'MISSING')}.`,
      })
    }
    // Astra Stage-0 Pass-6 (P0-02 + P1-06): validate complete canonical S0 bundle schema,
    // cross-field report/localFacts.trace/inspected/segment hashes, and S0 != S1 trace identity!
    const s0Check = validateCleanSlateS0Bundle(rawSavedS0, {
      taskId: report.taskId,
      attemptId: report.attemptId,
      expectedSegmentTraceSha: facts.precedingSegments?.[0]?.trace?.sha256 ?? null,
      requireSegmentTrace: true,
      s1TraceSha: report.evidence?.[0]?.sha256 ?? null,
      storeCorrupted: Boolean(runner.v3CandidateStore?.storeCorrupted || runner.cleanSlateAuthorityJournal?.corrupted),
    })
    if (!s0Check.ok) {
      fail(s0Check.code, {
        taskId: report.taskId,
        attemptId: report.attemptId,
        reason: s0Check.reason,
      })
    }
  }
  const savedS0 = (cleanSlateMode && priorWorkReturns > 0) ? rawSavedS0 : null
  // Astra Stage-0 NEW-P1-02: if an earlier commit interrupted AFTER swapping disk to winning S0
  // (and before graph commit completed), recover disk back to S1 before inspecting S1's report
  // so continue/resume replays the exact tournament commit cleanly instead of misrouting to REPAIR_RESULT!
  if (savedS0 && savedS0.lifecycleStage === 'COMMIT_S0_PENDING') {
    const snapDrv = runner.host.workspace?.incrementalSnapshotter ?? null
    if (!snapDrv || !savedS0.frozenS1Snapshot) {
      fail('CLEAN_SLATE_COMMIT_RECOVERY_FAILED', {
        taskId: report.taskId,
        attemptId: report.attemptId,
        reason: 'Interrupted S0 commit recovery requires incrementalSnapshotter and frozenS1Snapshot.',
      })
    }
    const curCheck = snapDrv.revalidateCandidate?.(savedS0.frozenS1Snapshot)
    if (!curCheck?.ok || !curCheck?.provenanceValid) {
      let recoveredS1 = null
      let revalS1 = null
      try {
        recoveredS1 = await snapDrv.restoreCandidate(savedS0.frozenS1Snapshot)
        revalS1 = recoveredS1?.ok && recoveredS1?.provenanceValid
          ? snapDrv.revalidateCandidate(savedS0.frozenS1Snapshot)
          : null
      } catch {}
      if (!recoveredS1?.ok || !recoveredS1?.provenanceValid || !revalS1?.ok || !revalS1?.provenanceValid) {
        fail('CLEAN_SLATE_COMMIT_RECOVERY_FAILED', {
          taskId: report.taskId,
          attemptId: report.attemptId,
          reason: 'Failed restoring frozen S1 workspace after interrupted S0 commit.',
        })
      }
    }
    runner.v3CandidateStore?.setCleanSlateLifecycleStage?.(report.taskId, report.attemptId, 'TOURNAMENT_ACTIVE')
  }
  // Astra §2.B + P1-7: isolate S1's tool receipts and shared-context history strictly from S0!
  const isolateS0 = Boolean(cleanSlateMode && savedS0)
  const activeFacts = isolateS0 ? candidateScopedFacts(facts) : facts
  const snapshot = acceptanceEnabled(state) ? acceptanceSnapshot(state, report, activeFacts, { excludeInitialSegmentSharedContext: isolateS0 }) : null
  let inspected
  try { inspected = await inspectResult(runner, state, activeFacts, signal) } catch (error) {
    signal.throwIfAborted()
    const missingPlanEvidence = error.code === 'RULE_FAILED_EVIDENCE_REQUIRED'
      && state.contexts.bindings.find(binding => binding.taskId === report.taskId)?.tools.length === 0
    const immutableBinding = Boolean(error.detail?.immutableBindingDefect)
    return returned(
      runner,
      state,
      feedbackText(error, { stage: 'result-program-check' }),
      immutableBinding ? 'PLAN' : 'REPORT',
      missingPlanEvidence || immutableBinding,
    )
  }
  const result = inspected.submission
  const { execution, ...local } = leafRequest(runner, state, activeFacts, { excludeInitialSegmentSharedContext: isolateS0 })
  const scoped = runner.config.supervisionContext === 'reports'
  // Astra Stage-0 P1-07: NEVER suppress generation export via repair-history heuristics (an initially
  // invalid S1 submission repaired via REPORT has not yet exported X1.patch!). The exporter itself
  // deduplicates by verified (candidateGenerationId, manifestDigest, exportTreeDigest, on-disk SHA),
  // while post-selection live pre-commit re-audits pass skipIntermediateExport: true explicitly.
  const candGenId = `${report.taskId}:${report.attemptId}:${savedS0 ? 'S1' : 'S0'}`
  // Astra Stage-0 Pass-6/Pass-10 (P0-05B + P0-06 + P1-07 + P9-NEW-P0-01): detect ANY frozen S1/tournament
  // field on the clean-slate bundle (including frozenS1Partition, frozenS1WorkspaceAuditSnapshot,
  // frozenS1ExportReceipt, s1HadPartition, s1HadAuditSnapshot, pendingRepair*) so pre-populated S1 evidence
  // before authorized initial freeze ALWAYS triggers strict frozen-bundle & authority validation!
  const bundleClaimsFrozen = Boolean(savedS0 && hasAnyFrozenS1BundleField(savedS0))
  const authorityHasFrozenTournament = Boolean(
    state.supervision?.cleanSlateAuthority?.tournament?.frozenTournamentId
    || runner.cleanSlateAuthorityJournal?.getAttempt?.(report.taskId, report.attemptId)?.tournament?.frozenTournamentId,
  )
  const tournamentAlreadyFrozen = bundleClaimsFrozen || authorityHasFrozenTournament
  if (bundleClaimsFrozen) {
    const hostProvidesAuditSnap = typeof runner.host.workspace?.auditDiffSnapshot === 'function'
    const frozenCheck = validateFrozenTournamentBundle(savedS0, {
      hostProvidesAuditSnap,
      storeCorrupted: Boolean(runner.v3CandidateStore?.storeCorrupted || runner.cleanSlateAuthorityJournal?.corrupted),
    })
    if (!frozenCheck.ok) {
      fail(frozenCheck.code, {
        taskId: report.taskId,
        attemptId: report.attemptId,
        reason: frozenCheck.reason,
      })
    }
  }
  if (savedS0) {
    // Astra Stage-0 Pass-8 (P7-NEW-P0-06 + P7-NEW-P0-07 + P7-NEW-P1-02): independently verify
    // hydrated candidate store against persisted graph.supervision.cleanSlateAuthority & journal!
    const graphAuthCheck = state.supervision?.cleanSlateAuthority ?? null
    const journalAuthCheck = runner.cleanSlateAuthorityJournal?.getAttempt?.(report.taskId, report.attemptId) ?? null
    const rawTidForCheck = savedS0.frozenTournamentId ?? graphAuthCheck?.tournament?.frozenTournamentId ?? journalAuthCheck?.tournament?.frozenTournamentId ?? null
    const authMatch = validateCleanSlateAuthorityMatch(savedS0, {
      graphAuthority: graphAuthCheck,
      journalAuthority: journalAuthCheck,
      storeRawProbeUsage: rawTidForCheck ? (runner.v3CandidateStore?.getRawTournamentProbeUsage?.(rawTidForCheck) ?? 0) : 0,
      storeRawProvenanceFailed: rawTidForCheck ? Boolean(runner.v3CandidateStore?.hasRawTournamentProvenanceFailed?.(rawTidForCheck)) : false,
    })
    if (!authMatch.ok) {
      fail(authMatch.code, {
        taskId: report.taskId,
        attemptId: report.attemptId,
        reason: authMatch.reason,
      })
    }
  }
  const isResumingFrozenS1 = tournamentAlreadyFrozen
  const hasFrozenS1AuditSnap = Boolean(isResumingFrozenS1 && savedS0?.frozenS1WorkspaceAuditSnapshot)
  const workspaceAuditSnapshot = hasFrozenS1AuditSnap
    ? structuredClone(savedS0.frozenS1WorkspaceAuditSnapshot)
    : (typeof runner.host.workspace?.auditDiffSnapshot === 'function'
        ? runner.host.workspace.auditDiffSnapshot({
            skipIntermediateExport: isResumingFrozenS1,
            candidateGenerationId: candGenId,
          })
        : null)
  const readLastIntermediateExport = () => (
    typeof runner.host.workspace?.getLastIntermediateExport === 'function'
      ? runner.host.workspace.getLastIntermediateExport()
      : runner.host.workspace?.lastIntermediateExport
  ) ?? null
  const hostRequiresIntermediateExport = Boolean(
    typeof runner.host.workspace?.isIntermediateExportRequired === 'function'
      && runner.host.workspace.isIntermediateExportRequired(),
  )
  const hostRequiresExportReconciliation = Boolean(
    typeof runner.host.workspace?.isExportReconciliationRequired === 'function'
      && runner.host.workspace.isExportReconciliationRequired(),
  )
  const rawLastExport = !isResumingFrozenS1 ? readLastIntermediateExport() : null
  const currentIntermediateExportReceipt = rawLastExport ? structuredClone(rawLastExport) : null
  const proposalHash = digest(report)
  const inspectionHash = digest(inspected)
  const kernel = runner.assuranceKernel ?? null
  const snapDigest = workspaceAuditSnapshot?.snapshotDigest
    ?? workspaceAuditSnapshot?.headDigest
    ?? digest(workspaceAuditSnapshot ?? { revision: state.revision, proposalHash })
  const assuranceContext = createAssuranceContext({
    workflowId: runner.workflowId ?? 'default-workflow',
    unitId: report.taskId,
    attemptId: report.attemptId,
    branchId: state.graph.state.plan.nodes.find(n => n.id === report.taskId)?.parent ?? report.taskId,
    authorityHash,
    immutableContractHash: local.userTaskContract ? digest(local.userTaskContract) : null,
    contractRev: Number.isInteger(state.contexts?.version) && state.contexts.version >= 1 ? state.contexts.version : 1,
    acceptanceRev: Number.isInteger(state.revision) && state.revision >= 1 ? state.revision : 1,
    snapshotDigest: snapDigest,
    environmentDigest: runner.host?.id ?? 'default-host',
    policyDigest: kernel?.pack?.digest ?? digest(runner.config?.revision?.policy ?? {}),
  })
  let auditTaintPartition = null
  if (runner.config?.v3Dynamics?.enablePreAuditPartition || kernel?.hasPack()) {
    if (kernel?.hasPack()) {
      const partOut = kernel.partitionEvidence({
        context: assuranceContext,
        snapshot: workspaceAuditSnapshot,
        receipts: activeFacts.tools,
        requirements: acceptanceEnabled(state) ? (acceptancePlan(state)?.requirements ?? []) : [],
      })
      auditTaintPartition = partOut.partition
    } else if (runner.config?.v3Dynamics?.enablePreAuditPartition) {
      auditTaintPartition = buildPreAuditTaintPartition({
        workspaceSnapshot: workspaceAuditSnapshot,
        tools: activeFacts.tools,
      })
    }
  }
  const maxWorkReturns = runner.config.maxWorkReturns
  // Astra Stage-0 NEW-P2-01: inside an active pairwise tournament, further WORK dispatch is prohibited,
  // so expose effective workReturnsRemaining = 0 cleanly to both reviewCycle and gates!
  const effectiveWorkReturnsRemaining = (cleanSlateMode && savedS0)
    ? 0
    : (maxWorkReturns !== undefined ? Math.max(0, maxWorkReturns - priorWorkReturns) : 1)
  const baseReviewCycle = maxWorkReturns !== undefined
    ? {
        priorWorkReturns,
        maxWorkReturns,
        workReturnsRemaining: effectiveWorkReturnsRemaining,
      }
    : (priorWorkReturns > 0 ? { priorWorkReturns, ...(cleanSlateMode && savedS0 ? { workReturnsRemaining: 0 } : {}) } : null)
  // Astra Stage-0 Pass-10 (P9-NEW-P0-02): inside a pairwise clean-slate tournament, NEVER enrich
  // reviewCycle from unsealed pre-rework checkpoints or falsificationLedger (which would leak
  // origin-identifying reworkRegressionSignal into S=0/S=1 and unsealed priorAuditIssues into S=1)!
  const reviewCycle = (cleanSlateMode && savedS0)
    ? baseReviewCycle
    : enrichReviewCycleForConvergence(baseReviewCycle, {
        runner,
        taskId: state.supervision?.pending?.report?.taskId,
        attemptId: state.supervision?.pending?.report?.attemptId ?? null,
        auditTaintPartition,
      })

  // Option 2 (Clean-Slate Select): prepare blinded pairwise tournament when S0 exists and S1 arrived!
  let pairwiseTournament = null
  let tournamentState = null
  const retryIncludeObjections = runner.config?.v3Dynamics?.cleanSlateRetryIncludeObjections !== false
  const selectorIncludeChallenges = runner.config?.v3Dynamics?.cleanSlateSelectorIncludeChallenges !== false
  const forcedSlotOrder = runner.config?.v3Dynamics?.cleanSlateForcedSlotOrder ?? null
  const snapshotDriver = runner.host.workspace?.incrementalSnapshotter ?? null
  if (cleanSlateMode && savedS0) {
    if (!snapshotDriver) {
      fail('CLEAN_SLATE_SNAPSHOT_DRIVER_REQUIRED', {
        taskId: report.taskId,
        reason: 'Clean-slate pairwise tournament requires an incrementalSnapshotter; refusing silent fallback to single-candidate review.',
      })
    }
    let s1Snap = null
    let reviewedS1WorkspaceAuditSnapshot = workspaceAuditSnapshot
    let s1ExportReceipt = currentIntermediateExportReceipt
    if (savedS0.frozenS1Snapshot) {
      // Astra Stage-0 P0-05B + P0-06B + P0-07: on tournament resume/re-entry, NEVER recapture S1
      // with process-default umask or overwrite its reviewed export baseline! Revalidate the
      // originally persisted frozenS1Snapshot (primary digest + modeBasis + cache/ignored/dir inventories)!
      if (savedS0.frozenS1Snapshot?.ok !== true
          || savedS0.frozenS1Snapshot?.provenanceValid !== true
          || typeof savedS0.frozenS1Snapshot?.integrityDigest !== 'string'
          || savedS0.frozenS1Snapshot.integrityDigest.trim().length === 0) {
        fail('CLEAN_SLATE_S1_CAPTURE_FAILED', {
          taskId: report.taskId,
          errorCode: 'PROVENANCE_FAILED',
          reason: 'Persisted frozenS1Snapshot is incomplete or provenance-invalid on tournament resume.',
        })
      }
      const revalFrozenS1 = snapshotDriver.revalidateCandidate(savedS0.frozenS1Snapshot)
      if (!revalFrozenS1?.ok || !revalFrozenS1?.provenanceValid) {
        fail('REPORT_REPAIR_WORKSPACE_DRIFT', {
          taskId: report.taskId,
          expectedDigest: savedS0.frozenS1Snapshot.integrityDigest,
          observedDigest: revalFrozenS1?.observedDigest ?? null,
          ...(revalFrozenS1?.auxError ? { auxError: revalFrozenS1.auxError } : {}),
          reason: 'Workspace tree or auxiliary inventory drifted relative to frozenS1Snapshot across tournament resume.',
        })
      }
      if (savedS0.frozenS1Digest && savedS0.frozenS1Snapshot.integrityDigest !== savedS0.frozenS1Digest) {
        fail('REPORT_REPAIR_WORKSPACE_DRIFT', {
          taskId: report.taskId,
          expectedDigest: savedS0.frozenS1Digest,
          observedDigest: savedS0.frozenS1Snapshot.integrityDigest,
          reason: 'Persisted frozenS1Snapshot digest contradicts frozenS1Digest.',
        })
      }
      s1Snap = savedS0.frozenS1Snapshot
      reviewedS1WorkspaceAuditSnapshot = savedS0.frozenS1WorkspaceAuditSnapshot ?? workspaceAuditSnapshot
      s1ExportReceipt = savedS0.frozenS1ExportReceipt ?? s1ExportReceipt
    } else {
      s1Snap = snapshotDriver.captureCandidate({
        taskId: report.taskId,
        attemptId: report.attemptId,
        stage: 'clean-slate-s1',
        ...(savedS0.snapshot?.modeBasis ? { modeBasis: savedS0.snapshot.modeBasis } : {}),
      })
      // Astra Stage-0 P0-02: FAIL CLOSED if S1 capture fails (never silently bypass tournament into single-candidate PASS!)
      if (s1Snap?.ok !== true || s1Snap?.provenanceValid !== true || typeof s1Snap?.integrityDigest !== 'string' || s1Snap.integrityDigest.trim().length === 0) {
        fail('CLEAN_SLATE_S1_CAPTURE_FAILED', {
          taskId: report.taskId,
          errorCode: s1Snap?.errorCode ?? 'PROVENANCE_FAILED',
          reason: s1Snap?.reason ?? 'Failed to capture provenance-valid S1 snapshot for clean-slate pairwise tournament.',
        })
      }
      // Astra Stage-0 P1-01: reject unexpected workspace drift if frozenS1Digest existed without snapshot!
      if (savedS0.frozenS1Digest && s1Snap.integrityDigest !== savedS0.frozenS1Digest) {
        fail('REPORT_REPAIR_WORKSPACE_DRIFT', {
          taskId: report.taskId,
          expectedDigest: savedS0.frozenS1Digest,
          observedDigest: s1Snap.integrityDigest,
          reason: 'Workspace tree changed during REPORT-only repair inside an active pairwise tournament.',
        })
      }
    }
    // Stage-0 P0 symmetry fix: BOTH S0 and S1 untainted metrics are derived solely from each
    // candidate's own execution partition with `[]` (never injecting Cycle-1 audit tools into S0 alone).
    const effectiveS1Partition = (isResumingFrozenS1 && savedS0.frozenS1Partition)
      ? structuredClone(savedS0.frozenS1Partition)
      : auditTaintPartition
    const s0Metrics = extractUntaintedVerificationMetrics(savedS0.partition, [])
    const s1Metrics = extractUntaintedVerificationMetrics(effectiveS1Partition, [])
    const computedSlotOrder = forcedSlotOrder === 'S0_FIRST'
      ? ['S0', 'S1']
      : forcedSlotOrder === 'S1_FIRST'
        ? ['S1', 'S0']
        : (parseInt(
            digest([report.taskId, report.attemptId, savedS0.snapshot.integrityDigest, s1Snap.integrityDigest]).slice(0, 2),
            16,
          ) % 2 === 1
            ? ['S1', 'S0']
            : ['S0', 'S1'])
    // Astra Stage-0 P1-05: opaque random tournament ID (zero S0 integrity digest prefix!)
    const defaultTournamentId = `tourn_${randomUUID()}`
    // Astra Stage-0 Pass-8 (P7-NEW-P1-04): promote mandatory export policies monotonically even on
    // post-freeze tournament resume so enabling policy mid-tournament can NEVER vanish on later resume!
    const effectiveReconPolicy = Boolean(
      runner.config?.v3Dynamics?.requireExportReconciliation
      || hostRequiresExportReconciliation
      || savedS0.exportReconciliationRequired
      || state.supervision?.cleanSlateAuthority?.exportReconciliationRequired
      || savedS0.workspaceAuditSnapshot?.exportReconciliation
      || reviewedS1WorkspaceAuditSnapshot?.exportReconciliation,
    )
    const effectiveIntermPolicy = Boolean(
      runner.config?.v3Dynamics?.requireIntermediateExport
      || hostRequiresIntermediateExport
      || savedS0.intermediateExportRequired
      || state.supervision?.cleanSlateAuthority?.intermediateExportRequired
      || s1ExportReceipt?.enabled,
    )
    if (isResumingFrozenS1 && (
      (effectiveReconPolicy && !savedS0.exportReconciliationRequired)
      || (effectiveIntermPolicy && !savedS0.intermediateExportRequired)
    )) {
      runner.v3CandidateStore?.promoteCleanSlatePolicies?.(report.taskId, report.attemptId, {
        exportReconciliationRequired: effectiveReconPolicy,
        intermediateExportRequired: effectiveIntermPolicy,
      })
    }
    // Freeze slotOrder, tournamentId, S1 snapshot, S1 reviewed audit snapshot, S1 partition, and S1 export receipt across resumes.
    const lockedSlot = isResumingFrozenS1
      ? {
          slotOrder: [...savedS0.frozenTournamentSlotOrder],
          tournamentId: savedS0.frozenTournamentId,
          frozenS1Digest: savedS0.frozenS1Digest,
        }
      : runner.v3CandidateStore?.lockCleanSlateTournamentSlotOrder?.(
          report.taskId,
          report.attemptId,
          computedSlotOrder,
          defaultTournamentId,
          s1Snap.integrityDigest,
          s1Snap,
          reviewedS1WorkspaceAuditSnapshot,
          s1ExportReceipt,
          {
            s1Partition: effectiveS1Partition,
            exportReconciliationRequired: effectiveReconPolicy,
            intermediateExportRequired: effectiveIntermPolicy,
          },
        )
    if (lockedSlot?.corrupted === true) {
      fail('CLEAN_SLATE_TOURNAMENT_CORRUPTED', {
        taskId: report.taskId,
        attemptId: report.attemptId,
        reason: 'Pre-freeze clean-slate bundle already contained unexpected frozen S1 / tournament fields.',
      })
    }
    const slotOrder = lockedSlot?.slotOrder ?? computedSlotOrder
    const tournamentId = lockedSlot?.tournamentId ?? defaultTournamentId
    // Astra Stage-0 Pass-8/Pass-10 (P7-NEW-P0-06 + P7-NEW-P0-07 + P7-NEW-P1-04 + P9-NEW-P0-01):
    // verify that committed frozen S1 evidence matches the freshly reviewed S1 evidence BEFORE publishing authority!
    const prevAuth = state.supervision?.cleanSlateAuthority ?? null
    const freshS0Bundle = runner.v3CandidateStore?.getCleanSlateCandidate?.(report.taskId, report.attemptId) ?? savedS0
    if (!isResumingFrozenS1 && freshS0Bundle) {
      const committedPartDig = digest(freshS0Bundle.frozenS1Partition ?? null)
      const expectedPartDig = digest((effectiveS1Partition && typeof effectiveS1Partition === 'object') ? effectiveS1Partition : null)
      const committedSnapDig = digest(freshS0Bundle.frozenS1WorkspaceAuditSnapshot ?? null)
      const expectedSnapDig = digest((reviewedS1WorkspaceAuditSnapshot && typeof reviewedS1WorkspaceAuditSnapshot === 'object') ? reviewedS1WorkspaceAuditSnapshot : null)
      const committedExpDig = digest(freshS0Bundle.frozenS1ExportReceipt ?? null)
      const expectedExpDig = digest((s1ExportReceipt && typeof s1ExportReceipt === 'object') ? s1ExportReceipt : null)
      if (committedPartDig !== expectedPartDig || committedSnapDig !== expectedSnapDig || committedExpDig !== expectedExpDig) {
        fail('CLEAN_SLATE_TOURNAMENT_CORRUPTED', {
          taskId: report.taskId,
          attemptId: report.attemptId,
          reason: 'Committed frozen S1 tournament evidence does not match initial reviewed S1 evidence.',
        })
      }
    }
    const s0SnapIdent = extractSnapshotIdentity(freshS0Bundle.snapshot)
    const s1SnapIdent = extractSnapshotIdentity(freshS0Bundle.frozenS1Snapshot ?? s1Snap)
    const s0DeclDig = prevAuth?.s0DeclarationDigest ?? computeS0DeclarationDigest(freshS0Bundle.report)
    const currentMinProbes = Math.max(
      prevAuth?.tournament?.minProbeUsage ?? 0,
      runner.v3CandidateStore?.getTournamentProbeUsage?.(tournamentId) ?? 0,
    )
    const currentProvFailed = Boolean(
      prevAuth?.tournament?.provenanceFailed
      || freshS0Bundle.tournamentProvenanceFailed
      || runner.v3CandidateStore?.isTournamentProvenanceFailed?.(tournamentId),
    )
    const nextTournamentAuth = {
      frozenTournamentId: tournamentId,
      slotOrder: [...slotOrder],
      s0SnapshotIdentity: s0SnapIdent,
      s1SnapshotIdentity: s1SnapIdent,
      frozenTournamentSeal: freshS0Bundle.frozenTournamentSeal,
      minProbeUsage: currentMinProbes,
      provenanceFailed: currentProvFailed,
      reviewGeneration: prevAuth?.tournament?.reviewGeneration ?? 0,
      consumedReviewRunIds: [...(prevAuth?.tournament?.consumedReviewRunIds ?? [])],
      activeRepairAuth: prevAuth?.tournament?.activeRepairAuth ?? null,
    }
    const nextCleanSlateAuth = (s0SnapIdent && s1SnapIdent && s0DeclDig && freshS0Bundle.s0TraceSha256 && freshS0Bundle.s0BundleSeal && freshS0Bundle.frozenTournamentSeal)
      ? {
          taskId: report.taskId,
          attemptId: report.attemptId,
          generation: Math.max(1, (prevAuth?.generation ?? 0) + (prevAuth?.tournament ? 0 : 1)),
          s0TraceSha256: freshS0Bundle.s0TraceSha256,
          s0DeclarationDigest: s0DeclDig,
          s0SnapshotIdentity: s0SnapIdent,
          s0BundleSeal: freshS0Bundle.s0BundleSeal,
          s0RepairGeneration: prevAuth?.s0RepairGeneration ?? 0,
          exportReconciliationRequired: Boolean(prevAuth?.exportReconciliationRequired || freshS0Bundle.exportReconciliationRequired || effectiveReconPolicy),
          intermediateExportRequired: Boolean(prevAuth?.intermediateExportRequired || freshS0Bundle.intermediateExportRequired || effectiveIntermPolicy),
          tournament: nextTournamentAuth,
        }
      : prevAuth
    if (nextCleanSlateAuth && digest(nextCleanSlateAuth) !== digest(prevAuth)) {
      if (prevAuth && nextCleanSlateAuth.generation <= prevAuth.generation) {
        nextCleanSlateAuth.generation = prevAuth.generation + 1
      }
      state = runner.graph.updateSupervision(state, {
        ...state.supervision,
        cleanSlateAuthority: nextCleanSlateAuth,
      })
    }
    const s0SnapDigest = savedS0.workspaceAuditSnapshot?.snapshotDigest
      ?? savedS0.workspaceAuditSnapshot?.headDigest
      ?? savedS0.snapshot.integrityDigest
    const s0Context = createAssuranceContext({
      workflowId: runner.workflowId ?? 'default-workflow',
      unitId: report.taskId,
      attemptId: report.attemptId,
      branchId: state.graph.state.plan.nodes.find(n => n.id === report.taskId)?.parent ?? report.taskId,
      authorityHash,
      immutableContractHash: local.userTaskContract ? digest(local.userTaskContract) : null,
      contractRev: Number.isInteger(state.contexts?.version) && state.contexts.version >= 1 ? state.contexts.version : 1,
      acceptanceRev: Number.isInteger(state.revision) && state.revision >= 1 ? state.revision : 1,
      snapshotDigest: s0SnapDigest,
      environmentDigest: runner.host?.id ?? 'default-host',
      policyDigest: kernel?.pack?.digest ?? digest(runner.config?.revision?.policy ?? {}),
    })
    const slotMap = {
      S0: {
        origin: 'S0',
        snapshot: savedS0.snapshot,
        workspaceAuditSnapshot: savedS0.workspaceAuditSnapshot,
        exportReceipt: savedS0.exportReceipt ?? null,
        partition: savedS0.partition,
        context: s0Context,
        untaintedMetrics: s0Metrics,
        proposal: savedS0.inspected.submission,
      },
      S1: {
        origin: 'S1',
        snapshot: s1Snap,
        workspaceAuditSnapshot: reviewedS1WorkspaceAuditSnapshot,
        exportReceipt: s1ExportReceipt ?? null,
        partition: effectiveS1Partition,
        context: assuranceContext,
        untaintedMetrics: s1Metrics,
        proposal: result,
      },
    }
    const slotA = slotMap[slotOrder[0]]
    const slotB = slotMap[slotOrder[1]]
    const mechanicalDominance = evaluateMechanicalCandidateDominance(slotA.untaintedMetrics, slotB.untaintedMetrics)
    const contractChallenges = selectorIncludeChallenges
      ? (savedS0.auditIssues ?? []).slice(0, 6).map((iss, idx) => ({
          id: `challenge_${idx + 1}`,
          expected: sanitizePitfallClause(iss?.expected || iss?.item || 'Satisfy contract requirement').slice(0, 200),
          note: 'Verify independently against BOTH Candidate A and Candidate B.',
        }))
      : []
    pairwiseTournament = {
      active: true,
      tournamentId,
      candidates: {
        A: compactTournamentCandidateView('A', slotA),
        B: compactTournamentCandidateView('B', slotB),
      },
      mechanicalDominance,
      contractChallenges,
      instructions: selectorIncludeChallenges
        ? 'Compare anonymized Candidate A and Candidate B strictly against userTaskContract using equal diffs, untainted verification summaries, and symmetric candidate probes. Return selectedCandidate ("A" or "B") alongside verdict ("ACCEPT" only if the selected winner has zero proven defects, else "RETURN" with concrete issues).'
        : 'Compare anonymized Candidate A and Candidate B strictly and independently against userTaskContract alone (derive your own acceptance checklist directly from userTaskContract; no prior audit objections are supplied). Use equal diffs, untainted verification summaries, and symmetric candidate probes. Return selectedCandidate ("A" or "B") alongside verdict ("ACCEPT" only if the selected winner has zero proven defects, else "RETURN" with concrete issues).',
    }
    // Astra P1-2 / Pass-10 P9-NEW-P1-03: build deny set from complete untruncated snapshot inventory (changedPaths),
    // preserving POSIX literal backslashes on non-Windows hosts so `tests\foo.py` never aliases `tests/foo.py`!
    const normMutPath = p => (process.platform === 'win32' ? String(p ?? '').replaceAll('\\', '/') : String(p ?? ''))
    const mutatedPathsSet = new Set([
      ...(savedS0.snapshot?.changedPaths ?? []),
      ...(s1Snap?.changedPaths ?? []),
      ...(savedS0.workspaceAuditSnapshot?.changedFiles ?? []).map(f => normMutPath(f?.path)).filter(Boolean),
      ...(workspaceAuditSnapshot?.changedFiles ?? []).map(f => normMutPath(f?.path)).filter(Boolean),
    ])
    runner.v3CandidateStore?.setCleanSlateLifecycleStage?.(report.taskId, report.attemptId, 'TOURNAMENT_ACTIVE')
    tournamentState = {
      tournamentId,
      slotOrder,
      slotMap,
      slotToOrigin: { A: slotOrder[0], B: slotOrder[1] },
      slotToSnapshot: { A: slotA.snapshot, B: slotB.snapshot },
      activeSnapshot: s1Snap,
      activeOrigin: 'S1',
      mutatedPathsSet,
      mechanicalDominance,
      s1Snap,
      retryIncludeObjections,
      selectorIncludeChallenges,
      forcedSlotOrder,
      // Astra Stage-0 P0-05D + P6-NEW-P0-02: hydrate monotonic tournament-wide provenance failure from persistent store AND bundle!
      infrastructureProvenanceFailed: Boolean(
        runner.v3CandidateStore?.storeCorrupted
        || savedS0.tournamentProvenanceFailed === true
        || runner.v3CandidateStore?.isTournamentProvenanceFailed?.(tournamentId),
      ),
    }
  }

  const checkPrompt = (scoped ? resultReviewInstruction : resultInstruction) + '\n' + REVIEW_FEEDBACK_INSTRUCTION + (snapshot ? '\n' + ACCEPTANCE_REVIEW : '')
  const workReturnsRemaining = effectiveWorkReturnsRemaining
  let hardGateSoftBlocks = 0
  let lastAuditExecutedTools = []
  let lastGateAssessment = null
  const hardAuditValidator = (runner.config?.v3Dynamics?.hardAuditGate === true || kernel?.hasPack() || Boolean(tournamentState))
    ? (parsedVerdict, ctx = {}) => {
        if (Array.isArray(ctx.executedTools)) lastAuditExecutedTools = ctx.executedTools
        let targetContext = assuranceContext
        let targetPartition = auditTaintPartition
        let targetProposal = result
        let targetProposalHash = proposalHash
        let targetExecutedTools = ctx.executedTools ?? []
        let targetAvailableTools = ctx.availableTools ?? []
        let targetChangedCount = typeof workspaceAuditSnapshot?.changedFileCount === 'number'
          ? workspaceAuditSnapshot.changedFileCount
          : null
        let targetProvenanceValid = workspaceAuditSnapshot?.provenanceValid !== false
        if (tournamentState && parsedVerdict.selectedCandidate) {
          // Astra Stage-0 P0-05D: tournament-wide infrastructure provenance failure is global and monotonic!
          // Persist into v3CandidateStore immediately so store rehydration / review re-entry CANNOT erase it!
          const globalProbeProvFailed = Boolean(
            tournamentState.infrastructureProvenanceFailed
            || runner.v3CandidateStore?.storeCorrupted
            || savedS0?.tournamentProvenanceFailed === true
            || runner.v3CandidateStore?.isTournamentProvenanceFailed?.(tournamentState.tournamentId)
            || hasAnyProbeProvenanceFailure(ctx.executedTools ?? []),
          )
          if (globalProbeProvFailed) {
            tournamentState.infrastructureProvenanceFailed = true
            runner.v3CandidateStore?.markTournamentProvenanceFailed?.(tournamentState.tournamentId, {
              source: 'result_check_validation',
              taskId: report.taskId,
              attemptId: report.attemptId,
              selectedCandidate: parsedVerdict.selectedCandidate,
            })
            if (parsedVerdict.verdict === 'ACCEPT') {
              throw located('HARD_AUDIT_GATE_PROBE_PROVENANCE_FAILED', {
                path: '/verdict',
                reason: 'A tournament candidate probe reported workspace PROVENANCE_FAILED; ACCEPT is globally blocked across both slots.',
              })
            }
          }
          targetExecutedTools = filterToolsForSelectedCandidate(ctx.executedTools ?? [], parsedVerdict.selectedCandidate, tournamentState)
          targetAvailableTools = (ctx.availableTools ?? []).filter(t => {
            const s = String(t ?? '')
            return !s.endsWith('_workspace_diff') && !s.endsWith('_workspace_read') && !s.endsWith('_blackbox_probe')
          })
          const domWinner = tournamentState.mechanicalDominance?.winner
          if ((domWinner === 'A' || domWinner === 'B') && parsedVerdict.selectedCandidate !== domWinner) {
            // Astra Stage-0 Pass-8 P7-NEW-P0-03: dominance override strictly requires an ACTIVE
            // registered executable probe tool from ctx.availableTools ONLY (NEVER runner.config.allowedTools)!
            const activeProbeRegistry = [...(ctx.availableTools ?? [])]
            const hasDisprovingProbe = targetExecutedTools.some(t =>
              isPositiveCandidateProbeForDominance(t, parsedVerdict.selectedCandidate, activeProbeRegistry),
            )
            if (!hasDisprovingProbe) {
              throw located('HARD_AUDIT_GATE_TOURNAMENT_DOMINANCE_CONFLICT', {
                path: '/selectedCandidate',
                reason: `Mechanical untainted evidence favors Candidate ${domWinner} (${tournamentState.mechanicalDominance.reason}), but you selected Candidate ${parsedVerdict.selectedCandidate} without a passing candidate-tagged verification probe on Candidate ${parsedVerdict.selectedCandidate}. Run a symmetric probe or select Candidate ${domWinner}.`,
              })
            }
          }
          const selOrigin = tournamentState.slotToOrigin[parsedVerdict.selectedCandidate]
          const selSlot = tournamentState.slotMap[selOrigin]
          if (selSlot) {
            targetContext = selSlot.context ?? assuranceContext
            targetPartition = selSlot.partition
            targetProposal = selSlot.proposal
            targetProposalHash = selOrigin === 'S0' && savedS0?.report ? digest(savedS0.report) : proposalHash
            targetChangedCount = typeof selSlot.workspaceAuditSnapshot?.changedFileCount === 'number'
              ? selSlot.workspaceAuditSnapshot.changedFileCount
              : targetChangedCount
            targetProvenanceValid = !globalProbeProvFailed && selSlot.workspaceAuditSnapshot?.provenanceValid !== false
          }
        }
        if (kernel?.hasPack()) {
          const assessment = kernel.evaluateGates({
            context: targetContext,
            partition: targetPartition,
            proposal: targetProposal,
            proposalHash: targetProposalHash,
            review: parsedVerdict,
            remaining: workReturnsRemaining,
            priorWorkReturns,
            executedTools: targetExecutedTools,
            availableTools: targetAvailableTools,
            userTaskContractText: typeof local.userTaskContract?.text === 'string'
              ? local.userTaskContract.text
              : '',
            changedFileCount: targetChangedCount,
            provenanceValid: targetProvenanceValid,
          })
          lastGateAssessment = assessment
          if (!assessment.allowed && assessment.blockingFinding) {
            if (runner.v3Telemetry) {
              runner.v3Telemetry.hardGateBlocks = [...(runner.v3Telemetry.hardGateBlocks ?? []), assessment.blockingFinding.code]
            }
            throw located(assessment.blockingFinding.code, {
              path: '/verdict',
              reason: assessment.blockingFinding.reason,
            })
          }
          return parsedVerdict
        }
        if (runner.config?.v3Dynamics?.hardAuditGate !== true) {
          return parsedVerdict
        }
        const decision = evaluateHardAuditGate({
          verdict: parsedVerdict.verdict,
          reason: parsedVerdict.reason,
          submissionOutcome: targetProposal.outcome,
          auditTaintPartition: targetPartition,
          executedTools: targetExecutedTools,
          availableTools: targetAvailableTools,
          workReturnsRemaining,
          softBlocksUsed: hardGateSoftBlocks,
          changedFileCount: targetChangedCount,
          userTaskContractText: typeof local.userTaskContract?.text === 'string'
            ? local.userTaskContract.text
            : '',
        })
        if (!decision.allowed) {
          if (!decision.hardBlock) hardGateSoftBlocks += 1
          if (runner.v3Telemetry) {
            runner.v3Telemetry.hardGateBlocks = [...(runner.v3Telemetry.hardGateBlocks ?? []), decision.code]
          }
          throw located(decision.code, {
            path: '/verdict',
            reason: decision.reason,
          })
        }
        return parsedVerdict
      }
    : null
  let checked
  if (tournamentState) runner.activeCleanSlateTournament = tournamentState
  const reviewInputPayload = (() => {
    if (pairwiseTournament?.active) {
      // Strict blinding (Astra P1-2): withhold S1-identifying submission, workspaceAuditSnapshot,
      // auditTaintPartition, programValidation, acceptanceContext, and execution receipts!
      const { acceptanceContext: _omitAccCtx, ...blindLocal } = local
      // Astra Stage-0 Pass-10 (P1-04 + P9-NEW-P0-02): build tournament reviewCycle EXCLUSIVELY from
      // origin-neutral allowlisted fields (NEVER priorAuditIssues, NEVER reworkRegressionSignal!).
      // In S=1, challenges come strictly from the sealed `pairwiseTournament.contractChallenges`.
      const blindedReviewCycle = baseReviewCycle
        ? {
            priorWorkReturns: baseReviewCycle.priorWorkReturns,
            ...(baseReviewCycle.maxWorkReturns !== undefined ? { maxWorkReturns: baseReviewCycle.maxWorkReturns } : {}),
            workReturnsRemaining: 0,
          }
        : null
      return {
        ...blindLocal,
        submission: {
          outcome: 'PENDING_TOURNAMENT_SELECTION',
          summary: 'Blinded pairwise tournament active; compare pairwiseTournament.candidates.A and B equally.',
          artifacts: [],
        },
        workspaceAuditSnapshot: {
          available: true,
          blindedByPairwiseTournament: true,
          note: 'Compare pairwiseTournament.candidates.A and B diffs equally and run symmetric candidate probes.',
        },
        auditTaintPartition: {
          blindedByPairwiseTournament: true,
          note: 'Inspect untaintedSummary inside pairwiseTournament.candidates.A and B.',
        },
        ...(blindedReviewCycle ? { reviewCycle: blindedReviewCycle } : {}),
        pairwiseTournament,
      }
    }
    return scoped
      ? {
          ...local,
          acceptanceContext: snapshot ?? activeFacts.localContext,
          submission: result,
          programValidation: inspected.programValidation,
          acceptanceEvidence: inspected.acceptanceEvidence,
          ...(workspaceAuditSnapshot ? { workspaceAuditSnapshot } : {}),
          ...(auditTaintPartition ? { auditTaintPartition } : {}),
          ...(reviewCycle ? { reviewCycle } : {}),
        }
      : {
          ...local,
          execution,
          submission: result,
          programValidation: {
            verifiedArtifacts: result.artifacts,
            artifactContents: inspected.artifactContents,
            method: 'SHA-256 of current file bytes, checked by the host before this review and rechecked before commit.',
          },
          ...(workspaceAuditSnapshot ? { workspaceAuditSnapshot } : {}),
          ...(auditTaintPartition ? { auditTaintPartition } : {}),
          ...(reviewCycle ? { reviewCycle } : {}),
        }
  })()
  const observeReviewTools = observedTools => {
    if (!Array.isArray(observedTools)) return
    lastAuditExecutedTools = observedTools
    // Astra Stage-0 P0-05A: persist tournament-wide PROVENANCE_FAILED immediately upon tool observation,
    // BEFORE review schema parsing/validation, so a malformed verdict can NEVER erase infrastructure failure!
    if (tournamentState && hasAnyProbeProvenanceFailure(observedTools)) {
      tournamentState.infrastructureProvenanceFailed = true
      runner.v3CandidateStore?.markTournamentProvenanceFailed?.(tournamentState.tournamentId, {
        source: 'result_check_observed_tools',
        taskId: report.taskId,
        attemptId: report.attemptId,
      })
    }
  }
  try {
    checked = await supervisedRole(
      runner,
      state,
      'result_check',
      state.graph.state.plan.ruleVersion ? binaryInstruction(checkPrompt, 'result_check') : checkPrompt,
      reviewInputPayload,
      resultCheck,
      signal,
      hardAuditValidator,
      { onExecutedTools: observeReviewTools },
    )
  } finally {
    delete runner.activeCleanSlateTournament
  }
  assertAuthority(runner, authorityHash, sourceAgent, signal)
  // Live UnitFlow v3 Dynamics telemetry & operator hooks (opt-in via runner.v3* instances)
  const v3Telemetry = runner.v3Telemetry ?? null
  if (runner.v3FissionController) {
    const reqResults = {}
    const subByReq = {}
    for (const row of result.executionReport?.verification ?? []) {
      reqResults[row.requirementId] = row.status === 'VERIFIED' ? 'PASS' : 'FAIL'
      subByReq[row.requirementId] = String(row.target ?? row.requirementId).split(/[\s:/._-]+/)[0] || 'default'
    }
    if (checked.value.verdict === 'RETURN') {
      for (const [idx, iss] of checked.value.issues.entries()) {
        const key = `issue_${iss.item || idx}`
        reqResults[key] = 'FAIL'
        subByReq[key] = String(iss.item ?? 'core').split(/[\s:/._-]+/)[0] || 'core'
      }
    }
    runner.v3FissionController.recordObservation({
      iteration: priorWorkReturns + 1,
      requirementResults: reqResults,
      subsystemByReq: subByReq,
    })
    const reg = runner.v3FissionController.detectCrossBoundaryRegression()
    if (v3Telemetry && reg.detected) {
      v3Telemetry.fissionCrossBoundaryDetections = (v3Telemetry.fissionCrossBoundaryDetections ?? 0) + 1
      v3Telemetry.lastFissionSubsystems = reg.oscillatingSubsystems
    }
  }
  if (runner.v3BudgetGuard && auditTaintPartition?.missingExternalDep?.detected) {
    const o7Decision = runner.v3BudgetGuard.evaluateFourGateEscalation({
      missingDepDetected: true,
      promptText: typeof local.userTaskContract?.text === 'string' ? local.userTaskContract.text : '',
      priorBaseCompilePassed: (auditTaintPartition?.existingSuiteExemption?.passedCount ?? 0) > 0,
    })
    if (v3Telemetry) {
      v3Telemetry.o7Evaluations = (v3Telemetry.o7Evaluations ?? 0) + 1
      v3Telemetry.lastO7Decision = o7Decision
    }
  }
  // P1-9 fix: ONLY admit PASS/COMPLETE submissions into certified S_best (never ACCEPT(FAILED)!)
  // Skip during active clean-slate tournament because post-selection winner resolution handles S0/S1 explicitly.
  if (
    !tournamentState
    && runner.v3CandidateStore
    && runner.host.workspace?.incrementalSnapshotter
    && checked.value.verdict === 'ACCEPT'
    && ['PASS', 'COMPLETE'].includes(result?.outcome)
  ) {
    const existingPassed = auditTaintPartition?.existingSuiteExemption?.passedCount ?? 0
    const unresolvedFailed = auditTaintPartition?.unresolvedLocalFailures?.length ?? 0
    const observedPassedProbes = lastAuditExecutedTools.filter(t =>
      isPositiveVerificationEvidence(t, {
        allowedProvenanceTiers: ['REPO_ANCHORED_PROBE', 'REPO_NATIVE_TEST'],
      }),
    ).length
    // Astra Stage-0 Pass-8/Pass-9/Pass-10 (P7-NEW-P0-04 + P8-NEW-P0-04 + P9-NEW-P0-05A): execution-fact anchored probes
    // MUST pass the SAME canonical 1:1 typed call/result association (callBound === true), registered executable tool membership,
    // verification-capable tool admission (NEVER runtime builtins like dynamic_context_* or submit_report!),
    // complete normalization, and positive evidence decision!
    const factAnchoredProbesPassed = (facts?.tools ?? []).filter(t => {
      if (!t || t.outcome !== 'RETURNED') return false
      if (t.callBound !== true) return false
      if (t.canonicalReceipt?.registeredTool === false) return false
      if (t.canonicalReceipt && t.canonicalReceipt.verificationCapable !== true) return false
      if (t.normalizedVerification?.verificationCapable === false) return false
      if (t.normalizedVerification?.exitCodeConflict === true || t.normalizedVerification?.candidateConflict === true) return false
      if (isCoreRuntimeNonVerificationTool(t.name)) return false
      if (!t.normalizedVerification || t.normalizedVerification.positive !== true || t.normalizedVerification.normalizationIncomplete === true) return false
      const sv = t.structuredVerification && typeof t.structuredVerification === 'object' ? t.structuredVerification : null
      if (!sv || (sv.provenance !== 'REPO_ANCHORED_PROBE' && sv.anchored !== true)) return false
      return isPositiveVerificationEvidence(
        {
          name: t.name ?? 'anchored_probe',
          callBound: true,
          isError: Boolean(t.normalizedVerification?.isError),
          content: t.content,
          structuredVerification: sv,
          value: {
            ...sv,
            ...(typeof t.content === 'string' ? { content: t.content } : {}),
            ...(t.normalizedVerification?.timedOut ? { timedOut: true } : {}),
            ...(t.normalizedVerification?.provenanceValid === false ? { provenanceValid: false } : {}),
            ...(t.normalizedVerification?.ok === false ? { ok: false } : {}),
            provenanceTier: sv.provenance ?? 'REPO_ANCHORED_PROBE',
          },
        },
        { requireCallBinding: true, allowedProvenanceTiers: ['REPO_ANCHORED_PROBE', 'REPO_NATIVE_TEST'] },
      )
    }).length
    const totalAnchoredProbesPassed = Math.max(observedPassedProbes, factAnchoredProbesPassed)
    const factFailedTests = (facts?.tools ?? []).filter(t => t?.outcome === 'FAILED' && t?.structuredVerification?.kind === 'repo_native_test').length
    const totalFailedTests = Math.max(unresolvedFailed, factFailedTests)
    const verifiedCount = (result.executionReport?.verification ?? []).filter(v => v.status === 'VERIFIED').length
    const limitedCount = (result.executionReport?.verification ?? []).filter(v => v.status === 'LIMITED').length
    // F5 fix: NEVER admit synthetic-only or hardcoded probes into S_best; require real mechanical evidence.
    if (existingPassed > 0 || totalAnchoredProbesPassed > 0) {
      const snap = runner.host.workspace.incrementalSnapshotter.captureCandidate({
        taskId: report.taskId,
        priorWorkReturns,
        verdict: 'ACCEPT',
      })
      const sBestMeasurementValid = auditTaintPartition?.measurementValid !== false
      const rec = runner.v3CandidateStore.recordCandidate({
        snapshot: snap,
        provenanceTier: existingPassed > 0 ? 'REPO_NATIVE_TEST' : 'REPO_ANCHORED_PROBE',
        verifiedUntaintedCount: Math.max(verifiedCount, existingPassed > 0 ? 1 : 0),
        limitedCount,
        untaintedRepoTestsPassed: existingPassed,
        untaintedRepoTestsFailed: totalFailedTests,
        untaintedAnchoredProbesPassed: totalAnchoredProbesPassed,
        taintedSelfTestsPassed: auditTaintPartition?.taintedSelfTestRuns?.length ?? 0,
        hasConfirmedDefect: totalFailedTests > 0,
        measurementValid: sBestMeasurementValid,
        productionChurnLines: sBestMeasurementValid && typeof auditTaintPartition?.addedProductionLines === 'number'
          ? auditTaintPartition.addedProductionLines
          : null,
      })
      if (v3Telemetry && rec.admitted) {
        v3Telemetry.candidatesAdmitted = (v3Telemetry.candidatesAdmitted ?? 0) + 1
        v3Telemetry.bestCandidateId = rec.bestCandidateId
      }
    }
  }
  let reworkLimitExhausted = false
  if (checked.value.verdict === 'RETURN') {
    const returnRoute = checked.value.issues.some(row => row.correction === 'PLAN')
      ? 'PLAN'
      : checked.value.issues.some(row => row.correction === 'WORK')
        ? 'WORK'
        : 'REPORT'
    // Decouple review truthfulness from rework budget: when maxWorkReturns is exhausted
    // (or a clean-slate pairwise tournament already evaluated both S0 and S1 — across ALL non-REPORT
    // routes including mixed PLAN+WORK, Astra Stage-0 P1-04), stop rework and commit honestly as FAILED.
    if (
      (returnRoute === 'WORK' && maxWorkReturns !== undefined && priorWorkReturns >= maxWorkReturns)
      || (returnRoute !== 'REPORT' && Boolean(tournamentState && savedS0))
    ) {
      reworkLimitExhausted = true
    } else {
      // Option 2 (Clean-Slate Select): on Cycle 1 RETURN(WORK), freeze immutable S0,
      // atomically restore unit-entry baseline w_0, and dispatch clean-slate Attempt 2!
      // Astra Stage-0 P0-02: FAIL CLOSED on any snapshot/baseline/reset failure (including thrown exceptions)
      // — NEVER silently downgrade treatment or permit a fabricated S0-vs-S0 tournament on resume!
      if (
        returnRoute === 'WORK'
        && cleanSlateMode
        && !savedS0
        && priorWorkReturns === 0
      ) {
        if (!runner.v3CandidateStore || !snapshotDriver) {
          fail('CLEAN_SLATE_INFRASTRUCTURE_MISSING', {
            taskId: report.taskId,
            reason: 'reworkStrategy="clean-slate-select" requires v3CandidateStore and incrementalSnapshotter.',
          })
        }
        const unitBaseline = runner.v3CandidateStore.getUnitEntryBaseline(report.taskId, report.attemptId)
        const s0Snap = snapshotDriver.captureCandidate({
          taskId: report.taskId,
          attemptId: report.attemptId,
          stage: 'clean-slate-s0',
        })
        if (!unitBaseline || !s0Snap?.ok || !s0Snap?.provenanceValid) {
          fail('CLEAN_SLATE_S0_OR_BASELINE_UNAVAILABLE', {
            taskId: report.taskId,
            hasUnitBaseline: Boolean(unitBaseline),
            s0CaptureOk: Boolean(s0Snap?.ok && s0Snap?.provenanceValid),
            reason: 'Failed to freeze S0 or locate provenance-valid unit-entry baseline w_0; refusing silent fallback to in-place rework.',
          })
        }
        // Stage-0 P0 symmetry fix: record S0's untainted metrics strictly from its own execution
        // partition (`[]`), matching S1's metric computation so Cycle-1 audit tools never skew S0.
        const s0Metrics = extractUntaintedVerificationMetrics(auditTaintPartition, [])
        const workIssues = (checked.value.issues ?? []).filter(it => !it?.correction || it.correction === 'WORK')
        const rec = runner.v3CandidateStore.recordCleanSlateCandidate({
          taskId: report.taskId,
          attemptId: report.attemptId,
          snapshot: s0Snap,
          report,
          localFacts: candidateScopedFacts(facts),
          inspected,
          workspaceAuditSnapshot,
          exportReceipt: currentIntermediateExportReceipt,
          exportReconciliationRequired: Boolean(
            runner.config?.v3Dynamics?.requireExportReconciliation
            || hostRequiresExportReconciliation
            || workspaceAuditSnapshot?.exportReconciliation,
          ),
          intermediateExportRequired: Boolean(
            runner.config?.v3Dynamics?.requireIntermediateExport
            || hostRequiresIntermediateExport
            || currentIntermediateExportReceipt?.enabled,
          ),
          partition: auditTaintPartition,
          review: checked.value,
          auditIssues: workIssues,
          untaintedMetrics: s0Metrics,
          lifecycleStage: 'BASELINE_RESTORE_IN_PROGRESS',
          s0TraceSha256: typeof report.evidence?.[0]?.sha256 === 'string' ? report.evidence[0].sha256.toLowerCase() : null,
        })
        if (!rec?.recorded) {
          fail('CLEAN_SLATE_S0_RECORD_FAILED', {
            taskId: report.taskId,
            reason: rec?.reason ?? 'Failed recording clean-slate S0 candidate.',
          })
        }
        let restored = null
        let reval = null
        let restoreThrown = null
        try {
          restored = await snapshotDriver.restoreCandidate(unitBaseline)
          reval = restored?.ok && restored?.provenanceValid
            ? snapshotDriver.revalidateCandidate(unitBaseline)
            : null
        } catch (err) {
          restoreThrown = err
        }
        if (restoreThrown || !restored?.ok || !restored?.provenanceValid || !reval?.ok || !reval?.provenanceValid) {
          // Best-effort verified recovery back to S0 before failing closed (Astra P0-02 + P1-02)
          let recoveryRes = null
          let recoveryReval = null
          try {
            recoveryRes = await snapshotDriver.restoreCandidate(s0Snap)
            recoveryReval = recoveryRes?.ok && recoveryRes?.provenanceValid
              ? snapshotDriver.revalidateCandidate(s0Snap)
              : null
          } catch {}
          runner.v3CandidateStore.setCleanSlateLifecycleStage(report.taskId, report.attemptId, 'BASELINE_RESTORE_FAILED')
          if (v3Telemetry) {
            v3Telemetry.cleanSlateFallbacks = (v3Telemetry.cleanSlateFallbacks ?? 0) + 1
          }
          fail('CLEAN_SLATE_BASELINE_RESTORE_FAILED', {
            taskId: report.taskId,
            restoreError: restoreThrown?.message ?? restored?.reason ?? restored?.errorCode ?? 'PROVENANCE_FAILED',
            s0RecoverySucceeded: Boolean(recoveryRes?.ok && recoveryRes?.provenanceValid && recoveryReval?.ok && recoveryReval?.provenanceValid),
            reason: 'Failed restoring unit-entry baseline w_0 for clean-slate retry; failing closed rather than contaminating experimental treatment.',
          })
        }
        runner.v3CandidateStore.setCleanSlateLifecycleStage(report.taskId, report.attemptId, 'RETRY_DISPATCHED')
        // Astra Stage-0 Pass-8 (P7-NEW-P0-06 + P7-NEW-P0-07 + P7-NEW-P1-02): independently anchor
        // accepted S0 declaration digest & complete snapshot identity in graph.supervision + authority journal!
        const recordedBundle = runner.v3CandidateStore.getCleanSlateCandidate(report.taskId, report.attemptId)
        const s0DeclDigest = computeS0DeclarationDigest(report)
        const s0SnapIdentity = extractSnapshotIdentity(s0Snap)
        const initialAuthority = (recordedBundle && s0DeclDigest && s0SnapIdentity && recordedBundle.s0TraceSha256 && recordedBundle.s0BundleSeal)
          ? {
              taskId: report.taskId,
              attemptId: report.attemptId,
              generation: 1,
              s0TraceSha256: recordedBundle.s0TraceSha256,
              s0DeclarationDigest: s0DeclDigest,
              s0SnapshotIdentity: s0SnapIdentity,
              s0BundleSeal: recordedBundle.s0BundleSeal,
              s0RepairGeneration: 0,
              exportReconciliationRequired: Boolean(recordedBundle.exportReconciliationRequired),
              intermediateExportRequired: Boolean(recordedBundle.intermediateExportRequired),
            }
          : undefined
        if (initialAuthority) {
          runner.cleanSlateAuthorityJournal?.recordS0?.(report.taskId, report.attemptId, initialAuthority)
        }
        if (v3Telemetry) {
          v3Telemetry.cleanSlateRetries = (v3Telemetry.cleanSlateRetries ?? 0) + 1
        }
        return returned(
          runner,
          checked.state,
          retryIncludeObjections
            ? buildCleanSlatePitfallBrief(checked.value)
            : buildBlindCleanSlateRetryBrief(),
          'WORK',
          false,
          { cleanSlateAuthority: initialAuthority },
        )
      }
      let fbText = reviewFeedback(checked.value, 'result_check')
      if (returnRoute === 'WORK') {
        fbText = prepareWorkHandoff({
          runner,
          report,
          facts,
          signal,
          review: checked.value,
          baseFeedback: fbText,
          auditTaintPartition,
          executedAuditTools: lastAuditExecutedTools,
          priorWorkReturns,
          workspaceAuditSnapshot,
          v3Telemetry,
        })
      }
      // Astra Stage-0 Pass-8 (P7-NEW-P1-01): bind tournament REPORT repair to a single-use,
      // transition-specific repair authorization (reviewGeneration + repairAuthId + feedbackHash)
      // persisted in BOTH candidate store AND graph.supervision.cleanSlateAuthority!
      let nextAuthorityForReturn = undefined
      if (returnRoute === 'REPORT' && tournamentState && savedS0 && checked.value.selectedCandidate) {
        const repairOrigin = tournamentState.slotToOrigin[checked.value.selectedCandidate] ?? 'S1'
        const prevAuth = checked.state.supervision?.cleanSlateAuthority ?? null
        const prevTourAuth = prevAuth?.tournament ?? null
        const nextReviewGen = (prevTourAuth?.reviewGeneration ?? 0) + 1
        const repairAuthId = `repair_auth_${nextReviewGen}_${randomUUID()}`
        const feedbackHash = digest(fbText)
        const bindingData = {
          repairAuthId,
          reviewGeneration: nextReviewGen,
          tournamentId: tournamentState.tournamentId,
          selectedSlot: checked.value.selectedCandidate,
          derivedOrigin: repairOrigin,
          reviewRunId: checked.record.runId,
          reviewResultHash: checked.record.resultHash,
          feedbackHash,
        }
        runner.v3CandidateStore?.setPendingCleanSlateRepairTarget?.(report.taskId, report.attemptId, repairOrigin, bindingData)
        if (prevAuth && prevTourAuth) {
          const syncedMinProbes = Math.max(
            prevTourAuth.minProbeUsage ?? 0,
            runner.v3CandidateStore?.getTournamentProbeUsage?.(tournamentState.tournamentId) ?? 0,
          )
          const syncedProvFailed = Boolean(
            prevTourAuth.provenanceFailed
            || tournamentState.infrastructureProvenanceFailed
            || runner.v3CandidateStore?.isTournamentProvenanceFailed?.(tournamentState.tournamentId),
          )
          nextAuthorityForReturn = {
            ...prevAuth,
            generation: prevAuth.generation + 1,
            tournament: {
              ...prevTourAuth,
              minProbeUsage: syncedMinProbes,
              provenanceFailed: syncedProvFailed,
              reviewGeneration: nextReviewGen,
              activeRepairAuth: {
                repairAuthId,
                reviewGeneration: nextReviewGen,
                reviewRunId: checked.record.runId,
                reviewResultHash: checked.record.resultHash,
                tournamentId: tournamentState.tournamentId,
                selectedSlot: checked.value.selectedCandidate,
                expectedOrigin: repairOrigin,
                feedbackHash,
                consumed: false,
              },
            },
          }
        }
      }
      return returned(
        runner,
        checked.state,
        fbText,
        returnRoute,
        false,
        { cleanSlateAuthority: nextAuthorityForReturn },
      )
    }
  }
  // Option 2 (Clean-Slate Select): post-selection winner resolution + full provenance re-bind!
  let committedResult = result
  let commitDeliveryReport = null
  let commitSnapshot = snapshot
  const persistedTournamentProvFailed = Boolean(
    tournamentState?.tournamentId
    && runner.v3CandidateStore?.isTournamentProvenanceFailed?.(tournamentState.tournamentId),
  )
  // Astra Stage-0 NEW-P0-02: separate tournament-wide infrastructure provenance from candidate-local
  // export reconciliation so a losing S1's bad export can NEVER contaminate a valid winning S0!
  const tournamentInfraProvenanceOk = !tournamentState?.infrastructureProvenanceFailed
    && !persistedTournamentProvFailed
    && !savedS0?.tournamentProvenanceFailed
    && !runner.v3CandidateStore?.storeCorrupted
    && !hasAnyProbeProvenanceFailure(lastAuditExecutedTools)
  const isValidExportTreeDigest = value => (
    typeof value === 'string' && /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i.test(value.trim())
  )
  const isStrictLiveAuditSnapValid = (liveSnap, { required = false } = {}) => {
    if (!liveSnap || typeof liveSnap !== 'object') return false
    if (liveSnap.available === false) return false
    if (required && liveSnap.available !== true) return false
    if (liveSnap.provenanceValid !== true) return false
    return true
  }
  const verifyExportReconciliation = (reviewedSnap, liveSnap, { required = false } = {}) => {
    const reviewedRecon = reviewedSnap?.exportReconciliation ?? null
    const liveRecon = liveSnap?.exportReconciliation ?? null
    const expectsExportRecon = Boolean(required || reviewedRecon || liveRecon)
    if (!expectsExportRecon) return { ok: true, digest: null }
    // Astra Stage-0 Pass-8/Pass-9/Pass-10/Pass-11 (P0-06 + P7-NEW-P1-03 + P8-NEW-P1-05 + P9-NEW-P1-05 + P10-NEW-P1-04):
    // Require explicit live availability, strict boolean provenanceValid === true, reconciled === true on BOTH sides,
    // MANDATORY PRESENCE and zero integer value of ALL THREE discrepancy counters (`unexpectedCacheCount`,
    // `missingFromExportCount`, `unexpectedNonManifestCount`) on BOTH sides, AND valid 40/64-hex tree digest!
    if (!isStrictLiveAuditSnapValid(liveSnap, { required })) return { ok: false, digest: null }
    if (!reviewedSnap || reviewedSnap.available === false || reviewedSnap.provenanceValid === false) return { ok: false, digest: null }
    if (!reviewedRecon || reviewedRecon.reconciled !== true) return { ok: false, digest: null }
    if (!liveRecon || liveRecon.reconciled !== true) return { ok: false, digest: null }
    const DISCREPANCY_COUNTERS = ['unexpectedCacheCount', 'missingFromExportCount', 'unexpectedNonManifestCount']
    const hasMissingOrNonZeroCounter = rec => DISCREPANCY_COUNTERS.some(key => (
      !Object.hasOwn(rec, key) || !Number.isInteger(rec[key]) || rec[key] !== 0
    ))
    // Astra Stage-0 Pass-12 (P11-NEW-P1-03): enforce MANDATORY PRESENCE and zero integer value of ALL THREE
    // discrepancy counters universally across BOTH Git AND non-Git reconciliation paths (zero exceptions!).
    if (hasMissingOrNonZeroCounter(reviewedRecon) || hasMissingOrNonZeroCounter(liveRecon)) {
      return { ok: false, digest: null }
    }
    const reviewedRaw = typeof reviewedRecon.prospectiveExportTreeDigest === 'string' ? reviewedRecon.prospectiveExportTreeDigest.trim() : ''
    const liveRaw = typeof liveRecon.prospectiveExportTreeDigest === 'string' ? liveRecon.prospectiveExportTreeDigest.trim() : ''
    if (reviewedRecon.nonGit === true && liveRecon.nonGit === true && !reviewedRaw && !liveRaw) {
      return { ok: true, digest: null }
    }
    if (!isValidExportTreeDigest(reviewedRaw) || !isValidExportTreeDigest(liveRaw)) {
      return { ok: false, digest: null }
    }
    const reviewedDigest = reviewedRaw.toLowerCase()
    const liveDigest = liveRaw.toLowerCase()
    if (reviewedDigest !== liveDigest) return { ok: false, digest: null }
    return { ok: true, digest: liveDigest }
  }
  const verifyExportReceiptForCandidate = (receipt, reviewedSnap, expectedCandidateGenerationId = null, expectedBaseHead = null) => {
    // Astra Stage-0 P4-NEW-P0-01 + P7-NEW-P1-07: require verifier capability, complete patch metadata,
    // AND independently pass expectedBaseHead when available!
    if (typeof runner.host.workspace?.verifyIntermediateExportReceipt !== 'function') return false
    if (!receipt || receipt.ok !== true) return false
    if (typeof receipt.patchPath !== 'string' || !receipt.patchPath.trim()) return false
    if (!Number.isInteger(receipt.patchBytes) || receipt.patchBytes < 0) return false
    if (typeof receipt.patchSha256 !== 'string' || !/^[a-f0-9]{64}$/i.test(receipt.patchSha256)) return false
    if (expectedCandidateGenerationId && receipt.candidateGenerationId !== expectedCandidateGenerationId) return false
    const expectedTreeDigest = reviewedSnap?.exportReconciliation?.prospectiveExportTreeDigest ?? null
    const expectedManifestDigest = reviewedSnap?.deliveryManifestDigest ?? null
    const check = runner.host.workspace.verifyIntermediateExportReceipt(receipt, {
      expectedCandidateGenerationId,
      expectedTreeDigest,
      expectedManifestDigest,
      ...(typeof expectedBaseHead === 'string' && /^[0-9a-f]{40}$/i.test(expectedBaseHead) ? { expectedBaseHead } : {}),
    })
    return check?.ok === true
  }
  const liveLastExport = readLastIntermediateExport()
  const exportReconciliationRequired = Boolean(
    runner.config?.v3Dynamics?.requireExportReconciliation
    || hostRequiresExportReconciliation
    || savedS0?.exportReconciliationRequired
    || state.supervision?.cleanSlateAuthority?.exportReconciliationRequired
    || savedS0?.workspaceAuditSnapshot?.exportReconciliation
    || workspaceAuditSnapshot?.exportReconciliation,
  )
  const intermediateExportActive = Boolean(
    runner.config?.v3Dynamics?.requireIntermediateExport
    || hostRequiresIntermediateExport
    || savedS0?.intermediateExportRequired
    || state.supervision?.cleanSlateAuthority?.intermediateExportRequired
    || currentIntermediateExportReceipt?.enabled
    || liveLastExport?.enabled
    || savedS0?.exportReceipt?.enabled
    || savedS0?.frozenS1ExportReceipt?.enabled,
  )
  let commitProvenanceValid = tournamentInfraProvenanceOk
    && (tournamentState ? true : workspaceAuditSnapshot?.provenanceValid !== false)
  let commitExportTreeDigest = tournamentState ? null : (workspaceAuditSnapshot?.exportReconciliation?.prospectiveExportTreeDigest ?? null)
  if (!tournamentState && (exportReconciliationRequired || workspaceAuditSnapshot?.exportReconciliation)) {
    // Astra Stage-0 Pass-8 P7-NEW-P1-03: NEVER self-compare reviewed snapshot against itself when
    // mandatory reconciliation is active — require a live auditDiffSnapshot verification!
    const liveSinglePreSnap = typeof runner.host.workspace?.auditDiffSnapshot === 'function'
      ? runner.host.workspace.auditDiffSnapshot({ skipIntermediateExport: true })
      : null
    const singleExportCheck = verifyExportReconciliation(workspaceAuditSnapshot, liveSinglePreSnap, { required: exportReconciliationRequired })
    if (!isStrictLiveAuditSnapValid(liveSinglePreSnap, { required: exportReconciliationRequired }) || !singleExportCheck.ok) {
      commitProvenanceValid = false
    }
    commitExportTreeDigest = singleExportCheck.digest
  }
  if (!tournamentState && intermediateExportActive) {
    const singleReceipt = currentIntermediateExportReceipt ?? liveLastExport ?? null
    if (!verifyExportReceiptForCandidate(singleReceipt, workspaceAuditSnapshot, candGenId)) {
      commitProvenanceValid = false
    }
  }
  let commitModeBasis = null
  let w2RollbackReceipt = null
  let cleanSlateTournamentReceipt = null
  let commitContext = assuranceContext
  let commitInspectionHash = inspectionHash
  let commitGateAssessment = lastGateAssessment
  let deliveredTreeDigest = null
  let clearCleanSlateAfterCommit = false
  let restoredS0ToDisk = false

  if (tournamentState && savedS0 && checked.value.selectedCandidate) {
    clearCleanSlateAfterCommit = true
    const selectedSlot = checked.value.selectedCandidate
    const winnerOrigin = tournamentState.slotToOrigin[selectedSlot] ?? 'S1'
    const reviewedS1Snap = tournamentState.slotMap?.S1?.workspaceAuditSnapshot ?? workspaceAuditSnapshot
    // Astra Stage-0 P4-NEW-P0-01: when frozen-pair intermediate export is enabled, enforce BOTH S0 and S1
    // measurement receipts (existence on disk, SHA-256 integrity, generation ID, reviewed == staged tree)!
    if (intermediateExportActive) {
      const s0GenId = `${report.taskId}:${report.attemptId}:S0`
      const s1GenId = `${report.taskId}:${report.attemptId}:S1`
      const s0Rec = tournamentState.slotMap?.S0?.exportReceipt ?? savedS0.exportReceipt ?? null
      const s1Rec = tournamentState.slotMap?.S1?.exportReceipt ?? savedS0.frozenS1ExportReceipt ?? null
      const s0RecOk = verifyExportReceiptForCandidate(s0Rec, savedS0.workspaceAuditSnapshot, s0GenId, savedS0.snapshot?.baseHead ?? null)
      const s1RecOk = verifyExportReceiptForCandidate(s1Rec, reviewedS1Snap, s1GenId, tournamentState.s1Snap?.baseHead ?? null)
      if (!s0RecOk || !s1RecOk) {
        commitProvenanceValid = false
      }
    }
    if (winnerOrigin === 'S0') {
      commitDeliveryReport = savedS0.report ?? null
      commitModeBasis = savedS0.snapshot?.modeBasis ?? null
      // Astra Stage-0 NEW-P1-01: bind winning S0's acceptance snapshot strictly to S0's initial-segment shared state!
      if (acceptanceEnabled(checked.state) && savedS0.report && savedS0.localFacts) {
        commitSnapshot = acceptanceSnapshot(checked.state, savedS0.report, savedS0.localFacts, { onlyInitialSegmentSharedContext: true })
      }
      // Astra Stage-0 P1-06: seed ALL S0-scoped authorization & result metadata BEFORE restoration
      // so even if restoration or persisted inspection fails, authorizeCommit NEVER inherits S1 inspectionHash/workHistory/context!
      if (savedS0.inspected && typeof savedS0.inspected === 'object' && savedS0.inspected.submission) {
        committedResult = structuredClone(savedS0.inspected.submission)
        commitInspectionHash = digest(savedS0.inspected)
      } else {
        commitProvenanceValid = false
        committedResult = {
          outcome: 'FAILED',
          summary: 'Selected candidate S0 lacks complete persisted inspection metadata.',
          artifacts: [],
          workHistory: [],
        }
        commitInspectionHash = digest({ missingS0Inspection: true, taskId: report.taskId, attemptId: report.attemptId, origin: 'S0' })
      }
      commitContext = tournamentState.slotMap?.S0?.context ?? createAssuranceContext({
        workflowId: runner.workflowId ?? 'default-workflow',
        unitId: report.taskId,
        attemptId: report.attemptId,
        branchId: checked.state.graph.state.plan.nodes.find(n => n.id === report.taskId)?.parent ?? report.taskId,
        authorityHash,
        immutableContractHash: local.userTaskContract ? digest(local.userTaskContract) : null,
        contractRev: Number.isInteger(checked.state.contexts?.version) && checked.state.contexts.version >= 1 ? checked.state.contexts.version : 1,
        acceptanceRev: Number.isInteger(checked.state.revision) && checked.state.revision >= 1 ? checked.state.revision : 1,
        snapshotDigest: savedS0.snapshot?.integrityDigest ?? digest({ origin: 'S0', missing: true }),
        environmentDigest: runner.host?.id ?? 'default-host',
        policyDigest: kernel?.pack?.digest ?? digest(runner.config?.revision?.policy ?? {}),
      })
      commitExportTreeDigest = null
      commitGateAssessment = null
      if (savedS0.workspaceAuditSnapshot?.provenanceValid === false) {
        commitProvenanceValid = false
      }
      runner.v3CandidateStore?.setCleanSlateLifecycleStage?.(report.taskId, report.attemptId, 'COMMIT_S0_PENDING')
      let rb = null
      let reval = null
      try {
        rb = await snapshotDriver.restoreCandidate(savedS0.snapshot)
        reval = rb?.ok && rb?.provenanceValid ? snapshotDriver.revalidateCandidate(savedS0.snapshot) : null
      } catch {
        rb = null
        reval = null
      }
      if (!rb?.ok || !rb?.provenanceValid || !reval?.ok || !reval?.provenanceValid) {
        commitProvenanceValid = false
        committedResult = { ...committedResult, artifacts: [] }
      } else {
        restoredS0ToDisk = true
        deliveredTreeDigest = reval.observedDigest ?? savedS0.snapshot.integrityDigest
        // Astra Stage-0 Pass-7 P6-NEW-P0-04: when exportReconciliationRequired is active, NEVER
        // reuse the reviewed snapshot as its own live verification if auditDiffSnapshot is absent!
        const liveS0Snap = typeof runner.host.workspace?.auditDiffSnapshot === 'function'
          ? runner.host.workspace.auditDiffSnapshot({ skipIntermediateExport: true })
          : (exportReconciliationRequired ? null : savedS0.workspaceAuditSnapshot)
        const s0ExportCheck = verifyExportReconciliation(savedS0.workspaceAuditSnapshot, liveS0Snap, { required: exportReconciliationRequired })
        if ((liveS0Snap && !isStrictLiveAuditSnapValid(liveS0Snap, { required: exportReconciliationRequired })) || !s0ExportCheck.ok) {
          commitProvenanceValid = false
        }
        commitExportTreeDigest = s0ExportCheck.digest
        let liveS0Inspected = null
        try {
          liveS0Inspected = await inspectResult(runner, checked.state, savedS0.localFacts, signal, {
            reportOverride: savedS0.report,
          })
        } catch {
          commitProvenanceValid = false
        }
        // Astra Stage-0 P1-06: live reinspection of winning S0 MUST agree with persisted S0 inspection!
        if (liveS0Inspected && savedS0.inspected && digest(liveS0Inspected.submission) !== digest(savedS0.inspected.submission)) {
          commitProvenanceValid = false
        }
        if (liveS0Inspected && commitProvenanceValid) {
          committedResult = liveS0Inspected.submission
          commitInspectionHash = digest(liveS0Inspected)
          const liveS0SnapDigest = liveS0Snap?.snapshotDigest
            ?? liveS0Snap?.headDigest
            ?? deliveredTreeDigest
          commitContext = createAssuranceContext({
            workflowId: runner.workflowId ?? 'default-workflow',
            unitId: report.taskId,
            attemptId: report.attemptId,
            branchId: checked.state.graph.state.plan.nodes.find(n => n.id === report.taskId)?.parent ?? report.taskId,
            authorityHash,
            immutableContractHash: local.userTaskContract ? digest(local.userTaskContract) : null,
            contractRev: Number.isInteger(checked.state.contexts?.version) && checked.state.contexts.version >= 1 ? checked.state.contexts.version : 1,
            acceptanceRev: Number.isInteger(checked.state.revision) && checked.state.revision >= 1 ? checked.state.revision : 1,
            snapshotDigest: liveS0SnapDigest,
            environmentDigest: runner.host?.id ?? 'default-host',
            policyDigest: kernel?.pack?.digest ?? digest(runner.config?.revision?.policy ?? {}),
          })
          if (kernel?.hasPack()) {
            const s0Part = kernel.partitionEvidence({
              context: commitContext,
              snapshot: liveS0Snap,
              receipts: savedS0.localFacts?.tools ?? [],
              requirements: acceptanceEnabled(checked.state) ? (acceptancePlan(checked.state)?.requirements ?? []) : [],
            })
            commitGateAssessment = kernel.evaluateGates({
              context: commitContext,
              partition: s0Part.partition,
              proposal: committedResult,
              proposalHash: savedS0?.report ? digest(savedS0.report) : proposalHash,
              review: checked.value,
              remaining: workReturnsRemaining,
              priorWorkReturns,
              executedTools: filterToolsForSelectedCandidate(lastAuditExecutedTools, selectedSlot, tournamentState),
              availableTools: [],
              userTaskContractText: typeof local.userTaskContract?.text === 'string' ? local.userTaskContract.text : '',
              changedFileCount: typeof liveS0Snap?.changedFileCount === 'number' ? liveS0Snap.changedFileCount : null,
              provenanceValid: commitProvenanceValid && liveS0Snap?.provenanceValid !== false,
              recordSoftBlock: false,
            })
            if (!commitGateAssessment.allowed && ['PASS', 'COMPLETE'].includes(committedResult.outcome)) {
              commitProvenanceValid = false
            }
          }
        } else if (!commitProvenanceValid) {
          committedResult = { ...committedResult, artifacts: [] }
        }
      }
    } else {
      // Astra Stage-0 P0-06A/B/C & NEW-P0-02: compare live S1 against the ORIGINALLY persisted reviewedS1Snap!
      commitModeBasis = tournamentState.s1Snap?.modeBasis ?? null
      if (reviewedS1Snap?.provenanceValid === false || workspaceAuditSnapshot?.provenanceValid === false) {
        commitProvenanceValid = false
      }
      const revalS1 = snapshotDriver.revalidateCandidate(tournamentState.s1Snap)
      if (!revalS1?.ok || !revalS1?.provenanceValid) {
        commitProvenanceValid = false
      } else {
        deliveredTreeDigest = revalS1.observedDigest ?? tournamentState.s1Snap.integrityDigest
        // Astra Stage-0 Pass-7 P6-NEW-P0-04: when exportReconciliationRequired is active, NEVER
        // reuse the reviewed snapshot as its own live verification if auditDiffSnapshot is absent!
        const liveS1Snap = typeof runner.host.workspace?.auditDiffSnapshot === 'function'
          ? runner.host.workspace.auditDiffSnapshot({ skipIntermediateExport: true })
          : (exportReconciliationRequired ? null : workspaceAuditSnapshot)
        const s1ExportCheck = verifyExportReconciliation(reviewedS1Snap, liveS1Snap, { required: exportReconciliationRequired })
        if ((liveS1Snap && !isStrictLiveAuditSnapValid(liveS1Snap, { required: exportReconciliationRequired })) || !s1ExportCheck.ok) {
          commitProvenanceValid = false
        }
        commitExportTreeDigest = s1ExportCheck.digest
        let verifiedS1 = null
        try {
          verifiedS1 = await inspectResult(runner, checked.state, activeFacts, signal)
        } catch {
          commitProvenanceValid = false
          committedResult = { ...committedResult, artifacts: [] }
        }
        if (verifiedS1 && digest(verifiedS1) !== digest(inspected)) {
          commitProvenanceValid = false
          committedResult = { ...committedResult, artifacts: [] }
        }
        if (kernel?.hasPack() && liveS1Snap && liveS1Snap !== workspaceAuditSnapshot) {
          const s1Part = kernel.partitionEvidence({
            context: commitContext,
            snapshot: liveS1Snap,
            receipts: activeFacts.tools,
            requirements: acceptanceEnabled(checked.state) ? (acceptancePlan(checked.state)?.requirements ?? []) : [],
          })
          commitGateAssessment = kernel.evaluateGates({
            context: commitContext,
            partition: s1Part.partition,
            proposal: committedResult,
            proposalHash,
            review: checked.value,
            remaining: workReturnsRemaining,
            priorWorkReturns,
            executedTools: filterToolsForSelectedCandidate(lastAuditExecutedTools, selectedSlot, tournamentState),
            availableTools: [],
            userTaskContractText: typeof local.userTaskContract?.text === 'string' ? local.userTaskContract.text : '',
            changedFileCount: typeof liveS1Snap?.changedFileCount === 'number' ? liveS1Snap.changedFileCount : null,
            provenanceValid: commitProvenanceValid && liveS1Snap?.provenanceValid !== false,
            recordSoftBlock: false,
          })
          if (!commitGateAssessment.allowed && ['PASS', 'COMPLETE'].includes(committedResult.outcome)) {
            commitProvenanceValid = false
          }
        }
      }
    }
    cleanSlateTournamentReceipt = Object.freeze({
      kind: 'clean-slate-pairwise-tournament-v1',
      tournamentId: tournamentState.tournamentId ?? null,
      slotOrder: tournamentState.slotOrder,
      mechanicalDominance: tournamentState.mechanicalDominance?.winner ?? 'TIE_OR_INCOMPARABLE',
      selectedSlot,
      selectedOrigin: winnerOrigin,
      winnerVerdict: checked.value.verdict,
      retryIncludeObjections: tournamentState.retryIncludeObjections !== false,
      selectorIncludeChallenges: tournamentState.selectorIncludeChallenges !== false,
      forcedSlotOrder: tournamentState.forcedSlotOrder ?? null,
      s0Digest: savedS0.snapshot.integrityDigest,
      s1Digest: tournamentState.s1Snap.integrityDigest,
      deliveredTreeDigest,
      selectedCandidateReportHash: digest(winnerOrigin === 'S0' ? savedS0.report : report),
    })
    if (v3Telemetry) {
      v3Telemetry.cleanSlateTournament = cleanSlateTournamentReceipt
    }
    if (reworkLimitExhausted || !commitProvenanceValid) {
      committedResult = buildExhaustedFailureResult({
        result: committedResult,
        issues: checked.value.issues,
        reason: !commitProvenanceValid
          ? 'PROVENANCE_FAILED during clean-slate winner restoration/revalidation/export reconciliation.'
          : checked.value.reason,
        priorWorkReturns,
        maxWorkReturns,
        ruleVersion: checked.state.graph.state.plan.ruleVersion,
        provenanceFailed: !commitProvenanceValid,
      })
    }
    // Astra Stage-0 NEW-P1-02: do NOT delete savedS0 before commitPermit + graph commit succeed!
  } else {
    let verified
    try {
      verified = await inspectResult(runner, checked.state, executionFacts(runner, report, signal, checked.state), signal)
    } catch (error) {
      if (!snapshot) throw error
      signal.throwIfAborted()
      return returned(runner, checked.state, feedbackText(error, { stage: 'result-before-commit' }))
    }
    if (digest(verified) !== digest(inspected)
        || (snapshot && acceptanceSnapshot(runner.graph.read(), report, facts).snapshotHash !== snapshot.snapshotHash)) {
      if (!snapshot) fail('SUPERVISION_RESULT_EVIDENCE_CHANGED')
      // Drop the old role ticket; a changed observation must receive a new review.
      const next = runner.graph.updateSupervision(checked.state, {
        phase: 'CHECK_RESULT',
        outcomes: checked.state.supervision.outcomes,
        pending: checked.state.supervision.pending,
      })
      return summary(runner, next, 'RESULT_RECHECK_REQUIRED', {
        reason: 'Acceptance evidence changed before commit; no report hash was replaced.',
      })
    }
    if (reworkLimitExhausted) {
      // O6b/O6c invariant (Theorem B.6): NEVER restore an earlier S_best candidate across
      // different unit taskIds OR to overwrite a newly confirmed audit defect (checked.value.issues).
      // Restoring a cross-unit / defect-falsified snapshot both reverts partial fixes and flips
      // an honest FAILED verdict into a false PASS.
      const candidateStore = runner.v3CandidateStore ?? null
      let restoredTerminal = null
      const sameTaskBest = Boolean(
        candidateStore?.bestCandidate
        && candidateStore.bestCandidate.snapshot?.meta?.taskId === report.taskId,
      )
      const hasConfirmedAuditDefect = Array.isArray(checked.value.issues) && checked.value.issues.length > 0
      if (candidateStore && sameTaskBest && !hasConfirmedAuditDefect) {
        const activeDigest = workspaceAuditSnapshot?.snapshotDigest ?? workspaceAuditSnapshot?.headDigest ?? null
        restoredTerminal = await candidateStore.finalizeDelivery({
          driver: snapshotDriver,
          provenanceValid: workspaceAuditSnapshot?.provenanceValid !== false,
          hasConfirmedDefect: false,
          preferBestCandidateRestore: true,
          currentCandidateDigest: activeDigest,
          alreadyActiveSnapshotDigest: activeDigest,
        })
      }
      if (restoredTerminal && [TERMINAL_STATES.VERIFIED, TERMINAL_STATES.LIMITED].includes(restoredTerminal.terminalState)) {
        committedResult = {
          ...result,
          outcome: checked.state.graph.state.plan.ruleVersion ? 'PASS' : 'COMPLETE',
          summary: `Rework limit reached (${priorWorkReturns}/${maxWorkReturns}); restored and cryptographically revalidated untainted candidate ${restoredTerminal.deliveredCandidateId} (${restoredTerminal.terminalState}).`,
          ...(result.executionReport ? {
            executionReport: {
              ...result.executionReport,
              limitations: [
                ...result.executionReport.limitations,
                `[O6B_RESTORED_CANDIDATE:${restoredTerminal.terminalState}] ${restoredTerminal.reason}`,
              ],
            },
          } : {}),
        }
      } else {
        const w2Rollback = await attemptW2StrictRegressionRollback({
          runner,
          report,
          auditTaintPartition,
          executedAuditTools: lastAuditExecutedTools,
          v3Telemetry,
        })
        const provenanceFailed = !commitProvenanceValid
          || restoredTerminal?.terminalState === TERMINAL_STATES.PROVENANCE_FAILED
          || w2Rollback.provenanceFailed === true
        if (provenanceFailed) commitProvenanceValid = false
        committedResult = buildExhaustedFailureResult({
          result,
          issues: checked.value.issues,
          reason: checked.value.reason,
          priorWorkReturns,
          maxWorkReturns,
          ruleVersion: checked.state.graph.state.plan.ruleVersion,
          provenanceFailed,
        })
        if (w2Rollback.rollbackReceipt) {
          w2RollbackReceipt = w2Rollback.rollbackReceipt
          deliveredTreeDigest = w2RollbackReceipt.postRollbackIntegrityDigest
        }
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
      }
    } else {
      if (['PASS', 'COMPLETE'].includes(committedResult?.outcome)) {
        if (typeof runner.host.workspace?.auditDiffSnapshot === 'function') {
          const liveSingleSnap = runner.host.workspace.auditDiffSnapshot({ skipIntermediateExport: true })
          const singleExportCheck = verifyExportReconciliation(workspaceAuditSnapshot, liveSingleSnap, { required: exportReconciliationRequired })
          if (!isStrictLiveAuditSnapValid(liveSingleSnap, { required: exportReconciliationRequired }) || !singleExportCheck.ok) {
            commitProvenanceValid = false
          }
          commitExportTreeDigest = singleExportCheck.digest
        } else if (exportReconciliationRequired) {
          commitProvenanceValid = false
        }
      }
      if (!commitProvenanceValid || (runner.config?.v3Dynamics?.sixStateTerminalGate && workspaceAuditSnapshot?.provenanceValid === false)) {
        const gate = evaluateSixStateTerminalGate({ provenanceValid: false })
        const auditOutcome = checked.state.graph.state.plan.ruleVersion ? 'FAILED' : 'BLOCKED'
        committedResult = {
          ...result,
          outcome: auditOutcome,
          summary: `${gate.terminalState}: ${gate.reason}`,
          ...(result.executionReport ? {
            executionReport: {
              ...result.executionReport,
              limitations: [...result.executionReport.limitations, `[${gate.terminalState}] ${gate.reason}`],
            },
          } : {}),
        }
      }
    }
  }
  let finishSupervisedEntered = false
  let graphCommitAcknowledged = false
  try {
    const commitPermit = kernel
      ? kernel.authorizeCommit({
          context: commitContext,
          proposalHash,
          selectedDeliveryProposalHash: commitDeliveryReport ? digest(commitDeliveryReport) : null,
          prospectiveExportTreeDigest: commitExportTreeDigest,
          inspectionHash: commitInspectionHash,
          evidenceRoot: commitGateAssessment?.evidenceRoot ?? kernel.ledger.evidenceRoot(),
          gateReceiptHash: commitGateAssessment?.gateReceiptHash ?? digest({ legacyGate: true, proposalHash, verdict: checked.value.verdict }),
          reviewReceiptHash: checked.record.resultHash,
          expectedGraphRevision: checked.state.revision,
          outcome: committedResult.outcome,
          gateAssessment: commitGateAssessment,
          provenanceValid: commitProvenanceValid,
        })
      : null
    commitWithPermit({
      runner,
      state: checked.state,
      report,
      deliveryReport: commitDeliveryReport,
      prospectiveExportTreeDigest: commitExportTreeDigest,
      modeBasis: commitModeBasis,
      committedResult,
      permit: commitPermit,
      onEnterFinishSupervised: () => { finishSupervisedEntered = true },
      onGraphCommitted: () => { graphCommitAcknowledged = true },
      checkMeta: {
        runId: checked.record.runId,
        requestHash: checked.record.requestHash,
        resultHash: checked.record.resultHash,
        submissionHash: proposalHash,
        ...(commitDeliveryReport ? { selectedDeliveryReportHash: digest(commitDeliveryReport) } : {}),
        ...(commitSnapshot ? { acceptanceSnapshotHash: commitSnapshot.snapshotHash } : {}),
        ...(reworkLimitExhausted ? { reworkLimitExhausted: true } : {}),
        ...(w2RollbackReceipt ? { w2RollbackReceipt } : {}),
        ...(cleanSlateTournamentReceipt ? { cleanSlateTournament: cleanSlateTournamentReceipt } : {}),
        ...(deliveredTreeDigest ? { deliveredTreeDigest } : {}),
      },
    })
  } catch (commitError) {
    // Astra Stage-0 NEW-P1-02 + P5-NEW-P1-02 + Pass-8 P6-NEW-P1-05: 3-state commit resolution
    // (COMMITTED | DEFINITIVELY_UNCOMMITTED | UNKNOWN).
    // 1. Authoritative in-process graphCommitAcknowledged ALWAYS overrides a stale subsequent graph.read()!
    // 2. If finishSupervised() was NEVER entered (e.g., authorizeCommit threw), commit is DEFINITIVELY_UNCOMMITTED.
    // 3. Once finishSupervised() HAS been entered and threw before returning, NEVER classify a negative read as
    //    DEFINITIVELY_UNCOMMITTED (guards against write-then-throw + stale-read rolling back a committed S0 PASS!);
    //    keep COMMIT_S0_PENDING as UNKNOWN so S0 remains intact on disk if committed, and next CHECK_RESULT
    //    cleanly restores S1 if truly uncommitted!
    let commitResolution = graphCommitAcknowledged
      ? 'COMMITTED'
      : (!finishSupervisedEntered ? 'DEFINITIVELY_UNCOMMITTED' : 'UNKNOWN')
    let resolutionReadError = null
    if (!graphCommitAcknowledged && finishSupervisedEntered) {
      try {
        const persisted = runner.graph.read()
        if (persisted && Array.isArray(persisted?.supervision?.outcomes)) {
          const committed = persisted.supervision.outcomes.some(o =>
            o?.taskId === report.taskId
            && o?.attemptId === report.attemptId
            && o?.check?.runId === checked.record.runId,
          )
          commitResolution = committed ? 'COMMITTED' : 'UNKNOWN'
        }
      } catch (readErr) {
        resolutionReadError = readErr
        commitResolution = 'UNKNOWN'
      }
    }
    if (commitResolution === 'COMMITTED') {
      if (clearCleanSlateAfterCommit) {
        runner.v3CandidateStore?.clearCleanSlateCandidate?.(report.taskId, report.attemptId)
        runner.cleanSlateAuthorityJournal?.clearAttempt?.(report.taskId, report.attemptId)
      }
    } else if (commitResolution === 'DEFINITIVELY_UNCOMMITTED' && restoredS0ToDisk && tournamentState?.s1Snap && snapshotDriver) {
      try {
        const backToS1 = await snapshotDriver.restoreCandidate(tournamentState.s1Snap)
        const revalS1 = backToS1?.ok && backToS1?.provenanceValid
          ? snapshotDriver.revalidateCandidate(tournamentState.s1Snap)
          : null
        if (revalS1?.ok && revalS1?.provenanceValid) {
          runner.v3CandidateStore?.setCleanSlateLifecycleStage?.(report.taskId, report.attemptId, 'TOURNAMENT_ACTIVE')
        }
      } catch {}
    } else if (commitResolution === 'UNKNOWN' && restoredS0ToDisk) {
      if (commitError && typeof commitError === 'object') {
        commitError.commitResolution = 'UNKNOWN'
        commitError.graphReadError = resolutionReadError?.message ?? String(resolutionReadError ?? '')
      }
    }
    throw commitError
  }
  // Astra Stage-0 NEW-P1-02: only clear savedS0 AFTER graph commit is durably acknowledged!
  if (clearCleanSlateAfterCommit) {
    runner.v3CandidateStore?.clearCleanSlateCandidate?.(report.taskId, report.attemptId)
    runner.cleanSlateAuthorityJournal?.clearAttempt?.(report.taskId, report.attemptId)
  }
  return null
}

function acceptedFact(runner, state, signal) {
  if (runner.config.supervisionContext === 'reports') {
    state.supervision.outcomes.forEach(outcome => outcome.evidence.forEach(ref => proof(runner, ref, signal)))
    return executionReportHistory(state).at(-1)
  }
  const outcome = state.supervision.outcomes.at(-1)
  outcome.evidence.forEach(ref => proof(runner, ref, signal))
  const task = state.graph.state.plan.nodes.find(node => node.id === outcome.taskId).key
  const execution = outcome.check ? executionFacts(runner, outcome, signal, state) : 'TRUSTED_RECONCILIATION'
  // The full snapshot already contains this version's context nodes and reports.
  if (outcome.check) delete execution.localContext
  const attached = outcome.result.artifacts.map(ref => {
    try {
      const [fact] = readWorkspaceFacts(runner, [ref], signal)
      return { source: fact.source, text: fact.text, valid: true }
    } catch (error) {
      signal.throwIfAborted()
      return { source: ref, valid: false, error: error.code ?? 'ARTIFACT_UNAVAILABLE' }
    }
  })
  return {
    task,
    attemptId: outcome.attemptId,
    revision: outcome.revision,
    contextVersion: outcome.contextVersion,
    result: outcome.result,
    evidence: outcome.evidence,
    attached,
    execution,
    qualification: 'ACCEPTED_DISPOSITION_NOT_GOAL_ACCEPTANCE',
  }
}

async function checkPlan(runner, state, sourceAgent, signal) {
  const entry = state.supervision.outcomes.at(-1)
  assertAuthority(runner, entry.authorityHash, sourceAgent, signal)
  const latest = acceptedFact(runner, state, signal)
  const snapshot = revisionSnapshot(runner)
  // The per-call ticket is excluded from the input identity used to resume this role.
  delete snapshot.checksum
  const checked = await supervisedRole(
    runner,
    state,
    'plan_check',
    runner.config.supervisionContext === 'reports' ? planReviewInstruction : planInstruction,
    { contract: runner.config.revision.policy, snapshot, latest },
    planCheck,
    signal,
  )
  assertAuthority(runner, entry.authorityHash, sourceAgent, signal)
  if (digest(acceptedFact(runner, checked.state, signal)) !== digest(latest)) fail('SUPERVISION_PLAN_EVIDENCE_CHANGED')
  const control = checked.state.supervision
  if (checked.value.verdict === 'CURRENT') {
    const next = runner.graph.updateSupervision(checked.state, ready(control))
    runner.publish('plan-checked')
    return summary(runner, next, 'RESULT_COMMITTED', { outcome: entry.result.outcome, plan: 'CURRENT' })
  }
  runner.graph.updateSupervision(checked.state, {
    phase: 'REVISE',
    outcomes: control.outcomes,
    signal: {
      revision: checked.state.revision,
      contextVersion: checked.state.contexts.version,
      attemptId: entry.attemptId,
      runId: checked.record.runId,
    },
  })
  runner.publish('plan-review-requested')
  return null
}

async function reviseFromSignal(runner, state, sourceAgent, signal) {
  const entry = state.supervision.outcomes.at(-1)
  assertAuthority(runner, entry.authorityHash, sourceAgent, signal)
  const receipt = readRoleRecord(runner, state.supervision.signal.runId)
  if (receipt?.phase !== 'COMPLETE') fail('SUPERVISION_REVISION_SIGNAL_REQUIRED')
  if (receipt.role === 'guidance_router') {
    const guidance = guidanceRecords(runner, resolveSessionId(sourceAgent)).find(row => row.routerRunId === receipt.runId)
    if (!guidance || digest(guidance.route) !== receipt.resultHash || guidance.route.action !== 'dispatch'
        || !guidance.jobs.some(job => job.role === 'updater' && job.status === 'RUNNING')
        || state.supervision.signal.revision !== state.revision
        || state.supervision.signal.contextVersion !== state.contexts.version
        || state.supervision.signal.attemptId !== entry.attemptId) {
      fail('SUPERVISION_REVISION_SIGNAL_REQUIRED')
    }
  } else {
    if (receipt.role !== 'plan_check') fail('SUPERVISION_REVISION_SIGNAL_REQUIRED')
    const verdict = planCheck.parse(roleRecordValue(receipt))
    const input = JSON.parse(receipt.payload.messages[1].content)
    if (verdict.verdict !== 'REVIEW_REQUIRED' || digest(verdict) !== receipt.resultHash
        || input.snapshot.revision !== state.revision || input.latest.attemptId !== entry.attemptId
        || input.latest.contextVersion !== entry.contextVersion) {
      fail('SUPERVISION_REVISION_SIGNAL_REQUIRED')
    }
  }
  const latest = acceptedFact(runner, state, signal)
  const prior = state.supervision.revisionFeedback
  let feedback
  if (prior) {
    const updater = readRoleRecord(runner, prior.updaterRunId)
    const reviewer = prior.reviewerRunId && readRoleRecord(runner, prior.reviewerRunId)
    if (digest(updater) !== prior.updaterHash || (reviewer && digest(reviewer) !== prior.reviewerHash)) {
      fail('SUPERVISION_REVISION_FEEDBACK_CHANGED')
    }
    if (JSON.parse(updater.payload.messages[1].content).snapshot.revision !== state.revision) {
      fail('SUPERVISION_REVISION_FEEDBACK_STALE')
    }
    feedback = {
      stage: prior.stage,
      proposalText: updater.submittedReport ? JSON.stringify(updater.submittedReport) : updater.response.text,
      ...(reviewer ? { review: roleRecordValue(reviewer) } : { programError: prior.programError }),
      qualification: 'Previous rejected candidate and review are evidence to reconsider under the current fixed contract, not additional authority.',
    }
  }
  const result = await runJointRevision(runner, {
    expectedRevision: state.revision,
    feedback,
    sourceAgent,
    signal,
    reason: '独立核对当前双图是否仍适用。复核信号不提供理由或修改方向，以已提交执行事实和固定合同判断。',
    facts: [
      { id: 'fact_0', text: JSON.stringify(latest) },
      ...(runner.config.supervisionContext === 'reports' ? [
        ...executionReportHistory(state).slice(0, -1).map((report, index) => ({ id: `report_${index}`, text: JSON.stringify(report) })),
        { id: 'planning', text: JSON.stringify(currentPlanningRecord(state)) },
        { id: 'contract', text: JSON.stringify(runner.config.revision.policy) },
      ] : []),
    ],
    verifyFacts: () => {
      assertAuthority(runner, entry.authorityHash, sourceAgent, signal)
      if (runner.graph.read().checksum !== state.checksum) fail('SUPERVISION_STALE_BASE')
      if (digest(acceptedFact(runner, state, signal)) !== digest(latest)) fail('SUPERVISION_PLAN_EVIDENCE_CHANGED')
    },
  })
  let next = runner.graph.read()
  if (result.status === 'REJECT') {
    const updaterRunId = result.roles.find(row => row.role === 'updater').runId
    const reviewerRunId = result.roles.find(row => row.role === 'reviewer')?.runId
    next = runner.graph.updateSupervision(next, {
      ...next.supervision,
      feedback: result.verdict ? reviewFeedback(result.verdict, 'reviewer') : result.error,
      revisionFeedback: {
        stage: reviewerRunId ? 'AUDIT' : 'PROGRAM',
        updaterRunId,
        updaterHash: digest(readRoleRecord(runner, updaterRunId)),
        ...(reviewerRunId
          ? { reviewerRunId, reviewerHash: digest(readRoleRecord(runner, reviewerRunId)) }
          : { programError: result.error }),
      },
    })
  } else if (result.status !== 'COMMITTED') {
    next = runner.graph.updateSupervision(next, {
      ...ready(next.supervision),
      ...(result.status === 'ESCALATE'
        ? { rootReferral: { runId: result.roles.find(row => row.role === 'updater').runId, reason: result.proposal.reason } }
        : {}),
    })
  }
  runner.publish('plan-checked')
  return summary(runner, next, 'RESULT_COMMITTED', { outcome: entry.result.outcome, plan: result.status })
}

async function advance(runner, sourceAgent, signal, options) {
  try { return await advanceSteps(runner, sourceAgent, signal, options) } catch (error) {
    if (error.code === 'FLOW_YIELD') return error.result
    if (isRoleHandoffSuspended(error)) return buildRoleHandoffPause(error.details?.handoff)
    throw error
  }
}

async function advanceSteps(runner, sourceAgent, signal, { initialState, admitted } = {}) {
  if (revisionRecoveryState(runner).length && !runner.workflowControl?.recoverModel) {
    fail('REVISION_UNKNOWN_ROLE_REQUIRES_RECONCILIATION')
  }
  let state = initialState ?? runner.graph.read()
  if (isUnitFlow(runner, state) && runner.workflow.detachedBoundary(state)) {
    const pending = await runner.workflow.finishBoundaries(state, signal)
    if (pending) return pending
    state = runner.graph.read()
    if (state.supervision.phase === 'READY') return summary(runner, state, 'RESULT_COMMITTED')
  }
  if (state.supervision.phase === 'REWORK_RESULT') return summary(runner, state, 'RESULT_WORK_REQUIRED')
  if (state.supervision.phase === 'REPAIR_RESULT') {
    const { report, authorityHash } = state.supervision.pending
    assertAuthority(runner, authorityHash, sourceAgent, signal)
    const repairPrompt = repairInstruction + '\n\n'
      + (runner.config.supervisionContext === 'reports' ? EXECUTION_REPORT_INSTRUCTION : LEGACY_DISPOSITION_INSTRUCTION)
    const cleanSlateRepairMode = runner.config?.v3Dynamics?.reworkStrategy === 'clean-slate-select'
    if (cleanSlateRepairMode && (runner.v3CandidateStore?.storeCorrupted || runner.cleanSlateAuthorityJournal?.corrupted)) {
      fail('CLEAN_SLATE_STORE_CORRUPTED', {
        taskId: report.taskId,
        attemptId: report.attemptId,
        reason: 'Candidate snapshot store or authority journal is corrupted; refusing clean-slate REPORT repair.',
      })
    }
    const savedS0ForRepair = cleanSlateRepairMode
      ? (runner.v3CandidateStore?.getCleanSlateCandidate?.(report.taskId, report.attemptId) ?? null)
      : null
    const pendingExecFacts = executionFacts(runner, report, signal, state)
    const repairPriorReturns = Array.isArray(pendingExecFacts.precedingSegments) ? pendingExecFacts.precedingSegments.length : 0
    // Astra Stage-0 P1-01: if savedS0 was lost during an active Cycle-2 clean-slate repair, fail closed
    // BEFORE constructing any repair offer (never expose combined [c0, c1] facts to S1 repair!).
    if (cleanSlateRepairMode && repairPriorReturns > 0 && !savedS0ForRepair) {
      fail('CLEAN_SLATE_STATE_LOST', {
        taskId: report.taskId,
        attemptId: report.attemptId,
        priorWorkReturns: repairPriorReturns,
        reason: 'Clean-slate candidate state (S0) missing during REPORT repair; refusing to offer repair with combined facts.',
      })
    }
    const repairCleanSlate = Boolean(savedS0ForRepair)
    // Astra Stage-0 Pass-6 P1-01: inside an active frozen pairwise tournament, pendingRepairOrigin
    // MUST be explicitly 'S0' or 'S1'! NEVER silently treat missing/invalid origin as 'S1'!
    // (An initial S1 submission that failed inspectResult BEFORE tournament freeze still has
    // frozenTournamentId === null and legitimately repairs S1.)
    const pendingRepairOrigin = savedS0ForRepair?.pendingRepairOrigin ?? null
    const bundleFrozenForRepair = Boolean(savedS0ForRepair && hasAnyFrozenS1BundleField(savedS0ForRepair))
    const authorityFrozenForRepair = Boolean(
      state.supervision?.cleanSlateAuthority?.tournament?.frozenTournamentId
      || runner.cleanSlateAuthorityJournal?.getAttempt?.(report.taskId, report.attemptId)?.tournament?.frozenTournamentId,
    )
    const tournamentWasFrozenForRepair = bundleFrozenForRepair || authorityFrozenForRepair
    let activeRepairAuthForTransition = null
    if (bundleFrozenForRepair) {
      const hostProvidesAuditSnap = typeof runner.host.workspace?.auditDiffSnapshot === 'function'
      const frozenRepairCheck = validateFrozenTournamentBundle(savedS0ForRepair, {
        hostProvidesAuditSnap,
        storeCorrupted: Boolean(runner.v3CandidateStore?.storeCorrupted || runner.cleanSlateAuthorityJournal?.corrupted),
      })
      if (!frozenRepairCheck.ok) {
        fail(frozenRepairCheck.code, {
          taskId: report.taskId,
          attemptId: report.attemptId,
          reason: frozenRepairCheck.reason,
        })
      }
    }
    if (tournamentWasFrozenForRepair && !bundleFrozenForRepair && savedS0ForRepair) {
      fail('CLEAN_SLATE_STORE_STALE_OR_ROLLBACK', {
        taskId: report.taskId,
        attemptId: report.attemptId,
        reason: 'Persisted authority already records a frozen tournament during REPORT repair; refusing stale unfrozen candidate store.',
      })
    }
    if (tournamentWasFrozenForRepair) {
      if (pendingRepairOrigin !== 'S0' && pendingRepairOrigin !== 'S1') {
        fail('CLEAN_SLATE_REPAIR_ORIGIN_MISSING', {
          taskId: report.taskId,
          attemptId: report.attemptId,
          pendingRepairOrigin,
          reason: 'Pairwise tournament REPORT repair requires explicit pendingRepairOrigin ("S0" or "S1"); refusing silent fallback to S1.',
        })
      }
      // Astra Stage-0 Pass-7 P6-NEW-P1-01 + Pass-8 P7-NEW-P1-01: verify pendingRepairOrigin against
      // BOTH immutable tournament slot binding AND single-use current-transition graph repair authorization!
      const binding = savedS0ForRepair.pendingRepairBinding
      if (!binding || typeof binding !== 'object' || typeof binding.bindingHash !== 'string') {
        fail('CLEAN_SLATE_REPAIR_ORIGIN_MISMATCH', {
          taskId: report.taskId,
          attemptId: report.attemptId,
          reason: 'Pairwise tournament REPORT repair lacks cryptographic pendingRepairBinding.',
        })
      }
      const { bindingHash, ...bindingPayload } = binding
      const slotMapForRepair = {
        A: savedS0ForRepair.frozenTournamentSlotOrder[0],
        B: savedS0ForRepair.frozenTournamentSlotOrder[1],
      }
      const expectedOriginFromSlot = slotMapForRepair[binding.selectedSlot] ?? null
      const reviewRec = binding.reviewRunId ? readRoleRecord(runner, binding.reviewRunId) : null
      const reviewVal = reviewRec ? roleRecordValue(reviewRec) : null
      const tourAuth = state.supervision?.cleanSlateAuthority?.tournament ?? null
      const activeAuth = tourAuth?.activeRepairAuth ?? null
      const consumedIds = Array.isArray(tourAuth?.consumedReviewRunIds) ? tourAuth.consumedReviewRunIds : []
      const currentFeedbackHash = typeof state.supervision.feedback === 'string' ? digest(state.supervision.feedback) : null
      const transitionAuthValid = Boolean(
        tourAuth
        && activeAuth
        && activeAuth.consumed === false
        && !consumedIds.includes(binding.reviewRunId)
        && binding.repairAuthId === activeAuth.repairAuthId
        && binding.reviewGeneration === activeAuth.reviewGeneration
        && binding.reviewGeneration === tourAuth.reviewGeneration
        && binding.reviewRunId === activeAuth.reviewRunId
        && binding.reviewResultHash === activeAuth.reviewResultHash
        && binding.selectedSlot === activeAuth.selectedSlot
        && binding.derivedOrigin === activeAuth.expectedOrigin
        && binding.feedbackHash === activeAuth.feedbackHash
        && currentFeedbackHash === activeAuth.feedbackHash,
      )
      const bindingValid = digest(bindingPayload) === bindingHash
        && binding.tournamentId === savedS0ForRepair.frozenTournamentId
        && binding.derivedOrigin === pendingRepairOrigin
        && expectedOriginFromSlot === pendingRepairOrigin
        && Boolean(reviewRec)
        && reviewRec.resultHash === binding.reviewResultHash
        && reviewVal?.verdict === 'RETURN'
        && reviewVal?.selectedCandidate === binding.selectedSlot
        && transitionAuthValid
      if (!bindingValid) {
        fail('CLEAN_SLATE_REPAIR_ORIGIN_MISMATCH', {
          taskId: report.taskId,
          attemptId: report.attemptId,
          pendingRepairOrigin,
          selectedSlot: binding.selectedSlot ?? null,
          reason: 'Pairwise tournament REPORT repair origin contradicts current-transition repair authorization, immutable tournament slot binding, or persisted review receipt.',
        })
      }
      activeRepairAuthForTransition = activeAuth
    }
    const repairingS0 = pendingRepairOrigin === 'S0'
    if (repairingS0) {
      const s0RepairCheck = validateCleanSlateS0Bundle(savedS0ForRepair, {
        taskId: report.taskId,
        attemptId: report.attemptId,
        expectedSegmentTraceSha: pendingExecFacts.precedingSegments?.[0]?.trace?.sha256 ?? null,
        requireSegmentTrace: true,
        s1TraceSha: report.evidence?.[0]?.sha256 ?? null,
        storeCorrupted: Boolean(runner.v3CandidateStore?.storeCorrupted),
      })
      if (!s0RepairCheck.ok || !runner.host?.workspace?.incrementalSnapshotter) {
        fail('CLEAN_SLATE_S0_REPAIR_CONTEXT_MISSING', {
          taskId: report.taskId,
          attemptId: report.attemptId,
          checkCode: s0RepairCheck.ok ? 'SNAPSHOT_DRIVER_MISSING' : s0RepairCheck.code,
          reason: s0RepairCheck.ok
            ? 'S0-targeted REPORT repair requires incrementalSnapshotter; refusing fallback to S1.'
            : s0RepairCheck.reason,
        })
      }
    }
    if (savedS0ForRepair) {
      const graphAuthForRepair = state.supervision?.cleanSlateAuthority ?? null
      const journalAuthForRepair = runner.cleanSlateAuthorityJournal?.getAttempt?.(report.taskId, report.attemptId) ?? null
      const tidForRepair = savedS0ForRepair.frozenTournamentId ?? graphAuthForRepair?.tournament?.frozenTournamentId ?? journalAuthForRepair?.tournament?.frozenTournamentId ?? null
      const authRepairMatch = validateCleanSlateAuthorityMatch(savedS0ForRepair, {
        graphAuthority: graphAuthForRepair,
        journalAuthority: journalAuthForRepair,
        storeRawProbeUsage: tidForRepair ? (runner.v3CandidateStore?.getRawTournamentProbeUsage?.(tidForRepair) ?? 0) : 0,
        storeRawProvenanceFailed: tidForRepair ? Boolean(runner.v3CandidateStore?.hasRawTournamentProvenanceFailed?.(tidForRepair)) : false,
      })
      if (!authRepairMatch.ok) {
        fail(authRepairMatch.code, {
          taskId: report.taskId,
          attemptId: report.attemptId,
          reason: authRepairMatch.reason,
        })
      }
    }
    const targetReportForRepair = repairingS0 ? savedS0ForRepair.report : report
    const repairFacts = repairingS0
      ? savedS0ForRepair.localFacts
      : (repairCleanSlate ? candidateScopedFacts(pendingExecFacts) : pendingExecFacts)
    const repairInput = {
      ...leafRequest(runner, state, repairFacts, {
        excludeInitialSegmentSharedContext: !repairingS0 && repairCleanSlate,
        onlyInitialSegmentSharedContext: repairingS0,
      }),
      previousSubmission: targetReportForRepair.text,
      feedback: state.supervision.feedback,
    }
    // Astra Stage-0 P1-01: transport-independent snapshot-bound repair validation (runs for BOTH
    // direct JSON, draft tool, AND external roleHandoff before persisting any repaired declaration!).
    const repairValidator = runner.config.supervisionContext === 'reports'
      ? async parsedItem => {
          checkOutcome(state.graph.state.plan.ruleVersion, parsedItem, repairInput.execution)
          const pendingTaskId = state.supervision.pending?.report?.taskId
          const runInspect = () => inspectExecutionReport(runner, parsedItem, repairInput.execution, signal, state, {
            taskId: pendingTaskId,
            routeDeliveryPlan: pendingTaskId ? readRouteDeliveryPlan(runner, pendingTaskId) : null,
          })
          const repairSnap = repairingS0 ? savedS0ForRepair.snapshot : null
          const snapDriver = runner.host?.workspace?.incrementalSnapshotter ?? null
          // Astra Stage-0 P1-01B: S0-targeted repair MUST NEVER fall back to validating against S1's active disk tree!
          if (repairingS0 && (!repairSnap?.ok || !repairSnap?.provenanceValid || !snapDriver)) {
            fail('CLEAN_SLATE_S0_SNAPSHOT_MISSING', {
              taskId: pendingTaskId ?? null,
              reason: 'S0-targeted REPORT repair requires a provenance-valid S0 snapshot and incrementalSnapshotter; refusing validation against active tree.',
            })
          }
          if (repairSnap && snapDriver) {
            const activeSnap = snapDriver.captureCandidate({ stage: 'pre-s0-repair-validate' })
            if (!activeSnap?.ok || !activeSnap?.provenanceValid) {
              fail('PROVENANCE_FAILED', { reason: 'Failed capturing active workspace snapshot before S0 report validation.' })
            }
            if (typeof snapDriver.withCandidateTree === 'function') {
              const swapped = await snapDriver.withCandidateTree(repairSnap, activeSnap, runInspect)
              if (!swapped?.ok || !swapped?.provenanceValid) {
                fail('PROVENANCE_FAILED', { reason: swapped?.reason ?? 'Failed validating repaired S0 report against S0 snapshot.' })
              }
            } else {
              const toS0 = await snapDriver.restoreCandidate(repairSnap)
              if (!toS0?.ok || !toS0?.provenanceValid) {
                fail('PROVENANCE_FAILED', { reason: toS0?.reason ?? 'Failed switching to S0 snapshot for report validation.' })
              }
              try {
                await runInspect()
              } finally {
                const back = await snapDriver.restoreCandidate(activeSnap)
                if (!back?.ok || !back?.provenanceValid) {
                  fail('PROVENANCE_FAILED', { reason: back?.reason ?? 'Failed restoring S1 snapshot after S0 report validation.' })
                }
              }
            }
          } else {
            await runInspect()
          }
          return parsedItem
        }
      : null
    const repaired = await supervisedRole(
      runner,
      state,
      'result_repair',
      state.graph.state.plan.ruleVersion ? binaryInstruction(repairPrompt) : repairPrompt,
      repairInput,
      dispositionSchema,
      signal,
      repairValidator,
      { repairSnapshot: repairingS0 ? savedS0ForRepair.snapshot : null, repairingS0 },
    )
    assertAuthority(runner, authorityHash, sourceAgent, signal)
    const buildPostRepairAuthority = ({ nextS0Report = null, nextS0BundleSeal = null } = {}) => {
      const prevAuth = repaired.state.supervision?.cleanSlateAuthority ?? state.supervision?.cleanSlateAuthority ?? null
      if (!prevAuth) return undefined
      const prevTour = prevAuth.tournament ?? null
      const consumedId = activeRepairAuthForTransition?.reviewRunId ?? null
      const nextConsumed = prevTour
        ? (consumedId && !prevTour.consumedReviewRunIds.includes(consumedId)
            ? [...prevTour.consumedReviewRunIds, consumedId]
            : [...prevTour.consumedReviewRunIds])
        : null
      const nextS0Decl = nextS0Report ? computeS0DeclarationDigest(nextS0Report) : prevAuth.s0DeclarationDigest
      const nextRepairGen = nextS0Report ? prevAuth.s0RepairGeneration + 1 : prevAuth.s0RepairGeneration
      const nextAuthority = {
        ...prevAuth,
        generation: prevAuth.generation + 1,
        s0DeclarationDigest: nextS0Decl ?? prevAuth.s0DeclarationDigest,
        s0BundleSeal: nextS0BundleSeal ?? prevAuth.s0BundleSeal,
        s0RepairGeneration: nextRepairGen,
        ...(prevTour ? {
          tournament: {
            ...prevTour,
            consumedReviewRunIds: nextConsumed,
            activeRepairAuth: null,
          },
        } : {}),
      }
      runner.cleanSlateAuthorityJournal?.recordS0Repair?.(report.taskId, report.attemptId, {
        s0DeclarationDigest: nextAuthority.s0DeclarationDigest,
        s0BundleSeal: nextAuthority.s0BundleSeal,
        s0RepairGeneration: nextAuthority.s0RepairGeneration,
        consumedReviewRunId: consumedId,
      })
      return nextAuthority
    }
    if (repairingS0) {
      const updatedS0Report = { ...savedS0ForRepair.report, text: JSON.stringify(repaired.value), repairRunId: repaired.record.runId }
      const updatedS0Inspected = {
        ...(savedS0ForRepair.inspected ?? {}),
        submission: repaired.value,
      }
      runner.v3CandidateStore?.updateCleanSlateS0Report?.(report.taskId, report.attemptId, updatedS0Report, updatedS0Inspected)
      const updatedBundle = runner.v3CandidateStore?.getCleanSlateCandidate?.(report.taskId, report.attemptId)
      const nextAuth = buildPostRepairAuthority({
        nextS0Report: updatedS0Report,
        nextS0BundleSeal: updatedBundle?.s0BundleSeal ?? null,
      })
      state = runner.graph.updateSupervision(repaired.state, {
        phase: 'CHECK_RESULT',
        outcomes: state.supervision.outcomes,
        pending: { authorityHash, report, selectedCandidateRepairRunId: repaired.record.runId },
        ...(nextAuth ? { cleanSlateAuthority: nextAuth } : {}),
      })
      // Astra Stage-0 P1-01A: ONLY clear pendingRepairOrigin AFTER graph.updateSupervision commits CHECK_RESULT!
      runner.v3CandidateStore?.setPendingCleanSlateRepairTarget?.(report.taskId, report.attemptId, null)
    } else {
      const nextAuth = buildPostRepairAuthority()
      state = runner.graph.updateSupervision(repaired.state, {
        phase: 'CHECK_RESULT',
        outcomes: state.supervision.outcomes,
        pending: { authorityHash, report: { ...report, text: JSON.stringify(repaired.value), repairRunId: repaired.record.runId } },
        ...(nextAuth ? { cleanSlateAuthority: nextAuth } : {}),
      })
      if (savedS0ForRepair) {
        runner.v3CandidateStore?.setPendingCleanSlateRepairTarget?.(report.taskId, report.attemptId, null)
      }
    }
  }
  if (state.supervision.phase === 'CHECK_RESULT') {
    const review = () => checkResult(runner, state, sourceAgent, signal, admitted?.checksum === state.checksum ? admitted.facts : undefined)
    const result = isUnitFlow(runner, state) ? await resultBoundary(runner, state, sourceAgent, signal, review) : await review()
    if (result) return result
    state = runner.graph.read()
  }
  if (state.supervision.phase === 'HIERARCHY') {
    const authority = state.supervision.hierarchy?.routeAuthority ?? state.supervision.outcomes.at(-1)?.authorityHash
    return advanceHierarchy(runner, signal, () => { if (authority) assertAuthority(runner, authority, sourceAgent, signal) })
  }
  if (state.supervision.phase === 'CHECK_PLAN') {
    const result = await checkPlan(runner, state, sourceAgent, signal)
    if (result) return result
    state = runner.graph.read()
  }
  if (state.supervision.phase === 'REVISE') return reviseFromSignal(runner, state, sourceAgent, signal)
  fail('SUPERVISION_NO_PENDING_CHECK')
}

/** The active worker is closed and its terminal trace is durable before queuing a result. */
export async function superviseResult(runner, { report, authorityHash, sourceAgent, signal }) {
  const state = runner.graph.read()
  const facts = executionFacts(runner, report, signal, state)
  const queued = runner.graph.updateSupervision(state, {
    phase: 'CHECK_RESULT',
    outcomes: state.supervision.outcomes,
    pending: { report, authorityHash },
    ...(state.supervision.cleanSlateAuthority ? { cleanSlateAuthority: state.supervision.cleanSlateAuthority } : {}),
  })
  runner.publish('result-submitted')
  return advance(runner, sourceAgent, signal, { admitted: { checksum: queued.checksum, facts } })
}

export async function continueSupervision(runner, { expectedRevision, checkpointChecksum, sourceAgent, signal = new AbortController().signal } = {}, initialState) {
  if (!runner.config.supervision || runner.closed || runner.busy) fail('SUPERVISION_UNAVAILABLE_OR_BUSY')
  const before = initialState === undefined ? runner.graph.read() : initialState
  if (before?.supervision.phase === 'REWORK_RESULT' && !runner.workflow?.detachedBoundary(before)) {
    if (before.revision !== expectedRevision || before.checksum !== checkpointChecksum) fail('SUPERVISION_STALE_BASE')
    const continuation = runner.checkpointStatus(before)
    const blobs = runner.host.storage.blobs
    const rawPrefix = typeof runner.activeRunBlobKey === 'function'
      ? runner.activeRunBlobKey(before)
      : runner.activeRunDirectory?.(before)
    const runKey = rawPrefix ? normKey(blobs.keyFromRef?.(rawPrefix) ?? rawPrefix) : null
    if (continuation?.phase === 'UNAVAILABLE' && runKey && blobs.exists(runKey)) {
      fail('DIRECT_CORRECTION_CHECKPOINT_UNAVAILABLE')
    }
    if (continuation?.phase !== 'UNAVAILABLE' && continuation?.phase !== 'NO_CHECKPOINT'
        && !continuation.resumablePhase && !runner.workflowControl?.recoverModel) {
      fail('DIRECT_CORRECTION_REQUIRES_RECOVERY')
    }
    return runner.execute({
      expectedRevision,
      sourceAgent,
      signal,
      correction: true,
      resume: Boolean(continuation?.checksum),
      checkpointChecksum: continuation?.checksum,
      recover: Boolean(runner.workflowControl?.recoverModel),
      correctionChecksum: checkpointChecksum,
    })
  }
  signal.throwIfAborted()
  const control = new AbortController()
  const abort = () => control.abort(signal.reason)
  signal.addEventListener('abort', abort, { once: true })
  let lease
  let drained
  runner.busy = true
  runner.drained = new Promise(resolve => { drained = resolve })
  runner.current = { sourceAgent, dispose: async () => control.abort(new Error('DYNAMIC_CONTEXT_RUNNER_CLOSED')) }
  try {
    if (runner.config.direct?.durable) {
      if (!runner.host.capabilities?.durableLease || typeof runner.host.storage.acquireLease !== 'function') {
        fail('DIRECT_DURABLE_LEASE_UNSUPPORTED')
      }
      lease = await runner.host.storage.acquireLease('workflow')
    }
    await warmRevisionRecovery(runner, control.signal)
    const state = runner.graph.read()
    if (!state || state.revision !== expectedRevision || state.checksum !== checkpointChecksum) fail('SUPERVISION_STALE_BASE')
    return await advance(runner, sourceAgent, control.signal, { initialState: state })
  } finally {
    signal.removeEventListener('abort', abort)
    await lease?.release?.()
    runner.current = null
    runner.busy = false
    drained()
  }
}

export { advance as advanceUnderLease }
