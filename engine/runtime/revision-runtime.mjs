// SPDX-License-Identifier: GPL-3.0-only
import { randomUUID, createHash } from 'node:crypto'
import { setImmediate as yieldToLoop } from 'node:timers/promises'
import { ZodError } from 'zod'
import { copy, digest, view, GraphError, revisionOutlook } from 'unitflow-core/graph'
import { parseModelJSON, diagnostic, feedbackText, validationBoundary } from 'unitflow-core/validation'
import { roleRunId } from '../workflow/role-run.mjs'
import { stableUuid } from '../workflow/runtime.mjs'
import { restricted, roleInputMessages, visibleHostTools } from '../workflow/visibility.mjs'
import { stageRecord } from '../workflow/stages.mjs'
import { indexRole } from '../workflow/materials.mjs'
import { currentPlanningRecord, criteriaInstruction, criteriaReportSources } from '../acceptance-protocol.mjs'
import { livePermissionAuthority } from '../execution/checkpoints.mjs'
import { COMPACTION_INSTRUCTION } from '../execution/compaction-policy.mjs'
import { requestParameters, measureInput, resolveReasoningPolicy, checkUsage } from '../execution/api-protocol.mjs'
import { IMAGE_WINDOW, imageWindowPayload, imageWireByteBound } from '../execution/image-window.mjs'
import { rolePrompt, roleTools, roleScope, roleMessagesMatch, unitBindingTools, assertPreloadBudget } from '../policies/role-policy.mjs'
import { bindRoleModel, roleReasoningSource } from '../policies/role-models.mjs'
import { roleToolOutcome, toolErrorBlock, toolErrorBlocked } from '../policies/tool-error-policy.mjs'
import { indexesRoleInput } from '../policies/role-input-index.mjs'
import { createRoleContext, rolePressureTokens, roleWindow } from '../policies/role-context.mjs'
import { workspaceAuditTools } from '../evidence/workspace-audit.mjs'
import { executionReportHistory, REPORT_PROTOCOL } from '../evidence/report-evidence.mjs'
import { createReportDraft, standardReportTemplate, REPORT_GENERATE, REPORT_SUBMIT } from '../evidence/report-draft.mjs'
import { blueprintDeletionGuidance } from '../evidence/format-examples.mjs'
import { fail, describeContextBindings, currentSharedContexts } from '../core.mjs'
import { semanticsFor } from '../supervision-semantics.mjs'
import { blockageSituation, decisionHistoryRoles } from '../blockage-protocol.mjs'
import { checkRevisionProgress, REVISION_PROGRESS_RULE } from '../blockage-diagnosis.mjs'
import { withUserGuidance } from './guidance-state.mjs'
import { ROLE_HANDOFF_SUSPENDED, assertExternalDeliveryEnvelope, roleHandoffSuspendedError } from './role-handoff.mjs'
import { validateReview } from './review-feedback.mjs'
import { RevisionCoordinator, planDefinition, revisionProposalSchema } from './revision.mjs'
import { modificationReportSchema } from './revision-report.mjs'

const encoder = new TextEncoder()
const decoder = new TextDecoder('utf-8', { fatal: true })
const utf8Bytes = text => encoder.encode(String(text ?? '')).byteLength
const sha256 = data => createHash('sha256').update(data).digest('hex')
const resolveSessionId = target => (typeof target === 'string' ? target : target?.session?.id ?? target?.id ?? null)

function bytesEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.byteLength !== b.byteLength) return false
  for (let i = 0; i < a.byteLength; i++) if (a[i] !== b[i]) return false
  return true
}

function save(blobs, key, value) {
  blobs.writeBytes(key, encoder.encode(JSON.stringify(value) + '\n'), { replace: true })
}

function normalizeCompletion(raw) {
  if (!raw || typeof raw !== 'object') fail('DIRECT_COMPLETION_INVALID')
  const toolCalls = raw.message?.tool_calls ?? raw.toolCalls ?? []
  const finish = raw.finish ?? raw.finishReason ?? (toolCalls.length ? 'tool_calls' : 'stop')
  const text = raw.text ?? (typeof raw.message?.content === 'string' ? raw.message.content : '')
  const reasoning = raw.reasoning ?? raw.message?.reasoning_content ?? ''
  const message = raw.message ?? {
    role: 'assistant',
    content: text || null,
    ...(raw.reasoning !== undefined ? { reasoning_content: reasoning } : {}),
    ...(toolCalls.length ? { tool_calls: toolCalls } : {}),
  }
  const usage = checkUsage(raw.usage ?? null)
  const responseId = raw.responseId ?? null
  const responseBytes = raw.responseBytes ?? utf8Bytes(JSON.stringify(message))
  return { ...raw, message, text, reasoning, usage, finish, responseId, responseBytes }
}

const SENSITIVE_PATH_PARTS = new Set(['.dsh', '.git', '.agents', 'credentials', 'secrets'])

function assertPublicFactRef(refText) {
  const normalized = String(refText ?? '').replaceAll('\\', '/')
  const parts = normalized.split('/').filter(Boolean)
  const base = parts.at(-1) ?? ''
  if (parts.some(part => SENSITIVE_PATH_PARTS.has(part.toLowerCase()))
      || /^(?:\.env.*|credentials\.json|auth\.json|tokens?\.json)$/i.test(base)
      || /\.(?:key|pem|p12)$/i.test(base)) {
    throw new GraphError('REVISION_PRIVATE_EVIDENCE_DENIED')
  }
}

function readWorkspaceArtifactFacts(runner, references, signal) {
  if (!Array.isArray(references) || !references.length || references.some(ref => ref?.kind !== 'artifact')) {
    throw new GraphError('REVISION_ARTIFACT_EVIDENCE_REQUIRED')
  }
  const workspace = runner.host.workspace
  const evidence = runner.host.storage.evidence
  return references.map((ref, index) => {
    assertPublicFactRef(ref.ref)
    try { workspace.resolvePublicPath(ref.ref) } catch { throw new GraphError('REVISION_PRIVATE_EVIDENCE_DENIED') }
    const proof = evidence.verify('workspace', ref, signal, runner.graph?.artifactOptions)
    const targetRef = proof?.path ?? proof?.ref ?? ref.ref
    assertPublicFactRef(targetRef)
    const text = evidence.readText('workspace', targetRef)
    // Revalidate after reading: bytes inspected by the roles must match the receipt.
    evidence.verify('workspace', ref, signal, runner.graph?.artifactOptions)
    return { id: `fact_${index}`, text, source: { ...copy(ref), ref: targetRef } }
  })
}

function verifyWorkspaceArtifactFacts(runner, facts, signal) {
  const evidence = runner.host.storage.evidence
  for (const fact of facts) {
    assertPublicFactRef(fact.source.ref)
    evidence.verify('workspace', fact.source, signal, runner.graph?.artifactOptions)
    if (digest(evidence.readText('workspace', fact.source.ref)) !== digest(fact.text)) {
      throw new GraphError('REVISION_FACT_CHANGED')
    }
  }
}

export function contextDefinition(state) {
  const contexts = new Map(state.contexts.nodes.map(node => [node.id, node.key]))
  const tasks = new Map(state.graph.state.plan.nodes.map(node => [node.id, node.key]))
  return {
    nodes: state.contexts.nodes.map(({ key, content, parents, mutable }) => ({
      key,
      content,
      parents: parents.map(id => contexts.get(id)),
      ...(mutable ? { mutable: true } : {}),
    })),
    bindings: state.contexts.bindings.map(row => ({
      task: tasks.get(row.taskId),
      instruction: criteriaInstruction(state, row),
      contexts: row.contexts.map(id => contexts.get(id)),
      inheritReports: criteriaReportSources(state, row).map(id => tasks.get(id)),
      tools: row.tools,
      ...(row.baseline ? { baseline: row.baseline } : {}),
      ...(row.completion ? { completion: row.completion } : {}),
    })),
  }
}

const uncertainRole = phase => ['MODEL_PENDING', 'RESPONSE_RECEIVED', 'UNKNOWN_NO_REPLAY'].includes(phase)
const roleId = /^revision_[a-zA-Z][a-zA-Z0-9_.-]*_[a-f0-9-]{36}$/

export function readRoleRecord(runner, runId) {
  if (/^flow_stage_[0-9a-f]{64}$/.test(runId)) return stageRecord(runner, runId)
  if (!roleId.test(runId)) fail('REVISION_RECOVERY_SCOPE_REQUIRED')
  const blobs = runner.host.storage.blobs
  const key = `revisions/${runId}/role.json`
  if (!blobs.exists(key)) return null
  const stat = blobs.stat(key)
  if (!stat || stat.isDirectory) fail('REVISION_RECOVERY_RECORD_CHANGED')
  const record = JSON.parse(blobs.readText(key))
  if (record.runId !== runId || digest(record.payload) !== record.requestHash) fail('REVISION_RECOVERY_RECORD_CHANGED')
  for (const call of record.calls ?? []) {
    if (digest(call.payload) !== call.requestHash || (call.response && digest(call.response) !== call.responseHash)) {
      fail('REVISION_RECOVERY_RECORD_CHANGED')
    }
  }
  return record
}

export function listRoleRecordIds(runner) {
  const blobs = runner?.host?.storage?.blobs
  if (!blobs) return []
  return blobs.list('revisions').filter(name => roleId.test(name) && blobs.exists(`revisions/${name}/role.json`))
}

function savedRoleToolSchemas(record) {
  const byRole = new Map()
  for (const { purpose, payload } of record?.calls ?? []) {
    if (!payload.tools?.length || byRole.has(purpose)) continue
    const schemas = new Map()
    for (const tool of payload.tools) {
      const { name, description, parameters = tool.input_schema } = tool.function ?? tool
      if (typeof name === 'string' && typeof description === 'string' && parameters) {
        schemas.set(name, { description, parameters })
      }
    }
    byRole.set(purpose, schemas)
  }
  return byRole
}

export function roleRecordValue(record) {
  return record.submittedReport ?? parseModelJSON(record.response.text, { envelope: true }).value
}

const recoverySummaries = new WeakMap()
const roleFileIdentity = stat => stat && !stat.isDirectory
  && [stat.dev ?? '', stat.ino ?? '', stat.size, stat.mtimeNs ?? stat.mtimeMs ?? '', stat.ctimeNs ?? ''].map(String).join(':')

function* scanRevisionRecovery(runner) {
  if (!runner.config.revision) return
  const blobs = runner.host.storage.blobs
  const previous = recoverySummaries.get(runner)
  const next = new Map()
  for (const name of blobs.list('revisions')) {
    const key = `revisions/${name}/role.json`
    const identity = roleFileIdentity(blobs.stat(key))
    if (!identity) continue
    let summary = previous?.get(key)
    if (summary?.identity !== identity) {
      const record = JSON.parse(blobs.readText(key))
      summary = {
        identity,
        pending: uncertainRole(record.phase)
          ? { runId: record.runId, role: record.role, phase: record.phase, requestHash: record.requestHash, requiresTrustedReconciliation: true }
          : null,
      }
      // A concurrent atomic replacement is visible on the next inspection.
      if (roleFileIdentity(blobs.stat(key)) !== identity) summary.identity = null
    }
    if (summary.identity) next.set(key, summary)
    yield summary.pending ? { ...summary.pending } : null
  }
  recoverySummaries.set(runner, next)
}

export function revisionRecoveryState(runner) {
  return [...scanRevisionRecovery(runner)].filter(Boolean)
}

// Warm the metadata cache in bounded slices. The decision itself still stats
// the current records, including changes made during a yield.
export async function warmRevisionRecovery(runner, signal) {
  let started = performance.now()
  for (const _ of scanRevisionRecovery(runner)) {
    if (performance.now() - started < 32) continue
    await yieldToLoop()
    signal.throwIfAborted()
    started = performance.now()
  }
}

/** Trusted host only. Abandon an unknown auxiliary call, never recover approval
 * or release money. The accounting owner reconciles its reservation separately.
 */
function parseJsonValueSafe(raw) {
  if (typeof raw !== 'string') return null
  const trimmed = raw.trim()
  if (!trimmed || (trimmed[0] !== '{' && trimmed[0] !== '[')) return null
  try {
    const parsed = JSON.parse(trimmed)
    return parsed && typeof parsed === 'object' ? parsed : null
  } catch {
    return null
  }
}

function parseJsonObjectSafe(raw) {
  const parsed = parseJsonValueSafe(raw)
  return parsed && !Array.isArray(parsed) ? parsed : null
}

/**
 * Astra Stage-0 Pass-8 (P7-NEW-P0-01): complete bounded recursive evidence carrier walker.
 * Parses BOTH JSON objects (`{...}`) and JSON arrays (`[...]`), and returns explicit
 * `{ objects, truncated, truncationReason }` whenever depth or node limits prevent complete
 * inspection so truncated payloads are NEVER eligible for positive admission or clean provenance!
 */
function collectAllEvidenceObjects(roots, { maxDepth = 6, maxNodes = 256, excludeEnvelopeFields = true } = {}) {
  const out = []
  const seenObjects = new Set()
  const seenStrings = new Set()
  let truncated = false
  let truncationReason = null
  const markTruncated = reason => {
    truncated = true
    if (!truncationReason) truncationReason = reason
  }
  const visit = (node, depth) => {
    if (node === null || node === undefined) return
    if (typeof node === 'string') {
      if (seenStrings.has(node)) return
      seenStrings.add(node)
      const parsed = parseJsonValueSafe(node)
      if (parsed) {
        if (depth >= maxDepth) {
          markTruncated('MAX_DEPTH_EXCEEDED')
          return
        }
        if (out.length >= maxNodes) {
          markTruncated('MAX_NODES_EXCEEDED')
          return
        }
        visit(parsed, depth + 1)
      }
      return
    }
    if (Array.isArray(node)) {
      if (node.length === 0) return
      if (depth >= maxDepth) {
        markTruncated('MAX_DEPTH_EXCEEDED')
        return
      }
      for (const item of node) {
        if (item === null || item === undefined) continue
        if (typeof item !== 'object' && typeof item !== 'string') continue
        if (out.length >= maxNodes) {
          markTruncated('MAX_NODES_EXCEEDED')
          return
        }
        visit(item, depth + 1)
      }
      return
    }
    if (typeof node === 'object') {
      if (seenObjects.has(node)) return
      if (depth > maxDepth) {
        markTruncated('MAX_DEPTH_EXCEEDED')
        return
      }
      if (out.length >= maxNodes) {
        markTruncated('MAX_NODES_EXCEEDED')
        return
      }
      seenObjects.add(node)
      out.push({ obj: node, depth })
      for (const [k, v] of Object.entries(node)) {
        // Astra Stage-0 Pass-9/Pass-12 (P8-NEW-P0-03 + P11-NEW-P0-02): ONLY skip call-input/metadata keys
        // at the top-level raw tool envelope (depth === 0 && excludeEnvelopeFields). NEVER skip
        // `normalizedVerification`, `canonicalReceipt`, `args`, or `arguments` inside nested output payloads
        // OR when walking extracted metadata carriers (`excludeEnvelopeFields: false`)!
        if (excludeEnvelopeFields && depth === 0 && (k === 'arguments' || k === 'args' || k === 'canonicalReceipt' || k === 'normalizedVerification')) continue
        if (v !== null && (typeof v === 'object' || typeof v === 'string')) {
          if (out.length >= maxNodes) {
            markTruncated('MAX_NODES_EXCEEDED')
            return
          }
          visit(v, depth + 1)
        }
      }
    }
  }
  for (const r of roots) visit(r, 0)
  return { objects: out.map(x => x.obj), entries: out, truncated, truncationReason }
}

function collectExecutionStatusSignals(entries, { allowPositiveFalseOnRoot = false, allowDeferredSelfEvent = false } = {}) {
  const observedExitCodes = new Set()
  const observedOk = new Set()
  const observedCandidates = new Set()
  let explicitError = false
  let explicitProvenanceFailedError = false
  let explicitTimedOut = false
  let explicitProvenanceInvalid = false
  let explicitSynthesized = false
  let explicitConflict = false
  let explicitSyntheticProbe = false
  let explicitNormalizationIncomplete = false
  let explicitCapabilityDenied = false
  let explicitCallBoundFalse = false
  let explicitNonPositive = false
  let explicitDeferred = false
  let explicitAdmissionRejected = false

  for (const item of entries) {
    const src = item && typeof item === 'object' && 'obj' in item ? item.obj : item
    const depth = item && typeof item === 'object' && typeof item.depth === 'number' ? item.depth : 1
    if (!src || typeof src !== 'object') continue
    if (src.isError === true) explicitError = true
    if (src.timedOut === true) explicitTimedOut = true
    if (src.normalizationIncomplete === true || src.traversalTruncated === true) {
      explicitNormalizationIncomplete = true
      explicitError = true
    }
    if (src.verificationCapable === false || src.registeredTool === false || src.explicitCapabilityDenied === true) {
      explicitCapabilityDenied = true
      explicitError = true
    }
    if (src.callBound === false || src.explicitCallBoundFalse === true) {
      explicitCallBoundFalse = true
      explicitError = true
    }
    if (src.positive === false && !(allowPositiveFalseOnRoot && depth === 0)) {
      explicitNonPositive = true
      explicitError = true
    }
    // Astra Stage-0 Pass-15 (P15-NEW-P1-02): a terminal receipt carrying `deferred: true`
    // or non-empty rejection `admissionReasons` in its payload/metadata MUST fail closed!
    if (src.deferred === true && !(allowDeferredSelfEvent && depth === 0)) {
      explicitDeferred = true
      explicitNonPositive = true
      explicitError = true
    }
    if (Array.isArray(src.admissionReasons) && src.admissionReasons.length > 0) {
      const isBenignLegacyReason = allowPositiveFalseOnRoot
        && depth === 0
        && src.admissionReasons.length === 1
        && src.admissionReasons[0] === 'NONPOSITIVE_VERIFICATION_EVIDENCE'
      if (!isBenignLegacyReason) {
        explicitAdmissionRejected = true
        explicitNonPositive = true
        explicitError = true
      }
    }
    if (src.provenanceValid === false || src.provenanceValid === 'false') explicitProvenanceInvalid = true
    if (src.exitCodeSynthesized === true || src.explicitExitCodeSynthesized === true) explicitSynthesized = true
    if (src.exitCodeConflict === true || src.candidateConflict === true) explicitConflict = true
    if (src.provenanceTier === 'SYNTHETIC_PROBE' || src.provenance === 'SYNTHETIC_PROBE') {
      explicitSyntheticProbe = true
    }
    if (Array.isArray(src.syntheticReasons) && src.syntheticReasons.length > 0) {
      explicitSyntheticProbe = true
    }
    if (src.error !== undefined && src.error !== null && src.error !== '' && src.error !== false) {
      explicitError = true
      if (String(src.error) === 'PROVENANCE_FAILED') {
        explicitProvenanceFailedError = true
        explicitProvenanceInvalid = true
      }
    }
    if (typeof src.status === 'string' && /^(?:error|failed|fail|timeout|timed_out|cancelled|canceled|aborted|rejected|invalid|incomplete|skipped|unverified|blocked)$/i.test(src.status.trim())) {
      explicitError = true
    }
    if (typeof src.ok === 'boolean') observedOk.add(src.ok)
    else if (typeof src.ok === 'string' && src.ok.trim().toLowerCase() === 'false') observedOk.add(false)
    if (typeof src.exitCode === 'number' && Number.isFinite(src.exitCode)) {
      observedExitCodes.add(src.exitCode)
    } else if (typeof src.exitCode === 'string' && src.exitCode.trim().length > 0) {
      const parsedCode = Number(src.exitCode.trim())
      if (Number.isFinite(parsedCode)) {
        observedExitCodes.add(parsedCode)
        if (parsedCode !== 0) explicitError = true
      } else {
        explicitError = true
        explicitConflict = true
      }
    }
    if (typeof src.candidate === 'string' && src.candidate.trim().length > 0) {
      observedCandidates.add(src.candidate.trim())
    }
  }

  const candidateConflict = observedCandidates.size > 1
  const hasNonZeroCode = [...observedExitCodes].some(c => c !== 0)
  const hasZeroCode = observedExitCodes.has(0)
  const hasOkFalse = observedOk.has(false)
  const hasOkTrue = observedOk.has(true)
  const exitCodeConflict = explicitConflict
    || candidateConflict
    || observedExitCodes.size > 1
    || (hasOkTrue && hasOkFalse)
    || (hasZeroCode && (hasOkFalse || explicitError || explicitTimedOut || explicitProvenanceInvalid || explicitNormalizationIncomplete || explicitCapabilityDenied || explicitDeferred || explicitAdmissionRejected))
  const hasExplicitExitCode = observedExitCodes.size > 0
  const nonZeroCode = [...observedExitCodes].find(c => c !== 0)
  const exitCode = hasNonZeroCode
    ? nonZeroCode
    : (exitCodeConflict || hasOkFalse || explicitError || explicitTimedOut || explicitNormalizationIncomplete || explicitCapabilityDenied || explicitDeferred || explicitAdmissionRejected)
      ? 1
      : (hasZeroCode ? 0 : (explicitError ? 1 : 0))
  const effectiveIsError = Boolean(
    explicitError
    || explicitTimedOut
    || explicitProvenanceInvalid
    || explicitNormalizationIncomplete
    || explicitCapabilityDenied
    || explicitDeferred
    || explicitAdmissionRejected
    || hasOkFalse
    || exitCodeConflict
    || candidateConflict
    || (typeof exitCode === 'number' && exitCode !== 0),
  )

  return {
    observedExitCodes,
    observedOk,
    observedCandidates,
    candidateConflict,
    explicitError,
    explicitProvenanceFailedError,
    explicitTimedOut,
    explicitProvenanceInvalid,
    explicitSynthesized,
    explicitSyntheticProbe,
    explicitNormalizationIncomplete,
    explicitCapabilityDenied,
    explicitCallBoundFalse,
    explicitNonPositive,
    explicitDeferred,
    explicitAdmissionRejected,
    exitCodeConflict,
    hasExplicitExitCode,
    exitCode,
    effectiveIsError,
  }
}

export function normalizeExecutedTool(rawTool, { allowLegacyPlainTextFallback = true, allowDeferredSelfEvent = false } = {}) {
  if (!rawTool || typeof rawTool !== 'object') return rawTool
  const rawVal = rawTool.value && typeof rawTool.value === 'object' && !Array.isArray(rawTool.value) ? rawTool.value : null
  const rawTopNv = rawTool.normalizedVerification
  const rawTopCr = rawTool.canonicalReceipt
  const topNv = rawTopNv && typeof rawTopNv === 'object' && !Array.isArray(rawTopNv) ? rawTopNv : null
  const topCr = rawTopCr && typeof rawTopCr === 'object' && !Array.isArray(rawTopCr) ? rawTopCr : null
  const walked = collectAllEvidenceObjects([rawTool], { excludeEnvelopeFields: true })
  const sources = walked.objects
  const hasStructuredPayloadSignal = sources.some(src => {
    if (!src || typeof src !== 'object') return false
    if (typeof src.exitCode === 'number' && Number.isFinite(src.exitCode)) return true
    if (typeof src.exitCode === 'string' && src.exitCode.trim().length > 0) return true
    if (src.structuredVerification !== undefined && src.structuredVerification !== null) return true
    if (typeof src.candidate === 'string' && src.candidate.trim().length > 0) return true
    if (src.deferred === true) return true
    return false
  })
  // Astra Stage-0 Pass-11/Pass-13/Pass-15 (P10-NEW-P0-02 + P12-NEW-P0-04 + P15-NEW-P0-06):
  // Strictly identify genuine legacy plain-text receipts ALREADY emitted by executionFacts ONLY when:
  // 1) caller permits legacy fallback (`associateCanonicalToolEvents` passes `false` for raw trace events!),
  // 2) BOTH `normalizedVerification` and `canonicalReceipt` match the exact legacy shape (`exitCode: null`,
  //    `admissionReasons: ['NONPOSITIVE_VERIFICATION_EVIDENCE']`, `deferred: false`), AND
  // 3) ZERO explicit `exitCode`, ZERO `structuredVerification`, ZERO `candidate`, and ZERO negative signals exist!
  const isGenuineLegacyPlainTextReceipt = Boolean(
    allowLegacyPlainTextFallback === true
    && !hasStructuredPayloadSignal
    && topNv !== null
    && topCr !== null
    && topNv?.plainTextCommandFallback === true
    && (topNv?.exitCode === null || topNv?.exitCode === 0)
    && topNv?.isError !== true
    && topNv?.deferred !== true
    && topNv?.ok !== false
    && topNv?.timedOut !== true
    && topNv?.provenanceValid !== false
    && topNv?.exitCodeSynthesized !== true
    && topNv?.explicitExitCodeSynthesized !== true
    && topNv?.exitCodeConflict !== true
    && topNv?.candidateConflict !== true
    && topNv?.normalizationIncomplete !== true
    && topNv?.callBound !== false
    && topNv?.explicitCallBoundFalse !== true
    && topNv?.registeredTool !== false
    && topNv?.verificationCapable !== false
    && topNv?.explicitCapabilityDenied !== true
    && topNv?.error === undefined
    && topNv?.status === undefined
    && Array.isArray(topNv?.admissionReasons)
    && topNv.admissionReasons.length === 1
    && topNv.admissionReasons[0] === 'NONPOSITIVE_VERIFICATION_EVIDENCE'
    && topCr.isError === false
    && topCr.deferred === false
    && topCr.explicitExitCodeSynthesized !== true
    && topCr.exitCodeSynthesized !== true
    && topCr.exitCodeConflict !== true
    && topCr.candidateConflict !== true
    && topCr.provenanceValid !== false
    && topCr.timedOut !== true
    && topCr.ok !== false
    && topCr.error === undefined
    && topCr.status === undefined
    && topCr.exitCode === undefined
    && topCr.normalizationIncomplete !== true
    && topCr.callBound !== false
    && topCr.explicitCallBoundFalse !== true
    && topCr.registeredTool !== false
    && topCr.verificationCapable !== false
    && topCr.explicitCapabilityDenied !== true
    && Array.isArray(topCr.admissionReasons)
    && topCr.admissionReasons.length === 1
    && topCr.admissionReasons[0] === 'NONPOSITIVE_VERIFICATION_EVIDENCE',
  )
  const sig = collectExecutionStatusSignals(walked.entries, {
    allowPositiveFalseOnRoot: isGenuineLegacyPlainTextReceipt,
    allowDeferredSelfEvent,
  })
  // Astra Stage-0 Pass-11/Pass-12/Pass-13/Pass-14 (P10-NEW-P0-02 + P11-NEW-P0-02 + P12-NEW-P0-04 + P13-NEW-P0-07):
  // Enforce strict plain-record + admission-field type validation on top-level (and nested) `normalizedVerification`
  // and `canonicalReceipt` metadata carriers, rejecting arrays (`[]`, `['broken']`), stringified booleans (`"false"`),
  // non-numeric `exitCode` (`[1]`), and malformed nested metadata (`{"normalizedVerification":"bad"}`) fail-closed!
  const META_BOOL_KEYS = [
    'callBound', 'explicitCallBoundFalse', 'positive', 'isError', 'ok', 'timedOut', 'provenanceValid',
    'registeredTool', 'verificationCapable', 'explicitCapabilityDenied', 'exitCodeSynthesized',
    'explicitExitCodeSynthesized', 'exitCodeConflict', 'candidateConflict', 'normalizationIncomplete',
    'traversalTruncated', 'plainTextCommandFallback', 'deferred',
  ]
  const isPlainMetaRecord = o => Boolean(o) && typeof o === 'object' && !Array.isArray(o)
    && (Object.getPrototypeOf(o) === Object.prototype || Object.getPrototypeOf(o) === null)
  const validateStrictMetaCarrier = (val, depth = 0, seen = new Set()) => {
    if (depth > 6) return { ok: false, root: null }
    let obj = val
    if (typeof val === 'string') {
      const parsed = parseJsonValueSafe(val)
      if (!isPlainMetaRecord(parsed)) return { ok: false, root: null }
      obj = parsed
    } else if (!isPlainMetaRecord(val)) {
      return { ok: false, root: null }
    }
    if (seen.has(obj)) return { ok: true, root: obj }
    seen.add(obj)
    for (const k of META_BOOL_KEYS) {
      if (Object.hasOwn(obj, k) && obj[k] !== undefined) {
        if ((k === 'registeredTool' || k === 'ok') && obj[k] === null) continue
        if (typeof obj[k] !== 'boolean') {
          return { ok: false, root: obj }
        }
      }
    }
    if (Object.hasOwn(obj, 'exitCode') && obj.exitCode !== undefined && obj.exitCode !== null) {
      if (typeof obj.exitCode !== 'number' || !Number.isFinite(obj.exitCode)) {
        return { ok: false, root: obj }
      }
    }
    if (Object.hasOwn(obj, 'admissionReasons') && obj.admissionReasons !== undefined) {
      if (!Array.isArray(obj.admissionReasons) || !obj.admissionReasons.every(r => typeof r === 'string')) {
        return { ok: false, root: obj }
      }
    }
    for (const nestedKey of ['canonicalReceipt', 'normalizedVerification']) {
      if (Object.hasOwn(obj, nestedKey) && obj[nestedKey] !== undefined && obj[nestedKey] !== null) {
        const sub = validateStrictMetaCarrier(obj[nestedKey], depth + 1, seen)
        if (!sub.ok) return { ok: false, root: obj }
      }
    }
    return { ok: true, root: obj }
  }
  const mergeTopMeta = rawMeta => {
    if (rawMeta === undefined || rawMeta === null) return
    const checked = validateStrictMetaCarrier(rawMeta)
    if (!checked.ok || !checked.root) {
      sig.explicitNormalizationIncomplete = true
      sig.explicitError = true
      if (!checked.root) return
    }
    const metaWalk = collectAllEvidenceObjects([checked.root], { excludeEnvelopeFields: false })
    if (metaWalk.truncated) {
      sig.explicitNormalizationIncomplete = true
      sig.explicitError = true
    }
    // Astra Stage-0 Pass-15 (P14-NEW-P0-05): validate ANY nested metadata carriers inside metaWalk too!
    for (const entry of metaWalk.entries) {
      const o = entry?.obj
      if (!o || typeof o !== 'object' || Array.isArray(o)) continue
      for (const nk of ['canonicalReceipt', 'normalizedVerification']) {
        if (Object.hasOwn(o, nk) && o[nk] !== undefined && o[nk] !== null) {
          const nestedCheck = validateStrictMetaCarrier(o[nk])
          if (!nestedCheck.ok || !nestedCheck.root) {
            sig.explicitNormalizationIncomplete = true
            sig.explicitError = true
          }
        }
      }
    }
    const metaSig = collectExecutionStatusSignals(metaWalk.entries, {
      allowPositiveFalseOnRoot: isGenuineLegacyPlainTextReceipt,
      allowDeferredSelfEvent,
    })
    for (const c of metaSig.observedExitCodes) sig.observedExitCodes.add(c)
    for (const o of metaSig.observedOk) sig.observedOk.add(o)
    for (const cand of metaSig.observedCandidates) sig.observedCandidates.add(cand)
    if (metaSig.explicitError) sig.explicitError = true
    if (metaSig.explicitProvenanceFailedError) sig.explicitProvenanceFailedError = true
    if (metaSig.explicitTimedOut) sig.explicitTimedOut = true
    if (metaSig.explicitProvenanceInvalid) sig.explicitProvenanceInvalid = true
    if (metaSig.explicitSynthesized) sig.explicitSynthesized = true
    if (metaSig.explicitSyntheticProbe) sig.explicitSyntheticProbe = true
    if (metaSig.explicitNormalizationIncomplete) sig.explicitNormalizationIncomplete = true
    if (metaSig.explicitCapabilityDenied) sig.explicitCapabilityDenied = true
    if (metaSig.explicitCallBoundFalse) sig.explicitCallBoundFalse = true
    if (metaSig.explicitNonPositive) sig.explicitNonPositive = true
    if (metaSig.explicitDeferred) sig.explicitDeferred = true
    if (metaSig.explicitAdmissionRejected) sig.explicitAdmissionRejected = true
    if (metaSig.exitCodeConflict) sig.exitCodeConflict = true
    if (metaSig.candidateConflict) sig.candidateConflict = true
  }
  mergeTopMeta(rawTopNv)
  mergeTopMeta(rawTopCr)
  // Astra Stage-0 Pass-15 (P14-NEW-P0-05): strictly validate EVERY `canonicalReceipt` and
  // `normalizedVerification` carrier encountered at ANY depth inside `walked.entries` (e.g. under `value`,
  // `content`, `output`, arrays, or JSON-encoded payloads) so moving malformed metadata inside `value`
  // NEVER bypasses strict schema enforcement in either `external-role-v1` or `provider-trace-v1`!
  for (const entry of walked.entries) {
    if (!entry || entry.depth === 0) continue
    const o = entry.obj
    if (!o || typeof o !== 'object' || Array.isArray(o)) continue
    for (const nk of ['canonicalReceipt', 'normalizedVerification']) {
      if (Object.hasOwn(o, nk) && o[nk] !== undefined && o[nk] !== null) {
        const nestedCheck = validateStrictMetaCarrier(o[nk])
        if (!nestedCheck.ok || !nestedCheck.root) {
          sig.explicitNormalizationIncomplete = true
          sig.explicitError = true
        }
      }
    }
  }
  const mergedCandidateConflict = sig.candidateConflict || sig.observedCandidates.size > 1
  const hasNonZeroMerged = [...sig.observedExitCodes].some(c => c !== 0)
  const hasZeroMerged = sig.observedExitCodes.has(0)
  const hasOkFalseMerged = sig.observedOk.has(false)
  const hasOkTrueMerged = sig.observedOk.has(true)
  const mergedExitCodeConflict = Boolean(
    sig.exitCodeConflict
    || mergedCandidateConflict
    || sig.observedExitCodes.size > 1
    || (hasOkTrueMerged && hasOkFalseMerged)
    || (hasZeroMerged && (hasOkFalseMerged || sig.explicitError || sig.explicitTimedOut || sig.explicitProvenanceInvalid || sig.explicitNormalizationIncomplete || sig.explicitCapabilityDenied || sig.explicitDeferred || sig.explicitAdmissionRejected)),
  )
  const mergedExitCode = hasNonZeroMerged
    ? [...sig.observedExitCodes].find(c => c !== 0)
    : (mergedExitCodeConflict || hasOkFalseMerged || sig.explicitError || sig.explicitTimedOut || sig.explicitNormalizationIncomplete || sig.explicitCapabilityDenied || sig.explicitDeferred || sig.explicitAdmissionRejected)
      ? 1
      : (hasZeroMerged ? 0 : (sig.explicitError ? 1 : 0))
  const effectiveIsError = Boolean(
    sig.effectiveIsError
    || sig.explicitError
    || sig.explicitTimedOut
    || sig.explicitProvenanceInvalid
    || sig.explicitNormalizationIncomplete
    || sig.explicitCapabilityDenied
    || sig.explicitDeferred
    || sig.explicitAdmissionRejected
    || hasOkFalseMerged
    || mergedExitCodeConflict
    || mergedCandidateConflict
    || hasNonZeroMerged,
  )
  const explicitNonPositiveMeta = Boolean(sig.explicitNonPositive)
  const explicitCapabilityDenied = Boolean(sig.explicitCapabilityDenied)
  const explicitCallBoundFalse = Boolean(sig.explicitCallBoundFalse)
  const explicitDeferredMeta = Boolean(sig.explicitDeferred)
  const explicitAdmissionRejected = Boolean(sig.explicitAdmissionRejected)
  const normalizationIncomplete = Boolean(walked.truncated || sig.explicitNormalizationIncomplete)
  const truncationReason = walked.truncationReason ?? (normalizationIncomplete ? 'TRAVERSAL_LIMIT_EXCEEDED' : null)
  const sv = rawVal?.structuredVerification
    ?? rawTool.structuredVerification
    ?? rawVal?.result?.structuredVerification
    ?? rawTool.result?.structuredVerification
    ?? sources.find(o => o && o !== rawTool && o !== rawVal && o.structuredVerification && typeof o.structuredVerification === 'object')?.structuredVerification
    ?? null
  const provenanceTier = sig.explicitSyntheticProbe
    ? 'SYNTHETIC_PROBE'
    : (rawVal?.provenanceTier
        ?? rawTool.provenanceTier
        ?? sources.find(o => typeof o?.provenanceTier === 'string')?.provenanceTier
        ?? sv?.provenance
        ?? undefined)
  const firstParsed = ['content', 'output', 'text', 'value']
    .map(f => parseJsonObjectSafe(rawTool[f]))
    .find(Boolean) ?? null
  const baseObj = rawVal ?? (firstParsed ? { ...firstParsed } : (sv ? { ...sv } : null))
  if (!baseObj) {
    if (sig.explicitProvenanceInvalid || sig.explicitTimedOut || sig.explicitError || normalizationIncomplete || sig.explicitSynthesized || explicitCapabilityDenied || explicitCallBoundFalse || explicitDeferredMeta || explicitAdmissionRejected || mergedExitCodeConflict) {
      return {
        ...rawTool,
        explicitExitCodeSynthesized: Boolean(sig.explicitSynthesized),
        explicitNonPositiveMeta,
        explicitCapabilityDenied,
        explicitCallBoundFalse,
        explicitDeferredMeta,
        explicitAdmissionRejected,
        exitCodeConflict: mergedExitCodeConflict,
        candidateConflict: mergedCandidateConflict,
        hasExplicitExitCode: Boolean(sig.hasExplicitExitCode),
        ...(normalizationIncomplete ? { normalizationIncomplete: true, traversalTruncated: true, truncationReason } : {}),
        value: {
          content: rawTool.value ?? rawTool.content,
          exitCode: normalizationIncomplete ? 1 : mergedExitCode,
          ...(sig.explicitTimedOut ? { timedOut: true } : {}),
          ...(sig.explicitProvenanceInvalid ? { provenanceValid: false } : {}),
          ...(sig.explicitProvenanceFailedError ? { error: 'PROVENANCE_FAILED' } : {}),
          ...(mergedExitCodeConflict ? { exitCodeConflict: true } : {}),
          ...(mergedCandidateConflict ? { candidateConflict: true } : {}),
          ...(explicitCapabilityDenied ? { verificationCapable: false } : {}),
          ...(explicitCallBoundFalse ? { callBound: false } : {}),
          ...(normalizationIncomplete ? { normalizationIncomplete: true, traversalTruncated: true, truncationReason } : {}),
          ...(!sig.hasExplicitExitCode || sig.explicitSynthesized ? { exitCodeSynthesized: true } : {}),
        },
        isError: Boolean(rawTool.isError || effectiveIsError || normalizationIncomplete),
      }
    }
    return {
      ...rawTool,
      explicitExitCodeSynthesized: Boolean(sig.explicitSynthesized),
      explicitNonPositiveMeta,
      explicitCapabilityDenied,
      explicitCallBoundFalse,
      explicitDeferredMeta,
      explicitAdmissionRejected,
      exitCodeConflict: mergedExitCodeConflict,
      candidateConflict: mergedCandidateConflict,
      hasExplicitExitCode: Boolean(sig.hasExplicitExitCode),
      isError: Boolean(rawTool.isError || effectiveIsError),
    }
  }
  const normalizedVal = {
    ...baseObj,
    ...(sv ? { structuredVerification: sv } : {}),
    ...(provenanceTier ? { provenanceTier } : {}),
    ...(sig.observedCandidates.size === 1 && !baseObj.candidate ? { candidate: [...sig.observedCandidates][0] } : {}),
    exitCode: normalizationIncomplete ? 1 : mergedExitCode,
    ...(hasOkFalseMerged ? { ok: false } : {}),
    ...(sig.explicitTimedOut ? { timedOut: true } : {}),
    ...(sig.explicitProvenanceInvalid ? { provenanceValid: false } : {}),
    ...(sig.explicitProvenanceFailedError ? { error: 'PROVENANCE_FAILED' } : (sig.explicitError && !baseObj.error && rawTool.error ? { error: rawTool.error } : {})),
    ...(mergedExitCodeConflict ? { exitCodeConflict: true } : {}),
    ...(mergedCandidateConflict ? { candidateConflict: true } : {}),
    ...(explicitCapabilityDenied ? { verificationCapable: false } : {}),
    ...(explicitCallBoundFalse ? { callBound: false } : {}),
    ...(normalizationIncomplete ? { normalizationIncomplete: true, traversalTruncated: true, truncationReason } : {}),
    ...(!sig.hasExplicitExitCode || sig.explicitSynthesized ? { exitCodeSynthesized: true } : {}),
  }
  return {
    ...rawTool,
    explicitExitCodeSynthesized: Boolean(sig.explicitSynthesized),
    explicitNonPositiveMeta,
    explicitCapabilityDenied,
    explicitCallBoundFalse,
    explicitDeferredMeta,
    explicitAdmissionRejected,
    exitCodeConflict: mergedExitCodeConflict,
    candidateConflict: mergedCandidateConflict,
    hasExplicitExitCode: Boolean(sig.hasExplicitExitCode),
    ...(normalizationIncomplete ? { normalizationIncomplete: true, traversalTruncated: true, truncationReason } : {}),
    value: normalizedVal,
    isError: Boolean(rawTool.isError || effectiveIsError || normalizationIncomplete),
  }
}

function isStrictCallId(id) {
  return typeof id === 'string' && id.trim().length > 0
}

// Astra Stage-0 Pass-10/Pass-11 (P9-NEW-P0-05A + P10-NEW-P0-03): ALL Core runtime context/report/submission
// builtins (`dynamic_context_*`, `unitflow_submit_*`, `submit_report`) are NEVER verification-capable!
export const NON_VERIFICATION_RUNTIME_BUILTINS = Object.freeze(new Set([
  'dynamic_context_source_read',
  'dynamic_context_source_search',
  'dynamic_context_shared_read',
  'dynamic_context_shared_update',
  'dynamic_context_archive_read',
  'dynamic_context_status',
  'dynamic_context_workflow',
  'dynamic_context_generate_report',
  'dynamic_context_submit_report',
  'dynamic_context_read_report',
  'dynamic_context_rewrite_report',
  'unitflow_submit_result',
  'unitflow_submit_report',
  'submit_report',
]))

export function isCoreRuntimeNonVerificationTool(name) {
  if (typeof name !== 'string') return false
  const trimmed = name.trim()
  if (!trimmed) return false
  return NON_VERIFICATION_RUNTIME_BUILTINS.has(trimmed)
    || trimmed.startsWith('dynamic_context_')
    || trimmed.startsWith('unitflow_submit_')
}

/**
 * Astra Stage-0 Pass-9/Pass-10 (P8-NEW-P0-04 + P9-NEW-P0-05A): single canonical executable tool
 * registry resolver shared across external review handoffs, executor traces, provider traces,
 * and S_best admission! NEVER widens membership from raw unregistered strings in `config.allowedTools`!
 */
export function resolveRegisteredExecutableTools(runner, role = 'executor', scope = null) {
  const host = runner?.host
  const config = runner?.config ?? {}
  const toolCatalog = host?.tools?.catalog?.() ?? {}
  const effectiveScope = scope ?? roleScope(runner, {})
  const rolesToCheck = Array.isArray(role) ? role : [role]
  const extRegistered = []
  try {
    const reg = roleTools(runner)
    for (const r of rolesToCheck) {
      if (!r) continue
      for (const row of reg.extensions(r, effectiveScope, config.projectRoot ?? '.')) {
        if (typeof row?.toolId === 'string' && row.toolId.trim()) extRegistered.push(row.toolId)
      }
    }
  } catch {}
  const nativeRegistered = (toolCatalog.nativeTools ?? [])
    .filter(t => typeof t?.name === 'string' && (!Array.isArray(config.allowedTools) || config.allowedTools.includes(t.name)))
    .map(t => t.name)
  return [...new Set([...extRegistered, ...nativeRegistered])]
}

/**
 * Astra Stage-0 Pass-11 (P10-NEW-P0-03): POSITIVE verification-capability resolver!
 * A registered tool is verification-capable ONLY if:
 * 1) It is NOT a Core runtime context/report/submission builtin (`dynamic_context_*`, `unitflow_submit_*`, `submit_report`); AND
 * 2) For role extensions: explicitly declared `verificationCapable: true` (read/report tools without it are DENIED!);
 * 3) For host native tools: explicitly declared `verificationCapable: true`, OR (`verificationCapable !== false` AND
 *    declares `'work'` effect — read-only / report-only native tools without `verificationCapable: true` are DENIED!).
 */
export function resolveVerificationCapableTools(runner, role = 'executor', scope = null) {
  const host = runner?.host
  const config = runner?.config ?? {}
  const toolCatalog = host?.tools?.catalog?.() ?? {}
  const effectiveScope = scope ?? roleScope(runner, {})
  const rolesToCheck = Array.isArray(role) ? role : [role]
  const extCapable = []
  try {
    const reg = roleTools(runner)
    for (const r of rolesToCheck) {
      if (!r) continue
      for (const row of reg.extensions(r, effectiveScope, config.projectRoot ?? '.')) {
        if (typeof row?.toolId === 'string'
            && row.toolId.trim()
            && !isCoreRuntimeNonVerificationTool(row.toolId)
            && row.verificationCapable === true) {
          extCapable.push(row.toolId)
        }
      }
    }
  } catch {}
  const nativeCapable = (toolCatalog.nativeTools ?? [])
    .filter(t => {
      if (typeof t?.name !== 'string' || !t.name.trim()) return false
      if (Array.isArray(config.allowedTools) && !config.allowedTools.includes(t.name)) return false
      if (isCoreRuntimeNonVerificationTool(t.name)) return false
      if (t.verificationCapable === true) return true
      if (t.verificationCapable === false) return false
      const effects = Array.isArray(t.effects) ? t.effects : (typeof t.effect === 'string' ? [t.effect] : [])
      return effects.includes('work')
    })
    .map(t => t.name)
  return [...new Set([...extCapable, ...nativeCapable])]
}

/**
 * Astra Stage-0 Pass-8/Pass-9/Pass-10/Pass-11 (P7-NEW-P0-01/03/04 + P8-NEW-P0-04 + P9-NEW-P0-04/05/06 + P10-NEW-P0-02/03):
 * Single canonical typed call/result association & receipt builder shared across
 * executor traces, provider traces, external reviews, resumed records, and S_best admission!
 */
export function associateCanonicalToolEvents(
  toolEvents,
  { allowedToolNames = null, verificationCapableToolNames = null, includeDeferred = false } = {},
) {
  if (!Array.isArray(toolEvents) || !toolEvents.length) return []
  const parseEventSeq = ev => {
    if (!Object.hasOwn(ev, 'seq') || ev.seq === undefined) return { present: false, valid: true, value: null }
    if (typeof ev.seq === 'number' && Number.isSafeInteger(ev.seq) && ev.seq >= 0) {
      return { present: true, valid: true, value: ev.seq }
    }
    return { present: true, valid: false, value: null }
  }
  const normalizeCallArgs = rawArgs => {
    if (rawArgs && typeof rawArgs === 'object') return rawArgs
    if (typeof rawArgs === 'string') {
      const parsed = parseJsonObjectSafe(rawArgs)
      if (parsed) return parsed
    }
    return rawArgs
  }
  const callCounts = new Map()
  const terminalResultCounts = new Map()
  for (const ev of toolEvents) {
    if (!ev || typeof ev !== 'object') continue
    if (ev.type === 'tool/call' && isStrictCallId(ev.data?.callId)) {
      callCounts.set(ev.data.callId, (callCounts.get(ev.data.callId) ?? 0) + 1)
    }
    if (ev.type === 'tool/result' && isStrictCallId(ev.data?.callId)) {
      terminalResultCounts.set(ev.data.callId, (terminalResultCounts.get(ev.data.callId) ?? 0) + 1)
    }
  }
  const seenCalls = new Map()
  const associated = []
  for (const ev of toolEvents) {
    if (!ev || typeof ev !== 'object') continue
    if (ev.type === 'tool/call') {
      const cid = ev.data?.callId
      if (!isStrictCallId(cid)) continue
      const callSeq = parseEventSeq(ev)
      const prev = seenCalls.get(cid)
      if (prev) {
        prev.duplicate = true
      } else {
        seenCalls.set(cid, {
          name: typeof ev.data.name === 'string' && ev.data.name.trim().length > 0 ? ev.data.name : null,
          arguments: normalizeCallArgs(ev.data.arguments),
          seq: callSeq.value,
          seqValid: callSeq.valid,
          duplicate: false,
        })
      }
      continue
    }
    if ((ev.type === 'tool/result' || (includeDeferred && ev.type === 'tool/deferred')) && ev.data) {
      const d = ev.data
      const isDeferred = ev.type === 'tool/deferred'
      const validCid = isStrictCallId(d.callId)
      const matchedCall = validCid ? seenCalls.get(d.callId) : null
      const evSeq = parseEventSeq(ev)
      const admissionReasons = []
      if (!validCid) {
        admissionReasons.push('INVALID_CALL_ID_TYPE')
      } else if (!matchedCall) {
        admissionReasons.push('MISSING_OR_LATE_CALL')
      } else {
        if (matchedCall.duplicate || callCounts.get(d.callId) !== 1) admissionReasons.push('DUPLICATE_CALL_ID')
        if (!isDeferred && terminalResultCounts.get(d.callId) !== 1) admissionReasons.push('DUPLICATE_RESULT_ID')
        if (typeof d.name !== 'string' || !d.name.trim() || matchedCall.name !== d.name) {
          admissionReasons.push('CALL_RESULT_NAME_MISMATCH')
        }
        if (!matchedCall.seqValid || !evSeq.valid) {
          admissionReasons.push('INVALID_EVENT_SEQ_METADATA')
        } else if (matchedCall.seq !== null && evSeq.value !== null && matchedCall.seq >= evSeq.value) {
          admissionReasons.push('TEMPORAL_SEQ_VIOLATION')
        }
      }
      // Astra Stage-0 Pass-12/Pass-13 (P11-NEW-P0-02 + P12-NEW-P0-04): preserve incoming negative binding signals BEFORE
      // deriving canonical callBound so `{ callBound: false }` or `{ explicitCallBoundFalse: true }` on the result envelope
      // can NEVER be overwritten! (Top-level string metadata carriers are also parsed inside normalizeExecutedTool below.)
      const incomingCallBoundFalse = d.callBound === false
        || d.explicitCallBoundFalse === true
        || d.normalizedVerification?.callBound === false
        || d.normalizedVerification?.explicitCallBoundFalse === true
        || d.canonicalReceipt?.callBound === false
        || d.canonicalReceipt?.explicitCallBoundFalse === true
      if (incomingCallBoundFalse) admissionReasons.push('EXPLICIT_CALL_BOUND_FALSE')
      const callBound = admissionReasons.length === 0
      const isNonVerificationBuiltin = isCoreRuntimeNonVerificationTool(d.name)
      const registeredTool = Array.isArray(allowedToolNames)
        ? (typeof d.name === 'string' && allowedToolNames.includes(d.name))
        : null
      const registryVerifCapable = Array.isArray(verificationCapableToolNames)
        ? (typeof d.name === 'string' && verificationCapableToolNames.includes(d.name))
        : true
      const firstParsed = ['content', 'output', 'text', 'value']
        .map(f => parseJsonObjectSafe(d[f]))
        .find(Boolean) ?? null
      const valObj = d.value !== undefined && d.value !== null && typeof d.value === 'object' && !Array.isArray(d.value)
        ? d.value
        : (d.value !== undefined ? null : (firstParsed ?? { content: d.content ?? d.output ?? d.text }))
      const rawEntry = {
        ...d,
        callId: d.callId,
        name: d.name,
        arguments: callBound ? matchedCall.arguments : undefined,
        callBound,
        value: valObj !== null ? valObj : d.value,
        isError: Boolean(d.isError),
      }
      // Astra Stage-0 Pass-15 (P15-NEW-P0-06 + P15-NEW-P1-02): raw trace `tool/result` events NEVER
      // qualify for legacy `plainTextCommandFallback` root-`positive:false` waiver, and contradictory
      // `deferred:true` or non-empty rejection `admissionReasons` inside a terminal receipt fail closed!
      const norm = normalizeExecutedTool(rawEntry, {
        allowLegacyPlainTextFallback: false,
        allowDeferredSelfEvent: isDeferred,
      })
      const effectiveCallBound = callBound && !norm.explicitCallBoundFalse
      if (!effectiveCallBound && callBound) admissionReasons.push('EXPLICIT_CALL_BOUND_FALSE')
      const verificationCapable = !isNonVerificationBuiltin
        && registeredTool !== false
        && registryVerifCapable
        && !norm.explicitCapabilityDenied
      if (registeredTool === false) admissionReasons.push('UNREGISTERED_TOOL')
      if (isNonVerificationBuiltin) admissionReasons.push('NON_VERIFICATION_BUILTIN_TOOL')
      else if (!registryVerifCapable) admissionReasons.push('NON_VERIFICATION_TOOL_CAPABILITY')
      if (norm.explicitCapabilityDenied) admissionReasons.push('METADATA_CAPABILITY_DENIED')
      if (!isDeferred && norm.explicitDeferredMeta) admissionReasons.push('CONTRADICTORY_DEFERRED_METADATA')
      if (norm.explicitAdmissionRejected) admissionReasons.push('METADATA_ADMISSION_REJECTED')
      if (norm.normalizationIncomplete) admissionReasons.push('NORMALIZATION_INCOMPLETE')
      if (norm.exitCodeConflict) admissionReasons.push('EXIT_CODE_CONFLICT')
      const positive = !isDeferred
        && !norm.isError
        && !norm.explicitNonPositiveMeta
        && !norm.explicitDeferredMeta
        && !norm.explicitAdmissionRejected
        && !norm.explicitCapabilityDenied
        && !norm.exitCodeConflict
        && !norm.candidateConflict
        && effectiveCallBound
        && verificationCapable
        && !norm.normalizationIncomplete
        && isPositiveVerificationEvidence(norm, { requireCallBinding: true })
      if (!positive && !isDeferred && admissionReasons.length === 0) {
        admissionReasons.push('NONPOSITIVE_VERIFICATION_EVIDENCE')
      }
      associated.push({
        callId: norm.callId,
        name: norm.name,
        arguments: norm.arguments,
        content: d.content,
        ...(d.structuredVerification ? { structuredVerification: d.structuredVerification } : {}),
        ...(d.error?.info?.code ? { code: d.error.info.code } : {}),
        deferred: isDeferred,
        callBound: effectiveCallBound,
        explicitCallBoundFalse: !effectiveCallBound || Boolean(norm.explicitCallBoundFalse),
        explicitExitCodeSynthesized: Boolean(norm.explicitExitCodeSynthesized),
        explicitNonPositiveMeta: Boolean(norm.explicitNonPositiveMeta),
        explicitCapabilityDenied: Boolean(norm.explicitCapabilityDenied),
        exitCodeConflict: Boolean(norm.exitCodeConflict),
        candidateConflict: Boolean(norm.candidateConflict),
        hasExplicitExitCode: Boolean(norm.hasExplicitExitCode),
        ...(norm.normalizationIncomplete ? { normalizationIncomplete: true, traversalTruncated: true } : {}),
        value: norm.value,
        isError: norm.isError,
        canonicalReceipt: {
          callId: validCid ? d.callId : null,
          name: typeof d.name === 'string' ? d.name : null,
          callBound: effectiveCallBound,
          explicitCallBoundFalse: !effectiveCallBound || Boolean(norm.explicitCallBoundFalse),
          registeredTool,
          verificationCapable,
          deferred: isDeferred,
          explicitExitCodeSynthesized: Boolean(norm.explicitExitCodeSynthesized),
          exitCodeConflict: Boolean(norm.exitCodeConflict),
          candidateConflict: Boolean(norm.candidateConflict),
          normalizationIncomplete: Boolean(norm.normalizationIncomplete),
          isError: Boolean(norm.isError),
          positive,
          admissionReasons,
        },
      })
      continue
    }
    if (typeof ev.name === 'string') {
      // Flat external events are NEVER call-bound!
      const norm = normalizeExecutedTool({ ...ev, callBound: false })
      const admissionReasons = ['UNBOUND_FLAT_EVENT']
      if (norm.normalizationIncomplete) admissionReasons.push('NORMALIZATION_INCOMPLETE')
      associated.push({
        ...norm,
        callBound: false,
        canonicalReceipt: {
          callId: isStrictCallId(ev.callId) ? ev.callId : null,
          name: ev.name,
          callBound: false,
          registeredTool: Array.isArray(allowedToolNames) ? allowedToolNames.includes(ev.name) : null,
          verificationCapable: false,
          deferred: false,
          normalizationIncomplete: Boolean(norm.normalizationIncomplete),
          isError: Boolean(norm.isError),
          positive: false,
          admissionReasons,
        },
      })
    }
  }
  return associated
}

export function adaptExternalToolEvents(toolEvents, options = {}) {
  return associateCanonicalToolEvents(toolEvents, options)
}

/**
 * Astra Stage-0 P0-03 + P5-NEW-P0-01 + P6-NEW-P0-01 + P7-NEW-P0-01/03/04 + P10-NEW-P0-02/03: single canonical positive
 * verification-evidence predicate shared across tool adaptation, pairwise dominance, S_best admission, and audit gates.
 */
export function isPositiveVerificationEvidence(
  tool,
  {
    requireCandidateSlot = null,
    requireProbeToolName = false,
    allowedProbeToolNames = null,
    requireNonEmptyCommand = false,
    requireStrictProvenance = false,
    requireCallBinding = false,
    allowedProvenanceTiers = null,
  } = {},
) {
  if (!tool || typeof tool !== 'object') return false
  const norm = normalizeExecutedTool(tool)
  if (norm.isError === true) return false
  if (norm.deferred === true || norm.explicitDeferredMeta === true || norm.canonicalReceipt?.deferred === true) return false
  if (norm.explicitAdmissionRejected === true) return false
  if (norm.explicitNonPositiveMeta === true) return false
  if (norm.explicitCapabilityDenied === true) return false
  if (norm.exitCodeConflict === true || norm.candidateConflict === true) return false
  if (norm.normalizationIncomplete === true || norm.traversalTruncated === true) return false
  if (norm.callBound === false) return false
  if (norm.canonicalReceipt?.registeredTool === false) return false
  if (norm.canonicalReceipt?.verificationCapable === false) return false
  if (isCoreRuntimeNonVerificationTool(norm.name)) return false
  if (requireCallBinding && norm.callBound !== true) return false
  const val = norm.value && typeof norm.value === 'object' ? norm.value : null
  if (!val) return false
  if (val.normalizationIncomplete === true || val.traversalTruncated === true) return false
  if (val.ok === false || val.error || val.timedOut === true) return false
  if (val.exitCode !== 0 || val.exitCodeSynthesized === true || val.exitCodeConflict === true || val.candidateConflict === true) return false
  const sv = val.structuredVerification
  if (sv && typeof sv === 'object') {
    if (sv.ok === false || sv.error || sv.timedOut === true) return false
    if (typeof sv.exitCode === 'number' && sv.exitCode !== 0) return false
  }
  if (val.provenanceValid === false) return false
  if (requireStrictProvenance && val.provenanceValid !== true) return false
  if (val.provenanceTier === 'SYNTHETIC_PROBE') return false
  if (Array.isArray(val.syntheticReasons) && val.syntheticReasons.length > 0) return false
  if (requireProbeToolName && !String(norm.name ?? '').endsWith('_probe_candidate')) return false
  if (Array.isArray(allowedProbeToolNames)) {
    if (!allowedProbeToolNames.includes(norm.name)) return false
  }
  let parsedArgs = null
  const rawArgs = norm.arguments ?? norm.args
  if (rawArgs && typeof rawArgs === 'object') parsedArgs = rawArgs
  else if (typeof rawArgs === 'string') parsedArgs = parseJsonObjectSafe(rawArgs)
  if (parsedArgs?.candidate !== undefined && val.candidate !== undefined && parsedArgs.candidate !== val.candidate) {
    return false
  }
  if (requireCandidateSlot) {
    if (val.candidate !== requireCandidateSlot) return false
    if (requireCallBinding) {
      if (!parsedArgs || parsedArgs.candidate !== requireCandidateSlot) return false
    } else if (parsedArgs && parsedArgs.candidate !== undefined && parsedArgs.candidate !== requireCandidateSlot) {
      return false
    }
  }
  if (requireNonEmptyCommand) {
    const hasCmd = typeof parsedArgs?.command === 'string' && parsedArgs.command.trim().length > 0
    const hasScript = typeof parsedArgs?.probeScript === 'string' && parsedArgs.probeScript.trim().length > 0
    if (!hasCmd && !hasScript) return false
  }
  if (Array.isArray(allowedProvenanceTiers) && allowedProvenanceTiers.length > 0) {
    if (!allowedProvenanceTiers.includes(val.provenanceTier)) return false
  }
  return true
}

export async function abandonRevisionRole(runner, { expectedRevision, runId, requestHash,
  signal = new AbortController().signal } = {}) {
  const verifier = runner.reconciliationVerifier ?? runner.host?.llm?.reconciliation
  if (!runner.config.revision || runner.config.transport !== 'direct' || runner.busy || runner.closed || !verifier) {
    fail('REVISION_TRUSTED_RECONCILIATION_REQUIRED')
  }
  if (!roleId.test(runId ?? '') || !/^[a-f0-9]{64}$/.test(requestHash ?? '')) fail('REVISION_RECOVERY_SCOPE_REQUIRED')
  const control = new AbortController()
  const abort = () => control.abort(signal.reason)
  signal.addEventListener('abort', abort, { once: true })
  if (signal.aborted) abort()
  runner.busy = true
  let lease
  let drained
  runner.drained = new Promise(resolve => { drained = resolve })
  runner.current = { dispose: async () => control.abort(new Error('DYNAMIC_CONTEXT_RUNNER_CLOSED')) }
  try {
    lease = await runner.host.storage.acquireLease?.('workflow')
    control.signal.throwIfAborted()
    const state = runner.graph.read()
    if (!state || state.revision !== expectedRevision) fail('REVISION_STALE_BASE')
    const blobs = runner.host.storage.blobs
    const evidencePort = runner.host.storage.evidence
    const key = `revisions/${runId}/role.json`
    if (!blobs.exists(key)) fail('REVISION_RECOVERY_RECORD_CHANGED')
    const before = blobs.readBytes(key)
    const record = JSON.parse(decoder.decode(before))
    if (record.runId !== runId || record.requestHash !== requestHash || digest(record.payload) !== requestHash
        || !uncertainRole(record.phase)) {
      fail('REVISION_RECOVERY_RECORD_CHANGED')
    }
    let onAbort
    let attestation
    try {
      attestation = await Promise.race([
        verifier.verify(Object.freeze({
          kind: 'revision-role',
          runId,
          role: record.role,
          requestHash,
          phase: record.phase,
          expectedRevision,
          outcome: 'ABANDONED_UNVERIFIED',
          financialReservationReleased: false,
          signal: control.signal,
        })),
        new Promise((_, reject) => {
          onAbort = () => reject(control.signal.reason)
          control.signal.addEventListener('abort', onAbort, { once: true })
          if (control.signal.aborted) onAbort()
        }),
      ])
    } finally {
      if (onAbort) control.signal.removeEventListener('abort', onAbort)
    }
    control.signal.throwIfAborted()
    if (attestation?.confirmedQuiescent !== true || attestation?.abandonRevisionRole !== true
        || !['SETTLED', 'RESERVATION_RETAINED'].includes(attestation.financialStatus)
        || !Array.isArray(attestation.evidence) || !attestation.evidence.length) {
      fail('REVISION_RECOVERY_NOT_ATTESTED')
    }
    for (const ref of attestation.evidence) {
      if (ref.kind !== 'artifact') fail('REVISION_RECOVERY_ARTIFACT_REQUIRED')
      evidencePort.verify('ledger', ref, control.signal, runner.graph?.artifactOptions)
    }
    if ((runner.reconciliationVerifier ?? runner.host?.llm?.reconciliation) !== verifier
        || runner.graph.read().checksum !== state.checksum
        || !bytesEqual(blobs.readBytes(key), before)) {
      fail('REVISION_RECOVERY_RECORD_CHANGED')
    }
    const archiveKey = `revisions/${runId}/before-reconciliation-${randomUUID()}.json`
    const savedArchive = blobs.writeBytes(archiveKey, before, { exclusive: true })
    const beforeSha256 = savedArchive?.sha256 ?? sha256(before)
    save(blobs, key, {
      ...record,
      phase: 'ABANDONED_UNVERIFIED',
      reconciliation: {
        verifierVersion: verifier.version,
        originalPhase: record.phase,
        originalRecord: { ref: savedArchive?.ref ?? blobs.refFor(archiveKey), sha256: beforeSha256 },
        evidence: structuredClone(attestation.evidence),
        financialStatus: attestation.financialStatus,
        financialReservationReleased: false,
        graphChanged: false,
      },
    })
    runner.publish('revision-role-abandoned')
    return {
      status: 'ABANDONED_UNVERIFIED',
      runId,
      revision: state.revision,
      graphChanged: false,
      financialReservationReleased: false,
      originalOutcome: 'UNVERIFIED',
      goalReached: false,
    }
  } finally {
    signal.removeEventListener('abort', abort)
    await lease?.release?.()
    runner.current = null
    runner.busy = false
    drained()
  }
}

// Keep the last selected generation separately
// from model receipts so a restart cannot skip a later tool block or unknown call.
export function managedRoleRunId(runner, role, request, messages, baseId = roleRunId(role, stableUuid(request))) {
  if (!roleId.test(baseId)) fail('REVISION_RECOVERY_SCOPE_REQUIRED')
  const blobs = runner.host.storage.blobs
  const pointer = `revisions/${baseId}/managed-ticket.json`
  const nextId = (from, hash) => roleRunId(role, stableUuid(from === baseId ? [request, hash] : [request, from, hash]))
  let id = baseId
  if (blobs.exists(pointer)) {
    const head = JSON.parse(blobs.readText(pointer))
    if (head.baseId !== baseId || head.role !== role || head.runId !== nextId(head.from, head.inputHash)) {
      fail('REVISION_RECOVERY_RECORD_CHANGED')
    }
    id = head.runId
  }
  const saved = readRoleRecord(runner, id)
  if (saved && saved.role !== role) fail('REVISION_RECOVERY_RECORD_CHANGED')
  if (saved?.phase !== 'PAUSED' || saved.toolErrorBlock
      || !['WORKFLOW_GUIDANCE_REQUESTED', 'WORKFLOW_PAUSE_REQUESTED'].includes(saved.error)) {
    return id
  }
  const current = roleInputMessages(runner, role, withUserGuidance(runner, role, messages))
  if (roleMessagesMatch(saved, current)) return id
  const inputHash = digest(current)
  const runId = nextId(id, inputHash)
  save(blobs, pointer, { baseId, role, from: id, inputHash, runId })
  return runId
}

export async function directRevisionRole(runner, request) {
  const host = runner.host
  const blobs = host.storage.blobs
  const llm = host.llm
  const metering = llm.metering
  const streamOutput = host.ui?.streamOutput ?? null
  const toolCatalog = host.tools?.catalog?.() ?? {}
  const visualEvidenceToolId = toolCatalog.visualEvidenceToolId ?? null
  const accounting = runner.revisionAccounting ?? llm.accounting ?? null
  const nowIso = () => new Date(host.env?.clock?.now?.() ?? Date.now()).toISOString()

  const { runId, role, signal, validateOutput = false, validateResult } = request
  runner.workflow?.observeReviewRole?.(runId)
  let messages = roleInputMessages(runner, role, withUserGuidance(runner, role, request.messages))
  const prior = readRoleRecord(runner, runId)
  const blocked = prior?.toolErrorBlock
  if (blocked && runner.workflowControl?.ackToolError?.id !== blocked.id) throw toolErrorBlocked(blocked)
  const baseMessagesHash = digest(messages)
  const baseInputHash = digest(messages.slice(1))
  let promptSnapshot
  if (roleMessagesMatch(prior, messages)) {
    messages = prior.payload.messages
    promptSnapshot = prior.promptSnapshot
  } else {
    let input = {}
    try { input = JSON.parse(messages[1].content) } catch {}
    promptSnapshot = rolePrompt(runner, role, messages[0].content, input)
    messages = [{ ...messages[0], content: promptSnapshot.content }, ...messages.slice(1)]
  }
  const input = JSON.parse(messages[1].content)
  const sourceSessionId = resolveSessionId(request.sourceAgent ?? runner.controller ?? runner.current?.sourceAgent)
  const toolScope = roleScope(runner, { ...input, ...(sourceSessionId ? { sessionId: sourceSessionId } : {}) })
  const backendAlias = typeof request.routeAlias === 'string' && request.routeAlias.trim()
    ? request.routeAlias.trim()
    : null
  const route = bindRoleModel(runner, role, toolScope, runner.config, prior ? prior.modelRoute ?? null : undefined, { backendAlias })
  const reasoningSource = roleReasoningSource(runner.config, route.config, request.sourceAgent ?? runner.controller ?? runner.current?.sourceAgent)
  const reasoning = await resolveReasoningPolicy({
    config: route.config,
    host,
    role,
    scope: toolScope,
    sourceSessionId: resolveSessionId(reasoningSource),
    signal,
    previous: prior?.reasoningPolicy,
  })
  const { config, route: resolvedRoute } = reasoning
  const direct = config.direct ?? {}
  const extraParams = requestParameters(direct, resolvedRoute)

  const returned = value => {
    runner.workflowControl?.beforeCommit?.()
    runner.workflowControl?.roleComplete?.(role, runId, JSON.parse(messages[1].content), value)
    indexRole(runner, role, runId, JSON.parse(messages[1].content), value, request.workflowInvocation)
    return value
  }
  const prefix = `revisions/${runId}`
  const recordKey = `${prefix}/role.json`
  const payload = {
    ...(direct.generation ?? {}),
    ...extraParams,
    model: config.model,
    messages,
    max_tokens: config.revision?.maxOutputTokens ?? config.maxOutputTokens,
    response_format: { type: 'json_object' },
    stream: true,
    stream_options: { include_usage: true },
  }
  let record = {
    role,
    runId,
    phase: 'PREPARED',
    requestHash: digest(payload),
    payload,
    calls: [],
    baseMessagesHash,
    baseInputHash,
    ...(route.receipt ? { modelRoute: route.receipt } : {}),
    ...(promptSnapshot?.contributions.length ? { promptSnapshot } : {}),
    ...(reasoning.receipt ? { reasoningPolicy: reasoning.receipt } : {}),
  }
  if (!prior && role === 'baseline_audit') {
    const original = JSON.parse(request.messages[1].content)
    if (original.baseline && original.editingScopeId) {
      record.baselineApproval = {
        baseline: original.baseline,
        editingScopeId: original.editingScopeId,
        baselineHash: original.baselineHash,
      }
    } else if (original.baseline?.after && original.scopeId) {
      record.baselineApproval = {
        scopeId: original.scopeId,
        afterHash: digest(original.baseline.after),
      }
    }
  }
  if (!prior && runner.roleDirectory) {
    record.roleType = runner.roleDirectory.resolve(role).type
    if (request.workflowInvocation) record.workflowRole = request.workflowInvocation
  }
  if (!prior && (decisionHistoryRoles.has(role) || request.workflowInvocation)) {
    const event = runner.graph?.read?.()?.graph?.events?.at(-1)
    if (event) record.graphAnchor = { revision: event.seq, hash: event.hash }
  }
  // Seam 2: Capability-gated external roleHandoff for all supervision/routing/review/repair/reporting roles.
  if (host.capabilities?.roleHandoff && host.roleHandoff) {
    const handoffInputHash = digest({ role, runId, input: messages.slice(1) })
    if (prior?.proofType === 'external-role-v1' && prior.phase === 'COMPLETE' && !request.revalidateCompleted) {
      if (prior.role !== role || prior.handoffInputHash !== handoffInputHash) fail('REVISION_ROLE_INPUT_CHANGED')
      if (prior.submittedReport === undefined || digest(prior.submittedReport) !== prior.resultHash) {
        fail('REVISION_ROLE_RECEIPT_INVALID')
      }
      return returned(structuredClone(prior.submittedReport))
    }
    const reconciled = await host.roleHandoff.reconcile(runId, {
      workflowId: runner.workflowId,
      role,
      runId,
      inputHash: handoffInputHash,
    })
    if (reconciled?.status === 'DELIVERED') {
      const delivery = assertExternalDeliveryEnvelope(reconciled.delivery ?? reconciled, handoffInputHash)
      // Astra Stage-0 Pass-8/Pass-11 (P7-NEW-P0-03 + P10-NEW-P0-03): derive active executable AND positive
      // verification-capable tool registries strictly from registered role extensions + host nativeTools!
      const handoffAvailableTools = resolveRegisteredExecutableTools(runner, role, toolScope)
      const handoffVerificationCapableTools = resolveVerificationCapableTools(runner, role, toolScope)
      const handoffExecutedTools = adaptExternalToolEvents(delivery.toolEvents, {
        allowedToolNames: handoffAvailableTools,
        verificationCapableToolNames: handoffVerificationCapableTools,
      })
      // Astra Stage-0 P0-05A: observe & persist executed tool events (e.g. PROVENANCE_FAILED) IMMEDIATELY
      // after external-envelope verification and BEFORE parsing delivery.rawText or validating review schema,
      // so malformed JSON rawText can NEVER discard an observed infrastructure failure!
      if (typeof request.onExecutedTools === 'function') {
        await request.onExecutedTools(handoffExecutedTools)
      }
      const parsedInput = JSON.parse(messages[1].content)
      const rawResult = delivery.result !== undefined
        ? delivery.result
        : parseModelJSON(delivery.rawText, { envelope: true }).value
      // Match native provider path validation ordering: validateReview (when validateOutput) THEN validateResult.
      let value = validateOutput ? validateReview(role, rawResult, parsedInput) : rawResult
      if (validateResult) {
        value = await validateResult(value, { executedTools: handoffExecutedTools, availableTools: handoffAvailableTools })
      }
      const text = JSON.stringify(value)
      const completedRecord = {
        ...(prior ?? record),
        role,
        runId,
        proofType: 'external-role-v1',
        handoffInputHash,
        handoff: {
          leaseId: delivery.leaseId,
          generation: delivery.generation,
          intentHash: delivery.intentHash,
          submissionId: delivery.submissionId ?? delivery.leaseId,
          entityTier: delivery.entityTier ?? 'E1',
          role,
        },
        phase: 'COMPLETE',
        submittedReport: value,
        resultHash: digest(value),
        response: {
          text,
          finish: 'external_submitted',
          message: { role: 'assistant', content: text },
        },
        completedAt: nowIso(),
      }
      save(blobs, recordKey, completedRecord)
      return returned(value)
    }
    const offered = await host.roleHandoff.offer({
      handoffId: runId,
      workflowId: runner.workflowId,
      role,
      runId,
      authority: 'read-only',
      systemPrompt: messages[0]?.content ?? '',
      input: JSON.parse(messages[1].content),
      inputHash: handoffInputHash,
    })
    save(blobs, recordKey, {
      ...(prior ?? record),
      role,
      runId,
      proofType: 'external-role-v1',
      handoffInputHash,
      phase: 'PAUSED',
      error: ROLE_HANDOFF_SUSPENDED,
      pendingHandoff: offered ?? { handoffId: runId, role, runId },
    })
    throw roleHandoffSuspendedError(offered ?? { handoffId: runId, role, runId })
  }
  if (prior) {
    if (prior.role !== role || prior.requestHash !== record.requestHash) fail('REVISION_ROLE_INPUT_CHANGED')
    if (prior.phase === 'COMPLETE' && !request.revalidateCompleted) {
      if (prior.submittedReport) {
        // Reconstruct from the original immutable input and exact provider tool
        // receipts. Never trust a stored materialization without this check.
        const parsedInput = JSON.parse(messages[1].content)
        if (!prior.formattedReports && (role !== 'result_repair' || typeof parsedInput.previousSubmission !== 'string')) {
          fail('REVISION_ROLE_RECEIPT_INVALID')
        }
        const draft = createReportDraft(role === 'result_repair' ? parsedInput.previousSubmission : '{}', {
          requireReport: config.supervisionContext !== 'legacy',
          batchDiagnostics: Boolean(prior.reportDraftDiagnosticsVersion),
          ...(prior.formattedReports ? {
            generate: true,
            replayReceipts: prior.context.reportDraft.receipts,
            validateResult: value => validateOutput ? validateReview(role, value, parsedInput) : value,
          } : {}),
        })
        const names = new Set(draft.tools.map(tool => tool.function.name))
        for (const call of prior.calls) {
          for (const tool of call.response?.message.tool_calls ?? []) {
            if (names.has(tool.function.name) && !([REPORT_SUBMIT, REPORT_GENERATE].includes(tool.function.name) && call.response.message.tool_calls.length !== 1)) {
              await draft.execute(tool.function.name, tool.function.arguments)
            }
          }
        }
        const value = draft.result()
        if (value === undefined || digest(value) !== prior.resultHash || digest(value) !== digest(prior.submittedReport)
            || digest(draft.snapshot()) !== digest(prior.context.reportDraft)) {
          fail('REVISION_ROLE_RECEIPT_INVALID')
        }
        return returned(value)
      }
      const rawResult = parseModelJSON(prior.response.text, { envelope: true }).value
      const result = digest(rawResult) === prior.resultHash
        ? rawResult
        : validateResult
          ? await validateResult(rawResult)
          : validateReview(role, rawResult, JSON.parse(messages[1].content))
      if (prior.response.finish !== 'stop' || prior.response.message.tool_calls?.length || digest(result) !== prior.resultHash) {
        fail('REVISION_ROLE_RECEIPT_INVALID')
      }
      return returned(result)
    }
    if (!['PREPARED', 'NOT_SENT', 'PAUSED', 'REJECTED', ...(request.revalidateCompleted ? ['COMPLETE'] : [])].includes(prior.phase)
        && (!runner.workflowControl?.recoverModel || accounting)) {
      fail('REVISION_ROLE_REQUIRES_RECONCILIATION')
    }
    record = prior
  }
  // An old, uncompressed role may have been rejected before producing any
  // response. Explicit manual recovery may start a new preparation generation,
  // preserving every old uncertain receipt and its financial status unchanged.
  if (prior && !prior.contextPolicyVersion && direct.compaction?.strategy === 'dsh-native'
      && !prior.context?.actions?.length && prior.calls.length && prior.calls.every(row => !row.response)
      && (prior.phase === 'REJECTED' || (runner.workflowControl?.recoverModel && !accounting))) {
    record.contextGenerations ??= []
    record.contextGenerations.push({
      generation: (record.contextGeneration ?? 0) + 1,
      reason: 'PREPARE_NATIVE_COMPACTION_BEFORE_ROLE',
      priorSequences: record.calls.map(row => row.sequence),
      previousPhase: record.phase,
      unknownOutcomePreserved: true,
      financialStatus: 'UNCHANGED',
    })
    record.contextGeneration = record.contextGenerations.at(-1).generation
  }
  if (prior?.inputIndexVersion === 2 && !prior.inputIndex && prior.calls.length) fail('REVISION_ROLE_INDEX_RECEIPT_MISSING')
  if (!prior && indexesRoleInput(role)) record.inputIndexVersion = 2
  if (!prior) record.materialNavigation = true
  if (!prior) record.navigationIndexVersion = 1
  if (!prior) record.reportDraftDiagnosticsVersion = 2
  if (!prior) record.auditLoopGuardVersion = 1
  record.contextPolicyVersion = 2
  record.structuredToolErrors ??= !prior
  if (blocked) {
    record.acknowledgedToolErrors = [...new Set([...(record.acknowledgedToolErrors ?? []), blocked.id])]
    delete record.toolErrorBlock
    delete record.error
    delete record.validationFeedback
  }
  record.formattedReports ??= !prior
  // Freeze tool wording at issue time so earlier receipts still replay exactly.
  if (record.formattedReports && !prior) {
    record.reportTemplate = [standardReportTemplate(request.messages[0].content), blueprintDeletionGuidance[role]]
      .filter(Boolean).join('\n\n')
  }
  const defaultCompactInstruction = direct.compaction?.instruction ?? COMPACTION_INSTRUCTION
  const compactPrompt = prior
    ? prior.compactionPrompt ?? { contributions: [], content: defaultCompactInstruction }
    : rolePrompt(runner, 'compaction', defaultCompactInstruction, JSON.parse(messages[1].content))
  if (!prior || prior.compactionPrompt) record.compactionPrompt = compactPrompt
  save(blobs, recordKey, record)

  const spec = roleWindow(config, resolvedRoute)
  record.imageTools ??= !prior && Boolean(visualEvidenceToolId && host.capabilities?.visualEvidence && typeof host.workspace?.readAuditImage === 'function')
  const registry = roleTools(runner)
  if (!prior) {
    record.issuedRolePolicies = Object.fromEntries([role, 'compaction'].map(target => [
      target,
      registry.select(target, [], toolScope, config.projectRoot).policies,
    ]))
  }
  if (!prior && record.imageTools && registry.extensions(role, toolScope, config.projectRoot).some(row => row.auditArtifacts)) {
    record.auditArtifacts = true
  }
  const kinds = restricted(runner.roleDirectory, role)
  const suppliedTools = visibleHostTools(request.readOnlyTools, kinds, { visualEvidenceToolId })
  const images = record.imageTools && visualEvidenceToolId && (!kinds || kinds.includes('tool'))
      && !suppliedTools?.tools.some(row => row.function.name === visualEvidenceToolId)
    ? workspaceAuditTools({ ...runner, config }, `${prefix}/image-reader`, new Map(), signal, {
        imagesOnly: true,
        evidencePrefix: prefix,
        visualEvidenceToolId,
      })
    : null
  const readOnlyTools = (images || suppliedTools) && {
    tools: [...(suppliedTools?.tools ?? []), ...(images?.tools ?? [])],
    execute: (tool, ordinal) => images && visualEvidenceToolId && tool.function.name === visualEvidenceToolId
      ? images.execute(tool, config)
      : suppliedTools.execute(tool, config, ordinal),
  }
  const auditArtifacts = record.auditArtifacts ? (images ?? suppliedTools)?.auditArtifacts : undefined
  const persist = () => save(blobs, recordKey, record)
  const policy = runner.toolErrorPolicy?.snapshot()
  const imageFailures = new Map(record.imageFailures)
  const reportedImageFailures = new Set(imageFailures.keys())
  const existingResponses = record.calls.length
  const lastRecordedStep = record.calls.at(-1)?.logicalStep ?? existingResponses
  let replayingDelivered = false
  let legacyImageBatch = false

  const availableRoleExtensionTools = registry.extensions(role, toolScope, config.projectRoot).map(row => row.toolId)
  const verificationCapableRoleTools = resolveVerificationCapableTools(runner, role, toolScope)
  const executedRoleTools = []
  const inspectTool = (toolRole, tool, value, ordinal) => {
    if (toolRole === role) {
      const toolName = tool.function.name
      const normalized = normalizeExecutedTool({
        ordinal,
        callId: tool.id,
        name: toolName,
        arguments: tool.function.arguments,
        callBound: true,
        value,
      })
      normalized.canonicalReceipt = {
        callId: tool.id ?? null,
        name: toolName,
        callBound: true,
        registeredTool: availableRoleExtensionTools.includes(toolName) || (toolCatalog.nativeTools ?? []).some(t => t?.name === toolName),
        verificationCapable: verificationCapableRoleTools.includes(toolName) && !normalized.explicitCapabilityDenied,
        isError: Boolean(normalized.isError),
      }
      executedRoleTools.push(normalized)
      if (typeof request.onExecutedTools === 'function') {
        try { request.onExecutedTools(executedRoleTools) } catch {}
      }
    }
    if (request.workflowInvocation && toolRole === role && Number.isSafeInteger(ordinal)) {
      const evidence = {
        ordinal,
        callId: tool.id,
        name: tool.function.name,
        arguments: tool.function.arguments,
        content: JSON.stringify(value),
        outcome: value?.executed === false ? 'NOT_RUN' : value?.error ? 'FAILED' : 'RETURNED',
      }
      const saved = (record.workflowTools ??= {})[ordinal]
      if (saved && digest(saved) !== digest(evidence)) fail('FLOW_ROLE_RECEIPT_CHANGED')
      if (!saved) { record.workflowTools[ordinal] = evidence; persist() }
    }
    if (!policy || replayingDelivered) return
    const block = toolErrorBlock(policy, roleToolOutcome(value), { role: toolRole, toolId: tool.function.name, callId: tool.id, runId, ordinal })
    if (!block || record.acknowledgedToolErrors?.includes(block.id)) return
    throw toolErrorBlocked(block)
  }

  let logicalStep = 0
  const previousAt = position => record.calls.findLast(row =>
    (row.logicalStep ?? row.sequence) === position
    && (row.contextGeneration ?? 0) === (record.contextGeneration ?? 0))
  const unitCapacityNotice = previous => {
    if (previous) return previous.unitLimitNotice ?? previous.leafTaskLimitNotice
    if (!['unit_planner', 'updater', 'scope_update'].includes(role)) return
    const limit = runner.graph?.unitLimit?.()
    if (!limit) return
    return `Current linked-graph unit limit (root included): ${limit.maximum} in the complete graph after merging this proposal with other scopes. Currently committed: ${limit.current}. Use this limit for the next submission. Previous tool receipts record the policy at the time of those calls.`
  }
  const withUnitCapacityNotice = (basePayload, notice) => {
    if (!notice) return basePayload
    const [system, ...rest] = basePayload.messages
    return { ...basePayload, messages: [{ ...system, content: system.content + '\n\n' + notice }, ...rest] }
  }

  const computeAnchoredUpper = wire => {
    const calls = Array.isArray(record.calls) ? record.calls : []
    const candidateMsgs = Array.isArray(wire?.messages) ? wire.messages : []
    if (candidateMsgs.some(m => m?.images?.length)) return undefined
    const candidateToolsHash = digest(wire?.tools ?? [])
    let ratioFallback = null
    for (let i = calls.length - 1; i >= 0; i--) {
      const prev = calls[i]
      const pt = prev?.response?.usage?.prompt_tokens
      if (prev?.phase !== 'COMPLETE' || !Number.isSafeInteger(pt) || pt <= 0 || !Array.isArray(prev.payload?.messages)) continue
      const prevMsgs = prev.payload.messages
      if (prevMsgs.some(m => m?.images?.length)) continue
      if (ratioFallback === null) {
        const prevBytes = Math.max(1, utf8Bytes(JSON.stringify({ messages: prevMsgs, tools: prev.payload.tools })))
        const candBytes = utf8Bytes(JSON.stringify({ messages: candidateMsgs, tools: wire?.tools }))
        const safeRatio = Math.min(1, Math.max(0.35, (pt / prevBytes) * 1.3))
        ratioFallback = Math.ceil(candBytes * safeRatio)
      }
      if (prevMsgs.length <= candidateMsgs.length
          && digest(prev.payload.tools ?? []) === candidateToolsHash
          && digest(candidateMsgs.slice(0, prevMsgs.length)) === digest(prevMsgs)) {
        const suffixBytes = prevMsgs.length < candidateMsgs.length
          ? utf8Bytes(JSON.stringify(candidateMsgs.slice(prevMsgs.length)))
          : 0
        return pt + suffixBytes
      }
    }
    return ratioFallback ?? undefined
  }

  const call = async (preparedPayload, details) => {
    const position = ++logicalStep
    const previous = previousAt(position)
    // The wire for historical calls includes only the notice originally sent.
    const notice = details.purpose === role ? unitCapacityNotice(previous) : undefined
    const normalizedPayload = withUnitCapacityNotice(preparedPayload, notice)
    replayingDelivered = Boolean(previous?.response && previous.sequence < existingResponses)
    const requestImageFailures = new Map()
    legacyImageBatch = replayingDelivered && previous.imageWindow === undefined
    const prepareWire = async legacyImageHistory => {
      if (typeof llm.prepareRequest === 'function') {
        return llm.prepareRequest(normalizedPayload, {
          route: resolvedRoute,
          config,
          role: details.purpose === 'compaction' ? 'compaction' : role,
          signal,
          legacyImageHistory,
          failures: imageFailures,
          replay: previous,
          onFailure(callId, value, key) {
            requestImageFailures.set(key, value)
            if (previous || reportedImageFailures.has(key)) return
            reportedImageFailures.add(key)
            record.imageFailures = [...imageFailures].filter(([k]) => reportedImageFailures.has(k))
            inspectTool(
              details.purpose === 'compaction' ? 'compaction' : role,
              { id: callId, function: { name: visualEvidenceToolId ?? 'visual_evidence' } },
              value,
              key,
            )
          },
        })
      }
      return imageWindowPayload(normalizedPayload, { visualEvidenceToolId })
    }
    let wirePayload = await prepareWire(Boolean(previous && previous.imageWindow === undefined))
    const endpoint = resolvedRoute?.endpoint ?? direct.endpoint ?? null
    if (previous && previous.requestHash !== digest(wirePayload)) fail('REVISION_RESUME_REQUEST_CHANGED')
    if (previous?.phase === 'COMPLETE' || (previous?.response && !accounting)) return previous.response
    if (previous?.phase === 'REJECTED') {
      throw Object.assign(new Error(previous.error), {
        code: previous.error,
        directReceipt: previous.transportReceipt,
        providerError: previous.providerError,
      })
    }
    if (previous && previous.imageWindow === undefined) wirePayload = await prepareWire(false)
    let retryOf
    for (;;) {
      runner.workflowControl?.beforeRequest?.()
      const reqRecord = {
        imageWindow: IMAGE_WINDOW,
        sequence: record.calls.length + 1,
        logicalStep: position,
        contextGeneration: record.contextGeneration ?? 0,
        ...details,
        phase: 'PREPARED',
        ...(retryOf ? { retryOf } : {}),
        ...(notice ? { unitLimitNotice: notice } : {}),
        ...(previous ? { resumedFrom: previous.sequence, previousOutcome: previous.phase, financialStatus: 'UNCHANGED' } : {}),
        requestHash: digest(wirePayload),
        payload: wirePayload,
        ...(endpoint ? { endpoint } : {}),
        ...(requestImageFailures.size ? { imageFailures: [...requestImageFailures] } : {}),
      }
      record.calls.push(reqRecord)
      persist()
      const metadata = { runId, role, prefix, sequence: reqRecord.sequence, ...details }
      let observed
      try {
        const body = JSON.stringify(wirePayload)
        const bodyByteLength = utf8Bytes(body)
        reqRecord.bodySha256 = sha256(body)
        if (direct.maxRequestBytes != null && bodyByteLength > direct.maxRequestBytes) fail('DIRECT_REQUEST_BYTE_LIMIT')
        const measured = await measureInput(metering, wirePayload, signal, config.maxInputTokens)
        const anchoredUpper = measured ? undefined : computeAnchoredUpper(wirePayload)
        reqRecord.inputMeasurement = measured ?? {
          tokens: anchoredUpper !== undefined
            ? rolePressureTokens(normalizedPayload, undefined, anchoredUpper, metering, { visualEvidenceToolId })
            : Math.max(
              rolePressureTokens(normalizedPayload, undefined, undefined, metering, { visualEvidenceToolId }),
              normalizedPayload.messages.some(m => m.images?.length) ? imageWireByteBound(wirePayload) : bodyByteLength,
            ),
          method: anchoredUpper !== undefined ? 'provider-usage-anchored' : 'utf8-byte-bound',
        }
        if (spec && rolePressureTokens(normalizedPayload, measured, anchoredUpper, metering, { visualEvidenceToolId }) + wirePayload.max_tokens > spec.contextWindow) {
          fail('REVISION_CONTEXT_WINDOW_EXCEEDED_BEFORE_SEND', {
            contextWindow: spec.contextWindow,
            inputTokens: reqRecord.inputMeasurement.tokens,
            reservedOutputTokens: wirePayload.max_tokens,
          })
        }
        runner.workflowControl?.beforeRequest?.()
        await accounting?.beforeRequest?.(wirePayload, metadata)
        signal.throwIfAborted()
        runner.workflowControl?.beforeRequest?.()
        reqRecord.phase = 'MODEL_PENDING'
        record.phase = 'MODEL_PENDING'
        persist()
        const activity = { stage: role, kind: 'model', sessionId: null, step: reqRecord.sequence, tool: null, at: nowIso() }
        runner.activity = activity
        host.ui?.recordActivity?.(activity)
        observed = streamOutput?.model?.(
          { stage: details.purpose === 'compaction' ? 'compaction' : role, step: reqRecord.sequence },
          `role:${runId}:${reqRecord.sequence}`,
          { payload: normalizedPayload, inputMeasurement: reqRecord.inputMeasurement, group: 'role:' + runId },
        )
        const rawCompleted = await llm.complete(wirePayload, {
          route: resolvedRoute,
          config,
          role: details.purpose === 'compaction' ? 'compaction' : role,
          purpose: details.purpose,
          signal,
          request: reqRecord,
          onProgress: value => { observed?.progress?.(value); metering?.observe?.(value) },
          onDelta: observed?.delta,
        })
        const completed = normalizeCompletion(rawCompleted)
        const completedHttpStatus = rawCompleted?.httpStatus ?? rawCompleted?.status ?? rawCompleted?.wireMeta?.httpStatus
        if (completedHttpStatus !== undefined) reqRecord.httpStatus = completedHttpStatus
        if (rawCompleted?.serverRequestId !== undefined) reqRecord.serverRequestId = rawCompleted.serverRequestId
        if (rawCompleted?.endpoint !== undefined) reqRecord.endpoint = rawCompleted.endpoint
        observed?.end?.('complete', completed.finish, completed.usage)
        reqRecord.response = completed
        reqRecord.responseHash = digest(completed)
        reqRecord.phase = 'RESPONSE_RECEIVED'
        record.phase = 'RESPONSE_RECEIVED'
        persist()
        await accounting?.afterResponse?.(completed, metadata)
        reqRecord.phase = 'COMPLETE'
        persist()
        const doneActivity = { ...activity, kind: 'result', at: nowIso() }
        runner.activity = doneActivity
        host.ui?.recordActivity?.(doneActivity)
        return completed
      } catch (error) {
        if (!reqRecord.response) observed?.end?.('interrupted', error.code ?? error.name, error.directReceipt?.usage)
        const errorHttpStatus = error?.httpStatus ?? error?.status ?? error?.directReceipt?.httpStatus ?? error?.directReceipt?.status
        if (errorHttpStatus !== undefined) reqRecord.httpStatus = errorHttpStatus
        reqRecord.error = error.code ?? error.message
        const notSent = reqRecord.phase === 'PREPARED'
        reqRecord.phase = notSent ? 'NOT_SENT'
          : reqRecord.response ? 'RESPONSE_RECEIVED'
          : error.code === 'DIRECT_CONTEXT_LENGTH_EXCEEDED' && error.directReceipt?.responseRejected ? 'REJECTED'
          : 'UNKNOWN_NO_REPLAY'
        if (notSent) error.directReceipt = { ...(error.directReceipt ?? {}), execution: 'NOT_SENT', notSent: true }
        if (error.directReceipt) reqRecord.transportReceipt = error.directReceipt
        if (error.providerError) reqRecord.providerError = error.providerError
        persist()
        await accounting?.onFailure?.(error, metadata)
        if (typeof llm.shouldRetryTransport === 'function'
            && await llm.shouldRetryTransport(reqRecord, error, { signal, persist, route: resolvedRoute })) {
          retryOf = reqRecord.sequence
          continue
        }
        throw error
      }
    }
  }

  let context
  const persistCurrentContext = () => {
    if (logicalStep < lastRecordedStep) return
    record.context = context.snapshot()
    persist()
  }
  try {
    context = createRoleContext({
      config,
      route: resolvedRoute,
      messages,
      directory: prefix,
      host,
      blobs,
      metering,
      visualEvidenceToolId,
      call,
      signal,
      role,
      materialNavigation: record.materialNavigation === true,
      navigationIndex: record.navigationIndexVersion === 1,
      batchDraftDiagnostics: record.reportDraftDiagnosticsVersion === 2,
      auditLoopGuard: record.auditLoopGuardVersion === 1,
      inspectTool,
      structuredToolErrors: record.structuredToolErrors,
      contextText: (target, slot, base) => {
        const key = target + '/' + slot
        if (prior) return record.contextSlots?.[key]?.content ?? base
        const snapshot = rolePrompt(runner, target, base, toolScope, slot)
        if (snapshot.contributions.length) (record.contextSlots ??= {})[key] = snapshot
        assertPreloadBudget(
          target === role ? promptSnapshot : compactPrompt,
          ...Object.values(record.contextSlots ?? {}).filter(row => row.role === target),
        )
        return snapshot.content
      },
      ...(record.inputIndexVersion === 2 ? { inputIndex: { saved: prior?.inputIndex, save: value => { record.inputIndex = value; persist() } } } : {}),
      formattedReports: record.formattedReports,
      reportTemplate: record.reportTemplate,
      reportReceipts: prior?.context?.reportDraft?.receipts,
      validateSubmission: async raw => {
        if (typeof request.onExecutedTools === 'function') await request.onExecutedTools(executedRoleTools)
        let value = validateOutput ? validateReview(role, raw, JSON.parse(messages[1].content)) : raw
        if (validateResult) value = await validateResult(value, { executedTools: executedRoleTools, availableTools: availableRoleExtensionTools })
        if (request.validateToolResult) await request.validateToolResult(value)
        images?.checkCurrent({ action: 'COMPLETE' })
        return value
      },
      compactionInstruction: compactPrompt.content,
      toolPolicy: registry,
      toolScope,
      toolHostContext: {
        runner,
        host,
        blobs,
        sourceAgent: request.sourceAgent ?? runner.controller ?? runner.current?.sourceAgent,
        signal,
        directory: prefix,
        runId,
        auditArtifacts,
        issuedRolePolicies: record.issuedRolePolicies,
        savedToolSchemas: savedRoleToolSchemas(prior),
        returnToolErrors: true,
      },
      limitImageBatch: () => !legacyImageBatch,
      beforeTool: () => runner.workflowControl?.beforeTool?.(),
      ...(readOnlyTools ? { readOnlyTools } : {}),
      imageTools: record.imageTools,
      directorySnapshots: role === 'result_repair' && config.supervisionContext !== 'legacy'
        && (!prior || !prior.calls?.length || prior.context?.directorySnapshots === true),
      observeTool: (type, data) => {
        if (!replayingDelivered) streamOutput?.tool?.({ stage: role, step: record.calls.length }, type, data, `role:${runId}`)
      },
      measureTokens: async candidatePayload => {
        const normalized = {
          ...(direct.generation ?? {}),
          ...extraParams,
          model: config.model,
          max_tokens: config.revision?.maxOutputTokens ?? config.maxOutputTokens,
          stream: true,
          ...candidatePayload,
        }
        const measuredPayload = withUnitCapacityNotice(
          normalized,
          candidatePayload.response_format ? unitCapacityNotice(previousAt(logicalStep + 1)) : undefined,
        )
        const wire = typeof llm.prepareRequest === 'function'
          ? await llm.prepareRequest(measuredPayload, { route: resolvedRoute, config, signal, failures: imageFailures })
          : imageWindowPayload(measuredPayload, { visualEvidenceToolId })
        const anchoredUpper = computeAnchoredUpper(wire)
        return rolePressureTokens(measuredPayload, await measureInput(metering, wire, signal), anchoredUpper, metering, { visualEvidenceToolId })
      },
    })
    let lastRejection
    let lastToolRejection
    let forceCompaction = false
    let overflowRetries = 0
    let overflowError
    let rejectedPayloadHash
    const auditGuardActive = record.auditLoopGuardVersion === 1
    const ROLE_SOFT_STEPS = 28
    const ROLE_HARD_STEPS = 38
    const ROLE_SOFT_COMPACTIONS = 5
    const ROLE_HARD_COMPACTIONS = 8
    let roleStepCount = 0
    let softBudgetWarned = false
    let finalBudgetWarned = false
    for (;;) {
      if (auditGuardActive) {
        const compactions = context.actions.length
        if (!replayingDelivered && (roleStepCount >= ROLE_HARD_STEPS + 2 || compactions >= ROLE_HARD_COMPACTIONS + 2)) {
          fail('WORKFLOW_NO_PROGRESS', {
            reason: `Role ${role} exceeded its per-invocation inspection budget (${roleStepCount} steps, ${compactions} compactions) without submitting a valid decision.`,
            role,
            steps: roleStepCount,
            compactions,
          })
        }
        if (!finalBudgetWarned && (roleStepCount >= ROLE_HARD_STEPS || compactions >= ROLE_HARD_COMPACTIONS)) {
          finalBudgetWarned = true
          context.injectNotice(`ROLE_BUDGET_FINAL_TURN: You have used ${roleStepCount} model steps and ${compactions} compactions in this ${role} invocation. Stop issuing read-only inspection calls and submit your evidenced decision now via dynamic_context_generate_report / dynamic_context_submit_report (preserving any evidenced limitations or FAILED conclusion).`)
        } else if (!softBudgetWarned && (roleStepCount >= ROLE_SOFT_STEPS || compactions >= ROLE_SOFT_COMPACTIONS)) {
          softBudgetWarned = true
          context.injectNotice(`ROLE_BUDGET_WARNING: You have used ${roleStepCount} model steps and ${compactions} compactions in this ${role} invocation. Stop re-reading unchanged files, reuse already-inspected receipts, and submit your evidenced decision promptly.`)
        }
      }
      const prepared = await context.prepare({ force: forceCompaction })
      forceCompaction = false
      persistCurrentContext()
      if (overflowError && digest(prepared) === rejectedPayloadHash) throw overflowError
      let completed
      try {
        completed = await call(prepared, { purpose: role })
        roleStepCount += 1
      } catch (error) {
        if (error.code !== 'DIRECT_CONTEXT_LENGTH_EXCEEDED' || !error.directReceipt?.responseRejected
            || direct.compaction?.strategy !== 'dsh-native' || overflowRetries >= 1) {
          throw error
        }
        record.overflowRecovery = { sequence: record.calls.length, retry: ++overflowRetries, reason: error.code }
        overflowError = error
        rejectedPayloadHash = digest(prepared)
        forceCompaction = true
        persist()
        continue
      }
      if (completed.finish === 'tool_calls') {
        const rejections = await context.continueRead(completed)
        persistCurrentContext()
        const fingerprint = rejections.length ? digest(rejections) : undefined
        const pausedHere = record.noProgress?.step === logicalStep && record.noProgress.generation === (record.contextGeneration ?? 0)
        if (fingerprint && fingerprint === lastToolRejection && !replayingDelivered && !pausedHere) {
          record.noProgress = { step: logicalStep, generation: record.contextGeneration ?? 0 }
          fail('WORKFLOW_NO_PROGRESS', {
            reason: 'The role retried the same rejected tool arguments without making progress.',
            role,
            rejections: rejections.map(({ tool, code }) => ({ tool, code })),
          })
        }
        lastToolRejection = pausedHere ? undefined : fingerprint
        const submitted = context.submitted()
        if (submitted !== undefined) {
          const receipt = record.calls.findLast(row =>
            (row.logicalStep ?? row.sequence) === logicalStep
            && (row.contextGeneration ?? 0) === (record.contextGeneration ?? 0))
          if (request.revalidateCompleted && receipt?.validationRejection) {
            const error = new Error(receipt.validationRejection.code)
            error.diagnostic = receipt.validationRejection
            context.reject(completed, error)
            continue
          }
          if (request.revalidateCompleted && validateResult) {
            try { await validateResult(submitted, { executedTools: executedRoleTools, availableTools: availableRoleExtensionTools }) } catch (error) {
              if (signal.aborted) throw error
              receipt.validationRejection = diagnostic(error, { stage: role })
              persist()
              context.reject(completed, error)
              continue
            }
          }
          delete record.error
          delete record.validationFeedback
          delete record.transportReceipt
          delete record.providerError
          record.response = completed
          record.submittedReport = submitted
          record.phase = 'COMPLETE'
          record.resultHash = digest(submitted)
          persist()
          return returned(submitted)
        }
        continue
      }
      lastToolRejection = undefined
      record.response = completed
      persist()
      if (completed.finish !== 'stop' || completed.message.tool_calls?.length) fail('REVISION_ROLE_TOOLS_FORBIDDEN')
      const recordedCall = record.calls.findLast(row =>
        (row.logicalStep ?? row.sequence) === logicalStep
        && (row.contextGeneration ?? 0) === (record.contextGeneration ?? 0))
      // Filesystem-dependent final checks are time-sensitive. During replay,
      // preserve an earlier rejection verbatim even if files have reverted;
      // otherwise an obsolete response could silently replace the later audit.
      if (request.revalidateCompleted && recordedCall?.validationRejection) {
        const error = new Error(recordedCall.validationRejection.code)
        error.diagnostic = recordedCall.validationRejection
        lastRejection = recordedCall.validationRejection
        context.reject(completed, error)
        continue
      }
      let value
      try {
        if (typeof request.onExecutedTools === 'function') await request.onExecutedTools(executedRoleTools)
        const parsed = parseModelJSON(completed.text, { envelope: true })
        record.syntaxRepairs = parsed.repairs
        value = validateOutput ? validateReview(role, parsed.value, JSON.parse(messages[1].content)) : parsed.value
        if (validateResult) value = await validateResult(value, { executedTools: executedRoleTools, availableTools: availableRoleExtensionTools })
        images?.checkCurrent({ action: 'COMPLETE' })
      } catch (error) {
        if (!validateOutput) throw error
        const feedback = diagnostic(error, { stage: role })
        error.diagnostic = feedback
        error.message = feedbackText(error)
        if (request.revalidateCompleted && recordedCall) recordedCall.validationRejection = feedback
        if (lastRejection && digest(lastRejection) === digest(feedback)) throw error
        lastRejection = feedback
        record.lastRejection = feedback
        context.reject(completed, error)
        persist()
        continue
      }
      // The individual send receipts retain earlier failures after manual recovery.
      delete record.error
      delete record.validationFeedback
      delete record.transportReceipt
      delete record.providerError
      record.phase = 'COMPLETE'
      record.resultHash = digest(value)
      persist()
      return returned(value)
    }
  } catch (error) {
    record.error = error.code ?? error.message
    record.validationFeedback = diagnostic(error, { stage: role })
    if (error.code === 'DIRECT_TOOL_ERROR_BLOCKED') record.toolErrorBlock = error.details
    record.phase = ['WORKFLOW_PAUSE_REQUESTED', 'WORKFLOW_GUIDANCE_REQUESTED', 'WORKFLOW_NO_PROGRESS', 'DIRECT_TOOL_ERROR_BLOCKED', 'COMPACTION_THINKING_ONLY_RETRY_EXHAUSTED'].includes(error.code)
      ? 'PAUSED'
      : record.calls.some(row => ['MODEL_PENDING', 'UNKNOWN_NO_REPLAY', 'RESPONSE_RECEIVED'].includes(row.phase))
        ? 'UNKNOWN_NO_REPLAY'
        : record.calls.at(-1)?.phase === 'REJECTED'
          ? 'REJECTED'
          : record.calls.some(row => row.phase === 'COMPLETE')
            ? 'INVALID_RESPONSE'
            : 'NOT_SENT'
    if (error.directReceipt) record.transportReceipt = error.directReceipt
    if (error.providerError) record.providerError = error.providerError
    if (context) record.context = context.snapshot()
    persist()
    streamOutput?.interrupt?.({ prefix: `role:${runId}` })
    throw error
  } finally {
    images?.close()
  }
}

export function revisionSnapshot(runner, hostAllowedTools = runner.config.allowedTools) {
  const state = runner.graph.read()
  if (!state) fail('CONTEXT_GRAPH_NOT_SUBMITTED')
  const contextGraph = contextDefinition(state)
  const task = id => state.graph.state.plan.nodes.find(node => node.id === id).key
  const graphView = view(state.graph)
  const sharedContexts = currentSharedContexts(state)
  // Large immutable node text precedes changing state on the wire. The complete
  // graph and state remain present; this changes order only, not authority.
  const snapshot = {
    contextGraph,
    contextHashes: Object.fromEntries(contextGraph.nodes.map(node => [node.key, digest(node)])),
    ...(sharedContexts.length ? { sharedContexts } : {}),
    taskGraph: planDefinition(state.graph.state.plan),
    revision: state.revision,
    checksum: state.checksum,
    linked: true,
    active: state.graph.state.active,
    hostAllowedTools: [...hostAllowedTools],
    taskStates: Object.fromEntries(state.graph.state.plan.nodes.filter(node => node.kind === 'leaf').map(node => [node.key, state.graph.state.leaves[node.id]])),
    execution: state.graph.state.leaves,
    reports: state.reports.map(report => ({ ...report, task: task(report.taskId) })),
    invalidatedReports: (state.invalidatedReports ?? []).map(task),
    ...(state.supervision ? {
      contextUse: describeContextBindings(state.contexts, state.graph.state.plan, state.graph.state.leaves, state),
      scheduling: {
        readyAfterReview: graphView.legalNext.map(row => task(row.id)),
        pendingButBlocked: graphView.pendingButBlocked.map(row => ({
          task: task(row.id),
          reason: row.reason,
          unmetPrerequisites: row.unmetPrerequisites.map(task),
        })),
        semantics: 'Computed before the temporary supervision gate. INCOMPLETE attempts cannot restart and do not satisfy prerequisite edges. Reports alone do not update bindings or dependencies.',
      },
      ...(state.supervision.signal ? { revisionSignal: state.supervision.signal } : {}),
      outcomes: state.supervision.outcomes.map(row => ({
        task: task(row.taskId),
        attemptId: row.attemptId,
        contextVersion: row.contextVersion,
        result: row.result,
        evidence: row.evidence,
        revision: row.revision,
      })),
      supervisionReview: {
        runtimeSemantics: semanticsFor(state.graph.state.plan),
        requiredBindings: 'Every leaf retains an explicit completion contract: report, or artifact with its path.',
        completionSemantics: 'Every accepted COMPLETE disposition commits an inheritable report, including completion.kind=artifact. Artifact completion adds a required verified file; it never replaces or suppresses the report. BLOCKED and FAILED dispositions do not create a success report. Do not reject inheritReports merely because its predecessor has artifact completion.',
        artifactVerification: 'The host reads current artifact bytes and verifies every submitted SHA-256 before local review and commit. Workers may cite hashes from authorized sources. Requiring a separate hash tool is unnecessary when the host proof already establishes the required byte equality.',
        effectiveness: 'Resolve the evidence-backed problem, preserve the fixed requirements and exclude invalid reports and context pollution.',
        minimality: 'For each change group check whether the same repair would work without it. Reject unnecessary changes and reuse unchanged valid context by hash.',
      },
    } : {}),
  }
  if (state.supervision && runner.config.supervisionContext === 'reports') {
    delete snapshot.execution
    delete snapshot.reports
    delete snapshot.outcomes
    snapshot.executionReports = executionReportHistory(state)
    snapshot.planningRecord = currentPlanningRecord(state) ?? { status: 'NOT_PROVIDED' }
    snapshot.supervisionReview.mode = REPORT_PROTOCOL
    snapshot.supervisionReview.artifactVerification = 'Acceptance host checks directory membership, hashes and selected test receipt quotes. Planning/revision uses reported results, not tool logs or assembly failures.'
  }
  return snapshot
}

/** The caller holds the workflow lease through the final compare-and-swap. */
export async function runJointRevision(runner, { expectedRevision, facts, verifyFacts, reason, feedback, sourceAgent, signal, blockage, roleRunIds }) {
  if (revisionRecoveryState(runner).some(row => !(blockage && runner.workflowControl?.recoverModel && Object.values(roleRunIds ?? {}).includes(row.runId)))) {
    fail('REVISION_UNKNOWN_ROLE_REQUIRES_RECONCILIATION')
  }
  const verifyBlockage = () => {
    if (!blockage) return
    const state = runner.graph.read()
    const record = readRoleRecord(runner, blockage.runId)
    if (!blockageSituation(state) || state.checksum !== blockage.baseChecksum || !record || record.phase !== 'COMPLETE'
        || record.role !== 'blockage' || record.requestHash !== blockage.requestHash || record.resultHash !== blockage.resultHash
        || JSON.parse(record.payload.messages[1].content).baseChecksum !== state.checksum
        || digest(roleRecordValue(record)) !== digest({ action: 'REPLAN', ...(blockage.reason === undefined ? {} : { reason: blockage.reason }) })) {
      fail('BLOCKAGE_REVISION_SIGNAL_INVALID')
    }
  }
  verifyBlockage()
  if (runner.config.supervision && runner.graph.read().supervision.phase !== 'REVISE' && !blockage) {
    fail('SUPERVISION_REVISION_SIGNAL_REQUIRED')
  }
  const allowedTools = unitBindingTools(runner)
  // A resumed blockage update keeps the original input identity. The host still
  // validates proposed bindings against its current capabilities.
  const priorUpdater = blockage && roleRunIds?.updater && readRoleRecord(runner, roleRunIds.updater)
  const graphState = runner.graph.read().graph.state
  let outlook
  const snapshotTools = priorUpdater
    ? JSON.parse(priorUpdater.payload.messages[1].content).snapshot.hostAllowedTools
    : allowedTools
  const agentlessTools = runner.config.direct?.agentlessTools ?? []
  const checkTools = proposal => {
    runner.graph.expandRevision(proposal)
    for (const [index, row] of proposal.contextGraph.bindings.entries()) {
      const unauthorized = row.tools.filter(name => !allowedTools.includes(name))
      if (unauthorized.length) {
        fail('CONTEXT_CANNOT_GRANT_TOOL_PERMISSION', {
          path: `/contextGraph/bindings/${index}/tools`,
          item: row.task,
          reason: 'A context binding can select only host-authorized tools.',
          unauthorized,
          allowed: allowedTools,
        })
      }
      if (!runner.config.direct?.runtime && row.tools.some(name => !agentlessTools.includes(name))) {
        fail('DIRECT_TOOL_REQUIRES_EXPLICIT_AGENTLESS_PERMISSION', {
          path: `/contextGraph/bindings/${index}/tools`,
          item: row.task,
          reason: 'This worker has no execution Agent; only explicitly agentless tools are permitted.',
          allowed: agentlessTools,
        })
      }
    }
  }
  const adapter = {
    snapshot: () => revisionSnapshot(runner, snapshotTools),
    authority: () => {
      const sid = resolveSessionId(sourceAgent)
      return sid ? livePermissionAuthority(runner.host.session.authority(sid)) : { hostConfig: digest(runner.config) }
    },
    verifyFacts,
    ...(runner.config.supervision ? {
      rejectProposal(error, calls) {
        const updater = calls.find(call => call.role === 'updater')
        const receipt = updater && readRoleRecord(runner, updater.runId)
        if (!receipt || !['COMPLETE', 'INVALID_RESPONSE'].includes(receipt.phase) || receipt.response?.finish !== 'stop') throw error
        // Environment and implementation failures are not defects a model can
        // repair by proposing another graph. Keep them visible to the host.
        if (!(error instanceof GraphError || error instanceof ZodError
            || (error.name === 'DynamicContextError' && typeof error.code === 'string')
            || ((error instanceof SyntaxError || error.diagnostic?.category === 'syntax') && receipt.phase === 'INVALID_RESPONSE'))) {
          throw error
        }
        return {
          status: 'REJECT',
          stage: 'PROGRAM',
          error: feedbackText(error, { stage: 'graph-program-check' }),
          diagnostic: diagnostic(error, { stage: 'graph-program-check' }),
          roles: calls,
        }
      },
    } : {}),
    prepare(proposal) {
      checkTools(proposal)
      if (!blockage) {
        const prepared = runner.graph.prepareRevision(proposal)
        checkRevisionProgress(outlook, 'REVISE', '/taskGraph', graphState, prepared.plan)
        return prepared
      }
      // A paused exception audit must receive the identical candidate IDs and
      // prepared hash. The existing revision path retains its original allocator.
      let ordinal = 0
      const seed = { base: blockage.baseChecksum, updater: roleRunIds.updater, proposal: digest(proposal) }
      const prepared = runner.graph.prepareRevision(proposal, {
        id: prefix => `${prefix}_${digest({ ...seed, prefix, ordinal: ++ordinal }).slice(0, 40)}`,
      })
      checkRevisionProgress(outlook, 'REVISE', '/taskGraph', graphState, prepared.plan)
      return prepared
    },
    describePrepared(prepared) {
      return describeContextBindings(prepared.contexts, prepared.plan, runner.graph.read().graph.state.leaves, runner.graph.read())
    },
    revalidate(prepared, proposal) {
      verifyBlockage()
      checkTools(proposal)
      if (runner.graph.read().checksum !== prepared.baseChecksum) fail('REVISION_STALE_BASE')
    },
    commit(prepared, review) {
      verifyBlockage()
      const result = runner.graph.commitRevision({
        expectedRevision,
        prepared,
        review: blockage ? { ...review, blockageSignal: blockage } : review,
      })
      runner.publish('revised')
      return result
    },
  }
  const resumableRoles = runner.workflowControl?.ackToolError?.revisionRoles
  const runs = {}
  let result
  try {
    result = await new RevisionCoordinator({
      adapter,
      policy: runner.config.revision.policy,
      runRole: request => {
        runs[request.role] = request.runId
        if (request.role === 'updater') {
          const saved = priorUpdater || readRoleRecord(runner, request.runId)
          if ((!blockage || blockage.reason !== undefined) && (!saved || JSON.parse(saved.payload.messages[1].content).revisionGuard)) {
            outlook = revisionOutlook(graphState)
            const [system, user] = request.messages
            const input = JSON.parse(user.content)
            const messages = [
              {
                ...system,
                content: system.content.replaceAll('NEEDS_USER', 'ESCALATE') + '\n' + REVISION_PROGRESS_RULE
                  + '\nREVISE 提交有依据的更改记录和候选蓝图，交由独立审计。NO_CHANGE 说明现有路径。ESCALATE 说明超出本层的约束，根层由程序交回阻塞处理者。',
              },
              {
                ...user,
                content: JSON.stringify({
                  ...input,
                  revisionGuard: { avoid: 'BLOCK', unchanged: outlook },
                  ...(blockage ? {
                    blockageSignal: {
                      runId: blockage.runId,
                      reason: blockage.reason,
                      code: runner.graph.read().supervision.rootReferral ? 'ROOT_UPDATE_ESCALATED' : 'NO_READY_LEAF',
                    },
                  } : {}),
                }),
              },
            ]
            return directRevisionRole(runner, {
              ...request,
              messages,
              sourceAgent,
              validateOutput: true,
              validateResult: value => {
                if (!['REVISE', 'NO_CHANGE', 'ESCALATE'].includes(value.disposition)) {
                  fail('BLUEPRINT_ACTION_REQUIRED', {
                    path: '/disposition',
                    reason: 'Submit a REVISE change record, NO_CHANGE, or ESCALATE with reasons.',
                  })
                }
                const submission = revisionProposalSchema.parse(value)
                if (submission.disposition === 'REVISE') {
                  const missing = !submission.taskGraph ? '/taskGraph'
                    : !submission.contextGraph ? '/contextGraph'
                    : !submission.evidenceIds.length ? '/evidenceIds'
                    : null
                  if (missing) {
                    fail('BLUEPRINT_CHANGE_RECORD_REQUIRED', {
                      path: missing,
                      reason: 'Submit the complete candidate graphs with the reason and cited evidence IDs in this same change record.',
                    })
                  }
                  if (input.snapshot.supervisionReview?.mode === 'report-scoped-v1') {
                    validationBoundary({ path: '/modificationReport' }, () => modificationReportSchema.parse(submission.modificationReport))
                  }
                }
                checkRevisionProgress(outlook, submission.disposition, '/disposition', graphState)
                return submission
              },
            })
          }
        }
        return directRevisionRole(runner, { ...request, sourceAgent, validateOutput: true })
      },
    }).run({
      expectedRevision,
      facts,
      reason,
      feedback,
      signal,
      roleRunIds: blockage
        ? roleRunIds
        : resumableRoles?.base === runner.graph.read().checksum ? resumableRoles.runs : undefined,
    })
  } catch (error) {
    if (!blockage && error.code === 'DIRECT_TOOL_ERROR_BLOCKED' && Object.values(runs).includes(error.details.runId)) {
      error.details = { ...error.details, revisionRoles: { base: runner.graph.read().checksum, runs } }
    }
    throw error
  }
  save(runner.host.storage.blobs, `revisions/decision-${randomUUID()}.json`, result)
  return result
}

/** Explicit revision entry for workflows using the earlier contract. */
export async function reviseWorkflow(runner, { expectedRevision, evidence, reason, sourceAgent, signal = new AbortController().signal } = {}) {
  if (runner.config.supervision) fail('SUPERVISION_REVISION_SIGNAL_REQUIRED')
  if (!runner.config.revision || runner.config.transport !== 'direct' || runner.closed || runner.busy) fail('REVISION_UNAVAILABLE_OR_BUSY')
  runner.busy = true
  const control = new AbortController()
  const abort = () => control.abort(signal.reason)
  signal.addEventListener('abort', abort, { once: true })
  if (signal.aborted) abort()
  let lease
  let drained
  runner.drained = new Promise(resolve => { drained = resolve })
  runner.current = { dispose: async () => control.abort(new Error('DYNAMIC_CONTEXT_RUNNER_CLOSED')) }
  try {
    lease = await runner.host.storage.acquireLease?.('workflow')
    const facts = readWorkspaceArtifactFacts(runner, evidence, control.signal)
    return await runJointRevision(runner, {
      expectedRevision,
      facts,
      reason,
      sourceAgent,
      signal: control.signal,
      verifyFacts: currentFacts => verifyWorkspaceArtifactFacts(runner, currentFacts, control.signal),
    })
  } finally {
    signal.removeEventListener('abort', abort)
    await lease?.release?.()
    runner.current = null
    runner.busy = false
    drained()
  }
}
