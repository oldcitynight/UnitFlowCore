// SPDX-License-Identifier: GPL-3.0-only
// O6a: Host-side deterministic execution report compiler.
// Eliminates executor / result_work / task_reporter formatting turns by letting
// workers submit a compact semantic claim while the host mechanically binds
// verified file SHA-256 artifacts, verbatim recorded test receipts, and
// report-scoped-v1 structure in <5ms with zero LLM round-trips.
// Decision roles (reviewer, unit_router, result_check) KEEP generate_report intact.

import { z } from 'zod'
import { located } from 'unitflow-core/validation'
import { dispositionSchema, executionReportSchema } from '../supervision-state.mjs'

export const SEMANTIC_CLAIM_TOOL = 'dynamic_context_submit_semantic_claim'

const nonempty = z.string().refine(v => v.trim().length > 0)
const validId = z.string().regex(/^[a-z][a-z0-9_-]{0,79}$/)

export const semanticClaimSchema = z.object({
  outcome: z.enum(['COMPLETE', 'PASS', 'BLOCKED', 'FAILED']),
  summary: nonempty,
  criteriaClaims: z.array(z.object({
    criterion: nonempty,
    result: nonempty.optional(),
    requirementId: validId.optional(),
    status: z.enum(['VERIFIED', 'LIMITED', 'NOT_VERIFIED', 'FAILED']).optional(),
    artifactPaths: z.array(nonempty).optional(),
    testCallIds: z.array(nonempty).optional(),
    limitation: nonempty.optional(),
  }).strip()).optional(),
  artifactPaths: z.array(nonempty).optional(),
  limitations: z.array(nonempty).optional(),
  failedCallId: nonempty.optional(),
  workNotes: z.array(nonempty).optional(),
}).strip()

function receiptText(content) {
  if (typeof content === 'string') return content
  if (Array.isArray(content)) {
    return content
      .map(block => (typeof block?.text === 'string' ? block.text : JSON.stringify(block)))
      .join('\n')
  }
  return JSON.stringify(content ?? '')
}

function sanitizeTestId(raw, fallbackIndex) {
  const cleaned = String(raw ?? '')
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '_')
    .replace(/^[^a-z]+/, '')
    .slice(0, 64)
  return cleaned || `test_${fallbackIndex + 1}`
}

/**
 * Pick an exact, guaranteed verbatim substring from recorded tool output.
 * Prefers compact summary lines (PASS/FAIL/OK/passed/failed) when present.
 */
export function selectVerbatimReceiptQuote(rawContent, maxLen = 220) {
  const text = receiptText(rawContent)
  if (!text) return ''
  const lines = text.split('\n').map(l => l.trim()).filter(Boolean)
  if (!lines.length) {
    const trimmed = text.slice(0, Math.min(text.length, maxLen))
    return trimmed
  }
  const preferred = [...lines].reverse().find(line =>
    /(?:\bpass(?:ed)?\b|\bfail(?:ed)?\b|\bok\b|\berror\b|tests?\s+\d+|\d+\s+passed)/i.test(line)
    && line.length >= 2,
  )
  const chosen = preferred ?? lines.at(-1) ?? lines[0]
  if (chosen.length <= maxLen && text.includes(chosen)) return chosen
  const sliced = chosen.slice(0, maxLen)
  if (sliced && text.includes(sliced)) return sliced
  const fallback = text.slice(0, Math.min(text.length, maxLen))
  return fallback
}

const NON_VERIFICATION_READ_TOOLS = new Set([
  'read',
  'grep',
  'glob',
  'list',
  'stat',
  'workspace_status',
  'workspace_diff',
  'dynamic_context_source_read',
  'dynamic_context_source_search',
  'dynamic_context_shared_read',
  'swe_workspace_read',
  'swe_workspace_diff',
  'swe_workspace_search',
  'swe_changed_files_digest',
  'host_read',
  'unitflow_read',
  'unitflow_grep',
  'unitflow_glob',
  'unitflow_workspace_status',
  'unitflow_workspace_diff',
  'unitflow_evidence_get',
])

const DEFAULT_VERIFICATION_WRAPPER_RE = /^(?:(?:[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|'[^']*'|[^\s]+)\s+)*)(?:(?:env(?:\s+-u\s+\S+)*|timeout(?:\s+-[a-zA-Z]+(?:\s+\S+)?)*\s+\S+|nice(?:\s+-n\s+\S+)?|uv\s+run|poetry\s+run|pipenv\s+run|npx|pnpm\s+exec|yarn\s+exec|bundle\s+exec|(?:[^\s/]+\/)*python3?(?:\.\d+)?\s+-m)\s+)*/i
const DEFAULT_VERIFICATION_HEAD_RE = /^(?:[^\s/]+\/)*(?:pytest|py\.test|unittest|go\s+(?:test|vet|build|run)|npm\s+(?:run\s+)?(?:test|build|lint|typecheck|check)|pnpm\s+(?:test|build|lint)|yarn\s+(?:test|build|lint)|node\s+--test|vitest|jest|mocha|cargo\s+(?:test|check|build)|python3?(?:\.\d+)?\s+-m\s+(?:pytest|unittest|compileall|py_compile)|tsc|mypy|flake8|ruff|eslint|tox|rspec|phpunit|ctest|mvn\s+test|gradle\s+test|make\s+(?:test|check))(?=$|[\s;&|<>)])/i
const DEFAULT_SPOOF_HEAD_RE = /^(?:echo|printf|cat|true|false|:|rem|comment)(?=$|[\s;&|<>)])/i

function splitVerificationShellSegments(rawCmd) {
  const src = String(rawCmd ?? '')
  const out = []
  let cur = ''
  let quote = null
  let escaped = false
  let op = 'START'
  const flush = nextOp => {
    const trimmed = cur.trim().replace(/^\(\s*/, '').replace(/\s*\)$/, '').trim()
    if (trimmed && !trimmed.startsWith('#')) {
      out.push({ op, text: trimmed })
      cur = ''
      op = nextOp
    } else {
      cur = ''
      // POSIX shell: newlines/comments after `&&` or `||` are line continuations and MUST NOT overwrite the pending boolean operator.
      if (nextOp !== '\n' || (op !== '&&' && op !== '||')) {
        op = nextOp
      }
    }
  }
  for (let i = 0; i < src.length; i++) {
    const ch = src[i]
    if (escaped) { cur += ch; escaped = false; continue }
    if (ch === '\\' && quote !== "'" && src[i + 1] === '\n') { i++; continue }
    if (ch === '\\' && quote !== "'") { cur += ch; escaped = true; continue }
    if (quote) {
      cur += ch
      if (ch === quote) quote = null
      continue
    }
    if (ch === "'" || ch === '"') { quote = ch; cur += ch; continue }
    if (ch === '&' && src[i + 1] === '&') { flush('&&'); i++; continue }
    if (ch === '|' && src[i + 1] === '|') { flush('||'); i++; continue }
    if (ch === ';' || ch === '\n') { flush(ch); continue }
    cur += ch
  }
  flush('END')
  return out
}

function hasRealVerificationCommand(cmd, { isPassing = false } = {}) {
  const trimmed = String(cmd ?? '').trim()
  if (!trimmed || trimmed.startsWith('#')) return false
  const segments = splitVerificationShellSegments(trimmed)
  let chainDead = false
  for (let i = 0; i < segments.length; i++) {
    const { op, text: seg } = segments[i]
    if (op === ';' || op === '\n' || op === '||') chainDead = false
    let isReal = false
    if (seg && !seg.startsWith('#') && !DEFAULT_SPOOF_HEAD_RE.test(seg)) {
      if (DEFAULT_VERIFICATION_HEAD_RE.test(seg)) {
        isReal = true
      } else {
        const unwrapped = seg.replace(DEFAULT_VERIFICATION_WRAPPER_RE, '').trim()
        if (unwrapped && !DEFAULT_SPOOF_HEAD_RE.test(unwrapped) && DEFAULT_VERIFICATION_HEAD_RE.test(unwrapped)) {
          isReal = true
        }
      }
    }
    if (isReal) {
      if (!isPassing) return true
      if (op === '||') continue
      if (op === '&&' && chainDead) continue
      if (i + 1 < segments.length && segments[i + 1].op === '||') continue
      return true
    }
    if (/^(?:false|exit\s+[1-9]\d*)(?=$|[\s;&|<>)])/i.test(seg)) chainDead = true
  }
  return false
}

function defaultIsVerificationToolCall(call) {
  if (!call || call.outcome === 'NOT_RUN') return false
  const name = String(call.name ?? '').toLowerCase()
  if (NON_VERIFICATION_READ_TOOLS.has(name)) return false
  if (name === 'swe_blackbox_probe' || name === 'unitflow_probe') return true
  if (call?.structuredVerification && typeof call.structuredVerification === 'object' && call.structuredVerification.verifiedByServer === true) {
    const kind = call.structuredVerification.kind
    if (kind === 'repo_native_test' || kind === 'repo_native_test_failed_or_empty') return true
    if (kind === 'non_test_shell_or_spoof') return false
  }
  const cmd = String(call.arguments?.command ?? '')
  if (/(?:bash|shell|exec|terminal|test|run|probe|verify|check)/.test(name)) {
    if (!cmd) return true
    return hasRealVerificationCommand(cmd, { isPassing: call.outcome !== 'FAILED' })
  }
  return false
}

/**
 * Deterministically compile a compact semantic claim + host execution facts
 * into a cryptographically bound, schema-valid `report-scoped-v1` disposition.
 */
export function compileHostExecutionReport({
  claim,
  facts = { tools: [] },
  workspace = null,
  evidencePort = null,
  workspaceSnapshot = null,
  acceptancePlan = null,
  provenanceSummary = null,
  ruleVersion = null,
  completionPath = null,
  isVerificationCall = null,
  signal = undefined,
} = {}) {
  const started = Date.now()
  const rawClaim = semanticClaimSchema.parse(claim)
  let normalizedOutcome = rawClaim.outcome
  if (ruleVersion) {
    if (normalizedOutcome === 'COMPLETE') normalizedOutcome = 'PASS'
    else if (normalizedOutcome === 'BLOCKED') normalizedOutcome = 'FAILED'
  } else if (normalizedOutcome === 'PASS') {
    normalizedOutcome = 'COMPLETE'
  }
  const parsedClaim = {
    ...rawClaim,
    outcome: normalizedOutcome,
    criteriaClaims: rawClaim.criteriaClaims ?? [],
    limitations: rawClaim.limitations ?? [],
    workNotes: rawClaim.workNotes ?? [],
  }

  if (workspaceSnapshot && workspaceSnapshot.provenanceValid === false) {
    throw located('PROVENANCE_FAILED', {
      path: '/executionReport',
      reason: 'Workspace snapshot provenance failed; host report compiler refuses to forge artifact digests.',
      errorCode: workspaceSnapshot.errorCode ?? 'PROVENANCE_FAILED',
    })
  }

  // 1. Resolve & cryptographically bind artifacts (zero model-copied hashes)
  const artifactMap = new Map()
  const addArtifact = (refPath, knownSha256 = null) => {
    const cleanRef = String(refPath ?? '').trim()
    if (!cleanRef) return
    const key = workspace?.resolvePublicPath ? workspace.resolvePublicPath(cleanRef) : cleanRef
    if (artifactMap.has(key)) return
    let sha = typeof knownSha256 === 'string' && /^[a-f0-9]{64}$/.test(knownSha256) ? knownSha256 : null
    if (!sha && evidencePort && typeof evidencePort.current === 'function') {
      try {
        const current = evidencePort.current('workspace', { kind: 'artifact', ref: cleanRef }, signal)
        if (typeof current?.sha256 === 'string' && /^[a-f0-9]{64}$/.test(current.sha256)) sha = current.sha256
      } catch {}
    }
    if (!sha && workspace && typeof workspace.statFile === 'function') {
      try {
        const stat = workspace.statFile(cleanRef)
        if (typeof stat?.sha256 === 'string' && /^[a-f0-9]{64}$/.test(stat.sha256)) sha = stat.sha256
      } catch {}
    }
    if (!sha && evidencePort && typeof evidencePort.digest === 'function') {
      const digested = evidencePort.digest('workspace', cleanRef, signal)
      sha = digested?.sha256 ?? null
    }
    if (!sha && workspace && typeof workspace.sha256 === 'function') {
      sha = workspace.sha256(cleanRef)
    }
    if (sha && evidencePort && typeof evidencePort.verify === 'function') {
      const verified = evidencePort.verify('workspace', { kind: 'artifact', ref: cleanRef, sha256: sha }, signal)
      sha = verified?.sha256 ?? sha
    }
    if (!sha || !/^[a-f0-9]{64}$/.test(sha)) {
      throw located('PROVENANCE_FAILED', {
        path: '/artifacts',
        item: cleanRef,
        reason: `Unable to compute host-verified SHA-256 for artifact "${cleanRef}".`,
      })
    }
    artifactMap.set(key, { kind: 'artifact', ref: cleanRef, sha256: sha })
  }

  for (const file of workspaceSnapshot?.changedFiles ?? []) {
    if (file.status === 'D') continue
    if (file.provenanceValid === false) {
      throw located('PROVENANCE_FAILED', {
        path: '/artifacts',
        item: file.path,
        reason: `Unreadable or unverified file "${file.path}" (${file.errorCode ?? 'PROVENANCE_FAILED'}).`,
      })
    }
    if (file.sha256) addArtifact(file.path, file.sha256)
  }
  for (const p of parsedClaim.artifactPaths ?? []) addArtifact(p)
  for (const row of parsedClaim.criteriaClaims) {
    for (const p of row.artifactPaths ?? []) addArtifact(p)
  }
  if (completionPath && ['PASS', 'COMPLETE'].includes(parsedClaim.outcome)) {
    try { addArtifact(completionPath) } catch {}
  }
  const artifacts = [...artifactMap.values()]
  const artifactRefList = artifacts.map(a => a.ref)
  const normalizeArtifactRef = ref => {
    const cleanRef = String(ref ?? '').trim()
    if (!cleanRef) return null
    try {
      const key = workspace?.resolvePublicPath ? workspace.resolvePublicPath(cleanRef) : cleanRef
      return artifactMap.get(key)?.ref ?? (artifactRefList.includes(cleanRef) ? cleanRef : null)
    } catch {
      return artifactRefList.includes(cleanRef) ? cleanRef : null
    }
  }

  // 2. Mechanically bind real executed tool receipts into executionReport.tests
  // Avoid ambiguous callIds across preceding segments by excluding duplicated callIds when unbound.
  const executedTools = (facts?.tools ?? []).filter(t => t && t.outcome !== 'NOT_RUN')
  const callIdCounts = new Map()
  for (const t of executedTools) callIdCounts.set(t.callId, (callIdCounts.get(t.callId) ?? 0) + 1)
  const uniqueExecutedTools = executedTools.filter(t => callIdCounts.get(t.callId) === 1)
  const toolByCallId = new Map(uniqueExecutedTools.map(t => [t.callId, t]))
  const isVerification = typeof isVerificationCall === 'function'
    ? call => Boolean(isVerificationCall(call))
    : defaultIsVerificationToolCall
  const isReadOnlyInspection = call => NON_VERIFICATION_READ_TOOLS.has(String(call?.name ?? '').toLowerCase())
  const selectedCallIds = new Set()
  for (const row of parsedClaim.criteriaClaims) {
    for (const cid of row.testCallIds ?? []) {
      const candidateCall = toolByCallId.get(cid)
      // F4 fix: pure file-read receipts NEVER qualify as executable behavioral verification receipts!
      if (candidateCall && !isReadOnlyInspection(candidateCall)) selectedCallIds.add(cid)
    }
  }
  if (parsedClaim.failedCallId && toolByCallId.has(parsedClaim.failedCallId)) {
    selectedCallIds.add(parsedClaim.failedCallId)
  }
  for (const call of uniqueExecutedTools) {
    if (isVerification(call) && !isReadOnlyInspection(call)) selectedCallIds.add(call.callId)
  }
  // Never auto-promote a pure read-only inspection receipt into a passing test fallback
  // when no verification tool ran; only fall back to non-read-only failed receipts on FAILED outcome
  // or non-read-only work receipts if needed.
  if (!selectedCallIds.size && parsedClaim.outcome === 'FAILED') {
    const failedFallback = [...uniqueExecutedTools]
      .reverse()
      .find(c => c.outcome === 'FAILED' && selectVerbatimReceiptQuote(c.content).length > 0)
    if (failedFallback) selectedCallIds.add(failedFallback.callId)
  }

  const tests = []
  const callIdToTestId = new Map()
  const verificationTestIdSet = new Set()
  const usedTestIds = new Set()
  let idx = 0
  for (const callId of selectedCallIds) {
    const call = toolByCallId.get(callId)
    if (!call) continue
    const quote = selectVerbatimReceiptQuote(call.content)
    if (!quote) continue
    let testId = sanitizeTestId(`check_${call.name}_${idx + 1}`, idx)
    while (usedTestIds.has(testId)) testId = sanitizeTestId(`${testId}_${++idx}`, idx)
    usedTestIds.add(testId)
    const cmdLabel = call.arguments?.command ? String(call.arguments.command).slice(0, 120) : call.name
    const forceFailStatus = parsedClaim.outcome === 'FAILED' && (call.outcome === 'FAILED' || call.callId === parsedClaim.failedCallId)
    const status = (call.outcome === 'FAILED' || forceFailStatus) ? 'FAIL' : 'PASS'
    tests.push({
      id: testId,
      criterion: `Executed ${cmdLabel}`,
      status,
      expected: status === 'PASS' ? 'Command exits cleanly without assertion errors' : 'Failure receipt recorded accurately',
      observed: quote,
      callId: call.callId,
      quote,
    })
    callIdToTestId.set(call.callId, testId)
    if (status === 'PASS' && !isReadOnlyInspection(call) && isVerification(call)) {
      verificationTestIdSet.add(testId)
    }
    idx++
  }

  // For binary ruleVersion=1 FAILED outcome without a FAILED tool receipt, ensure at least one FAIL test entry
  let validFailedCallId = undefined
  if (parsedClaim.outcome === 'FAILED') {
    const cited = parsedClaim.failedCallId ? toolByCallId.get(parsedClaim.failedCallId) : null
    if (cited?.outcome === 'FAILED') {
      validFailedCallId = cited.callId
    } else if (!tests.some(t => t.status === 'FAIL')) {
      const anyFailed = uniqueExecutedTools.find(t => t.outcome === 'FAILED')
      if (anyFailed) {
        validFailedCallId = anyFailed.callId
      } else if (tests.length > 0) {
        tests[tests.length - 1] = { ...tests[tests.length - 1], status: 'FAIL' }
      }
    }
  }

  const allTestIds = tests.map(t => t.id)
  const passingTestIds = tests.filter(t => t.status === 'PASS').map(t => t.id)
  const passingTestIdSet = new Set(passingTestIds)

  // 3. Build results array bound strictly to declared artifacts & testIds
  const resolvedClaimResult = row => row.result ?? row.limitation ?? `${row.status ?? 'CLAIMED'}: ${row.criterion}`
  const results = parsedClaim.criteriaClaims.length
    ? parsedClaim.criteriaClaims.map(row => {
        const boundArtifacts = row.artifactPaths?.length
          ? [...new Set(row.artifactPaths.map(normalizeArtifactRef).filter(Boolean))]
          : artifactRefList
        const boundTestIds = (row.testCallIds?.length
          ? row.testCallIds.map(cid => callIdToTestId.get(cid)).filter(Boolean)
          : (passingTestIds.length ? passingTestIds : allTestIds))
        return {
          criterion: row.criterion,
          result: resolvedClaimResult(row),
          artifactRefs: boundArtifacts,
          testIds: boundTestIds,
        }
      })
    : [{
        criterion: 'Primary unit deliverable',
        result: parsedClaim.summary,
        artifactRefs: artifactRefList,
        testIds: passingTestIds.length ? passingTestIds : allTestIds,
      }]

  // 4. Build limitations + optional acceptance verification coverage (strictly PASS testIds for VERIFIED!)
  const limitations = [...parsedClaim.limitations]
  for (const row of parsedClaim.criteriaClaims) {
    if (row.limitation && !limitations.includes(row.limitation)) limitations.push(row.limitation)
  }
  if (provenanceSummary?.syntheticOnly) {
    const note = 'Only synthetic probe or executor self-test evidence was observed; unmodified repository seam verification remains limited.'
    if (!limitations.includes(note)) limitations.push(note)
  }

  let verification
  if (Array.isArray(acceptancePlan?.requirements) && acceptancePlan.requirements.length > 0) {
    const claimsByReq = new Map(
      parsedClaim.criteriaClaims.filter(r => r.requirementId).map(r => [r.requirementId, r]),
    )
    const multiRequirement = acceptancePlan.requirements.length > 1
    const singleUntaggedClaim = acceptancePlan.requirements.length === 1
      && parsedClaim.criteriaClaims.length === 1
      && !parsedClaim.criteriaClaims[0].requirementId
      ? parsedClaim.criteriaClaims[0]
      : null
    verification = acceptancePlan.requirements.map(req => {
      const matched = claimsByReq.get(req.id) ?? singleUntaggedClaim
      // D19 + F4 anti-overclaim invariant: NEVER auto-promote an unclaimed requirement to VERIFIED
      // by inheriting unrelated passing test receipts from other requirements.
      if (!matched) {
        return {
          requirementId: req.id,
          status: 'NOT_VERIFIED',
          method: 'ANALYSIS',
          target: req.statement ?? req.description ?? req.id,
          environment: provenanceSummary?.environment ?? 'host-verified execution workspace',
          testIds: [],
          limits: ['Requirement was not explicitly claimed or bound to requirement-specific passing evidence.'],
          conclusion: 'Unclaimed requirement; not directly verified by requirement-specific passing execution receipts.',
        }
      }
      // F4 fix: in multi-requirement plans, prevent a single passing test from cross-generalizing over unbound Req-IDs!
      const requestedTestIds = matched.testCallIds?.length
        ? matched.testCallIds.map(cid => callIdToTestId.get(cid)).filter(Boolean)
        : (multiRequirement || matched.status === 'NOT_VERIFIED' || matched.status === 'FAILED'
            ? []
            : passingTestIds.filter(tid => verificationTestIdSet.has(tid)))
      const passingBoundIds = requestedTestIds.filter(tid => passingTestIdSet.has(tid))
      const genuineVerificationIds = passingBoundIds.filter(tid => verificationTestIdSet.has(tid))
      const boundTestIds = passingBoundIds.length ? passingBoundIds : requestedTestIds
      let status = matched.status ?? (genuineVerificationIds.length ? 'VERIFIED' : (passingBoundIds.length ? 'LIMITED' : 'NOT_VERIFIED'))
      if (status === 'FAILED') status = 'NOT_VERIFIED'
      // Downgrade seam verification when no genuine passing behavioral verification receipt exists or provenance is synthetic-only
      if (status === 'VERIFIED' && genuineVerificationIds.length === 0) {
        status = passingBoundIds.length > 0 ? 'LIMITED' : 'NOT_VERIFIED'
      } else if (status === 'VERIFIED' && provenanceSummary?.syntheticOnly) {
        status = 'LIMITED'
      }
      const method = provenanceSummary?.syntheticOnly
        ? 'SIMULATED'
        : genuineVerificationIds.length > 0
          ? 'REAL_INTERFACE'
          : 'ANALYSIS'
      const limits = status === 'VERIFIED'
        ? []
        : [matched.limitation ?? (passingBoundIds.length > 0 && genuineVerificationIds.length === 0
            ? 'Only read-only inspection receipts were cited; behavioral verification receipt required for VERIFIED.'
            : 'Direct unmodified repository verification receipt unavailable.')]
      return {
        requirementId: req.id,
        status,
        method,
        target: matched.criterion ?? req.statement ?? req.description ?? req.id,
        environment: provenanceSummary?.environment ?? 'host-verified execution workspace',
        testIds: status === 'VERIFIED' ? passingBoundIds : boundTestIds,
        limits,
        conclusion: resolvedClaimResult(matched),
      }
    })
  }

  let delivery
  if (acceptancePlan?.deliveryRequired === true && artifacts.length > 0) {
    delivery = {
      items: artifacts.map((art, i) => ({
        id: sanitizeTestId(`deliverable_${i + 1}`, i),
        path: art.ref,
        kind: 'file',
        sha256: art.sha256,
        entrypoints: [],
        requiredFiles: [],
        externalRequirements: [],
        userSteps: [`Use delivered repository file ${art.ref}.`],
        testIds: passingTestIds,
      })),
    }
  }

  // 5. Build workHistory mechanically from executed tools + semantic workNotes
  const workHistory = [
    ...parsedClaim.workNotes,
    ...executedTools.slice(0, 12).map(t => `${t.name} (${t.callId}): ${t.outcome}`),
  ]
  if (!workHistory.length) workHistory.push(parsedClaim.summary)

  const executionReport = executionReportSchema.parse({
    workHistory,
    results,
    directories: [],
    tests,
    limitations,
    ...(verification ? { verification } : {}),
    ...(delivery ? { delivery } : {}),
  })

  const rawDisposition = {
    outcome: parsedClaim.outcome,
    summary: parsedClaim.summary,
    artifacts,
    ...(validFailedCallId ? { failedCallId: validFailedCallId } : {}),
    executionReport,
  }
  const disposition = dispositionSchema.parse(rawDisposition)

  return {
    disposition,
    compiledMeta: {
      compiledByHost: true,
      durationMs: Date.now() - started,
      artifactCount: artifacts.length,
      testCount: tests.length,
      autoBoundQuotes: tests.length,
      verifiedRequirements: verification ? verification.filter(v => v.status === 'VERIFIED').length : 0,
    },
  }
}

export function semanticClaimToolSchema() {
  return {
    name: SEMANTIC_CLAIM_TOOL,
    description: 'Submit a compact semantic completion claim so the host mechanically compiles and signs the full report-scoped-v1 executionReport (SHA-256 artifacts + verbatim recorded tool quotes) with zero formatting retries. Every acceptance requirement you verified MUST have its own criteriaClaims entry with requirementId and testCallIds (unclaimed requirements are recorded as NOT_VERIFIED). Example: {"outcome":"PASS","summary":"Implemented X and verified Y","criteriaClaims":[{"requirementId":"req_1","criterion":"Behavior X","result":"Observed passing output","status":"VERIFIED","testCallIds":["call_1"]}]}. Must be called alone.',
    parameters: z.toJSONSchema(semanticClaimSchema, { target: 'draft-7' }),
  }
}
