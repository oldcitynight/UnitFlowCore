// SPDX-License-Identifier: GPL-3.0-only
// Comprehensive verification suite for UnitFlow v3 (O1-O7, all 6 Red-Team Landmine guards,
// and ALL 21/21 cross-operator interaction invariants O1xO2 .. O6xO7).

import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import {
  createReferenceHost,
  UnitFlowEngine,
  UnitFlowOrchestrator,
  createControlToolSpecs,
  DirectJournal,
  runDurableLoop,
  capValidationFeedbackEnvelope,
  isPureReadTool,
  dynamicPrecomputeThreshold,
  PrecomputeSummaryCache,
  computeSplitBoundPressure,
  SEMANTIC_CLAIM_TOOL,
  compileHostExecutionReport,
  EVIDENCE_PROVENANCE,
  EvidenceLattice,
  buildPreAuditTaintPartition,
  scanMissingExternalDepSignals,
  TERMINAL_STATES,
  evaluateSixStateTerminalGate,
  CandidateSnapshotStore,
  shouldUseWarmPrefixRework,
  FalsificationLedger,
  createThreeLayerContract,
  validateNonWeakeningRebaseline,
  ContractRebaselineHub,
  evaluateFastSingleLeafEntry,
  AdaptiveFissionController,
  TaskBudgetEscalationGuard,
  promptSuppliesExactExternalSpecs,
  STRICT_V3_ROLE_INFORMATION,
  validateCoreConfig,
  evaluateHardAuditGate,
} from '../index.mjs'
import { projectInput, restricted } from '../engine/workflow/visibility.mjs'
import { RequestContract, executionInstructions, taskPrompt, wireTools } from '../engine/execution/request-policy.mjs'
import { compactNativeHistory, rolePressureTokens } from '../engine/execution/native-compaction.mjs'
import { executionReportDraft, isToolReportTrace } from '../engine/evidence/execution-report-tools.mjs'
import { VALIDATION_FEEDBACK_PROTOCOL } from '../engine/execution/checkpoints.mjs'
import { digest } from '../graph/core.mjs'

const sha256 = text => createHash('sha256').update(text).digest('hex')
const utf8Bytes = text => Buffer.byteLength(String(text ?? ''), 'utf8')

function makeMockDriver() {
  let currentDigest = sha256('baseline-w0')
  let snapSeq = 0
  const saved = new Map()
  return {
    getDigest: () => currentDigest,
    mutate(label) { currentDigest = sha256(label) },
    captureBaseline(meta = {}) {
      const snap = { id: 'snap_baseline_0', ok: true, provenanceValid: true, integrityDigest: currentDigest, meta }
      saved.set(snap.id, snap)
      return snap
    },
    captureCandidate(meta = {}) {
      const snap = { id: `snap_${++snapSeq}`, ok: true, provenanceValid: true, integrityDigest: currentDigest, meta }
      saved.set(snap.id, snap)
      return snap
    },
    async restoreCandidate(snap) {
      if (!snap?.provenanceValid || !saved.has(snap.id)) {
        return { ok: false, provenanceValid: false, errorCode: 'PROVENANCE_FAILED' }
      }
      currentDigest = snap.integrityDigest
      return { ok: true, provenanceValid: true, snapshotId: snap.id, integrityDigest: currentDigest }
    },
    async restoreBaseline() {
      const base = saved.get('snap_baseline_0')
      if (!base) return { ok: false, provenanceValid: false, errorCode: 'PROVENANCE_FAILED' }
      currentDigest = base.integrityDigest
      return { ok: true, provenanceValid: true, snapshotId: base.id, integrityDigest: currentDigest }
    },
    revalidateCandidate(snap) {
      const ok = Boolean(snap?.provenanceValid && currentDigest === snap.integrityDigest)
      return { ok, provenanceValid: ok, ...(ok ? {} : { errorCode: 'PROVENANCE_FAILED' }) }
    },
  }
}

function makeSimpleAssembly({ tools = ['read_a', 'read_b', 'write_x'], reportProtocol = 'report-scoped-v1' } = {}) {
  return {
    task: { id: 'task_v3', attemptId: 'att_1', key: 'root', label: 'V3 Task', instruction: 'Run v3 check' },
    contextVersion: sha256('ctx-v3'),
    contexts: [],
    inheritedReports: [],
    tools,
    reportProtocol,
    completion: { kind: 'report' },
  }
}

// ============================================================================
// PART 1: Core Operators & All 6 Red-Team Landmine Guards
// ============================================================================

test('Landmine #1 & O6a: compileHostExecutionReport builds valid report-scoped-v1 in <20ms and works end-to-end in runDurableLoop', async () => {
  const fileContent = 'export const answer = 42\n'
  const fileSha = sha256(fileContent)
  const facts = {
    tools: [
      { callId: 'c_test_1', name: 'bash', arguments: { command: 'node --test test/app.test.mjs' }, content: 'ok 1 - app\n# pass 1\n# fail 0', outcome: 'RETURNED' },
    ],
  }
  const { disposition, compiledMeta } = compileHostExecutionReport({
    claim: {
      outcome: 'COMPLETE',
      summary: 'Implemented answer export and verified with repo test suite.',
      criteriaClaims: [{
        criterion: 'Export answer constant',
        result: 'Exported answer = 42 and passed repo test.',
        requirementId: 'req_answer',
        status: 'VERIFIED',
        artifactPaths: ['src/app.mjs'],
        testCallIds: ['c_test_1'],
      }],
    },
    facts,
    workspaceSnapshot: {
      provenanceValid: true,
      changedFiles: [{ path: 'src/app.mjs', status: 'M', sha256: fileSha, bytes: fileContent.length }],
    },
    acceptancePlan: { requirements: [{ id: 'req_answer', description: 'Export answer = 42' }] },
  })
  assert.equal(compiledMeta.compiledByHost, true)
  assert.equal(disposition.artifacts.length, 1)
  assert.equal(disposition.artifacts[0].sha256, fileSha)
  assert.equal(disposition.executionReport.tests.length, 1)
  assert.equal(disposition.executionReport.tests[0].callId, 'c_test_1')
  assert.ok(facts.tools[0].content.includes(disposition.executionReport.tests[0].quote))
  assert.equal(disposition.executionReport.verification[0].status, 'VERIFIED')

  // Fail closed when workspaceSnapshot provenance is invalid
  assert.throws(() => compileHostExecutionReport({
    claim: { outcome: 'COMPLETE', summary: 'Should fail closed' },
    facts,
    workspaceSnapshot: { provenanceValid: false, errorCode: 'PROVENANCE_FAILED', changedFiles: [] },
  }), err => err.code === 'PROVENANCE_FAILED')

  // End-to-end durable loop with SEMANTIC_CLAIM_TOOL
  let turn = 0
  const ref = createReferenceHost({ workspaceFiles: { 'src/app.mjs': fileContent } })
  const completeFn = async () => {
    turn++
    if (turn === 1) {
      return {
        finish: 'tool_calls',
        responseId: 'resp_1',
        message: {
          role: 'assistant',
          content: null,
          tool_calls: [{ id: 'tc_bash_1', type: 'function', function: { name: 'bash', arguments: JSON.stringify({ command: 'npm test' }) } }],
        },
        usage: { prompt_tokens: 200, completion_tokens: 40 },
      }
    }
    return {
      finish: 'tool_calls',
      responseId: 'resp_2',
      message: {
        role: 'assistant',
        content: null,
        tool_calls: [{
          id: 'tc_claim_1',
          type: 'function',
          function: {
            name: SEMANTIC_CLAIM_TOOL,
            arguments: JSON.stringify({
              outcome: 'COMPLETE',
              summary: 'Done via O6a host compiler',
              criteriaClaims: [{ criterion: 'Tests pass', result: 'npm test passed', artifactPaths: ['src/app.mjs'], testCallIds: ['tc_bash_1'] }],
            }),
          },
        }],
      },
      usage: { prompt_tokens: 300, completion_tokens: 50 },
    }
  }
  const hostWithSnap = {
    ...ref.host,
    llm: { ...ref.host.llm, complete: completeFn },
    workspace: {
      ...ref.host.workspace,
      auditDiffSnapshot: () => ({
        provenanceValid: true,
        changedFiles: [{ path: 'src/app.mjs', status: 'M', sha256: fileSha, bytes: fileContent.length }],
      }),
    },
  }
  const assembly = makeSimpleAssembly({ tools: ['bash', SEMANTIC_CLAIM_TOOL] })
  const trace = { sessionId: 'sess_o6a', assembly, requests: [], events: [], status: 'STARTED' }
  const runnerStub = { host: hostWithSnap, config: { v3Dynamics: { autoCompileReport: true } }, graph: { read: () => null } }
  const reportDraft = executionReportDraft(runnerStub, trace, new AbortController().signal, () => {}, [], { enableSemanticClaim: true })
  const claimDef = reportDraft.definitions.find(d => d.name === SEMANTIC_CLAIM_TOOL)
  assert.ok(claimDef, 'SEMANTIC_CLAIM_TOOL must be attached when enabled')

  const bashDef = {
    name: 'bash',
    description: 'run shell',
    parameters: { type: 'object', properties: { command: { type: 'string' } }, required: ['command'] },
    effects: ['work'],
    async execute() { return { content: 'All 4 tests passed (PASS)', isError: false } },
  }
  const config = {
    provider: 'ref',
    model: 'luna',
    systemPrompt: 'sys',
    maxOutputTokens: 2048,
    maxRequestsPerTask: 6,
    direct: { durable: true, agentlessTools: ['bash', SEMANTIC_CLAIM_TOOL] },
    v3Dynamics: { autoCompileReport: true },
  }
  const schemas = [
    { name: 'bash', description: bashDef.description, parameters: bashDef.parameters },
    { name: claimDef.name, description: claimDef.description, parameters: claimDef.parameters },
  ]
  const defs = new Map([['bash', bashDef], [claimDef.name, claimDef]])
  const seed = { role: 'user', content: taskPrompt(assembly) }
  const contract = new RequestContract({ config, assembly, seed, schemas, definitions: defs })
  const journal = new DirectJournal(ref.host.storage.blobs, 'run_o6a', {
    taskId: assembly.task.id, attemptId: assembly.task.attemptId, contextVersion: assembly.contextVersion,
    owner: 'owner', graphRevision: 1, sessionId: trace.sessionId,
  })
  const reportText = await runDurableLoop({
    host: hostWithSnap, config, contract, trace, control: new AbortController(), journal, reportDraft,
  })
  const parsed = JSON.parse(reportText)
  assert.equal(parsed.outcome, 'COMPLETE')
  assert.equal(parsed.artifacts[0].sha256, fileSha)
  assert.equal(isToolReportTrace(trace, reportText), true, 'isToolReportTrace must validate O6a SEMANTIC_CLAIM_TOOL receipt')
})

test('Landmine #2: visibility.mjs strict-v3 strips reasoning while preserving workspaceAuditSnapshot, reviewCycle, bindings.tools, and v3 fields', () => {
  const kinds = restricted(null, 'result_check', { visibilityProfile: 'strict-v3' })
  assert.ok(Array.isArray(kinds))
  assert.equal(kinds.includes('reasoning'), false, 'strict-v3 must strip reasoning from result_check')
  assert.equal(STRICT_V3_ROLE_INFORMATION.reviewer.includes('tool'), true, 'reviewer must see bindings[].tools')
  assert.equal(STRICT_V3_ROLE_INFORMATION.reviewer.includes('reasoning'), false, 'reviewer must not see reasoning')
  assert.equal(STRICT_V3_ROLE_INFORMATION.task_reporter.includes('reasoning'), false, 'task_reporter must not see reasoning')

  const sampleInput = {
    protocol: 'unitflow',
    workspaceAuditSnapshot: { changedFileCount: 2, provenanceValid: true },
    auditTaintPartition: { addedTestLineShare: 0.2 },
    reviewCycle: { priorWorkReturns: 1, maxWorkReturns: 3 },
    falsifiedHypotheses: [{ id: 'h1' }],
    terminalGate: { terminalState: 'LIMITED' },
    reasoning: 'SHOULD_BE_STRIPPED',
    thinking: 'ALSO_STRIPPED',
  }
  const projected = projectInput(sampleInput, kinds)
  assert.deepEqual(projected.workspaceAuditSnapshot, sampleInput.workspaceAuditSnapshot)
  assert.deepEqual(projected.auditTaintPartition, sampleInput.auditTaintPartition)
  assert.deepEqual(projected.reviewCycle, sampleInput.reviewCycle)
  assert.deepEqual(projected.falsifiedHypotheses, sampleInput.falsifiedHypotheses)
  assert.deepEqual(projected.terminalGate, sampleInput.terminalGate)
  assert.equal(projected.reasoning, undefined)
  assert.equal(projected.thinking, undefined)
})

test('Landmine #3 & O5: shouldUseWarmPrefixRework blocks R27-B overhang loss and allows short localized warm rework', () => {
  // R27-B empirical mean (93,241 prompt tokens) MUST choose COLD_WITH_LEDGER
  const r27Mean = shouldUseWarmPrefixRework({
    priorWorkReturns: 0,
    executorPromptTokens: 93241,
    issueCount: 1,
    affectedFiles: 1,
  })
  assert.equal(r27Mean.useWarmPrefix, false)
  assert.equal(r27Mean.mode, 'COLD_WITH_LEDGER')
  assert.ok(r27Mean.estimatedNetSavingsUsd < 0, 'Overhang net savings at 93k tokens must be negative')

  // Short localized first-return rework below 45k tokens -> WARM_PREFIX
  const shortLocal = shouldUseWarmPrefixRework({
    priorWorkReturns: 0,
    executorPromptTokens: 28000,
    issueCount: 2,
    affectedFiles: 2,
  })
  assert.equal(shortLocal.useWarmPrefix, true)
  assert.equal(shortLocal.mode, 'WARM_PREFIX')

  // Second rework return or wide blast radius -> COLD_WITH_LEDGER
  assert.equal(shouldUseWarmPrefixRework({ priorWorkReturns: 1, executorPromptTokens: 20000, issueCount: 1, affectedFiles: 1 }).useWarmPrefix, false)
  assert.equal(shouldUseWarmPrefixRework({ priorWorkReturns: 0, executorPromptTokens: 20000, issueCount: 3, affectedFiles: 1 }).useWarmPrefix, false)
  assert.equal(shouldUseWarmPrefixRework({ priorWorkReturns: 0, executorPromptTokens: 20000, issueCount: 1, affectedFiles: 3 }).useWarmPrefix, false)
})

test('Landmine #4 & O6c: partial LIMITED delivers cleanly while ALL_LIMITED / synthetic-only blocks to UNRESOLVED', () => {
  // Partial LIMITED (>=1 untainted VERIFIED + 1 LIMITED, 0 defects) -> LIMITED (canDeliver: true)
  const partial = evaluateSixStateTerminalGate({
    provenanceValid: true,
    verificationRows: [
      { requirementId: 'r1', status: 'VERIFIED', provenanceTier: 'REPO_NATIVE_TEST' },
      { requirementId: 'r2', status: 'LIMITED', provenanceTier: 'SYNTHETIC_PROBE' },
    ],
  })
  assert.equal(partial.terminalState, TERMINAL_STATES.LIMITED)
  assert.equal(partial.canDeliver, true)
  assert.equal(partial.allLimitedBlocked, false)

  // ALL_LIMITED (0 untainted VERIFIED) -> UNRESOLVED (canDeliver: false)
  const allLimited = evaluateSixStateTerminalGate({
    provenanceValid: true,
    verificationRows: [
      { requirementId: 'r1', status: 'LIMITED', provenanceTier: 'SYNTHETIC_PROBE' },
      { requirementId: 'r2', status: 'VERIFIED', provenanceTier: 'SYNTHETIC_PROBE' }, // downgraded!
    ],
  })
  assert.equal(allLimited.terminalState, TERMINAL_STATES.UNRESOLVED)
  assert.equal(allLimited.canDeliver, false)
  assert.equal(allLimited.allLimitedBlocked, true)
})

test('Landmine #5 & O7: four-gate escalation skips prompt-supplied specs (035/145/207) and triggers on blind missing deps (067/224)', () => {
  const guard = new TaskBudgetEscalationGuard({ taskBudgetUsd: 2.0, finalRevalidationReserveUsd: 0.1 })

  // 145-style: prompt explicitly names new version field -> Gate 2 blocks escalation
  const prompt145 = 'The sandbox is offline. Use goval-dictionary exact pseudo-version; the new version adds the `Advisory.AffectedRepository` field.'
  assert.equal(promptSuppliesExactExternalSpecs(prompt145), true)
  const res145 = guard.evaluateFourGateEscalation({
    missingDepDetected: true,
    promptText: prompt145,
    priorBaseCompilePassed: false,
    expectedEscalationCostUsd: 0.65,
  })
  assert.equal(res145.shouldEscalate, false)
  assert.equal(res145.blockedGate, 'GATE_2_PROMPT_SUPPLIES_SPECS')

  // 224-style: offline netlink v1.6.0 without inline field/signature dump, Luna failed compile -> ALL 4 gates pass
  const prompt224 = 'Implement auditd netlink connector against github.com/mdlayher/netlink v1.6.0. Source is unavailable in sandbox; do not submit shims.'
  const res224 = guard.evaluateFourGateEscalation({
    missingDepDetected: true,
    promptText: prompt224,
    priorBaseCompilePassed: false,
    expectedEscalationCostUsd: 0.65,
  })
  assert.equal(res224.shouldEscalate, true)
  assert.deepEqual(res224.escalatedRoles, ['preplanning', 'reviewer', 'unit_router', 'result_check'])
  assert.equal(res224.propagateToSplitChildren, false)
})

test('O4: aggregate UTF-8 feedback cap bounds multibyte CJK + multi-call rejections, and split-bound gauge avoids false compaction failure', async () => {
  // 1. Multibyte UTF-8 + 20 tool calls strictly <= 8192 UTF-8 bytes
  const bigResponse = {
    role: 'assistant',
    content: '猫猫测试多字节中文内容'.repeat(300),
    reasoning_content: '思考过程'.repeat(600),
    tool_calls: Array.from({ length: 20 }, (_, i) => ({
      id: `call_${i}`,
      type: 'function',
      function: { name: 'edit', arguments: JSON.stringify({ text: '中文参数'.repeat(400) }) },
    })),
  }
  const rawSha = digest(bigResponse)
  const rejectedRaw = {
    protocol: VALIDATION_FEEDBACK_PROTOCOL,
    taskId: 't1',
    attemptId: 'a1',
    contextVersion: sha256('cv'),
    bindingSha256: sha256('b'),
    requestOrdinal: 1,
    diagnostic: { code: 'DIRECT_TOOL_ARGUMENT_SCHEMA_MISMATCH', issues: [{ path: '/tool_calls/0', reason: 'bad' }] },
    execution: 'NOT_EXECUTED',
    instruction: 'Fix rejected call.',
    responseSha256: rawSha,
    originalResponse: bigResponse,
  }
  const capped = capValidationFeedbackEnvelope(rejectedRaw, bigResponse, rawSha, 4096)
  assert.ok(utf8Bytes(JSON.stringify(capped)) <= 4096, `Expected <=4096 UTF-8 bytes, got ${utf8Bytes(JSON.stringify(capped))}`)
  assert.equal(capped.rawResponseSha256, rawSha)
  assert.equal(capped.responseSha256, digest(capped.originalResponse))

  // 2. Dynamic precompute threshold
  assert.equal(dynamicPrecomputeThreshold(100000, 12000, 0.85), 85000)
  assert.equal(dynamicPrecomputeThreshold(100000, 92000, 0.85), 92000)

  // 3. Split-bound compaction gauge: after index-2 anchor break with genuine 4x shrinkage,
  //    raw UTF-8 byte fallback (~4x heuristic) must NOT cause false DIRECT_NATIVE_COMPACTION_PRESSURE_UNRESOLVED
  const ref = createReferenceHost()
  const assembly = makeSimpleAssembly({ tools: ['read_file'] })
  const schemas = [{ name: 'read_file', description: 'Read file', parameters: { type: 'object', properties: {} } }]
  const config = {
    provider: 'ref',
    model: 'luna',
    systemPrompt: 'System prompt.',
    maxOutputTokens: 4096,
    direct: { durable: true, compaction: { strategy: 'dsh-native', contextWindow: 131072 } },
  }
  const contract = new RequestContract({
    config,
    assembly,
    seed: { role: 'user', content: taskPrompt(assembly) },
    schemas,
    definitions: new Map([['read_file', { name: 'read_file' }]]),
  })
  const journal = new DirectJournal(ref.host.storage.blobs, 'run_split_bound', {
    taskId: assembly.task.id, attemptId: assembly.task.attemptId, contextVersion: assembly.contextVersion,
    owner: 'o', graphRevision: 1, sessionId: 's',
  })
  // Build a realistic 18-turn history where each tool result is <=7500 chars (below pruneNativeTools's
  // 8192-char single-result prune threshold) so llm-summary MUST run and replace index 2!
  // After index-2 replacement, retaining the last ~25 KB tail has ~7k heuristic tokens (~28k raw bytes),
  // whereas an oversized raw-byte fallback on dense JSON would blow up if unsplit!
  const mediumChunk = '{"status":"ok","items":[1,2,3,4,5,6,7,8,9,10],"trace":"line"}\n'.repeat(115) // ~7015 chars
  const history = [
    { role: 'system', content: config.systemPrompt },
    { role: 'user', content: taskPrompt(assembly) },
  ]
  for (let i = 1; i <= 18; i++) {
    history.push(
      { role: 'assistant', content: null, tool_calls: [{ id: `c${i}`, type: 'function', function: { name: 'read_file', arguments: '{}' } }] },
      { role: 'tool', tool_call_id: `c${i}`, content: `Turn ${i}:\n${mediumChunk}` },
    )
  }
  const priorAnchorReq = {
    purpose: 'task',
    status: 'COMPLETE',
    bodySha256: sha256('req1'),
    normalizedHistory: { length: history.length, sha256: digest(history), toolsSha256: digest(wireTools(schemas)) },
    usage: { prompt_tokens: 112000, completion_tokens: 200 },
    savedPayload: true,
  }
  const compactResult = await compactNativeHistory({
    history,
    contract,
    journal,
    count: 0,
    requests: [priorAnchorReq],
    measureTokens: async (payload, pressure) => rolePressureTokens(payload, null, pressure?.anchoredUpperTokens),
    summarize: async () => ({ finish: 'stop', text: 'Compact summary of c1 and c2: verified key structure.', responseId: 'sum_1', message: { role: 'assistant', content: 'Compact summary of c1 and c2: verified key structure.' } }),
  })
  assert.ok(compactResult.actions.some(a => a.kind === 'llm-summary'))
  assert.ok(compactResult.measurement.contractionEstimateTokens < compactResult.spec.thresholdTokens)

  // Verify split-bound helper preserves safetyUpperTokens >= contractionEstimateTokens
  const split = computeSplitBoundPressure({ tokens: 40000, heuristicTokens: 10000, anchorApplied: false }, { priorAnchorRatio: 1.2, summarized: true })
  assert.equal(split.safetyUpperTokens, 40000)
  assert.equal(split.contractionEstimateTokens, 12000)
})

test('O5: runDurableLoop executes contiguous pure-read tools in parallel with write barrier and preserves deterministic call order', async () => {
  let turn = 0
  const ref = createReferenceHost()
  const parHost = {
    ...ref.host,
    llm: {
      ...ref.host.llm,
      complete: async () => {
        turn++
        if (turn === 1) {
          return {
            finish: 'tool_calls',
            responseId: 'r1',
            message: {
              role: 'assistant',
              content: null,
              tool_calls: [
                { id: 'c1', type: 'function', function: { name: 'read_a', arguments: '{"p":"1"}' } },
                { id: 'c2', type: 'function', function: { name: 'read_b', arguments: '{"p":"2"}' } },
                { id: 'c3', type: 'function', function: { name: 'write_x', arguments: '{"p":"3"}' } },
              ],
            },
            usage: { prompt_tokens: 100, completion_tokens: 30 },
          }
        }
        return { finish: 'stop', responseId: 'r2', text: 'done', message: { role: 'assistant', content: 'done' }, usage: { prompt_tokens: 150, completion_tokens: 10 } }
      },
    },
  }
  const assembly = makeSimpleAssembly({ tools: ['read_a', 'read_b', 'write_x'] })
  const trace = { sessionId: 'sess_par', assembly, requests: [], events: [], status: 'STARTED' }

  const timeline = []
  let activeReads = 0
  let maxConcurrentReads = 0
  let writeOverlappedRead = false

  const makeReadDef = (name, delayMs) => ({
    name,
    description: `read ${name}`,
    parameters: { type: 'object', properties: { p: { type: 'string' } }, required: ['p'] },
    effects: ['read'],
    async execute(args) {
      activeReads++
      maxConcurrentReads = Math.max(maxConcurrentReads, activeReads)
      timeline.push(`start:${name}`)
      await new Promise(r => setTimeout(r, delayMs))
      timeline.push(`end:${name}`)
      activeReads--
      return { content: `read:${name}:${args.p}`, isError: false }
    },
  })
  const writeDef = {
    name: 'write_x',
    description: 'mutate',
    parameters: { type: 'object', properties: { p: { type: 'string' } }, required: ['p'] },
    effects: ['work'],
    async execute(args) {
      if (activeReads > 0) writeOverlappedRead = true
      timeline.push('exec:write_x')
      return { content: `wrote:${args.p}`, isError: false }
    },
  }

  assert.equal(isPureReadTool(makeReadDef('r', 1)), true)
  assert.equal(isPureReadTool(writeDef), false)
  assert.equal(isPureReadTool({ name: 'untagged' }), false)

  const readADef = makeReadDef('read_a', 60)
  const readBDef = makeReadDef('read_b', 20)
  const defs = new Map([['read_a', readADef], ['read_b', readBDef], ['write_x', writeDef]])
  const schemas = [...defs.values()].map(d => ({ name: d.name, description: d.description, parameters: d.parameters }))
  const config = {
    provider: 'ref', model: 'luna', systemPrompt: 'sys', maxOutputTokens: 1024, maxRequestsPerTask: 4,
    direct: { durable: true, agentlessTools: ['read_a', 'read_b', 'write_x'] },
    v3Dynamics: { parallelReadTools: true },
  }
  const contract = new RequestContract({
    config,
    assembly,
    seed: { role: 'user', content: taskPrompt(assembly) },
    schemas,
    definitions: defs,
  })
  const journal = new DirectJournal(ref.host.storage.blobs, 'run_par', {
    taskId: assembly.task.id, attemptId: assembly.task.attemptId, contextVersion: assembly.contextVersion,
    owner: 'o', graphRevision: 1, sessionId: trace.sessionId,
  })
  const out = await runDurableLoop({ host: parHost, config, contract, trace, control: new AbortController(), journal })
  assert.equal(out, 'done')
  assert.equal(maxConcurrentReads, 2, 'read_a and read_b must overlap concurrently')
  assert.equal(writeOverlappedRead, false, 'write_x must NEVER overlap active reads')
  // Even though read_b finished in 20ms < read_a 60ms, trace tool/result order MUST remain deterministic [c1, c2, c3]!
  const resultOrder = trace.events.filter(e => e.type === 'tool/result').map(e => e.data.callId)
  assert.deepEqual(resultOrder, ['c1', 'c2', 'c3'])
})

test('O3: fastSingleLeafEntry & validateCoreConfig accept opt-in v3Dynamics without changing legacy defaults', () => {
  const fast = evaluateFastSingleLeafEntry({ enabled: true, estimatedFileSpread: 4 })
  assert.equal(fast.fastEntry, true)
  assert.equal(fast.route, 'EXECUTE_SINGLE_LEAF')
  assert.equal(evaluateFastSingleLeafEntry({ enabled: true, hasConflictingClauses: true }).fastEntry, false)
  assert.equal(evaluateFastSingleLeafEntry({ enabled: false }).fastEntry, false)

  const parsed = validateCoreConfig({
    transport: 'direct',
    direct: { durable: false, agentlessTools: [] },
    v3Dynamics: { visibilityProfile: 'strict-v3', autoCompileReport: true, parallelReadTools: true, taskBudgetUsd: 1.5 },
  })
  assert.equal(parsed.v3Dynamics.visibilityProfile, 'strict-v3')
})

// ============================================================================
// PART 2: ALL 21/21 Cross-Operator Interaction Invariants (O1xO2 .. O6xO7)
// ============================================================================

test('21/21 Cross-Operator Interaction Matrix (O1xO2 through O6xO7)', async () => {
  const driver = makeMockDriver()
  const baseContract = createThreeLayerContract({
    contractRev: 1,
    accRev: 1,
    immutableRequirements: [
      { reqId: 'req_linux', text: 'Parse Linux mounts', mandatory: true },
      { reqId: 'req_aix', text: 'Parse AIX mounts', mandatory: true },
    ],
    revisableHypotheses: [{ id: 'h_fmt', statement: 'AIX has node column', status: 'OPEN' }],
    acceptanceMapping: [
      { reqId: 'req_linux', checkSpec: 'pytest linux', predicateStrength: 'STRICT', disposition: 'PENDING' },
      { reqId: 'req_aix', checkSpec: 'pytest aix', predicateStrength: 'STRICT', disposition: 'PENDING' },
    ],
  })

  const lattice = new EvidenceLattice()
  const fission = new AdaptiveFissionController({ contractRev: 1, accRev: 1, maxWorkflowSplits: 1, lambdaUsdPerPass: 1.0 })
  const cache = new PrecomputeSummaryCache()
  const ledger = new FalsificationLedger({ snapshotGeneration: 1, contractRev: 1, accRev: 1, envDigest: 'env_v1' })
  const store = new CandidateSnapshotStore({ contractRev: 1, accRev: 1 })
  const budget = new TaskBudgetEscalationGuard({ taskBudgetUsd: 1.0, finalRevalidationReserveUsd: 0.1 })
  const hub = new ContractRebaselineHub(baseContract, {
    evidenceLattice: lattice,
    fissionController: fission,
    precomputeCache: cache,
    falsificationLedger: ledger,
    candidateStore: store,
  })

  store.captureBaseline(driver)
  assert.equal(store.bestCandidate, null, 'O6b invariant: S_best starts as null, NEVER w_0')

  // --- Pair 1: O1 x O6 (tainted self-test / synthetic-only cannot enter S_best; untainted repo test enters S_best) ---
  driver.mutate('patch-v1-good')
  const snapV1 = driver.captureCandidate({ label: 'v1' })
  const taintedReject = store.recordCandidate({
    snapshot: snapV1,
    provenanceTier: 'EXECUTOR_SELF_TEST',
    taintedSelfTestsPassed: 99,
    verifiedUntaintedCount: 0,
    untaintedRepoTestsPassed: 0,
  })
  assert.equal(taintedReject.admitted, false, 'O1xO6: executor self-test alone must NOT enter S_best')

  const untaintedAdmit = store.recordCandidate({
    snapshot: snapV1,
    provenanceTier: 'REPO_NATIVE_TEST',
    verifiedUntaintedCount: 1,
    limitedCount: 1,
    untaintedRepoTestsPassed: 10,
  })
  assert.equal(untaintedAdmit.admitted, true, 'O1xO6: untainted repo-native test enters S_best')

  // --- Pair 2: O1 x O4 (compaction/synthetic evidence cannot forge untainted lattice VERIFIED) ---
  lattice.add({
    reqId: 'req_linux', contractRev: 1, accRev: 1, snapDigest: snapV1.integrityDigest, envDigest: 'env_v1',
    provenance: EVIDENCE_PROVENANCE.SYNTHETIC_PROBE, result: 'PASS',
  })
  assert.equal(lattice.canPromoteToVerified('req_linux', { contractRev: 1, accRev: 1, snapDigest: snapV1.integrityDigest, envDigest: 'env_v1' }), false, 'O1xO4: synthetic/summary proof cannot promote to VERIFIED')
  lattice.add({
    reqId: 'req_linux', contractRev: 1, accRev: 1, snapDigest: snapV1.integrityDigest, envDigest: 'env_v1',
    provenance: EVIDENCE_PROVENANCE.REPO_NATIVE_TEST, result: 'PASS',
  })
  assert.equal(lattice.canPromoteToVerified('req_linux', { contractRev: 1, accRev: 1, snapDigest: snapV1.integrityDigest, envDigest: 'env_v1' }), true)

  // --- Pair 3: O1 x O5 (pre-audit partition distinguishes existing repo suite exemption vs tainted self-test) ---
  const taintPart = buildPreAuditTaintPartition({
    changedFiles: ['lib/mounts.py', 'tests/test_new_mounts.py'],
    tools: [
      { callId: 't_exist', name: 'bash', arguments: { command: 'pytest tests/test_existing_mounts.py' }, outcome: 'RETURNED', content: '10 passed' },
      { callId: 't_self', name: 'bash', arguments: { command: 'pytest tests/test_new_mounts.py' }, outcome: 'RETURNED', content: '5 passed' },
    ],
  })
  assert.equal(taintPart.existingSuiteExemption.passedCount, 1, 'O1xO5: unmodified existing suite is exempt from taint')
  assert.equal(taintPart.taintedSelfTestRuns.length, 1, 'O1xO5: executor-authored test run is flagged tainted')

  // --- Pair 4: O1 x O7 (O1 missing-dep scanner feeds O7 Gate 1) ---
  const depScan = scanMissingExternalDepSignals([
    { callId: 'go_1', name: 'bash', arguments: { command: 'go test ./...' }, outcome: 'FAILED', content: 'cannot find package "github.com/mdlayher/netlink"' },
  ])
  assert.equal(depScan.detected, true, 'O1xO7: missing external dep signal detected')
  assert.equal(budget.evaluateFourGateEscalation({ missingDepDetected: depScan.detected, promptText: 'Implement netlink', priorBaseCompilePassed: false, expectedEscalationCostUsd: 0.4 }).shouldEscalate, true)

  // --- Pairs 5, 6, 7, 8, 9: O1xO2, O2xO4, O2xO5, O2xO6, O2xO7 ---
  fission.recordObservation({ iteration: 1, requirementResults: { req_linux: 'PASS', req_aix: 'FAIL' }, subsystemByReq: { req_linux: 'linux', req_aix: 'aix' } })
  fission.recordObservation({ iteration: 2, requirementResults: { req_linux: 'FAIL', req_aix: 'PASS' }, subsystemByReq: { req_linux: 'linux', req_aix: 'aix' } })
  const decision = fission.evaluateFissionDecision({ expectedPassGain: 0.5, expectedSplitMergeCostUsd: 0.2, remainingBudgetUsd: budget.remainingWorkBudgetUsd() })
  assert.equal(decision.shouldSplit, true)

  const splitStart = fission.beginSplit({
    splitId: 'split_1',
    candidateStore: store,
    snapshotDriver: driver,
    rootCallerBindings: ['ModuleManager.get_manager'],
    childSpecs: [{ childId: 'linux' }, { childId: 'aix' }],
  })
  assert.equal(splitStart.started, true)
  // O1 x O2: children inherit root caller bindings
  assert.deepEqual(splitStart.split.children[0].inheritedRootCallerBindings, ['ModuleManager.get_manager'])
  // O2 x O7: escalation NEVER auto-propagates to children
  assert.equal(splitStart.split.children[0].inheritEscalatedModel, false)
  assert.equal(budget.evaluateFourGateEscalation({ missingDepDetected: true, isSplitChild: true }).shouldEscalate, false, 'O2xO7: child split blocked from auto-escalation')
  // O2 x O4: maxWorkflowSplits (1) blocks second split
  assert.equal(fission.evaluateFissionDecision({ expectedPassGain: 0.9, expectedSplitMergeCostUsd: 0.1 }).shouldSplit, false, 'O2xO4: maxWorkflowSplits enforces bound')
  // O2 x O5: disjoint child unitScopes isolate sibling falsifications while inheriting root
  ledger.record({ unitScope: 'root', hypothesisId: 'h_root', statement: 'Root fact', counterexample: 'c0' })
  ledger.record({ unitScope: 'split_1:linux', hypothesisId: 'h_linux', statement: 'Linux fact', counterexample: 'c1' })
  ledger.record({ unitScope: 'split_1:aix', hypothesisId: 'h_aix', statement: 'AIX fact', counterexample: 'c2' })
  assert.deepEqual(ledger.activeEntries('split_1:linux').map(e => e.hypothesisId).sort(), ['h_linux', 'h_root'], 'O2xO5: sibling scope isolated')
  // O2 x O6: simulate broken merge -> atomic rollback restores pre-split S_best digest
  driver.mutate('broken-child-merge')
  assert.notEqual(driver.getDigest(), snapV1.integrityDigest)
  const rolled = await fission.abortMergeAndRollback({ splitId: 'split_1', candidateStore: store, snapshotDriver: driver })
  assert.equal(rolled.rolledBack, true, 'O2xO6: merge failure atomically rolls back to pre-split S_best')
  assert.equal(driver.getDigest(), snapV1.integrityDigest)

  // --- Pair 10: O4 x O5 (FalsificationLedger hard <= 2048 UTF-8 byte prompt cap) ---
  for (let i = 0; i < 40; i++) {
    ledger.record({ unitScope: 'root', hypothesisId: `h_flood_${i}`, statement: `中文假说 ${i} ` + 'x'.repeat(160), counterexample: '反例'.repeat(60) })
  }
  const projectedLedger = ledger.projectForPrompt({ unitScope: 'root', maxUtf8Bytes: 2048 })
  assert.equal(projectedLedger.withinCap, true, 'O4xO5: ledger prompt projection must obey <=2048 UTF-8 bytes')
  assert.ok(projectedLedger.utf8Bytes <= 2048)
  assert.ok(projectedLedger.envelope.omittedArchivedCount > 0)

  // --- Pair 11: O5 x O6 (snapshotGeneration advance retracts stale hypotheses after restore) ---
  const retractedOnSnap = ledger.advanceSnapshotGeneration(2)
  assert.ok(retractedOnSnap > 0, 'O5xO6: advancing snapshotGeneration retracts stale hypotheses')
  assert.equal(ledger.activeEntries('root').length, 0)

  // Re-populate one fresh entry at generation 2 and one precompute cache entry at contractRev 1
  ledger.record({ unitScope: 'root', hypothesisId: 'h_gen2', statement: 'Active at rev 1', counterexample: 'e2', snapshotGeneration: 2 })
  const cacheTuple = { model: 'luna', tokenizer: 'tok-v1', toolSchemaHash: 'sh1', contractRev: 1, prefixHash: 'ph1', snapDigest: snapV1.integrityDigest }
  cache.set(cacheTuple, { finish: 'stop', text: 'cached summary rev1' })
  assert.ok(cache.get(cacheTuple))

  // --- Pairs 12, 13, 14, 15, 16, 17: O2xO3, O1xO3, O3xO4, O3xO5, O3xO6, O3xO7 ---
  // O2 x O3: rebaseline barrier blocks fission
  fission.setRebaselineBarrier(true)
  assert.equal(fission.evaluateFissionDecision({ expectedPassGain: 1, expectedSplitMergeCostUsd: 0 }).reason, 'O3_REBASELINE_BARRIER_ACTIVE')

  // O3 x O7: model-independent non-weakening rejects silent reqId drop even from escalated model 'sol'
  const badWeakening = createThreeLayerContract({
    contractRev: 2, accRev: 1,
    immutableRequirements: [{ reqId: 'req_linux', text: 'Parse Linux mounts', mandatory: true }], // dropped req_aix!
    acceptanceMapping: [{ reqId: 'req_linux', checkSpec: 'pytest linux', predicateStrength: 'STRICT', disposition: 'PENDING' }],
  })
  const badRes = hub.applyRebaseline(badWeakening, { modelId: 'sol-max' })
  assert.equal(badRes.committed, false, 'O3xO7: non-weakening gate rejects silent requirement drop regardless of model')
  assert.ok(badRes.check.violations.some(v => v.code === 'REBASELINE_REQUIREMENT_DROPPED'))

  // Valid non-weakening rebaseline advances contractRev 1 -> 2 and transitively invalidates O1, O2, O4, O5, O6!
  const goodRebaseline = createThreeLayerContract({
    contractRev: 2, accRev: 2,
    immutableRequirements: baseContract.immutableRequirements,
    revisableHypotheses: [{ id: 'h_fmt', statement: 'AIX node column confirmed optional', status: 'CONFIRMED' }],
    acceptanceMapping: [
      { reqId: 'req_linux', checkSpec: 'pytest linux', predicateStrength: 'STRICT', disposition: 'SATISFIED' },
      { reqId: 'req_aix', checkSpec: 'static parse check', predicateStrength: 'RELAXED', disposition: 'NARROWED_WITH_JUSTIFICATION', justification: 'AIX binary unavailable in Linux sandbox', requiresExplicitLimitation: true },
    ],
  })
  const goodRes = hub.applyRebaseline(goodRebaseline, { modelId: 'luna-max' })
  assert.equal(goodRes.committed, true)
  assert.equal(goodRes.check.requiresLimitationDelivery, true)
  assert.ok(goodRes.invalidations.evidenceLatticeCleared > 0, 'O1xO3: EvidenceLattice invalidated')
  assert.equal(goodRes.invalidations.fissionBarrierNotified, true, 'O2xO3: Fission controller barrier cleared & ledger reset')
  assert.equal(fission.ledger.length, 0)
  assert.equal(goodRes.invalidations.precomputeCacheCleared, 1, 'O3xO4: PrecomputeSummaryCache invalidated')
  assert.equal(cache.get(cacheTuple), null)
  assert.equal(goodRes.invalidations.falsificationLedgerRetracted, 1, 'O3xO5: FalsificationLedger retracted')
  assert.equal(goodRes.invalidations.candidateStoreInvalidated.invalidated, true, 'O3xO6: CandidateSnapshotStore invalidated')
  assert.equal(store.bestCandidate, null, 'O3xO6: S_best reset to null on rebaseline')

  // --- Pair 18: O4 x O7 (model switch atomically invalidates PrecomputeSummaryCache) ---
  const rev2Tuple = { ...cacheTuple, contractRev: 2 }
  cache.set(rev2Tuple, { finish: 'stop', text: 'cached summary rev2 luna' })
  assert.ok(cache.get(rev2Tuple))
  const switched = budget.applyModelSwitch({
    roleModels: { executor: 'luna', task_reporter: 'luna' },
    escalatedRoles: ['executor', 'result_check', 'task_reporter'], // task_reporter must be ignored (non-epistemic!)
    escalatedModel: 'sol',
    escalatedTokenizer: 'tok-sol',
    precomputeCache: cache,
  })
  assert.deepEqual(switched.switchedRoles, ['executor', 'result_check'], 'O7: only epistemic roles switch')
  assert.equal(switched.roleModels.task_reporter, 'luna')
  assert.equal(switched.cacheCleared, 1, 'O4xO7: model switch invalidates O4 precompute cache')
  assert.equal(cache.get(rev2Tuple), null)

  // --- Pair 19: O5 x O7 (environment digest change retracts stale falsifications) ---
  ledger.record({ unitScope: 'root', hypothesisId: 'h_env', statement: 'Dep unavailable in env_v1', counterexample: 'err', snapshotGeneration: 2, contractRev: 2, accRev: 2, envDigest: 'env_v1' })
  assert.equal(ledger.advanceEnvironment('env_v2_escalated'), 1, 'O5xO7: env advance retracts stale falsification')

  // --- Pair 20: O4 x O6 (O6a compiles cleanly without formatting rounds; O6b restores independent of compaction) ---
  const compiled = compileHostExecutionReport({
    claim: { outcome: 'COMPLETE', summary: 'Post-compaction O6a report' },
    facts: { tools: [{ callId: 'c_post', name: 'bash', arguments: { command: 'pytest' }, content: '2 passed', outcome: 'RETURNED' }] },
  })
  assert.equal(compiled.compiledMeta.compiledByHost, true, 'O4xO6: host compiler needs zero LLM formatting turns')

  // --- Pair 21: O6 x O7 (finalRevalidationReserveUsd protected & PROVENANCE_FAILED > BUDGET_EXHAUSTED) ---
  const r1 = budget.reserve({ callId: 'work_1', maxCostUsd: 0.85, purpose: 'work' })
  assert.equal(r1.admitted, true)
  budget.settle('work_1', 0.85)
  // Next normal work call of 0.10 MUST fail (0.85 + 0.10 = 0.95 > 1.00 - 0.10 reserve!)
  const r2 = budget.reserve({ callId: 'work_2', maxCostUsd: 0.10, purpose: 'work' })
  assert.equal(r2.admitted, false)
  assert.equal(r2.errorCode, 'BUDGET_EXHAUSTED')
  // Yet final_revalidation draws from protected reserve and SUCCEEDS!
  const rReval = budget.reserve({ callId: 'reval_1', maxCostUsd: 0.08, purpose: 'final_revalidation' })
  assert.equal(rReval.admitted, true, 'O6xO7: finalRevalidationReserveUsd protects O6b/c revalidation from starvation')

  // Record a rev-2 S_best, verify BUDGET_EXHAUSTED restores S_best cleanly, AND PROVENANCE_FAILED strictly dominates BUDGET_EXHAUSTED!
  driver.mutate('patch-v2-good')
  const snapV2 = driver.captureCandidate({ label: 'v2' })
  store.recordCandidate({ snapshot: snapV2, contractRev: 2, accRev: 2, provenanceTier: 'REPO_NATIVE_TEST', verifiedUntaintedCount: 1, limitedCount: 1, untaintedRepoTestsPassed: 5 })
  driver.mutate('dirty-unverified-tail')

  const budgetDelivery = await store.finalizeDelivery({ driver, provenanceValid: true, budgetExhausted: true })
  assert.equal(budgetDelivery.terminalState, TERMINAL_STATES.BUDGET_EXHAUSTED)
  assert.equal(budgetDelivery.canDeliver, true)
  assert.equal(driver.getDigest(), snapV2.integrityDigest, 'O6xO7: S_best restored under budget exhaustion')

  const provOverridesBudget = await store.finalizeDelivery({ driver, provenanceValid: false, budgetExhausted: true })
  assert.equal(provOverridesBudget.terminalState, TERMINAL_STATES.PROVENANCE_FAILED, 'O6xO7: PROVENANCE_FAILED strictly dominates BUDGET_EXHAUSTED')
  assert.equal(provOverridesBudget.canDeliver, false)
  assert.equal(provOverridesBudget.deliveredCandidate, null)
})

test('Full-Lifecycle UnitFlowEngine v3 E2E: preplanning -> reviewer (strict-v3 sees tools!) -> unit_router -> executor (parallel reads + O6a SEMANTIC_CLAIM_TOOL) -> result_check (O1 auditTaintPartition) -> task_reporter -> COMPLETE', async () => {
  const appSource = 'export const compute = x => x * 2\n'
  const appSha = sha256(appSource)
  const sessionId = 'sess_v3_full_e2e'
  const observedRoles = []
  let executorTurn = 0
  let sawAuditTaintPartition = false
  let reviewerSawBindingTools = false
  let parallelOverlap = 0
  let activeReads = 0

  const ref = createReferenceHost({
    sessionId,
    capabilities: { nativePreplanner: false, userQuestions: true },
    workspaceFiles: { 'src/app.mjs': appSource },
    sessionUserMessages: [
      { id: 'u_v3', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Verify compute(x) returns x * 2.' }] },
    ],
    nativeTools: [
      {
        name: 'host_read',
        description: 'Read a file',
        effects: ['read'],
        parameters: { type: 'object', properties: { path: { type: 'string' } }, required: ['path'] },
      },
      {
        name: 'host_test',
        description: 'Run tests',
        effects: ['work'],
        parameters: { type: 'object', properties: { command: { type: 'string' } }, required: ['command'] },
      },
    ],
    toolExecutor: async call => {
      if (call.name === 'host_read') {
        activeReads++
        parallelOverlap = Math.max(parallelOverlap, activeReads)
        await new Promise(r => setTimeout(r, 25))
        activeReads--
        return { content: `READ(${call.args?.path}): ${appSource}`, isError: false }
      }
      if (call.name === 'host_test') {
        return { content: `CMD=${call.args?.command}\n# pass 3\n# fail 0\nPASS`, isError: false }
      }
      throw new Error(`Unexpected tool: ${call.name}`)
    },
    llmComplete: async (payload, options) => {
      const role = options?.role ?? 'executor'
      observedRoles.push(role)
      const userMsg = payload.messages.find(m => m.role === 'user')?.content ?? ''
      let parsedUser = null
      try { parsedUser = JSON.parse(userMsg) } catch {}

      if (role === 'preplanning') {
        return {
          responseId: 'v3_pre',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{
              id: 'call_pre_sub',
              type: 'function',
              function: {
                name: 'dynamic_context_submit',
                arguments: JSON.stringify({
                  proposal: {
                    planningReport: {
                      understanding: 'Verify compute export in src/app.mjs',
                      assumptions: ['Repo test runner executes cleanly'],
                      design: 'Single leaf verifies src/app.mjs',
                      acceptanceStrategy: 'Run host_test and verify src/app.mjs',
                      verification: {
                        version: 1,
                        deliveryRequired: true,
                        requirements: [{
                          id: 'req_compute',
                          origin: 'USER',
                          statement: 'compute(x) returns x * 2',
                          source: 'user prompt',
                          verification: 'Run repo test suite',
                          required: true,
                        }],
                      },
                    },
                    taskGraph: {
                      title: 'V3 E2E Check',
                      hierarchy: { version: 2, maxGroupDepth: 3 },
                      ruleVersion: 1,
                      nodes: [{ key: 'root', label: 'Implement compute', kind: 'leaf' }],
                      edges: [],
                    },
                    contextGraph: {
                      nodes: [{ key: 'ctx_1', content: 'src/app.mjs exists', parents: [] }],
                      bindings: [{
                        unit: 'root',
                        baseline: {
                          conditions: ['Local workspace'],
                          objective: 'Verify compute(x)',
                          executionCriteria: ['Read src/app.mjs and run tests'],
                          acceptanceCriteria: ['req_compute verified'],
                          facts: ['src/app.mjs exists'],
                        },
                        instruction: 'Verify compute(x) and submit semantic claim.',
                        contexts: ['ctx_1'],
                        inheritReports: [],
                        tools: ['host_read', 'host_test'],
                        completion: { kind: 'report' },
                      }],
                    },
                  },
                }),
              },
            }],
          },
        }
      }
      if (role === 'reviewer') {
        const boundTools = parsedUser?.proposal?.contextGraph?.bindings?.[0]?.tools
        reviewerSawBindingTools = Array.isArray(boundTools) && boundTools.includes('host_test')
        assert.equal(reviewerSawBindingTools, true, 'strict-v3 reviewer MUST see proposal.contextGraph.bindings[0].tools')
        return { responseId: 'v3_rev', finish: 'stop', text: JSON.stringify({ verdict: 'APPROVE', reason: 'Clean root leaf with tools.' }) }
      }
      if (role === 'unit_router') {
        return {
          responseId: 'v3_route',
          finish: 'stop',
          text: JSON.stringify({
            action: 'EXECUTE',
            reason: 'Cohesive single leaf.',
            goalDeliveryMap: [{
              requirementId: 'req_compute',
              preset: 'BEHAVIOR_CLAIM',
              deliverable: 'Verified compute(x)',
              evidenceCondition: 'Run repo tests',
            }],
          }),
        }
      }
      if (role === 'executor') {
        executorTurn++
        if (executorTurn === 1) {
          return {
            responseId: 'v3_exec_1',
            finish: 'tool_calls',
            message: {
              role: 'assistant',
              content: null,
              tool_calls: [
                { id: 'c_r1', type: 'function', function: { name: 'host_read', arguments: '{"path":"src/app.mjs"}' } },
                { id: 'c_r2', type: 'function', function: { name: 'host_read', arguments: '{"path":"src/app.mjs"}' } },
                { id: 'c_t1', type: 'function', function: { name: 'host_test', arguments: '{"command":"node --test test/app.test.mjs"}' } },
              ],
            },
          }
        }
        return {
          responseId: 'v3_exec_2',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{
              id: 'c_claim',
              type: 'function',
              function: {
                name: SEMANTIC_CLAIM_TOOL,
                arguments: JSON.stringify({
                  outcome: 'PASS',
                  summary: 'Verified compute(x) cleanly via O6a host compiler.',
                  criteriaClaims: [{
                    criterion: 'compute(x) returns x * 2',
                    result: 'Repo test passed 3/3.',
                    requirementId: 'req_compute',
                    status: 'VERIFIED',
                    artifactPaths: ['src/app.mjs'],
                    testCallIds: ['c_t1'],
                  }],
                }),
              },
            }],
          },
        }
      }
      if (role === 'result_check') {
        sawAuditTaintPartition = Boolean(parsedUser?.auditTaintPartition && parsedUser?.workspaceAuditSnapshot)
        assert.equal(sawAuditTaintPartition, true, 'strict-v3 result_check MUST receive auditTaintPartition + workspaceAuditSnapshot')
        assert.equal(parsedUser.reasoning, undefined, 'strict-v3 must strip reasoning')
        const deliveryItem = parsedUser?.submission?.executionReport?.delivery?.items?.[0]
        assert.ok(deliveryItem, 'deliveryRequired=true must produce valid delivery.items in 1-shot O6a submission')
        assert.deepEqual(deliveryItem.entrypoints, [])
        assert.deepEqual(deliveryItem.requiredFiles, [])
        assert.ok(Array.isArray(deliveryItem.userSteps) && deliveryItem.userSteps.length >= 1)
        return { responseId: 'v3_check', finish: 'stop', text: JSON.stringify({ verdict: 'ACCEPT', reason: 'Verified via untainted repo test.', issues: [] }) }
      }
      if (role === 'task_reporter') {
        const rootRef = parsedUser?.reports?.[0]
        const summaryQuote = rootRef?.value?.result?.summary ?? 'Verified compute(x) cleanly via O6a host compiler.'
        return {
          responseId: 'v3_rep',
          finish: 'stop',
          text: JSON.stringify({
            title: 'V3 Full E2E Report',
            summary: 'Completed compute verification.',
            achievements: ['Verified src/app.mjs via O6a'],
            limitations: [],
            verification: ['node --test passed 3/3'],
            nextSteps: [],
            evidence: [{ source: rootRef.source, sha256: rootRef.sha256, path: '/result/summary', quote: summaryQuote }],
          }),
        }
      }
      throw new Error(`Unexpected role: ${role}`)
    },
  })

  const host = {
    ...ref.host,
    capabilities: { ...ref.host.capabilities, userQuestions: true },
    workspace: {
      ...ref.host.workspace,
      auditDiffSnapshot: () => ({
        provenanceValid: true,
        changedFileCount: 1,
        changedFiles: [{ path: 'src/app.mjs', status: 'M', sha256: appSha, bytes: appSource.length }],
      }),
    },
    session: {
      ...ref.host.session,
      askUser: async () => ({ selected: ['auto_start'] }),
    },
  }
  const engine = new UnitFlowEngine({
    host,
    unitWorkflowVersion: 2,
    config: {
      projectRoot: '/workspace',
      provider: 'reference',
      model: 'reference-model',
      transport: 'direct',
      allowedTools: ['host_read', 'host_test'],
      maxRequestsPerTask: 16,
      maxOutputTokens: 4096,
      supervision: true,
      maxWorkReturns: 2,
      revision: { policy: { objective: 'Verify compute', requirements: [{ id: 'user_task', text: 'Verify compute(x)' }] } },
      direct: { durable: true, runtime: { modules: ['filesystem', 'shell', 'state'] } },
      v3Dynamics: {
        visibilityProfile: 'strict-v3',
        autoCompileReport: true,
        enablePreAuditPartition: true,
        sixStateTerminalGate: true,
        parallelReadTools: true,
        candidateSnapshots: true,
        falsificationLedger: true,
        adaptiveFission: true,
      },
    },
  })
  engine.controller = sessionId
  const orchestrator = new UnitFlowOrchestrator(engine)
  const specs = createControlToolSpecs(engine, orchestrator)
  const wfTool = specs.find(s => s.name === 'dynamic_context_workflow')
  await wfTool.execute({ action: 'start' }, { sessionId })
  await orchestrator.drive(sessionId)
  let out
  for (let i = 0; i < 8; i++) {
    out = await wfTool.execute({ action: 'status' }, { sessionId })
    if (['COMPLETE', 'FAILED', 'NEEDS_ATTENTION'].includes(out.phase)) break
    const act = ['NEEDS_PLAN_APPROVAL', 'WAITING_PLAN_APPROVAL'].includes(out.phase) ? 'approve' : 'continue'
    await wfTool.execute({ action: act }, { sessionId })
    await orchestrator.drive(sessionId)
  }
  out = await wfTool.execute({ action: 'status' }, { sessionId })
  assert.equal(out.phase, 'COMPLETE', `Expected COMPLETE, got ${JSON.stringify(out)}`)
  assert.equal(reviewerSawBindingTools, true)
  assert.equal(sawAuditTaintPartition, true)
  assert.equal(parallelOverlap, 2, 'O5 parallelReadTools must overlap contiguous host_read calls in UnitFlowEngine')
  assert.deepEqual(observedRoles, ['preplanning', 'reviewer', 'unit_router', 'executor', 'executor', 'result_check', 'task_reporter'])
})

// ============================================================================
// PART 3: UnitFlow v3.1 Surgical Fixes (D19, D22, D23, D24, D25-D26, HardGate)
// ============================================================================

test('v3.1 D19 + D22 + D23: O6a prevents unclaimed VERIFIED overclaim, accepts omitted result, hashes unchanged files via current/statFile, and catches errors cleanly', async () => {
  const unchangedContent = 'package auth\nfunc Verify() bool { return true }\n'
  const unchangedSha = sha256(unchangedContent)
  const changedContent = 'export const v = 1\n'
  const changedSha = sha256(changedContent)
  const facts = {
    tools: [
      { callId: 'c_cfg', name: 'bash', arguments: { command: 'go test ./config/...' }, content: 'ok flipt/config 0.02s\nPASS', outcome: 'RETURNED' },
    ],
  }
  const { disposition } = compileHostExecutionReport({
    claim: {
      outcome: 'PASS',
      summary: 'Config tests passed; exporter requirements not yet tested.',
      extraBenignField: 'stripped_without_error',
      artifactPaths: ['lib/kube/proxy/auth.go'],
      criteriaClaims: [{
        requirementId: 'req_config',
        criterion: 'Config parsing passes',
        // D22: result intentionally omitted!
        status: 'VERIFIED',
        testCallIds: ['c_cfg'],
      }],
    },
    facts,
    ruleVersion: 1,
    workspace: {
      resolvePublicPath: p => p,
      statFile: p => (p === 'lib/kube/proxy/auth.go' ? { sha256: unchangedSha } : null),
    },
    evidencePort: {
      current: (_ns, ref) => (ref?.ref === 'lib/kube/proxy/auth.go' ? { sha256: unchangedSha } : null),
      verify: (_ns, ref) => ref,
    },
    workspaceSnapshot: {
      provenanceValid: true,
      changedFiles: [{ path: 'src/cfg.mjs', status: 'M', sha256: changedSha, bytes: changedContent.length }],
    },
    acceptancePlan: {
      requirements: [
        { id: 'req_config', description: 'Config parsing works' },
        { id: 'req_exporter', description: 'Exporter switches cleanly' },
      ],
    },
  })

  // D23: unchanged artifact hashed cleanly via evidencePort.current / workspace.statFile
  assert.ok(disposition.artifacts.some(a => a.ref === 'lib/kube/proxy/auth.go' && a.sha256 === unchangedSha))
  // D22: omitted criteriaClaims[].result filled factually without throwing
  assert.ok(disposition.executionReport.results[0].result.includes('Config parsing passes'))
  // D19: req_config is VERIFIED, while unclaimed req_exporter MUST remain NOT_VERIFIED (never inherit c_cfg!)
  const vByReq = new Map(disposition.executionReport.verification.map(v => [v.requirementId, v]))
  assert.equal(vByReq.get('req_config').status, 'VERIFIED')
  assert.equal(vByReq.get('req_exporter').status, 'NOT_VERIFIED')
  assert.deepEqual(vByReq.get('req_exporter').testIds, [])

  // D23: missing nonexistent artifact inside SEMANTIC_CLAIM_TOOL returns structured error, never uncaught throw
  const ref = createReferenceHost({ workspaceFiles: { 'src/cfg.mjs': changedContent } })
  const assembly = makeSimpleAssembly({ tools: ['bash', SEMANTIC_CLAIM_TOOL] })
  const trace = { sessionId: 'sess_d23', assembly, requests: [], events: [], status: 'STARTED' }
  const runnerStub = { host: ref.host, config: { v3Dynamics: { autoCompileReport: true } }, graph: { read: () => null } }
  const reportDraft = executionReportDraft(runnerStub, trace, new AbortController().signal, () => {}, [], { enableSemanticClaim: true })
  const claimDef = reportDraft.definitions.find(d => d.name === SEMANTIC_CLAIM_TOOL)
  const errRes = await claimDef.execute({
    outcome: 'COMPLETE',
    summary: 'Missing file should return structured diagnostic',
    artifactPaths: ['does/not/exist.go'],
  })
  assert.equal(errRes.ok, false)
  assert.equal(errRes.submitted, false)
  assert.equal(errRes.error, 'PROVENANCE_FAILED')
  assert.ok(errRes.diagnostic)
})

test('v3.1 D24: parallel read batch uses Promise.allSettled so 1 rejected read never drops sibling receipts to UNKNOWN', async () => {
  let turn = 0
  const ref = createReferenceHost()
  const parHost = {
    ...ref.host,
    llm: {
      ...ref.host.llm,
      complete: async () => {
        turn++
        if (turn === 1) {
          return {
            finish: 'tool_calls',
            responseId: 'r_d24_1',
            message: {
              role: 'assistant',
              content: null,
              tool_calls: [
                { id: 'c_ok_1', type: 'function', function: { name: 'read_ok', arguments: '{"p":"a.txt"}' } },
                { id: 'c_bad_2', type: 'function', function: { name: 'read_bad', arguments: '{"p":"../etc/passwd"}' } },
                { id: 'c_ok_3', type: 'function', function: { name: 'read_ok', arguments: '{"p":"b.txt"}' } },
              ],
            },
            usage: { prompt_tokens: 100, completion_tokens: 30 },
          }
        }
        return { finish: 'stop', responseId: 'r_d24_2', text: 'recovered cleanly', message: { role: 'assistant', content: 'recovered cleanly' }, usage: { prompt_tokens: 180, completion_tokens: 10 } }
      },
    },
  }
  const readOkDef = {
    name: 'read_ok',
    description: 'ok read',
    parameters: { type: 'object', properties: { p: { type: 'string' } }, required: ['p'] },
    effects: ['read'],
    async execute(args) { return { content: `content:${args.p}`, isError: false } },
  }
  const readBadDef = {
    name: 'read_bad',
    description: 'failing read',
    parameters: { type: 'object', properties: { p: { type: 'string' } }, required: ['p'] },
    effects: ['read'],
    async execute() {
      const err = new Error('Path outside project')
      err.code = 'WORKSPACE_PATH_OUTSIDE_PROJECT'
      throw err
    },
  }
  const defs = new Map([['read_ok', readOkDef], ['read_bad', readBadDef]])
  const schemas = [...defs.values()].map(d => ({ name: d.name, description: d.description, parameters: d.parameters }))
  const assembly = makeSimpleAssembly({ tools: ['read_ok', 'read_bad'] })
  const trace = { sessionId: 'sess_d24', assembly, requests: [], events: [], status: 'STARTED' }
  const config = {
    provider: 'ref', model: 'luna', systemPrompt: 'sys', maxOutputTokens: 1024, maxRequestsPerTask: 4,
    direct: { durable: true, agentlessTools: ['read_ok', 'read_bad'] },
    v3Dynamics: { parallelReadTools: true },
  }
  const contract = new RequestContract({ config, assembly, seed: { role: 'user', content: taskPrompt(assembly) }, schemas, definitions: defs })
  const journal = new DirectJournal(ref.host.storage.blobs, 'run_d24', {
    taskId: assembly.task.id, attemptId: assembly.task.attemptId, contextVersion: assembly.contextVersion,
    owner: 'o', graphRevision: 1, sessionId: trace.sessionId,
  })
  const out = await runDurableLoop({ host: parHost, config, contract, trace, control: new AbortController(), journal })
  assert.equal(out, 'recovered cleanly')
  const results = trace.events.filter(e => e.type === 'tool/result')
  assert.deepEqual(results.map(r => r.data.callId), ['c_ok_1', 'c_bad_2', 'c_ok_3'])
  assert.equal(results[0].data.isError, false)
  assert.equal(results[1].data.isError, true)
  assert.equal(results[1].data.error?.code, 'WORKSPACE_PATH_OUTSIDE_PROJECT')
  assert.equal(results[2].data.isError, false)
})

test('v3.1 Taint Partition + Hard Audit Gate blocks coupled-mock zero-probe, synthetic DB stub, unreconciled failures, and allows 031 carve-out & verified probes', () => {
  // 1. Narrower green subset (-k) must NOT clear an earlier full-suite failure (176 pattern)
  const part176 = buildPreAuditTaintPartition({
    changedFiles: ['openlibrary/catalog/marc.py', 'openlibrary/tests/test_marc_new.py'],
    tools: [
      { callId: 't1', name: 'bash', arguments: { command: 'pytest openlibrary/tests/test_marc.py' }, content: '21 failed, 101 passed in 3.2s', outcome: 'FAILED' },
      { callId: 't2', name: 'bash', arguments: { command: 'pytest openlibrary/tests/test_marc.py -k test_880' }, content: '4 passed in 0.2s', outcome: 'RETURNED' },
    ],
  })
  assert.equal(part176.unresolvedLocalFailureCount, 1)
  assert.equal(part176.unresolvedLocalFailures[0].callId, 't1')

  // Later equal-or-broader green run clears the failure
  const partCleared = buildPreAuditTaintPartition({
    changedFiles: ['openlibrary/catalog/marc.py'],
    tools: [
      { callId: 't1', name: 'bash', arguments: { command: 'pytest openlibrary/tests/test_marc.py' }, content: '21 failed, 101 passed', outcome: 'FAILED' },
      { callId: 't2', name: 'bash', arguments: { command: 'pytest openlibrary/tests/test_marc.py' }, content: '122 passed in 3.1s', outcome: 'RETURNED' },
    ],
  })
  assert.equal(partCleared.unresolvedLocalFailureCount, 0)
  assert.equal(partCleared.coupledMockRisk, false)

  // 2. Hard Gate blocks ACCEPT on unresolvedLocalFailures without probe or carve-out
  const gate176 = evaluateHardAuditGate({
    verdict: 'ACCEPT',
    reason: 'Subset passed.',
    submissionOutcome: 'PASS',
    auditTaintPartition: part176,
    executedTools: [],
    availableTools: ['swe_blackbox_probe'],
  })
  assert.equal(gate176.allowed, false)
  assert.equal(gate176.code, 'HARD_AUDIT_GATE_UNRECONCILED_LOCAL_FAILURES')

  // 3. 031 carve-out: contract explicitly forbids modifying obsolete legacy test + passing probe -> ALLOWED!
  const gate031 = evaluateHardAuditGate({
    verdict: 'ACCEPT',
    reason: 'The pre-existing legacy test asserts the old error message; the contract mandates leaving existing tests untouched while our probe verified the new behavior.',
    submissionOutcome: 'PASS',
    auditTaintPartition: part176,
    executedTools: [{ name: 'swe_blackbox_probe', value: { exitCode: 0, provenanceValid: true, treeUnchanged: true, provenanceTier: 'REPO_ANCHORED_PROBE' } }],
    availableTools: ['swe_blackbox_probe'],
  })
  assert.equal(gate031.allowed, true)

  // 4. Coupled mock risk with 0 probes -> BLOCKED!
  const part004 = buildPreAuditTaintPartition({
    changedFiles: ['plugins/modules/bigip.py', 'tests/unit/test_bigip_new.py'],
    tools: [
      { callId: 't1', name: 'bash', arguments: { command: 'pytest tests/unit/test_bigip_new.py' }, content: '10 passed', outcome: 'RETURNED' },
    ],
  })
  assert.equal(part004.coupledMockRisk, true)
  const gate004 = evaluateHardAuditGate({
    verdict: 'ACCEPT',
    reason: 'Looks good.',
    submissionOutcome: 'PASS',
    auditTaintPartition: part004,
    executedTools: [],
    availableTools: ['swe_blackbox_probe'],
  })
  assert.equal(gate004.allowed, false)
  assert.equal(gate004.code, 'HARD_AUDIT_GATE_INDEPENDENT_PROBE_REQUIRED')

  // 5. Synthetic in-memory DB stub only (048 class) -> BLOCKED!
  const gate048 = evaluateHardAuditGate({
    verdict: 'ACCEPT',
    reason: 'SQLite test passed.',
    submissionOutcome: 'PASS',
    auditTaintPartition: part004,
    executedTools: [{
      name: 'swe_blackbox_probe',
      value: { exitCode: 0, provenanceValid: true, treeUnchanged: true, provenanceTier: 'SYNTHETIC_PROBE', syntheticReasons: ['SYNTHETIC_IN_MEMORY_DB_STUB'] },
    }],
    availableTools: ['swe_blackbox_probe'],
  })
  assert.equal(gate048.allowed, false)
  assert.equal(gate048.code, 'HARD_AUDIT_GATE_SYNTHETIC_DB_STUB_ONLY')

  // 6. Probe provenance failure -> UNCAPPED HARD BLOCK even when softBlocksUsed >= 2!
  const gateProv = evaluateHardAuditGate({
    verdict: 'ACCEPT',
    reason: 'Accepting anyway.',
    submissionOutcome: 'PASS',
    auditTaintPartition: partCleared,
    executedTools: [{ name: 'swe_blackbox_probe', value: { exitCode: 0, provenanceValid: false, treeUnchanged: false } }],
    availableTools: ['swe_blackbox_probe'],
    softBlocksUsed: 5,
  })
  assert.equal(gateProv.allowed, false)
  assert.equal(gateProv.hardBlock, true)
  assert.equal(gateProv.code, 'HARD_AUDIT_GATE_PROBE_PROVENANCE_FAILED')

  // 7. RETURN verdict ALWAYS passes hard gate immediately
  const gateReturn = evaluateHardAuditGate({
    verdict: 'RETURN',
    reason: 'Found bug.',
    submissionOutcome: 'PASS',
    auditTaintPartition: part004,
    executedTools: [],
    availableTools: ['swe_blackbox_probe'],
  })
  assert.equal(gateReturn.allowed, true)
})

test('v3.1 D25/D26 + HardAuditGate E2E: deterministicTaskReporter finishes with ZERO task_reporter LLM turns and hardAuditGate blocks zero-probe ACCEPT until probe runs', async () => {
  const sessionId = 'sess_v31_det_rep'
  const appSource = 'export const ok = true\n'
  const appSha = sha256(appSource)
  const taintedTestSource = 'export const t = 1\n'
  const taintedTestSha = sha256(taintedTestSource)
  const observedRoles = []
  let execTurn = 0
  let checkTurn = 0
  let sawHardGateRejection = false
  const ref = createReferenceHost({
    sessionId,
    capabilities: { nativePreplanner: false, userQuestions: true },
    workspaceFiles: { 'src/app.mjs': appSource, 'test/tainted_new.test.mjs': taintedTestSource },
    sessionUserMessages: [
      { id: 'u_d25', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Verify ok export' }] },
    ],
    nativeTools: [
      {
        name: 'host_test',
        description: 'Run tests',
        effects: ['work'],
        parameters: { type: 'object', properties: { command: { type: 'string' } }, required: ['command'] },
      },
    ],
    toolExecutor: async call => {
      if (call.name === 'host_test') return { content: 'PASS 1/1', isError: false }
      throw new Error(`Unexpected tool: ${call.name}`)
    },
    llmComplete: async (payload, options) => {
      const role = options?.role ?? 'executor'
      observedRoles.push(role)
      if (role === 'preplanning') {
        return {
          responseId: 'd25_pre',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{
              id: 'call_pre_d25',
              type: 'function',
              function: {
                name: 'dynamic_context_submit',
                arguments: JSON.stringify({
                  proposal: {
                    planningReport: {
                      understanding: 'Verify ok export in src/app.mjs',
                      assumptions: ['Local tests work'],
                      design: 'Single leaf verifies ok export',
                      acceptanceStrategy: 'Run host_test',
                      verification: {
                        version: 1,
                        deliveryRequired: false,
                        requirements: [{
                          id: 'req_ok',
                          origin: 'USER',
                          statement: 'ok export is true',
                          source: 'user prompt',
                          verification: 'Run test',
                          required: true,
                        }],
                      },
                    },
                    taskGraph: {
                      title: 'V3.1 Deterministic Reporter E2E',
                      hierarchy: { version: 2, maxGroupDepth: 3 },
                      ruleVersion: 1,
                      nodes: [{ key: 'root', label: 'Verify ok', kind: 'leaf' }],
                      edges: [],
                    },
                    contextGraph: {
                      nodes: [{ key: 'ctx_1', content: 'src/app.mjs exists', parents: [] }],
                      bindings: [{
                        unit: 'root',
                        baseline: {
                          conditions: ['Local workspace'],
                          objective: 'Verify ok export',
                          executionCriteria: ['Run tests'],
                          acceptanceCriteria: ['req_ok verified'],
                          facts: ['src/app.mjs exists'],
                        },
                        instruction: 'Run host_test and submit semantic claim.',
                        contexts: ['ctx_1'],
                        inheritReports: [],
                        tools: ['host_test'],
                        completion: { kind: 'report' },
                      }],
                    },
                  },
                }),
              },
            }],
          },
        }
      }
      if (role === 'reviewer') return { responseId: 'd25_rev', finish: 'stop', text: JSON.stringify({ verdict: 'APPROVE', reason: 'Clean.' }) }
      if (role === 'unit_router') {
        return {
          responseId: 'd25_rt',
          finish: 'stop',
          text: JSON.stringify({
            action: 'EXECUTE',
            reason: 'Direct leaf.',
            goalDeliveryMap: [{
              requirementId: 'req_ok',
              preset: 'BEHAVIOR_CLAIM',
              deliverable: 'Verified ok export',
              evidenceCondition: 'Run repo tests',
            }],
          }),
        }
      }
      if (role === 'executor') {
        execTurn++
        if (execTurn === 1) {
          // Run only a tainted test file command so coupledMockRisk === true!
          return {
            responseId: 'd25_e1',
            finish: 'tool_calls',
            message: { role: 'assistant', content: null, tool_calls: [{ id: 'tc_test_1', type: 'function', function: { name: 'host_test', arguments: '{"command":"node --test test/tainted_new.test.mjs"}' } }] },
          }
        }
        return {
          responseId: 'd25_e2',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{
              id: 'tc_claim_1',
              type: 'function',
              function: {
                name: SEMANTIC_CLAIM_TOOL,
                arguments: JSON.stringify({
                  outcome: 'PASS',
                  summary: 'Verified ok export via host_test.',
                  criteriaClaims: [{ requirementId: 'req_ok', criterion: 'ok export verified', status: 'VERIFIED', testCallIds: ['tc_test_1'], artifactPaths: ['src/app.mjs'] }],
                }),
              },
            }],
          },
        }
      }
      if (role === 'result_check') {
        checkTurn++
        const allText = JSON.stringify(payload.messages)
        if (allText.includes('HARD_AUDIT_GATE_INDEPENDENT_PROBE_REQUIRED')) {
          sawHardGateRejection = true
        }
        if (checkTurn === 1) {
          // Attempt zero-probe ACCEPT under coupledMockRisk -> MUST be blocked by HardAuditGate!
          return {
            responseId: 'd25_chk_1',
            finish: 'tool_calls',
            message: {
              role: 'assistant',
              content: null,
              tool_calls: [{
                id: 'tc_accept_1',
                type: 'function',
                function: { name: 'dynamic_context_generate_report', arguments: JSON.stringify({ report: { verdict: 'ACCEPT', reason: 'Looks ok without probe.', issues: [] } }) },
              }],
            },
          }
        }
        if (checkTurn === 2) {
          // Now run independent swe_blackbox_probe!
          return {
            responseId: 'd25_chk_2',
            finish: 'tool_calls',
            message: {
              role: 'assistant',
              content: null,
              tool_calls: [{
                id: 'tc_probe_1',
                type: 'function',
                function: { name: 'swe_blackbox_probe', arguments: JSON.stringify({ command: 'node --test test/existing.test.mjs' }) },
              }],
            },
          }
        }
        // Now submit ACCEPT after independent probe passed!
        return {
          responseId: 'd25_chk_3',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{
              id: 'tc_accept_2',
              type: 'function',
              function: { name: 'dynamic_context_generate_report', arguments: JSON.stringify({ report: { verdict: 'ACCEPT', reason: 'Independent repo probe passed.', issues: [] } }) },
            }],
          },
        }
      }
      throw new Error(`Unexpected role (task_reporter must NOT be invoked!): ${role}`)
    },
  })
  const host = {
    ...ref.host,
    capabilities: { ...ref.host.capabilities, userQuestions: true },
    workspace: {
      ...ref.host.workspace,
      auditDiffSnapshot: () => ({
        provenanceValid: true,
        changedFileCount: 2,
        changedFiles: [
          { path: 'src/app.mjs', status: 'M', sha256: appSha, bytes: appSource.length },
          { path: 'test/tainted_new.test.mjs', status: '??', sha256: taintedTestSha, bytes: taintedTestSource.length },
        ],
      }),
    },
    session: { ...ref.host.session, askUser: async () => ({ selected: ['auto_start'] }) },
  }
  const engine = new UnitFlowEngine({
    host,
    unitWorkflowVersion: 2,
    config: {
      projectRoot: '/workspace',
      provider: 'reference',
      model: 'reference-model',
      transport: 'direct',
      allowedTools: ['host_test'],
      maxRequestsPerTask: 10,
      maxOutputTokens: 4096,
      supervision: true,
      maxWorkReturns: 2,
      revision: { policy: { objective: 'Verify ok', requirements: [{ id: 'user_task', text: 'Verify ok' }] } },
      direct: { durable: true, runtime: { modules: ['filesystem', 'shell', 'state'] } },
      v3Dynamics: {
        visibilityProfile: 'strict-v3',
        autoCompileReport: true,
        enablePreAuditPartition: true,
        deterministicTaskReporter: true,
        hardAuditGate: true,
      },
    },
  })
  // Register mock swe_blackbox_probe for result_check so HardAuditGate enforces independent probing
  engine.roleTools.registerTool({
    pluginId: 'test-swe',
    registrationId: 'test-probe',
    toolId: 'swe_blackbox_probe',
    roles: ['result_check'],
    effect: 'read',
    workspaceRoot: '/workspace',
    schema: {
      type: 'function',
      function: {
        name: 'swe_blackbox_probe',
        description: 'test probe',
        parameters: { type: 'object', properties: { command: { type: 'string' } }, required: ['command'], additionalProperties: false },
      },
    },
    authorize: async () => true,
    execute: async () => ({
      exitCode: 0,
      timedOut: false,
      provenanceValid: true,
      treeUnchanged: true,
      provenanceTier: 'REPO_NATIVE_TEST',
      stdout: 'PASS',
      stderr: '',
    }),
  })
  engine.controller = sessionId
  const orchestrator = new UnitFlowOrchestrator(engine)
  const specs = createControlToolSpecs(engine, orchestrator)
  const wfTool = specs.find(s => s.name === 'dynamic_context_workflow')
  await wfTool.execute({ action: 'start' }, { sessionId })
  await orchestrator.drive(sessionId)
  let out
  for (let i = 0; i < 8; i++) {
    out = await wfTool.execute({ action: 'status' }, { sessionId })
    if (['COMPLETE', 'FAILED', 'NEEDS_ATTENTION'].includes(out.phase)) break
    const act = ['NEEDS_PLAN_APPROVAL', 'WAITING_PLAN_APPROVAL'].includes(out.phase) ? 'approve' : 'continue'
    await wfTool.execute({ action: act }, { sessionId })
    await orchestrator.drive(sessionId)
  }
  out = await wfTool.execute({ action: 'status' }, { sessionId })
  assert.equal(out.phase, 'COMPLETE', `Expected COMPLETE, got ${JSON.stringify(out)}`)
  assert.equal(sawHardGateRejection, true, 'HardAuditGate MUST reject zero-probe ACCEPT under coupledMockRisk!')
  assert.equal(observedRoles.includes('task_reporter'), false, 'task_reporter LLM must NOT be called when deterministicTaskReporter=true!')
  assert.deepEqual(observedRoles, ['preplanning', 'reviewer', 'unit_router', 'executor', 'executor', 'result_check', 'result_check', 'result_check'])
})

test('v3.2 V32-1..V32-5: zero-split unitRouteInput, new-module & synthetic-DB coupledMockRisk, 0-byte surrender gate, golden-fixture audit gate, and go.mod version-drift gate', async () => {
  // V32-1: maxWorkflowSplits === 0 restricts unitRouteInput capacity.allowedActions to ['EXECUTE']
  const { unitRouteInput, validateUnitRouteDecision } = await import('../engine/unit-roles.mjs')
  const fakeTask = { id: 'n_root', key: 'root', label: 'Root', parent: null, acceptance: 'done' }
  const fakeState = {
    revision: 1,
    contexts: { version: 'v1', nodes: [], bindings: [{ taskId: 'n_root', instruction: 'do work', contexts: [], inheritReports: [], tools: ['bash'], baseline: { objective: 'obj' }, completion: { kind: 'report' } }] },
    supervision: { outcomes: [] },
    graph: {
      state: {
        plan: { title: 't', hierarchy: { version: 2, maxGroupDepth: 3 }, nodes: [fakeTask], edges: [] },
        hierarchy: { groups: {} },
        leaves: {},
      },
    },
  }
  const fakeRunnerZero = {
    config: { revision: { policy: { objective: 'o', requirements: [] } }, v3Dynamics: { maxWorkflowSplits: 0 } },
    graph: { workflowLimits: { maxDepth: 3 }, unitLimit: () => ({ configured: 64 }) },
  }
  const riZero = unitRouteInput(fakeRunnerZero, fakeState, fakeTask)
  assert.deepEqual(riZero.capacity.allowedActions, ['EXECUTE'])
  assert.throws(() => validateUnitRouteDecision({ action: 'PLAN', reason: 'split review' }, riZero), err => err.code === 'UNIT_EXPANSION_CAPACITY_EXHAUSTED')
  const fakeRunnerAllow = { ...fakeRunnerZero, config: { ...fakeRunnerZero.config, v3Dynamics: { maxWorkflowSplits: 2 } } }
  assert.deepEqual(unitRouteInput(fakeRunnerAllow, fakeState, fakeTask).capacity.allowedActions, ['EXECUTE', 'PLAN'])

  // V32-2 (048 class): brand-new untracked production file + unrelated existing test pass MUST STILL trigger coupledMockRisk=true!
  const part048 = buildPreAuditTaintPartition({
    workspaceSnapshot: {
      changedFiles: [
        { path: 'openlibrary/core/observations.py', status: '??', untracked: true },
        { path: 'openlibrary/core/schema.sql', status: 'M', untracked: false },
      ],
    },
    tools: [
      { callId: 't_old', name: 'bash', arguments: { command: 'pytest openlibrary/tests/core/test_books.py' }, content: '12 passed', outcome: 'RETURNED' },
      { callId: 't_sql', name: 'bash', arguments: { command: 'python3 -c "import sqlite3; sqlite3.connect(\':memory:\')"' }, content: 'ok', outcome: 'RETURNED' },
    ],
  })
  assert.equal(part048.existingSuiteExemption.passedCount, 1)
  assert.deepEqual(part048.uncoveredNewProductionFiles, ['openlibrary/core/observations.py'])
  assert.equal(part048.executorUsedSyntheticDbStub, true)
  assert.equal(part048.coupledMockRisk, true, 'Brand-new untracked module + synthetic SQLite stub MUST NOT be exempted by unrelated existing tests!')
  const gate048ZeroProbe = evaluateHardAuditGate({
    verdict: 'ACCEPT',
    reason: 'Core suite passed.',
    submissionOutcome: 'PASS',
    auditTaintPartition: part048,
    executedTools: [],
    availableTools: ['swe_blackbox_probe'],
  })
  assert.equal(gate048ZeroProbe.allowed, false)
  assert.equal(gate048ZeroProbe.code, 'HARD_AUDIT_GATE_INDEPENDENT_PROBE_REQUIRED')

  // V32-3 (099 class): 0-byte FAILED surrender blocked when contract does NOT forbid replace/vendoring; allowed when contract DOES forbid it!
  const gate099Block = evaluateHardAuditGate({
    verdict: 'ACCEPT',
    reason: 'Pinned rest lacks ValidationError.',
    submissionOutcome: 'FAILED',
    changedFileCount: 0,
    userTaskContractText: 'Implement password validation returning rest.ValidationError on invalid input.',
    availableTools: ['swe_blackbox_probe'],
  })
  assert.equal(gate099Block.allowed, false)
  assert.equal(gate099Block.code, 'HARD_AUDIT_GATE_ZERO_DIFF_SURRENDER')
  const gate099Forbid = evaluateHardAuditGate({
    verdict: 'ACCEPT',
    reason: 'Offline dep forbidden to shim.',
    submissionOutcome: 'FAILED',
    changedFileCount: 0,
    userTaskContractText: 'Do not use local replace directives, vendoring, or shims.',
    availableTools: ['swe_blackbox_probe'],
  })
  assert.equal(gate099Forbid.allowed, true)

  // V32-4 (019 class): modified pre-existing golden/expect fixture requires diff audit & explicit contract justification
  const part019 = buildPreAuditTaintPartition({
    workspaceSnapshot: {
      changedFiles: [
        { path: 'openlibrary/catalog/marc/parse.py', status: 'M', untracked: false },
        { path: 'openlibrary/catalog/marc/tests/test_data/xml_expect/nybc200247.json', status: 'M', untracked: false },
      ],
    },
    tools: [
      { callId: 't_ok', name: 'bash', arguments: { command: 'pytest openlibrary/catalog/marc/tests' }, content: '131 passed', outcome: 'RETURNED' },
    ],
  })
  assert.deepEqual(part019.modifiedGoldenFixtures, ['openlibrary/catalog/marc/tests/test_data/xml_expect/nybc200247.json'])
  const gate019Block = evaluateHardAuditGate({
    verdict: 'ACCEPT',
    reason: 'All 131 MARC tests passed cleanly.',
    submissionOutcome: 'PASS',
    auditTaintPartition: part019,
    executedTools: [],
    availableTools: ['swe_blackbox_probe'],
  })
  assert.equal(gate019Block.allowed, false)
  assert.equal(gate019Block.code, 'HARD_AUDIT_GATE_GOLDEN_FIXTURE_AUDIT_REQUIRED')
  const gate019Ok = evaluateHardAuditGate({
    verdict: 'ACCEPT',
    reason: 'Inspected modified expect fixture diff; every changed line is explicitly mandated by the contract requirement.',
    submissionOutcome: 'PASS',
    auditTaintPartition: part019,
    executedTools: [{ name: 'swe_workspace_diff', value: { content: '...' } }],
    availableTools: ['swe_blackbox_probe'],
  })
  assert.equal(gate019Ok.allowed, true)
})

// ============================================================================
// PART 5: UnitFlow v3.3 (O6a-Exclusive Closeout, Gate 2 Canonical Subcommand, Gate 6b Existing Test Edit Audit)
// ============================================================================

test('v3.3 P0: exclusiveSemanticClaim hides legacy report tools, replaces executor report prompt, and retries cleanly after rejection', async () => {
  const fileContent = 'export const ok = true\n'
  const fileSha = sha256(fileContent)
  const ref = createReferenceHost({ workspaceFiles: { 'src/ok.mjs': fileContent } })
  const assembly = {
    ...makeSimpleAssembly({ tools: ['bash', SEMANTIC_CLAIM_TOOL] }),
    formattedReports: true,
    exclusiveSemanticClaim: true,
    ruleVersion: 1,
    reportProtocol: 'report-scoped-v1',
  }
  const inst = executionInstructions(assembly, false)
  assert.ok(inst.includes('dynamic_context_submit_semantic_claim'), 'Must instruct executor to use dynamic_context_submit_semantic_claim')
  assert.ok(!inst.includes('dynamic_context_generate_report'), 'Must NOT instruct executor to call dynamic_context_generate_report')
  assert.ok(!inst.includes('rewrite_report'), 'Must NOT mention rewrite_report when exclusiveSemanticClaim=true')

  const trace = {
    sessionId: 'sess_v33_p0',
    assembly,
    requests: [],
    events: [
      { seq: 0, type: 'tool/call', data: { callId: 'c_t1', name: 'bash', arguments: { command: 'node --test test/ok.test.mjs' } } },
      { seq: 1, type: 'tool/result', data: { callId: 'c_t1', name: 'bash', content: 'ok 1 passed', isError: false } },
    ],
    status: 'STARTED',
  }
  const hostWithSnap = {
    ...ref.host,
    workspace: {
      ...ref.host.workspace,
      auditDiffSnapshot: () => ({
        provenanceValid: true,
        changedFileCount: 1,
        changedFiles: [{ path: 'src/ok.mjs', status: 'M', sha256: fileSha, bytes: fileContent.length }],
      }),
    },
  }
  const runnerStub = {
    host: hostWithSnap,
    config: { v3Dynamics: { autoCompileReport: true, exclusiveSemanticClaim: true } },
    graph: { read: () => null },
  }
  const reportDraft = executionReportDraft(runnerStub, trace, new AbortController().signal, () => {}, [])
  assert.deepEqual(reportDraft.definitions.map(d => d.name), [SEMANTIC_CLAIM_TOOL], 'Executor MUST see ONLY SEMANTIC_CLAIM_TOOL when exclusiveSemanticClaim=true')

  // First call with missing nonexistent artifact returns clean error with retryWith
  const claimDef = reportDraft.definitions[0]
  const errRes = await claimDef.execute({
    outcome: 'PASS',
    summary: 'Bad artifact path first try',
    artifactPaths: ['src/missing.mjs'],
    criteriaClaims: [{ criterion: 'ok', result: 'passed', testCallIds: ['c_t1'] }],
  })
  assert.equal(errRes.submitted, false)
  assert.equal(errRes.retryWith, SEMANTIC_CLAIM_TOOL)

  // Second call with valid claim succeeds immediately on the same draft!
  const okRes = await claimDef.execute({
    outcome: 'PASS',
    summary: 'Fixed claim second try',
    artifactPaths: ['src/ok.mjs'],
    criteriaClaims: [{ criterion: 'ok', result: 'passed', testCallIds: ['c_t1'] }],
  })
  assert.equal(okRes.submitted, true)

  // E2E UnitFlowEngine check: executor payload tools contain SEMANTIC_CLAIM_TOOL and ZERO legacy dynamic_context_*_report tools
  const sessionId = 'sess_v33_e2e'
  let executorToolNames = null
  let executorTurn = 0
  const e2eRef = createReferenceHost({
    sessionId,
    capabilities: { nativePreplanner: false, userQuestions: true },
    workspaceFiles: { 'src/ok.mjs': fileContent },
    sessionUserMessages: [
      { id: 'u_v33', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Verify ok export.' }] },
    ],
    nativeTools: [
      { name: 'host_test', description: 'Run tests', effects: ['work'], parameters: { type: 'object', properties: { command: { type: 'string' } }, required: ['command'] } },
    ],
    toolExecutor: async call => ({ content: `CMD=${call.args?.command}\nPASS`, isError: false }),
    llmComplete: async (payload, options) => {
      const role = options?.role ?? 'executor'
      if (role === 'preplanning') {
        return {
          responseId: 'v33_pre',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{
              id: 'call_pre_33',
              type: 'function',
              function: {
                name: 'dynamic_context_submit',
                arguments: JSON.stringify({
                  proposal: {
                    planningReport: {
                      understanding: 'Verify ok',
                      assumptions: ['Tests run'],
                      design: 'Single leaf',
                      acceptanceStrategy: 'Run host_test',
                      verification: {
                        version: 1,
                        deliveryRequired: true,
                        requirements: [{ id: 'req_ok', origin: 'USER', statement: 'ok is true', source: 'user', verification: 'run test', required: true }],
                      },
                    },
                    taskGraph: { title: 'V33 E2E', hierarchy: { version: 2, maxGroupDepth: 3 }, ruleVersion: 1, nodes: [{ key: 'root', label: 'Verify ok', kind: 'leaf' }], edges: [] },
                    contextGraph: {
                      nodes: [{ key: 'ctx_1', content: 'src/ok.mjs', parents: [] }],
                      bindings: [{
                        unit: 'root',
                        baseline: { conditions: ['Local'], objective: 'Verify ok', executionCriteria: ['Run test'], acceptanceCriteria: ['req_ok verified'], facts: ['src/ok.mjs exists'] },
                        instruction: 'Run host_test and submit semantic claim.',
                        contexts: ['ctx_1'],
                        inheritReports: [],
                        tools: ['host_test'],
                        completion: { kind: 'report' },
                      }],
                    },
                  },
                }),
              },
            }],
          },
        }
      }
      if (role === 'reviewer') return { responseId: 'v33_rev', finish: 'stop', text: JSON.stringify({ verdict: 'APPROVE', reason: 'Clean.' }) }
      if (role === 'unit_router') return { responseId: 'v33_route', finish: 'stop', text: JSON.stringify({ action: 'EXECUTE', reason: 'Single leaf.', goalDeliveryMap: [{ requirementId: 'req_ok', preset: 'BEHAVIOR_CLAIM', deliverable: 'ok', evidenceCondition: 'test' }] }) }
      if (role === 'executor') {
        executorTurn++
        executorToolNames = (payload.tools ?? []).map(t => t.function?.name ?? t.name)
        if (executorTurn === 1) {
          return { responseId: 'v33_e1', finish: 'tool_calls', message: { role: 'assistant', content: null, tool_calls: [{ id: 'c_ht1', type: 'function', function: { name: 'host_test', arguments: '{"command":"node --test test/ok.test.mjs"}' } }] } }
        }
        return {
          responseId: 'v33_e2',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{
              id: 'c_sc1',
              type: 'function',
              function: {
                name: SEMANTIC_CLAIM_TOOL,
                arguments: JSON.stringify({
                  outcome: 'PASS',
                  summary: 'Verified ok export.',
                  criteriaClaims: [{ criterion: 'ok is true', result: 'passed', requirementId: 'req_ok', status: 'VERIFIED', artifactPaths: ['src/ok.mjs'], testCallIds: ['c_ht1'] }],
                }),
              },
            }],
          },
        }
      }
      if (role === 'result_check') return { responseId: 'v33_rc', finish: 'stop', text: JSON.stringify({ verdict: 'ACCEPT', reason: 'Verified via untainted repo test.', issues: [] }) }
      throw new Error(`Unexpected role: ${role}`)
    },
  })
  const e2eHost = {
    ...e2eRef.host,
    capabilities: { ...e2eRef.host.capabilities, userQuestions: true },
    workspace: {
      ...e2eRef.host.workspace,
      auditDiffSnapshot: () => ({ provenanceValid: true, changedFileCount: 1, changedFiles: [{ path: 'src/ok.mjs', status: 'M', sha256: fileSha, bytes: fileContent.length }] }),
    },
    session: { ...e2eRef.host.session, askUser: async () => ({ selected: ['auto_start'] }) },
  }
  const engine = new UnitFlowEngine({
    host: e2eHost,
    unitWorkflowVersion: 2,
    config: {
      projectRoot: '/workspace',
      provider: 'reference',
      model: 'reference-model',
      transport: 'direct',
      allowedTools: ['host_test'],
      maxRequestsPerTask: 16,
      maxOutputTokens: 4096,
      supervision: true,
      maxWorkReturns: 2,
      revision: { policy: { objective: 'Verify ok', requirements: [{ id: 'user_task', text: 'Verify ok' }] } },
      direct: { durable: true, runtime: { modules: ['filesystem', 'shell', 'state'] } },
      v3Dynamics: {
        visibilityProfile: 'strict-v3',
        autoCompileReport: true,
        exclusiveSemanticClaim: true,
        enablePreAuditPartition: true,
        deterministicTaskReporter: true,
        maxWorkflowSplits: 0,
      },
    },
  })
  engine.controller = sessionId
  const orchestrator = new UnitFlowOrchestrator(engine)
  const wfTool = createControlToolSpecs(engine, orchestrator).find(s => s.name === 'dynamic_context_workflow')
  await wfTool.execute({ action: 'start' }, { sessionId })
  await orchestrator.drive(sessionId)
  let out
  for (let i = 0; i < 6; i++) {
    out = await wfTool.execute({ action: 'status' }, { sessionId })
    if (['COMPLETE', 'FAILED', 'NEEDS_ATTENTION'].includes(out.phase)) break
    await wfTool.execute({ action: ['NEEDS_PLAN_APPROVAL', 'WAITING_PLAN_APPROVAL'].includes(out.phase) ? 'approve' : 'continue' }, { sessionId })
    await orchestrator.drive(sessionId)
  }
  assert.equal(out.phase, 'COMPLETE')
  assert.ok(executorToolNames.includes(SEMANTIC_CLAIM_TOOL), 'Executor MUST receive SEMANTIC_CLAIM_TOOL')
  assert.ok(!executorToolNames.includes('dynamic_context_generate_report'), 'Executor MUST NOT receive dynamic_context_generate_report')
  assert.ok(!executorToolNames.includes('dynamic_context_rewrite_report'), 'Executor MUST NOT receive dynamic_context_rewrite_report')
  assert.ok(!executorToolNames.includes('dynamic_context_submit_report'), 'Executor MUST NOT receive dynamic_context_submit_report')
})

test('v3.3 P1b: Gate 2 canonicalizes compound & env-prefixed test commands and ignores pre-test gofmt usage aborts', () => {
  // 208 class: gofmt usage error before && + pwd; go test + GOCACHE=... go test ./... -> cleared by later passing GOCACHE=... go test ./...
  const partCleared = buildPreAuditTaintPartition({
    workspaceSnapshot: {
      changedFiles: [{ path: 'core/artwork/artwork.go', status: 'M', untracked: false }],
    },
    tools: [
      {
        callId: 'c1',
        name: 'bash',
        arguments: { command: 'gofmt -w core/artwork/artwork.go core/artwork/artwork_internal_test.go && go test ./core/artwork' },
        content: 'usage: gofmt [flags] [path ...]\n  --output <file> output to a specific file',
        outcome: 'FAILED',
      },
      {
        callId: 'c2',
        name: 'bash',
        arguments: { command: 'pwd; ls -la; go test ./core/artwork ./server/public' },
        content: 'failed to initialize build cache: read-only file system',
        outcome: 'FAILED',
      },
      {
        callId: 'c3',
        name: 'bash',
        arguments: { command: 'GOCACHE=/tmp/go-build go test ./...' },
        content: 'FAIL\tgithub.com/navidrome/navidrome/core/agents',
        outcome: 'FAILED',
      },
      {
        callId: 'c4',
        name: 'bash',
        arguments: { command: 'GOCACHE=/tmp/go-build go test ./...' },
        content: 'ok\tgithub.com/navidrome/navidrome/core/artwork\nok\tgithub.com/navidrome/navidrome/core/agents',
        outcome: 'RETURNED',
      },
    ],
  })
  assert.equal(partCleared.unresolvedLocalFailureCount, 0, 'Later passing GOCACHE=... go test ./... MUST clear earlier compound/env-prefixed go test failures')

  // Narrower passing run STILL MUST NOT clear broader go test ./... failure
  const partUncovered = buildPreAuditTaintPartition({
    workspaceSnapshot: { changedFiles: [{ path: 'core/artwork/artwork.go', status: 'M', untracked: false }] },
    tools: [
      { callId: 'c1', name: 'bash', arguments: { command: 'GOCACHE=/tmp/go-build go test ./...' }, content: 'FAIL\tpkg/agents', outcome: 'FAILED' },
      { callId: 'c2', name: 'bash', arguments: { command: 'GOCACHE=/tmp/go-build go test ./core/artwork' }, content: 'ok\tpkg/artwork', outcome: 'RETURNED' },
    ],
  })
  assert.equal(partUncovered.unresolvedLocalFailureCount, 1, 'Narrower package pass MUST NOT clear broader ./... failure')
  assert.equal(partUncovered.unresolvedLocalFailures[0].command, 'go test ./...')

  // python3 -m pytest failure cleared by later passing pytest on same target
  const partPy = buildPreAuditTaintPartition({
    workspaceSnapshot: { changedFiles: [{ path: 'qutebrowser/misc/guiprocess.py', status: 'M', untracked: false }] },
    tools: [
      { callId: 'p1', name: 'bash', arguments: { command: 'PYTHONPATH=. python3 -m pytest tests/unit/misc/test_guiprocess.py' }, content: '2 failed', outcome: 'FAILED' },
      { callId: 'p2', name: 'bash', arguments: { command: 'pytest tests/unit/misc/test_guiprocess.py' }, content: '44 passed', outcome: 'RETURNED' },
    ],
  })
  assert.equal(partPy.unresolvedLocalFailureCount, 0, 'pytest MUST clear earlier PYTHONPATH=. python3 -m pytest failure on same target')
})

test('v3.3 P1a: Gate 6b detects modified pre-existing test files (not new untracked tests) and requires diff audit + contract justification', () => {
  const part139 = buildPreAuditTaintPartition({
    workspaceSnapshot: {
      changedFiles: [
        { path: 'qutebrowser/misc/guiprocess.py', status: 'M', untracked: false },
        { path: 'tests/unit/misc/test_guiprocess.py', status: 'M', untracked: false },
        { path: 'tests/unit/misc/test_brand_new.py', status: '??', untracked: true },
      ],
    },
    tools: [
      { callId: 't_ok', name: 'bash', arguments: { command: 'pytest tests/unit/misc/test_guiprocess.py' }, content: '44 passed', outcome: 'RETURNED' },
    ],
  })
  assert.deepEqual(part139.modifiedExistingTestFiles, ['tests/unit/misc/test_guiprocess.py'], 'Only tracked modified existing test files belong in modifiedExistingTestFiles')

  const gateBlock = evaluateHardAuditGate({
    verdict: 'ACCEPT',
    reason: 'Implementation looks clean and all 44 unit runs succeeded.',
    submissionOutcome: 'PASS',
    auditTaintPartition: part139,
    executedTools: [{ name: 'swe_blackbox_probe', value: { exitCode: 0, provenanceTier: 'REPO_NATIVE_TEST' } }],
    availableTools: ['swe_blackbox_probe'],
  })
  assert.equal(gateBlock.allowed, false)
  assert.equal(gateBlock.code, 'HARD_AUDIT_GATE_EXISTING_TEST_EDIT_AUDIT_REQUIRED')

  const gatePass = evaluateHardAuditGate({
    verdict: 'ACCEPT',
    reason: 'Inspected modified existing test diff via swe_workspace_diff; every updated assertion directly reflects the explicit user contract requirement with no unintended side-effect or regression.',
    submissionOutcome: 'PASS',
    auditTaintPartition: part139,
    executedTools: [
      { name: 'swe_workspace_diff', value: { content: 'diff --git a/tests/unit/misc/test_guiprocess.py ...' } },
      { name: 'swe_blackbox_probe', value: { exitCode: 0, provenanceTier: 'REPO_NATIVE_TEST' } },
    ],
    availableTools: ['swe_blackbox_probe'],
  })
  assert.equal(gatePass.allowed, true)
})
