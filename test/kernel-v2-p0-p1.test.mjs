// SPDX-License-Identifier: GPL-3.0-only
// Kernel v2 P0 + P1 Verification Suite:
//   - P0: Pinpoint admission diagnostics (R30-184 SHA-65, R31-213 offset:0+limit>2000),
//         bypass-resistant AdmissionLoopGuard (crash/resume persistent),
//         capValidationFeedbackEnvelope protocol-preserving truncation,
//         exclusiveSemanticClaim plain-text finish=stop rejection,
//         auto-report-compiler read-receipt guard, contract-rebaseline statement/strength hardening,
//         candidate-snapshot-store fail-closed fallback.
//   - P1: AppendOnlyEvidenceLedger monotonicity & explicit resolves reconciliation,
//         AssuranceKernel Host SPI v2 + persistent soft-block caps + unforgeable CommitPermit,
//         Workflow SDK v2 E2E (unit.bindDelivery zero-router + betweenUnits fine-grained ports + ReviewProfile),
//         Static Zero-Domain-Leakage Guard across Kernel v2 modules.

import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { createHash } from 'node:crypto'
import {
  UnitFlowEngine,
  UnitFlowOrchestrator,
  createControlToolSpecs,
  DirectJournal,
  runDurableLoop,
  capValidationFeedbackEnvelope,
  AdmissionLoopGuard,
  formatAdmissionPinpoint,
  computeAdmissionFingerprint,
  SEMANTIC_CLAIM_TOOL,
  compileHostExecutionReport,
  createThreeLayerContract,
  validateNonWeakeningRebaseline,
  CandidateSnapshotStore,
  FalsificationLedger,
  TERMINAL_STATES,
  KERNEL_PROVENANCE_TIER,
  KERNEL_PROVENANCE_RANK,
  createAssuranceContext,
  matchesAssuranceEpoch,
  AppendOnlyEvidenceLedger,
  AssuranceKernel,
  createReferenceHost,
  digest,
} from '../index.mjs'
import { RequestContract, taskPrompt } from '../engine/execution/request-policy.mjs'
import { executionReportDraft } from '../engine/evidence/execution-report-tools.mjs'
import { MemoryBlobStore } from '../testing/reference-host.mjs'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const CORE_ROOT = path.resolve(__dirname, '..')
const sha256 = text => createHash('sha256').update(String(text)).digest('hex')

function makeSimpleAssembly({ tools = ['read', 'write'] } = {}) {
  return {
    task: {
      id: 'node_root',
      key: 'root',
      label: 'Kernel v2 test task',
      attemptId: 'attempt_kv2_001',
      instruction: 'Execute carefully.',
      completion: { kind: 'report' },
    },
    contextVersion: sha256('ctx_kv2'),
    contexts: [],
    inheritedReports: [],
    tools,
    rules: [],
    ruleVersion: 1,
    formattedReports: true,
    reportProtocol: 'report-scoped-v1',
  }
}

function makeContract(assembly, toolDefs, config) {
  return new RequestContract({
    config,
    assembly,
    seed: [{ role: 'system', content: config.systemPrompt }, { role: 'user', content: taskPrompt(assembly) }],
    schemas: toolDefs.map(({ name, description, parameters }) => ({ name, description, parameters })),
    definitions: toolDefs.map(def => [def.name, def]),
  })
}

async function driveToTerminal(engine, orchestrator, sessionId) {
  engine.controller = sessionId
  const wfTool = createControlToolSpecs(engine, orchestrator).find(s => s.name === 'dynamic_context_workflow')
  await wfTool.execute({ action: 'start' }, { sessionId })
  await orchestrator.drive(sessionId)
  let out
  for (let i = 0; i < 8; i++) {
    out = await wfTool.execute({ action: 'status' }, { sessionId })
    if (['COMPLETE', 'FAILED', 'NEEDS_ATTENTION'].includes(out.phase)) return out
    await wfTool.execute({ action: ['NEEDS_PLAN_APPROVAL', 'WAITING_PLAN_APPROVAL'].includes(out.phase) ? 'approve' : 'continue' }, { sessionId })
    await orchestrator.drive(sessionId)
  }
  return out
}

// ============================================================================
// Test 1 (P0): R30-184 SHA-65 Pinpoint Diagnostic & AdmissionLoopGuard Stall
// ============================================================================
test('P0-1: R30-184 SHA-65 rejection gives exact JSON Pointer pinpoint, zero side effects, and stalls on repeat #3', async () => {
  const executed = []
  let turn = 0
  const feedbackMessages = []
  const sha65 = 'a'.repeat(65)
  const reportSchema = {
    type: 'object',
    additionalProperties: false,
    required: ['report'],
    properties: {
      report: {
        type: 'object',
        required: ['artifacts'],
        properties: {
          artifacts: {
            type: 'array',
            items: {
              type: 'object',
              required: ['sha256'],
              properties: {
                sha256: { type: 'string', pattern: '^[a-f0-9]{64}$' },
              },
            },
          },
        },
      },
    },
  }
  const ref = createReferenceHost({
    nativeTools: [
      { name: 'submit_doc', description: 'Submit doc', effects: ['work'], parameters: reportSchema },
    ],
    toolExecutor: async call => {
      executed.push(call)
      return { content: 'OK', isError: false }
    },
    llmComplete: async payload => {
      turn++
      const lastUser = payload.messages.findLast(m => m.role === 'user')
      if (turn > 1) feedbackMessages.push(JSON.parse(lastUser.content))
      return {
        responseId: `resp_sha65_${turn}`,
        finish: 'tool_calls',
        message: {
          role: 'assistant',
          content: null,
          tool_calls: [{
            id: `call_sha_${turn}`,
            type: 'function',
            function: {
              name: 'submit_doc',
              arguments: JSON.stringify({ report: { artifacts: [{ sha256: sha65 }] } }),
            },
          }],
        },
      }
    },
  })
  const assembly = makeSimpleAssembly({ tools: ['submit_doc'] })
  const config = {
    model: 'test-model',
    systemPrompt: 'Test worker',
    maxOutputTokens: 2048,
    maxRequestsPerTask: 10,
    direct: { durable: true, agentlessTools: ['submit_doc'] },
  }
  const contract = makeContract(assembly, [{
    name: 'submit_doc',
    description: 'Submit doc',
    parameters: reportSchema,
    execute: async args => { executed.push(args); return { content: 'OK' } },
  }], config)
  const journal = new DirectJournal(new MemoryBlobStore(), 'traces/sha65', { taskId: 'node_root', attemptId: 'attempt_kv2_001' })
  const trace = { sessionId: 's_sha65', assembly, requests: [], events: [], status: 'STARTED' }

  await assert.rejects(
    () => runDurableLoop({
      host: ref.host,
      config,
      contract,
      trace,
      control: new AbortController(),
      journal,
    }),
    err => {
      assert.equal(err.code, 'ADMISSION_STALLED')
      assert.match(err.message, /\/report\/artifacts\/0\/sha256/)
      return true
    },
  )

  assert.equal(executed.length, 0, 'Zero tool executions allowed on rejected batches')
  assert.equal(turn, 3, 'Must stall exactly on consecutive identical rejection #3')
  assert.equal(feedbackMessages.length, 2)
  assert.match(feedbackMessages[0].instruction, /call\[0\] submit_doc \/report\/artifacts\/0\/sha256/)
  assert.match(feedbackMessages[1].instruction, /Repeated identical argument rejection \(#2\)/)
  assert.ok(trace.events.some(e => e.type === 'task/admission-stalled'))
})

// ============================================================================
// Test 2 (P0): R31-213 Dual Error, prepareCallV2, Bypass Resistance & Restore
// ============================================================================
test('P0-2: prepareCallV2 normalizes offset 0->1, structured violations pinpoint /limit, and AdmissionLoopGuard resists bypasses & crash/resume', async () => {
  const executedArgs = []
  let turn = 0
  const readSchema = {
    type: 'object',
    additionalProperties: false,
    required: ['filePath'],
    properties: {
      filePath: { type: 'string' },
      offset: { type: 'integer', minimum: 1 },
      limit: { type: 'integer', minimum: 1, maximum: 2000 },
    },
  }
  const customCatalog = {
    nativeTools: [{ name: 'read', description: 'Read file', effects: ['read'], parameters: readSchema }],
    prepareCallV2: ({ toolId, rawArguments }) => {
      if (toolId === 'read' && rawArguments?.offset === 0) {
        return {
          arguments: { ...rawArguments, offset: 1 },
          normalizations: [{ field: '/offset', from: 0, to: 1, reason: 'Normalized 0-based offset to 1-based.' }],
        }
      }
      return { arguments: rawArguments, normalizations: [] }
    },
    validateArgs: (_schema, val) => {
      const violations = []
      if (typeof val?.offset === 'number' && val.offset < 1) {
        violations.push({ path: '/offset', code: 'too_small', message: 'Number must be >= 1' })
      }
      if (typeof val?.limit === 'number' && val.limit > 2000) {
        violations.push({ path: '/limit', code: 'too_big', message: 'Number must be <= 2000', repairHint: 'Paginate with offset and limit <= 2000' })
      }
      return violations.length ? { valid: false, violations } : { valid: true, violations: [] }
    },
  }
  const ref = createReferenceHost({
    nativeTools: customCatalog.nativeTools,
    llmComplete: async () => {
      turn++
      if (turn === 1) {
        // Turn 1: offset: 0 (coerced -> 1) + limit: 4500 (rejected with exact /limit pointer!)
        return {
          responseId: 'r213_1',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{ id: 'c1', type: 'function', function: { name: 'read', arguments: JSON.stringify({ filePath: 'a.txt', offset: 0, limit: 4500 }) } }],
          },
        }
      }
      if (turn === 2) {
        // Turn 2: offset: 0 (coerced -> 1) + limit: 200 (ADMITTED cleanly with normalized offset: 1!)
        return {
          responseId: 'r213_2',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{ id: 'c2', type: 'function', function: { name: 'read', arguments: JSON.stringify({ filePath: 'a.txt', offset: 0, limit: 200 }) } }],
          },
        }
      }
      return { responseId: 'r213_3', finish: 'stop', message: { role: 'assistant', content: 'Done reading.' } }
    },
  })
  const hostWithV2 = {
    ...ref.host,
    tools: { ...ref.host.tools, catalog: () => customCatalog },
  }
  const assembly = makeSimpleAssembly({ tools: ['read'] })
  const config = {
    model: 'test-model',
    systemPrompt: 'Test worker',
    maxOutputTokens: 2048,
    maxRequestsPerTask: 10,
    direct: { durable: true, agentlessTools: ['read'] },
  }
  const contract = makeContract(assembly, [{
    name: 'read',
    description: 'Read file',
    parameters: readSchema,
    execute: async args => { executedArgs.push(args); return { content: 'line 1' } },
  }], config)
  const journal = new DirectJournal(new MemoryBlobStore(), 'traces/r213', { taskId: 'node_root', attemptId: 'attempt_kv2_001' })
  const trace = { sessionId: 's_r213', assembly, requests: [], events: [], status: 'STARTED' }

  const out = await runDurableLoop({
    host: hostWithV2,
    config,
    contract,
    trace,
    control: new AbortController(),
    journal,
  })
  assert.equal(out, 'Done reading.')
  assert.equal(executedArgs.length, 1, 'Rejected turn 1 must not execute; turn 2 executes once')
  assert.deepEqual(executedArgs[0], { filePath: 'a.txt', offset: 1, limit: 200 }, 'Normalized offset: 1 must reach tool execution')
  const rejEv = trace.events.find(e => e.type === 'task/validation-rejected')
  assert.ok(rejEv)
  assert.match(rejEv.data.instruction, /\/limit: Number must be <= 2000 \(Paginate with offset and limit <= 2000\)/)
  assert.ok(!rejEv.data.instruction.includes('/Tool'), 'Must never hallucinate /Tool path')
  assert.ok(trace.events.some(e => e.type === 'tool/arguments-normalized'))

  // Direct unit check on AdmissionLoopGuard bypass resistance & crash/resume persistence:
  const fpA = computeAdmissionFingerprint({
    toolId: 'read',
    code: 'DIRECT_TOOL_ARGUMENT_SCHEMA_MISMATCH',
    issues: [{ path: '/tool_calls/0/function/arguments/limit', rule: 'too_big' }],
    schemaDigest: 'sd1',
  })
  const fpB = computeAdmissionFingerprint({
    toolId: 'read',
    code: 'DIRECT_TOOL_ARGUMENT_SCHEMA_MISMATCH',
    issues: [{ path: '/tool_calls/3/function/arguments/limit', rule: 'too_big' }], // reordered sibling call index!
    schemaDigest: 'sd1',
  })
  assert.equal(fpA, fpB, 'Reordering sibling call index must produce identical fingerprint')

  // Crash/resume persistence: 2 rejects -> snapshot -> restore -> 3rd reject triggers stall!
  const g1 = new AdmissionLoopGuard()
  assert.equal(g1.recordRejection({ toolId: 'read', code: 'E', issues: [{ path: '/tool_calls/0/function/arguments/limit', rule: 'too_big' }], ordinal: 1 }).stalled, false)
  assert.equal(g1.recordRejection({ toolId: 'read', code: 'E', issues: [{ path: '/tool_calls/2/function/arguments/limit', rule: 'too_big' }], ordinal: 2 }).stalled, false)
  const snap = g1.snapshot()
  const g2 = AdmissionLoopGuard.restore(snap)
  assert.equal(g2.recordRejection({ toolId: 'read', code: 'E', issues: [{ path: '/tool_calls/1/function/arguments/limit', rule: 'too_big' }], ordinal: 3 }).stalled, true)

  // Alternating window (5 rejects across different errors in 8 turns) also stalls!
  const g3 = new AdmissionLoopGuard()
  for (let i = 1; i <= 4; i++) {
    assert.equal(g3.recordRejection({ toolId: `tool_${i}`, code: 'E', issues: [{ path: `/tool_calls/0/function/arguments/f${i}`, rule: 'r' }], ordinal: i }).stalled, false)
  }
  assert.equal(g3.recordRejection({ toolId: 'tool_5', code: 'E', issues: [{ path: '/tool_calls/0/function/arguments/f5', rule: 'r' }], ordinal: 5 }).stalled, true)
})

// ============================================================================
// Test 3 (P0): capValidationFeedbackEnvelope Protocol-Preserving Truncation
// ============================================================================
test('P0-3: capValidationFeedbackEnvelope strictly bounds UTF-8 bytes while preserving protocol, diagnostic.code, path, and pinpoint instruction', () => {
  const giantReason = 'X'.repeat(4000)
  const original = {
    role: 'assistant',
    content: 'Y'.repeat(8000),
    tool_calls: [{ id: 'c1', type: 'function', function: { name: 'submit', arguments: 'Z'.repeat(8000) } }],
  }
  const rawSha = digest(original)
  const rejected = {
    protocol: 'direct-validation-feedback-v1',
    taskId: 't1',
    attemptId: 'a1',
    contextVersion: sha256('cv'),
    bindingSha256: sha256('b'),
    requestOrdinal: 7,
    diagnostic: {
      code: 'DIRECT_TOOL_ARGUMENT_SCHEMA_MISMATCH',
      stage: 'tool-admission',
      issues: [
        { path: '/tool_calls/0/function/arguments/report/sha256', rule: 'invalid_pattern', reason: giantReason },
        { path: '/tool_calls/0/function/arguments/limit', rule: 'too_big', reason: giantReason },
      ],
    },
    execution: 'NOT_EXECUTED',
    instruction: 'NOT_EXECUTED — call[0] submit /report/sha256: must match pattern. ' + 'W'.repeat(2000),
    responseSha256: rawSha,
    originalResponse: original,
  }
  const capped = capValidationFeedbackEnvelope(rejected, original, rawSha, 1024)
  const bytes = new TextEncoder().encode(JSON.stringify(capped)).byteLength
  assert.ok(bytes <= 1024, `Expected <= 1024 bytes, got ${bytes}`)
  assert.equal(capped.protocol, 'direct-validation-feedback-v1')
  assert.equal(capped.diagnostic.code, 'DIRECT_TOOL_ARGUMENT_SCHEMA_MISMATCH')
  assert.equal(capped.diagnostic.stage, 'tool-admission')
  assert.equal(capped.diagnostic.issues[0].path, '/tool_calls/0/function/arguments/report/sha256')
  assert.ok(capped.instruction.startsWith('NOT_EXECUTED — call[0] submit /report/sha256'))
})

// ============================================================================
// Test 4 (P0): exclusiveSemanticClaim Rejects Plain-Text finish=stop
// ============================================================================
test('P0-4: exclusiveSemanticClaim rejects plain-text finish=stop and recovers cleanly via SEMANTIC_CLAIM_TOOL', async () => {
  const fileContent = 'export const v = 42\n'
  const fileSha = sha256(fileContent)
  let turn = 0
  const ref = createReferenceHost({
    workspaceFiles: { 'src/v.mjs': fileContent },
    llmComplete: async () => {
      turn++
      if (turn === 1) {
        // Attempt raw text finish=stop while exclusiveSemanticClaim is active!
        return { responseId: 'r_stop_1', finish: 'stop', message: { role: 'assistant', content: 'All done in plain text!' } }
      }
      return {
        responseId: 'r_claim_2',
        finish: 'tool_calls',
        message: {
          role: 'assistant',
          content: null,
          tool_calls: [{
            id: 'call_claim_ok',
            type: 'function',
            function: {
              name: SEMANTIC_CLAIM_TOOL,
              arguments: JSON.stringify({
                outcome: 'PASS',
                summary: 'Verified via semantic claim.',
                artifactPaths: ['src/v.mjs'],
                criteriaClaims: [{ criterion: 'v=42', result: 'passed', testCallIds: ['c_t1'] }],
              }),
            },
          }],
        },
      }
    },
  })
  const assembly = {
    ...makeSimpleAssembly({ tools: [SEMANTIC_CLAIM_TOOL] }),
    exclusiveSemanticClaim: true,
  }
  const trace = {
    sessionId: 's_excl',
    assembly,
    requests: [],
    events: [
      { seq: 0, type: 'tool/call', data: { callId: 'c_t1', name: 'bash', arguments: { command: 'node --test' } } },
      { seq: 1, type: 'tool/result', data: { callId: 'c_t1', name: 'bash', content: 'PASS 1', isError: false } },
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
        changedFiles: [{ path: 'src/v.mjs', status: 'M', sha256: fileSha, bytes: fileContent.length }],
      }),
    },
  }
  const runnerStub = {
    host: hostWithSnap,
    config: { v3Dynamics: { autoCompileReport: true, exclusiveSemanticClaim: true } },
    graph: { read: () => null },
  }
  const reportDraft = executionReportDraft(runnerStub, trace, new AbortController().signal, () => {}, [])
  const config = {
    model: 'test-model',
    systemPrompt: 'Test worker',
    maxOutputTokens: 2048,
    maxRequestsPerTask: 6,
    direct: { durable: true, agentlessTools: [SEMANTIC_CLAIM_TOOL] },
  }
  const contract = makeContract(assembly, reportDraft.definitions, config)
  const journal = new DirectJournal(new MemoryBlobStore(), 'traces/excl', { taskId: 'node_root', attemptId: 'attempt_kv2_001' })
  const resultText = await runDurableLoop({
    host: hostWithSnap,
    config,
    contract,
    trace,
    control: new AbortController(),
    journal,
    reportDraft,
  })
  assert.equal(turn, 2, 'Turn 1 plain-text stop must be rejected; turn 2 SEMANTIC_CLAIM_TOOL succeeds')
  const rej = trace.events.find(e => e.type === 'task/validation-rejected')
  assert.equal(rej.data.diagnostic.code, 'DIRECT_EXCLUSIVE_SEMANTIC_CLAIM_REQUIRED')
  const parsed = JSON.parse(resultText)
  assert.equal(parsed.outcome, 'PASS')
})

// ============================================================================
// Test 5 (P0): auto-report-compiler Read-Receipt Guard, contract-rebaseline, candidate-snapshot-store
// ============================================================================
test('P0-5: auto-report-compiler blocks read-only VERIFIED promotion, contract-rebaseline rejects statement mutation/unknown strength, candidate-snapshot-store fails closed', async () => {
  // 5a: auto-report-compiler NEVER promotes plain `read` receipts to VERIFIED / REAL_INTERFACE
  const fileContent = 'export const x = 1\n'
  const fileSha = sha256(fileContent)
  const ref = createReferenceHost({ workspaceFiles: { 'src/x.mjs': fileContent } })
  const compiled = compileHostExecutionReport({
    claim: {
      outcome: 'PASS',
      summary: 'Read the file only.',
      artifactPaths: ['src/x.mjs'],
      verificationClaims: [{ requirementId: 'req_1', status: 'VERIFIED', method: 'REAL_INTERFACE', reason: 'Read file' }],
    },
    facts: {
      tools: [
        { callId: 'c_read', name: 'read', arguments: { filePath: 'src/x.mjs' }, content: fileContent, outcome: 'RETURNED' },
      ],
    },
    workspace: ref.host.workspace,
    evidencePort: ref.host.storage.evidence,
    workspaceSnapshot: { changedFiles: [{ path: 'src/x.mjs', status: 'M', sha256: fileSha }] },
    acceptancePlan: { requirements: [{ id: 'req_1', statement: 'x is 1' }] },
    ruleVersion: 1,
  })
  assert.ok(['LIMITED', 'NOT_VERIFIED'].includes(compiled.disposition.executionReport.verification[0].status), `Read-only receipt must NOT promote to VERIFIED; got ${compiled.disposition.executionReport.verification[0].status}`)
  assert.notEqual(compiled.disposition.executionReport.verification[0].method, 'REAL_INTERFACE', 'Read-only receipt must NOT claim REAL_INTERFACE')

  // 5b: contract-rebaseline rejects silent statement mutation & unknown predicateStrength
  const contract3 = createThreeLayerContract({
    immutableRequirements: [{ reqId: 'R1', statement: 'Must return 200 OK', scope: 'api', minimumPredicate: 'real_http_check' }],
    acceptanceMapping: [{ reqId: 'R1', predicateStrength: 'STRICT' }],
  })
  const mutatedStmt = validateNonWeakeningRebaseline(contract3, {
    contractRev: 2,
    accRev: 1,
    immutableRequirements: [{ reqId: 'R1', statement: 'May return 500 error', scope: 'api', minimumPredicate: 'real_http_check' }],
    acceptanceMapping: [{ reqId: 'R1', predicateStrength: 'STRICT' }],
  })
  assert.equal(mutatedStmt.valid, false)
  assert.ok(mutatedStmt.violations.some(v => v.code === 'REBASELINE_REQUIREMENT_TEXT_MUTATED'))

  const unknownStrength = validateNonWeakeningRebaseline(contract3, {
    contractRev: 2,
    accRev: 1,
    immutableRequirements: [{ reqId: 'R1', statement: 'Must return 200 OK', scope: 'api', minimumPredicate: 'real_http_check' }],
    acceptanceMapping: [{ reqId: 'R1', predicateStrength: 'SUPER_MAGIC_UNKNOWN' }],
  })
  assert.equal(unknownStrength.valid, false)
  assert.ok(unknownStrength.violations.some(v => v.code === 'REBASELINE_UNKNOWN_PREDICATE_STRENGTH'))

  // 5c: CandidateSnapshotStore fails closed (PROVENANCE_FAILED) when restoreCandidate is missing & active digest doesn't match
  const store = new CandidateSnapshotStore()
  const recRes = store.recordCandidate({
    snapshot: { ok: true, provenanceValid: true, id: 'cand_best', integrityDigest: sha256('snap_best') },
    provenanceTier: 'REPO_NATIVE_TEST',
    verifiedUntaintedCount: 2,
    untaintedRepoTestsPassed: 2,
    untaintedRepoTestsFailed: 0,
    hasConfirmedDefect: false,
  })
  assert.equal(recRes.admitted, true)
  const failClosed = await store.finalizeDelivery({
    driver: {}, // no restoreCandidate / revalidateCandidate driver!
    provenanceValid: true,
    hasConfirmedDefect: true,
    preferBestCandidateRestore: true,
    alreadyActiveSnapshotDigest: sha256('snap_different'),
  })
  assert.equal(failClosed.terminalState, TERMINAL_STATES.PROVENANCE_FAILED)
  assert.equal(failClosed.restoreError?.code, 'CANDIDATE_RESTORE_DRIVER_REQUIRED')
  assert.equal(failClosed.deliveredCandidateId ?? null, null, 'Must NOT deliver unverified S_best without restoration driver or matching digest')
})

// ============================================================================
// Test 6 (P1): AppendOnlyEvidenceLedger Monotonicity & Explicit Reconciliation
// ============================================================================
test('P1-1: AppendOnlyEvidenceLedger preserves monotonic facts and blocks unrelated passing probes from silently clearing failures', () => {
  const ctx = createAssuranceContext({
    workflowId: 'wf_ledger',
    unitId: 'u1',
    attemptId: 'att_1',
    contractRev: 1,
    acceptanceRev: 1,
    snapshotDigest: sha256('snap_1'),
  })
  const ledger = new AppendOnlyEvidenceLedger()
  const failFact = ledger.append({
    kind: 'verification',
    scopeKey: 'full_suite',
    subjectId: 'req_1',
    outcome: 'FAIL',
    provenanceTier: KERNEL_PROVENANCE_TIER.AUTHORITATIVE_NATIVE,
    context: ctx,
    refs: ['call:c1'],
  })
  // Unrelated passing probe without explicit `resolves` does NOT clear failFact!
  ledger.append({
    kind: 'verification',
    scopeKey: 'narrow_subset',
    subjectId: 'req_1',
    outcome: 'PASS',
    provenanceTier: KERNEL_PROVENANCE_TIER.AUTHORITATIVE_NATIVE,
    context: ctx,
    refs: ['call:c2'],
  })
  assert.equal(ledger.unresolvedFailures(ctx).length, 1)
  assert.equal(ledger.canVerifySubject('req_1', ctx), false)

  // Lower-provenance PASS citing resolves STILL cannot clear higher-provenance FAIL!
  ledger.append({
    kind: 'verification',
    scopeKey: 'self_test',
    subjectId: 'req_1',
    outcome: 'PASS',
    provenanceTier: KERNEL_PROVENANCE_TIER.SELF_ATTESTED,
    context: ctx,
    refs: ['call:c3'],
    resolves: [failFact.factId],
  })
  assert.equal(ledger.unresolvedFailures(ctx).length, 1)

  // Equal-or-higher provenance PASS explicitly naming failFact.factId clears it!
  ledger.append({
    kind: 'verification',
    scopeKey: 'full_suite',
    subjectId: 'req_1',
    outcome: 'PASS',
    provenanceTier: KERNEL_PROVENANCE_TIER.AUTHORITATIVE_NATIVE,
    context: ctx,
    refs: ['call:c4'],
    resolves: [failFact.factId],
  })
  assert.equal(ledger.unresolvedFailures(ctx).length, 0)
  assert.equal(ledger.canVerifySubject('req_1', ctx), true)
  assert.equal(ledger.size, 4, 'Append-only ledger retains all 4 historical facts')

  // Snapshot & restore roundtrip preserves exact evidenceRoot & seq
  const restored = AppendOnlyEvidenceLedger.restore(ledger.snapshot())
  assert.equal(restored.evidenceRoot(), ledger.evidenceRoot())
  assert.equal(restored.lastSeq, 4)
})

// ============================================================================
// Test 7 (P1): AssuranceKernel Host SPI v2, Persistent Soft Blocks & CommitPermit
// ============================================================================
test('P1-2: AssuranceKernel enforces Host SPI v2 receipt validation, persistent soft-block caps, and unforgeable single-use CommitPermit', () => {
  // Register a non-SWE domain pack (Finance Compliance Domain) to prove Kernel v2 generality!
  const financePack = {
    id: 'finance-compliance-pack-v1',
    version: '1.0.0',
    partitioner: {
      partition({ receipts }) {
        const facts = receipts.map(r => ({
          kind: 'verification',
          scopeKey: r.name,
          subjectId: 'ledger_balance',
          outcome: r.outcome === 'RETURNED' ? 'PASS' : 'FAIL',
          provenanceTier: KERNEL_PROVENANCE_TIER.ANCHORED_INDEPENDENT,
          refs: [`call:${r.callId}`],
        }))
        return { partition: { checkedCount: receipts.length }, facts }
      },
    },
    gateEvaluator: {
      evaluate({ review }) {
        if (review?.missingSignoff) {
          return {
            findings: [{ code: 'FINANCE_SIGNOFF_REQUIRED', severity: 'SOFT', reason: 'Controller signoff missing.' }],
          }
        }
        return { findings: [] }
      },
    },
  }
  const ctx = createAssuranceContext({
    workflowId: 'wf_fin',
    unitId: 'u_fin',
    attemptId: 'att_fin',
    snapshotDigest: sha256('fin_snap_1'),
  })
  const kernel = new AssuranceKernel({ pack: financePack, maxSoftBlocks: 2 })

  // Partitioning with valid receipt succeeds and appends fact
  const p = kernel.partitionEvidence({
    context: ctx,
    receipts: [{ callId: 'c_bal', name: 'reconcile_ledger', outcome: 'RETURNED' }],
  })
  assert.equal(p.appendedFacts.length, 1)

  // Soft-block counter persists across snapshot/restore!
  const g1 = kernel.evaluateGates({ context: ctx, proposalHash: 'p1', review: { verdict: 'ACCEPT', missingSignoff: true } })
  assert.equal(g1.allowed, false)
  assert.equal(g1.softBlocksUsed, 1)

  const kernelRestored = AssuranceKernel.restore(kernel.snapshot(), { pack: financePack, maxSoftBlocks: 2 })
  const g2 = kernelRestored.evaluateGates({ context: ctx, proposalHash: 'p1', review: { verdict: 'ACCEPT', missingSignoff: true } })
  assert.equal(g2.allowed, false)
  assert.equal(g2.softBlocksUsed, 2)
  // 3rd attempt downgrades soft finding to advisory and allows progression
  const g3 = kernelRestored.evaluateGates({ context: ctx, proposalHash: 'p1', review: { verdict: 'ACCEPT', missingSignoff: true } })
  assert.equal(g3.allowed, true)
  assert.equal(g3.downgradedSoft.length, 1)

  // Unforgeable single-use CommitPermit checks
  const cleanGate = kernelRestored.evaluateGates({ context: ctx, proposalHash: 'p1', review: { verdict: 'ACCEPT', missingSignoff: false } })
  const permit = kernelRestored.authorizeCommit({
    context: ctx,
    proposalHash: 'p1',
    inspectionHash: sha256('insp1'),
    evidenceRoot: cleanGate.evidenceRoot,
    gateReceiptHash: cleanGate.gateReceiptHash,
    expectedGraphRevision: 5,
    outcome: 'PASS',
    gateAssessment: cleanGate,
  })
  // Forged permit fails
  assert.throws(() => kernelRestored.verifyCommitPermit('permit_forged_123'), /KERNEL_COMMIT_PERMIT_INVALID/)
  // Stale revision fails
  assert.throws(() => kernelRestored.verifyCommitPermit(permit, { expectedGraphRevision: 6 }), /KERNEL_COMMIT_PERMIT_STALE/)
  // Live verification + consume succeeds once
  const verified = kernelRestored.verifyCommitPermit(permit, { expectedGraphRevision: 5, proposalHash: 'p1', consume: true })
  assert.equal(verified.permitId, permit.permitId)
  // Replay after consume fails!
  assert.throws(() => kernelRestored.verifyCommitPermit(permit, { expectedGraphRevision: 5 }), /KERNEL_COMMIT_PERMIT_REPLAYED/)

  // provenanceValid=false blocks PASS commit, but permits honest FAILED commit
  assert.throws(() => kernelRestored.authorizeCommit({
    context: ctx,
    proposalHash: 'p2',
    inspectionHash: sha256('insp2'),
    gateReceiptHash: cleanGate.gateReceiptHash,
    expectedGraphRevision: 5,
    outcome: 'PASS',
    provenanceValid: false,
  }), /KERNEL_COMMIT_PROVENANCE_FAILED/)
  const failedPermit = kernelRestored.authorizeCommit({
    context: ctx,
    proposalHash: 'p2',
    inspectionHash: sha256('insp2'),
    gateReceiptHash: cleanGate.gateReceiptHash,
    expectedGraphRevision: 5,
    outcome: 'FAILED',
    provenanceValid: false,
  })
  assert.equal(failedPermit.outcome, 'FAILED')
})

// ============================================================================
// Test 8 (P1): Workflow SDK v2 E2E (unit.bindDelivery + betweenUnits + ReviewProfile + closeout alias)
// ============================================================================
test('P1-3: Workflow SDK v2 E2E runs unit.bindDelivery (0 unit_router turns), fine-grained betweenUnits ports, dynamic ReviewProfile, and CommitPermit ledger seal', async () => {
  const fileContent = 'export const answer = 42\n'
  const fileSha = sha256(fileContent)
  const sessionId = 'sess_kv2_e2e'
  const rolesCalled = []
  let reviewModelUsed = null
  let executorTurn = 0

  const customPack = {
    id: 'test-generic-pack-v2',
    version: '2.0.0',
    isVerificationCall: call => call?.name === 'run_check',
    partitioner: {
      partition({ receipts }) {
        const passed = receipts.filter(r => r.name === 'run_check' && r.outcome === 'RETURNED')
        return {
          partition: { checkPasses: passed.length },
          facts: passed.map(r => ({
            kind: 'verification',
            scopeKey: 'run_check',
            subjectId: 'req_answer',
            outcome: 'PASS',
            provenanceTier: KERNEL_PROVENANCE_TIER.AUTHORITATIVE_NATIVE,
            refs: [`call:${r.callId}`],
          })),
        }
      },
    },
    gateEvaluator: {
      evaluate({ partition, review }) {
        if (review?.verdict === 'ACCEPT' && (partition?.checkPasses ?? 0) === 0) {
          return { findings: [{ code: 'CUSTOM_CHECK_REQUIRED', severity: 'HARD', reason: 'At least one run_check pass required.' }] }
        }
        return { findings: [] }
      },
    },
  }

  const workflowScriptModule = {
    version: 'unit-workflow-1',
    async runUnit(unit) {
      await unit.bindDelivery({
        deliveries: [{ requirementId: 'req_answer', preset: 'BEHAVIOR_CLAIM', deliverable: 'answer export', evidenceCondition: 'run_check verifies answer=42' }],
        reason: 'Zero-router direct delivery binding',
      })
      return await unit.execute()
    },
    async betweenUnits(layer, event) {
      if (event.kind !== 'proposal') {
        await layer.reviewGate()
        return
      }
      const insp = await layer.inspectResult()
      assert.equal(insp.ok, true)
      const part = await layer.partitionEvidence()
      assert.equal(part.packId, 'test-generic-pack-v2')
      const rev = await layer.requestReview({
        profile: { duty: 'result_check', routeAlias: 'secondary_auditor' },
        partition: part.partition,
      })
      const assessment = await layer.evaluateGates({ review: rev, partition: part.partition, recordSoftBlock: false })
      assert.equal(assessment.allowed, true)
      await layer.resolve({ action: 'COMMIT', assessment, review: rev })
    },
    async onBlockage(scope) { await scope.reviewBlockage() },
    async onUserInput(scope, msg) { await scope.dispatchUser(msg) },
  }

  const ref = createReferenceHost({
    sessionId,
    capabilities: { nativePreplanner: false, userQuestions: true },
    workspaceFiles: { 'src/answer.mjs': fileContent },
    sessionUserMessages: [
      { id: 'u_kv2', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Verify answer export equals 42.' }] },
    ],
    nativeTools: [
      { name: 'run_check', description: 'Run domain check', effects: ['work'], parameters: { type: 'object', properties: { target: { type: 'string' } }, required: ['target'] } },
    ],
    toolExecutor: async call => ({ content: `CHECK(${call.args?.target})=PASS`, isError: false }),
    llmComplete: async (payload, options) => {
      const role = options?.role ?? 'executor'
      rolesCalled.push(role)
      if (role === 'preplanning') {
        return {
          responseId: 'kv2_pre',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{
              id: 'call_pre_kv2',
              type: 'function',
              function: {
                name: 'dynamic_context_submit',
                arguments: JSON.stringify({
                  proposal: {
                    planningReport: {
                      understanding: 'Check answer export',
                      assumptions: ['run_check is available'],
                      design: 'Single leaf',
                      acceptanceStrategy: 'Run run_check',
                      verification: {
                        version: 1,
                        deliveryRequired: true,
                        requirements: [{ id: 'req_answer', origin: 'USER', statement: 'answer is 42', source: 'user', verification: 'run_check', required: true }],
                      },
                    },
                    taskGraph: { title: 'KV2 E2E', hierarchy: { version: 2, maxGroupDepth: 3 }, ruleVersion: 1, nodes: [{ key: 'root', label: 'Verify answer', kind: 'leaf' }], edges: [] },
                    contextGraph: {
                      nodes: [{ key: 'ctx', content: 'Check src/answer.mjs', parents: [] }],
                      bindings: [{
                        unit: 'root',
                        baseline: { conditions: ['Local'], objective: 'Verify answer export', executionCriteria: ['Run run_check'], acceptanceCriteria: ['req_answer verified'], facts: ['src/answer.mjs exists'] },
                        instruction: 'Run run_check and submit semantic claim.',
                        contexts: ['ctx'],
                        inheritReports: [],
                        tools: ['run_check'],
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
        return { responseId: 'kv2_rev', finish: 'stop', message: { role: 'assistant', content: JSON.stringify({ verdict: 'APPROVE', reason: 'Plan valid' }) } }
      }
      if (role === 'executor') {
        executorTurn++
        if (executorTurn === 1) {
          return {
            responseId: 'kv2_exec_1',
            finish: 'tool_calls',
            message: {
              role: 'assistant',
              content: null,
              tool_calls: [{ id: 'call_chk_1', type: 'function', function: { name: 'run_check', arguments: JSON.stringify({ target: 'src/answer.mjs' }) } }],
            },
          }
        }
        return {
          responseId: 'kv2_exec_2',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{
              id: 'call_claim_kv2',
              type: 'function',
              function: {
                name: SEMANTIC_CLAIM_TOOL,
                arguments: JSON.stringify({
                  outcome: 'PASS',
                  summary: 'Verified answer=42.',
                  artifactPaths: ['src/answer.mjs'],
                  criteriaClaims: [{ criterion: 'answer=42', result: 'passed', requirementId: 'req_answer', status: 'VERIFIED', testCallIds: ['call_chk_1'] }],
                }),
              },
            }],
          },
        }
      }
      if (role === 'result_check' || role === 'secondary_auditor') {
        reviewModelUsed = payload.model
        return { responseId: 'kv2_rc', finish: 'stop', message: { role: 'assistant', content: JSON.stringify({ verdict: 'ACCEPT', reason: 'Verified with custom domain pack.', issues: [] }) } }
      }
      throw new Error(`Unexpected role invoked: ${role}`)
    },
  })

  const hostWithPack = {
    ...ref.host,
    capabilities: { ...ref.host.capabilities, userQuestions: true },
    assurance: customPack,
    env: {
      ...ref.host.env,
      loadScript: async scriptPath => {
        if (String(scriptPath).includes('kv2-single-leaf.mjs')) {
          return { module: workflowScriptModule, binding: { version: sha256('kv2-single-leaf-v1'), dependencies: {} } }
        }
        throw new Error(`Unexpected script path: ${scriptPath}`)
      },
    },
    session: { ...ref.host.session, askUser: async () => ({ selected: ['auto_start'] }) },
    workspace: {
      ...ref.host.workspace,
      auditDiffSnapshot: () => ({
        provenanceValid: true,
        snapshotDigest: sha256('kv2_snap'),
        changedFileCount: 1,
        changedFiles: [{ path: 'src/answer.mjs', status: 'M', sha256: fileSha, bytes: fileContent.length }],
      }),
    },
  }

  const engine = new UnitFlowEngine({
    host: hostWithPack,
    unitWorkflowVersion: 2,
    config: {
      projectRoot: '/workspace',
      model: 'primary-model',
      provider: 'default',
      transport: 'direct',
      allowedTools: ['run_check'],
      maxRequestsPerTask: 10,
      maxOutputTokens: 2048,
      supervision: true,
      supervisionContext: 'reports',
      closeout: { protocol: 'semantic-claim-v2' },
      rolePolicy: {
        version: 1,
        modelBackends: {
          secondary_auditor: { model: 'auditor-pro-v2', provider: 'default' },
        },
        roleModels: {},
        roleStrategies: {},
        skills: [],
        roleTools: [],
        toolErrors: { mode: 'blacklist', rules: [] },
      },
      v3Dynamics: {
        deterministicTaskReporter: true,
        visibilityProfile: 'strict-v3',
      },
      workflowFlows: {
        scripts: {
          runUnit: '/virtual/kv2-single-leaf.mjs',
          betweenUnits: '/virtual/kv2-single-leaf.mjs',
        },
      },
      direct: { durable: true, runtime: { modules: ['filesystem', 'state'] } },
      revision: { policy: { objective: 'Verify answer export.', requirements: [{ id: 'req_answer', text: 'answer is 42' }] } },
    },
  })

  const orchestrator = new UnitFlowOrchestrator(engine)
  const final = await driveToTerminal(engine, orchestrator, sessionId)
  assert.equal(final.phase, 'COMPLETE', `Expected COMPLETE, got ${JSON.stringify(final)}`)
  assert.ok(!rolesCalled.includes('unit_router'), `unit_router must NOT be called when script uses unit.bindDelivery(); rolesCalled=${JSON.stringify(rolesCalled)}`)
  assert.ok(!rolesCalled.includes('task_reporter'), 'deterministicTaskReporter must skip task_reporter LLM call')
  assert.equal(reviewModelUsed, 'auditor-pro-v2', 'ReviewProfile routeAlias must route result_check to secondary_auditor model')

  const finalState = engine.graph.read()
  const committedCheck = finalState.supervision.outcomes[0].check
  assert.ok(committedCheck.commitPermitId?.startsWith('permit_'), 'Committed outcome must seal opaque commitPermitId')
  assert.match(committedCheck.gateReceiptHash, /^[a-f0-9]{64}$/, 'Committed outcome must seal 64-hex gateReceiptHash')
  assert.equal(engine.assuranceKernel.ledger.size, 1, 'AppendOnlyEvidenceLedger must contain the partitioned verification fact')
})

// ============================================================================
// Test 9 (P1): Static Zero-Domain-Leakage Guard Across Kernel v2 Modules
// ============================================================================
test('P1-4: Static Zero-Domain-Leakage Guard — Kernel v2 modules contain ZERO SWE-specific strings', () => {
  const kernelV2Files = [
    'engine/execution/admission-guard.mjs',
    'engine/evidence/evidence-ledger.mjs',
    'engine/evidence/assurance-kernel.mjs',
    'engine/workflow/assurance-ports.mjs',
    'engine/runtime/supervision-runtime.mjs',
  ]
  const forbiddenPatterns = [
    /\bpytest\b/i,
    /\bgofmt\b/i,
    /\bsqlite3\b/i,
    /\bswe_blackbox_probe\b/i,
    /\bswe_workspace_diff\b/i,
    /\bswe_workspace_read\b/i,
    /\bcargo\s+test\b/i,
    /\bvendoring\b/i,
    /\btestify\b/i,
    /\bgo\.mod\b/i,
  ]
  for (const rel of kernelV2Files) {
    const abs = path.join(CORE_ROOT, rel)
    const src = fs.readFileSync(abs, 'utf8')
    for (const re of forbiddenPatterns) {
      assert.equal(re.test(src), false, `Domain leakage detected in ${rel}: matched ${re}`)
    }
  }
})

// ============================================================================
// Test 10 (P0-Tail): Branch Evidence Isolation, Transferable Falsifications, & Exhausted-Budget LIMITED Semantics
// ============================================================================
test('P0-Tail: branchId epoch isolation, transferable falsification survival, and budget-exhausted maxTerminalConfidence=LIMITED', () => {
  // 1. matchesAssuranceEpoch & AppendOnlyEvidenceLedger MUST isolate branch_a vs branch_b even on identical snapshot/env
  const ctxA = createAssuranceContext({
    workflowId: 'wf_br', unitId: 'u1', attemptId: 'att1', branchId: 'branch_a',
    snapshotDigest: sha256('shared_w0'), environmentDigest: 'env1',
  })
  const ctxB = createAssuranceContext({
    workflowId: 'wf_br', unitId: 'u1', attemptId: 'att2', branchId: 'branch_b',
    snapshotDigest: sha256('shared_w0'), environmentDigest: 'env1',
  })
  const ledger = new AppendOnlyEvidenceLedger()
  const factA = ledger.append({
    kind: 'verification', scopeKey: 'suite', subjectId: 'req_1', outcome: 'PASS',
    provenanceTier: KERNEL_PROVENANCE_TIER.AUTHORITATIVE_NATIVE, context: ctxA, refs: ['call:a1'],
  })
  assert.equal(matchesAssuranceEpoch(factA, ctxA), true)
  assert.equal(matchesAssuranceEpoch(factA, ctxB), false, 'Distinct branchId MUST NOT match another branch epoch')
  assert.equal(ledger.canVerifySubject('req_1', ctxA), true)
  assert.equal(ledger.canVerifySubject('req_1', ctxB), false, 'Branch A PASS must NOT verify Branch B')

  // 2. FalsificationLedger preserves scope=transferable across advanceSnapshotGeneration while retracting candidate-local entries
  const fl = new FalsificationLedger({ snapshotGeneration: 1, contractRev: 1, accRev: 1, envDigest: 'env1' })
  fl.record({ unitScope: 'root', hypothesisId: 'h_local', statement: 'Candidate 1 typo', counterexample: 'line 42', scope: 'candidate' })
  fl.record({ unitScope: 'root', hypothesisId: 'h_contract', statement: 'API must reject negative TTL', counterexample: 'ttl=-1 returned 200', scope: 'transferable' })
  const retracted = fl.advanceSnapshotGeneration(2)
  assert.equal(retracted, 1, 'Only candidate-local entry should be retracted on snapshot advance')
  const activeIds = fl.activeEntries('root').map(e => e.hypothesisId)
  assert.deepEqual(activeIds, ['h_contract'], 'Transferable contract counterexample must survive clean-slate rollback')

  // 3. AssuranceKernel decouples soft-block budget exhaustion from VERIFIED on evaluateGates & authorizeCommit
  const softGatePack = {
    id: 'test-soft-pack',
    digest: sha256('soft-pack'),
    gateEvaluator: {
      evaluate: () => ({
        findings: [{ code: 'SOFT_EVIDENCE_MISSING', severity: 'SOFT', reason: 'Missing independent check.' }],
      }),
    },
  }
  const kernel = new AssuranceKernel({ pack: softGatePack })
  const first = kernel.evaluateGates({
    context: ctxA, proposal: { outcome: 'PASS' }, proposalHash: 'ph_1',
    review: { verdict: 'ACCEPT', reason: 'ok' }, remaining: 1, maxSoftBlocks: 1,
  })
  assert.equal(first.allowed, false)
  assert.equal(first.evidenceExhausted, false)
  assert.equal(first.maxTerminalConfidence, 'VERIFIED')

  const second = kernel.evaluateGates({
    context: ctxA, proposal: { outcome: 'PASS' }, proposalHash: 'ph_1',
    review: { verdict: 'ACCEPT', reason: 'ok' }, remaining: 1, maxSoftBlocks: 1,
  })
  assert.equal(second.allowed, true, 'Loop-termination cap still stops infinite soft blocks')
  assert.equal(second.evidenceExhausted, true, 'Downgraded soft gates MUST set evidenceExhausted=true')
  assert.equal(second.maxTerminalConfidence, 'LIMITED', 'Budget exhaustion MUST cap maxTerminalConfidence at LIMITED (never VERIFIED)')
  assert.deepEqual(second.unmetSoftGateCodes, ['SOFT_EVIDENCE_MISSING'])

  const permit = kernel.authorizeCommit({
    context: ctxA, proposalHash: 'ph_1', inspectionHash: 'ih_1',
    expectedGraphRevision: 1, outcome: 'PASS', gateAssessment: second,
  })
  assert.equal(permit.evidenceExhausted, true)
  assert.equal(permit.maxTerminalConfidence, 'LIMITED')
  assert.deepEqual(permit.unmetSoftGateCodes, ['SOFT_EVIDENCE_MISSING'])
})
