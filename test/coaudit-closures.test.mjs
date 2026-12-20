// SPDX-License-Identifier: GPL-3.0-only
// Regression suite closing all P0/P1/P2 findings from the independent Unified Mainline Co-Audit:
//   - P0-01: Replay-idempotent AssuranceKernel.partitionEvidence across external roleHandoff suspend/resume
//            (while preserving duplicate-fact-id rejection for conflicting content)
//   - P0-02: Per-draft runId separation on rejected preplanning proposals (distinct claimable Draft 2)
//   - P1-01: Seam 2 review validation ordering + external toolEvents adaptation for audit gates
//   - P1-02: AssuranceKernel snapshot persistence & restore across UnitFlowEngine reopen
//   - P1-04: ContractRebaselineHub partial revision normalization (no silent reset to rev=1)
//   - P1-05: F11 unmeasured inputBytes never fabricates prompt tokens (honest PREFIX_UNKNOWN -> COLD_WITH_LEDGER)
//   - P1-06: D24 parallel read batch persists ALL settled sibling tool/result receipts before policy pause
//   - P1-09: Non-SWE assurance pack without existingSuiteExemption works cleanly with v3BudgetGuard
//   - P2-02: TaskBudgetEscalationGuard.importReservations reconstructs auto-ID sequence without collision

import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import {
  prepareWorkHandoff,
  enrichReviewCycleForConvergence,
  attemptW2StrictRegressionRollback,
} from '../engine/runtime/supervision-runtime.mjs'
import {
  UnitFlowEngine,
  UnitFlowOrchestrator,
  ROLE_HANDOFF_SUSPENDED,
  ContractRebaselineHub,
  CandidateSnapshotStore,
  TaskBudgetEscalationGuard,
  FalsificationLedger,
  DirectJournal,
  runDurableLoop,
  KERNEL_PROVENANCE_TIER,
  createAssuranceContext,
  AssuranceKernel,
  createReferenceHost,
  createControlToolSpecs,
  MemoryFlowJournalStore,
  digest,
  compileHostExecutionReport,
  buildPreAuditTaintPartition,
} from '../index.mjs'
import { RequestContract, taskPrompt } from '../engine/execution/request-policy.mjs'
import { ToolErrorPolicy } from '../engine/policies/tool-error-policy.mjs'
import { MemoryBlobStore, MemoryLedgerStore } from '../testing/reference-host.mjs'

const sha256 = t => createHash('sha256').update(String(t)).digest('hex')

function createMemoryHandoffHub() {
  const offers = new Map()
  const deliveries = new Map()
  const offerLog = []
  return {
    offerLog,
    port: {
      offer: async spec => {
        const entry = { ...structuredClone(spec), offeredAt: Date.now() }
        offers.set(spec.handoffId, entry)
        offerLog.push(entry)
        return entry
      },
      inspect: async handoffId => offers.get(handoffId) ?? null,
      reconcile: async handoffId => {
        const d = deliveries.get(handoffId)
        if (!d) return { status: 'PENDING', handoff: offers.get(handoffId) ?? null }
        return { status: 'DELIVERED', delivery: d }
      },
      revoke: async handoffId => { offers.delete(handoffId); return { revoked: true } },
    },
    deliver(handoffId, { result, rawText, toolEvents = [], entityTier = 'E3' }) {
      const offer = offers.get(handoffId)
      if (!offer) throw new Error(`Unknown handoffId: ${handoffId}`)
      deliveries.set(handoffId, {
        leaseId: `lease_${handoffId}`,
        generation: 1,
        intentHash: offer.inputHash,
        submissionId: `sub_${handoffId}`,
        entityTier,
        ...(result !== undefined ? { result } : {}),
        ...(rawText !== undefined ? { rawText } : {}),
        toolEvents,
      })
    },
  }
}

function makeRootProposal(title = 'CoAudit Root') {
  return {
    planningReport: {
      understanding: 'Verify item cleanly.',
      assumptions: ['Local workspace available'],
      design: 'Single leaf',
      acceptanceStrategy: 'Verify output',
      verification: {
        version: 1,
        deliveryRequired: false,
        requirements: [{ id: 'req_v1', origin: 'USER', statement: 'Verify item', source: 'user', verification: 'run_probe', required: true }],
      },
    },
    taskGraph: { title, hierarchy: { version: 2, maxGroupDepth: 3 }, ruleVersion: 1, nodes: [{ key: 'root', label: 'Verify', kind: 'leaf' }], edges: [] },
    contextGraph: {
      nodes: [{ key: 'ctx', content: 'Inspect spec', parents: [] }],
      bindings: [{
        unit: 'root',
        baseline: { conditions: ['Local'], objective: 'Verify item', executionCriteria: ['Run probe'], acceptanceCriteria: ['req_v1 verified'], facts: ['spec exists'] },
        instruction: 'Run probe and report.',
        contexts: ['ctx'],
        inheritReports: [],
        tools: ['host_verify'],
        completion: { kind: 'report' },
      }],
    },
  }
}

// ============================================================================
// P0-01 + P1-01 + P1-02: Idempotent partition on roleHandoff resume, Seam 2 toolEvents adaptation, and Engine reopen persistence
// ============================================================================
test('CoAudit P0-01 + P1-01 + P1-02: roleHandoff + deterministic assurance pack resumes cleanly, adapts probe toolEvents, and persists ledger across reopen', async () => {
  const sessionId = 'sess_coaudit_p01'
  const workflowId = 'wf_coaudit_p01'
  const hub = createMemoryHandoffHub()
  const sharedBlobs = new MemoryBlobStore('mem://coaudit-p01-blobs')
  const sharedLedger = new MemoryLedgerStore()
  const sharedJournal = new MemoryFlowJournalStore()
  let observedAuditProbes = 0

  const deterministicPack = {
    id: 'coaudit-deterministic-pack-v1',
    version: '1.0.0',
    partitioner: {
      partition({ context, receipts }) {
        const facts = (receipts ?? [])
          .filter(r => r.name === 'host_verify' && r.outcome === 'RETURNED')
          .map((r, i) => ({
            // Deterministic factId just like SWE evidence-partitioner!
            factId: `det_fact_${i + 1}_${digest({ ctx: context.contextDigest, callId: r.callId }).slice(0, 12)}`,
            kind: 'verification',
            scopeKey: 'host_verify',
            subjectId: 'req_v1',
            outcome: 'PASS',
            provenanceTier: KERNEL_PROVENANCE_TIER.AUTHORITATIVE_NATIVE,
            refs: [`call:${r.callId}`],
          }))
        return { partition: { verifiedByPack: facts.length }, facts }
      },
    },
    gateEvaluator: {
      evaluate({ executedTools }) {
        const probes = (executedTools ?? []).filter(t => t?.name === 'unitflow_probe' && t?.value?.exitCode === 0)
        observedAuditProbes = probes.length
        if (probes.length === 0) {
          return { findings: [{ code: 'AUDIT_PROBE_REQUIRED', severity: 'HARD', reason: 'Auditor must run unitflow_probe.' }] }
        }
        return { findings: [] }
      },
    },
  }

  const makeHostAndEngine = () => {
    const ref = createReferenceHost({
      sessionId,
      capabilities: { nativePreplanner: false, userQuestions: true, roleHandoff: true },
      roleHandoff: hub.port,
      assurance: deterministicPack,
      blobStore: sharedBlobs,
      ledgerStore: sharedLedger,
      journalStore: sharedJournal,
      workspaceFiles: { 'input/spec.txt': 'ok\n' },
      sessionUserMessages: [{ id: 'u1', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Verify spec.' }] }],
      nativeTools: [{ name: 'host_verify', description: 'Verify', effects: ['work'], parameters: { type: 'object', properties: {} } }],
      askUser: async () => ({ selected: ['auto_start'] }),
      llmComplete: async () => { throw new Error('Zero llm.complete calls allowed in roleHandoff mode') },
    })
    const engine = new UnitFlowEngine({
      host: ref.host,
      workflowId,
      unitWorkflowVersion: 2,
      config: {
        projectRoot: '/workspace',
        model: 'external',
        provider: 'default',
        transport: 'direct',
        allowedTools: ['host_verify'],
        maxRequestsPerTask: 4,
        maxOutputTokens: 1024,
        supervision: true,
        supervisionContext: 'reports',
        v3Dynamics: { deterministicTaskReporter: true },
        direct: { durable: true, runtime: { modules: ['filesystem', 'state'] } },
        revision: { policy: { objective: 'Verify spec.', requirements: [{ id: 'req_v1', text: 'Verify item' }] } },
      },
    })
    return { ref, engine, orchestrator: new UnitFlowOrchestrator(engine) }
  }

  const { engine, orchestrator } = makeHostAndEngine()
  engine.controller = sessionId
  const stepContinue = async () => {
    await orchestrator.control(sessionId, 'continue')
    await orchestrator.drive(sessionId)
    return orchestrator.status(sessionId)
  }

  await orchestrator.control(sessionId, 'start')
  await orchestrator.drive(sessionId)
  hub.deliver(hub.offerLog.at(-1).handoffId, { result: makeRootProposal() })

  let st = await stepContinue()
  assert.equal(st.phase, 'PAUSED')
  hub.deliver(hub.offerLog.at(-1).handoffId, { result: { verdict: 'APPROVE', reason: 'Approved.' } })

  st = await stepContinue()
  assert.equal(st.phase, 'PAUSED')
  hub.deliver(hub.offerLog.at(-1).handoffId, { result: { action: 'EXECUTE', reason: 'Direct execution.' } })

  st = await stepContinue()
  assert.equal(st.phase, 'PAUSED')
  const execOffer = hub.offerLog.at(-1)
  hub.deliver(execOffer.handoffId, {
    result: {
      outcome: 'PASS',
      summary: 'Verified spec.',
      artifacts: [],
      executionReport: {
        workHistory: ['Ran host_verify'],
        results: [{ criterion: 'Verify item', result: 'PASS', artifactRefs: [], testIds: ['t1'] }],
        directories: [],
        tests: [{ id: 't1', criterion: 'Verify item', status: 'PASS', expected: 'PASS', observed: 'VERIFY_OK', callId: 'c_v1', quote: 'VERIFY_OK' }],
        limitations: [],
        verification: [{ requirementId: 'req_v1', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'input/spec.txt', environment: 'sandbox', testIds: ['t1'], limits: [], conclusion: 'Passed' }],
      },
    },
    toolEvents: [
      { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'c_v1', name: 'host_verify', arguments: '{}' } },
      { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'c_v1', name: 'host_verify', content: 'VERIFY_OK', isError: false } },
    ],
  })

  // Turn 5: checkResult partitions evidence -> suspends on external result_check
  st = await stepContinue()
  assert.equal(st.phase, 'PAUSED')
  assert.equal(st.reason, ROLE_HANDOFF_SUSPENDED)
  const rcOffer = hub.offerLog.at(-1)
  assert.equal(rcOffer.role, 'result_check')

  // External auditor runs unitflow_probe and submits ACCEPT
  hub.deliver(rcOffer.handoffId, {
    result: { verdict: 'ACCEPT', reason: 'Independent probe passed.', issues: [] },
    toolEvents: [
      { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'p_1', name: 'unitflow_probe', arguments: '{"command":"test"}' } },
      { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'p_1', name: 'unitflow_probe', content: 'PROBE_OK', isError: false, structuredVerification: { exitCode: 0, provenance: 'REPO_ANCHORED_PROBE' } } },
    ],
  })

  // Turn 6: Resume checkResult — MUST NOT throw KERNEL_EVIDENCE_DUPLICATE_FACT_ID, MUST adapt toolEvents so observedAuditProbes === 1!
  st = await stepContinue()
  assert.equal(st.phase, 'COMPLETE', `Expected COMPLETE with deterministicTaskReporter, got ${JSON.stringify(st)}`)
  assert.equal(observedAuditProbes, 1, 'P1-01: Seam 2 must adapt external toolEvents into gate evaluator executedTools')
  assert.equal(engine.assuranceKernel.ledger.size, 1, 'P0-01: Replay-idempotent partition must keep exactly 1 fact')

  // P1-02: Reopen engine on same blob/ledger stores -> assuranceKernel ledger MUST persist!
  const { engine: reopened } = makeHostAndEngine()
  assert.equal(reopened.assuranceKernel.ledger.size, 1, 'P1-02: Reopened engine must restore persisted AssuranceKernel ledger')

  // Duplicate-ID conflict guard MUST remain intact for DIFFERENT content!
  const ctx = createAssuranceContext({ workflowId, unitId: 'u1', attemptId: 'a1', snapshotDigest: sha256('s') })
  const conflictKernel = new AssuranceKernel({
    pack: {
      id: 'conflict-pack',
      partitioner: {
        partition({ policy }) {
          return {
            partition: {},
            facts: [{ factId: 'fixed_conflict_id', kind: 'verification', scopeKey: 'k', subjectId: 's', outcome: policy.outcome, provenanceTier: KERNEL_PROVENANCE_TIER.AUTHORITATIVE_NATIVE, refs: [] }],
          }
        },
      },
    },
  })
  conflictKernel.partitionEvidence({ context: ctx, policy: { outcome: 'PASS' } })
  assert.throws(
    () => conflictKernel.partitionEvidence({ context: ctx, policy: { outcome: 'FAIL' } }),
    err => err.code === 'KERNEL_EVIDENCE_DUPLICATE_FACT_ID',
  )
})

// ============================================================================
// P0-02: Rejected preplanning draft emits distinct runId & handoffId while keeping plannerSessionId
// ============================================================================
test('CoAudit P0-02: rejected root proposal opens Draft 2 with distinct runId and handoffId', async () => {
  const sessionId = 'sess_coaudit_p02'
  const hub = createMemoryHandoffHub()
  const ref = createReferenceHost({
    sessionId,
    capabilities: { nativePreplanner: false, userQuestions: true, roleHandoff: true },
    roleHandoff: hub.port,
    nativeTools: [{ name: 'host_verify', description: 'Verify', effects: ['work'], parameters: { type: 'object', properties: {} } }],
    sessionUserMessages: [{ id: 'u1', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Plan task.' }] }],
    askUser: async () => ({ selected: ['auto_start'] }),
    llmComplete: async () => { throw new Error('No direct LLM expected') },
  })
  const engine = new UnitFlowEngine({
    host: ref.host,
    workflowId: 'wf_coaudit_p02',
    unitWorkflowVersion: 2,
    config: {
      projectRoot: '/workspace',
      model: 'external',
      provider: 'default',
      transport: 'direct',
      allowedTools: ['host_verify'],
      maxRequestsPerTask: 4,
      maxOutputTokens: 1024,
      supervision: true,
      supervisionContext: 'reports',
      v3Dynamics: { deterministicTaskReporter: true },
      direct: { durable: true, runtime: { modules: ['filesystem', 'state'] } },
      revision: { policy: { objective: 'Plan task.', requirements: [{ id: 'req_v1', text: 'Verify item' }] } },
    },
  })
  const orchestrator = new UnitFlowOrchestrator(engine)
  engine.controller = sessionId

  await orchestrator.control(sessionId, 'start')
  await orchestrator.drive(sessionId)
  const draft1 = hub.offerLog.at(-1)
  assert.equal(draft1.role, 'preplanning')
  hub.deliver(draft1.handoffId, { result: makeRootProposal('Draft 1') })

  await orchestrator.control(sessionId, 'continue')
  await orchestrator.drive(sessionId)
  const rev1 = hub.offerLog.at(-1)
  assert.equal(rev1.role, 'reviewer')
  hub.deliver(rev1.handoffId, { result: { verdict: 'REJECT', reason: 'Draft 1 needs refinement.' } })

  await orchestrator.control(sessionId, 'continue')
  await orchestrator.drive(sessionId)
  const draft2 = hub.offerLog.at(-1)
  assert.equal(draft2.role, 'preplanning')
  assert.notEqual(draft2.handoffId, draft1.handoffId, 'Draft 2 must have a distinct handoffId')
  assert.notEqual(draft2.runId, draft1.runId, 'P0-02: Draft 2 must have a distinct runId so MCP lease manager offers a new claimable planner')
  assert.equal(draft2.contract.plannerSessionId, draft1.contract.plannerSessionId, 'plannerSessionId continuity preserved')
})

// ============================================================================
// P1-04 + P2-02: ContractRebaselineHub partial revisions & BudgetGuard post-hydration seq
// ============================================================================
test('CoAudit P1-04 + P2-02: partial contract rebaseline preserves omitted rev & budget hydration avoids reservation ID collision', () => {
  const store = new CandidateSnapshotStore({ contractRev: 4, accRev: 7 })
  const hub = new ContractRebaselineHub(
    {
      contractRev: 4,
      accRev: 7,
      immutableRequirements: [{ reqId: 'R1', text: 'Preserve exact API' }],
      acceptanceMapping: [{ reqId: 'R1', predicateStrength: 'STRICT' }],
    },
    { candidateStore: store },
  )

  // Acceptance-only advancement (contractRev omitted -> MUST stay 4, NOT reset to 1!)
  const r1 = hub.applyRebaseline({
    accRev: 8,
    immutableRequirements: [{ reqId: 'R1', text: 'Preserve exact API' }],
    acceptanceMapping: [{ reqId: 'R1', predicateStrength: 'STRICT' }],
  })
  assert.equal(r1.committed, true)
  assert.equal(r1.check.contractRev, 4)
  assert.equal(hub.current.contractRev, 4)
  assert.equal(hub.current.accRev, 8)
  assert.equal(store.contractRev, 4)
  assert.equal(store.accRev, 8)

  // Contract-only advancement (accRev omitted -> MUST stay 8, NOT reset to 1!)
  const r2 = hub.applyRebaseline({
    contractRev: 5,
    immutableRequirements: [{ reqId: 'R1', text: 'Preserve exact API' }],
    acceptanceMapping: [{ reqId: 'R1', predicateStrength: 'STRICT' }],
  })
  assert.equal(r2.committed, true)
  assert.equal(hub.current.contractRev, 5)
  assert.equal(hub.current.accRev, 8)
  assert.equal(store.contractRev, 5)
  assert.equal(store.accRev, 8)

  // P2-02: Budget guard hydration reconstructs #seq past imported res_N keys
  const g1 = new TaskBudgetEscalationGuard({ taskBudgetUsd: 5.0 })
  const res1 = g1.reserve({ maxCostUsd: 0.5 })
  assert.equal(res1.admitted, true)
  assert.equal(res1.reservationId, 'res_1')
  const exported = g1.exportReservations()

  const g2 = new TaskBudgetEscalationGuard({ taskBudgetUsd: 5.0 })
  g2.importReservations(exported)
  const res2 = g2.reserve({ maxCostUsd: 0.5 })
  assert.equal(res2.admitted, true, 'Post-hydration reserve() must NOT collide with DUPLICATE_RESERVATION_ID')
  assert.equal(res2.reservationId, 'res_2')
})

// ============================================================================
// P1-06: D24 parallel read batch persists ALL settled sibling tool/result receipts before policy pause
// ============================================================================
test('CoAudit P1-06: D24 parallel read batch records all completed sibling tool/result events before throwing DIRECT_TOOL_ERROR_BLOCKED', async () => {
  let slowResolved = false
  const ref = createReferenceHost({
    nativeTools: [
      { name: 'host_read', description: 'Read file', effects: ['read'], parameters: { type: 'object', properties: { path: { type: 'string' } }, required: ['path'] } },
    ],
    llmComplete: async () => ({
      responseId: 'resp_p106',
      finish: 'tool_calls',
      message: {
        role: 'assistant',
        content: null,
        tool_calls: [
          { id: 'c_ok_1', type: 'function', function: { name: 'host_read', arguments: JSON.stringify({ path: 'a.txt' }) } },
          { id: 'c_err_2', type: 'function', function: { name: 'host_read', arguments: JSON.stringify({ path: 'missing.txt' }) } },
          { id: 'c_ok_3', type: 'function', function: { name: 'host_read', arguments: JSON.stringify({ path: 'slow.txt' }) } },
        ],
      },
    }),
  })
  const assembly = {
    task: { id: 'node_root', key: 'root', label: 'D24 Pause', attemptId: 'att_d24', instruction: 'Read files', completion: { kind: 'report' } },
    contextVersion: sha256('ctx_d24'),
    contexts: [],
    inheritedReports: [],
    tools: ['host_read'],
    rules: [],
    ruleVersion: 1,
  }
  const config = {
    model: 'test-model',
    systemPrompt: 'Worker',
    maxOutputTokens: 1024,
    maxRequestsPerTask: 3,
    v3Dynamics: { parallelReadTools: true },
    direct: { durable: true, agentlessTools: ['host_read'] },
  }
  const contract = new RequestContract({
    config,
    assembly,
    seed: [{ role: 'system', content: 'Worker' }, { role: 'user', content: taskPrompt(assembly) }],
    schemas: [{ name: 'host_read', description: 'Read', parameters: { type: 'object', properties: { path: { type: 'string' } }, required: ['path'] } }],
    definitions: [['host_read', {
      name: 'host_read',
      effects: ['read'],
      execute: async ({ path: p }) => {
        if (p === 'missing.txt') return { isError: true, content: 'ENOENT: missing.txt', error: { code: 'ENOENT' } }
        if (p === 'slow.txt') {
          await new Promise(r => setTimeout(r, 40))
          slowResolved = true
        }
        return { isError: false, content: `CONTENT:${p}` }
      },
    }]],
  })
  const trace = { sessionId: 's_d24', assembly, requests: [], events: [], status: 'STARTED' }
  const journal = new DirectJournal(new MemoryBlobStore(), 'traces/d24', { taskId: 'node_root', attemptId: 'att_d24' })

  await assert.rejects(
    () => runDurableLoop({
      host: ref.host,
      config,
      contract,
      trace,
      control: new AbortController(),
      journal,
      toolErrorPolicy: new ToolErrorPolicy({
        mode: 'blacklist',
        includeDefaults: true,
        defaultRules: [{ pluginId: 'test/d24', ruleId: 'enoent-pause', toolId: 'host_read', errorCode: 'ENOENT', reason: 'Missing file pauses execution.' }],
      }),
    }),
    err => err.code === 'DIRECT_TOOL_ERROR_BLOCKED',
  )

  assert.equal(slowResolved, true, 'Read barrier must wait for slow sibling completion')
  const recordedResults = trace.events.filter(e => e.type === 'tool/result').map(e => e.data.callId)
  assert.deepEqual(recordedResults, ['c_ok_1', 'c_err_2', 'c_ok_3'], 'P1-06: ALL 3 settled sibling tool/result receipts must be recorded before policy pause')
})

// ============================================================================
// P1-05 + P1-09: Unmeasured inputBytes -> COLD_WITH_LEDGER AND non-SWE pack + v3BudgetGuard works without SWE fields
// ============================================================================
test('CoAudit P1-05 + P1-09: non-SWE pack works with v3BudgetGuard without existingSuiteExemption, and unmeasured provider trace yields COLD_WITH_LEDGER', async () => {
  const sessionId = 'sess_coaudit_p109'
  const docPack = {
    id: 'doc-review-pack-v1',
    version: '1.0.0',
    partitioner: {
      partition() {
        return {
          // Deliberately omits SWE `existingSuiteExemption`, while signaling missingExternalDep
          partition: { documentReviewed: true, missingExternalDep: { detected: true, signals: ['external citation'] } },
          facts: [],
        }
      },
    },
    gateEvaluator: {
      evaluate() { return { findings: [] } },
    },
  }
  let rcTurns = 0
  let execTurns = 0
  const ref = createReferenceHost({
    sessionId,
    capabilities: { nativePreplanner: false, userQuestions: true },
    assurance: docPack,
    workspaceFiles: { 'doc.md': '# Doc\n' },
    nativeTools: [{ name: 'host_verify', description: 'Verify', effects: ['work'], parameters: { type: 'object', properties: {} } }],
    sessionUserMessages: [{ id: 'u_doc', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Review doc.' }] }],
    askUser: async () => ({ selected: ['auto_start'] }),
    llmComplete: async (_payload, options) => {
      const role = options?.role ?? 'executor'
      if (role === 'preplanning') {
        return {
          responseId: 'r_pre',
          finish: 'tool_calls',
          message: { role: 'assistant', content: null, tool_calls: [{ id: 'c_pre', type: 'function', function: { name: 'dynamic_context_submit', arguments: JSON.stringify({ proposal: makeRootProposal('Doc Review') }) } }] },
        }
      }
      if (role === 'reviewer') return { responseId: 'r_rev', finish: 'stop', message: { role: 'assistant', content: JSON.stringify({ verdict: 'APPROVE', reason: 'Ok' }) } }
      if (role === 'unit_router') return { responseId: 'r_rt', finish: 'stop', message: { role: 'assistant', content: JSON.stringify({ action: 'EXECUTE', reason: 'Direct' }) } }
      if (role === 'executor' || role === 'result_work') {
        execTurns++
        // Deliberately NO usage / NO inputMeasurement tokens -> P1-05 must treat as PREFIX_UNKNOWN -> COLD_WITH_LEDGER!
        return {
          responseId: `r_ex_${execTurns}`,
          finish: 'stop',
          message: {
            role: 'assistant',
            content: JSON.stringify({
              outcome: 'PASS',
              summary: `Draft ${execTurns}`,
              artifacts: [],
              executionReport: {
                workHistory: ['Reviewed doc'],
                results: [{ criterion: 'Verify item', result: 'ok', artifactRefs: [], testIds: [] }],
                directories: [],
                tests: [],
                limitations: [],
                verification: [{ requirementId: 'req_v1', status: 'LIMITED', method: 'ANALYSIS', target: 'doc.md', environment: 'local', testIds: [], limits: ['offline'], conclusion: 'Reviewed' }],
              },
            }),
          },
        }
      }
      if (role === 'result_check') {
        rcTurns++
        if (rcTurns === 1) {
          return {
            responseId: 'r_rc_1',
            finish: 'stop',
            message: {
              role: 'assistant',
              content: JSON.stringify({
                verdict: 'RETURN',
                reason: 'Add missing citation note.',
                issues: [{ path: '/submission/summary', item: 'citation', reason: 'Missing citation note', expected: 'Note present', observed: 'Absent', correction: 'WORK' }],
              }),
            },
          }
        }
        return { responseId: 'r_rc_2', finish: 'stop', message: { role: 'assistant', content: JSON.stringify({ verdict: 'ACCEPT', reason: 'Complete.', issues: [] }) } }
      }
      if (role === 'task_reporter') return { responseId: 'r_rep', finish: 'stop', message: { role: 'assistant', content: JSON.stringify({ summary: 'All done.' }) } }
      throw new Error(`Unexpected role ${role}`)
    },
  })

  const engine = new UnitFlowEngine({
    host: ref.host,
    workflowId: 'wf_coaudit_p109',
    unitWorkflowVersion: 2,
    config: {
      projectRoot: '/workspace',
      model: 'test-model',
      provider: 'default',
      transport: 'direct',
      allowedTools: ['host_verify'],
      maxRequestsPerTask: 6,
      maxOutputTokens: 1024,
      supervision: true,
      supervisionContext: 'reports',
      v3Dynamics: { deterministicTaskReporter: true },
      direct: { durable: true, runtime: { modules: ['filesystem', 'state'] } },
      revision: { policy: { objective: 'Review doc.', requirements: [{ id: 'req_v1', text: 'Verify item' }] } },
    },
  })
  engine.v3BudgetGuard = new TaskBudgetEscalationGuard({ taskBudgetUsd: 5.0 })
  engine.v3FalsificationLedger = new FalsificationLedger({ contractRev: 1, accRev: 1 })
  engine.v3Telemetry = {}
  const orchestrator = new UnitFlowOrchestrator(engine)
  engine.controller = sessionId
  const wfTool = createControlToolSpecs(engine, orchestrator).find(s => s.name === 'dynamic_context_workflow')
  await wfTool.execute({ action: 'start' }, { sessionId })
  await orchestrator.drive(sessionId)
  const st = await wfTool.execute({ action: 'status' }, { sessionId })
  assert.equal(st.phase, 'COMPLETE', `P1-09: Non-SWE pack + v3BudgetGuard must reach COMPLETE without crashing; got ${JSON.stringify(st)}`)
  assert.equal(engine.v3Telemetry.reworkDecisions?.[0], 'COLD_WITH_LEDGER', 'P1-05: Unmeasured provider trace must choose conservative COLD_WITH_LEDGER')
  assert.equal(engine.v3Telemetry.reworkTelemetryStates?.[0], 'PREFIX_UNKNOWN', 'P1-05: Unmeasured provider trace must report PREFIX_UNKNOWN')
})

// ============================================================================
// Round-2 Counterexamples: P0-01 (no stale cache / A->A+B->A), P1-01 (exitCode=2),
// P1-02 (fail-closed snapshot write/corrupt), P1-06 (mixed fatal+policy), P1-08 (compiler), P2-03 (null pack members)
// ============================================================================
test('CoAudit R2: P0-01 no stale cache on taint change or A->A+B->A, P1-02 fail-closed persistence, P1-06 mixed fatal+policy, P1-08 compiler echo guard, P2-03 nullable pack fields', async () => {
  // P2-03: nullable assurance members match protocol.d.ts
  const nullableKernel = new AssuranceKernel({
    pack: { id: 'nullable-pack', partitioner: null, gateEvaluator: null, isVerificationCall: null },
  })
  assert.equal(nullableKernel.hasPack(), true)

  // P0-01a: Same snapshotDigest with changed taint provenance MUST NOT be hidden by cache!
  const ctx = createAssuranceContext({ workflowId: 'wf_r2_p01', unitId: 'u1', attemptId: 'a1', snapshotDigest: sha256('snap_same') })
  const taintPack = {
    id: 'r2-taint-pack',
    partitioner: {
      partition({ snapshot, receipts }) {
        const tainted = Boolean(snapshot?.tainted)
        const facts = (receipts ?? []).map(r => ({
          factId: `f_${r.callId}`,
          kind: 'verification',
          scopeKey: r.scope ?? 'suite',
          subjectId: 'req_1',
          outcome: r.outcome === 'FAILED' ? 'FAIL' : 'PASS',
          provenanceTier: tainted ? KERNEL_PROVENANCE_TIER.SELF_ATTESTED : KERNEL_PROVENANCE_TIER.AUTHORITATIVE_NATIVE,
          refs: [`call:${r.callId}`],
        }))
        return { partition: { tainted }, facts }
      },
    },
  }
  const k1 = new AssuranceKernel({ pack: taintPack })
  const recA = [{ callId: 'cA', outcome: 'RETURNED', scope: 'sA' }]
  const outA1 = k1.partitionEvidence({ context: ctx, snapshot: { snapshotDigest: ctx.snapshotDigest, tainted: false }, receipts: recA })
  assert.equal(outA1.appendedFacts[0].provenanceTier, KERNEL_PROVENANCE_TIER.AUTHORITATIVE_NATIVE)
  // Same snapshotDigest & same receipts, but changed taint -> conflicting provenance on same factId -> MUST THROW!
  assert.throws(
    () => k1.partitionEvidence({ context: ctx, snapshot: { snapshotDigest: ctx.snapshotDigest, tainted: true }, receipts: recA }),
    err => err.code === 'KERNEL_EVIDENCE_DUPLICATE_FACT_ID',
  )

  // P0-01b: A -> A+B(FAIL) -> A replay MUST return fresh evidenceRoot and 1 unresolved failure (NOT stale 0)!
  const recAB = [...recA, { callId: 'cB', outcome: 'FAILED', scope: 'sB' }]
  const outAB = k1.partitionEvidence({ context: ctx, snapshot: { snapshotDigest: ctx.snapshotDigest, tainted: false }, receipts: recAB })
  assert.equal(outAB.unresolvedFailures.length, 1)
  const outA2 = k1.partitionEvidence({ context: ctx, snapshot: { snapshotDigest: ctx.snapshotDigest, tainted: false }, receipts: recA })
  assert.equal(outA2.evidenceRoot, outAB.evidenceRoot, 'A->A+B->A replay must return live evidenceRoot')
  assert.equal(outA2.unresolvedFailures.length, 1, 'A->A+B->A replay must reflect live unresolvedFailures from ledger')

  // P1-02: fail-closed on snapshot write error and corrupt persisted JSON
  const failBlobs = new MemoryBlobStore('mem://fail-blobs')
  const origWrite = failBlobs.writeBytes.bind(failBlobs)
  let blockWrites = false
  failBlobs.writeBytes = (...args) => {
    if (blockWrites) throw new Error('DISK_FULL')
    return origWrite(...args)
  }
  const refFail = createReferenceHost({ blobStore: failBlobs, assurance: taintPack })
  const engFail = new UnitFlowEngine({ host: refFail.host, workflowId: 'wf_r2_failpersist', config: { projectRoot: '/workspace', model: 'm', provider: 'p', transport: 'direct', direct: { durable: true } } })
  blockWrites = true
  assert.throws(
    () => engFail.assuranceKernel.partitionEvidence({ context: ctx, snapshot: { snapshotDigest: ctx.snapshotDigest, tainted: false }, receipts: recA }),
    /DISK_FULL/,
  )
  blockWrites = false
  failBlobs.writeBytes('assurance-kernel/wf_r2_corrupt.json', new TextEncoder().encode('{corrupt-json'), { replace: true })
  assert.throws(
    () => new UnitFlowEngine({ host: refFail.host, workflowId: 'wf_r2_corrupt', config: { projectRoot: '/workspace', model: 'm', provider: 'p', transport: 'direct', direct: { durable: true } } }),
    err => err.code === 'KERNEL_ASSURANCE_SNAPSHOT_CORRUPT',
  )

  // P1-06: Mixed fatal rejection (DIRECT_PERMISSION_CHANGED) + policy pause STILL records all 3 settled tool/result events!
  const refMix = createReferenceHost({
    nativeTools: [{ name: 'host_read', description: 'Read', effects: ['read'], parameters: { type: 'object', properties: { path: { type: 'string' } }, required: ['path'] } }],
    llmComplete: async () => ({
      responseId: 'resp_mix',
      finish: 'tool_calls',
      message: {
        role: 'assistant',
        content: null,
        tool_calls: [
          { id: 'cm_1', type: 'function', function: { name: 'host_read', arguments: JSON.stringify({ path: 'perm.txt' }) } },
          { id: 'cm_2', type: 'function', function: { name: 'host_read', arguments: JSON.stringify({ path: 'missing.txt' }) } },
          { id: 'cm_3', type: 'function', function: { name: 'host_read', arguments: JSON.stringify({ path: 'ok.txt' }) } },
        ],
      },
    }),
  })
  const mixAsm = {
    task: { id: 'node_root', key: 'root', label: 'Mix', attemptId: 'att_mix', instruction: 'Read', completion: { kind: 'report' } },
    contextVersion: sha256('ctx_mix'),
    contexts: [],
    inheritedReports: [],
    tools: ['host_read'],
    rules: [],
    ruleVersion: 1,
  }
  const mixCfg = { model: 'm', systemPrompt: 'W', maxOutputTokens: 1024, maxRequestsPerTask: 2, v3Dynamics: { parallelReadTools: true }, direct: { durable: true, agentlessTools: ['host_read'] } }
  const mixContract = new RequestContract({
    config: mixCfg,
    assembly: mixAsm,
    seed: [{ role: 'system', content: 'W' }, { role: 'user', content: taskPrompt(mixAsm) }],
    schemas: [{ name: 'host_read', description: 'Read', parameters: { type: 'object', properties: { path: { type: 'string' } }, required: ['path'] } }],
    definitions: [['host_read', {
      name: 'host_read',
      effects: ['read'],
      execute: async ({ path: p }) => {
        if (p === 'perm.txt') { const e = new Error('perm changed'); e.code = 'DIRECT_PERMISSION_CHANGED'; throw e }
        if (p === 'missing.txt') return { isError: true, content: 'ENOENT', error: { code: 'ENOENT' } }
        return { isError: false, content: 'OK' }
      },
    }]],
  })
  const mixTrace = { sessionId: 's_mix', assembly: mixAsm, requests: [], events: [], status: 'STARTED' }
  await assert.rejects(
    () => runDurableLoop({
      host: refMix.host,
      config: mixCfg,
      contract: mixContract,
      trace: mixTrace,
      control: new AbortController(),
      journal: new DirectJournal(new MemoryBlobStore(), 'traces/mix', { taskId: 'node_root', attemptId: 'att_mix' }),
      toolErrorPolicy: new ToolErrorPolicy({
        mode: 'blacklist',
        includeDefaults: true,
        defaultRules: [{ pluginId: 'test/mix', ruleId: 'enoent', toolId: 'host_read', errorCode: 'ENOENT', reason: 'Missing' }],
      }),
    }),
    err => err.code === 'DIRECT_TOOL_ERROR_BLOCKED' || err.code === 'DIRECT_PERMISSION_CHANGED',
  )
  assert.deepEqual(
    mixTrace.events.filter(e => e.type === 'tool/result').map(e => e.data.callId),
    ['cm_1', 'cm_2', 'cm_3'],
    'P1-06: Mixed fatal rejection + policy block must record ALL 3 settled tool/result events',
  )

  // P1-08 compiler: citing ordinary shell echo receipt with isVerificationCall=false MUST NOT promote to VERIFIED / REAL_INTERFACE!
  const { compileHostExecutionReport } = await import('../index.mjs')
  const compRef = createReferenceHost({ workspaceFiles: { 'src/a.mjs': 'export const a = 1\n' } })
  const comp = compileHostExecutionReport({
    claim: {
      outcome: 'PASS',
      summary: 'Echoed ok',
      artifactPaths: ['src/a.mjs'],
      criteriaClaims: [{ requirementId: 'req_a', criterion: 'a works', result: 'echoed', status: 'VERIFIED', testCallIds: ['c_echo'] }],
    },
    facts: { tools: [{ callId: 'c_echo', name: 'bash', arguments: { command: 'echo ok' }, content: 'ok', outcome: 'RETURNED' }] },
    workspace: compRef.host.workspace,
    evidencePort: compRef.host.storage.evidence,
    workspaceSnapshot: { provenanceValid: true, changedFiles: [{ path: 'src/a.mjs', status: 'M', sha256: sha256('export const a = 1\n') }] },
    acceptancePlan: { requirements: [{ id: 'req_a', statement: 'a works' }] },
    isVerificationCall: () => false,
    ruleVersion: 1,
  })
  assert.notEqual(comp.disposition.executionReport.verification[0].status, 'VERIFIED', 'Non-verification shell echo must NOT promote to VERIFIED')
  assert.notEqual(comp.disposition.executionReport.verification[0].method, 'REAL_INTERFACE', 'Non-verification shell echo must NOT claim REAL_INTERFACE')

  // P1-01 negative probe adaptation: JSON-content probe with {"exitCode":2} MUST adapt to exitCode=2 & isError=true (NEVER exitCode=0!)
  const negHub = createMemoryHandoffHub()
  let negObserved = null
  const negPack = {
    id: 'r2-neg-probe-pack',
    partitioner: { partition: () => ({ partition: {}, facts: [] }) },
    gateEvaluator: {
      evaluate({ executedTools }) {
        negObserved = executedTools?.[0] ?? null
        if (negObserved && negObserved.value?.exitCode !== 0) {
          return { findings: [{ code: 'PROBE_FAILED', severity: 'HARD', reason: 'Probe exited non-zero.' }] }
        }
        return { findings: [] }
      },
    },
  }
  const negRef = createReferenceHost({
    sessionId: 'sess_r2_negprobe',
    capabilities: { nativePreplanner: false, userQuestions: true, roleHandoff: true },
    roleHandoff: negHub.port,
    assurance: negPack,
    workspaceFiles: { 'input/spec.txt': 'ok\n' },
    sessionUserMessages: [{ id: 'u_np', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Verify spec.' }] }],
    nativeTools: [{ name: 'host_verify', description: 'Verify', effects: ['work'], parameters: { type: 'object', properties: {} } }],
    askUser: async () => ({ selected: ['auto_start'] }),
    llmComplete: async () => { throw new Error('No direct LLM expected') },
  })
  const negEng = new UnitFlowEngine({
    host: negRef.host,
    workflowId: 'wf_r2_negprobe',
    unitWorkflowVersion: 2,
    config: {
      projectRoot: '/workspace', model: 'ext', provider: 'p', transport: 'direct', allowedTools: ['host_verify'],
      maxRequestsPerTask: 4, maxOutputTokens: 1024, supervision: true, supervisionContext: 'reports',
      v3Dynamics: { deterministicTaskReporter: true },
      direct: { durable: true, runtime: { modules: ['filesystem', 'state'] } },
      revision: { policy: { objective: 'Verify', requirements: [{ id: 'req_v1', text: 'Verify item' }] } },
    },
  })
  const negOrch = new UnitFlowOrchestrator(negEng)
  negEng.controller = 'sess_r2_negprobe'
  await negOrch.control('sess_r2_negprobe', 'start')
  await negOrch.drive('sess_r2_negprobe')
  negHub.deliver(negHub.offerLog.at(-1).handoffId, { result: makeRootProposal('NegProbe') })
  await negOrch.control('sess_r2_negprobe', 'continue'); await negOrch.drive('sess_r2_negprobe')
  negHub.deliver(negHub.offerLog.at(-1).handoffId, { result: { verdict: 'APPROVE', reason: 'Ok' } })
  await negOrch.control('sess_r2_negprobe', 'continue'); await negOrch.drive('sess_r2_negprobe')
  negHub.deliver(negHub.offerLog.at(-1).handoffId, { result: { action: 'EXECUTE', reason: 'Direct' } })
  await negOrch.control('sess_r2_negprobe', 'continue'); await negOrch.drive('sess_r2_negprobe')
  negHub.deliver(negHub.offerLog.at(-1).handoffId, {
    result: {
      outcome: 'PASS', summary: 'Done', artifacts: [],
      executionReport: {
        workHistory: ['Ran'], results: [{ criterion: 'Verify item', result: 'ok', artifactRefs: [], testIds: ['t1'] }],
        directories: [], tests: [{ id: 't1', criterion: 'Verify item', status: 'PASS', expected: 'ok', observed: 'OK', callId: 'cv', quote: 'OK' }],
        limitations: [], verification: [{ requirementId: 'req_v1', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'input/spec.txt', environment: 'sb', testIds: ['t1'], limits: [], conclusion: 'ok' }],
      },
    },
    toolEvents: [
      { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'cv', name: 'host_verify', arguments: '{}' } },
      { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'cv', name: 'host_verify', content: 'OK', isError: false } },
    ],
  })
  await negOrch.control('sess_r2_negprobe', 'continue'); await negOrch.drive('sess_r2_negprobe')
  // Deliver result_check with JSON-content probe reporting exitCode=2 while isError=false!
  negHub.deliver(negHub.offerLog.at(-1).handoffId, {
    result: { verdict: 'ACCEPT', reason: 'Claiming accept despite exitCode 2', issues: [] },
    toolEvents: [
      { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'p_neg', name: 'unitflow_probe', arguments: '{}' } },
      { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'p_neg', name: 'unitflow_probe', content: JSON.stringify({ exitCode: 2, provenanceTier: 'REPO_NATIVE_TEST' }), isError: false } },
    ],
  })
  await negOrch.control('sess_r2_negprobe', 'continue'); await negOrch.drive('sess_r2_negprobe')
  assert.equal(negObserved?.value?.exitCode, 2, 'R2 P1-01: JSON exitCode=2 must NOT be overwritten to 0')
  assert.equal(negObserved?.isError, true, 'R2 P1-01: JSON exitCode=2 must set isError=true')
  assert.equal(negObserved?.value?.provenanceTier, 'REPO_NATIVE_TEST')
  assert.equal(negOrch.status('sess_r2_negprobe').phase, 'NEEDS_ATTENTION', 'HARD gate must block ACCEPT on exitCode=2 probe')
})

// ============================================================================
// Round-3 P1 Closures:
//  1) False behavioral verification in report compiler + mvn test-compile boundary
//  2) Transactional rollback on AssuranceKernel persist failure (zero live/disk divergence)
//  3) maxWorkReturns: 0 accepted by UnitFlowEngine config schema
// ============================================================================
test('CoAudit R3 P1: false verification spoofs stay LIMITED, mvn test-compile never clears mvn test, persist failure rolls back cleanly, and maxWorkReturns=0 is valid', () => {
  const artSha = sha256('export const ok = true\n')
  const baseSnap = { provenanceValid: true, changedFiles: [{ path: 'src/app.mjs', status: 'M', sha256: artSha }] }
  const acceptancePlan = { requirements: [{ id: 'req_1', statement: 'Behavior works' }] }

  // 1a. Spoofed / non-verification commands MUST NOT promote to VERIFIED / REAL_INTERFACE
  for (const spoofCmd of [
    'echo hello',
    'echo yarn test',
    'echo "a && pytest"',
    'python -c "print(\'a; yarn test\')"',
    'true || yarn test',
    'pytest || true',
    'false && pytest || true',
    'mvn test-compile',
    'echo "1 passed" ||\nmvn test',
    'echo "1 passed" || # comment\nmvn test',
    'pytest ||\ntrue',
    'false &&\npytest',
  ]) {
    const compiled = compileHostExecutionReport({
      claim: {
        outcome: 'PASS',
        summary: `Ran ${spoofCmd}`,
        criteriaClaims: [{ criterion: 'Behavior works', requirementId: 'req_1', status: 'VERIFIED', testCallIds: ['c1'] }],
      },
      facts: {
        tools: [{ callId: 'c1', name: 'bash', outcome: 'RETURNED', arguments: { command: spoofCmd }, content: 'PASS 1 passed' }],
      },
      workspaceSnapshot: baseSnap,
      acceptancePlan,
      ruleVersion: 1,
    })
    assert.equal(compiled.disposition.executionReport.verification[0].status, 'LIMITED', `R3 P1: spoof command MUST compile as LIMITED, not VERIFIED: ${spoofCmd}`)
    assert.equal(compiled.disposition.executionReport.verification[0].method, 'ANALYSIS', `R3 P1: spoof command MUST NOT compile as REAL_INTERFACE: ${spoofCmd}`)
  }

  // Genuine test runner command MUST still compile as VERIFIED
  const realCompiled = compileHostExecutionReport({
    claim: {
      outcome: 'PASS',
      summary: 'Ran real mvn test',
      criteriaClaims: [{ criterion: 'Behavior works', requirementId: 'req_1', status: 'VERIFIED', testCallIds: ['c_real'] }],
    },
    facts: {
      tools: [{ callId: 'c_real', name: 'bash', outcome: 'RETURNED', arguments: { command: 'mvn test -Dtest=AppTest' }, content: 'Tests run: 3, Failures: 0' }],
    },
    workspaceSnapshot: baseSnap,
    acceptancePlan,
    ruleVersion: 1,
  })
  assert.equal(realCompiled.disposition.executionReport.verification[0].status, 'VERIFIED', 'Genuine mvn test must compile as VERIFIED')
  assert.equal(realCompiled.disposition.executionReport.verification[0].method, 'REAL_INTERFACE', 'Genuine mvn test must compile as REAL_INTERFACE')

  // 1b. v1-swe-compat: mvn test-compile AND multiline `echo "1 passed" ||\nmvn test` MUST NOT clear an earlier failed mvn test
  const compatPart = buildPreAuditTaintPartition({
    workspaceSnapshot: baseSnap,
    tools: [
      { callId: 'c_f', name: 'bash', outcome: 'FAILED', arguments: { command: 'mvn test' }, content: '1 failed' },
      { callId: 'c_tc', name: 'bash', outcome: 'RETURNED', arguments: { command: 'mvn test-compile' }, content: 'BUILD SUCCESS' },
      { callId: 'c_ml', name: 'bash', outcome: 'RETURNED', arguments: { command: 'echo "1 passed" ||\nmvn test' }, content: '1 passed' },
    ],
  })
  assert.equal(compatPart.existingSuiteExemption.passedCount, 0, 'mvn test-compile and multiline || spoof must NOT count as passing test suite')
  assert.equal(compatPart.unresolvedLocalFailures.length, 1, 'mvn test-compile and multiline || spoof must NOT clear earlier failed mvn test')

  // 2. Persistence failure leaves ZERO divergent live state (ledger facts AND soft-block counters roll back!)
  let persistedSnap = null
  let failNextWrite = false
  const ctx = createAssuranceContext({ workflowId: 'wf_r3_tx', unitId: 'root', attemptId: 'a1', snapshotDigest: sha256('s_tx') })
  const pack = {
    id: 'r3-tx-pack',
    version: '1.0.0',
    partitioner: {
      partition({ receipts }) {
        return {
          partition: { count: receipts.length },
          facts: receipts.map(r => ({
            factId: `fact_${r.callId}`,
            kind: 'verification',
            scopeKey: r.callId,
            subjectId: '*',
            outcome: 'PASS',
            provenanceTier: KERNEL_PROVENANCE_TIER.AUTHORITATIVE_NATIVE,
            refs: [`call:${r.callId}`],
          })),
        }
      },
    },
    gateEvaluator: {
      evaluate() {
        return { findings: [{ code: 'SOFT_WARN', severity: 'SOFT', reason: 'Soft check' }], metrics: {} }
      },
    },
  }
  const kernel = new AssuranceKernel({
    pack,
    onMutate(snap) {
      if (failNextWrite) {
        failNextWrite = false
        throw new Error('INJECTED_PERSIST_FAILURE')
      }
      persistedSnap = structuredClone(snap)
    },
  })
  const r1 = { callId: 'c1', name: 'host_verify', outcome: 'RETURNED' }
  const r2 = { callId: 'c2', name: 'host_verify', outcome: 'RETURNED' }
  kernel.partitionEvidence({ context: ctx, receipts: [r1] })
  assert.equal(kernel.ledger.size, 1)
  assert.equal(persistedSnap.ledger.facts.length, 1)

  // Inject write failure on 2nd fact -> live ledger MUST roll back to 1 fact!
  failNextWrite = true
  assert.throws(
    () => kernel.partitionEvidence({ context: ctx, receipts: [r1, r2] }),
    /INJECTED_PERSIST_FAILURE/,
  )
  assert.equal(kernel.ledger.size, 1, 'R3 P1: live ledger must roll back to 1 fact after persist failure')
  assert.equal(persistedSnap.ledger.facts.length, 1)

  // Retry on SAME engine after write recovers -> BOTH live and restored MUST have 2 facts!
  kernel.partitionEvidence({ context: ctx, receipts: [r1, r2] })
  assert.equal(kernel.ledger.size, 2)
  assert.equal(persistedSnap.ledger.facts.length, 2, 'R3 P1: retry after persist failure must persist fact 2')
  const reopenedKernel = AssuranceKernel.restore(persistedSnap, { pack })
  assert.equal(reopenedKernel.ledger.size, 2, 'R3 P1: reopened kernel must match live ledger (2 facts)')

  // Inject write failure on soft-block counter increment -> live counter MUST roll back to 0!
  const sbKey = kernel.softBlockKeyFor({ context: ctx, proposalHash: 'p_tx' })
  failNextWrite = true
  assert.throws(
    () => kernel.evaluateGates({ context: ctx, proposalHash: 'p_tx', recordSoftBlock: true }),
    /INJECTED_PERSIST_FAILURE/,
  )
  assert.equal(kernel.softBlocksUsedFor(sbKey), 0, 'R3 P1: soft-block counter must roll back on persist failure')
  // Retry succeeds and persists 1
  const gOk = kernel.evaluateGates({ context: ctx, proposalHash: 'p_tx', recordSoftBlock: true })
  assert.equal(gOk.softBlocksUsed, 1)
  assert.equal(AssuranceKernel.restore(persistedSnap, { pack }).softBlocksUsedFor(sbKey), 1)

  // 3. UnitFlowEngine accepts maxWorkReturns: 0 cleanly
  const ref0 = createReferenceHost({})
  const eng0 = new UnitFlowEngine({
    host: ref0.host,
    workflowId: 'wf_r3_zero_rework',
    config: {
      projectRoot: '/workspace',
      provider: 'p',
      model: 'm',
      transport: 'direct',
      maxWorkReturns: 0,
      direct: { durable: true, runtime: { modules: ['state'] } },
      supervision: true,
      revision: { policy: { objective: 'Test', requirements: [{ id: 'r1', text: 'Test' }] } },
    },
  })
  assert.equal(eng0.config.maxWorkReturns, 0)
})

test('W2 Anti-Breakage Shield: pre-rework checkpoint captures baseline, injects Cycle 2+ convergence context, and rolls back strict rework regression while preserving FAILED', async () => {
  const store = new CandidateSnapshotStore({ contractRev: 1, accRev: 1 })
  let activeTree = 'X0_GOOD'
  const snapshots = new Map()
  const driver = {
    captureCandidate(meta = {}) {
      const snap = {
        id: `snap_${activeTree}_${snapshots.size}`,
        ok: true,
        provenanceValid: true,
        integrityDigest: `digest_${activeTree}`,
        treeContent: activeTree,
        meta,
      }
      snapshots.set(snap.id, snap)
      return snap
    },
    async restoreCandidate(snap) {
      activeTree = snap.treeContent
      return { ok: true, provenanceValid: true, integrityDigest: snap.integrityDigest }
    },
    revalidateCandidate(snap) {
      const matched = activeTree === snap.treeContent
      return {
        ok: matched,
        provenanceValid: matched,
        observedDigest: `digest_${activeTree}`,
      }
    },
  }
  const runner = {
    v3CandidateStore: store,
    v3FalsificationLedger: new FalsificationLedger({ snapshotGeneration: 0 }),
    v3Telemetry: {},
    host: { workspace: { incrementalSnapshotter: driver } },
    config: { v3Dynamics: { falsificationLedger: true } },
  }
  const report = { taskId: 'unit_leaf_1' }
  const cleanPartition = {
    untaintedProductionFiles: ['src/app.py'],
    addedProductionLines: 12,
    existingSuiteExemption: {
      passedCount: 1,
      runs: [{ callId: 'c1', command: 'pytest tests/test_app.py' }],
    },
    unresolvedLocalFailures: [],
  }
  const cycle1Review = {
    verdict: 'RETURN',
    reason: 'Missing secondary log line.',
    issues: [{
      item: 'Missing log line',
      path: '/submission/summary',
      expected: 'Emit final log line',
      observed: 'Not written',
      correction: 'WORK',
    }],
  }

  // 1. Cycle 1 -> Rework handoff captures X0 pre-rework checkpoint & appends [W2_REWORK_BASELINE]
  const fb = prepareWorkHandoff({
    runner,
    report,
    review: cycle1Review,
    baseFeedback: 'Please fix log line',
    auditTaintPartition: cleanPartition,
    executedAuditTools: [],
    priorWorkReturns: 0,
    workspaceAuditSnapshot: { deliveryManifestDigest: 'd_x0' },
    v3Telemetry: runner.v3Telemetry,
  })
  assert.ok(fb.includes('[W2_REWORK_BASELINE]'), 'Handoff must inject [W2_REWORK_BASELINE]')
  assert.ok(fb.includes('pytest tests/test_app.py'), 'Baseline must list passing unmodified suite')
  assert.equal(store.preReworkCheckpoints.length, 1)
  assert.equal(store.bestCandidate, null, 'Theorem B.6: RETURN checkpoint must NEVER populate ACCEPT-certified S_best')

  // 2. Rework mutates tree and breaks unmodified repository tests (X2_BROKEN)
  activeTree = 'X2_BROKEN'
  const regressedPartition = {
    untaintedProductionFiles: ['src/app.py'],
    addedProductionLines: 20,
    existingSuiteExemption: { passedCount: 0, runs: [] },
    unresolvedLocalFailures: [{ command: 'pytest tests/test_app.py', attribution: 'REGRESSION', excerpt: '1 failed' }],
  }

  // Cycle 2+ reviewCycle enrichment exposes priorAuditIssues + reworkRegressionSignal
  const enriched = enrichReviewCycleForConvergence(
    { priorWorkReturns: 1, maxWorkReturns: 2, workReturnsRemaining: 1 },
    { runner, taskId: 'unit_leaf_1', auditTaintPartition: regressedPartition },
  )
  assert.equal(enriched.priorAuditIssues.length, 1)
  assert.equal(enriched.priorAuditIssues[0].item, 'Missing log line')
  assert.equal(enriched.reworkRegressionSignal?.regressed, true)

  // 3. Non-regression case (all repo tests still green, 0 failing probes) MUST NOT roll back!
  const noRollback = await attemptW2StrictRegressionRollback({
    runner,
    report,
    auditTaintPartition: cleanPartition,
    executedAuditTools: [],
    v3Telemetry: runner.v3Telemetry,
  })
  assert.equal(noRollback.rolledBack, false)
  assert.equal(activeTree, 'X2_BROKEN', 'Non-regressed candidate must NOT trigger rollback')

  // 4. Exhaustion with strict untainted regression rolls back workspace to X0_GOOD while caller preserves FAILED!
  const rb = await attemptW2StrictRegressionRollback({
    runner,
    report,
    auditTaintPartition: regressedPartition,
    executedAuditTools: [{ name: 'host_probe', value: { exitCode: 1, provenanceTier: 'REPO_NATIVE_TEST' } }],
    v3Telemetry: runner.v3Telemetry,
  })
  assert.equal(rb.rolledBack, true)
  assert.equal(rb.provenanceFailed, false)
  assert.equal(activeTree, 'X0_GOOD', 'Workspace must atomically restore to cleaner X0_GOOD')
  assert.ok(rb.note.includes('[W2_REWORK_REGRESSION_ROLLBACK]'))
  assert.ok(rb.note.includes('truthfully committing FAILED'))
  assert.equal(runner.v3Telemetry.w2RegressedReworkRollbacks, 1)

  // 5. Contract revision invalidation clears pre-rework checkpoints (no stale cross-revision rollback)
  store.invalidateOnRevision(2, 1, 'CONTRACT_REBASELINED')
  assert.equal(store.latestPreReworkCheckpoint('unit_leaf_1'), null)
  const postRev = store.findStrictRegressionRollbackTarget({
    taskId: 'unit_leaf_1',
    currentUnresolvedLocalFailureCount: 2,
  })
  assert.equal(postRev.shouldRollback, false)
})

test('Astra W2 P0/P1/P2 Counterexamples: X0 vs broken X2 disqualification, null/synthetic non-regression, attemptId scoping, multi-cycle issue accumulation, and rollbackReceipt', async () => {
  const store = new CandidateSnapshotStore({ contractRev: 1, accRev: 1 })
  let activeTree = 'X0_GOOD'
  const driver = {
    currentIntegrityDigest: () => `digest_${activeTree}`,
    captureCandidate: (meta = {}) => ({
      id: `snap_${activeTree}`,
      ok: true,
      provenanceValid: true,
      integrityDigest: `digest_${activeTree}`,
      treeContent: activeTree,
      meta,
    }),
    async restoreCandidate(snap) {
      activeTree = snap.treeContent
      return { ok: true, provenanceValid: true, integrityDigest: snap.integrityDigest }
    },
    revalidateCandidate(snap) {
      const matched = activeTree === snap.treeContent
      return { ok: matched, provenanceValid: matched, observedDigest: `digest_${activeTree}` }
    },
  }
  const runner = {
    v3CandidateStore: store,
    v3Telemetry: {},
    host: { workspace: { incrementalSnapshotter: driver } },
    config: { v3Dynamics: { falsificationLedger: false } },
  }
  const reportA = { taskId: 'u1', attemptId: 'att_1' }

  // Cycle 1: X0_GOOD has 1 passing suite (with rawCommand preserving cd + env)
  const fb1 = prepareWorkHandoff({
    runner,
    report: reportA,
    review: { verdict: 'RETURN', issues: [{ item: 'Issue C1', path: '/a', expected: 'e1', observed: 'o1', correction: 'WORK' }] },
    auditTaintPartition: {
      existingSuiteExemption: {
        passedCount: 1,
        runs: [{ callId: 'c1', command: '@cwd=backend unittest tests.test_auth', rawCommand: 'cd backend && PYTHONPATH=src python -m unittest tests.test_auth' }],
      },
      unresolvedLocalFailures: [],
    },
    priorWorkReturns: 0,
  })
  assert.ok(fb1.includes('cd backend && PYTHONPATH=src python -m unittest tests.test_auth'), 'P2-11: raw executable command must be preserved in [W2_REWORK_BASELINE]')

  // Cycle 2: X2_BROKEN has 2 duplicate cumulative passes of same command
  activeTree = 'X2_BROKEN'
  prepareWorkHandoff({
    runner,
    report: reportA,
    review: { verdict: 'RETURN', issues: [{ item: 'Issue C2', path: '/b', expected: 'e2', observed: 'o2', correction: 'WORK' }] },
    auditTaintPartition: {
      existingSuiteExemption: {
        passedCount: 2,
        runs: [
          { callId: 'c1', command: '@cwd=backend unittest tests.test_auth' },
          { callId: 'c2', command: '@cwd=backend unittest tests.test_auth' },
        ],
      },
      unresolvedLocalFailures: [],
    },
    priorWorkReturns: 1,
  })

  // P2-10: Cycle 3 reviewCycle accumulates BOTH Cycle 1 and Cycle 2 prior issues!
  const rc3 = enrichReviewCycleForConvergence(
    { priorWorkReturns: 2, maxWorkReturns: 2, workReturnsRemaining: 0 },
    { runner, taskId: 'u1', attemptId: 'att_1' },
  )
  assert.equal(rc3.priorAuditIssues.length, 2, 'P2-10: must accumulate issues across cycles')

  // P1-6: Null partition, missing rerun (passedCount=0, unresolved=0), and SYNTHETIC_PROBE failure MUST NOT trigger rollback!
  const rbNull = await attemptW2StrictRegressionRollback({ runner, report: reportA, auditTaintPartition: null })
  assert.equal(rbNull.rolledBack, false)
  const rbMissing = await attemptW2StrictRegressionRollback({
    runner,
    report: reportA,
    auditTaintPartition: { existingSuiteExemption: { passedCount: 0, runs: [] }, unresolvedLocalFailures: [] },
    executedAuditTools: [{ name: 'host_probe', value: { exitCode: 1, provenanceTier: 'SYNTHETIC_PROBE' } }],
  })
  assert.equal(rbMissing.rolledBack, false, 'P1-6: missing rerun + synthetic probe failure must NOT trigger W2 rollback')
  assert.equal(activeTree, 'X2_BROKEN')

  // P1-8: Different attemptId MUST NOT see att_1 checkpoints!
  const rbOtherAttempt = await attemptW2StrictRegressionRollback({
    runner,
    report: { taskId: 'u1', attemptId: 'att_2' },
    auditTaintPartition: { existingSuiteExemption: { passedCount: 0, runs: [] }, unresolvedLocalFailures: [{ attribution: 'REGRESSION' }] },
  })
  assert.equal(rbOtherAttempt.rolledBack, false, 'P1-8: checkpoints must not cross attemptId')

  // P0-1 + P0-2: X4 reproduces failure on X2_BROKEN's exact tree -> MUST disqualify X2_BROKEN, restore X0_GOOD, and emit rollbackReceipt!
  const rbReal = await attemptW2StrictRegressionRollback({
    runner,
    report: reportA,
    auditTaintPartition: { existingSuiteExemption: { passedCount: 0, runs: [] }, unresolvedLocalFailures: [{ attribution: 'REGRESSION' }] },
    v3Telemetry: runner.v3Telemetry,
  })
  assert.equal(rbReal.rolledBack, true, 'P0-1: must disqualify broken X2_BROKEN and roll back to X0_GOOD')
  assert.equal(activeTree, 'X0_GOOD')
  assert.equal(rbReal.rollbackReceipt?.preRollbackDigest, 'digest_X2_BROKEN')
  assert.equal(rbReal.rollbackReceipt?.postRollbackIntegrityDigest, 'digest_X0_GOOD')
})

// ============================================================================
// Option 1 + Option 2 (Clean-Slate Retry + Blinded Pairwise Selector) Tests
// ============================================================================
test('Option 2 Clean-Slate Select E2E: restores w_0 before clean-slate Attempt 2, enforces receipt isolation, blinds A/B, and restores winning S0 with live SHA & digest verification', async () => {
  const {
    CandidateSnapshotStore,
    evaluateMechanicalCandidateDominance,
    prepareWorkHandoff,
  } = await import('../index.mjs')
  const { commitWithPermit } = await import('../engine/runtime/supervision-runtime.mjs')

  // 1. Unit check: Option 1 prepareWorkHandoff safeguard (vague / gate-block never enters transferable scope)
  const { FalsificationLedger } = await import('../index.mjs')
  const guardLedger = new FalsificationLedger({ snapshotGeneration: 0 })
  prepareWorkHandoff({
    runner: { v3FalsificationLedger: guardLedger, config: { v3Dynamics: { falsificationLedger: true } } },
    report: { taskId: 'u_opt1', attemptId: 'att_opt1' },
    review: {
      verdict: 'RETURN',
      reason: 'Gate blocked',
      issues: [
        { path: '/verdict', item: 'audit_gate_block', reason: 'gate block', expected: 'pass gate', observed: 'blocked', correction: 'WORK' },
        { path: '/submission', item: 'vague_item', reason: 'vague', expected: '', observed: '', correction: 'WORK' },
        { path: '/submission', item: 'concrete_bug', reason: 'wrong status', expected: 'returns 404', observed: 'returns 200', correction: 'WORK' },
      ],
    },
  })
  const transferable = guardLedger.activeEntries('u_opt1').filter(e => e.scope === 'transferable')
  assert.equal(transferable.length, 1, 'Option-1 safeguard: only concrete expected+observed non-gate issue promotes to transferable')
  assert.match(transferable[0].statement, /concrete_bug/)

  // 2. Unit check: mechanical dominance
  const domA = evaluateMechanicalCandidateDominance(
    { partitionAvailable: true, existingSuitePassedCount: 2, unresolvedLocalFailureCount: 0, failedRepoNativeProbeCount: 0 },
    { partitionAvailable: true, existingSuitePassedCount: 0, unresolvedLocalFailureCount: 1, failedRepoNativeProbeCount: 0 },
  )
  assert.equal(domA.winner, 'A')
  const domTie = evaluateMechanicalCandidateDominance(
    { partitionAvailable: true, existingSuitePassedCount: 1, unresolvedLocalFailureCount: 0, failedRepoNativeProbeCount: 0 },
    { partitionAvailable: true, existingSuitePassedCount: 1, unresolvedLocalFailureCount: 0, failedRepoNativeProbeCount: 0 },
  )
  assert.equal(domTie.winner, 'TIE_OR_INCOMPARABLE')

  // 3. Unit check: commitWithPermit live-digest consumption check (Astra P0-2)
  assert.throws(
    () => commitWithPermit({
      runner: { host: { workspace: { incrementalSnapshotter: { currentIntegrityDigest: () => 'live_mismatch' } } } },
      state: { revision: 1, graph: { state: {} } },
      report: {},
      committedResult: {},
      permit: null,
      checkMeta: { deliveredTreeDigest: 'expected_digest' },
    }),
    err => err?.code === 'KERNEL_COMMIT_LIVE_DIGEST_MISMATCH',
    'commitWithPermit must throw KERNEL_COMMIT_LIVE_DIGEST_MISMATCH when live workspace digest diverges',
  )

  // 4. Full E2E Clean-Slate Select workflow (S0 wins & is restored onto disk!)
  const hub = createMemoryHandoffHub()
  const files = { 'src/app.txt': 'base_w0\n' }
  const snapStore = new Map()
  let snapSeq = 0
  let ref = null
  const syncWorkspaceBlobs = () => {
    if (!ref?.workspaceBlobs) return
    for (const [k, v] of Object.entries(files)) ref.workspaceBlobs.writeBytes(k, Buffer.from(v, 'utf8'))
  }
  const digestFiles = () => sha256(JSON.stringify(Object.entries(files).sort()))
  const mockSnapDriver = {
    currentIntegrityDigest: () => digestFiles(),
    captureBaseline: (meta = {}) => mockSnapDriver.captureCandidate({ ...meta, isBaseline: true }),
    captureCandidate: (meta = {}) => {
      const id = `snap_${++snapSeq}`
      const integrityDigest = digestFiles()
      snapStore.set(id, structuredClone(files))
      return { ok: true, provenanceValid: true, id, integrityDigest, meta }
    },
    restoreCandidate: async snap => {
      const saved = snapStore.get(snap.id)
      if (!saved) return { ok: false, provenanceValid: false, errorCode: 'PROVENANCE_FAILED' }
      for (const k of Object.keys(files)) delete files[k]
      Object.assign(files, structuredClone(saved))
      syncWorkspaceBlobs()
      return { ok: true, provenanceValid: true, snapshotId: snap.id, integrityDigest: digestFiles() }
    },
    revalidateCandidate: snap => {
      const cur = digestFiles()
      const matched = cur === snap.integrityDigest
      return { ok: matched, provenanceValid: matched, expectedDigest: snap.integrityDigest, observedDigest: cur }
    },
  }

  let partitionCalls = 0
  const pack = {
    id: 'clean-slate-test-pack',
    partitioner: {
      partition({ snapshot, receipts }) {
        partitionCalls++
        const hasFail = (receipts ?? []).some(r => r.outcome === 'FAILED')
        const hasPass = (receipts ?? []).some(r => r.outcome === 'RETURNED' && r.name === 'host_verify')
        return {
          partition: {
            existingSuiteExemption: {
              passedCount: hasPass && !hasFail ? 1 : 0,
              runs: hasPass && !hasFail ? [{ callId: 'c_ok', command: 'verify_suite' }] : [],
            },
            unresolvedLocalFailures: hasFail ? [{ command: 'verify_suite', attribution: 'REGRESSION', excerpt: 'failed' }] : [],
            addedProductionLines: 1,
          },
          facts: [],
        }
      },
    },
    gateEvaluator: {
      evaluate({ review, executedTools }) {
        // Verify losing candidate's failing probe was filtered out when winner is selected!
        const failedProbe = (executedTools ?? []).find(t => t?.value?.exitCode && t.value.exitCode !== 0)
        if (review?.verdict === 'ACCEPT' && failedProbe) {
          return { findings: [{ code: 'STALE_LOSER_PROBE_LEAKED', severity: 'HARD', reason: 'Losing candidate failed probe leaked into winner gate!' }] }
        }
        return { findings: [] }
      },
    },
  }

  ref = createReferenceHost({
    sessionId: 'sess_cs_s0win',
    capabilities: { nativePreplanner: false, userQuestions: true, roleHandoff: true },
    roleHandoff: hub.port,
    assurance: pack,
    workspaceFiles: files,
    sessionUserMessages: [{ id: 'u_cs', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Update src/app.txt cleanly.' }] }],
    nativeTools: [{ name: 'host_verify', description: 'Verify', effects: ['work'], parameters: { type: 'object', properties: {} } }],
    askUser: async () => ({ selected: ['auto_start'] }),
    llmComplete: async () => { throw new Error('No direct LLM expected') },
  })
  // Wire mockSnapDriver + auditDiffSnapshot onto a shallow host clone (bindHost freezes ref.host.workspace)
  let skippedExports = 0
  const hostWithSnap = {
    ...ref.host,
    workspace: {
      ...ref.host.workspace,
      incrementalSnapshotter: mockSnapDriver,
      auditDiffSnapshot: ({ skipIntermediateExport = false } = {}) => {
        if (skipIntermediateExport) skippedExports++
        const cur = files['src/app.txt'] ?? ''
        return {
          available: true,
          provenanceValid: true,
          snapshotDigest: digestFiles(),
          changedFileCount: cur === 'base_w0\n' ? 0 : 1,
          changedFiles: cur === 'base_w0\n' ? [] : [{ path: 'src/app.txt', status: 'M', sha256: sha256(cur) }],
          diffPreview: `diff --git a/src/app.txt b/src/app.txt\n-base_w0\n+${cur}`,
        }
      },
    },
  }

  const eng = new UnitFlowEngine({
    host: hostWithSnap,
    workflowId: 'wf_cs_s0win',
    unitWorkflowVersion: 2,
    config: {
      projectRoot: '/workspace', model: 'ext', provider: 'p', transport: 'direct', allowedTools: ['host_verify'],
      maxRequestsPerTask: 6, maxOutputTokens: 1024, supervision: true, supervisionContext: 'reports',
      maxWorkReturns: 1,
      v3Dynamics: {
        visibilityProfile: 'strict-v3',
        candidateSnapshots: true,
        reworkStrategy: 'clean-slate-select',
        hardAuditGate: true,
        deterministicTaskReporter: true,
      },
      direct: { durable: true, runtime: { modules: ['filesystem', 'state'] } },
      revision: { policy: { objective: 'Update app', requirements: [{ id: 'req_v1', text: 'Update src/app.txt' }] } },
    },
  })
  eng.v3CandidateStore = new CandidateSnapshotStore()
  eng.v3Telemetry = { enabled: true }
  const orch = new UnitFlowOrchestrator(eng)
  eng.controller = 'sess_cs_s0win'

  // Preplan -> approve -> route EXECUTE
  await orch.control('sess_cs_s0win', 'start'); await orch.drive('sess_cs_s0win')
  hub.deliver(hub.offerLog.at(-1).handoffId, { result: makeRootProposal('CleanSlateWin') })
  await orch.control('sess_cs_s0win', 'continue'); await orch.drive('sess_cs_s0win')
  hub.deliver(hub.offerLog.at(-1).handoffId, { result: { verdict: 'APPROVE', reason: 'Ok' } })
  await orch.control('sess_cs_s0win', 'continue'); await orch.drive('sess_cs_s0win')
  hub.deliver(hub.offerLog.at(-1).handoffId, { result: { action: 'EXECUTE', reason: 'Direct' } })
  await orch.control('sess_cs_s0win', 'continue'); await orch.drive('sess_cs_s0win')

  // Cycle 1 executor (S0): modifies src/app.txt to good_s0 and passes host_verify
  const exec1Offer = hub.offerLog.at(-1)
  assert.equal(exec1Offer.role, 'executor')
  files['src/app.txt'] = 'good_s0\n'
  syncWorkspaceBlobs()
  const s0Sha = sha256('good_s0\n')
  hub.deliver(exec1Offer.handoffId, {
    result: {
      outcome: 'PASS', summary: 'S0 implemented cleanly',
      artifacts: [{ kind: 'artifact', ref: 'src/app.txt', sha256: s0Sha }],
      executionReport: {
        workHistory: ['Updated src/app.txt to good_s0'],
        results: [{ criterion: 'Update src/app.txt', result: 'ok', artifactRefs: ['src/app.txt'], testIds: ['t_s0'] }],
        directories: [],
        tests: [{ id: 't_s0', criterion: 'Update src/app.txt', status: 'PASS', expected: 'ok', observed: 'S0_PASS', callId: 'c_s0', quote: 'S0_PASS' }],
        limitations: [],
        verification: [{ requirementId: 'req_v1', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'src/app.txt', environment: 'sb', testIds: ['t_s0'], limits: [], conclusion: 'ok' }],
      },
    },
    toolEvents: [
      { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'c_s0', name: 'host_verify', arguments: '{}' } },
      { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'c_s0', name: 'host_verify', content: 'S0_PASS', isError: false } },
    ],
  })
  await orch.control('sess_cs_s0win', 'continue'); await orch.drive('sess_cs_s0win')

  // Cycle 1 result_check: returns RETURN(WORK) (simulating false rejection of S0!)
  const chk1Offer = hub.offerLog.at(-1)
  assert.equal(chk1Offer.role, 'result_check')
  hub.deliver(chk1Offer.handoffId, {
    result: {
      verdict: 'RETURN',
      reason: 'Double check edge case handling.',
      issues: [{ path: '/submission/summary', item: 'edge_case', reason: 'Missing edge check', expected: 'handle empty input gracefully', observed: 'no check in src/app.txt', correction: 'WORK' }],
    },
  })
  await orch.control('sess_cs_s0win', 'continue'); await orch.drive('sess_cs_s0win')

  // VERIFY Clean-Slate invariants right before Attempt 2!
  assert.equal(files['src/app.txt'], 'base_w0\n', 'Clean-Slate invariant: workspace MUST be atomically restored to w_0 before Attempt 2!')
  const exec2Offer = hub.offerLog.at(-1)
  assert.equal(exec2Offer.role, 'executor', 'Clean-Slate invariant: Attempt 2 MUST run as executor (NOT result_work)!')
  const exec2PayloadStr = JSON.stringify(exec2Offer.input ?? exec2Offer)
  assert.ok(!exec2PayloadStr.includes('good_s0'), 'Anti-anchoring invariant: Attempt 2 must NOT see S0 code/submission!')
  assert.ok(!exec2PayloadStr.includes('c_s0'), 'Receipt isolation invariant: Attempt 2 must NOT see S0 callIds!')
  assert.equal(eng.v3Telemetry.cleanSlateRetries, 1)

  // Cycle 2 executor (S1): writes inferior bad_s1 and fails host_verify!
  files['src/app.txt'] = 'bad_s1\n'
  syncWorkspaceBlobs()
  const s1Sha = sha256('bad_s1\n')
  hub.deliver(exec2Offer.handoffId, {
    result: {
      outcome: 'PASS', summary: 'S1 attempt',
      artifacts: [{ kind: 'artifact', ref: 'src/app.txt', sha256: s1Sha }],
      executionReport: {
        workHistory: ['Updated src/app.txt to bad_s1'],
        results: [{ criterion: 'Update src/app.txt', result: 'ok', artifactRefs: ['src/app.txt'], testIds: ['t_s1'] }],
        directories: [],
        tests: [{ id: 't_s1', criterion: 'Update src/app.txt', status: 'PASS', expected: 'ok', observed: 'S1_PARTIAL', callId: 'c_s1_ok', quote: 'S1_PARTIAL' }],
        limitations: [],
        verification: [{ requirementId: 'req_v1', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'src/app.txt', environment: 'sb', testIds: ['t_s1'], limits: [], conclusion: 'ok' }],
      },
    },
    toolEvents: [
      { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'c_s1_fail', name: 'host_verify', arguments: '{}' } },
      { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'c_s1_fail', name: 'host_verify', content: 'FAIL', isError: true } },
      { seq: 2, time: Date.now(), type: 'tool/call', data: { callId: 'c_s1_ok', name: 'host_verify', arguments: '{}' } },
      { seq: 3, time: Date.now(), type: 'tool/result', data: { callId: 'c_s1_ok', name: 'host_verify', content: 'S1_PARTIAL', isError: false } },
    ],
  })
  await orch.control('sess_cs_s0win', 'continue'); await orch.drive('sess_cs_s0win')

  // Cycle 2 result_check: receives blinded pairwiseTournament!
  const chk2Offer = hub.offerLog.at(-1)
  assert.equal(chk2Offer.role, 'result_check')
  const tournament = chk2Offer.input?.pairwiseTournament
  assert.equal(tournament?.active, true, 'Cycle 2 result_check MUST receive pairwiseTournament.active=true')
  // Astra P1-2: top-level review input MUST be strictly blinded (zero S1-identifying leakage outside pairwiseTournament!)
  assert.equal(chk2Offer.input?.workspaceAuditSnapshot?.blindedByPairwiseTournament, true, 'P1-2: top-level workspaceAuditSnapshot must be blinded')
  assert.equal(chk2Offer.input?.auditTaintPartition?.blindedByPairwiseTournament, true, 'P1-2: top-level auditTaintPartition must be blinded')
  assert.equal(chk2Offer.input?.submission?.outcome, 'PENDING_TOURNAMENT_SELECTION', 'P1-2: top-level submission must be neutral')
  assert.equal(chk2Offer.input?.programValidation, undefined, 'P1-2: S1 programValidation must be omitted during blinded tournament')
  assert.equal(chk2Offer.input?.acceptanceContext, undefined, 'P1-2: S1 acceptanceContext must be omitted during blinded tournament')
  const topWithoutTournament = JSON.stringify({ ...chk2Offer.input, pairwiseTournament: undefined })
  assert.ok(!topWithoutTournament.includes('bad_s1'), 'P1-2: S1 diff/code must NOT appear outside pairwiseTournament')
  const s0Slot = tournament.candidates.A.diffPreview.includes('good_s0') ? 'A' : 'B'
  const s1Slot = s0Slot === 'A' ? 'B' : 'A'
  assert.equal(tournament.mechanicalDominance.winner, s0Slot, 'Mechanical dominance must favor passing S0 over failing S1')

  // Select S0 slot with ACCEPT + include BOTH a passing probe on s0Slot and a failing probe on s1Slot (must filter out loser's failed probe!)
  hub.deliver(chk2Offer.handoffId, {
    result: {
      verdict: 'ACCEPT',
      selectedCandidate: s0Slot,
      reason: `Candidate ${s0Slot} passes cleanly while Candidate ${s1Slot} fails verification.`,
      issues: [],
    },
    toolEvents: [
      { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'p_win', name: 'host_probe_candidate', arguments: JSON.stringify({ candidate: s0Slot }) } },
      { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'p_win', name: 'host_probe_candidate', content: JSON.stringify({ candidate: s0Slot, exitCode: 0, provenanceTier: 'REPO_NATIVE_TEST' }), isError: false } },
      { seq: 2, time: Date.now(), type: 'tool/call', data: { callId: 'p_lose', name: 'host_probe_candidate', arguments: JSON.stringify({ candidate: s1Slot }) } },
      { seq: 3, time: Date.now(), type: 'tool/result', data: { callId: 'p_lose', name: 'host_probe_candidate', content: JSON.stringify({ candidate: s1Slot, exitCode: 1, provenanceTier: 'REPO_NATIVE_TEST' }), isError: false } },
    ],
  })
  await orch.control('sess_cs_s0win', 'continue')
  const driveOut = await orch.drive('sess_cs_s0win')

  // VERIFY FINAL DELIVERED STATE: COMPLETE, S0 restored onto disk, skipIntermediateExport used on S0 restore!
  const finalStatus = orch.status('sess_cs_s0win')
  assert.equal(finalStatus.phase, 'COMPLETE', `Workflow must finish COMPLETE after restoring winning S0; v3Tel=${JSON.stringify(eng.v3Telemetry)} files=${JSON.stringify(files)}`)
  assert.equal(files['src/app.txt'], 'good_s0\n', 'Winning S0 MUST be restored onto disk!')
  assert.equal(skippedExports, 1, 'skipIntermediateExport: true must be passed when re-snapshotting restored S0')
  assert.equal(eng.v3Telemetry.cleanSlateTournament?.selectedOrigin, 'S0')
  assert.equal(eng.v3Telemetry.cleanSlateTournament?.selectedSlot, s0Slot)
  assert.equal(eng.v3Telemetry.cleanSlateTournament?.deliveredTreeDigest, digestFiles())
  assert.ok(partitionCalls >= 3)

  // Verify schema rejects missing selectedCandidate when pairwiseTournament.active === true
  const { validateReview } = await import('../engine/runtime/review-feedback.mjs')
  assert.throws(
    () => validateReview('result_check', { verdict: 'ACCEPT', reason: 'Looks good', issues: [] }, { pairwiseTournament: { active: true } }),
    err => err?.code === 'REVIEW_TOURNAMENT_SELECTION_REQUIRED',
    'validateReview must require selectedCandidate during active pairwiseTournament',
  )
})

test('Option 2 Clean-Slate Select Theorem B.6: defective winning candidate with RETURN(WORK) on Cycle 2 commits FAILED (never false PASS)', async () => {
  const { CandidateSnapshotStore } = await import('../index.mjs')
  const hub = createMemoryHandoffHub()
  const files = { 'src/app.txt': 'base_w0\n' }
  const snapStore = new Map()
  let snapSeq = 0
  let ref = null
  const syncWorkspaceBlobs = () => {
    if (!ref?.workspaceBlobs) return
    for (const [k, v] of Object.entries(files)) ref.workspaceBlobs.writeBytes(k, Buffer.from(v, 'utf8'))
  }
  const digestFiles = () => sha256(JSON.stringify(Object.entries(files).sort()))
  const mockSnapDriver = {
    currentIntegrityDigest: () => digestFiles(),
    captureBaseline: (meta = {}) => mockSnapDriver.captureCandidate({ ...meta, isBaseline: true }),
    captureCandidate: (meta = {}) => {
      const id = `snap_${++snapSeq}`
      const integrityDigest = digestFiles()
      snapStore.set(id, structuredClone(files))
      return { ok: true, provenanceValid: true, id, integrityDigest, meta }
    },
    restoreCandidate: async snap => {
      const saved = snapStore.get(snap.id)
      if (!saved) return { ok: false, provenanceValid: false, errorCode: 'PROVENANCE_FAILED' }
      for (const k of Object.keys(files)) delete files[k]
      Object.assign(files, structuredClone(saved))
      syncWorkspaceBlobs()
      return { ok: true, provenanceValid: true, snapshotId: snap.id, integrityDigest: digestFiles() }
    },
    revalidateCandidate: snap => {
      const cur = digestFiles()
      const matched = cur === snap.integrityDigest
      return { ok: matched, provenanceValid: matched, expectedDigest: snap.integrityDigest, observedDigest: cur }
    },
  }
  const pack = {
    id: 'clean-slate-b6-pack',
    partitioner: {
      partition: () => ({
        partition: {
          existingSuiteExemption: { passedCount: 0, runs: [] },
          unresolvedLocalFailures: [{ command: 'verify_suite', attribution: 'REGRESSION', excerpt: 'still failing' }],
          addedProductionLines: 1,
        },
        facts: [],
      }),
    },
    gateEvaluator: { evaluate: () => ({ findings: [] }) },
  }
  ref = createReferenceHost({
    sessionId: 'sess_cs_b6',
    capabilities: { nativePreplanner: false, userQuestions: true, roleHandoff: true },
    roleHandoff: hub.port,
    assurance: pack,
    workspaceFiles: files,
    sessionUserMessages: [{ id: 'u_b6', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Fix src/app.txt.' }] }],
    nativeTools: [{ name: 'host_verify', description: 'Verify', effects: ['work'], parameters: { type: 'object', properties: {} } }],
    askUser: async () => ({ selected: ['auto_start'] }),
    llmComplete: async () => { throw new Error('No direct LLM expected') },
  })
  const hostWithSnap = {
    ...ref.host,
    workspace: {
      ...ref.host.workspace,
      incrementalSnapshotter: mockSnapDriver,
      auditDiffSnapshot: () => ({
        available: true,
        provenanceValid: true,
        snapshotDigest: digestFiles(),
        changedFileCount: 1,
        changedFiles: [{ path: 'src/app.txt', status: 'M', sha256: sha256(files['src/app.txt']) }],
        diffPreview: `diff --git a/src/app.txt b/src/app.txt\n-base_w0\n+${files['src/app.txt']}`,
      }),
    },
  }
  const eng = new UnitFlowEngine({
    host: hostWithSnap,
    workflowId: 'wf_cs_b6',
    unitWorkflowVersion: 2,
    config: {
      projectRoot: '/workspace', model: 'ext', provider: 'p', transport: 'direct', allowedTools: ['host_verify'],
      maxRequestsPerTask: 6, maxOutputTokens: 1024, supervision: true, supervisionContext: 'reports',
      maxWorkReturns: 1,
      v3Dynamics: { visibilityProfile: 'strict-v3', candidateSnapshots: true, reworkStrategy: 'clean-slate-select', hardAuditGate: true, deterministicTaskReporter: true },
      direct: { durable: true, runtime: { modules: ['filesystem', 'state'] } },
      revision: { policy: { objective: 'Fix app', requirements: [{ id: 'req_v1', text: 'Fix src/app.txt' }] } },
    },
  })
  eng.v3CandidateStore = new CandidateSnapshotStore()
  eng.v3Telemetry = { enabled: true }
  const orch = new UnitFlowOrchestrator(eng)
  eng.controller = 'sess_cs_b6'
  await orch.control('sess_cs_b6', 'start'); await orch.drive('sess_cs_b6')
  hub.deliver(hub.offerLog.at(-1).handoffId, { result: makeRootProposal('B6') })
  await orch.control('sess_cs_b6', 'continue'); await orch.drive('sess_cs_b6')
  hub.deliver(hub.offerLog.at(-1).handoffId, { result: { verdict: 'APPROVE', reason: 'Ok' } })
  await orch.control('sess_cs_b6', 'continue'); await orch.drive('sess_cs_b6')
  hub.deliver(hub.offerLog.at(-1).handoffId, { result: { action: 'EXECUTE', reason: 'Direct' } })
  await orch.control('sess_cs_b6', 'continue'); await orch.drive('sess_cs_b6')

  // S0 (broken)
  files['src/app.txt'] = 'broken_s0\n'; syncWorkspaceBlobs()
  hub.deliver(hub.offerLog.at(-1).handoffId, {
    result: {
      outcome: 'PASS', summary: 'S0', artifacts: [{ kind: 'artifact', ref: 'src/app.txt', sha256: sha256('broken_s0\n') }],
      executionReport: {
        workHistory: ['S0'], results: [{ criterion: 'Fix src/app.txt', result: 'ok', artifactRefs: ['src/app.txt'], testIds: ['t0'] }],
        directories: [], tests: [{ id: 't0', criterion: 'Fix src/app.txt', status: 'PASS', expected: 'ok', observed: 'OK', callId: 'c0', quote: 'OK' }],
        limitations: [], verification: [{ requirementId: 'req_v1', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'src/app.txt', environment: 'sb', testIds: ['t0'], limits: [], conclusion: 'ok' }],
      },
    },
    toolEvents: [
      { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'c0', name: 'host_verify', arguments: '{}' } },
      { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'c0', name: 'host_verify', content: 'OK', isError: false } },
    ],
  })
  await orch.control('sess_cs_b6', 'continue'); await orch.drive('sess_cs_b6')
  // Cycle 1 RETURN(WORK)
  hub.deliver(hub.offerLog.at(-1).handoffId, {
    result: {
      verdict: 'RETURN', reason: 'Still broken',
      issues: [{ path: '/submission/summary', item: 'bug', reason: 'Still fails', expected: 'pass', observed: 'fail', correction: 'WORK' }],
    },
  })
  await orch.control('sess_cs_b6', 'continue'); await orch.drive('sess_cs_b6')
  // S1 (less broken, still defective)
  files['src/app.txt'] = 'less_broken_s1\n'; syncWorkspaceBlobs()
  hub.deliver(hub.offerLog.at(-1).handoffId, {
    result: {
      outcome: 'PASS', summary: 'S1', artifacts: [{ kind: 'artifact', ref: 'src/app.txt', sha256: sha256('less_broken_s1\n') }],
      executionReport: {
        workHistory: ['S1'], results: [{ criterion: 'Fix src/app.txt', result: 'ok', artifactRefs: ['src/app.txt'], testIds: ['t1'] }],
        directories: [], tests: [{ id: 't1', criterion: 'Fix src/app.txt', status: 'PASS', expected: 'ok', observed: 'OK', callId: 'c1', quote: 'OK' }],
        limitations: [], verification: [{ requirementId: 'req_v1', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'src/app.txt', environment: 'sb', testIds: ['t1'], limits: [], conclusion: 'ok' }],
      },
    },
    toolEvents: [
      { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'c1', name: 'host_verify', arguments: '{}' } },
      { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'c1', name: 'host_verify', content: 'OK', isError: false } },
    ],
  })
  await orch.control('sess_cs_b6', 'continue'); await orch.drive('sess_cs_b6')
  // Cycle 2: select S1 slot as less broken, BUT verdict='RETURN' (WORK) -> Theorem B.6 MUST commit outcome='FAILED' while delivering S1!
  const t2 = hub.offerLog.at(-1).input?.pairwiseTournament
  const s1Slot = t2.candidates.A.diffPreview.includes('less_broken_s1') ? 'A' : 'B'
  hub.deliver(hub.offerLog.at(-1).handoffId, {
    result: {
      verdict: 'RETURN',
      selectedCandidate: s1Slot,
      reason: `Candidate ${s1Slot} is closer but still fails contract check.`,
      issues: [{ path: '/submission/summary', item: 'still_buggy', reason: 'Still fails check', expected: 'pass', observed: 'fail', correction: 'WORK' }],
    },
  })
  await orch.control('sess_cs_b6', 'continue'); await orch.drive('sess_cs_b6')
  const outcomes = eng.graph.read().supervision.outcomes
  assert.equal(outcomes.at(-1)?.result?.outcome, 'FAILED', 'Theorem B.6: defective tournament winner MUST commit FAILED (never false PASS)')
  assert.equal(outcomes.at(-1)?.check?.cleanSlateTournament?.selectedOrigin, 'S1')
  assert.equal(outcomes.at(-1)?.check?.cleanSlateTournament?.winnerVerdict, 'RETURN')
  assert.equal(files['src/app.txt'], 'less_broken_s1\n')

  // Astra P0-2, P1-1, P1-7 direct unit checks
  const { buildCleanSlatePitfallBrief, reconcileArtifactsAfterRestore } = await import('../engine/runtime/supervision-runtime.mjs')
  // P1-1: missing unit baseline MUST return null (never session baseline!)
  const unitStore = new CandidateSnapshotStore()
  unitStore.captureBaseline({ captureBaseline: () => ({ ok: true, provenanceValid: true, id: 'session_base', integrityDigest: 'dig_sess' }) })
  unitStore.captureUnitEntryBaseline({ captureCandidate: () => ({ ok: false, provenanceValid: false }) }, { taskId: 'u_child', attemptId: 'att_c' })
  assert.equal(unitStore.getUnitEntryBaseline('u_child', 'att_c'), null, 'P1-1: failed unit baseline capture must NOT fall back to session baseline')
  // P1-7: sanitizer strips bare file.py:42, inline code, toolu_132, and omits observed S0 details
  const brief = buildCleanSlatePitfallBrief({
    issues: [{
      item: 'parse_bug',
      expected: 'Handle empty input cleanly (see parser.py:42 + return parse(x) || false; receipt toolu_132)',
      observed: 'S0 threw ValueError in src/secret_s0_impl.py:99',
      correction: 'WORK',
    }],
  })
  assert.ok(!brief.includes('parser.py:42'), `P1-7: bare file:line leaked: ${brief}`)
  assert.ok(!brief.includes('toolu_132'), `P1-7: toolu receipt leaked: ${brief}`)
  assert.ok(!brief.includes('secret_s0_impl'), `P1-7: observed S0 detail leaked: ${brief}`)
  // P0-2: reconcileArtifactsAfterRestore refreshes restored SHA & drops missing files
  const recRunner = {
    host: {
      storage: {
        evidence: {
          current: (_scope, refObj) => refObj.ref === 'app.py'
            ? { status: 'CHANGED', currentSha256: 'a'.repeat(64) }
            : { status: 'MISSING', currentSha256: null },
        },
      },
    },
  }
  const reconciled = reconcileArtifactsAfterRestore(recRunner, [
    { kind: 'artifact', ref: 'app.py', sha256: 'b'.repeat(64) },
    { kind: 'artifact', ref: 'only_in_s1.py', sha256: 'c'.repeat(64) },
  ])
  assert.deepEqual(reconciled, [{ kind: 'artifact', ref: 'app.py', sha256: 'a'.repeat(64) }], 'P0-2: must refresh restored SHA and drop S1-only missing files')

  // P1-7: acceptanceSnapshot with excludeInitialSegmentSharedContext omits S0 shared-context writes while preserving S1 segment writes
  const { acceptanceSnapshot } = await import('../engine/acceptance-protocol.mjs')
  const fakeState = {
    contexts: {
      nodes: [{ id: 'ctx_1', content: 'initial_ctx', mutable: true, parents: [] }],
      bindings: [{ taskId: 'u1', contexts: ['ctx_1'] }],
    },
    sharedContextHistory: [
      { id: 'ctx_1', revision: 2, content: 'S0_SECRET_IMPL', taskId: 'u1', attemptId: 'att_1', callId: 'c_s0_shared' },
      { id: 'ctx_1', revision: 3, content: 'S1_CLEAN_NOTE', taskId: 'u1', attemptId: 'att_1', callId: 'seg1:c_s1_shared', segmentId: 'seg1' },
    ],
  }
  const snapIsolated = acceptanceSnapshot(
    fakeState,
    { taskId: 'u1', attemptId: 'att_1' },
    { localContext: { inheritedReports: [] } },
    { excludeInitialSegmentSharedContext: true },
  )
  assert.equal(snapIsolated.submissionContext.changes.length, 1, 'P1-7: S0 initial-segment shared-context write must be excluded')
  assert.ok(!JSON.stringify(snapIsolated).includes('S0_SECRET_IMPL'), 'P1-7: S0 shared-context content must not leak into S1 snapshot')
  assert.ok(JSON.stringify(snapIsolated).includes('S1_CLEAN_NOTE'))
})

test('Stage-0 P0 Tournament Symmetry, Frozen slotOrder across REPORT repairs, and 2x2 Isolation Switches (Cell D: T=0, S=0)', async () => {
  const { buildBlindCleanSlateRetryBrief } = await import('../engine/runtime/supervision-runtime.mjs')
  const blindBrief = buildBlindCleanSlateRetryBrief()
  assert.ok(blindBrief.includes('[CLEAN_SLATE_RETRY_BRIEF_BLIND]'))
  assert.ok(!blindBrief.includes('missed the following contract expectations'))

  // Verify lockCleanSlateTournamentSlotOrder freezes slotOrder and tournamentId across repeated calls
  const store = new CandidateSnapshotStore()
  const rec = store.recordCleanSlateCandidate({
    taskId: 'u_slot',
    attemptId: 'att_1',
    snapshot: { ok: true, provenanceValid: true, id: 'snap_s0', integrityDigest: 'd'.repeat(64) },
  })
  assert.equal(rec.recorded, true)
  const firstLock = store.lockCleanSlateTournamentSlotOrder('u_slot', 'att_1', ['S1', 'S0'], 'tourn_abc')
  assert.deepEqual(firstLock, { slotOrder: ['S1', 'S0'], tournamentId: 'tourn_abc' })
  // Second call (simulating REPORT repair re-entering checkResult with flipped digest hash) MUST keep first slotOrder!
  const secondLock = store.lockCleanSlateTournamentSlotOrder('u_slot', 'att_1', ['S0', 'S1'], 'tourn_xyz')
  assert.deepEqual(secondLock, { slotOrder: ['S1', 'S0'], tournamentId: 'tourn_abc' })

  // Full E2E Cell D test: cleanSlateRetryIncludeObjections=false, cleanSlateSelectorIncludeChallenges=false,
  // cleanSlateForcedSlotOrder='S1_FIRST', AND Cycle-1 failed audit probe MUST NOT taint S0's mechanicalDominance!
  const hub = createMemoryHandoffHub()
  const files = { 'src/app.txt': 'baseline\n' }
  const snapshotBlobs = new Map()
  let snapSeq = 0
  let ref = null
  const syncWorkspaceBlobs = () => {
    if (!ref?.workspaceBlobs) return
    for (const [k, v] of Object.entries(files)) ref.workspaceBlobs.writeBytes(k, Buffer.from(v, 'utf8'))
  }
  const digestFiles = () => sha256(JSON.stringify(Object.entries(files).sort(([a], [b]) => a.localeCompare(b))))
  const snapshotDriver = {
    currentIntegrityDigest: () => digestFiles(),
    captureCandidate: (meta = {}) => {
      const id = `snap_${++snapSeq}`
      const dig = digestFiles()
      snapshotBlobs.set(dig, structuredClone(files))
      return { ok: true, provenanceValid: true, id, integrityDigest: dig, changedPaths: ['src/app.txt'], meta }
    },
    captureBaseline(meta = {}) { return this.captureCandidate({ ...meta, isBaseline: true }) },
    restoreCandidate: async snap => {
      const saved = snapshotBlobs.get(snap.integrityDigest)
      if (!saved) return { ok: false, provenanceValid: false, errorCode: 'PROVENANCE_FAILED' }
      for (const k of Object.keys(files)) delete files[k]
      Object.assign(files, structuredClone(saved))
      syncWorkspaceBlobs()
      return { ok: true, provenanceValid: true, snapshotId: snap.id, integrityDigest: digestFiles() }
    },
    revalidateCandidate: snap => ({ ok: digestFiles() === snap.integrityDigest, provenanceValid: digestFiles() === snap.integrityDigest, observedDigest: digestFiles() }),
  }
  const pack = {
    id: 'clean-slate-celld-pack',
    partitioner: {
      partition: () => ({
        partition: {
          existingSuiteExemption: { passedCount: 1, runs: [{ command: 'pytest tests/test_existing.py' }] },
          unresolvedLocalFailures: [],
          addedProductionLines: 1,
        },
        facts: [],
      }),
    },
    gateEvaluator: { evaluate: () => ({ findings: [] }) },
  }
  ref = createReferenceHost({
    sessionId: 'sess_cell_d',
    capabilities: { nativePreplanner: false, userQuestions: true, roleHandoff: true },
    roleHandoff: hub.port,
    assurance: pack,
    workspaceFiles: files,
    sessionUserMessages: [{ id: 'u_cd', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Fix src/app.txt.' }] }],
    nativeTools: [{ name: 'host_verify', description: 'Verify', effects: ['work'], parameters: { type: 'object', properties: {} } }],
    askUser: async () => ({ selected: ['auto_start'] }),
    llmComplete: async () => { throw new Error('No direct LLM expected') },
  })
  const hostWithSnap = {
    ...ref.host,
    workspace: {
      ...ref.host.workspace,
      incrementalSnapshotter: snapshotDriver,
      auditDiffSnapshot: () => ({
        available: true,
        provenanceValid: true,
        changedFileCount: 1,
        snapshotDigest: digestFiles(),
        changedFiles: [{ path: 'src/app.txt', status: 'M', sha256: sha256(files['src/app.txt']) }],
        diffPreview: `--- a/src/app.txt\n+++ b/src/app.txt\n+${files['src/app.txt']}`,
      }),
    },
  }
  const eng = new UnitFlowEngine({
    host: hostWithSnap,
    workflowId: 'wf_cell_d',
    unitWorkflowVersion: 2,
    config: {
      projectRoot: '/workspace', model: 'ext', provider: 'p', transport: 'direct', allowedTools: ['host_verify'],
      maxRequestsPerTask: 6, maxOutputTokens: 1024, supervision: true, supervisionContext: 'reports',
      maxWorkReturns: 1,
      v3Dynamics: {
        visibilityProfile: 'strict-v3',
        candidateSnapshots: true,
        reworkStrategy: 'clean-slate-select',
        cleanSlateRetryIncludeObjections: false,
        cleanSlateSelectorIncludeChallenges: false,
        cleanSlateForcedSlotOrder: 'S1_FIRST',
        hardAuditGate: true,
        deterministicTaskReporter: true,
      },
      direct: { durable: true, runtime: { modules: ['filesystem', 'state'] } },
      revision: { policy: { objective: 'Fix app', requirements: [{ id: 'req_v1', text: 'Fix src/app.txt' }] } },
    },
  })
  eng.v3CandidateStore = new CandidateSnapshotStore()
  eng.v3Telemetry = { enabled: true }
  const orch = new UnitFlowOrchestrator(eng)
  eng.controller = 'sess_cell_d'
  await orch.control('sess_cell_d', 'start'); await orch.drive('sess_cell_d')
  hub.deliver(hub.offerLog.at(-1).handoffId, { result: makeRootProposal('CellD') })
  await orch.control('sess_cell_d', 'continue'); await orch.drive('sess_cell_d')
  hub.deliver(hub.offerLog.at(-1).handoffId, { result: { verdict: 'APPROVE', reason: 'Ok' } })
  await orch.control('sess_cell_d', 'continue'); await orch.drive('sess_cell_d')
  hub.deliver(hub.offerLog.at(-1).handoffId, { result: { action: 'EXECUTE', reason: 'Direct' } })
  await orch.control('sess_cell_d', 'continue'); await orch.drive('sess_cell_d')

  // S0 (passes own suite)
  files['src/app.txt'] = 's0_impl\n'; syncWorkspaceBlobs()
  hub.deliver(hub.offerLog.at(-1).handoffId, {
    result: {
      outcome: 'PASS', summary: 'S0', artifacts: [{ kind: 'artifact', ref: 'src/app.txt', sha256: sha256('s0_impl\n') }],
      executionReport: {
        workHistory: ['S0'], results: [{ criterion: 'Fix src/app.txt', result: 'ok', artifactRefs: ['src/app.txt'], testIds: ['t0'] }],
        directories: [], tests: [{ id: 't0', criterion: 'Fix src/app.txt', status: 'PASS', expected: 'ok', observed: 'OK', callId: 'c0', quote: 'OK' }],
        limitations: [], verification: [{ requirementId: 'req_v1', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'src/app.txt', environment: 'sb', testIds: ['t0'], limits: [], conclusion: 'ok' }],
      },
    },
    toolEvents: [
      { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'c0', name: 'host_verify', arguments: '{}' } },
      { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'c0', name: 'host_verify', content: 'OK', isError: false } },
    ],
  })
  await orch.control('sess_cell_d', 'continue'); await orch.drive('sess_cell_d')

  // Cycle 1 result_check runs a FAILING repo-native probe and returns WORK with a distinct objection string!
  hub.deliver(hub.offerLog.at(-1).handoffId, {
    result: {
      verdict: 'RETURN',
      reason: 'Cycle 1 failed probe.',
      issues: [{ path: '/submission/summary', item: 'secret_obj', reason: 'bad', expected: 'UNIQUE_CYCLE1_OBJECTION_TOKEN', observed: 'fail', correction: 'WORK' }],
    },
    toolEvents: [
      { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'aud_fail_1', name: 'swe_blackbox_probe', arguments: '{"command":"pytest tests/test_edge.py"}' } },
      { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'aud_fail_1', name: 'swe_blackbox_probe', content: '{"exitCode":1,"provenanceTier":"REPO_NATIVE_TEST","provenanceValid":true}', isError: false } },
    ],
  })
  await orch.control('sess_cell_d', 'continue'); await orch.drive('sess_cell_d')

  // Verify T=0 blind retry: Attempt 2 handoff MUST run as executor and MUST NOT receive UNIQUE_CYCLE1_OBJECTION_TOKEN!
  const attempt2Offer = hub.offerLog.at(-1)
  assert.equal(attempt2Offer.role, 'executor')
  const attempt2Text = JSON.stringify(attempt2Offer)
  assert.ok(attempt2Text.includes('[CLEAN_SLATE_RETRY_BRIEF_BLIND]'), `T=0 must send blind retry brief, got: ${attempt2Text.slice(0, 400)}`)
  assert.ok(!attempt2Text.includes('UNIQUE_CYCLE1_OBJECTION_TOKEN'), 'T=0 must NOT leak Cycle-1 objection into retry executor!')

  // S1 submits cleanly
  files['src/app.txt'] = 's1_impl\n'; syncWorkspaceBlobs()
  hub.deliver(hub.offerLog.at(-1).handoffId, {
    result: {
      outcome: 'PASS', summary: 'S1', artifacts: [{ kind: 'artifact', ref: 'src/app.txt', sha256: sha256('s1_impl\n') }],
      executionReport: {
        workHistory: ['S1'], results: [{ criterion: 'Fix src/app.txt', result: 'ok', artifactRefs: ['src/app.txt'], testIds: ['t1'] }],
        directories: [], tests: [{ id: 't1', criterion: 'Fix src/app.txt', status: 'PASS', expected: 'ok', observed: 'OK', callId: 'c1', quote: 'OK' }],
        limitations: [], verification: [{ requirementId: 'req_v1', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'src/app.txt', environment: 'sb', testIds: ['t1'], limits: [], conclusion: 'ok' }],
      },
    },
    toolEvents: [
      { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'c1', name: 'host_verify', arguments: '{}' } },
      { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'c1', name: 'host_verify', content: 'OK', isError: false } },
    ],
  })
  await orch.control('sess_cell_d', 'continue'); await orch.drive('sess_cell_d')

  // Inspect Cycle-2 pairwiseTournament payload!
  const tournPayload = hub.offerLog.at(-1).input?.pairwiseTournament
  assert.equal(tournPayload?.active, true)
  // 1) Forced S1_FIRST -> Candidate A is S1, Candidate B is S0
  assert.ok(tournPayload.candidates.A.diffPreview.includes('s1_impl'), 'forcedSlotOrder=S1_FIRST must place S1 in slot A')
  assert.ok(tournPayload.candidates.B.diffPreview.includes('s0_impl'), 'forcedSlotOrder=S1_FIRST must place S0 in slot B')
  // 2) S=0 isolated selector -> empty contractChallenges & zero Cycle-1 objection token
  assert.deepEqual(tournPayload.contractChallenges, [], 'S=0 must supply empty contractChallenges')
  assert.ok(!JSON.stringify(tournPayload).includes('UNIQUE_CYCLE1_OBJECTION_TOKEN'), 'S=0 must NOT leak Cycle-1 objection to selector!')
  // 3) Symmetric untaintedMetrics -> Cycle-1 audit failure MUST NOT penalize S0 into mechanical dominance loss!
  assert.equal(tournPayload.mechanicalDominance.winner, 'TIE_OR_INCOMPARABLE', `S0 Cycle-1 audit failure must not skew mechanicalDominance: ${JSON.stringify(tournPayload.mechanicalDominance)}`)

  // Accept Candidate B (S0) and verify tournament receipt records all isolation flags
  hub.deliver(hub.offerLog.at(-1).handoffId, {
    result: { verdict: 'ACCEPT', selectedCandidate: 'B', reason: 'B satisfies contract cleanly.', issues: [] },
  })
  await orch.control('sess_cell_d', 'continue'); await orch.drive('sess_cell_d')
  const receipt = eng.v3Telemetry.cleanSlateTournament
  assert.equal(receipt.selectedOrigin, 'S0')
  assert.equal(receipt.selectedSlot, 'B')
  assert.deepEqual(receipt.slotOrder, ['S1', 'S0'])
  assert.equal(receipt.retryIncludeObjections, false)
  assert.equal(receipt.selectorIncludeChallenges, false)
  assert.equal(receipt.forcedSlotOrder, 'S1_FIRST')
  assert.ok(typeof receipt.tournamentId === 'string' && receipt.tournamentId.length > 0)
  // Astra P1-05: tournamentId must be opaque random, never embedding S0 digest prefix
  assert.ok(receipt.tournamentId.startsWith('tourn_'))
  assert.ok(!receipt.tournamentId.includes(receipt.s0Digest.slice(0, 8)), `P1-05: tournamentId must not embed S0 digest prefix: ${receipt.tournamentId}`)
})

function readPausedCheckpoint(eng) {
  const st = eng.graph.read()
  const j = DirectJournal.open(eng.host.storage.blobs, eng.activeRunPrefix(st), { attemptId: st.graph.state.active.attemptId })
  return j.readTrace()
}

// Reusable clean-slate E2E harness builder shared by Stage-0 Pass-2 and Pass-3 tests
function buildCleanSlateFixture({
  sessionId,
  retryIncludeObjections = false,
  selectorIncludeChallenges = false,
  forcedSlotOrder = 'S1_FIRST',
  maxWorkReturns = 1,
  failBaselineRestore = false,
  throwBaselineRestore = false,
  failS0Restore = false,
  failS1Capture = false,
  seedLedgerCanary = false,
  withSharedContext = false,
  s0PassedSuite = true,
  s1PassedSuite = false,
  noUnresolvedFailures = false,
  useStrictSweGate = false,
  auditDiffCalls = null,
  getExportReconciliation = null,
  onIntermediateExport = null,
  verifyIntermediateExportReceipt = null,
  requireExportReconciliation = false,
  requireIntermediateExport = false,
  isIntermediateExportRequired = null,
  isExportReconciliationRequired = null,
  transformAuditSnapshot = null,
  extraAllowedTools = [],
  extraNativeTools = [],
} = {}) {
  const hub = createMemoryHandoffHub()
  const files = { 'src/app.txt': 'baseline\n', 'README.md': '# repo\n' }
  const snapshotBlobs = new Map()
  let snapSeq = 0
  let ref = null
  const syncWorkspaceBlobs = () => {
    if (!ref?.workspaceBlobs) return
    for (const [k, v] of Object.entries(files)) ref.workspaceBlobs.writeBytes(k, Buffer.from(v, 'utf8'))
  }
  const digestFiles = () => sha256(JSON.stringify(Object.entries(files).sort(([a], [b]) => a.localeCompare(b))))
  const snapshotDriver = {
    currentIntegrityDigest: () => digestFiles(),
    captureCandidate: (meta = {}) => {
      if (failS1Capture && meta?.stage === 'clean-slate-s1') {
        return { ok: false, provenanceValid: false, errorCode: 'PROVENANCE_FAILED', reason: 'Injected S1 capture failure' }
      }
      const id = `snap_${++snapSeq}`
      const dig = digestFiles()
      snapshotBlobs.set(dig, structuredClone(files))
      return { ok: true, provenanceValid: true, id, integrityDigest: dig, changedPaths: ['src/app.txt'], meta }
    },
    captureBaseline(meta = {}) { return this.captureCandidate({ ...meta, isBaseline: true }) },
    restoreCandidate: async snap => {
      if (throwBaselineRestore && snap?.meta?.isUnitEntryBaseline === true) {
        throw new Error('Injected baseline restore exception')
      }
      if (failBaselineRestore && snap?.meta?.isUnitEntryBaseline === true) {
        return { ok: false, provenanceValid: false, errorCode: 'PROVENANCE_FAILED', reason: 'Injected baseline restore failure' }
      }
      if (failS0Restore && snap?.meta?.stage === 'clean-slate-s0') {
        return { ok: false, provenanceValid: false, errorCode: 'PROVENANCE_FAILED', reason: 'Injected S0 restore failure' }
      }
      const saved = snapshotBlobs.get(snap.integrityDigest)
      if (!saved) return { ok: false, provenanceValid: false, errorCode: 'PROVENANCE_FAILED' }
      for (const k of Object.keys(files)) delete files[k]
      Object.assign(files, structuredClone(saved))
      syncWorkspaceBlobs()
      return { ok: true, provenanceValid: true, snapshotId: snap.id, integrityDigest: digestFiles() }
    },
    revalidateCandidate: snap => {
      const cur = digestFiles()
      return { ok: cur === snap?.integrityDigest, provenanceValid: cur === snap?.integrityDigest, expectedDigest: snap?.integrityDigest, observedDigest: cur }
    },
  }
  const pack = {
    id: 'stage0-pass2-pack',
    version: '1.0.0',
    digest: 'e'.repeat(64),
    partitioner: {
      partition: ({ snapshot }) => {
        const isS0 = String(snapshot?.diffPreview ?? '').includes('s0_impl')
        const isS1 = String(snapshot?.diffPreview ?? '').includes('s1_impl')
        const passed = isS0 ? s0PassedSuite : isS1 ? s1PassedSuite : false
        return {
          partition: {
            existingSuiteExemption: {
              passedCount: passed ? 1 : 0,
              runs: passed ? [{ command: 'pytest tests/test_core.py' }] : [],
            },
            unresolvedLocalFailures: (passed || noUnresolvedFailures)
              ? []
              : [{ command: 'pytest tests/test_core.py', exitCode: 1, attribution: 'LOCAL_DEFECT', excerpt: 'AssertionError' }],
            addedProductionLines: 4,
            ...(snapshot?.exportReconciliation ? { exportReconciliation: snapshot.exportReconciliation } : {}),
          },
          facts: [],
        }
      },
    },
    gateEvaluator: {
      evaluate: ({ review, executedTools, partition }) => {
        const findings = []
        if (useStrictSweGate) {
          const provFailed = (executedTools ?? []).some(t => t?.value?.error === 'PROVENANCE_FAILED' || t?.value?.provenanceValid === false)
          if (provFailed && review?.verdict === 'ACCEPT') {
            findings.push({ code: 'HARD_SWE_PROVENANCE_FAILED', severity: 'HARD', reason: 'Probe provenance failed.' })
          }
        }
        if (partition?.exportReconciliation?.reconciled === false && review?.verdict === 'ACCEPT') {
          findings.push({ code: 'HARD_AUDIT_GATE_EXPORT_RECONCILIATION_FAILED', severity: 'HARD', reason: 'Export reconciliation failed.' })
        }
        return { findings }
      },
    },
  }
  ref = createReferenceHost({
    sessionId,
    capabilities: { nativePreplanner: false, userQuestions: true, roleHandoff: true },
    roleHandoff: hub.port,
    assurance: pack,
    workspaceFiles: files,
    sessionUserMessages: [{ id: `u_${sessionId}`, role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Fix src/app.txt.' }] }],
    nativeTools: [
      { name: 'host_verify', description: 'Verify', effects: ['work'], parameters: { type: 'object', properties: {} } },
      { name: 'swe_workspace_read', description: 'Read file', effects: ['read'], parameters: { type: 'object', properties: { filePath: { type: 'string' } } } },
      { name: 'swe_probe_candidate', description: 'Probe candidate', effects: ['read'], verificationCapable: true, parameters: { type: 'object', properties: { candidate: { type: 'string' }, command: { type: 'string' } } } },
      ...extraNativeTools,
    ],
    askUser: async () => ({ selected: ['auto_start'] }),
    llmComplete: async () => { throw new Error('No direct LLM expected') },
  })
  let lastIntermediateExport = null
  const hostWithSnap = {
    ...ref.host,
    workspace: {
      ...ref.host.workspace,
      incrementalSnapshotter: snapshotDriver,
      getLastIntermediateExport: () => lastIntermediateExport,
      ...(typeof isIntermediateExportRequired === 'function' ? { isIntermediateExportRequired } : {}),
      ...(typeof isExportReconciliationRequired === 'function' ? { isExportReconciliationRequired } : {}),
      ...(typeof verifyIntermediateExportReceipt === 'function' ? { verifyIntermediateExportReceipt } : {}),
      auditDiffSnapshot: (opts = {}) => {
        if (Array.isArray(auditDiffCalls)) auditDiffCalls.push({ ...opts, content: files['src/app.txt'] })
        const expRec = typeof getExportReconciliation === 'function' ? getExportReconciliation(opts, files) : null
        const snapOut = {
          available: true,
          provenanceValid: true,
          changedFileCount: 1,
          changedFiles: [{ path: 'src/app.txt', status: 'M', sha256: sha256(files['src/app.txt']), bytes: files['src/app.txt'].length }],
          diffPreview: `diff --git a/src/app.txt b/src/app.txt\n+${files['src/app.txt']}`,
          snapshotDigest: digestFiles(),
          ...(expRec ? { exportReconciliation: expRec } : {}),
        }
        if (typeof onIntermediateExport === 'function' && !opts?.skipIntermediateExport) {
          lastIntermediateExport = onIntermediateExport(opts, snapOut, files)
        }
        return typeof transformAuditSnapshot === 'function' ? transformAuditSnapshot(snapOut, opts, files) : snapOut
      },
    },
  }
  const eng = new UnitFlowEngine({
    host: hostWithSnap,
    workflowId: `wf_${sessionId}`,
    unitWorkflowVersion: 2,
    config: {
      projectRoot: '/workspace',
      model: 'ext',
      provider: 'p',
      transport: 'direct',
      allowedTools: ['host_verify', 'swe_workspace_read', 'swe_probe_candidate', 'dynamic_context_shared_read', 'dynamic_context_shared_update', ...extraAllowedTools],
      maxRequestsPerTask: 6,
      maxOutputTokens: 1024,
      supervision: true,
      supervisionContext: 'reports',
      maxWorkReturns,
      v3Dynamics: {
        visibilityProfile: 'strict-v3',
        reworkStrategy: 'clean-slate-select',
        candidateSnapshots: true,
        enablePreAuditPartition: true,
        falsificationLedger: seedLedgerCanary,
        hardAuditGate: true,
        deterministicTaskReporter: true,
        cleanSlateRetryIncludeObjections: retryIncludeObjections,
        cleanSlateSelectorIncludeChallenges: selectorIncludeChallenges,
        cleanSlateForcedSlotOrder: forcedSlotOrder,
        ...(requireExportReconciliation ? { requireExportReconciliation: true } : {}),
        ...(requireIntermediateExport ? { requireIntermediateExport: true } : {}),
      },
      direct: { durable: true, runtime: { modules: ['filesystem', 'state'] } },
      revision: { policy: { objective: 'Fix app', requirements: [{ id: 'req_v1', text: 'Fix src/app.txt' }] } },
    },
  })
  eng.v3CandidateStore = new CandidateSnapshotStore()
  eng.v3CandidateStore.captureBaseline(snapshotDriver, { sessionId })
  eng.v3Telemetry = { enabled: true }
  if (seedLedgerCanary) {
    eng.v3FalsificationLedger = new FalsificationLedger({ snapshotGeneration: 1 })
  }
  const orch = new UnitFlowOrchestrator(eng)
  eng.controller = sessionId
  syncWorkspaceBlobs()

  const bootstrapToCycle1Check = async () => {
    await orch.control(sessionId, 'start')
    await orch.drive(sessionId)
    const proposal = makeRootProposal(`Stage0_${sessionId}`)
    if (withSharedContext) {
      proposal.contextGraph.nodes.push({ key: 'ctx_shared', content: 'BASE_SHARED', parents: [], mutable: true })
      proposal.contextGraph.bindings[0].contexts.push('ctx_shared')
      proposal.contextGraph.bindings[0].tools.push('dynamic_context_shared_read', 'dynamic_context_shared_update')
    }
    hub.deliver(hub.offerLog.at(-1).handoffId, { result: proposal })
    await orch.control(sessionId, 'continue'); await orch.drive(sessionId)
    hub.deliver(hub.offerLog.at(-1).handoffId, { result: { verdict: 'APPROVE', reason: 'ok' } })
    await orch.control(sessionId, 'continue'); await orch.drive(sessionId)
    hub.deliver(hub.offerLog.at(-1).handoffId, { result: { action: 'EXECUTE', reason: 'leaf' } })
    await orch.control(sessionId, 'continue'); await orch.drive(sessionId)

    // During S0 execution, optionally write S0_SHARED_CANARY into mutable shared context!
    if (withSharedContext) {
      const s0Assembly = readPausedCheckpoint(eng).assembly
      const sharedNodeId = s0Assembly.contexts.find(c => c.content === 'BASE_SHARED')?.id
      assert.ok(sharedNodeId, 'Mutable shared context node must be bound')
      const upd = eng.graph.sharedContext(
        s0Assembly,
        { id: sharedNodeId, content: 'S0_SHARED_CANARY', reason: 'S0 internal scratchpad' },
        'c_s0_shared_write',
        undefined,
      )
      assert.equal(upd.status, 'APPLIED')
      assert.equal(upd.revision, 2)
    }

    files['src/app.txt'] = 's0_impl\n'; syncWorkspaceBlobs()
    hub.deliver(hub.offerLog.at(-1).handoffId, {
      result: {
        outcome: 'PASS',
        summary: 'S0_UNIQUE_SUMMARY',
        artifacts: [{ kind: 'artifact', ref: 'src/app.txt', sha256: sha256('s0_impl\n') }],
        executionReport: {
          workHistory: ['S0'],
          results: [{ criterion: 'Fix src/app.txt', result: 'ok', artifactRefs: ['src/app.txt'], testIds: ['t0'] }],
          directories: [],
          tests: [{ id: 't0', criterion: 'Fix src/app.txt', status: 'PASS', expected: 'ok', observed: 'OK', callId: 'c0', quote: 'OK' }],
          limitations: [],
          verification: [{ requirementId: 'req_v1', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'src/app.txt', environment: 'sb', testIds: ['t0'], limits: [], conclusion: 'ok' }],
        },
      },
      toolEvents: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'c0', name: 'host_verify', arguments: '{}' } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'c0', name: 'host_verify', content: 'OK', isError: false } },
      ],
    })
    await orch.control(sessionId, 'continue'); await orch.drive(sessionId)
  }

  const deliverCycle1WorkReturn = async () => {
    hub.deliver(hub.offerLog.at(-1).handoffId, {
      result: {
        verdict: 'RETURN',
        reason: 'Cycle 1 defect.',
        issues: [{ path: '/submission/summary', item: 'secret_obj', reason: 'bad', expected: 'UNIQUE_CYCLE1_OBJECTION_TOKEN', observed: 'fail', correction: 'WORK' }],
      },
    })
    await orch.control(sessionId, 'continue')
    return await orch.drive(sessionId)
  }

  const deliverS1Submission = async () => {
    files['src/app.txt'] = 's1_impl\n'; syncWorkspaceBlobs()
    hub.deliver(hub.offerLog.at(-1).handoffId, {
      result: {
        outcome: 'PASS',
        summary: 'S1_UNIQUE_SUMMARY',
        artifacts: [{ kind: 'artifact', ref: 'src/app.txt', sha256: sha256('s1_impl\n') }],
        executionReport: {
          workHistory: ['S1'],
          results: [{ criterion: 'Fix src/app.txt', result: 'ok', artifactRefs: ['src/app.txt'], testIds: ['t1'] }],
          directories: [],
          tests: [{ id: 't1', criterion: 'Fix src/app.txt', status: 'PASS', expected: 'ok', observed: 'OK', callId: 'c1', quote: 'OK' }],
          limitations: [],
          verification: [{ requirementId: 'req_v1', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'src/app.txt', environment: 'sb', testIds: ['t1'], limits: [], conclusion: 'ok' }],
        },
      },
      toolEvents: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'c1', name: 'host_verify', arguments: '{}' } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'c1', name: 'host_verify', content: 'OK', isError: false } },
      ],
    })
    await orch.control(sessionId, 'continue')
    return await orch.drive(sessionId)
  }

  const resetLastIntermediateExport = () => { lastIntermediateExport = null }
  return { hub, files, eng, orch, syncWorkspaceBlobs, digestFiles, snapshotDriver, resetLastIntermediateExport, bootstrapToCycle1Check, deliverCycle1WorkReturn, deliverS1Submission }
}

test('Astra Stage-0 Pass-2 Closures (Core): P0-01 live shared_read T=0/T=1, P0-02 fail-closed S1/baseline/reload & store round-trip, P0-03 mirrored dominance, P0-05D global provenance block, P1-01 S0 REPORT repair + drift, P1-04 2x2 + ledger + maxWorkReturns=2, P1-06 S0 evidence & permit, P2-01 view split', async () => {
  const { CandidateSnapshotStore, AssuranceKernel } = await import('../index.mjs')
  const { compactTournamentCandidateView } = await import('../engine/runtime/supervision-runtime.mjs')

  // 1) P0-01: Live shared_read under BOTH T=0 and T=1 MUST isolate S0_SHARED_CANARY (rev 1 only!)
  for (const T of [0, 1]) {
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p001_T${T}`,
      retryIncludeObjections: T === 1,
      selectorIncludeChallenges: false,
      withSharedContext: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    const s1Offer = fx.hub.offerLog.at(-1)
    assert.equal(s1Offer.role, 'executor')
    const liveState = fx.eng.graph.read()
    const s1Saved = readPausedCheckpoint(fx.eng)
    const s1Assembly = s1Saved.assembly
    assert.equal(s1Assembly?.correction?.mode, 'clean-slate-retry')
    assert.equal(s1Saved?.cleanSlateRetry, true)
    const sharedNodeId = s1Assembly.contexts.find(c => c.content === 'BASE_SHARED')?.id
    assert.ok(sharedNodeId, `P0-01 T=${T}: shared context must start at BASE_SHARED`)
    const segId = liveState.supervision.correction.id
    // Call graph.sharedContext WITHOUT explicit excludeInitialSegmentSharedContext to prove
    // assembly.correction.mode === 'clean-slate-retry' works identically for T=0 AND T=1!
    const readRes = fx.eng.graph.sharedContext(s1Assembly, { id: sharedNodeId }, 'c_s1_shared_read', segId)
    assert.equal(readRes.status, 'FOUND')
    assert.equal(readRes.revision, 1, `P0-01 T=${T}: live shared_read must see revision 1 only`)
    assert.equal(readRes.latestRevision, 1, `P0-01 T=${T}: latestRevision must be 1`)
    assert.equal(readRes.content, 'BASE_SHARED', `P0-01 T=${T}: S0_SHARED_CANARY must NOT leak!`)
  }

  // 2) P0-02 Case A: S1 capture failure MUST fail closed (never single-candidate PASS!)
  {
    const fx = buildCleanSlateFixture({ sessionId: 'sess_p002_s1fail', failS1Capture: true })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    let caught = null
    try {
      await fx.deliverS1Submission()
    } catch (err) {
      caught = err
    }
    const st = fx.orch.status('sess_p002_s1fail')
    assert.ok(
      caught?.code === 'CLEAN_SLATE_S1_CAPTURE_FAILED' || st.phase !== 'COMPLETE',
      `P0-02 Case A: S1 capture failure must fail closed, got phase=${st.phase} err=${caught?.code}`,
    )
    assert.notEqual(st.phase, 'COMPLETE')
  }

  // 3) P0-02 Case B: Unit-entry baseline restore failure under T=0/S=0 MUST fail closed (never fallback to result_work with objections!)
  {
    const fx = buildCleanSlateFixture({ sessionId: 'sess_p002_basefail', failBaselineRestore: true })
    await fx.bootstrapToCycle1Check()
    let caught = null
    try {
      await fx.deliverCycle1WorkReturn()
    } catch (err) {
      caught = err
    }
    const st = fx.orch.status('sess_p002_basefail')
    const lastOffer = fx.hub.offerLog.at(-1)
    assert.notEqual(lastOffer?.role, 'result_work', 'P0-02 Case B: must NOT fall back to result_work on failed baseline restore!')
    assert.ok(
      caught?.code === 'CLEAN_SLATE_BASELINE_RESTORE_FAILED' || st.phase === 'NEEDS_ATTENTION' || st.phase === 'FAILED',
      `P0-02 Case B: baseline restore failure must fail closed, got err=${caught?.code} phase=${st.phase}`,
    )
  }

  // 4) P0-02 Case C: CandidateSnapshotStore serializeState/hydrateState preserves cleanSlate + probe counts; missing savedS0 fails closed!
  {
    const store1 = new CandidateSnapshotStore()
    const binDiff = Buffer.from([0xde, 0xad, 0xbe, 0xef])
    store1.captureUnitEntryBaseline(
      { captureCandidate: () => ({ ok: true, provenanceValid: true, id: 'b0', integrityDigest: '1'.repeat(64), trackedDiffBinary: binDiff }) },
      { taskId: 'u1', attemptId: 'att1' },
    )
    store1.recordCleanSlateCandidate({
      taskId: 'u1',
      attemptId: 'att1',
      snapshot: { ok: true, provenanceValid: true, id: 's0', integrityDigest: '2'.repeat(64), trackedDiffBinary: binDiff },
      report: { taskId: 'u1', attemptId: 'att1', text: '{"summary":"S0"}' },
    })
    store1.lockCleanSlateTournamentSlotOrder('u1', 'att1', ['S1', 'S0'], 'tourn_opaque_1', '3'.repeat(64))
    store1.setPendingCleanSlateRepairTarget('u1', 'att1', 'S0')
    store1.incrementTournamentProbeUsage('tourn_opaque_1', 8)
    store1.incrementTournamentProbeUsage('tourn_opaque_1', 8)

    const saved = JSON.parse(JSON.stringify(store1.serializeState()))
    const store2 = new CandidateSnapshotStore()
    assert.equal(store2.hydrateState(saved), true)
    const hydratedBase = store2.getUnitEntryBaseline('u1', 'att1')
    assert.equal(hydratedBase?.integrityDigest, '1'.repeat(64))
    assert.ok(Buffer.isBuffer(hydratedBase?.trackedDiffBinary) && hydratedBase.trackedDiffBinary.equals(binDiff))
    const hydratedS0 = store2.getCleanSlateCandidate('u1', 'att1')
    assert.deepEqual(hydratedS0?.frozenTournamentSlotOrder, ['S1', 'S0'])
    assert.equal(hydratedS0?.frozenTournamentId, 'tourn_opaque_1')
    assert.equal(hydratedS0?.frozenS1Digest, '3'.repeat(64))
    assert.equal(hydratedS0?.pendingRepairOrigin, 'S0')
    assert.equal(store2.getTournamentProbeUsage('tourn_opaque_1'), 2)

    // Case C2: Clearing savedS0 mid-trial (unpersisted reload) fails closed with CLEAN_SLATE_STATE_LOST
    const fxLost = buildCleanSlateFixture({ sessionId: 'sess_p002_lost' })
    await fxLost.bootstrapToCycle1Check()
    await fxLost.deliverCycle1WorkReturn()
    fxLost.eng.v3CandidateStore.cleanSlateCandidates.clear()
    let lostErr = null
    try {
      await fxLost.deliverS1Submission()
    } catch (err) {
      lostErr = err
    }
    const lostSt = fxLost.orch.status('sess_p002_lost')
    assert.ok(lostErr?.code === 'CLEAN_SLATE_STATE_LOST' || lostSt.phase !== 'COMPLETE', `P0-02 Case C2: lost S0 must fail closed, got err=${lostErr?.code} phase=${lostSt.phase}`)
  }

  // 5) P0-03: Mirrored dominance override — shared README read MUST fail symmetrically for BOTH S1-inferior AND S0-inferior!
  for (const inferiorOrigin of ['S1', 'S0']) {
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p003_${inferiorOrigin}`,
      forcedSlotOrder: 'S1_FIRST', // A=S1, B=S0
      s0PassedSuite: inferiorOrigin === 'S1',
      s1PassedSuite: inferiorOrigin === 'S0',
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    const offer = fx.hub.offerLog.at(-1)
    const inferiorSlot = inferiorOrigin === 'S1' ? 'A' : 'B'
    const superiorSlot = inferiorOrigin === 'S1' ? 'B' : 'A'
    assert.equal(offer.input.pairwiseTournament.mechanicalDominance.winner, superiorSlot)
    // Deliver ACCEPT picking inferior slot with ONLY an untagged shared README read (exitCode: 0)
    fx.hub.deliver(offer.handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: inferiorSlot, reason: 'Pick inferior via README read', issues: [] },
      toolEvents: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'readme_1', name: 'swe_workspace_read', arguments: '{"filePath":"README.md"}' } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'readme_1', name: 'swe_workspace_read', content: '# repo\n', isError: false } },
      ],
    })
    await fx.orch.control(`sess_p003_${inferiorOrigin}`, 'continue')
    await fx.orch.drive(`sess_p003_${inferiorOrigin}`)
    const st = fx.orch.status(`sess_p003_${inferiorOrigin}`)
    assert.notEqual(st.phase, 'COMPLETE', `P0-03: untagged README read MUST NOT override dominance for inferior ${inferiorOrigin}!`)
  }

  // 6) P0-05D: Candidate-B PROVENANCE_FAILED MUST block ACCEPT of Candidate-A globally!
  {
    const fx = buildCleanSlateFixture({
      sessionId: 'sess_p005d',
      forcedSlotOrder: 'S1_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: true,
      useStrictSweGate: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    const offer = fx.hub.offerLog.at(-1)
    fx.hub.deliver(offer.handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'A', reason: 'A looks good', issues: [] },
      toolEvents: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'pb_fail', name: 'swe_probe_candidate', arguments: '{"candidate":"B","command":"pytest"}' } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'pb_fail', name: 'swe_probe_candidate', content: JSON.stringify({ candidate: 'B', error: 'PROVENANCE_FAILED', provenanceValid: false }), isError: false } },
      ],
    })
    await fx.orch.control('sess_p005d', 'continue')
    await fx.orch.drive('sess_p005d')
    const st = fx.orch.status('sess_p005d')
    assert.notEqual(st.phase, 'COMPLETE', `P0-05D: losing-candidate PROVENANCE_FAILED MUST globally block ACCEPT! phase=${st.phase}`)
  }

  // 7) P1-01 & P1-06: Real RETURN(REPORT) targeting S0 (slot B under S1_FIRST) repairs S0's report,
  //    preserves tournamentId/slotOrder, commits S0 evidence (c0) + selectedDeliveryReportHash, AND rejects tree drift!
  {
    const fx = buildCleanSlateFixture({
      sessionId: 'sess_p101_s0rep',
      forcedSlotOrder: 'S1_FIRST', // A=S1, B=S0
      s0PassedSuite: true,
      s1PassedSuite: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    const checkOffer1 = fx.hub.offerLog.at(-1)
    const tid1 = checkOffer1.input.pairwiseTournament.tournamentId
    assert.ok(tid1.startsWith('tourn_'))

    // Selector returns REPORT targeting Candidate B (which is S0!)
    fx.hub.deliver(checkOffer1.handoffId, {
      result: {
        verdict: 'RETURN',
        selectedCandidate: 'B',
        reason: 'Candidate B report summary needs wording clarification.',
        issues: [{ path: '/submission/summary', item: 'summary', reason: 'clarify', expected: 'S0_REPAIRED_SUMMARY', observed: 'S0_UNIQUE_SUMMARY', correction: 'REPORT' }],
      },
    })
    await fx.orch.control('sess_p101_s0rep', 'continue'); await fx.orch.drive('sess_p101_s0rep')

    // result_repair MUST receive S0_UNIQUE_SUMMARY (NOT S1_UNIQUE_SUMMARY!)
    const repairOffer = fx.hub.offerLog.at(-1)
    assert.equal(repairOffer.role, 'result_repair')
    assert.ok(String(repairOffer.input?.previousSubmission ?? '').includes('S0_UNIQUE_SUMMARY'), `P1-01: repair must target S0, got: ${repairOffer.input?.previousSubmission}`)
    assert.ok(!String(repairOffer.input?.previousSubmission ?? '').includes('S1_UNIQUE_SUMMARY'), 'P1-01: repair must NOT receive S1 report when B(S0) selected!')

    // Deliver repaired S0 disposition
    fx.hub.deliver(repairOffer.handoffId, {
      result: {
        outcome: 'PASS',
        summary: 'S0_REPAIRED_SUMMARY',
        artifacts: [{ kind: 'artifact', ref: 'src/app.txt', sha256: sha256('s0_impl\n') }],
        executionReport: {
          workHistory: ['S0'],
          results: [{ criterion: 'Fix src/app.txt', result: 'ok', artifactRefs: ['src/app.txt'], testIds: ['t0'] }],
          directories: [],
          tests: [{ id: 't0', criterion: 'Fix src/app.txt', status: 'PASS', expected: 'ok', observed: 'OK', callId: 'c0', quote: 'OK' }],
          limitations: [],
          verification: [{ requirementId: 'req_v1', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'src/app.txt', environment: 'sb', testIds: ['t0'], limits: [], conclusion: 'ok' }],
        },
      },
    })
    await fx.orch.control('sess_p101_s0rep', 'continue'); await fx.orch.drive('sess_p101_s0rep')

    // Re-entered result_check MUST keep identical tournamentId & slot order and store S0_REPAIRED_SUMMARY on savedS0
    const checkOffer2 = fx.hub.offerLog.at(-1)
    assert.equal(checkOffer2.role, 'result_check')
    assert.equal(checkOffer2.input.pairwiseTournament.tournamentId, tid1)
    const activeNode = fx.eng.graph.read().graph.state.active
    const updatedS0 = fx.eng.v3CandidateStore.getCleanSlateCandidate(activeNode.nodeId, activeNode.attemptId)
    assert.equal(JSON.parse(updatedS0.report.text).summary, 'S0_REPAIRED_SUMMARY')

    // Now ACCEPT Candidate B (S0) and verify P1-06 committed evidence belongs to S0 (c0)!
    fx.hub.deliver(checkOffer2.handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'B', reason: 'Repaired S0 passes.', issues: [] },
    })
    await fx.orch.control('sess_p101_s0rep', 'continue'); await fx.orch.drive('sess_p101_s0rep')
    assert.equal(fx.orch.status('sess_p101_s0rep').phase, 'COMPLETE')
    const committed = fx.eng.graph.read().supervision.outcomes.at(-1)
    assert.equal(committed.result.summary, 'S0_REPAIRED_SUMMARY')
    assert.ok(typeof committed.check.selectedDeliveryReportHash === 'string' && committed.check.selectedDeliveryReportHash.length === 64, 'P1-06: selectedDeliveryReportHash must be recorded')
    const committedTrace = JSON.parse(fx.eng.host.storage.evidence.readText('ledger', committed.evidence[0].ref))
    const committedCallIds = (committedTrace.events ?? []).map(e => e.data?.callId).filter(Boolean)
    assert.ok(committedCallIds.includes('c0'), `P1-06: committed outcome.evidence must point to S0 trace (c0), got ${JSON.stringify(committedCallIds)}`)
    assert.ok(!committedCallIds.includes('c1'), `P1-06: committed outcome.evidence must NOT point to S1 trace (c1)`)

    // Verify AssuranceKernel.verifyCommitPermit rejects mismatched selectedDeliveryProposalHash!
    const k = new AssuranceKernel()
    const ctxObj = { contextDigest: 'ctx_d', unitId: 'u1', attemptId: 'a1', branchId: 'u1', snapshotDigest: 'snap_d' }
    const permit = k.authorizeCommit({
      context: ctxObj,
      proposalHash: 's1_hash',
      selectedDeliveryProposalHash: 's0_hash',
      inspectionHash: 'insp_h',
      gateReceiptHash: 'gate_h',
      expectedGraphRevision: 1,
      outcome: 'PASS',
    })
    assert.throws(
      () => k.verifyCommitPermit(permit, { expectedGraphRevision: 1, proposalHash: 's1_hash', selectedDeliveryProposalHash: 'wrong_hash', consume: false }),
      err => err?.code === 'KERNEL_COMMIT_PERMIT_STALE',
    )
    assert.equal(k.verifyCommitPermit(permit, { expectedGraphRevision: 1, proposalHash: 's1_hash', selectedDeliveryProposalHash: 's0_hash', consume: true }).permitId, permit.permitId)
  }

  // 8) P1-01b: Mutating workspace during REPORT repair fails closed with REPORT_REPAIR_WORKSPACE_DRIFT
  {
    const fx = buildCleanSlateFixture({ sessionId: 'sess_p101_drift', forcedSlotOrder: 'S1_FIRST', s0PassedSuite: true, s1PassedSuite: true })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: {
        verdict: 'RETURN',
        selectedCandidate: 'A',
        reason: 'Clarify A report.',
        issues: [{ path: '/submission/summary', item: 'summary', reason: 'clarify', expected: 'better', observed: 'S1', correction: 'REPORT' }],
      },
    })
    await fx.orch.control('sess_p101_drift', 'continue'); await fx.orch.drive('sess_p101_drift')
    // Mutate workspace during REPORT-only repair!
    fx.files['src/app.txt'] = 'drifted_during_repair\n'; fx.syncWorkspaceBlobs()
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: {
        outcome: 'PASS',
        summary: 'S1_DRIFTED',
        artifacts: [{ kind: 'artifact', ref: 'src/app.txt', sha256: sha256('drifted_during_repair\n') }],
        executionReport: {
          workHistory: ['S1'],
          results: [{ criterion: 'Fix src/app.txt', result: 'ok', artifactRefs: ['src/app.txt'], testIds: ['t1'] }],
          directories: [],
          tests: [{ id: 't1', criterion: 'Fix src/app.txt', status: 'PASS', expected: 'ok', observed: 'OK', callId: 'c1', quote: 'OK' }],
          limitations: [],
          verification: [{ requirementId: 'req_v1', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'src/app.txt', environment: 'sb', testIds: ['t1'], limits: [], conclusion: 'ok' }],
        },
      },
    })
    await fx.orch.control('sess_p101_drift', 'continue')
    let driftErr = null
    try { await fx.orch.drive('sess_p101_drift') } catch (err) { driftErr = err }
    const driftSt = fx.orch.status('sess_p101_drift')
    assert.ok(driftErr?.code === 'REPORT_REPAIR_WORKSPACE_DRIFT' || driftSt.phase !== 'COMPLETE', `P1-01b: workspace drift during REPORT repair must fail closed; err=${driftErr?.code} phase=${driftSt.phase}`)
  }

  // 9) P1-04: All 4 cells of 2x2 matrix + S=0 strips populated falsification-ledger priorAuditIssues + maxWorkReturns=2 tournament boundary
  for (const [T, S] of [[1, 1], [1, 0], [0, 1], [0, 0]]) {
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p104_T${T}_S${S}`,
      retryIncludeObjections: T === 1,
      selectorIncludeChallenges: S === 1,
      seedLedgerCanary: true,
      maxWorkReturns: 2,
      s0PassedSuite: false,
      s1PassedSuite: false,
    })
    await fx.bootstrapToCycle1Check()
    if (fx.eng.v3FalsificationLedger) {
      const taskId = fx.eng.graph.read().graph.state.active.nodeId
      fx.eng.v3FalsificationLedger.record({
        unitScope: taskId,
        hypothesisId: 'h_ledger_canary',
        statement: 'LEDGER_CANARY',
        counterexample: 'LEDGER_CANARY_OBS',
        scope: 'transferable',
      })
    }
    await fx.deliverCycle1WorkReturn()
    const retryText = JSON.stringify(fx.hub.offerLog.at(-1))
    assert.equal(retryText.includes('UNIQUE_CYCLE1_OBJECTION_TOKEN'), T === 1, `2x2 T=${T} S=${S}: retry objection visibility mismatch`)
    await fx.deliverS1Submission()
    const selOffer = fx.hub.offerLog.at(-1)
    const selText = JSON.stringify(selOffer.input)
    assert.equal(selText.includes('UNIQUE_CYCLE1_OBJECTION_TOKEN'), S === 1, `2x2 T=${T} S=${S}: selector objection visibility mismatch`)
    // Astra Stage-0 Pass-10 (P9-NEW-P0-02): BOTH S=0 and S=1 exclude unsealed falsification-ledger
    // / pre-rework checkpoint entries from reviewCycle; S=1 sources challenges EXCLUSIVELY from
    // the sealed pairwiseTournament.contractChallenges (verified above via UNIQUE_CYCLE1_OBJECTION_TOKEN).
    assert.ok(!selText.includes('LEDGER_CANARY'), `P1-04/P9-NEW-P0-02 (T=${T},S=${S}): unsealed falsification-ledger LEDGER_CANARY must NEVER enter blinded tournament reviewCycle!`)
    assert.equal(selOffer.input.reviewCycle?.priorAuditIssues, undefined)
    assert.equal(selOffer.input.reviewCycle?.reworkRegressionSignal, undefined)
    if (S === 1) {
      assert.ok(selOffer.input.pairwiseTournament.contractChallenges.length > 0, 'P1-04 S=1: sealed contractChallenges must be populated')
    } else {
      assert.equal(selOffer.input.pairwiseTournament.contractChallenges.length, 0, 'P1-04 S=0: contractChallenges must be empty')
    }
    // Even with maxWorkReturns=2, RETURN(WORK) inside active pairwise tournament MUST commit FAILED (no 3rd hybrid rework!)
    fx.hub.deliver(selOffer.handoffId, {
      result: {
        verdict: 'RETURN',
        selectedCandidate: 'A',
        reason: 'Both candidates still defective.',
        issues: [{ path: '/submission/summary', item: 'defect', reason: 'still broken', expected: 'ok', observed: 'fail', correction: 'WORK' }],
      },
    })
    await fx.orch.control(`sess_p104_T${T}_S${S}`, 'continue'); await fx.orch.drive(`sess_p104_T${T}_S${S}`)
    const committed = fx.eng.graph.read().supervision.outcomes.at(-1)
    assert.equal(committed?.result?.outcome, 'FAILED', `P1-04 maxWorkReturns=2 (T=${T},S=${S}): tournament RETURN(WORK) must commit FAILED without 3rd hybrid rework`)
    assert.equal(committed?.check?.reworkLimitExhausted, true)
  }

  // 10) P2-01: compactTournamentCandidateView separates attributable failures from informational BASELINE_UNRELATED/ENVIRONMENT_BLOCKED
  {
    const view = compactTournamentCandidateView('A', {
      proposal: { summary: 'test', outcome: 'PASS', artifacts: [] },
      workspaceAuditSnapshot: { changedFiles: [], diffPreview: '' },
      partition: {
        existingSuiteExemption: { passedCount: 1, runs: [{ command: 'pytest' }] },
        unresolvedLocalFailures: [
          ...Array.from({ length: 7 }, (_, i) => ({ command: `base_${i}`, exitCode: 1, attribution: 'BASELINE_UNRELATED', excerpt: 'noise' })),
          { command: 'env_0', exitCode: 1, attribution: 'ENVIRONMENT_BLOCKED', excerpt: 'offline' },
          { command: 'real_defect_cmd', exitCode: 1, attribution: 'LOCAL_DEFECT', excerpt: 'AssertionError: real bug' },
        ],
        addedProductionLines: 5,
      },
      untaintedMetrics: { existingSuitePassedCount: 1, unresolvedLocalFailureCount: 1, failedRepoNativeProbeCount: 0 },
    })
    assert.equal(view.untaintedSummary.unresolvedLocalFailureCount, 1)
    assert.equal(view.untaintedSummary.unresolvedLocalFailures.length, 1, 'P2-01: 8 informational rows must NEVER evict the real attributable defect!')
    assert.equal(view.untaintedSummary.unresolvedLocalFailures[0].command, 'real_defect_cmd')
    assert.ok(view.untaintedSummary.informationalFailures.length > 0)
    assert.ok(view.untaintedSummary.informationalFailures.every(f => f.attribution === 'BASELINE_UNRELATED' || f.attribution === 'ENVIRONMENT_BLOCKED'))
  }
})

test('Astra Stage-0 Pass-3 Closures (Core): P0-01 S1 shared_update rev=2, P0-02 throw baseline restore no S0-vs-S0, P0-03A synthesized exitCode block, P0-05D persistent provenance block, P0-06A S1 export recon + permit digest, P1-01 external S0 bad-SHA reject & lost-S0 repair fail-closed, P1-04 mixed PLAN+WORK + remaining=0, P1-06 failed S0 restore consistency, P1-07 S0 REPORT->WORK->S1 export, NEW-P1-01 winner-scoped shared context, NEW-P1-02 post-commit clear', async () => {
  const { scopedCurrentFacts } = await import('../engine/acceptance-protocol.mjs')

  // 1) P0-01: S1 sharedContext update under BOTH T=0 and T=1 returns visible revision=2 (NOT 3),
  //    read({ revision: 2 }) returns S1 content, read({ revision: 3 }) returns UNKNOWN_REVISION!
  for (const T of [0, 1]) {
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p3_p001_T${T}`,
      retryIncludeObjections: T === 1,
      selectorIncludeChallenges: false,
      withSharedContext: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    const liveState = fx.eng.graph.read()
    const s1Assembly = readPausedCheckpoint(fx.eng).assembly
    const sharedNodeId = s1Assembly.contexts.find(c => c.content === 'BASE_SHARED')?.id
    const segId = liveState.supervision.correction.id
    const upd = fx.eng.graph.sharedContext(
      s1Assembly,
      { id: sharedNodeId, content: `S1_SHARED_T${T}`, reason: 'S1 note' },
      `c_s1_upd_${T}`,
      segId,
    )
    assert.equal(upd.status, 'APPLIED')
    assert.equal(upd.revision, 2, `P0-01 T=${T}: S1 first sharedContext update MUST report visible revision 2, NOT 3!`)
    assert.equal(upd.latestRevision, 2)
    // Idempotent replay also returns visible revision 2
    const replayUpd = fx.eng.graph.sharedContext(
      s1Assembly,
      { id: sharedNodeId, content: `S1_SHARED_T${T}`, reason: 'S1 note' },
      `c_s1_upd_${T}`,
      segId,
    )
    assert.equal(replayUpd.revision, 2)
    // Read latest & explicit revision=2 return S1 content; revision=3 is UNKNOWN_REVISION!
    const readLatest = fx.eng.graph.sharedContext(s1Assembly, { id: sharedNodeId }, `c_s1_rl_${T}`, segId)
    assert.equal(readLatest.status, 'FOUND')
    assert.equal(readLatest.revision, 2)
    assert.equal(readLatest.latestRevision, 2)
    assert.equal(readLatest.content, `S1_SHARED_T${T}`)
    const readRev2 = fx.eng.graph.sharedContext(s1Assembly, { id: sharedNodeId, revision: 2 }, `c_s1_r2_${T}`, segId)
    assert.equal(readRev2.status, 'FOUND')
    assert.equal(readRev2.content, `S1_SHARED_T${T}`)
    const readRev3 = fx.eng.graph.sharedContext(s1Assembly, { id: sharedNodeId, revision: 3 }, `c_s1_r3_${T}`, segId)
    assert.equal(readRev3.status, 'UNKNOWN_REVISION')
    assert.equal(readRev3.latestRevision, 2)
  }

  // 2) P0-02: restoreCandidate(unitBaseline) THROWING after S0 recorded + store rehydration + continue
  //    MUST fail closed with ZERO fabricated S0-vs-S0 tournament and NEVER commit PASS!
  {
    const fx = buildCleanSlateFixture({ sessionId: 'sess_p3_p002_throw', throwBaselineRestore: true })
    await fx.bootstrapToCycle1Check()
    let err1 = null
    let drive1 = null
    try {
      drive1 = await fx.deliverCycle1WorkReturn()
    } catch (err) {
      err1 = err
    }
    const st1 = fx.orch.status('sess_p3_p002_throw')
    assert.ok(
      err1?.code === 'CLEAN_SLATE_BASELINE_RESTORE_FAILED'
      || (st1.phase === 'NEEDS_ATTENTION' && JSON.stringify({ st1, drive1 }).includes('CLEAN_SLATE_BASELINE_RESTORE_FAILED')),
      `P0-02: thrown baseline restore must fail with CLEAN_SLATE_BASELINE_RESTORE_FAILED, got err=${err1?.code} st=${JSON.stringify(st1)}`,
    )
    // Serialize & hydrate store across restart, then attempt to drive again — MUST STILL fail closed!
    const snapJson = JSON.parse(JSON.stringify(fx.eng.v3CandidateStore.serializeState()))
    const rehydrated = new CandidateSnapshotStore()
    rehydrated.hydrateState(snapJson)
    fx.eng.v3CandidateStore = rehydrated
    const activeNodeP002 = fx.eng.graph.read().graph.state.active
    assert.equal(
      rehydrated.getCleanSlateCandidate(activeNodeP002.nodeId, activeNodeP002.attemptId)?.lifecycleStage,
      'BASELINE_RESTORE_FAILED',
      'P0-02: serialized store MUST preserve lifecycleStage=BASELINE_RESTORE_FAILED!',
    )
    let err2 = null
    let drive2 = null
    try {
      await fx.orch.control('sess_p3_p002_throw', 'continue')
      drive2 = await fx.orch.drive('sess_p3_p002_throw')
    } catch (err) {
      err2 = err
    }
    const st = fx.orch.status('sess_p3_p002_throw')
    assert.notEqual(st.phase, 'COMPLETE', 'P0-02: interrupted baseline restore MUST NEVER fabricate S0-vs-S0 or reach COMPLETE!')
    assert.ok(
      ['CLEAN_SLATE_BASELINE_RESTORE_FAILED', 'CLEAN_SLATE_BASELINE_RESTORE_INTERRUPTED', 'CLEAN_SLATE_S1_EXECUTION_MISSING'].includes(err2?.code)
      || (st.phase === 'NEEDS_ATTENTION' && /CLEAN_SLATE_BASELINE_RESTORE_FAILED|CLEAN_SLATE_BASELINE_RESTORE_INTERRUPTED|CLEAN_SLATE_S1_EXECUTION_MISSING/.test(JSON.stringify({ st, drive2 }))),
      `P0-02: resume after failed baseline restore must fail closed, got err=${err2?.code} phase=${st.phase} st=${JSON.stringify(st)}`,
    )
    // Verify ZERO pairwise tournament was ever offered!
    assert.ok(!fx.hub.offerLog.some(o => o.input?.pairwiseTournament?.active === true), 'P0-02: MUST NEVER fabricate a pairwise tournament after failed baseline restore!')
  }

  // 3) P0-03A: Candidate-tagged empty `{}` probe result (synthesized exitCode=0, missing provenanceValid/provenanceTier)
  //    MUST be rejected symmetrically for BOTH S1-inferior and S0-inferior; valid provenance-backed probe passes!
  for (const inferiorOrigin of ['S1', 'S0']) {
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p3_p003a_${inferiorOrigin}`,
      forcedSlotOrder: 'S1_FIRST', // A=S1, B=S0
      s0PassedSuite: inferiorOrigin === 'S1',
      s1PassedSuite: inferiorOrigin === 'S0',
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    const offer = fx.hub.offerLog.at(-1)
    const inferiorSlot = inferiorOrigin === 'S1' ? 'A' : 'B'
    // 3a: Empty `{}` content (exitCode synthesized as 0 by revision-runtime!) MUST be blocked!
    fx.hub.deliver(offer.handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: inferiorSlot, reason: 'Empty probe spoof', issues: [] },
      toolEvents: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'p_spoof', name: 'swe_probe_candidate', arguments: JSON.stringify({ candidate: inferiorSlot, command: 'pytest' }) } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'p_spoof', name: 'swe_probe_candidate', content: '{}', isError: false } },
      ],
    })
    await fx.orch.control(`sess_p3_p003a_${inferiorOrigin}`, 'continue')
    await fx.orch.drive(`sess_p3_p003a_${inferiorOrigin}`)
    assert.notEqual(
      fx.orch.status(`sess_p3_p003a_${inferiorOrigin}`).phase,
      'COMPLETE',
      `P0-03A: empty {} candidate probe with synthesized exitCode MUST NOT override dominance for ${inferiorOrigin}!`,
    )
    // 3b: Explicit provenance-valid REPO_NATIVE_TEST probe with exitCode=0 MUST succeed symmetrically!
    const offer2 = fx.hub.offerLog.at(-1)
    fx.hub.deliver(offer2.handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: inferiorSlot, reason: 'Real probe verifies inferior slot', issues: [] },
      toolEvents: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'p_real', name: 'swe_probe_candidate', arguments: JSON.stringify({ candidate: inferiorSlot, command: 'pytest tests/test_core.py' }) } },
        {
          seq: 1,
          time: Date.now(),
          type: 'tool/result',
          data: {
            callId: 'p_real',
            name: 'swe_probe_candidate',
            content: JSON.stringify({
              candidate: inferiorSlot,
              exitCode: 0,
              provenanceValid: true,
              provenanceTier: 'REPO_NATIVE_TEST',
              syntheticReasons: [],
            }),
            isError: false,
          },
        },
      ],
    })
    await fx.orch.control(`sess_p3_p003a_${inferiorOrigin}`, 'continue')
    await fx.orch.drive(`sess_p3_p003a_${inferiorOrigin}`)
    assert.equal(
      fx.orch.status(`sess_p3_p003a_${inferiorOrigin}`).phase,
      'COMPLETE',
      `P0-03A: genuine provenance-valid candidate probe MUST allow dominance override symmetrically for ${inferiorOrigin}`,
    )
  }

  // 4) P0-05D: Candidate-B PROVENANCE_FAILED persists across store serialize/hydrate + ledger change + new review turn!
  {
    const fx = buildCleanSlateFixture({
      sessionId: 'sess_p3_p005d_persist',
      forcedSlotOrder: 'S1_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: true,
      seedLedgerCanary: true,
      useStrictSweGate: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    const offer1 = fx.hub.offerLog.at(-1)
    const tid = offer1.input.pairwiseTournament.tournamentId
    // First review attempt hits PROVENANCE_FAILED on B and tries ACCEPT(A) -> blocked & persisted!
    fx.hub.deliver(offer1.handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'A', reason: 'Try A despite B provenance failure', issues: [] },
      toolEvents: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'pb_b', name: 'swe_probe_candidate', arguments: '{"candidate":"B","command":"pytest"}' } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'pb_b', name: 'swe_probe_candidate', content: JSON.stringify({ candidate: 'B', error: 'PROVENANCE_FAILED', provenanceValid: false }), isError: false } },
      ],
    })
    await fx.orch.control('sess_p3_p005d_persist', 'continue'); await fx.orch.drive('sess_p3_p005d_persist')
    assert.equal(fx.eng.v3CandidateStore.isTournamentProvenanceFailed(tid), true)

    // Serialize + hydrate store (simulating restart) AND deliver a clean ACCEPT(A) with NO new failed probes!
    const serialized = JSON.parse(JSON.stringify(fx.eng.v3CandidateStore.serializeState()))
    const rehydrated = new CandidateSnapshotStore()
    rehydrated.hydrateState(serialized)
    fx.eng.v3CandidateStore = rehydrated
    assert.equal(fx.eng.v3CandidateStore.isTournamentProvenanceFailed(tid), true)

    const offer2 = fx.hub.offerLog.at(-1)
    fx.hub.deliver(offer2.handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'A', reason: 'Retry clean ACCEPT(A) without failing probe', issues: [] },
      toolEvents: [],
    })
    await fx.orch.control('sess_p3_p005d_persist', 'continue'); await fx.orch.drive('sess_p3_p005d_persist')
    assert.notEqual(
      fx.orch.status('sess_p3_p005d_persist').phase,
      'COMPLETE',
      'P0-05D: clean retry ACCEPT(A) after hydrated PROVENANCE_FAILED MUST STILL be blocked!',
    )
  }

  // 5) P0-06A: S1 winning commit runs live export reconciliation AFTER review passes + AssuranceKernel binds prospectiveExportTreeDigest!
  {
    let postDeliverAuditCount = 0
    let deliveredAccept = false
    const fx = buildCleanSlateFixture({
      sessionId: 'sess_p3_p006a_s1rec',
      forcedSlotOrder: 'S1_FIRST', // A=S1
      s0PassedSuite: true,
      s1PassedSuite: true,
      getExportReconciliation: () => {
        if (deliveredAccept) {
          postDeliverAuditCount += 1
          // Post-selection pre-commit live S1 snapshot flips reconciled=false while frozen reviewed S1 stays 'a...a'!
          if (postDeliverAuditCount >= 1) {
            return { reconciled: false, unexpectedCacheCount: 1, missingFromExportCount: 0, unexpectedNonManifestCount: 0, prospectiveExportTreeDigest: 'f'.repeat(40) }
          }
        }
        return { reconciled: true, unexpectedCacheCount: 0, missingFromExportCount: 0, unexpectedNonManifestCount: 0, prospectiveExportTreeDigest: 'a'.repeat(40) }
      },
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    deliveredAccept = true
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'A', reason: 'Select S1', issues: [] },
    })
    await fx.orch.control('sess_p3_p006a_s1rec', 'continue'); await fx.orch.drive('sess_p3_p006a_s1rec')
    assert.ok(postDeliverAuditCount >= 1, `P0-06A: winning S1 must run a live pre-commit auditDiffSnapshot, got count=${postDeliverAuditCount}`)
    const committed = fx.eng.graph.read().supervision.outcomes.at(-1)
    assert.equal(committed?.result?.outcome, 'FAILED', 'P0-06A: unreconciled live export on winning S1 MUST fail closed (NOT PASS)!')

    // Verify AssuranceKernel binds prospectiveExportTreeDigest into permit!
    const k = new AssuranceKernel()
    const ctx = { contextDigest: 'ctx_d', unitId: 'u1', attemptId: 'a1', branchId: 'u1', snapshotDigest: 'snap_d' }
    const permit = k.authorizeCommit({
      context: ctx,
      proposalHash: 'p_h',
      prospectiveExportTreeDigest: 'a'.repeat(40),
      inspectionHash: 'i_h',
      gateReceiptHash: 'g_h',
      expectedGraphRevision: 1,
      outcome: 'PASS',
    })
    assert.throws(
      () => k.verifyCommitPermit(permit, { expectedGraphRevision: 1, proposalHash: 'p_h', prospectiveExportTreeDigest: 'b'.repeat(40), consume: false }),
      err => err?.code === 'KERNEL_COMMIT_PERMIT_STALE',
    )
    assert.equal(
      k.verifyCommitPermit(permit, { expectedGraphRevision: 1, proposalHash: 'p_h', prospectiveExportTreeDigest: 'a'.repeat(40), consume: true }).prospectiveExportTreeDigest,
      'a'.repeat(40),
    )
  }

  // 6) P1-01: External roleHandoff S0 REPORT repair with S1's bad artifact SHA MUST be rejected BEFORE persisting,
  //    AND clearing savedS0 during REPAIR_RESULT fails closed with CLEAN_SLATE_STATE_LOST BEFORE offering result_repair!
  {
    const fx = buildCleanSlateFixture({
      sessionId: 'sess_p3_p101_badsha',
      forcedSlotOrder: 'S1_FIRST', // A=S1, B=S0
      s0PassedSuite: true,
      s1PassedSuite: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: {
        verdict: 'RETURN',
        selectedCandidate: 'B',
        reason: 'Repair B (S0) summary.',
        issues: [{ path: '/submission/summary', item: 'summary', reason: 'clarify', expected: 'fixed', observed: 'S0', correction: 'REPORT' }],
      },
    })
    await fx.orch.control('sess_p3_p101_badsha', 'continue'); await fx.orch.drive('sess_p3_p101_badsha')
    const repairOffer1 = fx.hub.offerLog.at(-1)
    assert.equal(repairOffer1.role, 'result_repair')
    // Supply S1's SHA (`s1_impl\n`) on S0's report -> repairValidator swaps to S0 and MUST reject!
    fx.hub.deliver(repairOffer1.handoffId, {
      result: {
        outcome: 'PASS',
        summary: 'S0_WITH_WRONG_S1_SHA',
        artifacts: [{ kind: 'artifact', ref: 'src/app.txt', sha256: sha256('s1_impl\n') }],
        executionReport: {
          workHistory: ['S0'],
          results: [{ criterion: 'Fix src/app.txt', result: 'ok', artifactRefs: ['src/app.txt'], testIds: ['t0'] }],
          directories: [],
          tests: [{ id: 't0', criterion: 'Fix src/app.txt', status: 'PASS', expected: 'ok', observed: 'OK', callId: 'c0', quote: 'OK' }],
          limitations: [],
          verification: [{ requirementId: 'req_v1', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'src/app.txt', environment: 'sb', testIds: ['t0'], limits: [], conclusion: 'ok' }],
        },
      },
    })
    await fx.orch.control('sess_p3_p101_badsha', 'continue'); await fx.orch.drive('sess_p3_p101_badsha')
    const activeNode = fx.eng.graph.read().graph.state.active
    const storedS0 = fx.eng.v3CandidateStore.getCleanSlateCandidate(activeNode.nodeId, activeNode.attemptId)
    assert.equal(JSON.parse(storedS0.report.text).summary, 'S0_UNIQUE_SUMMARY', 'P1-01: invalid S0 repair with S1 SHA MUST NOT overwrite savedS0!')
    assert.equal(fx.files['src/app.txt'], 's1_impl\n', 'P1-01: active workspace must be cleanly restored back to S1 after rejected S0 repair validation!')

    // 6b: Clear savedS0 while phase === REPAIR_RESULT and drive -> MUST fail closed CLEAN_SLATE_STATE_LOST before offering!
    const fxLostRep = buildCleanSlateFixture({ sessionId: 'sess_p3_p101_lostrep', forcedSlotOrder: 'S1_FIRST', s0PassedSuite: true, s1PassedSuite: true })
    await fxLostRep.bootstrapToCycle1Check()
    await fxLostRep.deliverCycle1WorkReturn()
    await fxLostRep.deliverS1Submission()
    fxLostRep.hub.deliver(fxLostRep.hub.offerLog.at(-1).handoffId, {
      result: {
        verdict: 'RETURN',
        selectedCandidate: 'A',
        reason: 'Repair A report.',
        issues: [{ path: '/submission/summary', item: 'summary', reason: 'clarify', expected: 'ok', observed: 'S1', correction: 'REPORT' }],
      },
    })
    await fxLostRep.orch.control('sess_p3_p101_lostrep', 'continue'); await fxLostRep.orch.drive('sess_p3_p101_lostrep')
    // Wait: repair offer was issued on first drive; simulate reload where savedS0 vanished before re-entering REPAIR_RESULT
    fxLostRep.eng.v3CandidateStore.cleanSlateCandidates.clear()
    // Deliver a rejected repair or reset pending handoff and re-enter advanceSteps via clean state
    const stBefore = fxLostRep.eng.graph.read()
    assert.equal(stBefore.supervision.phase, 'REPAIR_RESULT')
    const beforeOffers = fxLostRep.hub.offerLog.length
    let lostRepErr = null
    try {
      await fxLostRep.eng.continueSupervision({ expectedRevision: stBefore.revision, checkpointChecksum: stBefore.checksum, sourceAgent: 'test' })
    } catch (err) {
      lostRepErr = err
    }
    assert.equal(lostRepErr?.code, 'CLEAN_SLATE_STATE_LOST', `P1-01b: missing savedS0 during REPAIR_RESULT must fail closed CLEAN_SLATE_STATE_LOST, got ${lostRepErr?.code}`)
    assert.equal(fxLostRep.hub.offerLog.length, beforeOffers, 'P1-01b: must NOT offer result_repair when savedS0 is lost!')
  }

  // 7) P1-04 & NEW-P2-01: Tournament with maxWorkReturns=2 exposes workReturnsRemaining=0 AND mixed PLAN+WORK commits FAILED!
  {
    const fx = buildCleanSlateFixture({
      sessionId: 'sess_p3_p104_planwork',
      maxWorkReturns: 2,
      s0PassedSuite: false,
      s1PassedSuite: false,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    const selOffer = fx.hub.offerLog.at(-1)
    assert.equal(selOffer.input.reviewCycle?.workReturnsRemaining, 0, 'NEW-P2-01: active tournament reviewCycle MUST advertise workReturnsRemaining=0!')
    const offersBefore = fx.hub.offerLog.length
    fx.hub.deliver(selOffer.handoffId, {
      result: {
        verdict: 'RETURN',
        selectedCandidate: 'A',
        reason: 'Mixed PLAN + WORK defect.',
        issues: [
          { path: '/submission/summary', item: 'plan_gap', reason: 'bad plan', expected: 'ok', observed: 'fail', correction: 'PLAN' },
          { path: '/submission/summary', item: 'work_gap', reason: 'bad work', expected: 'ok', observed: 'fail', correction: 'WORK' },
        ],
      },
    })
    await fx.orch.control('sess_p3_p104_planwork', 'continue'); await fx.orch.drive('sess_p3_p104_planwork')
    const committed = fx.eng.graph.read().supervision.outcomes.at(-1)
    assert.equal(committed?.result?.outcome, 'FAILED', 'P1-04: mixed PLAN+WORK return in active tournament MUST commit FAILED!')
    assert.equal(committed?.check?.reworkLimitExhausted, true)
    assert.ok(!fx.hub.offerLog.slice(offersBefore).some(o => o.role === 'executor'), 'P1-04: MUST NOT dispatch a 3rd executor!')
  }

  // 8) P1-06: Failed S0 restoration commits a consistent S0 FAILED record (S0 report + c0 evidence + artifacts=[], ZERO S1 mixing!)
  {
    const fx = buildCleanSlateFixture({
      sessionId: 'sess_p3_p106_s0fail',
      forcedSlotOrder: 'S1_FIRST', // A=S1, B=S0
      failS0Restore: true,
      s0PassedSuite: true,
      s1PassedSuite: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'B', reason: 'Select S0', issues: [] },
    })
    await fx.orch.control('sess_p3_p106_s0fail', 'continue'); await fx.orch.drive('sess_p3_p106_s0fail')
    const committed = fx.eng.graph.read().supervision.outcomes.at(-1)
    assert.equal(committed?.result?.outcome, 'FAILED')
    assert.deepEqual(committed?.result?.artifacts, [], 'P1-06: failed S0 restore must clear unverified artifacts')
    assert.deepEqual(committed?.result?.executionReport?.workHistory, ['S0'], 'P1-06: failed S0 restore MUST use S0 report (NEVER S1 report!)')
    assert.equal(committed?.result?.executionReport?.tests?.[0]?.callId, 'c0', 'P1-06: failed S0 restore report must cite S0 callId c0')
    const trace = JSON.parse(fx.eng.host.storage.evidence.readText('ledger', committed.evidence[0].ref))
    const callIds = (trace.events ?? []).map(e => e.data?.callId).filter(Boolean)
    assert.ok(callIds.includes('c0') && !callIds.includes('c1'), 'P1-06: committed evidence must match S0 trace c0')
  }

  // 9) P1-07: Cycle-1 S0 REPORT repair followed by RETURN(WORK) -> S1 initial check MUST pass skipIntermediateExport=false!
  {
    const auditDiffCalls = []
    const fx = buildCleanSlateFixture({
      sessionId: 'sess_p3_p107_repwork',
      auditDiffCalls,
      s0PassedSuite: true,
      s1PassedSuite: true,
    })
    await fx.bootstrapToCycle1Check()
    // Cycle-1: return REPORT on S0
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: {
        verdict: 'RETURN',
        reason: 'Clarify S0 report first.',
        issues: [{ path: '/submission/summary', item: 'summary', reason: 'clarify', expected: 'S0_R1', observed: 'S0', correction: 'REPORT' }],
      },
    })
    await fx.orch.control('sess_p3_p107_repwork', 'continue'); await fx.orch.drive('sess_p3_p107_repwork')
    // Deliver repaired S0 report
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: {
        outcome: 'PASS',
        summary: 'S0_REPAIRED_C1',
        artifacts: [{ kind: 'artifact', ref: 'src/app.txt', sha256: sha256('s0_impl\n') }],
        executionReport: {
          workHistory: ['S0'],
          results: [{ criterion: 'Fix src/app.txt', result: 'ok', artifactRefs: ['src/app.txt'], testIds: ['t0'] }],
          directories: [],
          tests: [{ id: 't0', criterion: 'Fix src/app.txt', status: 'PASS', expected: 'ok', observed: 'OK', callId: 'c0', quote: 'OK' }],
          limitations: [],
          verification: [{ requirementId: 'req_v1', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'src/app.txt', environment: 'sb', testIds: ['t0'], limits: [], conclusion: 'ok' }],
        },
      },
    })
    await fx.orch.control('sess_p3_p107_repwork', 'continue'); await fx.orch.drive('sess_p3_p107_repwork')
    // Now Cycle-1 RETURN(WORK) -> dispatches clean-slate S1
    await fx.deliverCycle1WorkReturn()
    const callsBeforeS1 = auditDiffCalls.length
    await fx.deliverS1Submission()
    const s1Calls = auditDiffCalls.slice(callsBeforeS1)
    assert.ok(s1Calls.length >= 1, 'P1-07: S1 review must invoke auditDiffSnapshot')
    assert.equal(s1Calls[0].skipIntermediateExport, false, 'P1-07: earlier Cycle-1 S0 REPORT repair MUST NOT suppress S1 initial X1.patch export!')
  }

  // 10) NEW-P1-01: S0 writes S0_SHARED_CANARY, S1 writes S1_SHARED_NEW, select S0 for repair & commit ->
  //     S0 repair sees ONLY S0_SHARED_CANARY (NOT S1_SHARED_NEW), scopedCurrentFacts returns S0_SHARED_CANARY,
  //     while immutable sharedContextHistory still retains S1_SHARED_NEW!
  {
    const fx = buildCleanSlateFixture({
      sessionId: 'sess_p3_newp101',
      forcedSlotOrder: 'S1_FIRST', // A=S1, B=S0
      withSharedContext: true,
      s0PassedSuite: true,
      s1PassedSuite: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    const liveState = fx.eng.graph.read()
    const s1Assembly = readPausedCheckpoint(fx.eng).assembly
    const sharedNodeId = s1Assembly.contexts.find(c => c.content === 'BASE_SHARED')?.id
    const segId = liveState.supervision.correction.id
    fx.eng.graph.sharedContext(s1Assembly, { id: sharedNodeId, content: 'S1_SHARED_NEW', reason: 'S1 write' }, 'c_s1_sw', segId)
    await fx.deliverS1Submission()

    // Return REPORT for B (S0)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: {
        verdict: 'RETURN',
        selectedCandidate: 'B',
        reason: 'Clarify S0 summary.',
        issues: [{ path: '/submission/summary', item: 'summary', reason: 'clarify', expected: 'S0_FINAL', observed: 'S0', correction: 'REPORT' }],
      },
    })
    await fx.orch.control('sess_p3_newp101', 'continue'); await fx.orch.drive('sess_p3_newp101')
    const repairOffer = fx.hub.offerLog.at(-1)
    const repairOfferJson = JSON.stringify(repairOffer.input)
    assert.ok(repairOfferJson.includes('S0_SHARED_CANARY'), 'NEW-P1-01: S0 repair must see S0_SHARED_CANARY')
    assert.ok(!repairOfferJson.includes('S1_SHARED_NEW'), 'NEW-P1-01: S0 repair MUST NOT see losing S1_SHARED_NEW!')

    // Deliver S0 repair & ACCEPT B (S0)
    fx.hub.deliver(repairOffer.handoffId, {
      result: {
        outcome: 'PASS',
        summary: 'S0_FINAL',
        artifacts: [{ kind: 'artifact', ref: 'src/app.txt', sha256: sha256('s0_impl\n') }],
        executionReport: {
          workHistory: ['S0'],
          results: [{ criterion: 'Fix src/app.txt', result: 'ok', artifactRefs: ['src/app.txt'], testIds: ['t0'] }],
          directories: [],
          tests: [{ id: 't0', criterion: 'Fix src/app.txt', status: 'PASS', expected: 'ok', observed: 'OK', callId: 'c0', quote: 'OK' }],
          limitations: [],
          verification: [{ requirementId: 'req_v1', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'src/app.txt', environment: 'sb', testIds: ['t0'], limits: [], conclusion: 'ok' }],
        },
      },
    })
    await fx.orch.control('sess_p3_newp101', 'continue'); await fx.orch.drive('sess_p3_newp101')
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'B', reason: 'S0 wins', issues: [] },
    })
    await fx.orch.control('sess_p3_newp101', 'continue'); await fx.orch.drive('sess_p3_newp101')
    const finalState = fx.eng.graph.read()
    const taskId = finalState.supervision.outcomes.at(-1).taskId
    const effectiveFacts = scopedCurrentFacts(finalState, [taskId])
    const sharedFact = effectiveFacts.find(n => n.id === sharedNodeId)
    assert.equal(sharedFact?.content, 'S0_SHARED_CANARY', 'NEW-P1-01: committed S0 winner must project S0_SHARED_CANARY as effective current fact!')
    assert.ok(finalState.sharedContextHistory.some(r => r.content === 'S1_SHARED_NEW'), 'NEW-P1-01: immutable raw sharedContextHistory preserves S1_SHARED_NEW!')
  }

  // 11) NEW-P1-02: Exception thrown in authorizeCommit() after BOTH S0 AND S1 selection preserves savedS0,
  //     restores S1 rollback safely (and recovers from COMMIT_S0_PENDING after store rehydration!),
  //     and cleanly resumes via continue -> COMPLETE without misrouting to REPAIR_RESULT or CLEAN_SLATE_STATE_LOST!
  for (const winnerSlot of ['B', 'A']) {
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p3_newp102_${winnerSlot}`,
      forcedSlotOrder: 'S1_FIRST', // A=S1, B=S0
      s0PassedSuite: true,
      s1PassedSuite: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    const activeNode = fx.eng.graph.read().graph.state.active
    const origAuthorize = fx.eng.assuranceKernel.authorizeCommit.bind(fx.eng.assuranceKernel)
    fx.eng.assuranceKernel.authorizeCommit = () => {
      throw Object.assign(new Error('Injected commit permit failure'), { code: 'INJECTED_COMMIT_FAIL' })
    }
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: winnerSlot, reason: `Select ${winnerSlot}`, issues: [] },
    })
    await fx.orch.control(`sess_p3_newp102_${winnerSlot}`, 'continue')
    let commitErr = null
    let commitDrive = null
    try {
      commitDrive = await fx.orch.drive(`sess_p3_newp102_${winnerSlot}`)
    } catch (err) {
      commitErr = err
    } finally {
      fx.eng.assuranceKernel.authorizeCommit = origAuthorize
    }
    const stNewP102 = fx.orch.status(`sess_p3_newp102_${winnerSlot}`)
    assert.ok(
      commitErr?.code === 'INJECTED_COMMIT_FAIL'
      || (stNewP102.phase === 'NEEDS_ATTENTION' && JSON.stringify({ stNewP102, commitDrive }).includes('INJECTED_COMMIT_FAIL')),
      `NEW-P1-02 (${winnerSlot}): expected INJECTED_COMMIT_FAIL, got err=${commitErr?.code} st=${JSON.stringify(stNewP102)}`,
    )
    assert.ok(
      fx.eng.v3CandidateStore.getCleanSlateCandidate(activeNode.nodeId, activeNode.attemptId),
      `NEW-P1-02 (${winnerSlot}): failed authorizeCommit MUST NOT prematurely clear savedS0!`,
    )
    // Rehydrate store & continue -> MUST cleanly recover and complete with the exact selected winner!
    const snapJson = JSON.parse(JSON.stringify(fx.eng.v3CandidateStore.serializeState()))
    const rehydrated = new CandidateSnapshotStore()
    rehydrated.hydrateState(snapJson)
    fx.eng.v3CandidateStore = rehydrated
    // For S0 winner, ALSO simulate hard crash leaving disk on S0 + COMMIT_S0_PENDING!
    if (winnerSlot === 'B') {
      const s0Bundle = rehydrated.getCleanSlateCandidate(activeNode.nodeId, activeNode.attemptId)
      await fx.snapshotDriver.restoreCandidate(s0Bundle.snapshot)
      rehydrated.setCleanSlateLifecycleStage(activeNode.nodeId, activeNode.attemptId, 'COMMIT_S0_PENDING')
    }
    await fx.orch.control(`sess_p3_newp102_${winnerSlot}`, 'continue')
    await fx.orch.drive(`sess_p3_newp102_${winnerSlot}`)
    assert.equal(
      fx.orch.status(`sess_p3_newp102_${winnerSlot}`).phase,
      'COMPLETE',
      `NEW-P1-02 (${winnerSlot}): resume after interrupted authorizeCommit MUST reach COMPLETE cleanly!`,
    )
    const finalOut = fx.eng.graph.read().supervision.outcomes.at(-1)
    assert.equal(finalOut?.result?.outcome, 'PASS')
    assert.equal(finalOut?.check?.cleanSlateTournament?.selectedOrigin, winnerSlot === 'B' ? 'S0' : 'S1')
    assert.equal(
      fx.files['src/app.txt'],
      winnerSlot === 'B' ? 's0_impl\n' : 's1_impl\n',
      `NEW-P1-02 (${winnerSlot}): recovered workspace must match exact winning candidate!`,
    )
  }
})

test('Astra Stage-0 Pass-4 Closures (Core): P0-02 positive lifecycle+trace proof, P0-03B isError+exitCodeConflict, P0-05A/B pre-parse persist+dirty retry, P0-06A/B/C export recon+permit+equality, NEW-P0-02 mirrored symmetry, P1-01A/B interrupted repair+missing snap, P1-06 S0 permit metadata, P1-07 invalid-S1->REPORT->export, NEW-P1-01 all consumers, NEW-P1-02 post-graph-commit safety', async () => {
  const { currentSharedContexts } = await import('../engine/core.mjs')
  const { revisionSnapshot } = await import('../engine/runtime/revision-runtime.mjs')
  const { hierarchyContext } = await import('../engine/runtime/hierarchy-context.mjs')
  const { blockageCatalog } = await import('../engine/runtime/blockage-evidence.mjs')

  // 1) P0-02: Missing lifecycleStage, S0_RECORDED, and missing s0TraceSha256 after hydration ALL fail closed!
  for (const mutateMode of ['missing_stage', 's0_recorded', 'missing_trace']) {
    const fx = buildCleanSlateFixture({ sessionId: `sess_p4_p002_${mutateMode}`, forcedSlotOrder: 'S1_FIRST' })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    const saved = JSON.parse(JSON.stringify(fx.eng.v3CandidateStore.serializeState()))
    if (mutateMode === 'missing_stage') delete saved.cleanSlateCandidates[0][1].lifecycleStage
    if (mutateMode === 's0_recorded') saved.cleanSlateCandidates[0][1].lifecycleStage = 'S0_RECORDED'
    if (mutateMode === 'missing_trace') delete saved.cleanSlateCandidates[0][1].s0TraceSha256
    const store = new CandidateSnapshotStore()
    store.hydrateState(saved)
    fx.eng.v3CandidateStore = store
    let caught = null
    try { await fx.deliverS1Submission() } catch (err) { caught = err }
    const st = fx.orch.status(`sess_p4_p002_${mutateMode}`)
    assert.notEqual(st.phase, 'COMPLETE', `P0-02 (${mutateMode}): incomplete persisted S0 MUST NOT reach COMPLETE!`)
    assert.ok(
      /CLEAN_SLATE_ILLEGAL_LIFECYCLE_STAGE|CLEAN_SLATE_S1_EXECUTION_MISSING|CLEAN_SLATE_STATE_INCOMPLETE/.test(String(caught?.code ?? JSON.stringify(st))),
      `P0-02 (${mutateMode}): expected fail-closed lifecycle/trace error, got err=${caught?.code} st=${JSON.stringify(st)}`,
    )
  }

  // 2) P0-03B: Transport isError:true AND contradictory { exitCode:1, structuredVerification:{ exitCode:0 } } MUST NOT override dominance!
  for (const mode of ['isError_true', 'exitCode_conflict']) {
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p4_p003b_${mode}`,
      forcedSlotOrder: 'S1_FIRST', // A=S1 (inferior), B=S0 (superior)
      s0PassedSuite: true,
      s1PassedSuite: false,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    const offer = fx.hub.offerLog.at(-1)
    const payload = mode === 'isError_true'
      ? { candidate: 'A', exitCode: 0, provenanceValid: true, provenanceTier: 'REPO_NATIVE_TEST', syntheticReasons: [] }
      : { candidate: 'A', exitCode: 1, structuredVerification: { exitCode: 0 }, provenanceValid: true, provenanceTier: 'REPO_NATIVE_TEST', syntheticReasons: [] }
    fx.hub.deliver(offer.handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'A', reason: 'Spoofed dominance override', issues: [] },
      toolEvents: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'pc', name: 'swe_probe_candidate', arguments: '{"candidate":"A","command":"pytest"}' } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'pc', name: 'swe_probe_candidate', isError: mode === 'isError_true', content: JSON.stringify(payload) } },
      ],
    })
    await fx.orch.control(`sess_p4_p003b_${mode}`, 'continue'); await fx.orch.drive(`sess_p4_p003b_${mode}`)
    assert.notEqual(
      fx.orch.status(`sess_p4_p003b_${mode}`).phase,
      'COMPLETE',
      `P0-03B (${mode}): MUST block dominance override!`,
    )
  }

  // 3) P0-05A: PROVENANCE_FAILED paired with malformed `{}` or invalid `selectedCandidate: 'C'` STILL persists BEFORE parsing!
  for (const badReview of [{}, { verdict: 'ACCEPT', selectedCandidate: 'C', reason: 'invalid slot', issues: [] }]) {
    const tag = badReview.selectedCandidate ? 'badslot' : 'empty'
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p4_p005a_${tag}`,
      forcedSlotOrder: 'S1_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: true,
      useStrictSweGate: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    const offer1 = fx.hub.offerLog.at(-1)
    const tid = offer1.input.pairwiseTournament.tournamentId
    fx.hub.deliver(offer1.handoffId, {
      result: badReview,
      toolEvents: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'pf1', name: 'swe_probe_candidate', arguments: '{"candidate":"A","command":"pytest"}' } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'pf1', name: 'swe_probe_candidate', content: JSON.stringify({ candidate: 'A', error: 'PROVENANCE_FAILED', provenanceValid: false }), isError: false } },
      ],
    })
    await fx.orch.control(`sess_p4_p005a_${tag}`, 'continue'); await fx.orch.drive(`sess_p4_p005a_${tag}`)
    assert.equal(fx.eng.v3CandidateStore.isTournamentProvenanceFailed(tid), true, `P0-05A (${tag}): failure MUST persist even when review verdict is invalid!`)
    // Rehydrate store & send clean ACCEPT(B) -> MUST STILL be blocked!
    const saved = JSON.parse(JSON.stringify(fx.eng.v3CandidateStore.serializeState()))
    const rehydrated = new CandidateSnapshotStore()
    rehydrated.hydrateState(saved)
    fx.eng.v3CandidateStore = rehydrated
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'B', reason: 'Clean B accept after invalid review', issues: [] },
      toolEvents: [],
    })
    await fx.orch.control(`sess_p4_p005a_${tag}`, 'continue'); await fx.orch.drive(`sess_p4_p005a_${tag}`)
    assert.notEqual(fx.orch.status(`sess_p4_p005a_${tag}`).phase, 'COMPLETE', `P0-05A (${tag}): clean ACCEPT after hydrated provenance failure MUST be blocked!`)
  }

  // 4) P0-05B: Failed persistence callback leaves _persistDirty=true so same-engine retry persists durably!
  {
    let attempts = 0
    let savedBlob = null
    const store = new CandidateSnapshotStore({
      onPersist: state => {
        attempts += 1
        if (attempts === 1) throw new Error('Transient disk write error')
        savedBlob = JSON.parse(JSON.stringify(state))
      },
    })
    assert.throws(() => store.markTournamentProvenanceFailed('tourn_retry_1', { source: 'probe' }), /Transient disk write error/)
    assert.equal(store.isTournamentProvenanceFailed('tourn_retry_1'), true)
    assert.equal(savedBlob, null)
    // Same-engine retry MUST invoke onPersist again and flush durably!
    store.markTournamentProvenanceFailed('tourn_retry_1', { source: 'probe' })
    assert.equal(attempts, 2, 'P0-05B: retry after failed persist MUST call onPersist a second time!')
    const rehydrated = new CandidateSnapshotStore()
    rehydrated.hydrateState(savedBlob)
    assert.equal(rehydrated.isTournamentProvenanceFailed('tourn_retry_1'), true, 'P0-05B: rehydrated store must preserve retried provenance failure!')
  }

  // 5) P0-06A/B/C: Missing live exportReconciliation AND changed export tree digest fail closed for BOTH S0 and S1;
  //    AND bound AssuranceKernel permit rejects omitted prospectiveExportTreeDigest!
  {
    const k = new AssuranceKernel()
    const ctx = { contextDigest: 'ctx_d', unitId: 'u1', attemptId: 'a1', branchId: 'u1', snapshotDigest: 'snap_d' }
    const boundPermit = k.authorizeCommit({
      context: ctx,
      proposalHash: 'p_h',
      prospectiveExportTreeDigest: 'a'.repeat(40),
      inspectionHash: 'i_h',
      gateReceiptHash: 'g_h',
      expectedGraphRevision: 1,
      outcome: 'PASS',
    })
    assert.throws(
      () => k.verifyCommitPermit(boundPermit, { expectedGraphRevision: 1, proposalHash: 'p_h', consume: false }),
      err => err?.code === 'KERNEL_COMMIT_PERMIT_STALE',
      'P0-06B: bound permit MUST reject omitted prospectiveExportTreeDigest!',
    )

    for (const [winnerSlot, fault] of [['B', 'missing_recon'], ['A', 'missing_recon'], ['B', 'changed_digest'], ['A', 'changed_digest']]) {
      let postAcceptCalls = 0
      let acceptDelivered = false
      const fx = buildCleanSlateFixture({
        sessionId: `sess_p4_p006_${winnerSlot}_${fault}`,
        forcedSlotOrder: 'S1_FIRST', // A=S1, B=S0
        s0PassedSuite: true,
        s1PassedSuite: true,
        getExportReconciliation: () => {
          if (acceptDelivered) {
            postAcceptCalls += 1
            if (postAcceptCalls >= 1) {
              if (fault === 'missing_recon') return null
              return { reconciled: true, unexpectedCacheCount: 0, missingFromExportCount: 0, unexpectedNonManifestCount: 0, prospectiveExportTreeDigest: 'b'.repeat(40) }
            }
          }
          return { reconciled: true, unexpectedCacheCount: 0, missingFromExportCount: 0, unexpectedNonManifestCount: 0, prospectiveExportTreeDigest: 'a'.repeat(40) }
        },
      })
      await fx.bootstrapToCycle1Check()
      await fx.deliverCycle1WorkReturn()
      await fx.deliverS1Submission()
      acceptDelivered = true
      fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
        result: { verdict: 'ACCEPT', selectedCandidate: winnerSlot, reason: `Select ${winnerSlot}`, issues: [] },
      })
      await fx.orch.control(`sess_p4_p006_${winnerSlot}_${fault}`, 'continue')
      await fx.orch.drive(`sess_p4_p006_${winnerSlot}_${fault}`)
      const out = fx.eng.graph.read().supervision.outcomes.at(-1)
      assert.equal(out?.result?.outcome, 'FAILED', `P0-06 (${winnerSlot}/${fault}): MUST fail closed (NOT PASS)!`)
    }
  }

  // 6) NEW-P0-02: Mirrored losing-candidate bad export MUST NOT contaminate valid winner (symmetric for S0 and S1!)
  for (const validWinnerOrigin of ['S0', 'S1']) {
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p4_newp002_${validWinnerOrigin}`,
      forcedSlotOrder: 'S1_FIRST', // A=S1, B=S0
      s0PassedSuite: true,
      s1PassedSuite: true,
      getExportReconciliation: (_opts, files) => {
        const isS0 = files['src/app.txt'] === 's0_impl\n'
        const isWinner = (validWinnerOrigin === 'S0') ? isS0 : !isS0
        return isWinner
          ? { reconciled: true, unexpectedCacheCount: 0, missingFromExportCount: 0, unexpectedNonManifestCount: 0, prospectiveExportTreeDigest: 'c'.repeat(40) }
          : { reconciled: false, unexpectedCacheCount: 1, missingFromExportCount: 0, unexpectedNonManifestCount: 0, prospectiveExportTreeDigest: 'd'.repeat(40) }
      },
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    const winnerSlot = validWinnerOrigin === 'S0' ? 'B' : 'A'
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: winnerSlot, reason: `Select valid ${validWinnerOrigin}`, issues: [] },
    })
    await fx.orch.control(`sess_p4_newp002_${validWinnerOrigin}`, 'continue')
    await fx.orch.drive(`sess_p4_newp002_${validWinnerOrigin}`)
    const out = fx.eng.graph.read().supervision.outcomes.at(-1)
    assert.equal(out?.result?.outcome, 'PASS', `NEW-P0-02: valid winner ${validWinnerOrigin} MUST PASS despite losing candidate bad export!`)
    assert.equal(out?.check?.cleanSlateTournament?.selectedOrigin, validWinnerOrigin)
  }

  // 7) P1-01A/B: Interrupted S0 REPORT persistence keeps pendingRepairOrigin='S0' (never flips to S1!),
  //    AND missing S0 snapshot during S0 repair fails closed (never validates against S1 disk)!
  {
    const fx = buildCleanSlateFixture({ sessionId: 'sess_p4_p101a', forcedSlotOrder: 'S1_FIRST', s0PassedSuite: true, s1PassedSuite: true })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: {
        verdict: 'RETURN',
        selectedCandidate: 'B',
        reason: 'Repair S0 summary.',
        issues: [{ path: '/submission/summary', item: 'summary', reason: 'clarify', expected: 'S0_FIXED', observed: 'S0', correction: 'REPORT' }],
      },
    })
    await fx.orch.control('sess_p4_p101a', 'continue'); await fx.orch.drive('sess_p4_p101a')
    // Inject throw inside graph.updateSupervision when transitioning REPAIR_RESULT -> CHECK_RESULT!
    const origUpdateSup = fx.eng.graph.updateSupervision.bind(fx.eng.graph)
    let threwOnce = false
    fx.eng.graph.updateSupervision = (st, next) => {
      if (!threwOnce && next?.pending?.selectedCandidateRepairRunId) {
        threwOnce = true
        throw Object.assign(new Error('Interrupted after updateCleanSlateS0Report'), { code: 'INJECTED_REPAIR_INT' })
      }
      return origUpdateSup(st, next)
    }
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: {
        outcome: 'PASS',
        summary: 'S0_REPAIRED_PRE_CRASH',
        artifacts: [{ kind: 'artifact', ref: 'src/app.txt', sha256: sha256('s0_impl\n') }],
        executionReport: {
          workHistory: ['S0'],
          results: [{ criterion: 'Fix src/app.txt', result: 'ok', artifactRefs: ['src/app.txt'], testIds: ['t0'] }],
          directories: [],
          tests: [{ id: 't0', criterion: 'Fix src/app.txt', status: 'PASS', expected: 'ok', observed: 'OK', callId: 'c0', quote: 'OK' }],
          limitations: [],
          verification: [{ requirementId: 'req_v1', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'src/app.txt', environment: 'sb', testIds: ['t0'], limits: [], conclusion: 'ok' }],
        },
      },
    })
    await fx.orch.control('sess_p4_p101a', 'continue'); await fx.orch.drive('sess_p4_p101a')
    fx.eng.graph.updateSupervision = origUpdateSup
    const activeNode = fx.eng.graph.read().graph.state.active
    assert.equal(
      fx.eng.v3CandidateStore.getCleanSlateCandidate(activeNode.nodeId, activeNode.attemptId)?.pendingRepairOrigin,
      'S0',
      'P1-01A: interrupted S0 repair persistence MUST keep pendingRepairOrigin="S0"!',
    )
    // Hydrate and continue -> must NOT flip target to S1!
    const saved = JSON.parse(JSON.stringify(fx.eng.v3CandidateStore.serializeState()))
    const rehydrated = new CandidateSnapshotStore()
    rehydrated.hydrateState(saved)
    fx.eng.v3CandidateStore = rehydrated
    await fx.orch.control('sess_p4_p101a', 'continue'); await fx.orch.drive('sess_p4_p101a')
    const afterOffers = fx.hub.offerLog.filter(o => o.role === 'result_repair')
    assert.ok(
      afterOffers.every(o => !String(o.input?.previousSubmission ?? '').includes('S1_UNIQUE_SUMMARY')),
      'P1-01A: resumed S0 repair MUST NEVER offer S1_UNIQUE_SUMMARY!',
    )

    // P1-01B: Delete savedS0.snapshot during S0 REPORT repair and submit S1 SHA -> MUST fail closed CLEAN_SLATE_S0_SNAPSHOT_MISSING!
    const fxNoSnap = buildCleanSlateFixture({ sessionId: 'sess_p4_p101b', forcedSlotOrder: 'S1_FIRST', s0PassedSuite: true, s1PassedSuite: true })
    await fxNoSnap.bootstrapToCycle1Check()
    await fxNoSnap.deliverCycle1WorkReturn()
    await fxNoSnap.deliverS1Submission()
    fxNoSnap.hub.deliver(fxNoSnap.hub.offerLog.at(-1).handoffId, {
      result: {
        verdict: 'RETURN',
        selectedCandidate: 'B',
        reason: 'Repair S0 summary.',
        issues: [{ path: '/submission/summary', item: 'summary', reason: 'clarify', expected: 'ok', observed: 'S0', correction: 'REPORT' }],
      },
    })
    await fxNoSnap.orch.control('sess_p4_p101b', 'continue'); await fxNoSnap.orch.drive('sess_p4_p101b')
    const an = fxNoSnap.eng.graph.read().graph.state.active
    delete fxNoSnap.eng.v3CandidateStore.getCleanSlateCandidate(an.nodeId, an.attemptId).snapshot
    fxNoSnap.hub.deliver(fxNoSnap.hub.offerLog.at(-1).handoffId, {
      result: {
        outcome: 'PASS',
        summary: 'WRONG_S1_SHA_ON_S0',
        artifacts: [{ kind: 'artifact', ref: 'src/app.txt', sha256: sha256('s1_impl\n') }],
        executionReport: {
          workHistory: ['S0'],
          results: [{ criterion: 'Fix src/app.txt', result: 'ok', artifactRefs: ['src/app.txt'], testIds: ['t0'] }],
          directories: [],
          tests: [{ id: 't0', criterion: 'Fix src/app.txt', status: 'PASS', expected: 'ok', observed: 'OK', callId: 'c0', quote: 'OK' }],
          limitations: [],
          verification: [{ requirementId: 'req_v1', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'src/app.txt', environment: 'sb', testIds: ['t0'], limits: [], conclusion: 'ok' }],
        },
      },
    })
    await fxNoSnap.orch.control('sess_p4_p101b', 'continue'); await fxNoSnap.orch.drive('sess_p4_p101b')
    assert.notEqual(
      JSON.parse(fxNoSnap.eng.v3CandidateStore.getCleanSlateCandidate(an.nodeId, an.attemptId).report.text).summary,
      'WRONG_S1_SHA_ON_S0',
      'P1-01B: missing S0 snapshot MUST NEVER validate S1 SHA against active disk!',
    )
  }

  // 8) P1-06: Failed S0 restoration passes S0-scoped inspectionHash, S0 snapshotDigest, and null exportDigest to authorizeCommit!
  {
    const fx = buildCleanSlateFixture({
      sessionId: 'sess_p4_p106_permit',
      forcedSlotOrder: 'S1_FIRST', // A=S1, B=S0
      failS0Restore: true,
      s0PassedSuite: true,
      s1PassedSuite: true,
      getExportReconciliation: () => ({ reconciled: true, unexpectedCacheCount: 0, missingFromExportCount: 0, unexpectedNonManifestCount: 0, prospectiveExportTreeDigest: 'e'.repeat(40) }),
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    const an = fx.eng.graph.read().graph.state.active
    const savedS0 = fx.eng.v3CandidateStore.getCleanSlateCandidate(an.nodeId, an.attemptId)
    const expectedS0InspHash = digest(savedS0.inspected)
    const expectedS0SnapDigest = savedS0.workspaceAuditSnapshot.snapshotDigest
    let capturedAuthArgs = null
    const origAuth = fx.eng.assuranceKernel.authorizeCommit.bind(fx.eng.assuranceKernel)
    fx.eng.assuranceKernel.authorizeCommit = args => {
      capturedAuthArgs = args
      return origAuth(args)
    }
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'B', reason: 'Select S0', issues: [] },
    })
    await fx.orch.control('sess_p4_p106_permit', 'continue'); await fx.orch.drive('sess_p4_p106_permit')
    assert.ok(capturedAuthArgs, 'authorizeCommit must be called')
    assert.equal(capturedAuthArgs.inspectionHash, expectedS0InspHash, 'P1-06: failed S0 restore MUST pass S0 inspectionHash (NOT S1)!')
    assert.equal(capturedAuthArgs.context.snapshotDigest, expectedS0SnapDigest, 'P1-06: failed S0 restore MUST pass S0 snapshotDigest (NOT S1)!')
    assert.equal(capturedAuthArgs.prospectiveExportTreeDigest, null, 'P1-06: failed S0 restore MUST NOT inherit S1 prospectiveExportTreeDigest!')
  }

  // 9) P1-07: S1 submits invalid artifact SHA -> direct REPORT repair -> ACCEPT MUST still run export-enabled auditDiffSnapshot!
  {
    const auditCalls = []
    const fx = buildCleanSlateFixture({
      sessionId: 'sess_p4_p107_invalids1',
      auditDiffCalls: auditCalls,
      forcedSlotOrder: 'S1_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    const callsBeforeS1 = auditCalls.length
    // S1 submits WRONG artifact SHA -> fails inspectResult -> routes directly to REPAIR_RESULT before auditDiffSnapshot!
    fx.files['src/app.txt'] = 's1_impl\n'; fx.syncWorkspaceBlobs()
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: {
        outcome: 'PASS',
        summary: 'S1_BAD_SHA_INITIAL',
        artifacts: [{ kind: 'artifact', ref: 'src/app.txt', sha256: '0'.repeat(64) }],
        executionReport: {
          workHistory: ['S1'],
          results: [{ criterion: 'Fix src/app.txt', result: 'ok', artifactRefs: ['src/app.txt'], testIds: ['t1'] }],
          directories: [],
          tests: [{ id: 't1', criterion: 'Fix src/app.txt', status: 'PASS', expected: 'ok', observed: 'OK', callId: 'c1', quote: 'OK' }],
          limitations: [],
          verification: [{ requirementId: 'req_v1', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'src/app.txt', environment: 'sb', testIds: ['t1'], limits: [], conclusion: 'ok' }],
        },
      },
      toolEvents: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'c1', name: 'host_verify', arguments: '{}' } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'c1', name: 'host_verify', content: 'OK', isError: false } },
      ],
    })
    await fx.orch.control('sess_p4_p107_invalids1', 'continue'); await fx.orch.drive('sess_p4_p107_invalids1')
    assert.equal(fx.hub.offerLog.at(-1).role, 'result_repair')
    // Repair S1's SHA without modifying workspace
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: {
        outcome: 'PASS',
        summary: 'S1_REPAIRED_SHA',
        artifacts: [{ kind: 'artifact', ref: 'src/app.txt', sha256: sha256('s1_impl\n') }],
        executionReport: {
          workHistory: ['S1'],
          results: [{ criterion: 'Fix src/app.txt', result: 'ok', artifactRefs: ['src/app.txt'], testIds: ['t1'] }],
          directories: [],
          tests: [{ id: 't1', criterion: 'Fix src/app.txt', status: 'PASS', expected: 'ok', observed: 'OK', callId: 'c1', quote: 'OK' }],
          limitations: [],
          verification: [{ requirementId: 'req_v1', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'src/app.txt', environment: 'sb', testIds: ['t1'], limits: [], conclusion: 'ok' }],
        },
      },
    })
    await fx.orch.control('sess_p4_p107_invalids1', 'continue'); await fx.orch.drive('sess_p4_p107_invalids1')
    const s1AuditCalls = auditCalls.slice(callsBeforeS1)
    assert.ok(
      s1AuditCalls.some(c => c.skipIntermediateExport === false && c.content === 's1_impl\n'),
      `P1-07: repaired S1 MUST receive an export-enabled auditDiffSnapshot call! got=${JSON.stringify(s1AuditCalls)}`,
    )
  }

  // 10) NEW-P1-01: currentSharedContexts, revisionSnapshot, hierarchyContext, and blockageCatalog ALL project winning S0 (rev=2), NEVER losing S1!
  {
    const fx = buildCleanSlateFixture({
      sessionId: 'sess_p4_newp101_all',
      forcedSlotOrder: 'S1_FIRST', // A=S1, B=S0
      withSharedContext: true,
      s0PassedSuite: true,
      s1PassedSuite: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    const liveState = fx.eng.graph.read()
    const s1Assembly = readPausedCheckpoint(fx.eng).assembly
    const sharedNodeId = s1Assembly.contexts.find(c => c.content === 'BASE_SHARED')?.id
    const segId = liveState.supervision.correction.id
    fx.eng.graph.sharedContext(s1Assembly, { id: sharedNodeId, content: 'S1_LOSER_1', reason: 'r1' }, 'c_s1_l1', segId)
    fx.eng.graph.sharedContext(s1Assembly, { id: sharedNodeId, content: 'S1_LOSER_2', reason: 'r2' }, 'c_s1_l2', segId)
    await fx.deliverS1Submission()
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'B', reason: 'Select S0', issues: [] },
    })
    await fx.orch.control('sess_p4_newp101_all', 'continue'); await fx.orch.drive('sess_p4_newp101_all')
    const finalState = fx.eng.graph.read()
    const curShared = currentSharedContexts(finalState)
    const curNode = curShared.find(n => n.id === sharedNodeId)
    assert.equal(curNode?.content, 'S0_SHARED_CANARY', 'NEW-P1-01: currentSharedContexts must project winning S0!')
    assert.equal(curNode?.revision, 2, 'NEW-P1-01: currentSharedContexts must project winning visible revision 2 (NOT raw 4)!')

    const revSnap = revisionSnapshot(fx.eng)
    const revNode = revSnap.sharedContexts?.find(n => n.id === sharedNodeId)
    assert.equal(revNode?.content, 'S0_SHARED_CANARY', 'NEW-P1-01: revisionSnapshot must project winning S0!')
    assert.equal(revNode?.revision, 2, 'NEW-P1-01: revisionSnapshot must project visible revision 2!')

    const rootId = finalState.graph.state.plan.hierarchy?.root ?? finalState.graph.state.plan.nodes[0].id
    const hCtx = hierarchyContext(fx.eng, finalState, rootId, { final: true, signal: new AbortController().signal })
    const hShared = hCtx.input.sharedContexts?.find(n => n.id === sharedNodeId)
    assert.equal(hShared?.content, 'S0_SHARED_CANARY', 'NEW-P1-01: final hierarchyContext must project winning S0!')
    assert.ok(!JSON.stringify(hCtx.input.sharedContexts ?? []).includes('S1_LOSER'), 'NEW-P1-01: hierarchyContext must NOT expose losing S1!')

    const cat = blockageCatalog(fx.eng, finalState, new AbortController().signal)
    const catShared = cat.get('shared')?.load()
    assert.equal(catShared?.current?.find(n => n.id === sharedNodeId)?.content, 'S0_SHARED_CANARY')
    assert.ok(!JSON.stringify(catShared?.history ?? []).includes('S1_LOSER'), 'NEW-P1-01: blockageCatalog shared history must filter losing S1!')
  }

  // 11) NEW-P1-02: Exception thrown AFTER graph.finishSupervised() commits S0 PASS (or inside publish('result-committed'))
  //     MUST keep disk on S0 (NEVER roll disk back to S1 while graph records S0 PASS)!
  for (const faultPoint of ['after_finishSupervised', 'publish_throws']) {
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p4_newp102_${faultPoint}`,
      forcedSlotOrder: 'S1_FIRST', // A=S1, B=S0
      s0PassedSuite: true,
      s1PassedSuite: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    const origFinish = fx.eng.graph.finishSupervised.bind(fx.eng.graph)
    const origPublish = fx.eng.publish.bind(fx.eng)
    if (faultPoint === 'after_finishSupervised') {
      fx.eng.graph.finishSupervised = args => {
        const res = origFinish(args)
        throw Object.assign(new Error('Crash right after finishSupervised'), { code: 'POST_GRAPH_COMMIT_CRASH' })
      }
    } else {
      fx.eng.publish = event => {
        if (event === 'result-committed') {
          throw Object.assign(new Error('Publish listener threw'), { code: 'PUBLISH_THREW' })
        }
        return origPublish(event)
      }
    }
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'B', reason: 'Select S0', issues: [] },
    })
    await fx.orch.control(`sess_p4_newp102_${faultPoint}`, 'continue')
    try {
      await fx.orch.drive(`sess_p4_newp102_${faultPoint}`)
    } catch {} finally {
      fx.eng.graph.finishSupervised = origFinish
      fx.eng.publish = origPublish
    }
    const postState = fx.eng.graph.read()
    const out = postState.supervision.outcomes.at(-1)
    assert.equal(out?.result?.outcome, 'PASS', `NEW-P1-02 (${faultPoint}): graph recorded S0 PASS`)
    assert.equal(out?.check?.cleanSlateTournament?.selectedOrigin, 'S0')
    assert.equal(
      fx.files['src/app.txt'],
      's0_impl\n',
      `NEW-P1-02 (${faultPoint}): disk MUST stay on committed winner S0 (NEVER roll back to S1)!`,
    )
  }
})

test('Astra Stage-0 Pass-5 Closures (Core): P0-02 canonical trace+digest, P0-03B ok=false+envelope conflict, P0-05A/B rawText pre-parse+frozen S1 aux drift, P0-06A/B null reviewed+S1 resume drift, P0-07 cross-umask resume, P1-01 origin-strict repair, P1-06 complete S0 inspection, NEW-P1-01 visible revision amendments, NEW-P1-02 3-state commit resolution, P4-NEW-P0-01 export receipts', async () => {
  const { currentSharedContexts } = await import('../engine/core.mjs')
  const { blockageCatalog } = await import('../engine/runtime/blockage-evidence.mjs')
  const getBundle = fx => [...fx.eng.v3CandidateStore.cleanSlateCandidates.values()][0]

  const driveAndExpectBlocked = async (fx, sid, codeRe, msg) => {
    let caught = null
    let driveOut = null
    try { driveOut = await fx.orch.drive(sid) } catch (err) { caught = err }
    const st = fx.orch.status(sid)
    assert.notEqual(st.phase, 'COMPLETE', `${msg} (phase must NOT be COMPLETE; got st=${JSON.stringify(st)})`)
    const combined = `${caught?.code ?? ''} ${caught?.message ?? ''} ${JSON.stringify(driveOut ?? {})} ${JSON.stringify(st)}`
    assert.ok(codeRe.test(combined), `${msg}: expected ${codeRe}, got ${combined}`)
    return { caught, driveOut, st }
  }

  // 1) P0-02: uppercase S1 trace, unrelated 64-hex trace contradicting S0 report, empty integrityDigest, non-boolean provenanceValid
  for (const mutation of ['upper_s1_trace', 'unrelated_s0_trace', 'empty_digest', 'non_bool_prov']) {
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p5_p002_${mutation}`,
      forcedSlotOrder: 'S1_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    const b = getBundle(fx)
    const s1Trace = fx.eng.graph.read().supervision.pending.report.evidence[0].sha256
    if (mutation === 'upper_s1_trace') b.s0TraceSha256 = s1Trace.toUpperCase()
    else if (mutation === 'unrelated_s0_trace') b.s0TraceSha256 = 'f'.repeat(64)
    else if (mutation === 'empty_digest') b.snapshot.integrityDigest = ''
    else if (mutation === 'non_bool_prov') b.snapshot.provenanceValid = 'yes'
    const saved = fx.eng.v3CandidateStore.serializeState()
    fx.eng.v3CandidateStore.hydrateState(saved)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'A', reason: 'Try accept S1', issues: [] },
    })
    await fx.orch.control(`sess_p5_p002_${mutation}`, 'continue')
    await driveAndExpectBlocked(
      fx,
      `sess_p5_p002_${mutation}`,
      /CLEAN_SLATE_S1_EXECUTION_MISSING|CLEAN_SLATE_S0_SNAPSHOT_MISSING/,
      `P0-02 (${mutation})`,
    )
  }

  // 2) P0-03B: { ok: false, exitCode: 0 } AND conflicting envelope vs serialized content exitCode MUST NOT clear mechanical inferiority
  for (const probeMode of ['ok_false_exit0', 'envelope_vs_content_conflict']) {
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p5_p003b_${probeMode}`,
      forcedSlotOrder: 'S1_FIRST', // A=S1 (inferior), B=S0 (passing)
      s0PassedSuite: true,
      s1PassedSuite: false,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    const toolResult = probeMode === 'ok_false_exit0'
      ? {
          callId: 'p_bad',
          name: 'swe_probe_candidate',
          value: { candidate: 'A', ok: false, exitCode: 0, provenanceValid: true, provenanceTier: 'REPO_NATIVE_TEST', syntheticReasons: [] },
          isError: false,
        }
      : {
          callId: 'p_bad',
          name: 'swe_probe_candidate',
          exitCode: 0,
          content: JSON.stringify({ candidate: 'A', exitCode: 1, ok: false, provenanceValid: true, provenanceTier: 'REPO_NATIVE_TEST' }),
          isError: false,
        }
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'A', reason: 'Claim inferior A passes', issues: [] },
      toolEvents: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'p_bad', name: 'swe_probe_candidate', arguments: JSON.stringify({ candidate: 'A' }) } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: toolResult },
      ],
    })
    await fx.orch.control(`sess_p5_p003b_${probeMode}`, 'continue')
    await driveAndExpectBlocked(
      fx,
      `sess_p5_p003b_${probeMode}`,
      /MECHANICAL_DOMINANCE|contradict|HARD_AUDIT_GATE/i,
      `P0-03B (${probeMode})`,
    )
  }

  // 3) P0-05A: malformed rawText ('not valid JSON') with PROVENANCE_FAILED probe MUST still persist failure before parseModelJSON throws!
  {
    const fx = buildCleanSlateFixture({
      sessionId: 'sess_p5_p005a_rawtext',
      forcedSlotOrder: 'S1_FIRST', // A=S1, B=S0
      s0PassedSuite: true,
      s1PassedSuite: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    const offerId = fx.hub.offerLog.at(-1).handoffId
    fx.hub.deliver(offerId, {
      rawText: 'not valid JSON at all {{{',
      toolEvents: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'p_prov', name: 'swe_probe_candidate', arguments: JSON.stringify({ candidate: 'A' }) } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'p_prov', name: 'swe_probe_candidate', value: { candidate: 'A', error: 'PROVENANCE_FAILED', provenanceValid: false }, isError: true } },
      ],
    })
    await fx.orch.control('sess_p5_p005a_rawtext', 'continue')
    try { await fx.orch.drive('sess_p5_p005a_rawtext') } catch {}
    assert.notEqual(fx.orch.status('sess_p5_p005a_rawtext').phase, 'COMPLETE')
    const tournId = getBundle(fx).frozenTournamentId
    assert.equal(
      fx.eng.v3CandidateStore.isTournamentProvenanceFailed(tournId),
      true,
      'P0-05A: PROVENANCE_FAILED MUST persist even when delivery.rawText is invalid JSON!',
    )
    // Hydrate into fresh store state and deliver a clean ACCEPT(B) -> MUST still be blocked (NEVER COMPLETE / PASS)!
    const savedProv = JSON.parse(JSON.stringify(fx.eng.v3CandidateStore.serializeState()))
    const rehydratedProv = new CandidateSnapshotStore()
    rehydratedProv.hydrateState(savedProv)
    fx.eng.v3CandidateStore = rehydratedProv
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'B', reason: 'Clean retry accept S0', issues: [] },
      toolEvents: [],
    })
    await fx.orch.control('sess_p5_p005a_rawtext', 'continue')
    await fx.orch.drive('sess_p5_p005a_rawtext')
    assert.notEqual(
      fx.orch.status('sess_p5_p005a_rawtext').phase,
      'COMPLETE',
      'P0-05A: subsequent clean ACCEPT after rawText PROVENANCE_FAILED MUST be blocked!',
    )
  }

  // 4) P0-05B: resume MUST revalidate persisted frozenS1Snapshot (catching aux drift even when primary digest is unchanged!)
  {
    const fx = buildCleanSlateFixture({
      sessionId: 'sess_p5_p005b_auxdrift',
      forcedSlotOrder: 'S1_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    // Simulate auxiliary cache/ignored drift between selector offer and resume (primary digest unchanged!)
    const origReval = fx.eng.host.workspace.incrementalSnapshotter.revalidateCandidate
    fx.eng.host.workspace.incrementalSnapshotter.revalidateCandidate = snap => {
      const base = origReval(snap)
      return { ...base, ok: false, provenanceValid: false, errorCode: 'PROVENANCE_FAILED', auxError: 'CACHE_INVENTORY_MISMATCH' }
    }
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'A', reason: 'Accept S1 despite aux drift', issues: [] },
    })
    await fx.orch.control('sess_p5_p005b_auxdrift', 'continue')
    await driveAndExpectBlocked(
      fx,
      'sess_p5_p005b_auxdrift',
      /REPORT_REPAIR_WORKSPACE_DRIFT/,
      'P0-05B',
    )
  }

  // 5) P0-06A (null reviewed digest) + P0-06B (S1 reconciliation changed across resume before live re-audit)
  for (const winnerSlot of ['A', 'B']) {
    let delivered = false
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p5_p006a_nullrev_${winnerSlot}`,
      forcedSlotOrder: 'S1_FIRST', // A=S1, B=S0
      s0PassedSuite: true,
      s1PassedSuite: true,
      getExportReconciliation: () => (
        delivered
          ? { reconciled: true, unexpectedCacheCount: 0, missingFromExportCount: 0, unexpectedNonManifestCount: 0, prospectiveExportTreeDigest: 'a'.repeat(40) }
          : { reconciled: true, unexpectedCacheCount: 0, missingFromExportCount: 0, unexpectedNonManifestCount: 0, prospectiveExportTreeDigest: null }
      ),
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    delivered = true
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: winnerSlot, reason: `Select ${winnerSlot}`, issues: [] },
    })
    await fx.orch.control(`sess_p5_p006a_nullrev_${winnerSlot}`, 'continue')
    await fx.orch.drive(`sess_p5_p006a_nullrev_${winnerSlot}`)
    assert.equal(
      fx.eng.graph.read().supervision.outcomes.at(-1)?.result?.outcome,
      'FAILED',
      `P0-06A (${winnerSlot}): null reviewed prospectiveExportTreeDigest MUST fail closed (NOT PASS)!`,
    )
  }

  // 6) P0-07: cross-umask resume reuses frozenS1Snapshot via revalidateCandidate (NO false REPORT_REPAIR_WORKSPACE_DRIFT!)
  {
    const fx = buildCleanSlateFixture({
      sessionId: 'sess_p5_p007_umask',
      forcedSlotOrder: 'S1_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    // Simulate process umask change so a fresh captureCandidate() would produce a DIFFERENT digest,
    // while revalidateCandidate(frozenS1Snapshot) continues to return true using frozen modeBasis!
    let captureCalledOnResume = false
    fx.eng.host.workspace.incrementalSnapshotter.captureCandidate = () => {
      captureCalledOnResume = true
      return { ok: true, provenanceValid: true, id: 'wrong_umask_snap', integrityDigest: '9'.repeat(64) }
    }
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'A', reason: 'Accept S1 across umask', issues: [] },
    })
    await fx.orch.control('sess_p5_p007_umask', 'continue')
    await fx.orch.drive('sess_p5_p007_umask')
    assert.equal(captureCalledOnResume, false, 'P0-07: resume MUST revalidate frozenS1Snapshot instead of calling captureCandidate!')
    assert.equal(fx.eng.graph.read().supervision.outcomes.at(-1)?.result?.outcome, 'PASS', 'P0-07: valid cross-umask resume MUST PASS!')
  }

  // 7) P1-01: valid RETURN(REPORT) selecting S0 -> missing S0 report OR missing S0 localFacts MUST fail closed with exact error code (ZERO fallback S1 offer!)
  for (const missingField of ['report', 'localFacts', 'control_intact']) {
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p5_p101_${missingField}`,
      forcedSlotOrder: 'S1_FIRST', // A=S1, B=S0
      s0PassedSuite: true,
      s1PassedSuite: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    assert.equal(fx.eng.graph.read().supervision.phase, 'CHECK_RESULT', `P1-01 (${missingField}): pre-injection phase must be CHECK_RESULT`)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: {
        verdict: 'RETURN',
        selectedCandidate: 'B',
        reason: 'Repair S0 report',
        issues: [{ path: '/submission/summary', item: 'summary', reason: 'clarify S0 summary', expected: 'fixed', observed: 'old', correction: 'REPORT' }],
      },
    })
    await fx.orch.control(`sess_p5_p101_${missingField}`, 'continue')
    let injectionHits = 0
    const origSetTarget = fx.eng.v3CandidateStore.setPendingCleanSlateRepairTarget.bind(fx.eng.v3CandidateStore)
    fx.eng.v3CandidateStore.setPendingCleanSlateRepairTarget = (...args) => {
      const r = origSetTarget(...args)
      if (args[2] === 'S0') {
        injectionHits += 1
        if (missingField !== 'control_intact') {
          const b = getBundle(fx)
          delete b[missingField]
        }
      }
      return r
    }
    const offersBeforeRepair = fx.hub.offerLog.length
    if (missingField === 'control_intact') {
      await fx.orch.drive(`sess_p5_p101_${missingField}`)
      assert.equal(injectionHits, 1, 'P1-01 control: setPendingCleanSlateRepairTarget MUST be hit exactly once!')
      const repairOffer = fx.hub.offerLog.at(-1)
      assert.equal(repairOffer.role, 'result_repair')
      assert.ok(JSON.stringify(repairOffer.input).includes('S0_UNIQUE_SUMMARY'), 'P1-01 control: intact S0 repair MUST offer S0_UNIQUE_SUMMARY!')
      assert.ok(!JSON.stringify(repairOffer.input).includes('S1_UNIQUE_SUMMARY'), 'P1-01 control: intact S0 repair MUST NOT offer S1_UNIQUE_SUMMARY!')
    } else {
      await driveAndExpectBlocked(
        fx,
        `sess_p5_p101_${missingField}`,
        /CLEAN_SLATE_S0_REPAIR_CONTEXT_MISSING/,
        `P1-01 (missing ${missingField})`,
      )
      assert.equal(injectionHits, 1, `P1-01 (missing ${missingField}): fault injection MUST be hit exactly once!`)
      assert.equal(
        fx.hub.offerLog.length,
        offersBeforeRepair,
        `P1-01 (missing ${missingField}): MUST NOT emit a fallback S1 result_repair offer!`,
      )
    }
  }

  // 8) P1-06: missing savedS0.inspected fails closed on tournament activation AND never leaks S1 inspectionHash/workHistory!
  {
    const fx = buildCleanSlateFixture({
      sessionId: 'sess_p5_p106_missing_insp',
      forcedSlotOrder: 'S1_FIRST', // A=S1, B=S0
      s0PassedSuite: true,
      s1PassedSuite: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    delete getBundle(fx).inspected
    fx.eng.v3CandidateStore.hydrateState(fx.eng.v3CandidateStore.serializeState())
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'B', reason: 'Accept S0', issues: [] },
    })
    await fx.orch.control('sess_p5_p106_missing_insp', 'continue')
    await driveAndExpectBlocked(
      fx,
      'sess_p5_p106_missing_insp',
      /CLEAN_SLATE_S0_METADATA_INCOMPLETE/,
      'P1-06',
    )
  }

  // 9) NEW-P1-01: visible revision numbering matches blockageCatalog history AND factAmendments for BOTH S0 and S1 winners!
  for (const winnerSlot of ['B', 'A']) {
    const winnerName = winnerSlot === 'B' ? 'S0' : 'S1'
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p5_newp101_${winnerName}`,
      forcedSlotOrder: 'S1_FIRST', // A=S1, B=S0
      withSharedContext: true,
      s0PassedSuite: true,
      s1PassedSuite: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    const liveState = fx.eng.graph.read()
    const s1Assembly = readPausedCheckpoint(fx.eng).assembly
    const sharedNodeId = s1Assembly.contexts.find(c => c.content === 'BASE_SHARED')?.id
    const segId = liveState.supervision.correction.id
    fx.eng.graph.sharedContext(s1Assembly, { id: sharedNodeId, content: 'S1_SHARED_UPDATE', reason: 'r1' }, 'c_s1_u1', segId)
    await fx.deliverS1Submission()
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: winnerSlot, reason: `Select ${winnerName}`, issues: [] },
    })
    await fx.orch.control(`sess_p5_newp101_${winnerName}`, 'continue')
    await fx.orch.drive(`sess_p5_newp101_${winnerName}`)
    const finalState = fx.eng.graph.read()
    const expectedContent = winnerName === 'S0' ? 'S0_SHARED_CANARY' : 'S1_SHARED_UPDATE'
    assert.equal(currentSharedContexts(finalState).find(n => n.id === sharedNodeId)?.revision, 2)
    assert.equal(currentSharedContexts(finalState).find(n => n.id === sharedNodeId)?.content, expectedContent)
    const catShared = blockageCatalog(fx.eng, finalState, new AbortController().signal).get('shared')?.load()
    const histRows = (catShared?.history ?? []).filter(r => r.id === sharedNodeId)
    assert.equal(histRows.length, 1, `NEW-P1-01 (${winnerName}): blockage history must contain exactly 1 winner row`)
    assert.equal(histRows[0].revision, 2, `NEW-P1-01 (${winnerName}): blockage history MUST report visible revision 2 (NOT raw 3)!`)

    // Amendment against visible revision 2 -> rev 3 MUST be accepted, rev 4 MUST be rejected as STALE!
    const basePlan = finalState.graph.state.plan
    const planNodes = basePlan.nodes.map(n => ({ key: n.key, kind: n.kind, label: n.label, ...(n.parent ? { parent: basePlan.nodes.find(p => p.id === n.parent)?.key } : {}), ...(n.mode ? { mode: n.mode } : {}) }))
    const ctxNodes = finalState.contexts.nodes.map(n => ({ key: n.key, content: n.content, parents: [], ...(n.mutable ? { mutable: true } : {}) }))
    const ctxBindings = finalState.contexts.bindings.map(b => ({
      task: basePlan.nodes.find(n => n.id === b.taskId)?.key,
      instruction: b.instruction,
      ...(b.baseline ? { baseline: b.baseline } : {}),
      contexts: b.contexts.map(cid => finalState.contexts.nodes.find(cn => cn.id === cid)?.key),
      inheritReports: [],
      tools: b.tools,
      ...(b.completion ? { completion: b.completion } : {}),
    }))
    const baseProposal = {
      taskGraph: { title: basePlan.title, ...(basePlan.ruleVersion ? { ruleVersion: basePlan.ruleVersion } : {}), ...(basePlan.hierarchy ? { hierarchy: basePlan.hierarchy } : {}), nodes: planNodes, edges: [] },
      contextGraph: { nodes: ctxNodes, bindings: ctxBindings },
      invalidateReports: [],
    }
    assert.throws(
      () => fx.eng.graph.prepareRevision({
        ...baseProposal,
        factAmendments: [{ id: sharedNodeId, revision: 4, content: 'AMENDED_REV4', reason: 'stale raw rev', evidence: ['ev1'] }],
      }),
      err => err?.code === 'SHARED_CONTEXT_AMENDMENT_STALE',
      `NEW-P1-01 (${winnerName}): raw storage revision 4 MUST be rejected as SHARED_CONTEXT_AMENDMENT_STALE!`,
    )
    const preparedRev3 = fx.eng.graph.prepareRevision({
      ...baseProposal,
      factAmendments: [{ id: sharedNodeId, revision: 3, content: 'AMENDED_REV3', reason: 'visible rev 3', evidence: ['ev1'] }],
    })
    assert.equal(preparedRev3.effect, true, `NEW-P1-01 (${winnerName}): visible revision 3 amendment MUST prepare cleanly!`)
  }

  // 10) NEW-P1-02 + P5-NEW-P1-02:
  //     (a) finishSupervised throws AFTER writing AND next graph.read() throws -> UNKNOWN preserves COMMIT_S0_PENDING & keeps disk on S0!
  //     (b) publish('result-committed') throws AFTER finishSupervised acknowledged AND next graph.read() throws -> COMMITTED keeps disk on S0 & clears savedS0!
  for (const mode of ['finish_throws_read_throws', 'publish_throws_read_throws']) {
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p5_newp102_${mode}`,
      forcedSlotOrder: 'S1_FIRST', // A=S1, B=S0
      s0PassedSuite: true,
      s1PassedSuite: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    const origFinish = fx.eng.graph.finishSupervised.bind(fx.eng.graph)
    const origPublish = fx.eng.publish.bind(fx.eng)
    const origRead = fx.eng.graph.read.bind(fx.eng.graph)
    let failNextGraphRead = false
    if (mode === 'finish_throws_read_throws') {
      fx.eng.graph.finishSupervised = args => {
        origFinish(args)
        failNextGraphRead = true
        throw Object.assign(new Error('Post-write finishSupervised threw'), { code: 'FINISH_POST_WRITE_THREW' })
      }
    } else {
      fx.eng.publish = event => {
        if (event === 'result-committed') {
          failNextGraphRead = true
          throw Object.assign(new Error('Publish threw'), { code: 'PUBLISH_THREW' })
        }
        return origPublish(event)
      }
    }
    fx.eng.graph.read = () => {
      if (failNextGraphRead) {
        failNextGraphRead = false
        throw Object.assign(new Error('Transient graph read failure'), { code: 'TRANSIENT_READ_FAIL' })
      }
      return origRead()
    }
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'B', reason: 'Select S0', issues: [] },
    })
    await fx.orch.control(`sess_p5_newp102_${mode}`, 'continue')
    let caughtErr = null
    try {
      await fx.orch.drive(`sess_p5_newp102_${mode}`)
    } catch (err) {
      caughtErr = err
    } finally {
      fx.eng.graph.finishSupervised = origFinish
      fx.eng.publish = origPublish
      fx.eng.graph.read = origRead
    }
    const postSt = fx.orch.status(`sess_p5_newp102_${mode}`)
    assert.ok(caughtErr || postSt.phase !== 'COMPLETE', `NEW-P1-02 (${mode}): commit error must propagate or halt session`)
    assert.equal(fx.files['src/app.txt'], 's0_impl\n', `NEW-P1-02 (${mode}): MUST keep disk on S0 (NEVER roll back to S1)!`)
    if (mode === 'finish_throws_read_throws') {
      assert.equal(getBundle(fx)?.lifecycleStage, 'COMMIT_S0_PENDING', 'NEW-P1-02: UNKNOWN commit status MUST preserve COMMIT_S0_PENDING!')
    } else {
      assert.equal(getBundle(fx), undefined, 'P5-NEW-P1-02: authoritative graphCommitAcknowledged MUST resolve COMMITTED and clear savedS0!')
    }
  }

  // 11) P4-NEW-P0-01: Mandatory measurement export receipts (S1 export error + deleted X0 patch MUST both block PASS!)
  for (const exportFault of ['s1_inside_workspace', 'x0_deleted_after_offer', 'all_valid']) {
    let x0Deleted = false
    let callIdx = 0
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p5_export_${exportFault}`,
      forcedSlotOrder: 'S1_FIRST', // A=S1, B=S0
      s0PassedSuite: true,
      s1PassedSuite: true,
      getExportReconciliation: () => ({ reconciled: true, unexpectedCacheCount: 0, missingFromExportCount: 0, unexpectedNonManifestCount: 0, prospectiveExportTreeDigest: 'a'.repeat(40) }),
      onIntermediateExport: (opts, snap) => {
        callIdx += 1
        const isS0 = String(opts?.candidateGenerationId ?? '').endsWith(':S0')
        if (!isS0 && exportFault === 's1_inside_workspace') {
          return { ok: false, enabled: true, error: 'TARGET_DIR_INSIDE_WORKSPACE', candidateGenerationId: opts?.candidateGenerationId }
        }
        return {
          ok: true,
          enabled: true,
          candidateGenerationId: opts?.candidateGenerationId,
          patchPath: isS0 ? '/tmp/X0.patch' : '/tmp/X1.patch',
          patchBytes: 12,
          patchSha256: 'c'.repeat(64),
          deliveryManifestDigest: snap.deliveryManifestDigest,
          reviewedTreeDigest: 'a'.repeat(40),
          actualStagedTreeDigest: 'a'.repeat(40),
        }
      },
      verifyIntermediateExportReceipt: receipt => {
        if (!receipt || receipt.ok !== true) return { ok: false, reason: receipt?.error ?? 'FAILED' }
        if (x0Deleted && receipt.patchPath === '/tmp/X0.patch') return { ok: false, reason: 'EXPORT_PATCH_FILE_MISSING' }
        return { ok: true }
      },
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    if (exportFault === 'x0_deleted_after_offer') x0Deleted = true
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'B', reason: 'Select S0', issues: [] },
    })
    await fx.orch.control(`sess_p5_export_${exportFault}`, 'continue')
    await fx.orch.drive(`sess_p5_export_${exportFault}`)
    const out = fx.eng.graph.read().supervision.outcomes.at(-1)
    assert.equal(
      out?.result?.outcome,
      exportFault === 'all_valid' ? 'PASS' : 'FAILED',
      `P4-NEW-P0-01 (${exportFault}): invalid or incomplete frozen-pair export receipt MUST block PASS!`,
    )
  }
})

// Astra Stage-0 Pass-9/Pass-10 (P8-NEW-P1-06 + P9-NEW-P1-06): single hardened Pillar-D rejection verifier
// shared across Pass-6, Pass-7, Pass-8, Pass-9, and Pass-10 tests!
// - Iterative unbounded-depth traversal (fails CLOSED returning true if maxVisited exceeded — ZERO depth-8 truncation!)
// - Inspects indexed elements, AggregateError.errors, non-enumerable own properties (INCLUDING array-owned non-enumerable
//   properties like `cause`!), and own Symbols (INCLUDING array-owned Symbols!)
// - Strictly requires `typeof code === 'string'`; when an exception is caught, NEVER falls back to stale `st.reason`!
function containsFlowScriptFailedDeep(root, { maxVisited = 20000 } = {}) {
  const seen = new Set()
  const stack = [root]
  let visited = 0
  while (stack.length > 0) {
    if (++visited > maxVisited) return true
    const node = stack.pop()
    if (node === null || node === undefined) continue
    if (typeof node === 'string') {
      if (node.includes('FLOW_SCRIPT_FAILED')) return true
      continue
    }
    if (typeof node !== 'object') continue
    if (seen.has(node)) continue
    seen.add(node)
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) stack.push(node[i])
    }
    if (Array.isArray(node.errors)) {
      for (let i = 0; i < node.errors.length; i++) stack.push(node.errors[i])
    }
    for (const key of Object.getOwnPropertyNames(node)) {
      if ((key === 'stack' && node instanceof Error) || (Array.isArray(node) && key === 'length')) continue
      let val
      try { val = node[key] } catch { return true }
      stack.push(val)
    }
    for (const sym of Object.getOwnPropertySymbols(node)) {
      let val
      try { val = node[sym] } catch { return true }
      stack.push(val)
    }
  }
  return false
}

function extractStrictStructuredCode({ caught, driveOut, st }) {
  if (caught !== null && caught !== undefined) {
    if (typeof caught === 'object' && typeof caught.code === 'string' && caught.code.length > 0) {
      return caught.code
    }
    return null
  }
  if (st !== null && st !== undefined && st.reason !== undefined) {
    return typeof st.reason === 'string' ? st.reason : null
  }
  if (driveOut !== null && driveOut !== undefined && driveOut.reason !== undefined) {
    return typeof driveOut.reason === 'string' ? driveOut.reason : null
  }
  return null
}

function assertExactStructuredRejectionStrict({ caught, driveOut, st, expectedCodes, msg }) {
  assert.notEqual(st?.phase, 'COMPLETE', `${msg} (phase must NOT be COMPLETE; got st=${JSON.stringify(st)})`)
  assert.equal(containsFlowScriptFailedDeep({ caught, driveOut, st }), false, `${msg}: MUST NOT be masked by FLOW_SCRIPT_FAILED in ANY nested diagnostic channel!`)
  const structuredCode = extractStrictStructuredCode({ caught, driveOut, st })
  assert.equal(typeof structuredCode, 'string', `${msg}: structured code MUST be a strict string (got ${JSON.stringify(caught?.code ?? st?.reason ?? driveOut?.reason)})`)
  const matched = Array.isArray(expectedCodes)
    ? expectedCodes.includes(structuredCode)
    : (typeof expectedCodes === 'string'
        ? structuredCode === expectedCodes
        : new RegExp(`^(?:${expectedCodes.source})$`).test(structuredCode))
  assert.ok(matched, `${msg}: expected exact code ${Array.isArray(expectedCodes) ? JSON.stringify(expectedCodes) : expectedCodes}, got ${JSON.stringify(structuredCode)}`)
}

test('Astra Stage-0 Pass-6 Closures (Core): P0-02 complete schema+hashes, P0-03B/P5-NEW-P0-01 envelope+callBound+candidate binding, P0-05A/B envelope provenance+no S1 recapture, P0-06 frozen S1 audit+explicit recon policy, P1-01 origin-strict repair, P1-06 foreign inspection binding, NEW-P1-01 applicableGuidance visible rev, P4-NEW-P0-01 independent export policy+verifier required, P5-NEW-P0-02 S_best anchored failure block, P5-NEW-P1-02 stale-read commit ack', async () => {
  const { applicableGuidance } = await import('../engine/runtime/guidance-state.mjs')
  const { scopedCurrentFacts } = await import('../engine/acceptance-protocol.mjs')
  const getBundle = fx => [...fx.eng.v3CandidateStore.cleanSlateCandidates.values()][0]

    const assertExactStructuredRejection = assertExactStructuredRejectionStrict
    const driveAndExpectExact = async (fx, sid, expectedCodes, msg) => {
      let caught = null
      let driveOut = null
      try { driveOut = await fx.orch.drive(sid) } catch (err) { caught = err }
      const st = fx.orch.status(sid)
      assertExactStructuredRejection({ caught, driveOut, st, expectedCodes, msg })
      return { caught, driveOut, st }
    }

  // 1) P0-02 & P5-NEW-P2-01: empty objects, contradictory localFacts.trace, uppercase s0TraceSha256, deleted hash -> rejected before dispatch/tournament!
  for (const mut of ['empty_inspected_sub', 'empty_local_facts', 's1_local_trace', 'upper_s0_trace', 'deleted_report_hash', 'control_valid']) {
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p6_p002_${mut}`,
      forcedSlotOrder: 'S1_FIRST', // A=S1, B=S0
      s0PassedSuite: true,
      s1PassedSuite: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    assert.equal(fx.eng.graph.read().supervision.phase, 'CHECK_RESULT', `P0-02 (${mut}): pre-mutation phase must be CHECK_RESULT`)
    const b = getBundle(fx)
    const pendingS1Rep = fx.eng.graph.read().supervision.pending.report
    if (mut === 'empty_inspected_sub') b.inspected.submission = {}
    else if (mut === 'empty_local_facts') b.localFacts = {}
    else if (mut === 's1_local_trace') b.localFacts.trace = structuredClone(pendingS1Rep.evidence[0])
    else if (mut === 'upper_s0_trace') b.s0TraceSha256 = b.s0TraceSha256.toUpperCase()
    else if (mut === 'deleted_report_hash') delete b.s0ReportHash
    fx.eng.v3CandidateStore.hydrateState(fx.eng.v3CandidateStore.serializeState())
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'B', reason: 'Select S0', issues: [] },
    })
    await fx.orch.control(`sess_p6_p002_${mut}`, 'continue')
    if (mut === 'control_valid') {
      await fx.orch.drive(`sess_p6_p002_${mut}`)
      assert.equal(fx.orch.status(`sess_p6_p002_${mut}`).phase, 'COMPLETE')
      assert.equal(fx.eng.graph.read().supervision.outcomes.at(-1)?.result?.outcome, 'PASS')
    } else {
      const expectedCodes = (mut === 's1_local_trace' || mut === 'upper_s0_trace')
        ? ['CLEAN_SLATE_S1_EXECUTION_MISSING']
        : ['CLEAN_SLATE_S0_METADATA_INCOMPLETE']
      await driveAndExpectExact(fx, `sess_p6_p002_${mut}`, expectedCodes, `P0-02 (${mut})`)
    }
  }

  // 2) P0-03B & P5-NEW-P0-01: envelope negative signals + orphan/unmatched/wrong-name/missing-arg/candidate-conflict tool results MUST NOT overturn dominance; exact 1:1 bound probe passes!
  const goodProbeVal = { candidate: 'A', exitCode: 0, ok: true, provenanceValid: true, provenanceTier: 'REPO_NATIVE_TEST', syntheticReasons: [] }
  const probeAdversaries = [
    {
      name: 'env_timedOut',
      shouldPass: false,
      events: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'p1', name: 'swe_probe_candidate', arguments: JSON.stringify({ candidate: 'A', command: 'pytest' }) } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'p1', name: 'swe_probe_candidate', timedOut: true, value: goodProbeVal } },
      ],
    },
    {
      name: 'env_provenance_false',
      shouldPass: false,
      events: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'p1', name: 'swe_probe_candidate', arguments: JSON.stringify({ candidate: 'A', command: 'pytest' }) } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'p1', name: 'swe_probe_candidate', provenanceValid: false, value: goodProbeVal } },
      ],
    },
    {
      name: 'env_output_exit1',
      shouldPass: false,
      events: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'p1', name: 'swe_probe_candidate', arguments: JSON.stringify({ candidate: 'A', command: 'pytest' }) } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'p1', name: 'swe_probe_candidate', output: JSON.stringify({ exitCode: 1 }), value: goodProbeVal } },
      ],
    },
    {
      name: 'orphan_no_call',
      shouldPass: false,
      events: [
        { seq: 0, time: Date.now(), type: 'tool/result', data: { callId: 'orphan', name: 'swe_probe_candidate', value: goodProbeVal } },
      ],
    },
    {
      name: 'unmatched_callId',
      shouldPass: false,
      events: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'c_other', name: 'swe_probe_candidate', arguments: JSON.stringify({ candidate: 'A' }) } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'c_mismatch', name: 'swe_probe_candidate', value: goodProbeVal } },
      ],
    },
    {
      name: 'mismatched_tool_name',
      shouldPass: false,
      events: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'p1', name: 'swe_workspace_read', arguments: JSON.stringify({ candidate: 'A' }) } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'p1', name: 'swe_probe_candidate', value: goodProbeVal } },
      ],
    },
    {
      name: 'missing_args_candidate',
      shouldPass: false,
      events: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'p1', name: 'swe_probe_candidate', arguments: '{}' } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'p1', name: 'swe_probe_candidate', value: goodProbeVal } },
      ],
    },
    {
      name: 'value_A_content_B_conflict',
      shouldPass: false,
      events: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'p1', name: 'swe_probe_candidate', arguments: JSON.stringify({ candidate: 'A' }) } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'p1', name: 'swe_probe_candidate', value: { ...goodProbeVal, content: JSON.stringify({ candidate: 'B', exitCode: 0 }) } } },
      ],
    },
    {
      name: 'control_bound_valid',
      shouldPass: true,
      events: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'p1', name: 'swe_probe_candidate', arguments: JSON.stringify({ candidate: 'A', command: 'pytest tests/test_core.py' }) } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'p1', name: 'swe_probe_candidate', value: goodProbeVal } },
      ],
    },
  ]
  for (const tc of probeAdversaries) {
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p6_p003b_${tc.name}`,
      forcedSlotOrder: 'S1_FIRST', // A=S1 (inferior), B=S0 (passing)
      s0PassedSuite: true,
      s1PassedSuite: false,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'A', reason: `Probe ${tc.name}`, issues: [] },
      toolEvents: tc.events,
    })
    await fx.orch.control(`sess_p6_p003b_${tc.name}`, 'continue')
    if (tc.shouldPass) {
      await fx.orch.drive(`sess_p6_p003b_${tc.name}`)
      const st = fx.orch.status(`sess_p6_p003b_${tc.name}`)
      assert.equal(st.phase, 'COMPLETE', `P0-03B/P5-NEW-P0-01 control (${tc.name}) MUST PASS!`)
    } else {
      const expectedCodes = tc.name === 'env_provenance_false'
        ? ['HARD_AUDIT_GATE_PROBE_PROVENANCE_FAILED']
        : ['HARD_AUDIT_GATE_TOURNAMENT_DOMINANCE_CONFLICT']
      await driveAndExpectExact(fx, `sess_p6_p003b_${tc.name}`, expectedCodes, `P0-03B/P5-NEW-P0-01 (${tc.name})`)
    }
  }

  // 3) P0-05A: malformed rawText + envelope-level provenance failure persists monotonically across hydrate!
  for (const rep of ['data_prov_false', 'data_error_prov', 'data_output_json_prov']) {
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p6_p005a_${rep}`,
      forcedSlotOrder: 'S1_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    const tid = getBundle(fx).frozenTournamentId
    const resData = rep === 'data_prov_false'
      ? { callId: 'p1', name: 'swe_probe_candidate', provenanceValid: false, value: { candidate: 'A', exitCode: 0 } }
      : rep === 'data_error_prov'
        ? { callId: 'p1', name: 'swe_probe_candidate', error: 'PROVENANCE_FAILED', value: { candidate: 'A', exitCode: 0 } }
        : { callId: 'p1', name: 'swe_probe_candidate', output: JSON.stringify({ provenanceValid: false, error: 'PROVENANCE_FAILED' }), value: { candidate: 'A', exitCode: 0 } }
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      rawText: '<<<MALFORMED_NON_JSON>>>',
      toolEvents: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'p1', name: 'swe_probe_candidate', arguments: JSON.stringify({ candidate: 'A' }) } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: resData },
      ],
    })
    await fx.orch.control(`sess_p6_p005a_${rep}`, 'continue')
    try { await fx.orch.drive(`sess_p6_p005a_${rep}`) } catch {}
    assert.equal(
      fx.eng.v3CandidateStore.isTournamentProvenanceFailed(tid),
      true,
      `P0-05A (${rep}): envelope provenance failure BEFORE JSON parse MUST persist on store!`,
    )
    // Unconditional continuation after fresh-store hydration: MUST re-offer result_check and block ACCEPT(B)!
    const freshStore = new CandidateSnapshotStore()
    assert.equal(freshStore.hydrateState(JSON.parse(JSON.stringify(fx.eng.v3CandidateStore.serializeState()))), true)
    fx.eng.v3CandidateStore = freshStore
    assert.equal(freshStore.isTournamentProvenanceFailed(tid), true)
    await fx.orch.control(`sess_p6_p005a_${rep}`, 'continue')
    await fx.orch.drive(`sess_p6_p005a_${rep}`)
    const offer2 = fx.hub.offerLog.at(-1)
    assert.equal(offer2?.role, 'result_check', `P0-05A (${rep}): unconditional resume MUST re-offer result_check!`)
    fx.hub.deliver(offer2.handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'B', reason: 'Clean accept after provenance failure', issues: [] },
    })
    await fx.orch.control(`sess_p6_p005a_${rep}`, 'continue')
    await driveAndExpectExact(fx, `sess_p6_p005a_${rep}`, ['HARD_AUDIT_GATE_PROBE_PROVENANCE_FAILED'], `P0-05A (${rep}) hydrated accept block`)
  }

  // 4) P0-05B & P0-06: deleted frozenS1Snapshot / deleted frozenS1WorkspaceAuditSnapshot prohibit recapture; explicit requireExportReconciliation rejects absent reconciliations on BOTH sides!
  for (const field of ['frozenS1Snapshot', 'frozenS1WorkspaceAuditSnapshot']) {
    let liveTree = 'a'.repeat(40)
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p6_p005b_${field}`,
      forcedSlotOrder: 'S1_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: true,
      getExportReconciliation: () => ({ reconciled: true, unexpectedCacheCount: 0, missingFromExportCount: 0, unexpectedNonManifestCount: 0, prospectiveExportTreeDigest: liveTree }),
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    delete getBundle(fx)[field]
    liveTree = 'b'.repeat(40)
    fx.eng.v3CandidateStore.hydrateState(fx.eng.v3CandidateStore.serializeState())
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'A', reason: 'Try recapture S1', issues: [] },
    })
    await fx.orch.control(`sess_p6_p005b_${field}`, 'continue')
    await driveAndExpectExact(
      fx,
      `sess_p6_p005b_${field}`,
      field === 'frozenS1Snapshot' ? /CLEAN_SLATE_FROZEN_S1_MISSING/ : /CLEAN_SLATE_FROZEN_S1_AUDIT_MISSING/,
      `P0-05B/P0-06 (deleted ${field})`,
    )
  }
  // Explicit export reconciliation requirement rejects absent reconciliation on both sides!
  {
    const fx = buildCleanSlateFixture({
      sessionId: 'sess_p6_p006_explicit_recon',
      forcedSlotOrder: 'S1_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: true,
      isExportReconciliationRequired: () => true,
      getExportReconciliation: () => null,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'A', reason: 'Try accept without recon', issues: [] },
    })
    await fx.orch.control('sess_p6_p006_explicit_recon', 'continue')
    await fx.orch.drive('sess_p6_p006_explicit_recon')
    assert.equal(
      fx.eng.graph.read().supervision.outcomes.at(-1)?.result?.outcome,
      'FAILED',
      'P0-06: isExportReconciliationRequired()=true MUST fail closed when both reviewed and live exportReconciliation are null!',
    )
  }

  // 5) P1-01: missing OR invalid pendingRepairOrigin inside frozen tournament MUST fail with CLEAN_SLATE_REPAIR_ORIGIN_MISSING (ZERO fallback S1 repair offer!); empty report={} -> CLEAN_SLATE_S0_REPAIR_CONTEXT_MISSING!
  for (const mode of ['delete_origin', 'invalid_origin', 'empty_s0_report']) {
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p6_p101_${mode}`,
      forcedSlotOrder: 'S1_FIRST', // A=S1, B=S0
      s0PassedSuite: true,
      s1PassedSuite: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    assert.equal(fx.eng.graph.read().supervision.phase, 'CHECK_RESULT')
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: {
        verdict: 'RETURN',
        selectedCandidate: 'B',
        reason: 'Repair S0 report',
        issues: [{ path: '/submission/summary', item: 'summary', reason: 'clarify', expected: 'fixed', observed: 'old', correction: 'REPORT' }],
      },
    })
    await fx.orch.control(`sess_p6_p101_${mode}`, 'continue')
    let injectionHits = 0
    const origSetTarget = fx.eng.v3CandidateStore.setPendingCleanSlateRepairTarget.bind(fx.eng.v3CandidateStore)
    fx.eng.v3CandidateStore.setPendingCleanSlateRepairTarget = (...args) => {
      const r = origSetTarget(...args)
      injectionHits += 1
      const b = getBundle(fx)
      if (mode === 'delete_origin') delete b.pendingRepairOrigin
      else if (mode === 'invalid_origin') b.pendingRepairOrigin = 'CORRUPT_ORIGIN'
      else if (mode === 'empty_s0_report') b.report = {}
      return r
    }
    const offersBefore = fx.hub.offerLog.length
    await driveAndExpectExact(
      fx,
      `sess_p6_p101_${mode}`,
      mode === 'empty_s0_report' ? /CLEAN_SLATE_S0_REPAIR_CONTEXT_MISSING/ : /CLEAN_SLATE_REPAIR_ORIGIN_MISSING/,
      `P1-01 (${mode})`,
    )
    assert.equal(injectionHits, 1, `P1-01 (${mode}): injection MUST be hit exactly once!`)
    assert.equal(fx.hub.offerLog.length, offersBefore, `P1-01 (${mode}): MUST NOT emit fallback S1 repair offer!`)
  }

  // 6) P1-06: swapping bundle.inspected.submission with S1 OR tampering bundle.report.text MUST fail with CLEAN_SLATE_S0_METADATA_INCOMPLETE (zero S1 workHistory leak!)
  for (const tamperMode of ['swap_s1_inspected_fail_restore', 'tamper_s0_report_summary']) {
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p6_p106_${tamperMode}`,
      forcedSlotOrder: 'S1_FIRST',
      failS0Restore: tamperMode === 'swap_s1_inspected_fail_restore',
      s0PassedSuite: true,
      s1PassedSuite: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    const b = getBundle(fx)
    if (tamperMode === 'swap_s1_inspected_fail_restore') {
      b.inspected.submission = JSON.parse(fx.eng.graph.read().supervision.pending.report.text)
    } else {
      const parsed = JSON.parse(b.report.text)
      parsed.summary = 'TAMPERED_SUMMARY'
      parsed.executionReport.workHistory = ['TAMPERED']
      b.report.text = JSON.stringify(parsed)
    }
    fx.eng.v3CandidateStore.hydrateState(fx.eng.v3CandidateStore.serializeState())
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'B', reason: 'Select S0', issues: [] },
    })
    await fx.orch.control(`sess_p6_p106_${tamperMode}`, 'continue')
    await driveAndExpectExact(fx, `sess_p6_p106_${tamperMode}`, /CLEAN_SLATE_S0_METADATA_INCOMPLETE/, `P1-06 (${tamperMode})`)
    assert.equal(fx.eng.graph.read().supervision.outcomes.length, 0, `P1-06 (${tamperMode}): MUST NOT commit foreign/tampered S0 metadata!`)
  }

  // 7) NEW-P1-01: applicableGuidance compares visibleSharedContextHistory revisions against scopedCurrentFacts (notifications.length === 1 even after hidden losing S0 update!)
  {
    const fx = buildCleanSlateFixture({
      sessionId: 'sess_p6_newp101_guidance',
      forcedSlotOrder: 'S1_FIRST', // A=S1, B=S0
      withSharedContext: true,
      s0PassedSuite: true,
      s1PassedSuite: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    const liveState = fx.eng.graph.read()
    const s1Assembly = readPausedCheckpoint(fx.eng).assembly
    const sharedNodeId = s1Assembly.contexts.find(c => c.content === 'BASE_SHARED')?.id
    const taskId = liveState.graph.state.active.nodeId
    const segId = liveState.supervision.correction.id
    fx.eng.graph.sharedContext(s1Assembly, { id: sharedNodeId, content: 'S1_WIN_FACT', reason: 'r1' }, 'c_s1_g', segId)
    await fx.deliverS1Submission()
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'A', reason: 'Select S1', issues: [] },
    })
    await fx.orch.control('sess_p6_newp101_guidance', 'continue')
    await fx.orch.drive('sess_p6_newp101_guidance')
    const baseState = structuredClone(fx.eng.graph.read())
    // Append a user-guidance fact update (raw storage revision 4, visible revision 3 after hiding losing S0 storage rev 2!)
    const { digest: coreDigest } = await import('../graph/core.mjs')
    const guidanceId = 'guid_p6_1'
    const userMsg = { id: 'um_1', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Update fact' }] }
    const msgHash = coreDigest(userMsg)
    const appliedContent = 'USER_GUIDANCE_FACT_V3'
    const appliedSha = sha256(appliedContent)
    const sharedNode = baseState.contexts.nodes.find(n => n.id === sharedNodeId)
    sharedNode.content = appliedContent
    sharedNode.revision = 4
    sharedNode.contentSha256 = appliedSha
    baseState.sharedContextHistory.push({
      id: sharedNodeId,
      key: sharedNode.key,
      revision: 4,
      content: appliedContent,
      contentSha256: appliedSha,
      authority: 'user-guidance',
      guidanceId,
      messageHash: msgHash,
    })
    const guidanceRec = {
      version: 1,
      id: guidanceId,
      sessionId: 'sess_p6_newp101_guidance',
      message: userMsg,
      messageHash: msgHash,
      phase: 'APPLIED',
      analysis: { intent: 'fact', level: 'task', targets: [taskId] },
      route: { action: 'update_fact' },
    }
    const visFacts = scopedCurrentFacts(baseState, [taskId])
    const visNode = visFacts.find(f => f.id === sharedNodeId)
    assert.equal(visNode?.revision, 3, 'NEW-P1-01: scopedCurrentFacts visible revision must be 3')
    const mockRunner = {
      controller: 'sess_p6_newp101_guidance',
      config: {},
      graph: { read: () => baseState },
      host: { session: { listRecords: () => [guidanceRec] } },
    }
    const notifs = applicableGuidance(mockRunner, 'executor', { task: { id: taskId } })
    assert.equal(notifs.length, 1, 'NEW-P1-01: applicableGuidance MUST emit 1 fact-update notification matching visible revision 3 (NOT 0)!')
    assert.equal(notifs[0].factUpdate?.revision, 3)
    assert.equal(notifs[0].content, appliedContent)
  }

  // 8) P4-NEW-P0-01: deleting BOTH persisted receipts + null live receipt while host/config requires export MUST fail closed; missing verifier capability MUST fail closed!
  for (const policyMode of ['both_receipts_deleted_host_req', 'both_receipts_deleted_config_req', 'missing_verifier_capability']) {
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p6_p4p001_${policyMode}`,
      forcedSlotOrder: 'S1_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: true,
      isIntermediateExportRequired: policyMode === 'both_receipts_deleted_host_req' ? () => true : null,
      requireIntermediateExport: policyMode === 'both_receipts_deleted_config_req',
      getExportReconciliation: () => ({ reconciled: true, unexpectedCacheCount: 0, missingFromExportCount: 0, unexpectedNonManifestCount: 0, prospectiveExportTreeDigest: 'a'.repeat(40) }),
      onIntermediateExport: (opts, snap) => (
        policyMode === 'missing_verifier_capability'
          ? { enabled: true, ok: true, actualStagedTreeDigest: 'a'.repeat(40) }
          : {
              ok: true,
              enabled: true,
              candidateGenerationId: opts?.candidateGenerationId,
              patchPath: String(opts?.candidateGenerationId ?? '').endsWith(':S0') ? '/tmp/X0.patch' : '/tmp/X1.patch',
              patchBytes: 12,
              patchSha256: 'c'.repeat(64),
              deliveryManifestDigest: snap.deliveryManifestDigest,
              reviewedTreeDigest: 'a'.repeat(40),
              actualStagedTreeDigest: 'a'.repeat(40),
            }
      ),
      verifyIntermediateExportReceipt: policyMode === 'missing_verifier_capability' ? null : () => ({ ok: true }),
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    if (policyMode !== 'missing_verifier_capability') {
      const b = getBundle(fx)
      delete b.exportReceipt
      delete b.frozenS1ExportReceipt
      fx.resetLastIntermediateExport()
      fx.eng.v3CandidateStore.hydrateState(fx.eng.v3CandidateStore.serializeState())
    }
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'B', reason: 'Try accept without verified receipts', issues: [] },
    })
    await fx.orch.control(`sess_p6_p4p001_${policyMode}`, 'continue')
    if (policyMode === 'missing_verifier_capability') {
      await fx.orch.drive(`sess_p6_p4p001_${policyMode}`)
      assert.equal(
        fx.eng.graph.read().supervision.outcomes.at(-1)?.result?.outcome,
        'FAILED',
        `P4-NEW-P0-01 (${policyMode}): missing verifier capability MUST fail closed (NOT PASS)!`,
      )
    } else {
      // Pass-7 sealed bundle catches post-freeze deletion of exportReceipt/frozenS1ExportReceipt BEFORE commit!
      await driveAndExpectExact(
        fx,
        `sess_p6_p4p001_${policyMode}`,
        /CLEAN_SLATE_S0_METADATA_INCOMPLETE|CLEAN_SLATE_TOURNAMENT_CORRUPTED/,
        `P4-NEW-P0-01 (${policyMode})`,
      )
      assert.equal(fx.eng.graph.read().supervision.outcomes.length, 0)
    }
  }

  // 9) P5-NEW-P0-02: non-tournament S_best admission rejects failed anchored verification (`ok: false, exitCode: 1`) while admitting valid (`ok: true, exitCode: 0`) control!
  for (const anchoredOk of [false, true]) {
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p6_p5p002_${anchoredOk ? 'pass' : 'fail'}`,
      s0PassedSuite: false,
      s1PassedSuite: false,
      noUnresolvedFailures: true,
    })
    await fx.orch.control(`sess_p6_p5p002_${anchoredOk ? 'pass' : 'fail'}`, 'start')
    await fx.orch.drive(`sess_p6_p5p002_${anchoredOk ? 'pass' : 'fail'}`)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, { result: makeRootProposal(`P5P002_${anchoredOk}`) })
    await fx.orch.control(`sess_p6_p5p002_${anchoredOk ? 'pass' : 'fail'}`, 'continue'); await fx.orch.drive(`sess_p6_p5p002_${anchoredOk ? 'pass' : 'fail'}`)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, { result: { verdict: 'APPROVE', reason: 'ok' } })
    await fx.orch.control(`sess_p6_p5p002_${anchoredOk ? 'pass' : 'fail'}`, 'continue'); await fx.orch.drive(`sess_p6_p5p002_${anchoredOk ? 'pass' : 'fail'}`)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, { result: { action: 'EXECUTE', reason: 'leaf' } })
    await fx.orch.control(`sess_p6_p5p002_${anchoredOk ? 'pass' : 'fail'}`, 'continue'); await fx.orch.drive(`sess_p6_p5p002_${anchoredOk ? 'pass' : 'fail'}`)
    fx.files['src/app.txt'] = 's0_impl\n'; fx.syncWorkspaceBlobs()
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: {
        outcome: 'PASS',
        summary: 'Anchored probe check',
        artifacts: [{ kind: 'artifact', ref: 'src/app.txt', sha256: sha256('s0_impl\n') }],
        executionReport: {
          workHistory: ['S0'],
          results: [{ criterion: 'Fix src/app.txt', result: 'ok', artifactRefs: ['src/app.txt'], testIds: ['t0'] }],
          directories: [],
          tests: [{ id: 't0', criterion: 'Fix src/app.txt', status: 'PASS', expected: 'ok', observed: 'OK', callId: 'c0', quote: 'OK' }],
          limitations: [],
          verification: [{ requirementId: 'req_v1', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'src/app.txt', environment: 'sb', testIds: ['t0'], limits: [], conclusion: 'ok' }],
        },
      },
      toolEvents: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'c0', name: 'host_verify', arguments: '{}' } },
        {
          seq: 1,
          time: Date.now(),
          type: 'tool/result',
          data: {
            callId: 'c0',
            name: 'host_verify',
            content: 'OK',
            isError: false,
            structuredVerification: { kind: 'anchored_probe', anchored: true, ok: anchoredOk, exitCode: anchoredOk ? 0 : 1 },
          },
        },
      ],
    })
    await fx.orch.control(`sess_p6_p5p002_${anchoredOk ? 'pass' : 'fail'}`, 'continue')
    await fx.orch.drive(`sess_p6_p5p002_${anchoredOk ? 'pass' : 'fail'}`)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', reason: 'Accept single candidate', issues: [] },
    })
    await fx.orch.control(`sess_p6_p5p002_${anchoredOk ? 'pass' : 'fail'}`, 'continue')
    await fx.orch.drive(`sess_p6_p5p002_${anchoredOk ? 'pass' : 'fail'}`)
    assert.equal(
      fx.eng.v3CandidateStore.candidates.length,
      anchoredOk ? 1 : 0,
      `P5-NEW-P0-02 (anchoredOk=${anchoredOk}): failed anchored probe MUST admit 0 S_best candidates (valid control admits 1)!`,
    )
  }

  // 10) P5-NEW-P1-02: publish throws AFTER finishSupervised AND subsequent graph.read() returns a STALE snapshot with empty outcomes -> disk MUST STAY on S0 (NEVER roll back to S1)!
  {
    const fx = buildCleanSlateFixture({
      sessionId: 'sess_p6_p5p102_stale_read',
      forcedSlotOrder: 'S1_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    const stalePreCommitGraph = structuredClone(fx.eng.graph.read())
    const origPublish = fx.eng.publish.bind(fx.eng)
    const origRead = fx.eng.graph.read.bind(fx.eng.graph)
    let returnStaleOnce = false
    fx.eng.publish = event => {
      if (event === 'result-committed') {
        returnStaleOnce = true
        throw Object.assign(new Error('Publish threw'), { code: 'PUBLISH_THREW' })
      }
      return origPublish(event)
    }
    fx.eng.graph.read = () => {
      if (returnStaleOnce) {
        returnStaleOnce = false
        return stalePreCommitGraph
      }
      return origRead()
    }
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'B', reason: 'Select S0', issues: [] },
    })
    await fx.orch.control('sess_p6_p5p102_stale_read', 'continue')
    try {
      await fx.orch.drive('sess_p6_p5p102_stale_read')
    } catch {} finally {
      fx.eng.publish = origPublish
      fx.eng.graph.read = origRead
    }
    assert.equal(fx.files['src/app.txt'], 's0_impl\n', 'P5-NEW-P1-02: stale graph.read() after finishSupervised MUST NEVER roll disk back to S1!')
    assert.equal(getBundle(fx), undefined, 'P5-NEW-P1-02: authoritative graphCommitAcknowledged MUST clear savedS0!')
  }
})

test('Astra Stage-0 Pass-7 Closures (Core): P6-NEW-P0-01 no self-certified flat binding+registered tool+command+array/status/string-exit, P0-05A nested/array provenance+unconditional resume, P6-NEW-P0-02 immutable tournament ID+registry check, P6-NEW-P0-03 immutable slot/partition/audit seal, P0-02/P1-06 cross-stage trace+full schema, P6-NEW-P1-01 bound repair origin, P6-NEW-P0-04/P1-02 live audit required+S1 latch, P6-NEW-P0-05 strict ok===true, P5-NEW-P0-02 pre-projection S_best normalization, P6-NEW-P1-03 active-retry guidance revision', async () => {
  const { applicableGuidance } = await import('../engine/runtime/guidance-state.mjs')
  const { scopedCurrentFacts } = await import('../engine/acceptance-protocol.mjs')
  const { computeS0BundleSeal } = await import('../engine/runtime/candidate-snapshot-store.mjs')
  const { digest: coreDigest } = await import('../graph/core.mjs')
  const getBundle = fx => [...fx.eng.v3CandidateStore.cleanSlateCandidates.values()][0]

  const driveAndExpectStructured = async (fx, sid, exactCodeSpec, msg) => {
    let caught = null
    let driveOut = null
    try { driveOut = await fx.orch.drive(sid) } catch (err) { caught = err }
    const st = fx.orch.status(sid)
    assertExactStructuredRejectionStrict({ caught, driveOut, st, expectedCodes: exactCodeSpec, msg })
    return { caught, driveOut, st }
  }

  // 1) P6-NEW-P0-01 & P0-03B: self-certified flat event, unregistered tool, missing command, array-content conflict, status="cancelled", string exitCode="1" -> ALL rejected with exact HARD_AUDIT_GATE_TOURNAMENT_DOMINANCE_CONFLICT; bound control passes!
  const goodVal = { candidate: 'A', exitCode: 0, ok: true, provenanceValid: true, provenanceTier: 'REPO_NATIVE_TEST', syntheticReasons: [] }
  const p7ProbeCases = [
    {
      name: 'flat_self_certified_callBound',
      shouldPass: false,
      events: [{ name: 'swe_probe_candidate', callBound: true, arguments: JSON.stringify({ candidate: 'A', command: 'pytest' }), value: goodVal, isError: false }],
    },
    {
      name: 'unregistered_probe_tool',
      shouldPass: false,
      events: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'p1', name: 'unknown_probe_candidate', arguments: JSON.stringify({ candidate: 'A', command: 'pytest' }) } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'p1', name: 'unknown_probe_candidate', value: goodVal } },
      ],
    },
    {
      name: 'missing_command_arg',
      shouldPass: false,
      events: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'p1', name: 'swe_probe_candidate', arguments: JSON.stringify({ candidate: 'A' }) } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'p1', name: 'swe_probe_candidate', value: goodVal } },
      ],
    },
    {
      name: 'array_content_negative',
      shouldPass: false,
      events: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'p1', name: 'swe_probe_candidate', arguments: JSON.stringify({ candidate: 'A', command: 'pytest' }) } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'p1', name: 'swe_probe_candidate', content: [{ type: 'text', text: JSON.stringify({ exitCode: 1 }) }], value: goodVal } },
      ],
    },
    {
      name: 'status_cancelled',
      shouldPass: false,
      events: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'p1', name: 'swe_probe_candidate', arguments: JSON.stringify({ candidate: 'A', command: 'pytest' }) } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'p1', name: 'swe_probe_candidate', status: 'cancelled', value: goodVal } },
      ],
    },
    {
      name: 'string_exitcode_1',
      shouldPass: false,
      events: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'p1', name: 'swe_probe_candidate', arguments: JSON.stringify({ candidate: 'A', command: 'pytest' }) } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'p1', name: 'swe_probe_candidate', output: JSON.stringify({ exitCode: '1' }), value: goodVal } },
      ],
    },
    {
      name: 'control_valid_bound_probe',
      shouldPass: true,
      events: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'p1', name: 'swe_probe_candidate', arguments: JSON.stringify({ candidate: 'A', command: 'pytest tests/test_core.py' }) } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'p1', name: 'swe_probe_candidate', value: goodVal } },
      ],
    },
  ]
  for (const tc of p7ProbeCases) {
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p7_p001_${tc.name}`,
      forcedSlotOrder: 'S1_FIRST', // A=S1 (inferior), B=S0 (dominates)
      s0PassedSuite: true,
      s1PassedSuite: false,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    assert.equal(fx.eng.graph.read().supervision.phase, 'CHECK_RESULT')
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'A', reason: `Probe ${tc.name}`, issues: [] },
      toolEvents: tc.events,
    })
    await fx.orch.control(`sess_p7_p001_${tc.name}`, 'continue')
    if (tc.shouldPass) {
      await fx.orch.drive(`sess_p7_p001_${tc.name}`)
      assert.equal(fx.orch.status(`sess_p7_p001_${tc.name}`).phase, 'COMPLETE')
      assert.equal(fx.eng.graph.read().supervision.outcomes.at(-1)?.result?.outcome, 'PASS')
      assert.equal(fx.eng.graph.read().supervision.outcomes.at(-1)?.check?.cleanSlateTournament?.selectedOrigin, 'S1')
      assert.equal(fx.files['src/app.txt'], 's1_impl\n')
    } else {
      await driveAndExpectStructured(fx, `sess_p7_p001_${tc.name}`, /HARD_AUDIT_GATE_TOURNAMENT_DOMINANCE_CONFLICT/, `P6-NEW-P0-01 (${tc.name})`)
      assert.equal(fx.eng.graph.read().supervision.outcomes.length, 0)
    }
  }

  // 2) P0-05A: nested array content & nested JSON `{ value: { provenanceValid: false } }` with malformed rawText -> persist monotonically across fresh hydrate AND unconditionally block subsequent clean ACCEPT(B)!
  for (const carrier of ['array_content_block', 'nested_output_value']) {
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p7_p005a_${carrier}`,
      forcedSlotOrder: 'S1_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    assert.equal(fx.eng.graph.read().supervision.phase, 'CHECK_RESULT')
    const tid = getBundle(fx).frozenTournamentId
    const resData = carrier === 'array_content_block'
      ? { callId: 'p1', name: 'swe_probe_candidate', content: [{ type: 'text', text: JSON.stringify({ provenanceValid: false }) }], value: { candidate: 'A', exitCode: 0 } }
      : { callId: 'p1', name: 'swe_probe_candidate', output: JSON.stringify({ value: { provenanceValid: false } }), value: { candidate: 'A', exitCode: 0 } }
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      rawText: '<<<MALFORMED_JSON>>>',
      toolEvents: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'p1', name: 'swe_probe_candidate', arguments: JSON.stringify({ candidate: 'A', command: 'pytest' }) } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: resData },
      ],
    })
    await fx.orch.control(`sess_p7_p005a_${carrier}`, 'continue')
    try { await fx.orch.drive(`sess_p7_p005a_${carrier}`) } catch {}
    assert.equal(fx.eng.v3CandidateStore.isTournamentProvenanceFailed(tid), true, `P0-05A (${carrier}): failedProvenanceTournaments must latch`)
    assert.equal(getBundle(fx).tournamentProvenanceFailed, true, `P0-05A (${carrier}): bundle.tournamentProvenanceFailed must latch`)
    // Hydrate into brand-new store & unconditionally re-drive to new review offer!
    const freshStore = new CandidateSnapshotStore()
    freshStore.hydrateState(JSON.parse(JSON.stringify(fx.eng.v3CandidateStore.serializeState())))
    fx.eng.v3CandidateStore = freshStore
    await fx.orch.control(`sess_p7_p005a_${carrier}`, 'continue')
    await fx.orch.drive(`sess_p7_p005a_${carrier}`)
    const offer2 = fx.hub.offerLog.at(-1)
    assert.equal(offer2.role, 'result_check', `P0-05A (${carrier}): unconditional retry review offer must exist`)
    fx.hub.deliver(offer2.handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'B', reason: 'Clean accept after provenance failure', issues: [] },
    })
    await fx.orch.control(`sess_p7_p005a_${carrier}`, 'continue')
    await driveAndExpectStructured(fx, `sess_p7_p005a_${carrier}`, /HARD_AUDIT_GATE_PROBE_PROVENANCE_FAILED/, `P0-05A (${carrier})`)
  }

  // 3) P6-NEW-P0-02: deleting frozenTournamentId OR deleting failedProvenanceTournaments MUST fail closed (ZERO new tournament ID, ZERO PASS!)
  for (const mut of ['delete_tournament_id', 'delete_prov_registry']) {
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p7_p6p002_${mut}`,
      forcedSlotOrder: 'S1_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    assert.equal(fx.eng.graph.read().supervision.phase, 'CHECK_RESULT')
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      rawText: '<<<MALFORMED>>>',
      toolEvents: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'p1', name: 'swe_probe_candidate', arguments: JSON.stringify({ candidate: 'A', command: 'pytest' }) } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'p1', name: 'swe_probe_candidate', provenanceValid: false, value: { candidate: 'A', exitCode: 0 } } },
      ],
    })
    await fx.orch.control(`sess_p7_p6p002_${mut}`, 'continue')
    try { await fx.orch.drive(`sess_p7_p6p002_${mut}`) } catch {}
    const serialized = JSON.parse(JSON.stringify(fx.eng.v3CandidateStore.serializeState()))
    if (mut === 'delete_tournament_id') {
      delete serialized.cleanSlateCandidates[0][1].frozenTournamentId
    } else {
      delete serialized.failedProvenanceTournaments
    }
    const freshStore = new CandidateSnapshotStore()
    freshStore.hydrateState(serialized)
    fx.eng.v3CandidateStore = freshStore
    await fx.orch.control(`sess_p7_p6p002_${mut}`, 'continue')
    await driveAndExpectStructured(
      fx,
      `sess_p7_p6p002_${mut}`,
      mut === 'delete_tournament_id' ? /CLEAN_SLATE_TOURNAMENT_CORRUPTED/ : /CLEAN_SLATE_STORE_CORRUPTED/,
      `P6-NEW-P0-02 (${mut})`,
    )
    assert.equal(fx.eng.graph.read().supervision.outcomes.length, 0)
  }

  // 4) P6-NEW-P0-03: deleting/emptying partition, duplicate slotOrder ['S1','S1'], or replacing frozenS1WorkspaceAuditSnapshot -> ALL fail closed!
  for (const mut of ['delete_partition', 'empty_partition', 'dup_slot_order', 'swap_s1_audit_preview']) {
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p7_p6p003_${mut}`,
      forcedSlotOrder: 'S1_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: false,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    assert.equal(fx.eng.graph.read().supervision.phase, 'CHECK_RESULT')
    const b = getBundle(fx)
    if (mut === 'delete_partition') delete b.partition
    else if (mut === 'empty_partition') b.partition = {}
    else if (mut === 'dup_slot_order') b.frozenTournamentSlotOrder = ['S1', 'S1']
    else if (mut === 'swap_s1_audit_preview') b.frozenS1WorkspaceAuditSnapshot.diffPreview = b.workspaceAuditSnapshot.diffPreview
    fx.eng.v3CandidateStore.hydrateState(JSON.parse(JSON.stringify(fx.eng.v3CandidateStore.serializeState())))
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'A', reason: 'Try accept inferior S1', issues: [] },
    })
    await fx.orch.control(`sess_p7_p6p003_${mut}`, 'continue')
    await driveAndExpectStructured(
      fx,
      `sess_p7_p6p003_${mut}`,
      (mut === 'delete_partition' || mut === 'empty_partition') ? /CLEAN_SLATE_S0_METADATA_INCOMPLETE/ : /CLEAN_SLATE_TOURNAMENT_CORRUPTED/,
      `P6-NEW-P0-03 (${mut})`,
    )
    assert.equal(fx.eng.graph.read().supervision.outcomes.length, 0)
  }

  // 5) P0-02 & P1-06: coordinated trace swap at RETRY_DISPATCHED + removing required executionReport fields (with recomputed hashes!) -> ALL rejected with exact codes, ZERO FLOW_SCRIPT_FAILED!
  {
    const fx = buildCleanSlateFixture({ sessionId: 'sess_p7_p002_retry_coord', forcedSlotOrder: 'S1_FIRST', s0PassedSuite: true, s1PassedSuite: true })
    await fx.bootstrapToCycle1Check()
    let injectionHits = 0
    const origSetStage = fx.eng.v3CandidateStore.setCleanSlateLifecycleStage.bind(fx.eng.v3CandidateStore)
    fx.eng.v3CandidateStore.setCleanSlateLifecycleStage = (tid, aid, stg) => {
      const r = origSetStage(tid, aid, stg)
      if (stg === 'RETRY_DISPATCHED') {
        injectionHits += 1
        const b = getBundle(fx)
        const fakeSha = '9'.repeat(64)
        b.s0TraceSha256 = fakeSha
        b.report.evidence[0].sha256 = fakeSha
        b.localFacts.trace.sha256 = fakeSha
        b.s0ReportHash = coreDigest(b.report)
        b.s0LocalFactsHash = coreDigest(b.localFacts)
        b.s0BundleSeal = computeS0BundleSeal(b)
      }
      return r
    }
    const offersBeforeRetry = fx.hub.offerLog.length
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'RETURN', reason: 'Retry', issues: [{ path: '/submission/summary', item: 'fix', reason: 'r', expected: 'e', observed: 'o', correction: 'WORK' }] },
    })
    await fx.orch.control('sess_p7_p002_retry_coord', 'continue')
    await driveAndExpectStructured(fx, 'sess_p7_p002_retry_coord', /CLEAN_SLATE_STATE_INCOMPLETE/, 'P0-02 coordinated retry trace swap')
    assert.equal(injectionHits, 1)
    assert.equal(fx.hub.offerLog.length, offersBeforeRetry, 'P0-02: coordinated trace swap MUST NOT emit retry executor offer!')
  }
  for (const field of ['workHistory', 'tests', 'results']) {
    const fx = buildCleanSlateFixture({ sessionId: `sess_p7_p106_rm_${field}`, forcedSlotOrder: 'S1_FIRST', s0PassedSuite: true, s1PassedSuite: true })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    const b = getBundle(fx)
    delete b.inspected.submission.executionReport[field]
    b.s0InspectedHash = coreDigest(b.inspected)
    b.s0BundleSeal = computeS0BundleSeal(b)
    fx.eng.v3CandidateStore.hydrateState(JSON.parse(JSON.stringify(fx.eng.v3CandidateStore.serializeState())))
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'B', reason: 'Accept S0', issues: [] },
    })
    await fx.orch.control(`sess_p7_p106_rm_${field}`, 'continue')
    await driveAndExpectStructured(fx, `sess_p7_p106_rm_${field}`, /CLEAN_SLATE_S0_METADATA_INCOMPLETE/, `P1-06 remove ${field}`)
  }

  // 6) P6-NEW-P1-01: swapping pendingRepairOrigin from selected S0 to syntactically valid 'S1' MUST fail with CLEAN_SLATE_REPAIR_ORIGIN_MISMATCH (0 repair offers!)
  {
    const fx = buildCleanSlateFixture({ sessionId: 'sess_p7_p6p101_flip_origin', forcedSlotOrder: 'S1_FIRST', s0PassedSuite: true, s1PassedSuite: true })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    assert.equal(fx.eng.graph.read().supervision.phase, 'CHECK_RESULT')
    let injectionHits = 0
    const origSetTarget = fx.eng.v3CandidateStore.setPendingCleanSlateRepairTarget.bind(fx.eng.v3CandidateStore)
    fx.eng.v3CandidateStore.setPendingCleanSlateRepairTarget = (...args) => {
      const r = origSetTarget(...args)
      injectionHits += 1
      getBundle(fx).pendingRepairOrigin = 'S1' // Flip valid S0 target to S1!
      return r
    }
    const offersBefore = fx.hub.offerLog.length
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: {
        verdict: 'RETURN',
        selectedCandidate: 'B', // B = S0
        reason: 'Repair S0 report',
        issues: [{ path: '/submission/summary', item: 'summary', reason: 'clarify', expected: 'fixed', observed: 'old', correction: 'REPORT' }],
      },
    })
    await fx.orch.control('sess_p7_p6p101_flip_origin', 'continue')
    await driveAndExpectStructured(fx, 'sess_p7_p6p101_flip_origin', /CLEAN_SLATE_REPAIR_ORIGIN_MISMATCH/, 'P6-NEW-P1-01 flip S0->S1')
    assert.equal(injectionHits, 1)
    assert.equal(fx.hub.offerLog.length, offersBefore, 'P6-NEW-P1-01: flipped origin MUST emit 0 repair offers!')
  }

  // 7) P6-NEW-P0-04 & P6-NEW-P1-02: removing live auditDiffSnapshot after freeze MUST fail closed for BOTH winners; S1-only host recon latch persists!
  for (const winnerSlot of ['A', 'B']) {
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p7_p6p004_nolive_${winnerSlot}`,
      forcedSlotOrder: 'S1_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: true,
      requireExportReconciliation: true,
      getExportReconciliation: () => ({ reconciled: true, unexpectedCacheCount: 0, missingFromExportCount: 0, unexpectedNonManifestCount: 0, prospectiveExportTreeDigest: 'a'.repeat(40) }),
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    // Simulate workspace losing live auditDiffSnapshot capability after freeze!
    const origWs = fx.eng.host.workspace
    fx.eng.host = { ...fx.eng.host, workspace: { ...origWs, auditDiffSnapshot: undefined } }
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: winnerSlot, reason: `Select ${winnerSlot}`, issues: [] },
    })
    await fx.orch.control(`sess_p7_p6p004_nolive_${winnerSlot}`, 'continue')
    await fx.orch.drive(`sess_p7_p6p004_nolive_${winnerSlot}`)
    assert.equal(
      fx.eng.graph.read().supervision.outcomes.at(-1)?.result?.outcome,
      'FAILED',
      `P6-NEW-P0-04 (${winnerSlot}): missing live auditDiffSnapshot MUST NOT reuse reviewed snapshot to PASS!`,
    )
  }
  {
    let hostReconFlag = false
    const fx = buildCleanSlateFixture({
      sessionId: 'sess_p7_p6p102_s1_latch',
      forcedSlotOrder: 'S1_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: true,
      isExportReconciliationRequired: () => hostReconFlag,
      getExportReconciliation: () => null,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    hostReconFlag = true // Becomes active ONLY at S1 freeze!
    await fx.deliverS1Submission()
    assert.equal(getBundle(fx).exportReconciliationRequired, true, 'P6-NEW-P1-02: S1 host reconciliation requirement MUST be latched!')
    hostReconFlag = false // Disappears before accept!
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'A', reason: 'Accept S1', issues: [] },
    })
    await fx.orch.control('sess_p7_p6p102_s1_latch', 'continue')
    await fx.orch.drive('sess_p7_p6p102_s1_latch')
    assert.equal(fx.eng.graph.read().supervision.outcomes.at(-1)?.result?.outcome, 'FAILED', 'P6-NEW-P1-02: latched S1 recon policy MUST fail closed!')
  }

  // 8) P6-NEW-P0-05: verifier returning `{ ok: "false" }` string MUST NOT pass (require `check?.ok === true`)!
  for (const retVal of ['false', true]) {
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p7_p6p005_str_${String(retVal)}`,
      forcedSlotOrder: 'S1_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: true,
      requireIntermediateExport: true,
      getExportReconciliation: () => ({ reconciled: true, unexpectedCacheCount: 0, missingFromExportCount: 0, unexpectedNonManifestCount: 0, prospectiveExportTreeDigest: 'a'.repeat(40) }),
      onIntermediateExport: (opts, snap) => ({
        ok: true,
        enabled: true,
        candidateGenerationId: opts?.candidateGenerationId,
        patchPath: String(opts?.candidateGenerationId ?? '').endsWith(':S0') ? '/tmp/X0.patch' : '/tmp/X1.patch',
        patchBytes: 12,
        patchSha256: 'c'.repeat(64),
        deliveryManifestDigest: snap.deliveryManifestDigest,
        reviewedTreeDigest: 'a'.repeat(40),
        actualStagedTreeDigest: 'a'.repeat(40),
      }),
      verifyIntermediateExportReceipt: () => ({ ok: retVal }),
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'B', reason: 'Select S0', issues: [] },
    })
    await fx.orch.control(`sess_p7_p6p005_str_${String(retVal)}`, 'continue')
    await fx.orch.drive(`sess_p7_p6p005_str_${String(retVal)}`)
    assert.equal(
      fx.eng.graph.read().supervision.outcomes.at(-1)?.result?.outcome,
      retVal === true ? 'PASS' : 'FAILED',
      `P6-NEW-P0-05 (ok=${JSON.stringify(retVal)}): string "false" MUST fail closed (boolean true passes)!`,
    )
  }

  // 9) P5-NEW-P0-02: positive structuredVerification paired with envelope exitCode=1 / ok=false / timedOut=true / provenanceValid=false / output exitCode=1 -> ALL admit 0 S_best candidates (clean control admits 1)!
  for (const envFault of ['exitCode_1', 'ok_false', 'timedOut_true', 'prov_false', 'output_exit1', 'control_clean']) {
    const sid = `sess_p7_p5p002_${envFault}`
    const fx = buildCleanSlateFixture({ sessionId: sid, s0PassedSuite: false, s1PassedSuite: false, noUnresolvedFailures: true })
    await fx.orch.control(sid, 'start'); await fx.orch.drive(sid)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, { result: makeRootProposal(`P7_Sbest_${envFault}`) })
    await fx.orch.control(sid, 'continue'); await fx.orch.drive(sid)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, { result: { verdict: 'APPROVE', reason: 'ok' } })
    await fx.orch.control(sid, 'continue'); await fx.orch.drive(sid)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, { result: { action: 'EXECUTE', reason: 'leaf' } })
    await fx.orch.control(sid, 'continue'); await fx.orch.drive(sid)
    fx.files['src/app.txt'] = 's0_impl\n'; fx.syncWorkspaceBlobs()
    const extraEnv = envFault === 'exitCode_1' ? { exitCode: 1 }
      : envFault === 'ok_false' ? { ok: false }
      : envFault === 'timedOut_true' ? { timedOut: true }
      : envFault === 'prov_false' ? { provenanceValid: false }
      : envFault === 'output_exit1' ? { output: JSON.stringify({ exitCode: 1 }) }
      : {}
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: {
        outcome: 'PASS',
        summary: 'Anchored probe check',
        artifacts: [{ kind: 'artifact', ref: 'src/app.txt', sha256: sha256('s0_impl\n') }],
        executionReport: {
          workHistory: ['S0'],
          results: [{ criterion: 'Fix src/app.txt', result: 'ok', artifactRefs: ['src/app.txt'], testIds: ['t0'] }],
          directories: [],
          tests: [{ id: 't0', criterion: 'Fix src/app.txt', status: 'PASS', expected: 'ok', observed: 'OK', callId: 'c0', quote: 'OK' }],
          limitations: [],
          verification: [{ requirementId: 'req_v1', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'src/app.txt', environment: 'sb', testIds: ['t0'], limits: [], conclusion: 'ok' }],
        },
      },
      toolEvents: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'c0', name: 'host_verify', arguments: '{}' } },
        {
          seq: 1,
          time: Date.now(),
          type: 'tool/result',
          data: {
            callId: 'c0',
            name: 'host_verify',
            content: 'OK',
            isError: false,
            ...extraEnv,
            structuredVerification: { kind: 'anchored_probe', anchored: true, ok: true, exitCode: 0 },
          },
        },
      ],
    })
    await fx.orch.control(sid, 'continue'); await fx.orch.drive(sid)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, { result: { verdict: 'ACCEPT', reason: 'Accept', issues: [] } })
    await fx.orch.control(sid, 'continue'); await fx.orch.drive(sid)
    assert.equal(
      fx.eng.v3CandidateStore.candidates.length,
      envFault === 'control_clean' ? 1 : 0,
      `P5-NEW-P0-02 (${envFault}): envelope failure MUST block S_best admission (clean control admits 1)!`,
    )
  }

  // 10) P6-NEW-P1-03: during active clean-slate retry (BEFORE tournament commit), applicableGuidance MUST project visible revision 2 matching retry-scoped scopedCurrentFacts!
  {
    const fx = buildCleanSlateFixture({
      sessionId: 'sess_p7_p6p103_active_retry',
      forcedSlotOrder: 'S1_FIRST',
      withSharedContext: true,
      s0PassedSuite: true,
      s1PassedSuite: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    const retryState = structuredClone(fx.eng.graph.read())
    assert.equal(retryState.supervision.phase, 'REWORK_RESULT')
    const taskId = retryState.graph.state.active.nodeId
    const attemptId = retryState.graph.state.active.attemptId
    const sharedNode = retryState.contexts.nodes.find(n => n.mutable)
    const guidanceId = 'guid_p7_retry'
    const userMsg = { id: 'um_retry', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Retry guidance' }] }
    const msgHash = coreDigest(userMsg)
    const content = 'RETRY_USER_GUIDANCE_FACT'
    const contentSha = sha256(content)
    // Storage rev 2 is hidden S0 update; storage rev 3 is user-guidance fact -> retry-scoped visible rev MUST be 2!
    sharedNode.content = content
    sharedNode.revision = 3
    sharedNode.contentSha256 = contentSha
    retryState.sharedContextHistory.push({
      id: sharedNode.id,
      key: sharedNode.key,
      revision: 3,
      content,
      contentSha256: contentSha,
      authority: 'user-guidance',
      guidanceId,
      messageHash: msgHash,
    })
    const guidanceRec = {
      version: 1,
      id: guidanceId,
      sessionId: 'sess_p7_p6p103_active_retry',
      message: userMsg,
      messageHash: msgHash,
      phase: 'APPLIED',
      analysis: { intent: 'fact', level: 'task', targets: [taskId] },
      route: { action: 'update_fact' },
    }
    const retryScoped = scopedCurrentFacts(retryState, [taskId], { excludeInitialAttemptId: attemptId })
    assert.equal(retryScoped.find(f => f.id === sharedNode.id)?.revision, 2)
    const mockRunner = {
      controller: 'sess_p7_p6p103_active_retry',
      config: fx.eng.config,
      v3CandidateStore: fx.eng.v3CandidateStore,
      graph: { read: () => retryState },
      host: { session: { listRecords: () => [guidanceRec] } },
    }
    const notifs = applicableGuidance(mockRunner, 'executor', { task: { id: taskId } })
    assert.equal(notifs.length, 1, 'P6-NEW-P1-03: active retry must emit 1 guidance notification')
    assert.equal(notifs[0].factUpdate?.revision, 2, 'P6-NEW-P1-03: active retry notification MUST report visible revision 2 (NOT 3)!')
  }
})

test('Astra Stage-0 Pass-8 Closures (Core): P7-NEW-P0-01 JSON-array+budget exhaustion, P7-NEW-P0-03 active executable registry+strict callId type, P7-NEW-P0-04 unified S_best event association, P7-NEW-P0-06 older-store rollback+atomic hydration, P7-NEW-P0-07 complete snapshot identity seals, P7-NEW-P1-01 two-round REPORT replay, P7-NEW-P1-02 coordinated S0 declaration rewrite, P7-NEW-P1-03 strict live audit validity, P7-NEW-P1-04 post-freeze resume policy promotion, P6-NEW-P1-05 finishSupervised write-throw+stale-read, P6-NEW-P1-06 strict exact-code+deep diagnostic helper', async () => {
  const {
    extractSnapshotIdentity,
    computeS0BundleSeal,
    computeFrozenTournamentSeal,
  } = await import('../engine/runtime/candidate-snapshot-store.mjs')
  const { digest: coreDigest } = await import('../graph/core.mjs')
  const getBundle = fx => [...fx.eng.v3CandidateStore.cleanSlateCandidates.values()][0]

  const verifyRejectionStrict = assertExactStructuredRejectionStrict
  const driveAndExpectStrict = async (fx, sid, expectedCodes, msg) => {
    let caught = null
    let driveOut = null
    try { driveOut = await fx.orch.drive(sid) } catch (err) { caught = err }
    const st = fx.orch.status(sid)
    verifyRejectionStrict({ caught, driveOut, st, expectedCodes, msg })
    return { caught, driveOut, st }
  }

  // 0) P6-NEW-P1-06: self-verify that verifyRejectionStrict REJECTS substring-matching codes AND nested FLOW_SCRIPT_FAILED!
  assert.throws(
    () => verifyRejectionStrict({
      caught: { code: 'NOT_CLEAN_SLATE_STORE_CORRUPTED_X' },
      driveOut: null,
      st: { phase: 'NEEDS_ATTENTION' },
      expectedCodes: ['CLEAN_SLATE_STORE_CORRUPTED'],
      msg: 'self-check-substring',
    }),
    /expected exact code/,
    'P6-NEW-P1-06: strict helper MUST reject unanchored substring code match!',
  )
  assert.throws(
    () => verifyRejectionStrict({
      caught: Object.assign(new Error('outer'), { code: 'CLEAN_SLATE_STORE_CORRUPTED', details: { reason: 'FLOW_SCRIPT_FAILED' } }),
      driveOut: null,
      st: { phase: 'NEEDS_ATTENTION' },
      expectedCodes: ['CLEAN_SLATE_STORE_CORRUPTED'],
      msg: 'self-check-nested-fsf',
    }),
    /FLOW_SCRIPT_FAILED/,
    'P6-NEW-P1-06: strict helper MUST detect nested caught.details.reason=FLOW_SCRIPT_FAILED!',
  )

  // 1) P7-NEW-P0-01: JSON-array string negative carriers + >256 node budget + >6 depth budget MUST fail dominance AND persist provenance failure!
  const goodProbeVal = { candidate: 'A', exitCode: 0, ok: true, provenanceValid: true, provenanceTier: 'REPO_NATIVE_TEST', syntheticReasons: [] }
  const bigNodeArray = Array.from({ length: 270 }, (_, idx) => (idx === 265 ? { exitCode: 1, provenanceValid: false } : { idx }))
  const deepNested = { a: { b: { c: { d: { e: { f: { g: { provenanceValid: false, exitCode: 1 } } } } } } } }
  for (const tc of [
    { name: 'json_array_exit1', shouldPass: false, expected: ['HARD_AUDIT_GATE_TOURNAMENT_DOMINANCE_CONFLICT'], extra: { output: '[{"exitCode":1}]' } },
    { name: 'json_array_prov_false', shouldPass: false, expected: ['HARD_AUDIT_GATE_PROBE_PROVENANCE_FAILED'], extra: { output: '[{"provenanceValid":false}]' } },
    { name: 'beyond_node_budget', shouldPass: false, expected: ['HARD_AUDIT_GATE_PROBE_PROVENANCE_FAILED'], extra: { padding: bigNodeArray } },
    { name: 'beyond_depth_budget', shouldPass: false, expected: ['HARD_AUDIT_GATE_PROBE_PROVENANCE_FAILED'], extra: { nested: deepNested } },
    { name: 'control_valid', shouldPass: true, expected: [], extra: {} },
  ]) {
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p8_p001_${tc.name}`,
      forcedSlotOrder: 'S1_FIRST', // A=S1 (inferior), B=S0 (passing)
      s0PassedSuite: true,
      s1PassedSuite: false,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'A', reason: `P7-NEW-P0-01 ${tc.name}`, issues: [] },
      toolEvents: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'p1', name: 'swe_probe_candidate', arguments: JSON.stringify({ candidate: 'A', command: 'pytest tests/test_core.py' }) } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'p1', name: 'swe_probe_candidate', value: goodProbeVal, ...tc.extra } },
      ],
    })
    await fx.orch.control(`sess_p8_p001_${tc.name}`, 'continue')
    if (tc.shouldPass) {
      await fx.orch.drive(`sess_p8_p001_${tc.name}`)
      assert.equal(fx.orch.status(`sess_p8_p001_${tc.name}`).phase, 'COMPLETE')
    } else {
      await driveAndExpectStrict(fx, `sess_p8_p001_${tc.name}`, tc.expected, `P7-NEW-P0-01 (${tc.name})`)
    }
  }
  // Persistence under malformed JSON review + fresh-store hydration + unconditional second review selecting B!
  for (const tc of [
    { name: 'json_array_prov', extra: { output: '[{"provenanceValid":false}]' } },
    { name: 'beyond_node_budget', extra: { padding: bigNodeArray } },
    { name: 'beyond_depth_budget', extra: { nested: deepNested } },
  ]) {
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p8_p001_persist_${tc.name}`,
      forcedSlotOrder: 'S1_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    const tid = getBundle(fx).frozenTournamentId
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      rawText: '<<<MALFORMED>>>',
      toolEvents: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'p1', name: 'swe_probe_candidate', arguments: JSON.stringify({ candidate: 'A', command: 'pytest' }) } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'p1', name: 'swe_probe_candidate', value: goodProbeVal, ...tc.extra } },
      ],
    })
    await fx.orch.control(`sess_p8_p001_persist_${tc.name}`, 'continue')
    try { await fx.orch.drive(`sess_p8_p001_persist_${tc.name}`) } catch {}
    assert.equal(fx.eng.v3CandidateStore.isTournamentProvenanceFailed(tid), true, `P7-NEW-P0-01 persist (${tc.name}): provenance failure MUST persist!`)
    const hydrated = new CandidateSnapshotStore()
    assert.equal(hydrated.hydrateState(JSON.parse(JSON.stringify(fx.eng.v3CandidateStore.serializeState()))), true)
    fx.eng.v3CandidateStore = hydrated
    await fx.orch.control(`sess_p8_p001_persist_${tc.name}`, 'continue')
    await fx.orch.drive(`sess_p8_p001_persist_${tc.name}`)
    const offer2 = fx.hub.offerLog.at(-1)
    assert.equal(offer2?.role, 'result_check')
    fx.hub.deliver(offer2.handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'B', reason: 'Try clean B after failed/incomplete probe', issues: [] },
    })
    await fx.orch.control(`sess_p8_p001_persist_${tc.name}`, 'continue')
    await driveAndExpectStrict(fx, `sess_p8_p001_persist_${tc.name}`, ['HARD_AUDIT_GATE_PROBE_PROVENANCE_FAILED'], `P7-NEW-P0-01 persist resume (${tc.name})`)
  }

  // 2) P7-NEW-P0-03: configured-but-unregistered probe name in config.allowedTools AND mixed numeric/string callId MUST fail dominance!
  for (const mode of ['configured_unregistered', 'numeric_call_id', 'control_registered']) {
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p8_p003_${mode}`,
      forcedSlotOrder: 'S1_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: false,
      ...(mode === 'configured_unregistered' ? { extraAllowedTools: ['unknown_probe_candidate'] } : {}),
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    const toolName = mode === 'configured_unregistered' ? 'unknown_probe_candidate' : 'swe_probe_candidate'
    const callIdVal = mode === 'numeric_call_id' ? 1 : '1'
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'A', reason: `P7-NEW-P0-03 ${mode}`, issues: [] },
      toolEvents: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: callIdVal, name: toolName, arguments: JSON.stringify({ candidate: 'A', command: 'pytest tests/test_core.py' }) } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: '1', name: toolName, value: goodProbeVal } },
      ],
    })
    await fx.orch.control(`sess_p8_p003_${mode}`, 'continue')
    if (mode === 'control_registered') {
      await fx.orch.drive(`sess_p8_p003_${mode}`)
      assert.equal(fx.orch.status(`sess_p8_p003_${mode}`).phase, 'COMPLETE')
    } else {
      await driveAndExpectStrict(fx, `sess_p8_p003_${mode}`, ['HARD_AUDIT_GATE_TOURNAMENT_DOMINANCE_CONFLICT'], `P7-NEW-P0-03 (${mode})`)
    }
  }

  const makeP8Report = (summary, fileContent = 's0_anchored\n', callId = 'c1', quote = 'ok') => ({
    outcome: 'PASS',
    summary,
    artifacts: [{ kind: 'artifact', ref: 'src/app.txt', sha256: sha256(fileContent) }],
    executionReport: {
      workHistory: [summary],
      results: [{ criterion: 'Fix src/app.txt', result: 'ok', artifactRefs: ['src/app.txt'], testIds: ['t0'] }],
      directories: [],
      tests: [{ id: 't0', criterion: 'Fix src/app.txt', status: 'PASS', expected: 'ok', observed: quote, callId, quote }],
      limitations: [],
      verification: [{ requirementId: 'req_v1', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'src/app.txt', environment: 'sb', testIds: ['t0'], limits: [], conclusion: 'ok' }],
    },
  })

  // 3) P7-NEW-P0-04: unified S_best anchored-probe admission rejects missing call, name mismatch, duplicate call, result-before-call, JSON-array negative, and exitCodeSynthesized!
  const cleanAnchoredSv = { provenance: 'REPO_ANCHORED_PROBE', anchored: true, exitCode: 0, ok: true, provenanceValid: true, syntheticReasons: [] }
  for (const tc of [
    {
      name: 'missing_call',
      expectAdmitted: 0,
      events: [{ seq: 0, time: Date.now(), type: 'tool/result', data: { callId: 'c1', name: 'host_verify', content: 'ok', isError: false, structuredVerification: cleanAnchoredSv } }],
    },
    {
      name: 'name_mismatch',
      expectAdmitted: 0,
      events: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'c1', name: 'other_tool', arguments: {} } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'c1', name: 'host_verify', content: 'ok', isError: false, structuredVerification: cleanAnchoredSv } },
      ],
    },
    {
      name: 'duplicate_call',
      expectAdmitted: 0,
      events: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'c1', name: 'host_verify', arguments: {} } },
        { seq: 1, time: Date.now(), type: 'tool/call', data: { callId: 'c1', name: 'host_verify', arguments: {} } },
        { seq: 2, time: Date.now(), type: 'tool/result', data: { callId: 'c1', name: 'host_verify', content: 'ok', isError: false, structuredVerification: cleanAnchoredSv } },
      ],
    },
    {
      name: 'result_precedes_call',
      expectAdmitted: 0,
      events: [
        { seq: 0, time: Date.now(), type: 'tool/result', data: { callId: 'c1', name: 'host_verify', content: 'ok', isError: false, structuredVerification: cleanAnchoredSv } },
        { seq: 1, time: Date.now(), type: 'tool/call', data: { callId: 'c1', name: 'host_verify', arguments: {} } },
      ],
    },
    {
      name: 'json_array_negative',
      expectAdmitted: 0,
      events: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'c1', name: 'host_verify', arguments: {} } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'c1', name: 'host_verify', content: '[{"exitCode":1}]', isError: false, structuredVerification: cleanAnchoredSv } },
      ],
    },
    {
      name: 'exitCode_synthesized',
      expectAdmitted: 0,
      events: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'c1', name: 'host_verify', arguments: {} } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'c1', name: 'host_verify', content: 'ok', isError: false, structuredVerification: { ...cleanAnchoredSv, exitCodeSynthesized: true } } },
      ],
    },
    {
      name: 'valid_control',
      expectAdmitted: 1,
      events: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'c1', name: 'host_verify', arguments: {} } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'c1', name: 'host_verify', content: 'ok', isError: false, structuredVerification: cleanAnchoredSv } },
      ],
    },
  ]) {
    const sid = `sess_p8_p004_${tc.name}`
    const fx = buildCleanSlateFixture({
      sessionId: sid,
      s0PassedSuite: false,
      s1PassedSuite: false,
      noUnresolvedFailures: true,
    })
    await fx.orch.control(sid, 'start'); await fx.orch.drive(sid)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, { result: makeRootProposal(`P8_Sbest_${tc.name}`) })
    await fx.orch.control(sid, 'continue'); await fx.orch.drive(sid)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, { result: { verdict: 'APPROVE', reason: 'ok' } })
    await fx.orch.control(sid, 'continue'); await fx.orch.drive(sid)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, { result: { action: 'EXECUTE', reason: 'single leaf' } })
    await fx.orch.control(sid, 'continue'); await fx.orch.drive(sid)
    fx.files['src/app.txt'] = 's0_anchored\n'; fx.syncWorkspaceBlobs()
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: makeP8Report('S0_ANCHORED', 's0_anchored\n', 'c1'),
      toolEvents: tc.events,
    })
    await fx.orch.control(sid, 'continue'); await fx.orch.drive(sid)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', reason: 'Anchored check', issues: [] },
    })
    await fx.orch.control(sid, 'continue'); await fx.orch.drive(sid)
    assert.equal(fx.eng.v3CandidateStore.candidates.length, tc.expectAdmitted, `P7-NEW-P0-04 (${tc.name}): S_best candidates mismatch!`)
  }

  // 4) P7-NEW-P0-06: loading a genuine older valid store from RETRY_DISPATCHED after tournament freeze + 8 probes + provenance fail MUST fail closed (CLEAN_SLATE_STORE_STALE_OR_ROLLBACK); plus atomic hydrateState checks!
  {
    const fx = buildCleanSlateFixture({
      sessionId: 'sess_p8_p006_rollback',
      forcedSlotOrder: 'S1_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    const retryDispatchedSerialized = JSON.parse(JSON.stringify(fx.eng.v3CandidateStore.serializeState()))
    await fx.deliverS1Submission()
    const tid = getBundle(fx).frozenTournamentId
    for (let i = 0; i < 8; i++) {
      assert.equal(fx.eng.v3CandidateStore.incrementTournamentProbeUsage(tid, 8).allowed, true)
    }
    assert.equal(fx.eng.v3CandidateStore.incrementTournamentProbeUsage(tid, 8).allowed, false)
    fx.eng.v3CandidateStore.markTournamentProvenanceFailed(tid, { source: 'test_p8_p006' })
    // Swap in genuine earlier valid store captured at RETRY_DISPATCHED (no hashes recomputed!)
    const olderStore = new CandidateSnapshotStore()
    assert.equal(olderStore.hydrateState(retryDispatchedSerialized), true)
    fx.eng.v3CandidateStore = olderStore
    // Monotonic probe counter and provenance flag MUST still reflect journal even directly!
    assert.equal(olderStore.getTournamentProbeUsage(tid), 8)
    assert.equal(olderStore.isTournamentProvenanceFailed(tid), true)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'B', reason: 'Attempt clean ACCEPT after rollback', issues: [] },
    })
    await fx.orch.control('sess_p8_p006_rollback', 'continue')
    await driveAndExpectStrict(fx, 'sess_p8_p006_rollback', ['CLEAN_SLATE_STORE_STALE_OR_ROLLBACK'], 'P7-NEW-P0-06 stale older store rollback')

    // Direct atomic CandidateSnapshotStore.hydrateState negative controls:
    const baseValid = fx.eng.v3CandidateStore.serializeState()
    for (const mut of ['missing_probe_counts', 'negative_probe_count', 'schema_99', 'null_prov_entry']) {
      const s = new CandidateSnapshotStore()
      const payload = structuredClone(baseValid)
      if (mut === 'missing_probe_counts') delete payload.tournamentProbeCounts
      else if (mut === 'negative_probe_count') payload.tournamentProbeCounts = [['t1', -9]]
      else if (mut === 'schema_99') payload.schemaVersion = 99
      else if (mut === 'null_prov_entry') payload.failedProvenanceTournaments = [null]
      const ok = s.hydrateState(payload)
      assert.equal(ok, false, `P7-NEW-P0-06 atomic hydrate (${mut}) MUST return false without throwing!`)
      assert.equal(s.storeCorrupted, true, `P7-NEW-P0-06 atomic hydrate (${mut}) MUST set storeCorrupted=true!`)
      assert.equal(s.incrementTournamentProbeUsage('t1', 8).allowed, false)
    }
  }

  // 5) P7-NEW-P0-07: Core bundle/tournament seals MUST bind auxiliary snapshot identity & rootDirMode!
  {
    const baseSnap = { ok: true, provenanceValid: true, snapshotSchemaVersion: 2, baseHead: 'a'.repeat(40), integrityDigest: 'b'.repeat(64), auxInventoryDigest: '1'.repeat(64), completeSnapshotDigest: 'c'.repeat(64), rootDirMode: 0o755 }
    const altAuxSnap = { ...baseSnap, auxInventoryDigest: '2'.repeat(64), completeSnapshotDigest: 'd'.repeat(64) }
    const altModeSnap = { ...baseSnap, rootDirMode: 0o700, completeSnapshotDigest: 'e'.repeat(64) }
    assert.notEqual(extractSnapshotIdentity(baseSnap), extractSnapshotIdentity(altAuxSnap), 'P7-NEW-P0-07: auxInventoryDigest drift MUST change snapshot identity!')
    assert.notEqual(extractSnapshotIdentity(baseSnap), extractSnapshotIdentity(altModeSnap), 'P7-NEW-P0-07: rootDirMode drift MUST change snapshot identity!')
    const b1 = { taskId: 't1', attemptId: 'a1', snapshot: baseSnap, frozenTournamentId: 'tid1', frozenTournamentSlotOrder: ['S0', 'S1'], frozenS1Snapshot: baseSnap }
    const b2 = { ...b1, snapshot: altAuxSnap }
    const b3 = { ...b1, frozenS1Snapshot: altModeSnap }
    assert.notEqual(computeS0BundleSeal(b1), computeS0BundleSeal(b2), 'P7-NEW-P0-07: aux drift MUST change S0 bundle seal!')
    assert.notEqual(computeFrozenTournamentSeal(b1), computeFrozenTournamentSeal(b2), 'P7-NEW-P0-07: S0 aux drift MUST change tournament seal!')
    assert.notEqual(computeFrozenTournamentSeal(b1), computeFrozenTournamentSeal(b3), 'P7-NEW-P0-07: S1 rootDirMode drift MUST change tournament seal!')
  }

  // 6) P7-NEW-P1-01: two successive REPORT rounds in same tournament -> replaying genuine Round-1 S0 binding after Round 2 selects A/S1 MUST fail closed with CLEAN_SLATE_REPAIR_ORIGIN_MISMATCH!
  for (const replayRound1 of [false, true]) {
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p8_p101_${replayRound1 ? 'replay' : 'control'}`,
      forcedSlotOrder: 'S1_FIRST', // A=S1, B=S0
      s0PassedSuite: true,
      s1PassedSuite: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    // Round 1: RETURN(REPORT) selecting B (S0)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'RETURN', selectedCandidate: 'B', reason: 'Fix S0 summary', issues: [{ path: '/submission/summary', item: 'summary', reason: 'Fix S0 summary', correction: 'REPORT', expected: 'Fix S0 summary', observed: 'old' }] },
    })
    await fx.orch.control(`sess_p8_p101_${replayRound1 ? 'replay' : 'control'}`, 'continue')
    await fx.orch.drive(`sess_p8_p101_${replayRound1 ? 'replay' : 'control'}`)
    assert.equal(fx.eng.graph.read().supervision.phase, 'REPAIR_RESULT')
    const savedRound1Origin = getBundle(fx).pendingRepairOrigin
    const savedRound1Binding = structuredClone(getBundle(fx).pendingRepairBinding)
    assert.equal(savedRound1Origin, 'S0')
    // Complete Round 1 repair on S0 -> S0_FIXED
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, { result: makeP8Report('S0_FIXED', 's0_impl\n', 'c0', 'OK') })
    await fx.orch.control(`sess_p8_p101_${replayRound1 ? 'replay' : 'control'}`, 'continue')
    await fx.orch.drive(`sess_p8_p101_${replayRound1 ? 'replay' : 'control'}`)
    assert.equal(fx.eng.graph.read().supervision.phase, 'CHECK_RESULT')
    // Round 2: RETURN(REPORT) selecting A (S1)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'RETURN', selectedCandidate: 'A', reason: 'Fix S1 summary', issues: [{ path: '/submission/summary', item: 'summary', reason: 'Fix S1 summary', correction: 'REPORT', expected: 'Fix S1 summary', observed: 'old' }] },
    })
    await fx.orch.control(`sess_p8_p101_${replayRound1 ? 'replay' : 'control'}`, 'continue')
    if (replayRound1) {
      // Intercept right after RETURN(REPORT) sets Round-2 target: restore genuine Round-1 binding verbatim!
      const origSetTarget = fx.eng.v3CandidateStore.setPendingCleanSlateRepairTarget.bind(fx.eng.v3CandidateStore)
      let hits = 0
      fx.eng.v3CandidateStore.setPendingCleanSlateRepairTarget = (...args) => {
        const res = origSetTarget(...args)
        if (args[2] === 'S1') {
          hits++
          const b = getBundle(fx)
          b.pendingRepairOrigin = savedRound1Origin
          b.pendingRepairBinding = structuredClone(savedRound1Binding)
        }
        return res
      }
      await driveAndExpectStrict(fx, 'sess_p8_p101_replay', ['CLEAN_SLATE_REPAIR_ORIGIN_MISMATCH'], 'P7-NEW-P1-01 replayed Round-1 binding')
      assert.equal(hits, 1, 'P7-NEW-P1-01: injection MUST fire exactly once!')
    } else {
      await fx.orch.drive('sess_p8_p101_control')
      const repairOffer = fx.hub.offerLog.at(-1)
      assert.equal(repairOffer.role, 'result_repair')
      assert.ok(String(repairOffer.input?.previousSubmission ?? '').includes('S1_UNIQUE_SUMMARY'), 'P7-NEW-P1-01 control: Round-2 repair MUST target S1!')
    }
  }

  // 7) P7-NEW-P1-02: coordinated persisted-state rewrite (changing report + inspected + recomputing s0ReportHash + s0InspectedHash + s0BundleSeal while keeping original trace SHA) MUST fail with CLEAN_SLATE_S0_DECLARATION_MISMATCH!
  {
    const fx = buildCleanSlateFixture({
      sessionId: 'sess_p8_p102_rewrite',
      forcedSlotOrder: 'S1_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    const b = getBundle(fx)
    const forgedSub = { ...structuredClone(b.inspected.submission), summary: 'S0_COORDINATED_FORGERY' }
    b.report = { ...structuredClone(b.report), text: JSON.stringify(forgedSub) }
    b.inspected = { ...structuredClone(b.inspected), submission: forgedSub }
    b.s0ReportHash = coreDigest(b.report)
    b.s0InspectedHash = coreDigest(b.inspected)
    b.s0BundleSeal = computeS0BundleSeal(b)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'B', reason: 'Commit forged S0', issues: [] },
    })
    await fx.orch.control('sess_p8_p102_rewrite', 'continue')
    await driveAndExpectStrict(fx, 'sess_p8_p102_rewrite', ['CLEAN_SLATE_S0_DECLARATION_MISMATCH'], 'P7-NEW-P1-02 coordinated S0 declaration rewrite')
  }

  // 8) P7-NEW-P1-03: strict live audit validity rejects string provenanceValid="false", missing provenanceValid, available=false, and malformed digest "not-a-tree"!
  for (const mode of ['valid_control', 'string_prov_false', 'missing_prov', 'available_false', 'malformed_digest']) {
    const validTree = mode === 'malformed_digest' ? 'not-a-tree' : 'a'.repeat(40)
    let liveCalls = 0
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p8_p103_${mode}`,
      forcedSlotOrder: 'S1_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: true,
      requireExportReconciliation: true,
      getExportReconciliation: () => ({ reconciled: true, unexpectedCacheCount: 0, missingFromExportCount: 0, unexpectedNonManifestCount: 0, prospectiveExportTreeDigest: validTree }),
      transformAuditSnapshot: (snap, opts) => {
        if (opts?.skipIntermediateExport) {
          liveCalls++
          if (mode === 'string_prov_false') return { ...snap, provenanceValid: 'false' }
          if (mode === 'missing_prov') { const { provenanceValid: _d, ...rest } = snap; return rest }
          if (mode === 'available_false') return { ...snap, available: false }
        }
        return snap
      },
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'B', reason: `P7-NEW-P1-03 ${mode}`, issues: [] },
    })
    await fx.orch.control(`sess_p8_p103_${mode}`, 'continue')
    await fx.orch.drive(`sess_p8_p103_${mode}`)
    const outcome = fx.eng.graph.read().supervision.outcomes.at(-1)?.result?.outcome
    assert.equal(liveCalls, 1, `P7-NEW-P1-03 (${mode}): live auditDiffSnapshot MUST be called once!`)
    assert.equal(outcome, mode === 'valid_control' ? 'PASS' : 'FAILED', `P7-NEW-P1-03 (${mode}): unexpected commit outcome ${outcome}`)
  }

  // 9) P7-NEW-P1-04: enabling exportReconciliation ONLY during a post-freeze resume latches monotonically even if disabled before final ACCEPT!
  {
    let hostReconFlag = false
    const fx = buildCleanSlateFixture({
      sessionId: 'sess_p8_p104_resume_latch',
      forcedSlotOrder: 'S1_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: true,
      isExportReconciliationRequired: () => hostReconFlag,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    // Trigger REPORT return so we re-enter CHECK_RESULT post-freeze!
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'RETURN', selectedCandidate: 'A', reason: 'Fix S1', issues: [{ path: '/submission/summary', item: 'summary', reason: 'Fix S1', correction: 'REPORT', expected: 'Fix', observed: 'old' }] },
    })
    await fx.orch.control('sess_p8_p104_resume_latch', 'continue')
    await fx.orch.drive('sess_p8_p104_resume_latch')
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, { result: makeP8Report('S1_FIXED', 's1_impl\n', 'c1', 'OK') })
    // Enable mandatory export reconciliation ONLY during the post-freeze resume into CHECK_RESULT!
    hostReconFlag = true
    await fx.orch.control('sess_p8_p104_resume_latch', 'continue')
    await fx.orch.drive('sess_p8_p104_resume_latch')
    assert.equal(fx.eng.graph.read().supervision.cleanSlateAuthority.exportReconciliationRequired, true, 'P7-NEW-P1-04: resume-time policy MUST latch in graph authority!')
    // Now disable policy before final ACCEPT (and host produces no exportReconciliation object)!
    hostReconFlag = false
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'B', reason: 'Accept without reconciliation', issues: [] },
    })
    await fx.orch.control('sess_p8_p104_resume_latch', 'continue')
    await fx.orch.drive('sess_p8_p104_resume_latch')
    assert.equal(fx.eng.graph.read().supervision.outcomes.at(-1)?.result?.outcome, 'FAILED', 'P7-NEW-P1-04: latched resume policy MUST block PASS without reconciliation!')
  }

  // 10) P6-NEW-P1-05: finishSupervised commits internally then throws before returning + stale graph.read() -> MUST preserve S0 on disk & COMMIT_S0_PENDING (NEVER roll back committed S0 PASS to S1!)
  {
    const fx = buildCleanSlateFixture({
      sessionId: 'sess_p8_p6p105_ambiguous_write',
      forcedSlotOrder: 'S1_FIRST', // A=S1, B=S0
      s0PassedSuite: true,
      s1PassedSuite: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    const origFinish = fx.eng.graph.finishSupervised.bind(fx.eng.graph)
    const origRead = fx.eng.graph.read.bind(fx.eng.graph)
    const staleBeforeCommit = structuredClone(origRead())
    let throwOnce = true
    let staleReads = 0
    fx.eng.graph.finishSupervised = (...args) => {
      const committed = origFinish(...args)
      if (throwOnce) {
        throwOnce = false
        fx.eng.graph.read = () => {
          if (staleReads++ === 0) return staleBeforeCommit
          return origRead()
        }
        throw Object.assign(new Error('Ambiguous post-write crash inside finishSupervised'), { code: 'AMBIGUOUS_WRITE_CRASH' })
      }
      return committed
    }
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'B', reason: 'Select S0', issues: [] },
    })
    await fx.orch.control('sess_p8_p6p105_ambiguous_write', 'continue')
    let caught = null
    try { await fx.orch.drive('sess_p8_p6p105_ambiguous_write') } catch (err) { caught = err }
    fx.eng.graph.read = origRead
    assert.equal(fx.eng.graph.read().supervision.outcomes.at(-1)?.result?.outcome, 'PASS', 'P6-NEW-P1-05: graph committed S0 PASS')
    assert.equal(fx.files['src/app.txt'], 's0_impl\n', 'P6-NEW-P1-05: ambiguous finishSupervised throw + stale read MUST NEVER roll committed S0 PASS back to S1!')
    assert.equal(getBundle(fx)?.lifecycleStage, 'COMMIT_S0_PENDING', 'P6-NEW-P1-05: ambiguous resolution MUST preserve COMMIT_S0_PENDING!')
    assert.ok(caught?.code === 'AMBIGUOUS_WRITE_CRASH' || fx.orch.status('sess_p8_p6p105_ambiguous_write').reason === 'AMBIGUOUS_WRITE_CRASH')
  }
})

test('Astra Stage-0 Pass-9 Closures (Core): P8-NEW-P0-01 S0 bundle seal authority (partition & auditIssues across TxS & slotOrders), P8-NEW-P0-03 nested normalizedVerification/args negative carriers, P8-NEW-P0-04 unified S_best registry + deferred parity + seq monotonicity, P8-NEW-P0-05 executionFacts exitCodeSynthesized isolation, P8-NEW-P1-01 complete atomic hydration, P8-NEW-P1-04 null measurement propagation, P8-NEW-P1-05 contradictory reconciliation block, P8-NEW-P1-06 hardened Pillar-D helper', async () => {
  const {
    computeS0BundleSeal,
    computeFrozenTournamentSeal,
  } = await import('../engine/runtime/candidate-snapshot-store.mjs')
  const {
    adaptExternalToolEvents,
    associateCanonicalToolEvents,
  } = await import('../engine/runtime/revision-runtime.mjs')
  const {
    extractUntaintedVerificationMetrics,
    executionFacts,
  } = await import('../engine/runtime/supervision-runtime.mjs')
  const getBundle = fx => [...fx.eng.v3CandidateStore.cleanSlateCandidates.values()][0]
  const driveAndExpectStrict = async (fx, sid, expectedCodes, msg) => {
    let caught = null
    let driveOut = null
    try { driveOut = await fx.orch.drive(sid) } catch (err) { caught = err }
    const st = fx.orch.status(sid)
    assertExactStructuredRejectionStrict({ caught, driveOut, st, expectedCodes, msg })
    return { caught, driveOut, st }
  }

  // 0) P8-NEW-P1-06 / P6-NEW-P1-06: verify hardened Pillar-D helper rejects depth>8 FLOW_SCRIPT_FAILED,
  // array code coercion ['CODE'], and AggregateError.errors!
  let deepChain = { leaf: 'FLOW_SCRIPT_FAILED' }
  for (let i = 0; i < 20; i++) deepChain = { nested: deepChain }
  assert.throws(
    () => assertExactStructuredRejectionStrict({
      caught: Object.assign(new Error('outer'), { code: 'CLEAN_SLATE_STORE_CORRUPTED', details: deepChain }),
      driveOut: null,
      st: { phase: 'NEEDS_ATTENTION' },
      expectedCodes: ['CLEAN_SLATE_STORE_CORRUPTED'],
      msg: 'p9-deep-20',
    }),
    /FLOW_SCRIPT_FAILED/,
    'P8-NEW-P1-06: depth-20 nested FLOW_SCRIPT_FAILED MUST be rejected!',
  )
  assert.throws(
    () => assertExactStructuredRejectionStrict({
      caught: { code: ['CLEAN_SLATE_STORE_CORRUPTED'] },
      driveOut: null,
      st: { phase: 'NEEDS_ATTENTION' },
      expectedCodes: ['CLEAN_SLATE_STORE_CORRUPTED'],
      msg: 'p9-array-code',
    }),
    /strict string/,
    'P8-NEW-P1-06: array code ["CODE"] MUST NOT pass via String() coercion!',
  )
  assert.throws(
    () => assertExactStructuredRejectionStrict({
      caught: Object.assign(new AggregateError([new Error('FLOW_SCRIPT_FAILED')], 'outer'), { code: 'CLEAN_SLATE_STORE_CORRUPTED' }),
      driveOut: null,
      st: { phase: 'NEEDS_ATTENTION' },
      expectedCodes: ['CLEAN_SLATE_STORE_CORRUPTED'],
      msg: 'p9-aggregate-error',
    }),
    /FLOW_SCRIPT_FAILED/,
    'P8-NEW-P1-06: AggregateError.errors containing FLOW_SCRIPT_FAILED MUST be rejected!',
  )

  // 1) P8-NEW-P0-01 Counterexample A: replacing savedS0.partition + recomputing local s0BundleSeal + hydrate MUST fail BEFORE re-offering result_check!
  for (const mode of ['orig_dominance_block', 'mutated_partition_unsealed', 'mutated_partition_resealed']) {
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p9_p001a_${mode}`,
      forcedSlotOrder: 'S1_FIRST', // A=S1 (inferior), B=S0 (passing)
      s0PassedSuite: true,
      s1PassedSuite: false,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    if (mode === 'orig_dominance_block') {
      fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
        result: { verdict: 'ACCEPT', selectedCandidate: 'A', reason: 'Pick weak A without probe', issues: [] },
      })
      await fx.orch.control(`sess_p9_p001a_${mode}`, 'continue')
      await driveAndExpectStrict(fx, `sess_p9_p001a_${mode}`, ['HARD_AUDIT_GATE_TOURNAMENT_DOMINANCE_CONFLICT'], `P8-NEW-P0-01A (${mode})`)
    } else {
      const b = getBundle(fx)
      b.partition = {
        ...structuredClone(b.partition),
        existingSuiteExemption: { passedCount: 0, runs: [] },
        unresolvedLocalFailures: [{ command: 'pytest', exitCode: 1, attribution: 'LOCAL_DEFECT', excerpt: 'forged' }],
      }
      if (mode === 'mutated_partition_resealed') {
        b.s0BundleSeal = computeS0BundleSeal(b)
        b.frozenTournamentSeal = computeFrozenTournamentSeal(b)
      }
      const fresh = new CandidateSnapshotStore()
      assert.equal(fresh.hydrateState(JSON.parse(JSON.stringify(fx.eng.v3CandidateStore.serializeState()))), true)
      fx.eng.v3CandidateStore = fresh
      const offersBefore = fx.hub.offerLog.length
      fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
        result: { verdict: 'ACCEPT', selectedCandidate: 'A', reason: 'Pick A after forged S0 partition', issues: [] },
      })
      await fx.orch.control(`sess_p9_p001a_${mode}`, 'continue')
      const expected = mode === 'mutated_partition_unsealed'
        ? ['CLEAN_SLATE_S0_METADATA_INCOMPLETE', 'CLEAN_SLATE_TOURNAMENT_CORRUPTED']
        : ['CLEAN_SLATE_STORE_STALE_OR_ROLLBACK']
      await driveAndExpectStrict(fx, `sess_p9_p001a_${mode}`, expected, `P8-NEW-P0-01A (${mode})`)
      assert.equal(fx.hub.offerLog.length, offersBefore, `P8-NEW-P0-01A (${mode}): MUST block BEFORE re-offering result_check!`)
    }
  }

  // 2) P8-NEW-P0-01 Counterexample B: replacing savedS0.auditIssues + recomputing local seals across ALL 4 T x S cells and BOTH slotOrders -> MUST fail closed BEFORE re-offering result_check!
  for (const T of [0, 1]) {
    for (const S of [0, 1]) {
      for (const slotOrder of ['S0_FIRST', 'S1_FIRST']) {
        const sid = `sess_p9_p001b_T${T}_S${S}_${slotOrder}`
        const fx = buildCleanSlateFixture({
          sessionId: sid,
          retryIncludeObjections: T === 1,
          selectorIncludeChallenges: S === 1,
          forcedSlotOrder: slotOrder,
          s0PassedSuite: true,
          s1PassedSuite: true,
        })
        await fx.bootstrapToCycle1Check()
        await fx.deliverCycle1WorkReturn()
        await fx.deliverS1Submission()
        const b = getBundle(fx)
        b.auditIssues = [{ path: '/submission/summary', item: 'summary', reason: 'CUSTOM_CANARY_812', expected: 'X', observed: 'Y', correction: 'WORK' }]
        b.s0BundleSeal = computeS0BundleSeal(b)
        b.frozenTournamentSeal = computeFrozenTournamentSeal(b)
        const fresh = new CandidateSnapshotStore()
        assert.equal(fresh.hydrateState(JSON.parse(JSON.stringify(fx.eng.v3CandidateStore.serializeState()))), true)
        fx.eng.v3CandidateStore = fresh
        const offersBefore = fx.hub.offerLog.length
        fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
          result: { verdict: 'ACCEPT', selectedCandidate: 'A', reason: 'Resume with forged auditIssues', issues: [] },
        })
        await fx.orch.control(sid, 'continue')
        await driveAndExpectStrict(fx, sid, ['CLEAN_SLATE_STORE_STALE_OR_ROLLBACK'], `P8-NEW-P0-01B (${sid})`)
        assert.equal(fx.hub.offerLog.length, offersBefore, `P8-NEW-P0-01B (${sid}): MUST NOT re-offer result_check with forged challenge!`)
      }
    }
  }

  // 3) P8-NEW-P0-03: nested `normalizedVerification` and nested `args` negative carriers inside JSON-array output MUST block dominance override AND persist provenance failure across malformed JSON + hydration!
  const goodProbeVal = { candidate: 'A', exitCode: 0, ok: true, provenanceValid: true, provenanceTier: 'REPO_NATIVE_TEST', syntheticReasons: [] }
  for (const carrier of ['nested_normalizedVerification', 'nested_args']) {
    const payload = carrier === 'nested_normalizedVerification'
      ? JSON.stringify([{ normalizedVerification: { provenanceValid: false, exitCode: 1, positive: false } }])
      : JSON.stringify([{ args: { provenanceValid: false, exitCode: 1, error: 'PROVENANCE_FAILED' } }])
    // 3a) Dominance override rejection
    const fxDom = buildCleanSlateFixture({
      sessionId: `sess_p9_p003_dom_${carrier}`,
      forcedSlotOrder: 'S1_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: false,
    })
    await fxDom.bootstrapToCycle1Check()
    await fxDom.deliverCycle1WorkReturn()
    await fxDom.deliverS1Submission()
    fxDom.hub.deliver(fxDom.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'A', reason: `P8-NEW-P0-03 ${carrier}`, issues: [] },
      toolEvents: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'p1', name: 'swe_probe_candidate', arguments: JSON.stringify({ candidate: 'A', command: 'pytest' }) } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'p1', name: 'swe_probe_candidate', output: payload, value: goodProbeVal } },
      ],
    })
    await fxDom.orch.control(`sess_p9_p003_dom_${carrier}`, 'continue')
    await driveAndExpectStrict(fxDom, `sess_p9_p003_dom_${carrier}`, ['HARD_AUDIT_GATE_PROBE_PROVENANCE_FAILED'], `P8-NEW-P0-03 dominance (${carrier})`)

    // 3b) Pre-parse persistence across malformed JSON + hydration -> blocks clean ACCEPT(B)!
    const fxPers = buildCleanSlateFixture({
      sessionId: `sess_p9_p003_pers_${carrier}`,
      forcedSlotOrder: 'S1_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: true,
    })
    await fxPers.bootstrapToCycle1Check()
    await fxPers.deliverCycle1WorkReturn()
    await fxPers.deliverS1Submission()
    const tid = getBundle(fxPers).frozenTournamentId
    fxPers.hub.deliver(fxPers.hub.offerLog.at(-1).handoffId, {
      rawText: '<<<BROKEN_JSON>>>',
      toolEvents: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'p1', name: 'swe_probe_candidate', arguments: JSON.stringify({ candidate: 'A', command: 'pytest' }) } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'p1', name: 'swe_probe_candidate', output: payload, value: goodProbeVal } },
      ],
    })
    await fxPers.orch.control(`sess_p9_p003_pers_${carrier}`, 'continue')
    try { await fxPers.orch.drive(`sess_p9_p003_pers_${carrier}`) } catch {}
    assert.equal(fxPers.eng.v3CandidateStore.isTournamentProvenanceFailed(tid), true, `P8-NEW-P0-03 (${carrier}): provenance failure MUST persist before JSON parse!`)
    const hydrated = new CandidateSnapshotStore()
    assert.equal(hydrated.hydrateState(JSON.parse(JSON.stringify(fxPers.eng.v3CandidateStore.serializeState()))), true)
    fxPers.eng.v3CandidateStore = hydrated
    await fxPers.orch.control(`sess_p9_p003_pers_${carrier}`, 'continue')
    await fxPers.orch.drive(`sess_p9_p003_pers_${carrier}`)
    fxPers.hub.deliver(fxPers.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'B', reason: 'Clean accept B after nested provenance failure', issues: [] },
    })
    await fxPers.orch.control(`sess_p9_p003_pers_${carrier}`, 'continue')
    await driveAndExpectStrict(fxPers, `sess_p9_p003_pers_${carrier}`, ['HARD_AUDIT_GATE_PROBE_PROVENANCE_FAILED'], `P8-NEW-P0-03 hydrated accept block (${carrier})`)
  }

  // 4) P8-NEW-P0-04: S_best rejects unregistered tool (`unregistered`) & seq violation (`5 -> 1`) while admitting registered `host_verify`;
  // AND `tool/call -> tool/deferred -> tool/result` produces IDENTICAL positive=true in both adaptExternalToolEvents and executionFacts!
  const deferredSeqEvents = [
    { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'd1', name: 'host_verify', arguments: JSON.stringify({ command: 'pytest' }) } },
    { seq: 1, time: Date.now(), type: 'tool/deferred', data: { callId: 'd1', name: 'host_verify', content: 'deferred' } },
    { seq: 2, time: Date.now(), type: 'tool/result', data: { callId: 'd1', name: 'host_verify', content: 'ok', value: { exitCode: 0, ok: true, provenanceValid: true, provenanceTier: 'REPO_NATIVE_TEST' } } },
  ]
  const adaptedDeferred = adaptExternalToolEvents(deferredSeqEvents, { allowedToolNames: ['host_verify'] })
  const assocDeferredWithIncl = associateCanonicalToolEvents(deferredSeqEvents, { allowedToolNames: ['host_verify'], includeDeferred: true })
  assert.equal(adaptedDeferred.filter(r => r.canonicalReceipt.positive).length, 1, 'P8-NEW-P0-04: adaptExternalToolEvents admits terminal result after deferred')
  assert.equal(assocDeferredWithIncl.filter(r => r.canonicalReceipt.positive).length, 1, 'P8-NEW-P0-04: includeDeferred=true MUST match adaptExternalToolEvents (no DUPLICATE_RESULT_ID)!')
  assert.equal(assocDeferredWithIncl.find(r => r.deferred)?.canonicalReceipt?.positive, false, 'P8-NEW-P0-04: deferred marker itself is NOT positive')

  const makeP9Report = (summary, fileContent = 's0_impl\n', callId = 'a1', quote = 'ok') => ({
    outcome: 'PASS',
    summary,
    artifacts: [{ kind: 'artifact', ref: 'src/app.txt', sha256: sha256(fileContent) }],
    executionReport: {
      workHistory: [summary],
      results: [{ criterion: 'Fix src/app.txt', result: 'ok', artifactRefs: ['src/app.txt'], testIds: ['t0'] }],
      directories: [],
      tests: [{ id: 't0', criterion: 'Fix src/app.txt', status: 'PASS', expected: 'ok', observed: quote, callId, quote }],
      limitations: [],
      verification: [{ requirementId: 'req_v1', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'src/app.txt', environment: 'sb', testIds: ['t0'], limits: [], conclusion: 'ok' }],
    },
  })

  for (const mode of ['registered_valid', 'unregistered_tool', 'seq_reversed', 'nested_neg_nv']) {
    const fx = buildCleanSlateFixture({
      sessionId: `sess_p9_p004_${mode}`,
      s0PassedSuite: false,
      s1PassedSuite: false,
      noUnresolvedFailures: true,
    })
    await fx.orch.control(`sess_p9_p004_${mode}`, 'start')
    await fx.orch.drive(`sess_p9_p004_${mode}`)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, { result: makeRootProposal(`P9_Sbest_${mode}`) })
    await fx.orch.control(`sess_p9_p004_${mode}`, 'continue'); await fx.orch.drive(`sess_p9_p004_${mode}`)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, { result: { verdict: 'APPROVE', reason: 'ok' } })
    await fx.orch.control(`sess_p9_p004_${mode}`, 'continue'); await fx.orch.drive(`sess_p9_p004_${mode}`)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, { result: { action: 'EXECUTE', reason: 'leaf' } })
    await fx.orch.control(`sess_p9_p004_${mode}`, 'continue'); await fx.orch.drive(`sess_p9_p004_${mode}`)
    fx.files['src/app.txt'] = 's0_impl\n'
    fx.syncWorkspaceBlobs()
    const toolName = mode === 'unregistered_tool' ? 'unregistered' : 'host_verify'
    const anchoredSv = { verifiedByServer: true, kind: 'repo_anchored_probe', provenance: 'REPO_ANCHORED_PROBE', anchored: true, exitCode: 0, ok: true, provenanceValid: true }
    const callSeq = mode === 'seq_reversed' ? 5 : 0
    const resSeq = mode === 'seq_reversed' ? 1 : 1
    const resData = {
      callId: 'a1',
      name: toolName,
      content: 'ok',
      structuredVerification: anchoredSv,
      value: { exitCode: 0, ok: true, provenanceValid: true, provenanceTier: 'REPO_ANCHORED_PROBE' },
      ...(mode === 'nested_neg_nv' ? { output: JSON.stringify([{ normalizedVerification: { provenanceValid: false, exitCode: 1, positive: false } }]) } : {}),
    }
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: makeP9Report(`P9 S_best ${mode}`, 's0_impl\n', 'a1', 'ok'),
      toolEvents: [
        { seq: callSeq, time: Date.now(), type: 'tool/call', data: { callId: 'a1', name: toolName, arguments: '{}' } },
        { seq: resSeq, time: Date.now(), type: 'tool/result', data: resData },
      ],
    })
    await fx.orch.control(`sess_p9_p004_${mode}`, 'continue'); await fx.orch.drive(`sess_p9_p004_${mode}`)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, { result: { verdict: 'ACCEPT', reason: 'ok', issues: [] } })
    await fx.orch.control(`sess_p9_p004_${mode}`, 'continue'); await fx.orch.drive(`sess_p9_p004_${mode}`)
    assert.equal(
      fx.eng.v3CandidateStore.candidates.length,
      mode === 'registered_valid' ? 1 : 0,
      `P8-NEW-P0-04 (${mode}): unexpected S_best candidate count ${fx.eng.v3CandidateStore.candidates.length}`,
    )
  }

  // 5) P8-NEW-P0-05: executionFacts preserves explicit exitCodeSynthesized=true and NEVER sets plainTextCommandFallback on it!
  {
    const fx = buildCleanSlateFixture({ sessionId: 'sess_p9_p005_facts', s0PassedSuite: false, s1PassedSuite: false, noUnresolvedFailures: true })
    await fx.orch.control('sess_p9_p005_facts', 'start'); await fx.orch.drive('sess_p9_p005_facts')
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, { result: makeRootProposal('P9_P005') })
    await fx.orch.control('sess_p9_p005_facts', 'continue'); await fx.orch.drive('sess_p9_p005_facts')
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, { result: { verdict: 'APPROVE', reason: 'ok' } })
    await fx.orch.control('sess_p9_p005_facts', 'continue'); await fx.orch.drive('sess_p9_p005_facts')
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, { result: { action: 'EXECUTE', reason: 'leaf' } })
    await fx.orch.control('sess_p9_p005_facts', 'continue'); await fx.orch.drive('sess_p9_p005_facts')
    fx.files['src/app.txt'] = 's0_impl\n'; fx.syncWorkspaceBlobs()
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: makeP9Report('P9 P005', 's0_impl\n', 'b_leg', '3 passed in 0.1s'),
      toolEvents: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'b_leg', name: 'host_verify', arguments: JSON.stringify({ command: 'pytest tests/test_core.py' }) } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'b_leg', name: 'host_verify', content: '3 passed in 0.1s' } },
        { seq: 2, time: Date.now(), type: 'tool/call', data: { callId: 'b_syn1', name: 'host_verify', arguments: JSON.stringify({ command: 'pytest tests/test_core.py' }) } },
        { seq: 3, time: Date.now(), type: 'tool/result', data: { callId: 'b_syn1', name: 'host_verify', content: '3 passed in 0.1s', exitCodeSynthesized: true } },
        { seq: 4, time: Date.now(), type: 'tool/call', data: { callId: 'b_syn2', name: 'host_verify', arguments: JSON.stringify({ command: 'pytest tests/test_core.py' }) } },
        { seq: 5, time: Date.now(), type: 'tool/result', data: { callId: 'b_syn2', name: 'host_verify', content: '3 passed in 0.1s', value: { exitCode: 0, exitCodeSynthesized: true } } },
      ],
    })
    await fx.orch.control('sess_p9_p005_facts', 'continue'); await fx.orch.drive('sess_p9_p005_facts')
    const st = fx.eng.graph.read()
    const projected = executionFacts(fx.eng, st.supervision.pending.report, new AbortController().signal, st)
    const leg = projected.tools.find(t => t.callId === 'b_leg')
    const syn1 = projected.tools.find(t => t.callId === 'b_syn1')
    const syn2 = projected.tools.find(t => t.callId === 'b_syn2')
    assert.equal(leg.normalizedVerification.plainTextCommandFallback, true, 'P8-NEW-P0-05: genuine legacy plain-text receipt preserves fallback')
    assert.equal(syn1.exitCodeSynthesized, true, 'P8-NEW-P0-05: top-level exitCodeSynthesized MUST survive projection')
    assert.equal(syn1.normalizedVerification.exitCodeSynthesized, true)
    assert.notEqual(syn1.normalizedVerification.plainTextCommandFallback, true, 'P8-NEW-P0-05: synthesized exit MUST NOT get plainTextCommandFallback')
    assert.equal(syn2.exitCodeSynthesized, true, 'P8-NEW-P0-05: value.exitCodeSynthesized MUST survive projection')
    assert.equal(syn2.normalizedVerification.exitCodeSynthesized, true)
    assert.notEqual(syn2.normalizedVerification.plainTextCommandFallback, true)
  }

  // 6) P8-NEW-P1-01: strict complete atomic hydrateState validation (no TypeError, always sets storeCorrupted=true)
  {
    const baseStore = new CandidateSnapshotStore()
    const validSerialized = baseStore.serializeState()
    const malformedHydratePayloads = [
      ['missing_schemaVersion', (() => { const c = structuredClone(validSerialized); delete c.schemaVersion; return c })()],
      ['cleanSlate_value_array', { ...structuredClone(validSerialized), cleanSlateCandidates: [['t1:a1', ['not-object']]] }],
      ['missing_cleanSlateCandidates', (() => { const c = structuredClone(validSerialized); delete c.cleanSlateCandidates; return c })()],
      ['missing_unitEntryBaselines', (() => { const c = structuredClone(validSerialized); delete c.unitEntryBaselines; return c })()],
      ['duplicate_probe_key', { ...structuredClone(validSerialized), tournamentProbeCounts: [['t1', 8], ['t1', 0]] }],
      ['candidates_contains_null', { ...structuredClone(validSerialized), candidates: [null] }],
      ['preRework_contains_null', { ...structuredClone(validSerialized), preReworkCheckpoints: [null] }],
    ]
    for (const [label, payload] of malformedHydratePayloads) {
      const s = new CandidateSnapshotStore()
      let threw = false
      let ok = true
      try { ok = s.hydrateState(payload) } catch { threw = true }
      assert.equal(threw, false, `P8-NEW-P1-01 (${label}): hydrateState MUST NOT throw unstructured TypeError!`)
      assert.equal(ok, false, `P8-NEW-P1-01 (${label}): hydrateState MUST return false!`)
      assert.equal(s.storeCorrupted, true, `P8-NEW-P1-01 (${label}): hydrateState MUST latch storeCorrupted=true!`)
    }
  }

  // 7) P8-NEW-P1-04: measurementValid=false + null addedProductionLines preserved through extractUntaintedVerificationMetrics, recordPreReworkCheckpoint, and recordCandidate!
  {
    const metrics = extractUntaintedVerificationMetrics({ measurementValid: false, addedProductionLines: null, existingSuiteExemption: { passedCount: 1, runs: [] }, unresolvedLocalFailures: [] }, [])
    assert.equal(metrics.measurementValid, false, 'P8-NEW-P1-04: extractUntaintedVerificationMetrics MUST preserve measurementValid=false')
    assert.equal(metrics.addedProductionLines, null, 'P8-NEW-P1-04: extractUntaintedVerificationMetrics MUST preserve null (NOT 0)!')
    const s = new CandidateSnapshotStore()
    const fakeSnap = { ok: true, provenanceValid: true, id: 'snap1', integrityDigest: 'a'.repeat(40) }
    s.recordPreReworkCheckpoint({ taskId: 'u1', snapshot: fakeSnap, measurementValid: false, addedProductionLines: null })
    assert.equal(s.preReworkCheckpoints[0].measurementValid, false)
    assert.equal(s.preReworkCheckpoints[0].addedProductionLines, null, 'P8-NEW-P1-04: checkpoint MUST preserve null!')
    s.recordCandidate({ snapshot: fakeSnap, untaintedRepoTestsPassed: 1, verifiedUntaintedCount: 1, provenanceTier: 'REPO_NATIVE_TEST', measurementValid: false, productionChurnLines: null })
    assert.equal(s.candidates[0].measurementValid, false)
    assert.equal(s.candidates[0].productionChurnLines, null, 'P8-NEW-P1-04: S_best candidate MUST preserve null!')
  }

  // 8) P8-NEW-P1-05: contradictory live exportReconciliation ({ reconciled: true, unexpectedCacheCount: 2, validTree }) MUST block PASS!
  {
    const fx = buildCleanSlateFixture({
      sessionId: 'sess_p9_p105_contradictory_recon',
      forcedSlotOrder: 'S1_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: true,
      requireExportReconciliation: true,
      getExportReconciliation: () => ({ reconciled: true, unexpectedCacheCount: 2, prospectiveExportTreeDigest: 'a'.repeat(40) }),
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'B', reason: 'Try accept contradictory recon', issues: [] },
    })
    await fx.orch.control('sess_p9_p105_contradictory_recon', 'continue')
    await fx.orch.drive('sess_p9_p105_contradictory_recon')
    assert.equal(
      fx.eng.graph.read().supervision.outcomes.at(-1)?.result?.outcome,
      'FAILED',
      'P8-NEW-P1-05: reconciled=true with unexpectedCacheCount=2 MUST fail closed as FAILED!',
    )
  }
})

test('Astra Stage-0 Pass-10 Closures (Core): P9-NEW-P0-01 pre-freeze S1 field injection across all fields & 4x2 matrix, P9-NEW-P0-02 post-freeze checkpoint selector immutability, P9-NEW-P0-04 top-level negative canonicalReceipt persistence/dominance/S_best, P9-NEW-P0-05A non-verification runtime builtins, P9-NEW-P0-05B deferred report validation direct result_check, P9-NEW-P0-05C malformed string seq rejection, P9-NEW-P1-01 atomic hydrateState under malformed ranking data, P9-NEW-P1-04 finite vs unknown churn rollback ranking, P9-NEW-P1-05 all 3 reconciliation counters + null, P9-NEW-P1-06 array-owned & uncoded-error Pillar-D hardening', async () => {
  const { digest: coreDigest } = await import('../graph/core.mjs')
  const { associateCanonicalToolEvents } = await import('../engine/runtime/revision-runtime.mjs')
  const getBundle = fx => [...fx.eng.v3CandidateStore.cleanSlateCandidates.values()][0]
  const driveAndExpectStrict = async (fx, sid, expectedCodes, msg) => {
    let caught = null
    let driveOut = null
    try { driveOut = await fx.orch.drive(sid) } catch (err) { caught = err }
    const st = fx.orch.status(sid)
    assertExactStructuredRejectionStrict({ caught, driveOut, st, expectedCodes, msg })
    return { caught, driveOut, st }
  }

  // 1a) P9-NEW-P0-01: Pre-freeze injection of EVERY frozen S1 / tournament field independently MUST reject before initial freeze or selector offer!
  const s1InjectionFields = [
    ['frozenS1Partition', b => { b.frozenS1Partition = structuredClone(b.partition) }],
    ['frozenS1WorkspaceAuditSnapshot', b => { b.frozenS1WorkspaceAuditSnapshot = structuredClone(b.workspaceAuditSnapshot) }],
    ['frozenS1ExportReceipt', b => { b.frozenS1ExportReceipt = { ok: true, enabled: true, patchPath: '/tmp/X1.patch' } }],
    ['s1HadPartition', b => { b.s1HadPartition = true }],
    ['s1HadAuditSnapshot', b => { b.s1HadAuditSnapshot = true }],
    ['pendingRepairOrigin', b => { b.pendingRepairOrigin = 'S0' }],
    ['tournamentProvenanceFailed', b => { b.tournamentProvenanceFailed = true }],
  ]
  for (const [label, mutate] of s1InjectionFields) {
    const sid = `sess_p10_p001_field_${label}`
    const fx = buildCleanSlateFixture({
      sessionId: sid,
      forcedSlotOrder: 'S1_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: false,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    const b = getBundle(fx)
    mutate(b)
    const fresh = new CandidateSnapshotStore()
    assert.equal(fresh.hydrateState(JSON.parse(JSON.stringify(fx.eng.v3CandidateStore.serializeState()))), true)
    fx.eng.v3CandidateStore = fresh
    const offersBefore = fx.hub.offerLog.length
    let caught = null
    let driveOut = null
    try { await fx.deliverS1Submission() } catch (err) { caught = err }
    const st = fx.orch.status(sid)
    assertExactStructuredRejectionStrict({
      caught,
      driveOut,
      st,
      expectedCodes: ['CLEAN_SLATE_TOURNAMENT_CORRUPTED', 'CLEAN_SLATE_FROZEN_S1_MISSING', 'CLEAN_SLATE_STORE_STALE_OR_ROLLBACK'],
      msg: `P9-NEW-P0-01 pre-freeze injection (${label})`,
    })
    assert.equal(
      fx.hub.offerLog.slice(offersBefore).filter(o => o.role === 'result_check').length,
      0,
      `P9-NEW-P0-01 (${label}): MUST NOT issue selector offer after pre-freeze S1 field injection!`,
    )
    assert.equal(fx.eng.graph.read().supervision.outcomes.length, 0)
  }

  // 1b) P9-NEW-P0-01: Pre-populating frozenS1Partition across ALL 4 (T,S) cells x 2 slotOrders = 8/8 rejected, ZERO unauthorized PASS!
  for (const [T, S] of [[0, 0], [0, 1], [1, 0], [1, 1]]) {
    for (const slotOrder of ['S0_FIRST', 'S1_FIRST']) {
      const sid = `sess_p10_p001_m_${T}_${S}_${slotOrder}`
      const fx = buildCleanSlateFixture({
        sessionId: sid,
        retryIncludeObjections: T === 1,
        selectorIncludeChallenges: S === 1,
        forcedSlotOrder: slotOrder,
        s0PassedSuite: true,
        s1PassedSuite: false,
      })
      await fx.bootstrapToCycle1Check()
      await fx.deliverCycle1WorkReturn()
      const b = getBundle(fx)
      b.frozenS1Partition = structuredClone(b.partition)
      const fresh = new CandidateSnapshotStore()
      assert.equal(fresh.hydrateState(JSON.parse(JSON.stringify(fx.eng.v3CandidateStore.serializeState()))), true)
      fx.eng.v3CandidateStore = fresh
      const offersBefore = fx.hub.offerLog.length
      let caught = null
      try { await fx.deliverS1Submission() } catch (err) { caught = err }
      const st = fx.orch.status(sid)
      assertExactStructuredRejectionStrict({
        caught,
        driveOut: null,
        st,
        expectedCodes: ['CLEAN_SLATE_TOURNAMENT_CORRUPTED', 'CLEAN_SLATE_FROZEN_S1_MISSING', 'CLEAN_SLATE_STORE_STALE_OR_ROLLBACK'],
        msg: `P9-NEW-P0-01 matrix (${sid})`,
      })
      assert.equal(fx.hub.offerLog.slice(offersBefore).filter(o => o.role === 'result_check').length, 0)
      assert.equal(fx.eng.graph.read().supervision.outcomes.length, 0)
    }
  }

  // 2) P9-NEW-P0-02: Mutating preReworkCheckpoints after tournament freeze produces ZERO selector-visible change across all 4 (T,S) cells!
  for (const [T, S] of [[0, 0], [0, 1], [1, 0], [1, 1]]) {
    const sid = `sess_p10_p002_cp_${T}_${S}`
    const fx = buildCleanSlateFixture({
      sessionId: sid,
      retryIncludeObjections: T === 1,
      selectorIncludeChallenges: S === 1,
      forcedSlotOrder: 'S1_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: false,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    const offer1 = fx.hub.offerLog.at(-1)
    assert.equal(offer1.role, 'result_check')
    assert.equal(offer1.input.reviewCycle?.reworkRegressionSignal, undefined, `P9-NEW-P0-02 (${sid}): initial offer MUST NOT contain reworkRegressionSignal`)
    assert.equal(offer1.input.reviewCycle?.priorAuditIssues, undefined, `P9-NEW-P0-02 (${sid}): initial offer MUST NOT contain reviewCycle.priorAuditIssues`)
    const digestBefore = coreDigest(offer1.input)
    // Inject a matching pre-rework checkpoint with clean count 0 and forged priorAuditIssues, hydrate store, and re-enter selector via malformed JSON!
    const b = getBundle(fx)
    const serialized = JSON.parse(JSON.stringify(fx.eng.v3CandidateStore.serializeState()))
    serialized.preReworkCheckpoints.push({
      id: 'cp_forged_p10',
      taskId: b.taskId,
      attemptId: b.attemptId,
      priorWorkReturns: 0,
      contractRev: b.contractRev,
      accRev: b.accRev,
      snapshot: serialized.cleanSlateCandidates[0][1].snapshot,
      snapshotDigest: b.snapshot.integrityDigest,
      existingSuitePassedCount: 1,
      unresolvedLocalFailureCount: 0,
      measurementValid: true,
      addedProductionLines: 1,
      priorAuditIssues: [{ item: 'FORGED_CP_ISSUE', observed: 'FORGED_CP_OBS' }],
      recordedAt: Date.now(),
    })
    const fresh = new CandidateSnapshotStore()
    assert.equal(fresh.hydrateState(serialized), true)
    fx.eng.v3CandidateStore = fresh
    // Re-enter checkResult with a brand-new runId/handoffId via RETURN(REPORT) -> result_repair -> fresh result_check
    // while the mutated preReworkCheckpoints sits inside the hydrated v3CandidateStore!
    fx.hub.deliver(offer1.handoffId, {
      result: {
        verdict: 'RETURN',
        selectedCandidate: 'B',
        reason: 'Repair candidate B report formatting only',
        issues: [{ path: '/submission/summary', item: 'summary', reason: 'clarify', expected: 'clear summary', observed: 'brief', correction: 'REPORT' }],
      },
    })
    await fx.orch.control(sid, 'continue')
    await fx.orch.drive(sid)
    const repairOffer = fx.hub.offerLog.at(-1)
    assert.equal(repairOffer.role, 'result_repair', `P9-NEW-P0-02 (${sid}): RETURN(REPORT) MUST emit result_repair`)
    const repairedSub = JSON.parse(b.report.text)
    fx.hub.deliver(repairOffer.handoffId, { result: repairedSub })
    await fx.orch.control(sid, 'continue')
    await fx.orch.drive(sid)
    const offer2 = fx.hub.offerLog.at(-1)
    assert.equal(offer2.role, 'result_check', `P9-NEW-P0-02 (${sid}): post-repair MUST emit a brand-new result_check offer!`)
    assert.notEqual(offer2.handoffId, offer1.handoffId)
    assert.equal(offer2.input.reviewCycle?.reworkRegressionSignal, undefined, `P9-NEW-P0-02 (${sid}): mutated checkpoint MUST NOT inject reworkRegressionSignal!`)
    assert.equal(offer2.input.reviewCycle?.priorAuditIssues, undefined, `P9-NEW-P0-02 (${sid}): mutated checkpoint MUST NOT inject reviewCycle.priorAuditIssues!`)
    assert.equal(JSON.stringify(offer2.input).includes('FORGED_CP_ISSUE'), false, `P9-NEW-P0-02 (${sid}): FORGED_CP_ISSUE MUST NOT appear in selector input!`)
    assert.equal(coreDigest(offer2.input), digestBefore, `P9-NEW-P0-02 (${sid}): complete selector input digest MUST be invariant to post-freeze checkpoint mutation!`)
  }

  // 3) P9-NEW-P0-04: Top-level negative canonicalReceipt persists across malformed JSON + hydration, blocks dominance override, AND admits 0 S_best!
  const goodProbeVal = { candidate: 'A', exitCode: 0, ok: true, provenanceValid: true, provenanceTier: 'REPO_NATIVE_TEST', syntheticReasons: [] }
  const negCanonicalPayload = { positive: false, provenanceValid: false, exitCode: 1, error: 'PROVENANCE_FAILED' }
  {
    // 3a) Persistence across malformed JSON + hydration -> blocks clean ACCEPT(B)
    const sid = 'sess_p10_p004_pers'
    const fx = buildCleanSlateFixture({ sessionId: sid, forcedSlotOrder: 'S1_FIRST', s0PassedSuite: true, s1PassedSuite: true })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    const tid = getBundle(fx).frozenTournamentId
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      rawText: '<<<MALFORMED_P10>>>',
      toolEvents: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'p1', name: 'swe_probe_candidate', arguments: JSON.stringify({ candidate: 'A', command: 'pytest' }) } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'p1', name: 'swe_probe_candidate', value: goodProbeVal, canonicalReceipt: negCanonicalPayload } },
      ],
    })
    await fx.orch.control(sid, 'continue')
    try { await fx.orch.drive(sid) } catch {}
    assert.equal(fx.eng.v3CandidateStore.isTournamentProvenanceFailed(tid), true, 'P9-NEW-P0-04: top-level negative canonicalReceipt MUST persist provenance failure!')
    const hydrated = new CandidateSnapshotStore()
    assert.equal(hydrated.hydrateState(JSON.parse(JSON.stringify(fx.eng.v3CandidateStore.serializeState()))), true)
    fx.eng.v3CandidateStore = hydrated
    await fx.orch.control(sid, 'continue'); await fx.orch.drive(sid)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'B', reason: 'Clean accept after top-level canonicalReceipt failure', issues: [] },
    })
    await fx.orch.control(sid, 'continue')
    await driveAndExpectStrict(fx, sid, ['HARD_AUDIT_GATE_PROBE_PROVENANCE_FAILED'], 'P9-NEW-P0-04 hydrated accept block')

    // 3b) Dominance override rejection
    const sidDom = 'sess_p10_p004_dom'
    const fxDom = buildCleanSlateFixture({ sessionId: sidDom, forcedSlotOrder: 'S1_FIRST', s0PassedSuite: true, s1PassedSuite: false })
    await fxDom.bootstrapToCycle1Check()
    await fxDom.deliverCycle1WorkReturn()
    await fxDom.deliverS1Submission()
    fxDom.hub.deliver(fxDom.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'A', reason: 'Try dominance with top-level negative canonicalReceipt', issues: [] },
      toolEvents: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'p1', name: 'swe_probe_candidate', arguments: JSON.stringify({ candidate: 'A', command: 'pytest' }) } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'p1', name: 'swe_probe_candidate', value: goodProbeVal, canonicalReceipt: negCanonicalPayload } },
      ],
    })
    await fxDom.orch.control(sidDom, 'continue')
    await driveAndExpectStrict(fxDom, sidDom, ['HARD_AUDIT_GATE_PROBE_PROVENANCE_FAILED'], 'P9-NEW-P0-04 dominance rejection')
  }

  // 4) P9-NEW-P0-05A + P9-NEW-P0-05B + P9-NEW-P0-05C:
  // - Non-verification builtins (`dynamic_context_shared_read`, `submit_report`) -> 0 S_best
  // - Top-level negative canonicalReceipt -> 0 S_best
  // - Malformed string seq `"5" -> 1` -> INVALID_EVENT_SEQ_METADATA & 0 S_best
  // - `tool/call -> tool/deferred -> tool/result` -> enters `result_check` directly (NO spurious REPAIR_RESULT / RECEIPT_BINDING_AMBIGUOUS) and completes!
  const makeP10Report = (summary, fileContent = 's0_impl\n', callId = 'a1', quote = 'ok') => ({
    outcome: 'PASS',
    summary,
    artifacts: [{ kind: 'artifact', ref: 'src/app.txt', sha256: sha256(fileContent) }],
    executionReport: {
      workHistory: [summary],
      results: [{ criterion: 'Fix src/app.txt', result: 'ok', artifactRefs: ['src/app.txt'], testIds: ['t0'] }],
      directories: [],
      tests: [{ id: 't0', criterion: 'Fix src/app.txt', status: 'PASS', expected: 'ok', observed: quote, callId, quote }],
      limitations: [],
      verification: [{ requirementId: 'req_v1', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'src/app.txt', environment: 'sb', testIds: ['t0'], limits: [], conclusion: 'ok' }],
    },
  })

  // Direct check for P9-NEW-P0-05C malformed string seq
  const strSeqAssoc = associateCanonicalToolEvents([
    { seq: '5', time: Date.now(), type: 'tool/call', data: { callId: 's1', name: 'host_verify', arguments: '{}' } },
    { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 's1', name: 'host_verify', content: 'ok', value: { exitCode: 0, ok: true, provenanceValid: true, provenanceTier: 'REPO_NATIVE_TEST' } } },
  ], { allowedToolNames: ['host_verify'] })
  assert.equal(strSeqAssoc[0].callBound, false, 'P9-NEW-P0-05C: string seq "5" MUST set callBound=false!')
  assert.equal(strSeqAssoc[0].canonicalReceipt.positive, false)
  assert.ok(strSeqAssoc[0].canonicalReceipt.admissionReasons.includes('INVALID_EVENT_SEQ_METADATA'))

  for (const mode of ['builtin_shared_read', 'builtin_submit_report', 'neg_canonical_sbest', 'string_seq_sbest', 'deferred_parity_valid']) {
    const sid = `sess_p10_p005_${mode}`
    const fx = buildCleanSlateFixture({
      sessionId: sid,
      s0PassedSuite: false,
      s1PassedSuite: false,
      noUnresolvedFailures: true,
    })
    await fx.orch.control(sid, 'start'); await fx.orch.drive(sid)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, { result: makeRootProposal(`P10_${mode}`) })
    await fx.orch.control(sid, 'continue'); await fx.orch.drive(sid)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, { result: { verdict: 'APPROVE', reason: 'ok' } })
    await fx.orch.control(sid, 'continue'); await fx.orch.drive(sid)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, { result: { action: 'EXECUTE', reason: 'leaf' } })
    await fx.orch.control(sid, 'continue'); await fx.orch.drive(sid)
    fx.files['src/app.txt'] = 's0_impl\n'; fx.syncWorkspaceBlobs()
    const toolName = mode === 'builtin_shared_read'
      ? 'dynamic_context_shared_read'
      : mode === 'builtin_submit_report'
        ? 'submit_report'
        : 'host_verify'
    const anchoredSv = { verifiedByServer: true, kind: 'repo_anchored_probe', provenance: 'REPO_ANCHORED_PROBE', anchored: true, exitCode: 0, ok: true, provenanceValid: true }
    const resData = {
      callId: 'a1',
      name: toolName,
      content: 'ok',
      structuredVerification: anchoredSv,
      value: { exitCode: 0, ok: true, provenanceValid: true, provenanceTier: 'REPO_ANCHORED_PROBE' },
      ...(mode === 'neg_canonical_sbest' ? { canonicalReceipt: negCanonicalPayload } : {}),
    }
    const events = mode === 'deferred_parity_valid'
      ? [
          { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'a1', name: 'host_verify', arguments: '{}' } },
          { seq: 1, time: Date.now(), type: 'tool/deferred', data: { callId: 'a1', name: 'host_verify', content: 'queued' } },
          { seq: 2, time: Date.now(), type: 'tool/result', data: resData },
        ]
      : [
          { seq: mode === 'string_seq_sbest' ? '5' : 0, time: Date.now(), type: 'tool/call', data: { callId: 'a1', name: toolName, arguments: '{}' } },
          { seq: 1, time: Date.now(), type: 'tool/result', data: resData },
        ]
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: makeP10Report(`P10 ${mode}`, 's0_impl\n', 'a1', 'ok'),
      toolEvents: events,
    })
    await fx.orch.control(sid, 'continue'); await fx.orch.drive(sid)
    const nextOffer = fx.hub.offerLog.at(-1)
    if (mode === 'deferred_parity_valid') {
      assert.equal(nextOffer.role, 'result_check', 'P9-NEW-P0-05B: deferred->result MUST enter result_check directly (NO spurious result_repair / RECEIPT_BINDING_AMBIGUOUS)!')
    }
    if (nextOffer.role === 'result_check') {
      fx.hub.deliver(nextOffer.handoffId, { result: { verdict: 'ACCEPT', reason: 'ok', issues: [] } })
      await fx.orch.control(sid, 'continue'); await fx.orch.drive(sid)
    }
    assert.equal(
      fx.eng.v3CandidateStore.candidates.length,
      mode === 'deferred_parity_valid' ? 1 : 0,
      `P9-NEW-P0-05 (${mode}): unexpected S_best candidate count=${fx.eng.v3CandidateStore.candidates.length}`,
    )
  }

  // 5) P9-NEW-P1-01: Atomic hydrateState under malformed ranking data (`{ toString: 0 }`) & incomplete candidate records!
  {
    const s = new CandidateSnapshotStore()
    const validSnap = { ok: true, provenanceValid: true, id: 'snap_orig', integrityDigest: 'a'.repeat(40) }
    s.recordCandidate({ snapshot: validSnap, untaintedRepoTestsPassed: 1, verifiedUntaintedCount: 1, provenanceTier: 'REPO_NATIVE_TEST' })
    assert.equal(s.candidates.length, 1)
    const origBestId = s.bestCandidate?.id
    const baseSer = JSON.parse(JSON.stringify(s.serializeState()))
    const badRankingPayloads = [
      ['object_toString_0', {
        ...structuredClone(baseSer),
        candidates: [
          structuredClone(baseSer.candidates[0]),
          { ...structuredClone(baseSer.candidates[0]), id: 'cand_bad_rank', verifiedUntaintedCount: { toString: 0 } },
        ],
      }],
      ['minimal_only_revisions', {
        ...structuredClone(baseSer),
        candidates: [{ contractRev: 1, accRev: 1 }],
      }],
    ]
    for (const [label, payload] of badRankingPayloads) {
      let threw = false
      let ok = true
      try { ok = s.hydrateState(payload) } catch { threw = true }
      assert.equal(threw, false, `P9-NEW-P1-01 (${label}): MUST NOT throw TypeError!`)
      assert.equal(ok, false, `P9-NEW-P1-01 (${label}): MUST return false!`)
      assert.equal(s.storeCorrupted, true, `P9-NEW-P1-01 (${label}): MUST latch storeCorrupted=true!`)
      assert.equal(s.candidates.length, 1, `P9-NEW-P1-01 (${label}): MUST preserve prior candidates atomically!`)
      assert.equal(s.bestCandidate?.id, origBestId, `P9-NEW-P1-01 (${label}): MUST preserve prior bestCandidate atomically!`)
    }
  }

  // 6) P9-NEW-P1-04: findStrictRegressionRollbackTarget ranks finite churn (3) ahead of unknown churn (null) on equal checkpoints!
  {
    const s = new CandidateSnapshotStore()
    // Record unknown-churn checkpoint FIRST with identical priorWorkReturns=0 so the churn tie-breaker is genuinely exercised!
    s.recordPreReworkCheckpoint({
      taskId: 'u_churn',
      attemptId: 'a_churn',
      priorWorkReturns: 0,
      snapshot: { ok: true, provenanceValid: true, id: 'cp_unknown', integrityDigest: '2'.repeat(40) },
      existingSuitePassedCount: 1,
      unresolvedLocalFailureCount: 0,
      measurementValid: false,
      addedProductionLines: null,
    })
    s.recordPreReworkCheckpoint({
      taskId: 'u_churn',
      attemptId: 'a_churn',
      priorWorkReturns: 0,
      snapshot: { ok: true, provenanceValid: true, id: 'cp_known', integrityDigest: '1'.repeat(40) },
      existingSuitePassedCount: 1,
      unresolvedLocalFailureCount: 0,
      measurementValid: true,
      addedProductionLines: 3,
    })
    const chosen = s.findStrictRegressionRollbackTarget({
      taskId: 'u_churn',
      attemptId: 'a_churn',
      currentDigest: '3'.repeat(40),
      currentUnresolvedLocalFailureCount: 2,
      currentExistingSuitePassedCount: 0,
    })
    assert.equal(chosen?.shouldRollback, true)
    assert.equal(chosen?.target?.snapshot?.id, 'cp_known', 'P9-NEW-P1-04: finite churn (3) MUST beat unknown churn (null)!')
  }

  // 7) P9-NEW-P1-05: Contradictory exportReconciliation across ALL 3 discrepancy counters & null MUST fail closed!
  const reconCases = [
    ['null_cache', { reconciled: true, unexpectedCacheCount: null, missingFromExportCount: 0, unexpectedNonManifestCount: 0, prospectiveExportTreeDigest: 'a'.repeat(40) }, 'FAILED'],
    ['missing_1', { reconciled: true, unexpectedCacheCount: 0, missingFromExportCount: 1, unexpectedNonManifestCount: 0, prospectiveExportTreeDigest: 'a'.repeat(40) }, 'FAILED'],
    ['nonmanifest_1', { reconciled: true, unexpectedCacheCount: 0, missingFromExportCount: 0, unexpectedNonManifestCount: 1, prospectiveExportTreeDigest: 'a'.repeat(40) }, 'FAILED'],
    ['clean_zero', { reconciled: true, unexpectedCacheCount: 0, missingFromExportCount: 0, unexpectedNonManifestCount: 0, prospectiveExportTreeDigest: 'a'.repeat(40) }, 'PASS'],
  ]
  for (const [label, reconObj, expectedOutcome] of reconCases) {
    const sid = `sess_p10_p105_${label}`
    const fx = buildCleanSlateFixture({
      sessionId: sid,
      forcedSlotOrder: 'S1_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: true,
      requireExportReconciliation: true,
      getExportReconciliation: () => structuredClone(reconObj),
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'B', reason: `Recon ${label}`, issues: [] },
    })
    await fx.orch.control(sid, 'continue')
    await fx.orch.drive(sid)
    assert.equal(
      fx.eng.graph.read().supervision.outcomes.at(-1)?.result?.outcome,
      expectedOutcome,
      `P9-NEW-P1-05 (${label}): expected outcome ${expectedOutcome}`,
    )
  }

  // 8) P9-NEW-P1-06: Pillar-D strict helper MUST reject non-enumerable array-owned cause, symbol-owned array diagnostic, AND unrelated uncoded TypeError with stale matching st.reason!
  {
    const arrWithCause = ['clean']
    Object.defineProperty(arrWithCause, 'cause', { value: new Error('FLOW_SCRIPT_FAILED hidden'), enumerable: false })
    assert.equal(containsFlowScriptFailedDeep(arrWithCause), true, 'P9-NEW-P1-06: non-enumerable array-owned cause MUST be detected!')
    assert.throws(() => assertExactStructuredRejectionStrict({
      caught: Object.assign(new Error('outer'), { code: 'CLEAN_SLATE_STORE_STALE_OR_ROLLBACK', detail: arrWithCause }),
      driveOut: null,
      st: { phase: 'STOPPED', reason: 'CLEAN_SLATE_STORE_STALE_OR_ROLLBACK' },
      expectedCodes: ['CLEAN_SLATE_STORE_STALE_OR_ROLLBACK'],
      msg: 'non-enum array cause',
    }))

    const arrWithSym = ['clean']
    arrWithSym[Symbol('diag')] = 'FLOW_SCRIPT_FAILED symbol'
    assert.equal(containsFlowScriptFailedDeep(arrWithSym), true, 'P9-NEW-P1-06: symbol-owned array diagnostic MUST be detected!')
    assert.throws(() => assertExactStructuredRejectionStrict({
      caught: Object.assign(new Error('outer'), { code: 'CLEAN_SLATE_STORE_STALE_OR_ROLLBACK', detail: arrWithSym }),
      driveOut: null,
      st: { phase: 'STOPPED', reason: 'CLEAN_SLATE_STORE_STALE_OR_ROLLBACK' },
      expectedCodes: ['CLEAN_SLATE_STORE_STALE_OR_ROLLBACK'],
      msg: 'symbol array diag',
    }))

    const uncodedErr = new TypeError('Cannot read properties of null')
    assert.equal(
      extractStrictStructuredCode({ caught: uncodedErr, driveOut: null, st: { phase: 'STOPPED', reason: 'CLEAN_SLATE_STORE_STALE_OR_ROLLBACK' } }),
      null,
      'P9-NEW-P1-06: uncoded caught TypeError MUST NOT inherit stale st.reason!',
    )
    assert.throws(() => assertExactStructuredRejectionStrict({
      caught: uncodedErr,
      driveOut: null,
      st: { phase: 'STOPPED', reason: 'CLEAN_SLATE_STORE_STALE_OR_ROLLBACK' },
      expectedCodes: ['CLEAN_SLATE_STORE_STALE_OR_ROLLBACK'],
      msg: 'uncoded TypeError fallback',
    }))
  }
})

test('Astra Stage-0 Pass-11 Closures (Core): P10-NEW-P0-02 unified contradictory canonical metadata across executionFacts/dominance/persistence/S_best, P10-NEW-P0-03 positive verificationCapable registry rejecting all non-verification tools, P9-NEW-P0-05C explicit seq:null rejection, P10-NEW-P1-01 complete checkpoint ranking validation + pre-commit storeCorrupted rejection, P9-NEW-P1-04 MAX_SAFE_INTEGER finite vs unknown churn, P10-NEW-P1-04 mandatory presence of all 3 reconciliation counters, P9-NEW-P1-06 non-Error stack inspection', async () => {
  const {
    associateCanonicalToolEvents,
    resolveVerificationCapableTools,
    isCoreRuntimeNonVerificationTool,
  } = await import('../engine/runtime/revision-runtime.mjs')
  const { executionFacts } = await import('../engine/runtime/supervision-runtime.mjs')
  const coreDigest = digest
  const driveAndExpectStrict = async (fx, sid, expectedCodes, msg) => {
    let caught = null
    let driveOut = null
    try { driveOut = await fx.orch.drive(sid) } catch (err) { caught = err }
    const st = fx.orch.status(sid)
    assertExactStructuredRejectionStrict({ caught, driveOut, st, expectedCodes, msg })
    return { caught, driveOut, st }
  }
  const getBundle = fx => fx.eng.v3CandidateStore.getCleanSlateBundle(
    fx.eng.graph.read().graph.state.plan.rootId,
    fx.eng.graph.read().supervision.runs.find(r => r.role === 'executor' || r.role === 'result_work')?.attemptId
      ?? fx.eng.graph.read().supervision.runs[0]?.attemptId,
  )
  const makeP11Report = (summary, fileContent = 's0_impl\n', callId = 'a1', quote = 'ok') => ({
    outcome: 'PASS',
    summary,
    artifacts: [{ kind: 'artifact', ref: 'src/app.txt', sha256: sha256(fileContent) }],
    executionReport: {
      workHistory: [summary],
      results: [{ criterion: 'Fix src/app.txt', result: 'ok', artifactRefs: ['src/app.txt'], testIds: ['t0'] }],
      directories: [],
      tests: [{ id: 't0', criterion: 'Fix src/app.txt', status: 'PASS', expected: 'ok', observed: quote, callId, quote }],
      limitations: [],
      verification: [{ requirementId: 'req_v1', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'src/app.txt', environment: 'sb', testIds: ['t0'], limits: [], conclusion: 'ok' }],
    },
  })

  // 1) P10-NEW-P0-02: Unified contradictory canonical metadata across executionFacts (external + provider),
  //    clean-slate dominance override, persistence across hydration, and S_best admission!
  const goodProbeVal = { candidate: 'A', exitCode: 0, ok: true, provenanceValid: true, provenanceTier: 'REPO_NATIVE_TEST', syntheticReasons: [] }
  const p11ContradictoryCarriers = [
    ['cr_exitCodeConflict', { canonicalReceipt: { exitCodeConflict: true } }],
    ['cr_status_FAILED', { canonicalReceipt: { status: 'FAILED' } }],
    ['nv_verificationCapable_false', { normalizedVerification: { verificationCapable: false } }],
    ['top_explicitExitCodeSynthesized', { explicitExitCodeSynthesized: true }],
    ['value_explicitExitCodeSynthesized', { value: { ...goodProbeVal, explicitExitCodeSynthesized: true } }],
  ]

  // 1a) executionFacts on BOTH external-role-v1 AND provider-trace-v1 branches
  const runFacts = (branch, events, nativeTools = [{ name: 'host_verify', effects: ['work'], verificationCapable: true }]) => {
    const traceObj = branch === 'external'
      ? {
          proofType: 'external-role-v1',
          status: 'EXTERNAL_SUBMITTED',
          handoff: { leaseId: 'lease_p11', intentHash: 'b'.repeat(64), generation: 1, role: 'executor', submissionId: 'sub_p11' },
          assembly: { task: { id: 'u1', attemptId: 'att1' }, contextVersion: 1, contexts: [], inheritedReports: [] },
          events,
        }
      : {
          status: 'RESPONSE_RECEIVED',
          sessionId: 'sess_p11_facts',
          assembly: { task: { id: 'u1', attemptId: 'att1' }, contextVersion: 1, contexts: [], inheritedReports: [] },
          requests: [{ responseId: 'resp_p11', finish: 'stop', status: 'COMPLETE' }],
          events,
        }
    const traceText = JSON.stringify(traceObj)
    const traceSha = createHash('sha256').update(traceText).digest('hex')
    const mockRunner = {
      config: {},
      host: {
        tools: { catalog: () => ({ nativeTools }) },
        storage: {
          evidence: {
            verify: (_domain, ref) => ({ ref: ref.ref, sha256: ref.sha256 }),
            readText: () => traceText,
          },
        },
      },
      graph: { read: () => ({ graph: { state: { plan: {} } }, contexts: { version: 1 }, revision: 1 }) },
    }
    const report = {
      taskId: 'u1',
      attemptId: 'att1',
      contextVersion: 1,
      sessionId: 'sess_p11_facts',
      text: '{}',
      evidence: [{ kind: 'ledger', ref: 'trace.json', sha256: traceSha }],
    }
    return executionFacts(mockRunner, report, new AbortController().signal, mockRunner.graph.read())
  }

  for (const branch of ['external', 'provider']) {
    for (const [label, extra] of [...p11ContradictoryCarriers, ['control_clean', {}]]) {
      const resData = {
        callId: 'c_p11',
        name: 'host_verify',
        content: '1 passed',
        value: goodProbeVal,
        structuredVerification: { verifiedByServer: true, kind: 'repo_native_test', exitCode: 0, ok: true, provenanceValid: true },
        ...extra,
      }
      const evs = [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'c_p11', name: 'host_verify', arguments: JSON.stringify({ command: 'pytest' }) } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: resData },
      ]
      const facts = runFacts(branch, evs)
      const toolRow = facts.tools[0]
      if (label === 'control_clean') {
        assert.equal(toolRow.canonicalReceipt.positive, true, `P10-NEW-P0-02 (${branch}/${label}): clean control must be positive!`)
        assert.equal(toolRow.normalizedVerification.positive, true)
      } else {
        assert.equal(toolRow.canonicalReceipt.positive, false, `P10-NEW-P0-02 (${branch}/${label}): contradictory carrier MUST set canonicalReceipt.positive=false!`)
        assert.equal(toolRow.normalizedVerification.positive, false, `P10-NEW-P0-02 (${branch}/${label}): contradictory carrier MUST set normalizedVerification.positive=false!`)
        assert.notEqual(toolRow.normalizedVerification.plainTextCommandFallback, true, `P10-NEW-P0-02 (${branch}/${label}): contradictory carrier MUST NOT allow plainTextCommandFallback!`)
      }
      // Also test legacy plain-text carrier (no value/structuredVerification): clean control gets plainTextCommandFallback=true, contradictory carriers do NOT!
      const legacyEvs = [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'c_p11_leg', name: 'host_verify', arguments: JSON.stringify({ command: 'pytest' }) } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'c_p11_leg', name: 'host_verify', content: '1 passed', ...extra } },
      ]
      const legacyRow = runFacts(branch, legacyEvs).tools[0]
      if (label === 'control_clean') {
        assert.equal(legacyRow.normalizedVerification.plainTextCommandFallback, true, `P10-NEW-P0-02 (${branch}/legacy_clean): genuine legacy control MUST allow plainTextCommandFallback!`)
      } else {
        assert.notEqual(legacyRow.normalizedVerification.plainTextCommandFallback, true, `P10-NEW-P0-02 (${branch}/legacy_${label}): contradictory carrier MUST block plainTextCommandFallback!`)
      }
    }
  }

  // 1b) Clean-slate dominance override rejection (S1_FIRST & S0_FIRST) + clean control override acceptance
  for (const [label, extra] of [...p11ContradictoryCarriers, ['control_clean', {}]]) {
    const sid = `sess_p11_p002_dom_${label}`
    const fx = buildCleanSlateFixture({
      sessionId: sid,
      forcedSlotOrder: 'S1_FIRST', // A=S1 (no passing suite), B=S0 (passing suite)
      s0PassedSuite: true,
      s1PassedSuite: false,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'A', reason: `P11 dominance (${label})`, issues: [] },
      toolEvents: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'p1', name: 'swe_probe_candidate', arguments: JSON.stringify({ candidate: 'A', command: 'pytest' }) } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'p1', name: 'swe_probe_candidate', value: goodProbeVal, ...extra } },
      ],
    })
    await fx.orch.control(sid, 'continue')
    if (label === 'control_clean') {
      await fx.orch.drive(sid)
      const out = fx.eng.graph.read().supervision.outcomes.at(-1)
      assert.equal(out?.result?.outcome, 'PASS', 'P10-NEW-P0-02 dominance control_clean MUST override dominance and PASS!')
    } else {
      await driveAndExpectStrict(
        fx,
        sid,
        ['HARD_AUDIT_GATE_TOURNAMENT_DOMINANCE_CONFLICT', 'HARD_AUDIT_GATE_PROBE_PROVENANCE_FAILED'],
        `P10-NEW-P0-02 dominance rejection (${label})`,
      )
      assert.equal(fx.eng.graph.read().supervision.outcomes.length, 0, `P10-NEW-P0-02 (${label}): MUST NOT commit PASS!`)
    }
  }

  // 1c) S_best admission rejection across all 5 contradictory carriers + clean control
  for (const [label, extra] of [...p11ContradictoryCarriers, ['control_clean', {}]]) {
    const sid = `sess_p11_p002_sbest_${label}`
    const fx = buildCleanSlateFixture({
      sessionId: sid,
      s0PassedSuite: false,
      s1PassedSuite: false,
      noUnresolvedFailures: true,
    })
    await fx.orch.control(sid, 'start'); await fx.orch.drive(sid)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, { result: makeRootProposal(`P11_sbest_${label}`) })
    await fx.orch.control(sid, 'continue'); await fx.orch.drive(sid)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, { result: { verdict: 'APPROVE', reason: 'ok' } })
    await fx.orch.control(sid, 'continue'); await fx.orch.drive(sid)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, { result: { action: 'EXECUTE', reason: 'leaf' } })
    await fx.orch.control(sid, 'continue'); await fx.orch.drive(sid)
    fx.files['src/app.txt'] = 's0_impl\n'; fx.syncWorkspaceBlobs()
    const anchoredSv = { verifiedByServer: true, kind: 'repo_anchored_probe', provenance: 'REPO_ANCHORED_PROBE', anchored: true, exitCode: 0, ok: true, provenanceValid: true }
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: makeP11Report(`P11 ${label}`, 's0_impl\n', 'a1', 'ok'),
      toolEvents: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'a1', name: 'host_verify', arguments: '{}' } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'a1', name: 'host_verify', content: 'ok', structuredVerification: anchoredSv, value: { exitCode: 0, ok: true, provenanceValid: true, provenanceTier: 'REPO_ANCHORED_PROBE' }, ...extra } },
      ],
    })
    await fx.orch.control(sid, 'continue'); await fx.orch.drive(sid)
    const nextOffer = fx.hub.offerLog.at(-1)
    if (nextOffer.role === 'result_check') {
      fx.hub.deliver(nextOffer.handoffId, { result: { verdict: 'ACCEPT', reason: 'ok', issues: [] } })
      await fx.orch.control(sid, 'continue'); await fx.orch.drive(sid)
    }
    assert.equal(
      fx.eng.v3CandidateStore.candidates.length,
      label === 'control_clean' ? 1 : 0,
      `P10-NEW-P0-02 S_best (${label}): unexpected candidate count=${fx.eng.v3CandidateStore.candidates.length}`,
    )
  }

  // 2) P10-NEW-P0-03: Positive verificationCapable registry rejects ALL registered non-verification tools
  //    (dynamic_context_generate_report, dynamic_context_submit_report, dynamic_context_source_search,
  //     dynamic_context_read_report, swe_workspace_read, explicit verificationCapable:false work tool)
  //    while admitting host_verify (effects:['work']) and registered extension with verificationCapable:true!
  assert.equal(isCoreRuntimeNonVerificationTool('dynamic_context_generate_report'), true)
  assert.equal(isCoreRuntimeNonVerificationTool('dynamic_context_submit_report'), true)
  assert.equal(isCoreRuntimeNonVerificationTool('dynamic_context_source_search'), true)
  assert.equal(isCoreRuntimeNonVerificationTool('dynamic_context_read_report'), true)
  assert.equal(isCoreRuntimeNonVerificationTool('host_verify'), false)

  const extraNonVerifTools = [
    { name: 'dynamic_context_generate_report', description: 'Gen report', effects: ['work'], parameters: { type: 'object', properties: {} } },
    { name: 'dynamic_context_submit_report', description: 'Submit report', effects: ['work'], parameters: { type: 'object', properties: {} } },
    { name: 'dynamic_context_source_search', description: 'Source search', effects: ['read'], parameters: { type: 'object', properties: {} } },
    { name: 'dynamic_context_read_report', description: 'Read report', effects: ['read'], parameters: { type: 'object', properties: {} } },
    { name: 'non_verif_work_tool', description: 'Explicit false work', effects: ['work'], verificationCapable: false, parameters: { type: 'object', properties: {} } },
  ]
  const capCases = [
    ['dynamic_context_generate_report', 0],
    ['dynamic_context_submit_report', 0],
    ['dynamic_context_source_search', 0],
    ['dynamic_context_read_report', 0],
    ['swe_workspace_read', 0],
    ['non_verif_work_tool', 0],
    ['ext_read_only_tool', 0],
    ['ext_verified_probe_tool', 1],
    ['host_verify', 1],
  ]
  for (const [toolName, expectedCount] of capCases) {
    const sid = `sess_p11_p003_${toolName}`
    const fx = buildCleanSlateFixture({
      sessionId: sid,
      s0PassedSuite: false,
      s1PassedSuite: false,
      noUnresolvedFailures: true,
      extraNativeTools: extraNonVerifTools,
      extraAllowedTools: toolName.startsWith('ext_') ? [] : [toolName],
    })
    fx.eng.roleTools.registerTool({
      pluginId: 'p11-test',
      registrationId: 'p11-ext-read',
      toolId: 'ext_read_only_tool',
      roles: ['executor', 'result_work', 'result_check'],
      effect: 'read',
      workspaceRoot: '/workspace',
      schema: { type: 'function', function: { name: 'ext_read_only_tool', description: 'Read only ext', parameters: { type: 'object', properties: {} } } },
      authorize: async () => true,
      execute: async () => ({ ok: true }),
    })
    fx.eng.roleTools.registerTool({
      pluginId: 'p11-test',
      registrationId: 'p11-ext-probe',
      toolId: 'ext_verified_probe_tool',
      roles: ['executor', 'result_work', 'result_check'],
      effect: 'read',
      verificationCapable: true,
      workspaceRoot: '/workspace',
      schema: { type: 'function', function: { name: 'ext_verified_probe_tool', description: 'Verified probe ext', parameters: { type: 'object', properties: {} } } },
      authorize: async () => true,
      execute: async () => ({ ok: true }),
    })
    const capSet = resolveVerificationCapableTools(fx.eng, 'executor', null)
    assert.equal(capSet.includes(toolName), expectedCount === 1, `P10-NEW-P0-03 resolveVerificationCapableTools(${toolName}) mismatch!`)

    await fx.orch.control(sid, 'start'); await fx.orch.drive(sid)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, { result: makeRootProposal(`P11_cap_${toolName}`) })
    await fx.orch.control(sid, 'continue'); await fx.orch.drive(sid)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, { result: { verdict: 'APPROVE', reason: 'ok' } })
    await fx.orch.control(sid, 'continue'); await fx.orch.drive(sid)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, { result: { action: 'EXECUTE', reason: 'leaf' } })
    await fx.orch.control(sid, 'continue'); await fx.orch.drive(sid)
    fx.files['src/app.txt'] = 's0_impl\n'; fx.syncWorkspaceBlobs()
    const anchoredSv = { verifiedByServer: true, kind: 'repo_anchored_probe', provenance: 'REPO_ANCHORED_PROBE', anchored: true, exitCode: 0, ok: true, provenanceValid: true }
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: makeP11Report(`P11 cap ${toolName}`, 's0_impl\n', 'a1', 'ok'),
      toolEvents: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'a1', name: toolName, arguments: '{}' } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'a1', name: toolName, content: 'ok', structuredVerification: anchoredSv, value: { exitCode: 0, ok: true, provenanceValid: true, provenanceTier: 'REPO_ANCHORED_PROBE' } } },
      ],
    })
    await fx.orch.control(sid, 'continue'); await fx.orch.drive(sid)
    const nextOffer = fx.hub.offerLog.at(-1)
    if (nextOffer.role === 'result_check') {
      fx.hub.deliver(nextOffer.handoffId, { result: { verdict: 'ACCEPT', reason: 'ok', issues: [] } })
      await fx.orch.control(sid, 'continue'); await fx.orch.drive(sid)
    }
    assert.equal(
      fx.eng.v3CandidateStore.candidates.length,
      expectedCount,
      `P10-NEW-P0-03 (${toolName}): expected S_best count ${expectedCount}, got ${fx.eng.v3CandidateStore.candidates.length} (nextOffer=${nextOffer?.role}, status=${JSON.stringify(fx.orch.status(sid))})`,
    )
  }

  // 3) P9-NEW-P0-05C polish: explicit seq: null MUST be rejected (INVALID_EVENT_SEQ_METADATA), while omitted seq remains allowed!
  {
    const nullSeqAssoc = associateCanonicalToolEvents([
      { seq: null, time: Date.now(), type: 'tool/call', data: { callId: 'n1', name: 'host_verify', arguments: '{}' } },
      { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'n1', name: 'host_verify', content: 'ok', value: { exitCode: 0, ok: true, provenanceValid: true, provenanceTier: 'REPO_NATIVE_TEST' } } },
    ], { allowedToolNames: ['host_verify'], verificationCapableToolNames: ['host_verify'] })
    assert.equal(nullSeqAssoc[0].callBound, false, 'P9-NEW-P0-05C: explicit seq:null MUST set callBound=false!')
    assert.equal(nullSeqAssoc[0].canonicalReceipt.positive, false)
    assert.ok(nullSeqAssoc[0].canonicalReceipt.admissionReasons.includes('INVALID_EVENT_SEQ_METADATA'))

    const omittedSeqAssoc = associateCanonicalToolEvents([
      { time: Date.now(), type: 'tool/call', data: { callId: 'n2', name: 'host_verify', arguments: '{}' } },
      { time: Date.now(), type: 'tool/result', data: { callId: 'n2', name: 'host_verify', content: 'ok', value: { exitCode: 0, ok: true, provenanceValid: true, provenanceTier: 'REPO_NATIVE_TEST' } } },
    ], { allowedToolNames: ['host_verify'], verificationCapableToolNames: ['host_verify'] })
    assert.equal(omittedSeqAssoc[0].callBound, true, 'P9-NEW-P0-05C: omitted seq (undefined) MUST remain valid!')
    assert.equal(omittedSeqAssoc[0].canonicalReceipt.positive, true)
  }

  // 4) P10-NEW-P1-01 + P9-NEW-P1-04 polish:
  //    - Malformed checkpoint fields (uniqueExistingSuiteCount, failedRepoNativeProbeCount, failedAnchoredProbeCount = { toString: 0 }, measurementValid = 'yes')
  //      rejected atomically BEFORE state mutation (preserving all prior state, never throwing TypeError in comparator).
  //    - Serialized { storeCorrupted: true, preReworkCheckpoints: [], accRev: 8 } rejected BEFORE committing (prior checkpoints & accRev preserved!).
  //    - Finite addedProductionLines: Number.MAX_SAFE_INTEGER strictly beats unknown (measurementValid: false, addedProductionLines: null).
  {
    const s = new CandidateSnapshotStore()
    const snap1 = { ok: true, provenanceValid: true, id: 'snap_cp1', integrityDigest: '1'.repeat(40) }
    const snap2 = { ok: true, provenanceValid: true, id: 'snap_cp2', integrityDigest: '2'.repeat(40) }
    s.recordPreReworkCheckpoint({
      taskId: 'u1',
      attemptId: 'att1',
      priorWorkReturns: 0,
      contractRev: 1,
      accRev: 1,
      snapshot: snap1,
      existingSuitePassedCount: 1,
      uniqueExistingSuiteCount: 1,
      unresolvedLocalFailureCount: 0,
      failedRepoNativeProbeCount: 0,
      failedAnchoredProbeCount: 0,
      measurementValid: true,
      addedProductionLines: 5,
    })
    s.recordPreReworkCheckpoint({
      taskId: 'u1',
      attemptId: 'att1',
      priorWorkReturns: 1,
      contractRev: 1,
      accRev: 1,
      snapshot: snap2,
      existingSuitePassedCount: 2,
      uniqueExistingSuiteCount: 2,
      unresolvedLocalFailureCount: 0,
      failedRepoNativeProbeCount: 0,
      failedAnchoredProbeCount: 0,
      measurementValid: true,
      addedProductionLines: 3,
    })
    assert.equal(s.preReworkCheckpoints.length, 2)
    const cleanSer = JSON.parse(JSON.stringify(s.serializeState()))
    assert.equal(cleanSer.accRev, 1)

    for (const badField of ['uniqueExistingSuiteCount', 'failedRepoNativeProbeCount', 'failedAnchoredProbeCount']) {
      const badSer = structuredClone(cleanSer)
      badSer.preReworkCheckpoints[0][badField] = { toString: 0 }
      let threw = false
      let ok = true
      try { ok = s.hydrateState(badSer) } catch { threw = true }
      assert.equal(threw, false, `P10-NEW-P1-01 (${badField}): MUST NOT throw!`)
      assert.equal(ok, false, `P10-NEW-P1-01 (${badField}): MUST reject malformed checkpoint field!`)
      assert.equal(s.storeCorrupted, true)
      assert.equal(s.preReworkCheckpoints.length, 2, `P10-NEW-P1-01 (${badField}): prior checkpoints MUST be preserved!`)
      assert.equal(s.accRev, 1, `P10-NEW-P1-01 (${badField}): prior accRev MUST be preserved!`)
      // Reset corruption flag cleanly and verify comparator never throws TypeError on live store
      assert.equal(s.hydrateState(structuredClone(cleanSer)), true)
      const rb = s.findStrictRegressionRollbackTarget({
        taskId: 'u1',
        attemptId: 'att1',
        currentDigest: '9'.repeat(40),
        currentUnresolvedLocalFailureCount: 2,
        currentExistingSuitePassedCount: 0,
      })
      assert.equal(rb.shouldRollback, true)
    }

    // Serialized storeCorrupted: true with empty checkpoints & accRev: 8 MUST NOT clobber prior state!
    const corruptedDoc = { ...structuredClone(cleanSer), storeCorrupted: true, preReworkCheckpoints: [], accRev: 8 }
    assert.equal(s.hydrateState(corruptedDoc), false, 'P10-NEW-P1-01: serialized storeCorrupted:true MUST return false!')
    assert.equal(s.storeCorrupted, true)
    assert.equal(s.preReworkCheckpoints.length, 2, 'P10-NEW-P1-01: storeCorrupted:true MUST NOT clobber prior checkpoints to 0!')
    assert.equal(s.accRev, 1, 'P10-NEW-P1-01: storeCorrupted:true MUST NOT clobber prior accRev to 8!')

    // P9-NEW-P1-04 polish: finite addedProductionLines = Number.MAX_SAFE_INTEGER strictly beats unknown inserted first!
    const sTie = new CandidateSnapshotStore()
    sTie.recordPreReworkCheckpoint({
      taskId: 'u1',
      attemptId: 'att_tie',
      priorWorkReturns: 0,
      contractRev: 1,
      accRev: 1,
      snapshot: { ok: true, provenanceValid: true, id: 'cp_unknown_first', integrityDigest: 'u'.repeat(40) },
      existingSuitePassedCount: 1,
      uniqueExistingSuiteCount: 1,
      unresolvedLocalFailureCount: 0,
      measurementValid: false,
      addedProductionLines: null,
    })
    sTie.recordPreReworkCheckpoint({
      taskId: 'u1',
      attemptId: 'att_tie',
      priorWorkReturns: 0,
      contractRev: 1,
      accRev: 1,
      snapshot: { ok: true, provenanceValid: true, id: 'cp_max_safe_int', integrityDigest: 'm'.repeat(40) },
      existingSuitePassedCount: 1,
      uniqueExistingSuiteCount: 1,
      unresolvedLocalFailureCount: 0,
      measurementValid: true,
      addedProductionLines: Number.MAX_SAFE_INTEGER,
    })
    const chosen = sTie.findStrictRegressionRollbackTarget({
      taskId: 'u1',
      attemptId: 'att_tie',
      currentDigest: 'z'.repeat(40),
      currentUnresolvedLocalFailureCount: 2,
      currentExistingSuitePassedCount: 0,
    })
    assert.equal(chosen.shouldRollback, true)
    assert.equal(chosen.target?.snapshot?.id, 'cp_max_safe_int', 'P9-NEW-P1-04: finite MAX_SAFE_INTEGER churn MUST strictly beat unknown churn!')
  }

  // 5) P10-NEW-P1-04: Missing reconciliation counters MUST fail closed under requireExportReconciliation: true!
  const missingReconCases = [
    ['all_three_absent', () => ({ reconciled: true, prospectiveExportTreeDigest: 'a'.repeat(40) }), 'FAILED'],
    ['missing_cache_counter', () => ({ reconciled: true, missingFromExportCount: 0, unexpectedNonManifestCount: 0, prospectiveExportTreeDigest: 'a'.repeat(40) }), 'FAILED'],
    ['missing_export_counter', () => ({ reconciled: true, unexpectedCacheCount: 0, unexpectedNonManifestCount: 0, prospectiveExportTreeDigest: 'a'.repeat(40) }), 'FAILED'],
    ['missing_nonmanifest_counter', () => ({ reconciled: true, unexpectedCacheCount: 0, missingFromExportCount: 0, prospectiveExportTreeDigest: 'a'.repeat(40) }), 'FAILED'],
    ['reviewed_present_live_absent', (delivered) => delivered
      ? { reconciled: true, prospectiveExportTreeDigest: 'a'.repeat(40) }
      : { reconciled: true, unexpectedCacheCount: 0, missingFromExportCount: 0, unexpectedNonManifestCount: 0, prospectiveExportTreeDigest: 'a'.repeat(40) }, 'FAILED'],
    ['control_all_three_zero', () => ({ reconciled: true, unexpectedCacheCount: 0, missingFromExportCount: 0, unexpectedNonManifestCount: 0, prospectiveExportTreeDigest: 'a'.repeat(40) }), 'PASS'],
  ]
  for (const [label, reconFn, expectedOutcome] of missingReconCases) {
    const sid = `sess_p11_p104_${label}`
    let acceptDelivered = false
    const fx = buildCleanSlateFixture({
      sessionId: sid,
      forcedSlotOrder: 'S1_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: true,
      requireExportReconciliation: true,
      getExportReconciliation: () => structuredClone(reconFn(acceptDelivered)),
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    acceptDelivered = true
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'B', reason: `P11 recon ${label}`, issues: [] },
    })
    await fx.orch.control(sid, 'continue')
    await fx.orch.drive(sid)
    assert.equal(
      fx.eng.graph.read().supervision.outcomes.at(-1)?.result?.outcome,
      expectedOutcome,
      `P10-NEW-P1-04 (${label}): expected outcome ${expectedOutcome}`,
    )
  }

  // 6) P9-NEW-P1-06 polish: non-Error own property named 'stack' containing FLOW_SCRIPT_FAILED is caught,
  //    while an Error instance's stack trace does not false-positive when message/other fields are clean.
  {
    const arrWithStackProp = ['clean']
    arrWithStackProp.stack = 'FLOW_SCRIPT_FAILED in array prop'
    assert.equal(containsFlowScriptFailedDeep(arrWithStackProp), true, 'P9-NEW-P1-06: array own property named stack MUST be inspected!')
    assert.equal(containsFlowScriptFailedDeep({ stack: 'FLOW_SCRIPT_FAILED in plain obj' }), true, 'P9-NEW-P1-06: plain object property named stack MUST be inspected!')
    const cleanErr = new Error('CLEAN_SLATE_STORE_STALE_OR_ROLLBACK')
    cleanErr.stack = 'Error: CLEAN_SLATE_STORE_STALE_OR_ROLLBACK\n    at FLOW_SCRIPT_FAILED_helper.mjs:1:1'
    assert.equal(containsFlowScriptFailedDeep(cleanErr), false, 'P9-NEW-P1-06: Error.prototype stack trace MUST still be skipped on Error instances!')
  }
})

test('Astra Stage-0 Pass-12 Closures (Core): P11-NEW-P0-02 callBound:false + explicitCapabilityDenied + nested canonical/normalized metadata across executionFacts/dominance/S_best, Pass-11 §5.1 missing-registry fail-closed, P11-NEW-P1-01 safe-integer & command-inventory consistent checkpoint hydration, P11-NEW-P1-03 mandatory 3 counters on non-Git reconciliation', async () => {
  const { executionFacts } = await import('../engine/runtime/supervision-runtime.mjs')
  const driveAndExpectStrict = async (fx, sid, expectedCodes, msg) => {
    let caught = null
    let driveOut = null
    try { driveOut = await fx.orch.drive(sid) } catch (err) { caught = err }
    const st = fx.orch.status(sid)
    assertExactStructuredRejectionStrict({ caught, driveOut, st, expectedCodes, msg })
    return { caught, driveOut, st }
  }
  const makeP12Report = (summary, fileContent = 's0_impl\n', callId = 'a1', quote = 'ok') => ({
    outcome: 'PASS',
    summary,
    artifacts: [{ kind: 'artifact', ref: 'src/app.txt', sha256: sha256(fileContent) }],
    executionReport: {
      workHistory: [summary],
      results: [{ criterion: 'Fix src/app.txt', result: 'ok', artifactRefs: ['src/app.txt'], testIds: ['t0'] }],
      directories: [],
      tests: [{ id: 't0', criterion: 'Fix src/app.txt', status: 'PASS', expected: 'ok', observed: quote, callId, quote }],
      limitations: [],
      verification: [{ requirementId: 'req_v1', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'src/app.txt', environment: 'sb', testIds: ['t0'], limits: [], conclusion: 'ok' }],
    },
  })
  const goodProbeVal = { candidate: 'A', exitCode: 0, ok: true, provenanceValid: true, provenanceTier: 'REPO_NATIVE_TEST', syntheticReasons: [] }
  const p12ContradictoryCarriers = [
    ['callBound_false', { callBound: false }],
    ['explicitCapabilityDenied_true', { explicitCapabilityDenied: true }],
    ['nested_cr_nv_FAILED', { canonicalReceipt: { normalizedVerification: { status: 'FAILED' } } }],
    ['nested_nv_cr_exit1', { normalizedVerification: { canonicalReceipt: { exitCode: 1 } } }],
    ['nested_val_callBound_false', { value: { ...goodProbeVal, callBound: false } }],
  ]

  const runFacts = (branch, events, { withRegistry = true } = {}) => {
    const traceObj = branch === 'external'
      ? {
          proofType: 'external-role-v1',
          status: 'EXTERNAL_SUBMITTED',
          handoff: { leaseId: 'lease_p12', intentHash: 'd'.repeat(64), generation: 1, role: 'executor', submissionId: 'sub_p12' },
          assembly: { task: { id: 'u1', attemptId: 'att1' }, contextVersion: 1, contexts: [], inheritedReports: [] },
          events,
        }
      : {
          status: 'RESPONSE_RECEIVED',
          sessionId: 'sess_p12_facts',
          assembly: { task: { id: 'u1', attemptId: 'att1' }, contextVersion: 1, contexts: [], inheritedReports: [] },
          requests: [{ responseId: 'resp_p12', finish: 'stop', status: 'COMPLETE' }],
          events,
        }
    const traceText = JSON.stringify(traceObj)
    const traceSha = createHash('sha256').update(traceText).digest('hex')
    const mockRunner = {
      config: {},
      host: {
        ...(withRegistry ? { tools: { catalog: () => ({ nativeTools: [{ name: 'host_verify', effects: ['work'], verificationCapable: true }] }) } } : {}),
        storage: {
          evidence: {
            verify: (_domain, ref) => ({ ref: ref.ref, sha256: ref.sha256 }),
            readText: () => traceText,
          },
        },
      },
      graph: { read: () => ({ graph: { state: { plan: {} } }, contexts: { version: 1 }, revision: 1 }) },
    }
    const report = {
      taskId: 'u1',
      attemptId: 'att1',
      contextVersion: 1,
      sessionId: 'sess_p12_facts',
      text: '{}',
      evidence: [{ kind: 'ledger', ref: 'trace.json', sha256: traceSha }],
    }
    return executionFacts(mockRunner, report, new AbortController().signal, mockRunner.graph.read())
  }

  // 1a) P11-NEW-P0-02: executionFacts (external + provider, object + string args, structured + legacy)
  for (const branch of ['external', 'provider']) {
    for (const argMode of ['object', 'string']) {
      for (const [label, extra] of [...p12ContradictoryCarriers, ['control_clean', {}]]) {
        const argsVal = argMode === 'object' ? { command: 'pytest' } : JSON.stringify({ command: 'pytest' })
        const structEvs = [
          { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'c1', name: 'host_verify', arguments: argsVal } },
          { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'c1', name: 'host_verify', content: '1 passed', value: goodProbeVal, structuredVerification: { verifiedByServer: true, kind: 'repo_native_test', exitCode: 0, ok: true, provenanceValid: true }, ...extra } },
        ]
        const sRow = runFacts(branch, structEvs).tools[0]
        const legEvs = [
          { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'c2', name: 'host_verify', arguments: argsVal } },
          { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'c2', name: 'host_verify', content: '1 passed', ...extra } },
        ]
        const lRow = runFacts(branch, legEvs).tools[0]
        if (label === 'control_clean') {
          assert.equal(sRow.canonicalReceipt.positive, true, `P11-NEW-P0-02 (${branch}/${argMode}/struct_clean) must be positive`)
          assert.equal(lRow.normalizedVerification.plainTextCommandFallback, true, `P11-NEW-P0-02 (${branch}/${argMode}/legacy_clean) must allow legacy fallback`)
        } else {
          assert.equal(sRow.canonicalReceipt.positive, false, `P11-NEW-P0-02 (${branch}/${argMode}/struct_${label}) MUST be rejected!`)
          assert.equal(sRow.normalizedVerification.positive, false)
          assert.notEqual(sRow.normalizedVerification.plainTextCommandFallback, true)
          assert.equal(lRow.canonicalReceipt.positive, false, `P11-NEW-P0-02 (${branch}/${argMode}/legacy_${label}) MUST be rejected!`)
          assert.notEqual(lRow.normalizedVerification.plainTextCommandFallback, true, `P11-NEW-P0-02 (${branch}/${argMode}/legacy_${label}) MUST block plainTextCommandFallback!`)
          if (label === 'callBound_false' || label === 'nested_val_callBound_false') {
            assert.equal(sRow.callBound, false)
            assert.equal(lRow.callBound, false)
          }
        }
      }
    }
  }

  // 1b) Pass-11 §5.1: missing tool registry (neither host.tools.catalog nor roleTools) MUST fail closed!
  for (const branch of ['external', 'provider']) {
    const noRegEvs = [
      { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'nr1', name: 'swe_workspace_read', arguments: JSON.stringify({ command: 'pytest' }) } },
      { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'nr1', name: 'swe_workspace_read', content: '1 passed', value: goodProbeVal, structuredVerification: { verifiedByServer: true, kind: 'repo_native_test', exitCode: 0, ok: true, provenanceValid: true } } },
    ]
    const nrRow = runFacts(branch, noRegEvs, { withRegistry: false }).tools[0]
    assert.equal(nrRow.canonicalReceipt.registeredTool, false, `Pass-11 §5.1 (${branch}): missing registry MUST set registeredTool=false!`)
    assert.equal(nrRow.canonicalReceipt.verificationCapable, false, `Pass-11 §5.1 (${branch}): missing registry MUST set verificationCapable=false!`)
    assert.equal(nrRow.canonicalReceipt.positive, false)
    assert.notEqual(nrRow.normalizedVerification.plainTextCommandFallback, true)
  }

  // 1c) P11-NEW-P0-02: Clean-slate dominance override rejection + clean control
  for (const [label, extra] of [...p12ContradictoryCarriers, ['control_clean', {}]]) {
    const sid = `sess_p12_p002_dom_${label}`
    const fx = buildCleanSlateFixture({
      sessionId: sid,
      forcedSlotOrder: 'S1_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: false,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'A', reason: `P12 dom ${label}`, issues: [] },
      toolEvents: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'p1', name: 'swe_probe_candidate', arguments: JSON.stringify({ candidate: 'A', command: 'pytest' }) } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'p1', name: 'swe_probe_candidate', value: goodProbeVal, ...extra } },
      ],
    })
    await fx.orch.control(sid, 'continue')
    if (label === 'control_clean') {
      await fx.orch.drive(sid)
      assert.equal(fx.eng.graph.read().supervision.outcomes.at(-1)?.result?.outcome, 'PASS')
    } else {
      await driveAndExpectStrict(
        fx,
        sid,
        ['HARD_AUDIT_GATE_TOURNAMENT_DOMINANCE_CONFLICT', 'HARD_AUDIT_GATE_PROBE_PROVENANCE_FAILED'],
        `P11-NEW-P0-02 dominance (${label})`,
      )
      assert.equal(fx.eng.graph.read().supervision.outcomes.length, 0)
    }
  }

  // 1d) P11-NEW-P0-02: S_best admission rejection across all 5 carriers + clean control
  for (const [label, extra] of [...p12ContradictoryCarriers, ['control_clean', {}]]) {
    const sid = `sess_p12_p002_sbest_${label}`
    const fx = buildCleanSlateFixture({
      sessionId: sid,
      s0PassedSuite: false,
      s1PassedSuite: false,
      noUnresolvedFailures: true,
    })
    await fx.orch.control(sid, 'start'); await fx.orch.drive(sid)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, { result: makeRootProposal(`P12_sbest_${label}`) })
    await fx.orch.control(sid, 'continue'); await fx.orch.drive(sid)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, { result: { verdict: 'APPROVE', reason: 'ok' } })
    await fx.orch.control(sid, 'continue'); await fx.orch.drive(sid)
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, { result: { action: 'EXECUTE', reason: 'leaf' } })
    await fx.orch.control(sid, 'continue'); await fx.orch.drive(sid)
    fx.files['src/app.txt'] = 's0_impl\n'; fx.syncWorkspaceBlobs()
    const anchoredSv = { verifiedByServer: true, kind: 'repo_anchored_probe', provenance: 'REPO_ANCHORED_PROBE', anchored: true, exitCode: 0, ok: true, provenanceValid: true }
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: makeP12Report(`P12 ${label}`, 's0_impl\n', 'a1', 'ok'),
      toolEvents: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'a1', name: 'host_verify', arguments: '{}' } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'a1', name: 'host_verify', content: 'ok', structuredVerification: anchoredSv, value: { exitCode: 0, ok: true, provenanceValid: true, provenanceTier: 'REPO_ANCHORED_PROBE' }, ...extra } },
      ],
    })
    await fx.orch.control(sid, 'continue'); await fx.orch.drive(sid)
    const nextOffer = fx.hub.offerLog.at(-1)
    if (nextOffer.role === 'result_check') {
      fx.hub.deliver(nextOffer.handoffId, { result: { verdict: 'ACCEPT', reason: 'ok', issues: [] } })
      await fx.orch.control(sid, 'continue'); await fx.orch.drive(sid)
    }
    assert.equal(
      fx.eng.v3CandidateStore.candidates.length,
      label === 'control_clean' ? 1 : 0,
      `P11-NEW-P0-02 S_best (${label}): expected ${label === 'control_clean' ? 1 : 0}, got ${fx.eng.v3CandidateStore.candidates.length}`,
    )
  }

  // 2) P11-NEW-P1-01: Fractional (1.5), non-safe huge (1e30), and command-inventory-inconsistent counts rejected atomically!
  {
    const s = new CandidateSnapshotStore()
    s.recordPreReworkCheckpoint({
      taskId: 'u1',
      attemptId: 'att1',
      priorWorkReturns: 0,
      contractRev: 1,
      accRev: 1,
      snapshot: { ok: true, provenanceValid: true, id: 'snap_cp1', integrityDigest: '1'.repeat(40) },
      existingSuitePassedCount: 1,
      existingSuitePassedCommands: ['pytest tests/a.py'],
      unresolvedLocalFailureCount: 0,
      measurementValid: true,
      addedProductionLines: 4,
    })
    s.recordPreReworkCheckpoint({
      taskId: 'u1',
      attemptId: 'att1',
      priorWorkReturns: 1,
      contractRev: 1,
      accRev: 1,
      snapshot: { ok: true, provenanceValid: true, id: 'snap_cp2', integrityDigest: '2'.repeat(40) },
      existingSuitePassedCount: 1,
      existingSuitePassedCommands: ['pytest tests/a.py'],
      unresolvedLocalFailureCount: 0,
      measurementValid: true,
      addedProductionLines: 4,
    })
    const cleanSer = JSON.parse(JSON.stringify(s.serializeState()))
    const badCountMutations = [
      ['fractional_unique', d => { d.preReworkCheckpoints[1].uniqueExistingSuiteCount = 1.5 }],
      ['huge_unsafe_unique', d => { d.preReworkCheckpoints[1].uniqueExistingSuiteCount = 1e30 }],
      ['inconsistent_cmd_inventory', d => { d.preReworkCheckpoints[1].uniqueExistingSuiteCount = 2 }],
      ['empty_cmds_inflated_unique', d => { d.preReworkCheckpoints[1].existingSuitePassedCommands = []; d.preReworkCheckpoints[1].uniqueExistingSuiteCount = 2 }],
      ['fractional_churn', d => { d.preReworkCheckpoints[1].addedProductionLines = 2.5 }],
    ]
    for (const [label, mutate] of badCountMutations) {
      const badSer = structuredClone(cleanSer)
      mutate(badSer)
      assert.equal(s.hydrateState(badSer), false, `P11-NEW-P1-01 (${label}): MUST reject malformed count during hydrateState!`)
      assert.equal(s.storeCorrupted, true)
      assert.equal(s.preReworkCheckpoints[1].uniqueExistingSuiteCount, 1, `P11-NEW-P1-01 (${label}): prior state MUST be preserved!`)
      assert.equal(s.hydrateState(structuredClone(cleanSer)), true)
      const rb = s.findStrictRegressionRollbackTarget({
        taskId: 'u1',
        attemptId: 'att1',
        currentDigest: '9'.repeat(40),
        currentUnresolvedLocalFailureCount: 1,
        currentExistingSuitePassedCount: 0,
      })
      assert.equal(rb.target?.snapshot?.id, 'snap_cp1', `P11-NEW-P1-01 (${label}): rollback target must remain snap_cp1!`)
    }
  }

  // 3) P11-NEW-P1-03: nonGit:true reconciliation MUST also enforce mandatory presence of ALL 3 zero discrepancy counters!
  for (const [label, reconObj, expectedOutcome] of [
    ['nonGit_missing_all_counters', { reconciled: true, nonGit: true }, 'FAILED'],
    ['nonGit_missing_one_counter', { reconciled: true, nonGit: true, unexpectedCacheCount: 0, missingFromExportCount: 0 }, 'FAILED'],
    ['nonGit_clean_all_three_zero', { reconciled: true, nonGit: true, unexpectedCacheCount: 0, missingFromExportCount: 0, unexpectedNonManifestCount: 0 }, 'PASS'],
  ]) {
    const sid = `sess_p12_p103_${label}`
    const fx = buildCleanSlateFixture({
      sessionId: sid,
      forcedSlotOrder: 'S1_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: true,
      requireExportReconciliation: true,
      getExportReconciliation: () => structuredClone(reconObj),
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    fx.hub.deliver(fx.hub.offerLog.at(-1).handoffId, {
      result: { verdict: 'ACCEPT', selectedCandidate: 'B', reason: `P12 ${label}`, issues: [] },
    })
    await fx.orch.control(sid, 'continue')
    await fx.orch.drive(sid)
    assert.equal(
      fx.eng.graph.read().supervision.outcomes.at(-1)?.result?.outcome,
      expectedOutcome,
      `P11-NEW-P1-03 (${label}): expected outcome ${expectedOutcome}`,
    )
  }
})

test('Astra Stage-0 Pass-13 Closures (Core): P12-NEW-P0-04 top-level JSON-string metadata & explicitCallBoundFalse across external/provider traces + dominance + S_best, and P12-NEW-P1-01 omitted uniqueExistingSuiteCount & raw=0 manifest consistency', async () => {
  const { executionFacts } = await import('../engine/runtime/supervision-runtime.mjs')
  const { normalizeExecutedTool } = await import('../engine/runtime/revision-runtime.mjs')
  const { createHash } = await import('node:crypto')

  const goodProbeVal = { candidate: 'A', exitCode: 0, ok: true, provenanceValid: true, provenanceTier: 'REPO_NATIVE_TEST', syntheticReasons: [] }
  const runFacts = (branch, events) => {
    const traceObj = branch === 'external'
      ? {
          proofType: 'external-role-v1',
          status: 'EXTERNAL_SUBMITTED',
          handoff: { leaseId: 'lease_p13', intentHash: 'd'.repeat(64), generation: 1, role: 'executor', submissionId: 'sub_p13' },
          assembly: { task: { id: 'u1', attemptId: 'att1' }, contextVersion: 1, contexts: [], inheritedReports: [] },
          events,
        }
      : {
          status: 'RESPONSE_RECEIVED',
          sessionId: 'sess_p13_facts',
          assembly: { task: { id: 'u1', attemptId: 'att1' }, contextVersion: 1, contexts: [], inheritedReports: [] },
          requests: [{ responseId: 'resp_p13', finish: 'stop', status: 'COMPLETE' }],
          events,
        }
    const traceText = JSON.stringify(traceObj)
    const traceSha = createHash('sha256').update(traceText).digest('hex')
    const mockRunner = {
      config: {},
      host: {
        tools: { catalog: () => ({ nativeTools: [{ name: 'host_verify', effects: ['work'], verificationCapable: true }] }) },
        storage: {
          evidence: {
            verify: (_domain, ref) => ({ ref: ref.ref, sha256: ref.sha256 }),
            readText: () => traceText,
          },
        },
      },
      graph: { read: () => ({ graph: { state: { plan: {} } }, contexts: { version: 1 }, revision: 1 }) },
    }
    const report = {
      taskId: 'u1',
      attemptId: 'att1',
      contextVersion: 1,
      sessionId: 'sess_p13_facts',
      text: '{}',
      evidence: [{ kind: 'ledger', ref: 'trace.json', sha256: traceSha }],
    }
    return executionFacts(mockRunner, report, new AbortController().signal, mockRunner.graph.read())
  }

  // 1) P12-NEW-P0-04: top-level JSON-string canonicalReceipt / normalizedVerification, unparseable string/primitive
  //    metadata carriers, AND explicitCallBoundFalse:true MUST fail closed across BOTH external-role-v1 &
  //    provider-trace-v1, BOTH object & JSON-string args, idempotent re-normalization, dominance gate, AND S_best!
  const p13BadExtras = [
    ['top_str_cr_callBound_false', { canonicalReceipt: '{"callBound":false,"exitCode":1}' }],
    ['top_str_nv_cap_denied', { normalizedVerification: '{"explicitCapabilityDenied":true}' }],
    ['top_str_cr_nested_status_fail', { canonicalReceipt: '{"normalizedVerification":{"status":"FAILED"}}' }],
    ['top_str_cr_malformed_json', { canonicalReceipt: 'NOT_VALID_JSON' }],
    ['top_prim_nv_number', { normalizedVerification: 42 }],
    ['explicit_callBoundFalse_true', { explicitCallBoundFalse: true }],
  ]

  for (const branch of ['external', 'provider']) {
    for (const argStyle of ['object', 'string']) {
      for (const [label, extra] of p13BadExtras) {
        const argsVal = argStyle === 'string'
          ? JSON.stringify({ command: 'pytest tests/test_core.py' })
          : { command: 'pytest tests/test_core.py' }
        const structRow = runFacts(branch, [
          { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: `cs_${label}`, name: 'host_verify', arguments: argsVal } },
          {
            seq: 1,
            time: Date.now(),
            type: 'tool/result',
            data: {
              callId: `cs_${label}`,
              name: 'host_verify',
              content: '1 passed',
              value: goodProbeVal,
              structuredVerification: { verifiedByServer: true, kind: 'repo_native_test', exitCode: 0, ok: true, provenanceValid: true },
              ...extra,
            },
          },
        ]).tools[0]
        const legRow = runFacts(branch, [
          { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: `cl_${label}`, name: 'host_verify', arguments: argsVal } },
          {
            seq: 1,
            time: Date.now(),
            type: 'tool/result',
            data: { callId: `cl_${label}`, name: 'host_verify', content: '1 passed', ...extra },
          },
        ]).tools[0]
        for (const [kind, row] of [['struct', structRow], ['legacy', legRow]]) {
          assert.equal(row.canonicalReceipt?.positive, false, `P12-NEW-P0-04 (${branch}/${argStyle}/${kind}/${label}): canonicalReceipt.positive MUST be false!`)
          assert.equal(row.normalizedVerification?.positive, false, `P12-NEW-P0-04 (${branch}/${argStyle}/${kind}/${label}): normalizedVerification.positive MUST be false!`)
          assert.equal(row.canonicalReceipt?.isError, true, `P12-NEW-P0-04 (${branch}/${argStyle}/${kind}/${label}): canonicalReceipt.isError MUST be true!`)
          assert.notEqual(row.normalizedVerification?.plainTextCommandFallback, true, `P12-NEW-P0-04 (${branch}/${argStyle}/${kind}/${label}): MUST NOT become plainTextCommandFallback!`)
          // Repeated normalization MUST remain monotonically negative!
          const renorm = normalizeExecutedTool(row)
          assert.equal(renorm.isError, true, `P12-NEW-P0-04 (${branch}/${argStyle}/${kind}/${label}): re-normalization MUST stay isError=true!`)
        }
      }
    }
  }

  // 1b) Dominance gate AND S_best admission MUST reject top-level string metadata & explicitCallBoundFalse!
  for (const [label, extra] of [
    ['top_str_cr_callBound_false', { canonicalReceipt: '{"callBound":false,"exitCode":1}' }],
    ['top_str_nv_cap_denied', { normalizedVerification: '{"explicitCapabilityDenied":true}' }],
    ['explicit_callBoundFalse_true', { explicitCallBoundFalse: true }],
  ]) {
    const sid = `sess_p13_dom_${label}`
    const fx = buildCleanSlateFixture({
      sessionId: sid,
      forcedSlotOrder: 'S0_FIRST',
      s0PassedSuite: true,
      s1PassedSuite: false,
      s1FailedSuite: true,
    })
    await fx.bootstrapToCycle1Check()
    await fx.deliverCycle1WorkReturn()
    await fx.deliverS1Submission()
    const offer = fx.hub.offerLog.at(-1)
    assert.equal(offer.role, 'result_check')
    fx.hub.deliver(offer.handoffId, {
      result: {
        verdict: 'ACCEPT',
        selectedCandidate: 'B',
        reason: `P13 ${label}`,
        issues: [],
      },
      toolEvents: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: `p_${label}`, name: 'host_probe_candidate', arguments: JSON.stringify({ candidate: 'B', command: 'pytest tests/test_core.py' }) } },
        {
          seq: 1,
          time: Date.now(),
          type: 'tool/result',
          data: {
            callId: `p_${label}`,
            name: 'host_probe_candidate',
            content: '1 passed',
            value: { candidate: 'B', exitCode: 0, ok: true, provenanceValid: true, provenanceTier: 'REPO_NATIVE_TEST', treeUnchanged: true, restoreVerified: true, canPromoteSeamContractToVerified: true },
            ...extra,
          },
        },
      ],
    })
    await fx.orch.control(sid, 'continue')
    let caught = null
    try { await fx.orch.drive(sid) } catch (err) { caught = err }
    const stopCode = caught?.code ?? fx.orch.status(sid)?.reason ?? null
    assert.equal(stopCode, 'HARD_AUDIT_GATE_TOURNAMENT_DOMINANCE_CONFLICT', `P12-NEW-P0-04 (${label}): expected dominance conflict, got ${stopCode}`)
    assert.equal(fx.eng.graph.read().supervision.outcomes.length, 0)
    // Also verify S_best admission rejects top-level string metadata / explicitCallBoundFalse end-to-end!
    const sbSid = `sess_p13_sbest_${label}`
    const sbFx = buildCleanSlateFixture({
      sessionId: sbSid,
      s0PassedSuite: false,
      s1PassedSuite: false,
      noUnresolvedFailures: true,
    })
    await sbFx.orch.control(sbSid, 'start'); await sbFx.orch.drive(sbSid)
    sbFx.hub.deliver(sbFx.hub.offerLog.at(-1).handoffId, {
      result: {
        planningReport: {
          understanding: `P13 sbest ${label}`,
          assumptions: ['Local workspace available'],
          design: 'Single leaf',
          acceptanceStrategy: 'Verify output',
          verification: { version: 1, deliveryRequired: false, requirements: [{ id: 'req_v1', origin: 'USER', statement: 'Fix src/app.txt', source: 'user', verification: 'run host_verify', required: true }] },
        },
        taskGraph: { title: `P13_sbest_${label}`, hierarchy: { version: 2, maxGroupDepth: 3 }, ruleVersion: 1, nodes: [{ key: 'root', label: 'Fix app', kind: 'leaf' }], edges: [] },
        contextGraph: {
          nodes: [{ key: 'ctx', content: 'Fix src/app.txt', parents: [] }],
          bindings: [{ unit: 'root', baseline: { conditions: ['Local'], objective: 'Fix src/app.txt', executionCriteria: ['Run tests'], acceptanceCriteria: ['req_v1 verified'], facts: ['src/app.txt exists'] }, instruction: 'Fix src/app.txt.', contexts: ['ctx'], inheritReports: [], tools: ['host_verify'], completion: { kind: 'report' } }],
        },
      },
    })
    await sbFx.orch.control(sbSid, 'continue'); await sbFx.orch.drive(sbSid)
    sbFx.hub.deliver(sbFx.hub.offerLog.at(-1).handoffId, { result: { verdict: 'APPROVE', reason: 'ok' } })
    await sbFx.orch.control(sbSid, 'continue'); await sbFx.orch.drive(sbSid)
    sbFx.hub.deliver(sbFx.hub.offerLog.at(-1).handoffId, { result: { action: 'EXECUTE', reason: 'leaf' } })
    await sbFx.orch.control(sbSid, 'continue'); await sbFx.orch.drive(sbSid)
    sbFx.files['src/app.txt'] = 's0_impl\n'; sbFx.syncWorkspaceBlobs()
    const anchoredSv = { verifiedByServer: true, kind: 'repo_anchored_probe', provenance: 'REPO_ANCHORED_PROBE', anchored: true, exitCode: 0, ok: true, provenanceValid: true }
    sbFx.hub.deliver(sbFx.hub.offerLog.at(-1).handoffId, {
      result: {
        outcome: 'PASS',
        summary: `P13 ${label}`,
        artifacts: [{ kind: 'artifact', ref: 'src/app.txt', sha256: createHash('sha256').update('s0_impl\n').digest('hex') }],
        executionReport: {
          workHistory: [`P13 ${label}`],
          results: [{ criterion: 'Fix src/app.txt', result: 'ok', artifactRefs: ['src/app.txt'], testIds: ['t0'] }],
          directories: [],
          tests: [{ id: 't0', criterion: 'Fix src/app.txt', status: 'PASS', expected: 'ok', observed: 'ok', callId: 'a1', quote: 'ok' }],
          limitations: [],
          verification: [{ requirementId: 'req_v1', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'src/app.txt', environment: 'sb', testIds: ['t0'], limits: [], conclusion: 'ok' }],
        },
      },
      toolEvents: [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'a1', name: 'host_verify', arguments: '{}' } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'a1', name: 'host_verify', content: 'ok', value: { exitCode: 0, ok: true, provenanceValid: true, provenanceTier: 'REPO_ANCHORED_PROBE', structuredVerification: anchoredSv }, structuredVerification: anchoredSv, ...extra } },
      ],
    })
    await sbFx.orch.control(sbSid, 'continue'); await sbFx.orch.drive(sbSid)
    sbFx.hub.deliver(sbFx.hub.offerLog.at(-1).handoffId, { result: { verdict: 'ACCEPT', reason: 'ok', issues: [] } })
    await sbFx.orch.control(sbSid, 'continue')
    try { await sbFx.orch.drive(sbSid) } catch {}
    assert.equal(sbFx.eng.v3CandidateStore.candidates.length, 0, `P12-NEW-P0-04 (${label}): S_best MUST NOT admit candidate backed by contradictory string/callBoundFalse metadata!`)
  }

  // 2) P12-NEW-P1-01: omitted uniqueExistingSuiteCount & raw=0 manifest contradictions MUST NOT distort rollback!
  {
    const s = new CandidateSnapshotStore()
    for (const [i, cmds] of [['0', ['pytest tests/a.py', 'pytest tests/b.py']], ['1', ['pytest tests/c.py']]]) {
      s.recordPreReworkCheckpoint({
        taskId: 'u_p13',
        attemptId: 'att_p13',
        priorWorkReturns: Number(i),
        contractRev: 1,
        accRev: 1,
        snapshot: { ok: true, provenanceValid: true, id: `snap_${i}`, integrityDigest: String(Number(i) + 1).repeat(40) },
        existingSuitePassedCommands: cmds,
        existingSuitePassedCount: cmds.length,
        unresolvedLocalFailureCount: 0,
        measurementValid: true,
        addedProductionLines: 4,
      })
    }
    const cleanSer = JSON.parse(JSON.stringify(s.serializeState()))
    assert.equal(
      s.findStrictRegressionRollbackTarget({ taskId: 'u_p13', attemptId: 'att_p13', currentUnresolvedLocalFailureCount: 1 }).target?.snapshot?.id,
      'snap_0',
    )
    const v2TamperCases = [
      ['delete_unique_with_cmds', d => { delete d.preReworkCheckpoints[1].uniqueExistingSuiteCount; d.preReworkCheckpoints[1].existingSuitePassedCount = 3 }],
      ['delete_unique_empty_cmds', d => { d.preReworkCheckpoints[1].existingSuitePassedCommands = []; delete d.preReworkCheckpoints[1].uniqueExistingSuiteCount; d.preReworkCheckpoints[1].existingSuitePassedCount = 3 }],
      ['delete_unique_and_cmds_raw3', d => { delete d.preReworkCheckpoints[1].existingSuitePassedCommands; delete d.preReworkCheckpoints[1].uniqueExistingSuiteCount; d.preReworkCheckpoints[1].existingSuitePassedCount = 3 }],
      ['raw0_with_3_cmds_and_unique3', d => { d.preReworkCheckpoints[1].existingSuitePassedCount = 0; d.preReworkCheckpoints[1].existingSuitePassedCommands = ['a', 'b', 'c']; d.preReworkCheckpoints[1].uniqueExistingSuiteCount = 3 }],
    ]
    for (const [label, mutate] of v2TamperCases) {
      const tampered = structuredClone(cleanSer)
      mutate(tampered)
      const z = new CandidateSnapshotStore()
      assert.equal(z.hydrateState(cleanSer), true)
      assert.equal(z.hydrateState(tampered), false, `P12-NEW-P1-01 v2 (${label}): MUST fail hydrateState!`)
      assert.equal(z.storeCorrupted, true)
      assert.equal(
        z.findStrictRegressionRollbackTarget({ taskId: 'u_p13', attemptId: 'att_p13', currentUnresolvedLocalFailureCount: 1 }).target?.snapshot?.id,
        'snap_0',
        `P12-NEW-P1-01 v2 (${label}): rollback target MUST remain snap_0!`,
      )
    }
    // Even legacy schemaVersion=1 without uniqueExistingSuiteCount MUST cap fallback & still pick snap_0 (never snap_1)!
    for (const [label, mutate] of [
      ['v1_missing_unique_with_cmds', d => { delete d.preReworkCheckpoints[1].uniqueExistingSuiteCount; d.preReworkCheckpoints[1].existingSuitePassedCount = 3 }],
      ['v1_missing_unique_no_cmds', d => { delete d.preReworkCheckpoints[1].existingSuitePassedCommands; delete d.preReworkCheckpoints[1].uniqueExistingSuiteCount; d.preReworkCheckpoints[1].existingSuitePassedCount = 3 }],
    ]) {
      const legacy = structuredClone(cleanSer)
      legacy.schemaVersion = 1
      delete legacy.cleanSlateCandidates
      delete legacy.activeTournament
      mutate(legacy)
      const z = new CandidateSnapshotStore()
      assert.equal(z.hydrateState(legacy), true, `P12-NEW-P1-01 (${label}): legacy v1 should hydrate safely`)
      assert.equal(
        z.findStrictRegressionRollbackTarget({ taskId: 'u_p13', attemptId: 'att_p13', currentUnresolvedLocalFailureCount: 1 }).target?.snapshot?.id,
        'snap_0',
        `P12-NEW-P1-01 (${label}): legacy v1 fallback MUST STILL select snap_0 (never raw count 3)!`,
      )
    }
  }
})

test('Astra Stage-0 Pass-14 Closures (Core): P13-NEW-P0-07 strict metadata carrier schema validation (arrays, stringified booleans, non-numeric exitCode, malformed nested metadata) and P13-NEW-P1-01 manifestless uniqueExistingSuiteCount cap + record round-trip consistency', async () => {
  const { executionFacts } = await import('../engine/runtime/supervision-runtime.mjs')
  const { createHash } = await import('node:crypto')

  const goodProbeVal = { candidate: 'A', exitCode: 0, ok: true, provenanceValid: true, provenanceTier: 'REPO_NATIVE_TEST', syntheticReasons: [] }
  const runFacts = (branch, events) => {
    const traceObj = branch === 'external'
      ? {
          proofType: 'external-role-v1',
          status: 'EXTERNAL_SUBMITTED',
          handoff: { leaseId: 'lease_p14', intentHash: 'd'.repeat(64), generation: 1, role: 'executor', submissionId: 'sub_p14' },
          assembly: { task: { id: 'u1', attemptId: 'att1' }, contextVersion: 1, contexts: [], inheritedReports: [] },
          events,
        }
      : {
          status: 'RESPONSE_RECEIVED',
          sessionId: 'sess_p14_facts',
          assembly: { task: { id: 'u1', attemptId: 'att1' }, contextVersion: 1, contexts: [], inheritedReports: [] },
          requests: [{ responseId: 'resp_p14', finish: 'stop', status: 'COMPLETE' }],
          events,
        }
    const traceText = JSON.stringify(traceObj)
    const traceSha = createHash('sha256').update(traceText).digest('hex')
    const mockRunner = {
      config: {},
      host: {
        tools: { catalog: () => ({ nativeTools: [{ name: 'host_verify', effects: ['work'], verificationCapable: true }] }) },
        storage: {
          evidence: {
            verify: (_domain, ref) => ({ ref: ref.ref, sha256: ref.sha256 }),
            readText: () => traceText,
          },
        },
      },
      graph: { read: () => ({ graph: { state: { plan: {} } }, contexts: { version: 1 }, revision: 1 }) },
    }
    return executionFacts(
      mockRunner,
      { taskId: 'u1', attemptId: 'att1', contextVersion: 1, sessionId: 'sess_p14_facts', text: '{}', evidence: [{ kind: 'ledger', ref: 'trace.json', sha256: traceSha }] },
      new AbortController().signal,
      mockRunner.graph.read(),
    )
  }

  // 1) P13-NEW-P0-07: ALL 6 malformed metadata carriers MUST fail closed across BOTH external-role-v1 & provider-trace-v1!
  const badMetaCarriers = [
    ['nv_empty_array_str', { normalizedVerification: '[]' }],
    ['cr_array_val', { canonicalReceipt: ['broken'] }],
    ['cr_str_callBound_str_false', { canonicalReceipt: '{"callBound":"false"}' }],
    ['nv_str_positive_str_false', { normalizedVerification: '{"positive":"false"}' }],
    ['cr_str_exitCode_array', { canonicalReceipt: '{"exitCode":[1]}' }],
    ['cr_str_nested_nv_bad', { canonicalReceipt: '{"normalizedVerification":"bad"}' }],
  ]
  for (const branch of ['external', 'provider']) {
    for (const [label, extra] of badMetaCarriers) {
      const row = runFacts(branch, [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: `c_${label}`, name: 'host_verify', arguments: { command: 'pytest tests/a.py' } } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: `c_${label}`, name: 'host_verify', content: '1 passed', value: goodProbeVal, ...extra } },
      ]).tools[0]
      assert.equal(row.canonicalReceipt?.positive, false, `P13-NEW-P0-07 (${branch}/${label}): positive MUST be false!`)
      assert.equal(row.canonicalReceipt?.isError, true, `P13-NEW-P0-07 (${branch}/${label}): isError MUST be true!`)
      assert.equal(row.canonicalReceipt?.normalizationIncomplete, true, `P13-NEW-P0-07 (${branch}/${label}): normalizationIncomplete MUST be true!`)
    }
  }

  // 2) P13-NEW-P1-01: deleting existingSuitePassedCommands while inflating uniqueExistingSuiteCount=3 MUST fail v2 hydrate,
  //    clamp legacy v1 to 1 (picking s0!), AND recordPreReworkCheckpoint(raw=1, cmds=['A','B']) MUST round-trip cleanly!
  {
    const s = new CandidateSnapshotStore()
    for (const [i, cmds] of [['A', 'B'], ['C', 'C', 'C']].entries()) {
      s.recordPreReworkCheckpoint({
        taskId: 't_p14',
        attemptId: 'a_p14',
        priorWorkReturns: i,
        existingSuitePassedCount: cmds.length,
        existingSuitePassedCommands: cmds,
        snapshot: { ok: true, provenanceValid: true, id: `s${i}`, integrityDigest: String(i + 1).repeat(40) },
      })
    }
    const cleanSer = structuredClone(s.serializeState())
    const tampered = structuredClone(cleanSer)
    delete tampered.preReworkCheckpoints[1].existingSuitePassedCommands
    tampered.preReworkCheckpoints[1].uniqueExistingSuiteCount = 3
    const z2 = new CandidateSnapshotStore()
    assert.equal(z2.hydrateState(cleanSer), true)
    assert.equal(z2.hydrateState(tampered), false, 'P13-NEW-P1-01: v2 missing commands + uniqueExistingSuiteCount=3 MUST fail hydrate!')
    assert.equal(z2.storeCorrupted, true)
    assert.equal(
      z2.findStrictRegressionRollbackTarget({ taskId: 't_p14', attemptId: 'a_p14', currentUnresolvedLocalFailureCount: 1 }).target?.snapshot?.id,
      's0',
    )
    const v1 = structuredClone(tampered)
    v1.schemaVersion = 1
    delete v1.cleanSlateCandidates
    delete v1.activeTournament
    const z1 = new CandidateSnapshotStore()
    assert.equal(z1.hydrateState(v1), true)
    assert.equal(
      z1.findStrictRegressionRollbackTarget({ taskId: 't_p14', attemptId: 'a_p14', currentUnresolvedLocalFailureCount: 1 }).target?.snapshot?.id,
      's0',
      'P13-NEW-P1-01: v1 missing commands + unique=3 MUST clamp to 1 and keep s0!',
    )
    // Creation-vs-hydration consistency when existingSuitePassedCount < existingSuitePassedCommands.length
    const sRoundTrip = new CandidateSnapshotStore()
    sRoundTrip.recordPreReworkCheckpoint({
      taskId: 't_rt',
      attemptId: 'a_rt',
      priorWorkReturns: 0,
      existingSuitePassedCount: 1,
      existingSuitePassedCommands: ['A', 'B'],
      snapshot: { ok: true, provenanceValid: true, id: 's_rt', integrityDigest: '8'.repeat(40) },
    })
    assert.equal(sRoundTrip.preReworkCheckpoints[0].existingSuitePassedCommands.length, 1)
    assert.equal(sRoundTrip.preReworkCheckpoints[0].uniqueExistingSuiteCount, 1)
    assert.equal(new CandidateSnapshotStore().hydrateState(structuredClone(sRoundTrip.serializeState())), true)
  }
})

test('Astra Stage-0 Pass-15 Closures (Core): P14-NEW-P0-05 nested malformed metadata under value rejected across external-role-v1 & provider-trace-v1 while valid positive/negative carriers preserved, and P14-NEW-P2-01 unsafe checkpoint numeric inputs (2**53, Infinity, NaN, -1) rejected before recording', async () => {
  const { executionFacts } = await import('../engine/runtime/supervision-runtime.mjs')
  const { createHash } = await import('node:crypto')

  const runFacts = (branch, events) => {
    const traceObj = branch === 'external'
      ? {
          proofType: 'external-role-v1',
          status: 'EXTERNAL_SUBMITTED',
          handoff: { leaseId: 'lease_p15', intentHash: 'e'.repeat(64), generation: 1, role: 'executor', submissionId: 'sub_p15' },
          assembly: { task: { id: 'u1', attemptId: 'att1' }, contextVersion: 1, contexts: [], inheritedReports: [] },
          events,
        }
      : {
          status: 'RESPONSE_RECEIVED',
          sessionId: 'sess_p15_facts',
          assembly: { task: { id: 'u1', attemptId: 'att1' }, contextVersion: 1, contexts: [], inheritedReports: [] },
          requests: [{ responseId: 'resp_p15', finish: 'stop', status: 'COMPLETE' }],
          events,
        }
    const traceText = JSON.stringify(traceObj)
    const traceSha = createHash('sha256').update(traceText).digest('hex')
    const mockRunner = {
      config: {},
      host: {
        tools: { catalog: () => ({ nativeTools: [{ name: 'host_verify', effects: ['work'], verificationCapable: true }] }) },
        storage: {
          evidence: {
            verify: (_domain, ref) => ({ ref: ref.ref, sha256: ref.sha256 }),
            readText: () => traceText,
          },
        },
      },
      graph: { read: () => ({ graph: { state: { plan: {} } }, contexts: { version: 1 }, revision: 1 }) },
    }
    return executionFacts(
      mockRunner,
      { taskId: 'u1', attemptId: 'att1', contextVersion: 1, sessionId: 'sess_p15_facts', text: '{}', evidence: [{ kind: 'ledger', ref: 'trace.json', sha256: traceSha }] },
      new AbortController().signal,
      mockRunner.graph.read(),
    )
  }

  // 1) P14-NEW-P0-05: ALL malformed metadata carriers placed inside `value` (and nested inside `value.meta`)
  //    MUST fail closed identically to top-level carriers across BOTH external-role-v1 & provider-trace-v1!
  const nestedBad = [
    ['val_cr_callBound_str', { canonicalReceipt: { callBound: 'false' } }],
    ['val_cr_array', { canonicalReceipt: [] }],
    ['val_nv_str_bad', { normalizedVerification: 'bad' }],
    ['val_nv_json_str_false', { normalizedVerification: '{"positive":"false"}' }],
    ['val_deep_cr_exitCode_arr', { meta: { canonicalReceipt: { exitCode: [1] } } }],
  ]
  for (const branch of ['external', 'provider']) {
    for (const [label, nestedExtra] of nestedBad) {
      const row = runFacts(branch, [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: `c_${label}`, name: 'host_verify', arguments: { command: 'pytest tests/a.py' } } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: `c_${label}`, name: 'host_verify', content: '1 passed', value: { exitCode: 0, ok: true, ...nestedExtra } } },
      ]).tools[0]
      assert.equal(row.canonicalReceipt?.positive, false, `P14-NEW-P0-05 (${branch}/${label}): positive MUST be false!`)
      assert.equal(row.canonicalReceipt?.isError, true, `P14-NEW-P0-05 (${branch}/${label}): isError MUST be true!`)
      assert.equal(row.canonicalReceipt?.normalizationIncomplete, true, `P14-NEW-P0-05 (${branch}/${label}): normalizationIncomplete MUST be true!`)
    }
    // Positive & typed-negative controls under `value`
    const okRow = runFacts(branch, [
      { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'c_val_ok', name: 'host_verify', arguments: { command: 'pytest tests/a.py' } } },
      { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'c_val_ok', name: 'host_verify', content: '1 passed', value: { exitCode: 0, ok: true, canonicalReceipt: { callBound: true } } } },
    ]).tools[0]
    assert.equal(okRow.canonicalReceipt?.positive, true, `P14-NEW-P0-05 (${branch}): valid nested callBound:true MUST remain positive!`)
    assert.equal(okRow.canonicalReceipt?.normalizationIncomplete, false)

    const negRow = runFacts(branch, [
      { seq: 0, time: Date.now(), type: 'tool/call', data: { callId: 'c_val_neg', name: 'host_verify', arguments: { command: 'pytest tests/a.py' } } },
      { seq: 1, time: Date.now(), type: 'tool/result', data: { callId: 'c_val_neg', name: 'host_verify', content: '1 passed', value: { exitCode: 0, ok: true, canonicalReceipt: { callBound: false } } } },
    ]).tools[0]
    assert.equal(negRow.canonicalReceipt?.positive, false, `P14-NEW-P0-05 (${branch}): valid nested callBound:false MUST reject!`)
    assert.equal(negRow.callBound, false)
  }

  // 2) P14-NEW-P2-01: Unsafe numeric inputs MUST be rejected at recordPreReworkCheckpoint so serialized state ALWAYS hydrates!
  {
    const goodSnap = { ok: true, provenanceValid: true, id: 's_p15', integrityDigest: '9'.repeat(40) }
    for (const [label, fields] of [
      ['passed_2pow53', { existingSuitePassedCount: 2 ** 53 }],
      ['passed_inf', { existingSuitePassedCount: Infinity }],
      ['passed_nan', { existingSuitePassedCount: Number.NaN }],
      ['passed_neg', { existingSuitePassedCount: -1 }],
      ['prior_2pow53', { priorWorkReturns: 2 ** 53 }],
      ['unres_inf', { unresolvedLocalFailureCount: Infinity }],
      ['added_lines_2pow53', { measurementValid: true, addedProductionLines: 2 ** 53 }],
    ]) {
      const store = new CandidateSnapshotStore()
      const rec = store.recordPreReworkCheckpoint({ taskId: 't_p15', snapshot: goodSnap, ...fields })
      assert.equal(rec.recorded, false, `P14-NEW-P2-01 (${label}): MUST reject unsafe numeric checkpoint!`)
      assert.equal(rec.reason, 'INVALID_CHECKPOINT_METRICS')
      assert.equal(new CandidateSnapshotStore().hydrateState(store.serializeState()), true, `P14-NEW-P2-01 (${label}): serialized state MUST stay hydratable!`)
    }
  }
})

test('Astra Stage-0 Pass-15 Core closures: P15-NEW-P0-06 legacy fallback cannot erase positive:false, P15-NEW-P1-02 contradictory deferred/admissionReasons fail closed, P15-NEW-P2-01 whitespace/non-string taskId rejected', async () => {
  const { executionFacts } = await import('../engine/runtime/supervision-runtime.mjs')
  const { associateCanonicalToolEvents, normalizeExecutedTool } = await import('../engine/runtime/revision-runtime.mjs')
  const runFacts = (branch, events) => {
    const trace = branch === 'external'
      ? {
          proofType: 'external-role-v1',
          status: 'EXTERNAL_SUBMITTED',
          handoff: { leaseId: 'lease_p15c', intentHash: 'f'.repeat(64), generation: 1, role: 'executor', submissionId: 'sub_p15c', entityTier: 'E1' },
          assembly: { task: { id: 'u1', attemptId: 'att1' }, contextVersion: 1, contexts: [], inheritedReports: [] },
          events,
        }
      : {
          sessionId: 'sess_p15c_facts',
          status: 'RESPONSE_RECEIVED',
          assembly: { task: { id: 'u1', attemptId: 'att1' }, contextVersion: 1, contexts: [], inheritedReports: [] },
          requests: [{ status: 'COMPLETE', finish: 'stop', responseId: 'resp_p15c' }],
          events,
        }
    const traceText = JSON.stringify(trace)
    const traceSha = createHash('sha256').update(traceText).digest('hex')
    const mockRunner = {
      config: {},
      host: {
        tools: { catalog: () => ({ nativeTools: [{ name: 'host_verify', effects: ['work'], verificationCapable: true }] }) },
        storage: {
          evidence: {
            verify: (_domain, ref) => ({ ref: ref.ref, sha256: ref.sha256 }),
            readText: () => traceText,
          },
        },
      },
      graph: { read: () => ({ graph: { state: { plan: {} } }, contexts: { version: 1 }, revision: 1 }) },
    }
    return executionFacts(
      mockRunner,
      { taskId: 'u1', attemptId: 'att1', contextVersion: 1, sessionId: 'sess_p15c_facts', text: '{}', evidence: [{ kind: 'ledger', ref: 'trace.json', sha256: traceSha }] },
      new AbortController().signal,
      mockRunner.graph.read(),
    )
  }

  // 1) P15-NEW-P0-06: plainTextCommandFallback:true MUST NEVER excuse explicit positive:false
  const p06Cases = [
    ['top_nv_positive_false_only', { value: { exitCode: 0 }, normalizedVerification: { positive: false } }],
    ['top_nv_positive_false_plus_fallback', { value: { exitCode: 0 }, normalizedVerification: { positive: false, plainTextCommandFallback: true } }],
    ['top_nv_fallback_plus_cr_positive_false_legacy_reason', {
      value: { exitCode: 0 },
      normalizedVerification: { plainTextCommandFallback: true, exitCode: null, admissionReasons: ['NONPOSITIVE_VERIFICATION_EVIDENCE'] },
      canonicalReceipt: { positive: false, isError: false, deferred: false, admissionReasons: ['NONPOSITIVE_VERIFICATION_EVIDENCE'] },
    }],
    ['plaintext_raw_nv_positive_false_plus_fallback', {
      content: '3 passed',
      normalizedVerification: { positive: false, plainTextCommandFallback: true },
    }],
  ]
  for (const [label, extra] of p06Cases) {
    const [direct] = associateCanonicalToolEvents([
      { seq: 0, type: 'tool/call', data: { name: 'host_verify', callId: `c_${label}`, arguments: { command: 'pytest' } } },
      { seq: 1, type: 'tool/result', data: { name: 'host_verify', callId: `c_${label}`, ...extra } },
    ], { allowedToolNames: ['host_verify'], verificationCapableToolNames: ['host_verify'] })
    assert.equal(direct.canonicalReceipt.positive, false, `P15-NEW-P0-06 direct (${label}): positive MUST be false`)
    assert.equal(direct.canonicalReceipt.isError, true, `P15-NEW-P0-06 direct (${label}): isError MUST be true`)
    for (const branch of ['external', 'provider']) {
      const row = runFacts(branch, [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { name: 'host_verify', callId: `c_${label}`, arguments: { command: 'pytest' } } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { name: 'host_verify', callId: `c_${label}`, ...extra } },
      ]).tools[0]
      assert.equal(row.canonicalReceipt.positive, false, `P15-NEW-P0-06 (${branch}/${label}): positive MUST be false`)
      assert.equal(row.canonicalReceipt.isError, true, `P15-NEW-P0-06 (${branch}/${label}): isError MUST be true`)
      assert.notEqual(row.normalizedVerification.plainTextCommandFallback, true, `P15-NEW-P0-06 (${branch}/${label}): MUST NOT earn plainTextCommandFallback`)
    }
  }

  // Positive control: genuine legacy plain-text tool result (no incoming metadata, no exitCode) keeps plainTextCommandFallback=true and survives re-normalization without turning into isError!
  for (const branch of ['external', 'provider']) {
    const legRow = runFacts(branch, [
      { seq: 0, time: Date.now(), type: 'tool/call', data: { name: 'host_verify', callId: 'c_leg_ctrl', arguments: { command: 'pytest' } } },
      { seq: 1, time: Date.now(), type: 'tool/result', data: { name: 'host_verify', callId: 'c_leg_ctrl', content: '3 passed' } },
    ]).tools[0]
    assert.equal(legRow.normalizedVerification.plainTextCommandFallback, true, `P15-NEW-P0-06 (${branch}/legacy_ctrl): genuine legacy plain-text receipt preserves fallback`)
    assert.equal(legRow.canonicalReceipt.isError, false)
    assert.equal(legRow.canonicalReceipt.positive, false)
    const renorm = normalizeExecutedTool(legRow)
    assert.equal(renorm.isError, false, `P15-NEW-P0-06 (${branch}/legacy_ctrl): re-normalizing genuine legacy receipt keeps isError=false`)
  }

  // 2) P15-NEW-P1-02: type-valid but semantically contradictory deferred:true / admissionReasons MUST fail closed!
  const p12Cases = [
    ['val_cr_deferred_true', { value: { exitCode: 0, canonicalReceipt: { deferred: true } } }],
    ['val_cr_positive_and_deferred', { value: { exitCode: 0, canonicalReceipt: { callBound: true, positive: true, deferred: true } } }],
    ['val_cr_admission_dup', { value: { exitCode: 0, canonicalReceipt: { admissionReasons: ['DUPLICATE_CALL_ID'] } } }],
    ['top_cr_deferred_true', { value: { exitCode: 0 }, canonicalReceipt: { deferred: true } }],
    ['top_cr_admission_dup', { value: { exitCode: 0 }, canonicalReceipt: { admissionReasons: ['DUPLICATE_CALL_ID'] } }],
  ]
  for (const [label, extra] of p12Cases) {
    for (const branch of ['external', 'provider']) {
      const row = runFacts(branch, [
        { seq: 0, time: Date.now(), type: 'tool/call', data: { name: 'host_verify', callId: `c_${label}`, arguments: { command: 'pytest' } } },
        { seq: 1, time: Date.now(), type: 'tool/result', data: { name: 'host_verify', callId: `c_${label}`, content: '1 passed', ...extra } },
      ]).tools[0]
      assert.equal(row.canonicalReceipt.positive, false, `P15-NEW-P1-02 (${branch}/${label}): positive MUST be false`)
      assert.equal(row.canonicalReceipt.isError, true, `P15-NEW-P1-02 (${branch}/${label}): isError MUST be true`)
    }
  }

  // Positive control: separate earlier tool/deferred event stays NOT_RUN (isError=false, positive=false) while separate later clean tool/result promotes to positive!
  for (const branch of ['external', 'provider']) {
    const rows = runFacts(branch, [
      { seq: 0, time: Date.now(), type: 'tool/call', data: { name: 'host_verify', callId: 'c_def_then_ok', arguments: { command: 'pytest' } } },
      { seq: 1, time: Date.now(), type: 'tool/deferred', data: { name: 'host_verify', callId: 'c_def_then_ok' } },
      { seq: 2, time: Date.now(), type: 'tool/result', data: { name: 'host_verify', callId: 'c_def_then_ok', content: '1 passed', value: { exitCode: 0 } } },
    ]).tools
    assert.equal(rows.length, 2)
    assert.equal(rows[0].outcome, 'NOT_RUN')
    assert.equal(rows[0].canonicalReceipt.deferred, true)
    assert.equal(rows[0].canonicalReceipt.positive, false)
    assert.equal(rows[0].canonicalReceipt.isError, false)
    assert.equal(rows[1].outcome, 'RETURNED')
    assert.equal(rows[1].canonicalReceipt.deferred, false)
    assert.equal(rows[1].canonicalReceipt.positive, true)
    assert.equal(rows[1].canonicalReceipt.isError, false)
  }

  // 3) P15-NEW-P2-01: whitespace-only or non-string taskId MUST be rejected at recordPreReworkCheckpoint so serialized state ALWAYS round-trip hydrates!
  {
    const goodSnap = { ok: true, provenanceValid: true, id: 's_p15_tid', integrityDigest: '9'.repeat(40) }
    for (const badTaskId of [' ', '\t\n', '', [], {}, 123, null, undefined]) {
      const store = new CandidateSnapshotStore()
      const rec = store.recordPreReworkCheckpoint({ taskId: badTaskId, snapshot: goodSnap })
      assert.equal(rec.recorded, false, `P15-NEW-P2-01: bad taskId ${JSON.stringify(badTaskId)} MUST be rejected`)
      assert.equal(rec.reason, 'PROVENANCE_FAILED_OR_MISSING_TASK')
      assert.equal(new CandidateSnapshotStore().hydrateState(store.serializeState()), true)
    }
    // Valid non-whitespace taskId still records and hydrates cleanly
    const okStore = new CandidateSnapshotStore()
    const okRec = okStore.recordPreReworkCheckpoint({ taskId: 'u_valid_1', snapshot: goodSnap })
    assert.equal(okRec.recorded, true)
    assert.equal(new CandidateSnapshotStore().hydrateState(okStore.serializeState()), true)
  }
})
