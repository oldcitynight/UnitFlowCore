// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import {
  UnitFlowEngine,
  UnitFlowOrchestrator,
  ROLE_HANDOFF_SUSPENDED,
  createReferenceHost,
  digest,
} from '../index.mjs'

function makeRootV2Proposal() {
  return {
    planningReport: {
      understanding: 'Verify workspace spec and deliver audited report via external roleHandoff.',
      assumptions: ['External MCP sandbox executes host_verify and provides receipts.'],
      design: 'Seed root unit; external entities handle preplanning, review, routing, execution, and result audit.',
      acceptanceStrategy: 'Verify host_verify receipt shows VERIFIED_OK.',
      verification: {
        version: 1,
        requirements: [
          {
            id: 'req_verify',
            origin: 'USER',
            statement: 'Run host_verify and confirm VERIFIED_OK',
            source: 'Original user task message',
            verification: 'Check host_verify receipt contains VERIFIED_OK',
            required: true,
          },
        ],
        deliveryRequired: false,
      },
    },
    taskGraph: {
      title: 'Native 3-Seam RoleHandoff Unit Workflow',
      ruleVersion: 1,
      hierarchy: { version: 2, maxGroupDepth: 3 },
      nodes: [{ key: 'root', kind: 'leaf', label: 'Root Verification Unit' }],
      edges: [],
    },
    contextGraph: {
      nodes: [
        { key: 'spec_fact', content: 'Target specification v1', parents: [] },
      ],
      bindings: [
        {
          task: 'root',
          instruction: 'Run host_verify on input/spec.txt and report verified result.',
          baseline: {
            conditions: ['External sandbox active'],
            objective: 'Deliver verified result',
            executionCriteria: ['Run host_verify tool'],
            acceptanceCriteria: ['VERIFIED_OK observed in receipt'],
            facts: ['spec_fact bound'],
          },
          contexts: ['spec_fact'],
          inheritReports: [],
          tools: ['host_verify'],
          completion: { kind: 'report' },
        },
      ],
    },
  }
}

function makeInMemoryRoleHandoffPort() {
  const offers = new Map()
  const deliveries = new Map()
  const offerLog = []
  let leaseSeq = 0

  return {
    offers,
    deliveries,
    offerLog,
    port: {
      async offer(spec) {
        const record = { ...spec, state: 'OFFERED' }
        offers.set(spec.handoffId, record)
        offerLog.push({ handoffId: spec.handoffId, role: spec.role, authority: spec.authority })
        return record
      },
      async inspect(handoffId) {
        return offers.get(handoffId) ?? null
      },
      async reconcile(handoffId) {
        const delivered = deliveries.get(handoffId)
        if (delivered) {
          return { status: 'DELIVERED', delivery: delivered }
        }
        return { status: 'PENDING', handoff: offers.get(handoffId) ?? null }
      },
      async revoke(handoffId, reason = 'REVOKED') {
        const existing = offers.get(handoffId)
        if (existing) existing.state = reason
        deliveries.delete(handoffId)
        return { revoked: Boolean(existing) }
      },
    },
    deliver(handoffId, { result, rawText, toolEvents = [], entityTier = 'E3', badEnvelope = false } = {}) {
      const offer = offers.get(handoffId)
      assert.ok(offer, `Expected offer for ${handoffId}`)
      const id = ++leaseSeq
      deliveries.set(handoffId, badEnvelope
        ? { leaseId: '', generation: 0, intentHash: 'bad', result }
        : {
            leaseId: `lease_${id}`,
            generation: 1,
            intentHash: offer.inputHash ?? digest({ handoffId, id }),
            submissionId: `sub_${id}`,
            entityTier,
            result,
            rawText,
            toolEvents,
          })
    },
  }
}

function makeEngineConfig() {
  return {
    projectRoot: '/workspace',
    provider: 'reference',
    model: 'reference-model',
    transport: 'direct',
    allowedTools: ['host_verify'],
    unitFinalReport: false,
    direct: {
      durable: true,
      runtime: { modules: ['state'] },
    },
    supervision: true,
    supervisionContext: 'reports',
    revision: {
      policy: {
        objective: 'Verify input/spec.txt and deliver an audited report.',
        requirements: [
          { id: 'req_verify', text: 'Run host_verify and confirm VERIFIED_OK' },
        ],
      },
    },
  }
}

test('3-Seam Native UnitFlowCore roleHandoff: preplanning -> reviewer -> unit_router -> executor -> result_check -> COMPLETE with ZERO llm.complete() calls and ZERO held leases during waits', async () => {
  const sessionId = 'session_3seam_handoff'
  const hub = makeInMemoryRoleHandoffPort()
  let llmCompleteCalls = 0

  const ref = createReferenceHost({
    capabilities: { nativePreplanner: false, userQuestions: true, roleHandoff: true },
    roleHandoff: hub.port,
    workspaceFiles: {
      'input/spec.txt': 'Specification: emit VERIFIED_OK',
    },
    nativeTools: [
      {
        name: 'host_verify',
        description: 'Run deterministic host verification check.',
        parameters: {
          type: 'object',
          properties: { target: { type: 'string' } },
          required: ['target'],
          additionalProperties: false,
        },
      },
    ],
    sessionUserMessages: [
      { id: 'u_init', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Verify input/spec.txt and deliver an audited report.' }] },
    ],
    askUser: async () => 'auto_start',
    llmComplete: async () => {
      llmCompleteCalls += 1
      throw new Error('LLM_COMPLETE_MUST_NOT_BE_CALLED_UNDER_ROLE_HANDOFF')
    },
  })

  assert.equal(ref.host.capabilities.roleHandoff, true)

  const engine = new UnitFlowEngine({
    host: ref.host,
    workflowId: 'wf_3seam_e2e',
    controller: sessionId,
    unitWorkflowVersion: 2,
    config: makeEngineConfig(),
  })
  const orchestrator = new UnitFlowOrchestrator({ engine })

  async function stepContinue() {
    await orchestrator.control(sessionId, 'continue')
    await orchestrator.drive(sessionId)
    // Critical MP-24 invariant: workflow lease and engine.busy MUST be released at every yield!
    assert.equal(ref.leases.size, 0, 'Workflow lease must NEVER stay held while awaiting external role')
    assert.equal(engine.busy, false, 'Engine busy flag must be released while awaiting external role')
    return orchestrator.status(sessionId)
  }

  // Turn 1: Start -> Seam 1 suspends on `preplanning`
  await orchestrator.control(sessionId, 'start')
  await orchestrator.drive(sessionId)
  assert.equal(ref.leases.size, 0)
  assert.equal(engine.busy, false)
  let st = orchestrator.status(sessionId)
  assert.equal(st.phase, 'PAUSED')
  assert.equal(st.reason, ROLE_HANDOFF_SUSPENDED)
  const preplanOffer = hub.offerLog.at(-1)
  assert.equal(preplanOffer.role, 'preplanning')

  // External Planner delivers root v2 proposal
  hub.deliver(preplanOffer.handoffId, { result: makeRootV2Proposal(), entityTier: 'E3' })

  // Turn 2: Resume -> Seam 2 suspends on `reviewer` (root contract audit)
  st = await stepContinue()
  assert.equal(st.phase, 'PAUSED')
  assert.equal(st.reason, ROLE_HANDOFF_SUSPENDED)
  const reviewOffer = hub.offerLog.at(-1)
  assert.equal(reviewOffer.role, 'reviewer')

  // External Reviewer approves root contract
  hub.deliver(reviewOffer.handoffId, {
    result: { verdict: 'APPROVE', reason: 'Root contract covers req_verify cleanly.' },
    entityTier: 'E4',
  })

  // Turn 3: Resume -> Seam 2 suspends on `unit_router`
  st = await stepContinue()
  assert.equal(st.phase, 'PAUSED')
  assert.equal(st.reason, ROLE_HANDOFF_SUSPENDED)
  const routeOffer = hub.offerLog.at(-1)
  assert.equal(routeOffer.role, 'unit_router')

  // External Router selects EXECUTE
  hub.deliver(routeOffer.handoffId, {
    result: {
      action: 'EXECUTE',
      reason: 'Single cohesive verification task can be executed directly.',
    },
    entityTier: 'E3',
  })

  // Turn 4: Resume -> Seam 3 suspends on `executor`
  st = await stepContinue()
  assert.equal(st.phase, 'PAUSED', `Unexpected Turn 4 status: ${JSON.stringify(st)}`)
  assert.equal(st.reason, ROLE_HANDOFF_SUSPENDED)
  const execOffer = hub.offerLog.at(-1)
  assert.equal(execOffer.role, 'executor')
  assert.equal(execOffer.authority, 'workspace-write')

  // External Executor completes work inside isolated sandbox and delivers external-role-v1 envelope
  const toolEvents = [
    {
      seq: 0,
      time: Date.now(),
      type: 'tool/call',
      data: { callId: 'ext_call_1', name: 'host_verify', arguments: '{"target":"input/spec.txt"}' },
    },
    {
      seq: 1,
      time: Date.now(),
      type: 'tool/result',
      data: {
        callId: 'ext_call_1',
        name: 'host_verify',
        content: 'VERIFIED_OK: input/spec.txt passed all checks',
        isError: false,
      },
    },
  ]
  const execDisposition = {
    outcome: 'PASS',
    summary: 'Executed host_verify against input/spec.txt and observed VERIFIED_OK.',
    artifacts: [],
    executionReport: {
      workHistory: ['Ran host_verify on input/spec.txt inside external isolated sandbox'],
      results: [{
        criterion: 'VERIFIED_OK observed in receipt',
        result: 'VERIFIED_OK: input/spec.txt passed all checks',
        artifactRefs: [],
        testIds: ['test_verify'],
      }],
      directories: [],
      tests: [{
        id: 'test_verify',
        criterion: 'VERIFIED_OK observed in receipt',
        status: 'PASS',
        expected: 'VERIFIED_OK',
        observed: 'VERIFIED_OK: input/spec.txt passed all checks',
        callId: 'ext_call_1',
        quote: 'VERIFIED_OK: input/spec.txt passed all checks',
      }],
      limitations: [],
      verification: [
        {
          requirementId: 'req_verify',
          status: 'VERIFIED',
          method: 'REAL_INTERFACE',
          target: 'input/spec.txt',
          environment: 'external-mcp-sandbox',
          testIds: ['test_verify'],
          limits: [],
          conclusion: 'host_verify returned VERIFIED_OK',
        },
      ],
    },
  }
  hub.deliver(execOffer.handoffId, {
    rawText: JSON.stringify(execDisposition),
    toolEvents,
    entityTier: 'E3',
  })

  // Turn 5: Resume -> Seam 2 suspends on `result_check`
  st = await stepContinue()
  assert.equal(st.phase, 'PAUSED', `Unexpected Turn 5 status: ${JSON.stringify(st)}`)
  assert.equal(st.reason, ROLE_HANDOFF_SUSPENDED)
  const auditOffer = hub.offerLog.at(-1)
  assert.equal(auditOffer.role, 'result_check')

  // External Independent Auditor verifies external-role-v1 execution facts and ACCEPTS
  hub.deliver(auditOffer.handoffId, {
    result: {
      verdict: 'ACCEPT',
      reason: 'host_verify receipt directly confirms VERIFIED_OK for req_verify.',
      issues: [],
    },
    entityTier: 'E4',
  })

  // Turn 6: Resume -> Workflow commits PASS and reaches COMPLETE!
  st = await stepContinue()
  assert.equal(st.phase, 'COMPLETE')
  assert.equal(st.rootOutcome, 'PASS')
  assert.equal(llmCompleteCalls, 0, 'Core must NEVER call host.llm.complete() in roleHandoff mode')

  const rolesVisited = hub.offerLog.map(x => x.role)
  assert.deepEqual(rolesVisited, ['preplanning', 'reviewer', 'unit_router', 'executor', 'result_check'])
})

test('3-Seam Native UnitFlowCore roleHandoff fails closed on forged external envelope (missing intentHash / zero generation)', async () => {
  const sessionId = 'session_3seam_bad_env'
  const hub = makeInMemoryRoleHandoffPort()

  const ref = createReferenceHost({
    capabilities: { nativePreplanner: false, userQuestions: true, roleHandoff: true },
    roleHandoff: hub.port,
    sessionUserMessages: [
      { id: 'u_bad', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Verify spec.' }] },
    ],
    askUser: async () => 'auto_start',
    llmComplete: async () => { throw new Error('SHOULD_NOT_CALL_LLM') },
  })

  const engine = new UnitFlowEngine({
    host: ref.host,
    workflowId: 'wf_3seam_bad',
    controller: sessionId,
    unitWorkflowVersion: 2,
    config: makeEngineConfig(),
  })
  const orchestrator = new UnitFlowOrchestrator({ engine })

  await orchestrator.control(sessionId, 'start')
  await orchestrator.drive(sessionId)
  const preplanOffer = hub.offerLog.at(-1)
  hub.deliver(preplanOffer.handoffId, { result: makeRootV2Proposal(), badEnvelope: true })

  await orchestrator.control(sessionId, 'continue')
  await orchestrator.drive(sessionId)
  const st = orchestrator.status(sessionId)
  assert.equal(st.phase, 'NEEDS_ATTENTION')
  assert.equal(st.reason, 'SUPERVISION_EXTERNAL_ROLE_PROOF_INVALID')
  assert.equal(ref.leases.size, 0)
  assert.equal(engine.busy, false)
})
