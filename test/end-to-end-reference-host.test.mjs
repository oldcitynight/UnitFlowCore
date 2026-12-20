// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import {
  UnitFlowEngine,
  UnitFlowOrchestrator,
  createControlToolSpecs,
  createReferenceHost,
  digest,
} from '../index.mjs'
import { REPORT_GENERATE } from '../engine/evidence/report-draft.mjs'
import { runPreplanning, recoverPlannerReceipt } from '../engine/runtime/preplanning-core.mjs'

function makeRootV2Proposal(extraTools = []) {
  return {
    planningReport: {
      understanding: 'Verify specification in workspace and deliver a verified report.',
      assumptions: ['Workspace input/spec.txt is readable'],
      design: 'Seed root unit; router decides whether to expand or execute directly.',
      acceptanceStrategy: 'Verify output with host_verify tool and audit report.',
      verification: {
        version: 1,
        requirements: [
          {
            id: 'req_verify',
            origin: 'USER',
            statement: 'Run host_verify and confirm VERIFIED_OK',
            source: 'Original user task message',
            verification: 'Check tool receipt from host_verify contains VERIFIED_OK',
            required: true,
          },
        ],
        deliveryRequired: false,
      },
    },
    taskGraph: {
      title: 'Zero-DSH End-to-End Unit Workflow',
      ruleVersion: 1,
      hierarchy: { version: 2, maxGroupDepth: 3 },
      nodes: [{ key: 'root', kind: 'leaf', label: 'Root Delivery Unit' }],
      edges: [],
    },
    contextGraph: {
      nodes: [
        { key: 'spec_fact', content: 'Target specification v1', parents: [] },
      ],
      bindings: [
        {
          task: 'root',
          instruction: 'Deliver verified result according to spec_fact.',
          baseline: {
            conditions: ['Memory reference host active'],
            objective: 'Deliver a verified result',
            executionCriteria: ['Run host_verify tool'],
            acceptanceCriteria: ['Verified PASS output observed'],
            facts: ['spec_fact bound'],
          },
          contexts: ['spec_fact'],
          inheritReports: [],
          tools: [...extraTools],
          completion: { kind: 'report' },
        },
      ],
    },
  }
}

function makeEngineConfig(overrides = {}) {
  return {
    projectRoot: '/workspace',
    provider: 'reference',
    model: 'reference-model',
    transport: 'direct',
    allowedTools: ['host_verify'],
    direct: {
      durable: true,
      runtime: { modules: ['state'] },
    },
    supervision: true,
    supervisionContext: 'reports',
    revision: {
      policy: {
        objective: 'Verify the workspace input and deliver a complete audited report.',
        requirements: [
          { id: 'req_verify', text: 'Run host_verify and confirm VERIFIED_OK' },
        ],
      },
    },
    ...overrides,
  }
}

test('End-to-End Zero-DSH Reference Host: enterRoot -> UNIT_ROUTE(PLAN) -> child EXECUTE -> CHECK_RESULT -> GROUP_REVIEW -> task_reporter -> COMPLETE', async () => {
  const sessionId = 'session_e2e_plan'
  const rolesVisited = []
  const verifyCalls = []
  let executorStep = 0

  const ref = createReferenceHost({
    capabilities: { nativePreplanner: false, userQuestions: true },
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
    toolExecutor: async call => {
      if (call.name === 'host_verify') {
        verifyCalls.push(call.args)
        return { content: 'VERIFIED_OK: input/spec.txt passed all checks', isError: false }
      }
      throw new Error('Unexpected tool call: ' + call.name)
    },
    llmComplete: async (payload, options) => {
      const role = options?.role ?? 'unknown'
      rolesVisited.push(role)

      // 1. Core fallback preplanner submits v2 root unit proposal
      if (role === 'preplanning') {
        return {
          responseId: 'resp_preplan_1',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{
              id: 'call_preplan_submit',
              type: 'function',
              function: {
                name: 'dynamic_context_submit',
                arguments: JSON.stringify({ proposal: makeRootV2Proposal(['host_verify']) }),
              },
            }],
          },
        }
      }

      // 2. Independent blueprint reviewer approves root seed
      if (role === 'reviewer') {
        return {
          responseId: 'resp_reviewer_1',
          finish: 'stop',
          text: JSON.stringify({ verdict: 'APPROVE', reason: 'Root v2 baseline preserves original user contract.' }),
        }
      }

      // 3. unit_router: PLAN on root, EXECUTE on child_verify
      if (role === 'unit_router') {
        const input = JSON.parse(payload.messages[1].content)
        if (input.unit.key === 'root') {
          return {
            responseId: 'resp_route_root',
            finish: 'stop',
            text: JSON.stringify({ action: 'PLAN', reason: 'Expand root into a dedicated verification child unit.' }),
          }
        }
        return {
          responseId: 'resp_route_child',
          finish: 'stop',
          text: JSON.stringify({ action: 'EXECUTE', reason: 'Execute leaf verification unit directly.' }),
        }
      }

      // 4. unit_planner expands root into child_verify
      if (role === 'unit_planner') {
        const input = JSON.parse(payload.messages[1].content)
        const parentKey = input.blueprint.value.scope.key
        const evidence = [{
          source: input.blueprint.source,
          sha256: input.blueprint.sha256,
          path: '/scope/key',
          quote: parentKey,
        }]
        const proposal = {
          action: 'REVISE',
          terminal: 'child_verify',
          nodes: [
            { key: 'child_verify', parent: parentKey, kind: 'unit', label: 'Verify Input Spec' },
          ],
          edges: [],
          contextGraph: {
            nodes: [],
            bindings: [
              {
                unit: 'child_verify',
                instruction: 'Run host_verify on input/spec.txt and submit execution report.',
                contexts: ['spec_fact'],
                inheritReports: [],
                tools: ['host_verify'],
                completion: { kind: 'report' },
                baseline: {
                  conditions: ['input/spec.txt available'],
                  objective: 'Verify input/spec.txt',
                  executionCriteria: ['Invoke host_verify'],
                  acceptanceCriteria: ['VERIFIED_OK observed in tool receipt'],
                  facts: ['spec_fact'],
                },
              },
            ],
          },
          modifications: [
            { path: '/taskGraph/terminal', reason: 'Select child_verify as direct terminal of root.', evidence },
            { path: '/taskGraph/nodes/child_verify', reason: 'Add direct child unit for verification.', evidence },
            { path: '/contextGraph/bindings/child_verify', reason: 'Bind spec_fact and host_verify to child_verify.', evidence },
          ],
        }
        return {
          responseId: 'resp_planner_1',
          finish: 'stop',
          text: JSON.stringify(proposal),
        }
      }

      // 5. unit_plan_audit approves child plan
      if (role === 'unit_plan_audit') {
        return {
          responseId: 'resp_plan_audit_1',
          finish: 'stop',
          text: JSON.stringify({ verdict: 'APPROVE', reason: 'Child unit plan is minimal, bounded, and verifiable.', issues: [] }),
        }
      }

      // 6. executor runs host_verify then submits structured PASS execution report via REPORT_GENERATE
      if (role === 'executor') {
        executorStep++
        if (executorStep === 1) {
          return {
            responseId: 'resp_exec_1',
            finish: 'tool_calls',
            message: {
              role: 'assistant',
              content: null,
              tool_calls: [{
                id: 'call_verify_1',
                type: 'function',
                function: { name: 'host_verify', arguments: JSON.stringify({ target: 'input/spec.txt' }) },
              }],
            },
          }
        }
        const reportObj = {
          outcome: 'PASS',
          summary: 'Verified input/spec.txt with host_verify; VERIFIED_OK observed.',
          artifacts: [],
          executionReport: {
            workHistory: ['Ran host_verify on input/spec.txt'],
            results: [{
              criterion: 'VERIFIED_OK observed in tool receipt',
              result: 'VERIFIED_OK: input/spec.txt passed all checks',
              artifactRefs: [],
              testIds: ['test_verify'],
            }],
            directories: [],
            tests: [{
              id: 'test_verify',
              criterion: 'VERIFIED_OK observed in tool receipt',
              status: 'PASS',
              expected: 'VERIFIED_OK',
              observed: 'VERIFIED_OK: input/spec.txt passed all checks',
              callId: 'call_verify_1',
              quote: 'VERIFIED_OK: input/spec.txt passed all checks',
            }],
            limitations: [],
            verification: [{
              requirementId: 'req_verify',
              status: 'VERIFIED',
              method: 'REAL_INTERFACE',
              target: 'input/spec.txt',
              environment: 'reference-memory-host',
              testIds: ['test_verify'],
              limits: [],
              conclusion: 'host_verify returned VERIFIED_OK',
            }],
          },
        }
        return {
          responseId: 'resp_exec_2',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{
              id: 'call_report_gen_1',
              type: 'function',
              function: { name: REPORT_GENERATE, arguments: JSON.stringify({ report: reportObj }) },
            }],
          },
        }
      }

      // 7. result_check accepts leaf execution report
      if (role === 'result_check') {
        return {
          responseId: 'resp_result_check_1',
          finish: 'stop',
          text: JSON.stringify({ verdict: 'ACCEPT', reason: 'Verified host_verify receipt matches criterion.', issues: [] }),
        }
      }

      // 8. unit_audit (GROUP_REVIEW on expanded root) cites child report and returns PASS
      if (role === 'unit_audit') {
        const input = JSON.parse(payload.messages[1].content)
        const childReport = input.reports[0]
        const childId = childReport.value.taskId
        const summaryQuote = childReport.value.result.summary
        return {
          responseId: 'resp_unit_audit_1',
          finish: 'stop',
          text: JSON.stringify({
            action: 'PASS',
            summary: 'Root unit satisfied via child_verify PASS.',
            goalCoverage: [{
              requirementId: 'req_verify',
              conclusion: 'SUPPORTED',
              reason: 'child_verify verified host_verify returned VERIFIED_OK.',
              evidence: [{
                source: childReport.source,
                sha256: childReport.sha256,
                path: '/result/summary',
                quote: summaryQuote,
              }],
            }],
            children: [{
              nodeId: childId,
              conclusion: 'SATISFIED',
              reason: 'child_verify passed with verified tool receipt.',
              evidence: [{
                source: childReport.source,
                sha256: childReport.sha256,
                path: '/result/summary',
                quote: summaryQuote,
              }],
            }],
            limitations: [],
          }),
        }
      }

      // 9. task_reporter produces final report citing audited evidence
      if (role === 'task_reporter') {
        const input = JSON.parse(payload.messages[1].content)
        const childReport = input.reports[0]
        const summaryQuote = childReport.value.result.summary
        return {
          responseId: 'resp_task_reporter_1',
          finish: 'stop',
          text: JSON.stringify({
            title: 'Zero-DSH End-to-End Verification Report',
            summary: 'All requirements verified and audited cleanly on pure memory host.',
            achievements: ['Completed root planning, child execution, result check, and root audit'],
            limitations: [],
            verification: ['host_verify returned VERIFIED_OK'],
            nextSteps: [],
            evidence: [{
              source: childReport.source,
              sha256: childReport.sha256,
              path: '/result/summary',
              quote: summaryQuote,
            }],
          }),
        }
      }

      throw new Error('Unhandled LLM role in E2E test 1: ' + role)
    },
  })

  // Attach askUser capability returning 'auto_start'
  const hostWithAsk = {
    ...ref.host,
    capabilities: { ...ref.host.capabilities, userQuestions: true },
    session: {
      ...ref.host.session,
      askUser: async () => ({ selected: ['auto_start'] }),
    },
  }

  const engine = new UnitFlowEngine({
    host: hostWithAsk,
    config: makeEngineConfig(),
    unitWorkflowVersion: 2,
  })
  engine.controller = sessionId
  const orchestrator = new UnitFlowOrchestrator(engine)
  const specs = createControlToolSpecs(engine, orchestrator)
  const toolByName = Object.fromEntries(specs.map(s => [s.name, s]))

  // Verify declarative control tools exist and work before start
  assert.ok(toolByName.dynamic_context_status)
  assert.ok(toolByName.dynamic_context_workflow)
  const initialStatus = await toolByName.dynamic_context_status.execute({}, { sessionId })
  assert.equal(initialStatus.revision, 0)

  // Start workflow via dynamic_context_workflow control tool -> configures 'auto_start' and queues drive
  const startRes = await toolByName.dynamic_context_workflow.execute({ action: 'start' }, { sessionId })
  assert.equal(startRes.phase, 'PREPLANNING_QUEUED')
  assert.equal(startRes.afterPlanning, 'auto_start')

  // Drive the entire workflow autonomously to COMPLETE!
  await orchestrator.drive(sessionId)

  // Verify final lifecycle & graph status via control tools
  const wfStatus = await toolByName.dynamic_context_workflow.execute({ action: 'status' }, { sessionId })
  assert.equal(wfStatus.phase, 'COMPLETE')
  assert.equal(wfStatus.rootOutcome, 'PASS')

  const engineStatus = await toolByName.dynamic_context_status.execute({}, { sessionId })
  assert.equal(engineStatus.taskGraph.goalReached, true)
  assert.equal(engineStatus.taskGraph.rootOutcome, 'PASS')
  assert.ok(engineStatus.supervision.finalReport)
  assert.equal(engineStatus.supervision.finalReport.title, 'Zero-DSH End-to-End Verification Report')

  // Verify every stage ran in exact order and host_verify executed once
  assert.deepEqual(verifyCalls, [{ target: 'input/spec.txt' }])
  assert.deepEqual(rolesVisited, [
    'preplanning',
    'reviewer',
    'unit_router',     // root -> PLAN
    'unit_planner',    // expand root -> child_verify
    'unit_plan_audit', // approve child plan
    'unit_router',     // child_verify -> EXECUTE
    'executor',        // turn 1: host_verify
    'executor',        // turn 2: REPORT_GENERATE
    'result_check',    // accept child_verify report
    'unit_audit',      // GROUP_REVIEW on root -> PASS
    'task_reporter',   // FINAL_REPORT -> published
  ])

  // Verify final report was published to host.ui.publishText
  assert.ok(ref.publishedTexts.some(p => p.meta.stage === 'task_reporter' && p.text.includes('Zero-DSH End-to-End Verification Report')))

  // Verify engine.close() drains cleanly
  await engine.close()
  assert.equal(engine.closed, true)
})

test('End-to-End Mid-Flight UserGuidanceCoordinator: update_fact, progress_reporter, reply + direct EXECUTE -> COMPLETE', async () => {
  const sessionId = 'session_e2e_guidance'
  const rolesVisited = []
  let executorTurn = 0
  let orchestratorRef = null
  let engineRef = null
  let guidanceInjected = false

  const ref = createReferenceHost({
    capabilities: { nativePreplanner: false, userQuestions: true },
    nativeTools: [
      {
        name: 'host_verify',
        description: 'Run host verification.',
        parameters: {
          type: 'object',
          properties: { note: { type: 'string' } },
          required: ['note'],
          additionalProperties: false,
        },
      },
    ],
    sessionUserMessages: [
      { id: 'u_orig', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Run direct root verification.' }] },
    ],
    toolExecutor: async call => {
      if (call.name === 'host_verify') {
        // Mid-flight: inject 3 real user guidance messages while the executor is running!
        // Durable loop will pause cleanly at the boundary, hand over to UserGuidanceCoordinator,
        // process update_fact + progress_reporter + reply, then resume the attempt cleanly!
        if (!guidanceInjected) {
          guidanceInjected = true
          orchestratorRef.onUserMessage(sessionId, {
            id: 'msg_guid_fact',
            role: 'user',
            source: { kind: 'user' },
            content: [{ type: 'text', text: 'Update spec: Target specification v2 strict mode' }],
          })
          orchestratorRef.onUserMessage(sessionId, {
            id: 'msg_guid_progress',
            role: 'user',
            source: { kind: 'user' },
            content: [{ type: 'text', text: 'Please give me an interim progress report right now.' }],
          })
          orchestratorRef.onUserMessage(sessionId, {
            id: 'msg_guid_reply',
            role: 'user',
            source: { kind: 'user' },
            content: [{ type: 'text', text: 'Thanks, just confirming you saw this note.' }],
          })
        }
        return { content: 'VERIFIED_OK: direct root check passed', isError: false }
      }
      throw new Error('Unexpected tool: ' + call.name)
    },
    llmComplete: async (payload, options) => {
      const role = options?.role ?? 'unknown'
      rolesVisited.push(role)

      if (role === 'preplanning') {
        return {
          responseId: 'g_preplan',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{
              id: 'call_preplan_g',
              type: 'function',
              function: {
                name: 'dynamic_context_submit',
                arguments: JSON.stringify({ proposal: makeRootV2Proposal(['host_verify']) }),
              },
            }],
          },
        }
      }

      if (role === 'reviewer') {
        return {
          responseId: 'g_reviewer',
          finish: 'stop',
          text: JSON.stringify({ verdict: 'APPROVE', reason: 'Root baseline approved.' }),
        }
      }

      if (role === 'unit_router') {
        // Choose EXECUTE directly on root unit!
        return {
          responseId: 'g_router',
          finish: 'stop',
          text: JSON.stringify({ action: 'EXECUTE', reason: 'Single unit can execute directly.' }),
        }
      }

      if (role === 'executor') {
        executorTurn++
        if (executorTurn === 1) {
          return {
            responseId: 'g_exec_1',
            finish: 'tool_calls',
            message: {
              role: 'assistant',
              content: null,
              tool_calls: [{
                id: 'call_gv_1',
                type: 'function',
                function: { name: 'host_verify', arguments: JSON.stringify({ note: 'initial-check' }) },
              }],
            },
          }
        }
        // Turn 2 runs AFTER guidance handover resumed the attempt!
        const reportObj = {
          outcome: 'PASS',
          summary: 'Direct root verified under updated v2 spec.',
          artifacts: [],
          executionReport: {
            workHistory: ['Ran host_verify and applied mid-flight guidance'],
            results: [{
              criterion: 'Verified PASS output observed',
              result: 'VERIFIED_OK: direct root check passed',
              artifactRefs: [],
              testIds: ['test_direct'],
            }],
            directories: [],
            tests: [{
              id: 'test_direct',
              criterion: 'Verified PASS output observed',
              status: 'PASS',
              expected: 'VERIFIED_OK',
              observed: 'VERIFIED_OK: direct root check passed',
              callId: 'call_gv_1',
              quote: 'VERIFIED_OK: direct root check passed',
            }],
            limitations: [],
            verification: [{
              requirementId: 'req_verify',
              status: 'VERIFIED',
              method: 'REAL_INTERFACE',
              target: 'direct-root',
              environment: 'reference-memory-host',
              testIds: ['test_direct'],
              limits: [],
              conclusion: 'host_verify returned VERIFIED_OK',
            }],
          },
        }
        return {
          responseId: 'g_exec_2',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{
              id: 'call_g_report',
              type: 'function',
              function: { name: REPORT_GENERATE, arguments: JSON.stringify({ report: reportObj }) },
            }],
          },
        }
      }

      if (role === 'guidance_intake') {
        const input = JSON.parse(payload.messages[1].content)
        const msgId = input.originalUserGuidance.id
        const rootId = input.graph.nodes[0].id
        if (msgId === 'msg_guid_fact') {
          return {
            responseId: 'g_intake_fact',
            finish: 'stop',
            text: JSON.stringify({
              level: 'unit',
              intent: 'Update bound spec_fact to v2 strict mode.',
              targets: [rootId],
              conditions: ['Use exact text from user message'],
              changes: ['fact'],
              needsClarification: false,
            }),
          }
        }
        if (msgId === 'msg_guid_progress') {
          return {
            responseId: 'g_intake_progress',
            finish: 'stop',
            text: JSON.stringify({
              level: 'information',
              intent: 'Provide interim progress report.',
              targets: [],
              conditions: [],
              changes: ['report'],
              needsClarification: false,
            }),
          }
        }
        return {
          responseId: 'g_intake_reply',
          finish: 'stop',
          text: JSON.stringify({
            level: 'information',
            intent: 'Acknowledge user confirmation note.',
            targets: [],
            conditions: [],
            changes: ['clarification'],
            needsClarification: false,
          }),
        }
      }

      if (role === 'guidance_router') {
        const input = JSON.parse(payload.messages[1].content)
        const msgId = input.originalUserGuidance.id
        if (msgId === 'msg_guid_fact') {
          const factEntry = input.factIndex[0]
          return {
            responseId: 'g_route_fact',
            finish: 'stop',
            text: JSON.stringify({
              action: 'update_fact',
              summary: 'Updated spec_fact to Target specification v2 strict mode.',
              fact: {
                scopeId: factEntry.scopeId,
                id: factEntry.id,
                expectedRevision: factEntry.revision,
                content: 'Target specification v2 strict mode',
              },
              supersedes: [],
              jobs: [],
            }),
          }
        }
        if (msgId === 'msg_guid_progress') {
          return {
            responseId: 'g_route_progress',
            finish: 'stop',
            text: JSON.stringify({
              action: 'dispatch',
              summary: 'Dispatching interim progress reporter.',
              supersedes: [],
              jobs: [{
                role: 'progress_reporter',
                instruction: 'Report current progress at safe boundary.',
                when: 'now',
              }],
            }),
          }
        }
        return {
          responseId: 'g_route_reply',
          finish: 'stop',
          text: JSON.stringify({
            action: 'reply',
            summary: 'Confirmed receipt of your note; continuing execution.',
            supersedes: [],
            jobs: [],
          }),
        }
      }

      if (role === 'progress_reporter') {
        const input = JSON.parse(payload.messages[1].content)
        const snap = input.snapshot
        const rootNode = snap.value.taskGraph.nodes[0]
        return {
          responseId: 'g_progress_rep',
          finish: 'stop',
          text: JSON.stringify({
            kind: 'interim',
            summary: 'Root unit is actively executing after initial verification tool call.',
            completed: [],
            inProgress: [{
              nodeId: rootNode.id,
              summary: 'Root Delivery Unit is ACTIVE.',
              evidence: [{
                source: snap.source,
                sha256: snap.sha256,
                path: '/qualification',
                quote: snap.value.qualification,
              }],
            }],
            blocked: [],
            remaining: [],
            verification: [],
            limitations: ['Execution not yet finalized'],
          }),
        }
      }

      if (role === 'result_check') {
        return {
          responseId: 'g_rc',
          finish: 'stop',
          text: JSON.stringify({ verdict: 'ACCEPT', reason: 'Direct root execution verified.', issues: [] }),
        }
      }

      if (role === 'task_reporter') {
        const input = JSON.parse(payload.messages[1].content)
        const rep = input.reports[0]
        return {
          responseId: 'g_final_rep',
          finish: 'stop',
          text: JSON.stringify({
            title: 'Direct Root Completion Report',
            summary: 'Root unit executed directly and incorporated mid-flight user guidance.',
            achievements: ['Updated spec_fact from user guidance', 'Delivered interim progress report', 'Verified direct root execution'],
            limitations: [],
            verification: ['host_verify passed'],
            nextSteps: [],
            evidence: [{
              source: rep.source,
              sha256: rep.sha256,
              path: '/result/summary',
              quote: rep.value.result.summary,
            }],
          }),
        }
      }

      throw new Error('Unhandled role in guidance E2E test: ' + role)
    },
  })

  const hostWithAsk = {
    ...ref.host,
    capabilities: { ...ref.host.capabilities, userQuestions: true },
    session: {
      ...ref.host.session,
      askUser: async () => ({ selected: ['auto_start'] }),
    },
  }

  const engine = new UnitFlowEngine({
    host: hostWithAsk,
    config: makeEngineConfig(),
    unitWorkflowVersion: 2,
  })
  engine.controller = sessionId
  const orchestrator = new UnitFlowOrchestrator(engine)
  engineRef = engine
  orchestratorRef = orchestrator

  // Start and drive!
  await orchestrator.control(sessionId, 'start')
  await orchestrator.drive(sessionId)

  // Verify workflow completed cleanly AFTER handling all 3 mid-flight user guidances!
  const finalLifecycle = orchestrator.status(sessionId)
  assert.equal(finalLifecycle.phase, 'COMPLETE')
  assert.equal(finalLifecycle.rootOutcome, 'PASS')

  // Verify user fact update was applied to sharedContextHistory
  const finalGraphState = engineRef.graph.read()
  assert.equal(finalGraphState.sharedContextHistory.length, 1)
  assert.equal(finalGraphState.sharedContextHistory[0].authority, 'user-guidance')
  assert.equal(finalGraphState.sharedContextHistory[0].content, 'Target specification v2 strict mode')

  // Verify progress_reporter, guidance_router reply, and task_reporter all published to host.ui.publishText
  assert.ok(ref.publishedTexts.some(p => p.meta.stage === 'progress_reporter' && p.text.includes('阶段执行报告')))
  assert.ok(ref.publishedTexts.some(p => p.meta.stage === 'guidance_router' && p.text.includes('Confirmed receipt of your note')))
  assert.ok(ref.publishedTexts.some(p => p.meta.stage === 'task_reporter' && p.text.includes('Direct Root Completion Report')))

  // Verify guidance roles actually ran mid-flight before executor turn 2!
  assert.ok(rolesVisited.includes('guidance_intake'))
  assert.ok(rolesVisited.includes('guidance_router'))
  assert.ok(rolesVisited.includes('progress_reporter'))
  assert.equal(executorTurn, 2)

  await engine.close()
  assert.equal(engine.closed, true)
})

test('End-to-End Control Tool Specs: await_approval -> WAITING_PLAN_APPROVAL -> approve -> pause -> continue -> COMPLETE', async () => {
  const sessionId = 'session_e2e_approval'
  let askCount = 0

  const ref = createReferenceHost({
    capabilities: { nativePreplanner: false, userQuestions: true },
    nativeTools: [
      {
        name: 'host_verify',
        description: 'Verify target.',
        parameters: { type: 'object', properties: {}, additionalProperties: false },
      },
    ],
    sessionUserMessages: [
      { id: 'u_appr', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Plan first, ask my approval, then execute.' }] },
    ],
    toolExecutor: async () => ({ content: 'VERIFIED_OK: approved run', isError: false }),
    llmComplete: async (payload, options) => {
      const role = options?.role
      if (role === 'preplanning') {
        return {
          responseId: 'a_pre',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{
              id: 'call_a_sub',
              type: 'function',
              function: {
                name: 'dynamic_context_submit',
                arguments: JSON.stringify({ proposal: makeRootV2Proposal(['host_verify']) }),
              },
            }],
          },
        }
      }
      if (role === 'reviewer') {
        return { responseId: 'a_rev', finish: 'stop', text: JSON.stringify({ verdict: 'APPROVE', reason: 'Approved.' }) }
      }
      if (role === 'unit_router') {
        return { responseId: 'a_route', finish: 'stop', text: JSON.stringify({ action: 'EXECUTE', reason: 'Execute directly.' }) }
      }
      if (role === 'executor') {
        if (payload.messages.length === 2) {
          return {
            responseId: 'a_exec1',
            finish: 'tool_calls',
            message: {
              role: 'assistant',
              content: null,
              tool_calls: [{ id: 'call_av1', type: 'function', function: { name: 'host_verify', arguments: '{}' } }],
            },
          }
        }
        return {
          responseId: 'a_exec2',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{
              id: 'call_arep',
              type: 'function',
              function: {
                name: REPORT_GENERATE,
                arguments: JSON.stringify({
                  report: {
                    outcome: 'PASS',
                    summary: 'Approved execution verified.',
                    artifacts: [],
                    executionReport: {
                      workHistory: ['Ran host_verify'],
                      results: [{ criterion: 'Verified PASS output observed', result: 'VERIFIED_OK: approved run', artifactRefs: [], testIds: ['test_a'] }],
                      directories: [],
                      tests: [{ id: 'test_a', criterion: 'Verified PASS output observed', status: 'PASS', expected: 'VERIFIED_OK', observed: 'VERIFIED_OK: approved run', callId: 'call_av1', quote: 'VERIFIED_OK: approved run' }],
                      limitations: [],
                      verification: [{ requirementId: 'req_verify', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'root', environment: 'memory', testIds: ['test_a'], limits: [], conclusion: 'Passed' }],
                    },
                  },
                }),
              },
            }],
          },
        }
      }
      if (role === 'result_check') {
        return { responseId: 'a_rc', finish: 'stop', text: JSON.stringify({ verdict: 'ACCEPT', reason: 'Accepted.', issues: [] }) }
      }
      if (role === 'task_reporter') {
        const input = JSON.parse(payload.messages[1].content)
        const rep = input.reports[0]
        return {
          responseId: 'a_tr',
          finish: 'stop',
          text: JSON.stringify({
            title: 'Approved Workflow Report',
            summary: 'Executed cleanly after user approval.',
            achievements: ['Approved and completed'],
            limitations: [],
            verification: ['host_verify passed'],
            nextSteps: [],
            evidence: [{ source: rep.source, sha256: rep.sha256, path: '/result/summary', quote: rep.value.result.summary }],
          }),
        }
      }
      throw new Error('Unhandled role: ' + role)
    },
  })

  const hostWithAsk = {
    ...ref.host,
    capabilities: { ...ref.host.capabilities, userQuestions: true },
    session: {
      ...ref.host.session,
      askUser: async (_sid, meta) => {
        askCount++
        if (meta.id === 'dynamic-context-execution') return { selected: ['await_approval'] }
        if (meta.id === 'dynamic-context-plan-approval') return { selected: ['approve'] }
        return null
      },
    },
  }

  const engine = new UnitFlowEngine({
    host: hostWithAsk,
    config: makeEngineConfig(),
    unitWorkflowVersion: 2,
  })
  engine.controller = sessionId
  const orchestrator = new UnitFlowOrchestrator(engine)
  const specs = createControlToolSpecs(engine, orchestrator)
  const toolByName = Object.fromEntries(specs.map(s => [s.name, s]))

  // 1. Start -> chooses await_approval
  const started = await toolByName.dynamic_context_workflow.execute({ action: 'start' }, { sessionId })
  assert.equal(started.afterPlanning, 'await_approval')

  // 2. First drive commits plan + runs root routeOnly -> stops at WAITING_PLAN_APPROVAL!
  await orchestrator.drive(sessionId)
  const waiting = await toolByName.dynamic_context_workflow.execute({ action: 'status' }, { sessionId })
  assert.equal(waiting.phase, 'WAITING_PLAN_APPROVAL')
  assert.equal(orchestrator.executionView(sessionId).state, 'waiting')

  // Attempting 'continue' before 'approve' directs caller to action: 'approve'
  const contBeforeApprove = await toolByName.dynamic_context_workflow.execute({ action: 'continue' }, { sessionId })
  assert.equal(contBeforeApprove.nextTool, 'dynamic_context_workflow')
  assert.deepEqual(contBeforeApprove.arguments, { action: 'approve' })

  // 3. Approve plan -> transitions to PLAN_COMMITTED & queues execution
  const approved = await toolByName.dynamic_context_workflow.execute({ action: 'approve' }, { sessionId })
  assert.equal(approved.phase, 'PLAN_COMMITTED')
  assert.equal(askCount, 2)

  // 4. Pause before driving -> transitions to PAUSED (normal)
  const paused = await toolByName.dynamic_context_workflow.execute({ action: 'pause' }, { sessionId })
  assert.equal(paused.phase, 'PAUSED')
  assert.equal(orchestrator.executionView(sessionId).state, 'paused')

  // 5. Continue + drive -> completes cleanly!
  await toolByName.dynamic_context_workflow.execute({ action: 'continue' }, { sessionId })
  await orchestrator.drive(sessionId)
  const done = await toolByName.dynamic_context_workflow.execute({ action: 'status' }, { sessionId })
  assert.equal(done.phase, 'COMPLETE')
  assert.equal(done.rootOutcome, 'PASS')
  assert.equal(orchestrator.executionView(sessionId).state, 'complete')

  await engine.close()
  assert.equal(engine.closed, true)
})

test('[P1 #6] Non-hierarchical dual-graph with supervisionContext=reports enters REVISE after plan_check=REVIEW_REQUIRED and runs updater & reviewer cleanly without ReferenceError', async () => {
  for (const mode of ['NO_CHANGE', 'COMMIT']) {
    const rolesSeen = []
    let updaterPlanningFact = null

    const ref = createReferenceHost({
      storageIdentity: `memory://flat-revise-${mode}`,
      nativeTools: [
        {
          name: 'host_verify',
          description: 'Run verification check.',
          parameters: { type: 'object', properties: {}, additionalProperties: false },
        },
      ],
      toolExecutor: async () => ({ content: 'CHECK_OK: flat leaf verified', isError: false }),
      llmComplete: async (payload, options) => {
        const role = options?.role
        rolesSeen.push(role)

        if (role === 'executor') {
          if (payload.messages.length === 2) {
            return {
              responseId: `flat_exec1_${mode}`,
              finish: 'tool_calls',
              message: {
                role: 'assistant',
                content: null,
                tool_calls: [{ id: 'call_flat_v1', type: 'function', function: { name: 'host_verify', arguments: '{}' } }],
              },
            }
          }
          return {
            responseId: `flat_exec2_${mode}`,
            finish: 'tool_calls',
            message: {
              role: 'assistant',
              content: null,
              tool_calls: [{
                id: 'call_flat_rep',
                type: 'function',
                function: {
                  name: REPORT_GENERATE,
                  arguments: JSON.stringify({
                    report: {
                      outcome: 'COMPLETE',
                      summary: 'Completed leaf_a and observed CHECK_OK.',
                      artifacts: [],
                      executionReport: {
                        workHistory: ['Ran host_verify'],
                        results: [{ criterion: 'Verify leaf_a', result: 'CHECK_OK: flat leaf verified', artifactRefs: [], testIds: ['t_flat'] }],
                        directories: [],
                        tests: [{ id: 't_flat', criterion: 'Verify leaf_a', status: 'PASS', expected: 'CHECK_OK', observed: 'CHECK_OK: flat leaf verified', callId: 'call_flat_v1', quote: 'CHECK_OK: flat leaf verified' }],
                        limitations: [],
                      },
                    },
                  }),
                },
              }],
            },
          }
        }

        if (role === 'result_check') {
          return {
            responseId: `flat_rc_${mode}`,
            finish: 'stop',
            text: JSON.stringify({ verdict: 'ACCEPT', reason: 'Verified flat execution report.', issues: [] }),
          }
        }

        if (role === 'plan_check') {
          return {
            responseId: `flat_pc_${mode}`,
            finish: 'stop',
            text: JSON.stringify({ verdict: 'REVIEW_REQUIRED' }),
          }
        }

        if (role === 'updater') {
          const input = JSON.parse(payload.messages[1].content)
          const planningFact = (input.facts ?? []).find(f => f.id === 'planning')
          assert.ok(planningFact, 'Expected planning fact from currentPlanningRecord(state)')
          updaterPlanningFact = JSON.parse(planningFact.text)
          assert.equal(updaterPlanningFact.report.understanding, 'Flat dual-graph test plan.')

          if (mode === 'NO_CHANGE') {
            return {
              responseId: 'flat_upd_nc',
              finish: 'stop',
              text: JSON.stringify({
                disposition: 'NO_CHANGE',
                trigger: 'NONE',
                reason: 'Existing flat dual-graph remains valid after leaf_a.',
                evidenceIds: ['fact_0'],
                taskGraph: null,
                contextGraph: null,
                coverage: [],
                retirements: [],
                invalidateReports: [],
                modificationReport: { summary: 'No changes required.', changes: [] },
              }),
            }
          }

          // COMMIT path: refine leaf_b instruction cleanly
          const snap = input.snapshot
          const nextTaskGraph = structuredClone(snap.taskGraph)
          const nextContextGraph = {
            nodes: snap.contextGraph.nodes.map(n => ({ key: n.key, retain: true, sha256: snap.contextHashes[n.key] })),
            bindings: snap.contextGraph.bindings.map(b =>
              b.task === 'leaf_b' ? { ...b, instruction: 'Execute leaf_b using verified leaf_a findings.' } : b,
            ),
          }
          return {
            responseId: 'flat_upd_rev',
            finish: 'stop',
            text: JSON.stringify({
              disposition: 'REVISE',
              trigger: 'CONTEXT_GAP',
              reason: 'Clarify leaf_b instruction after leaf_a observation.',
              evidenceIds: ['fact_0', 'planning'],
              taskGraph: nextTaskGraph,
              contextGraph: nextContextGraph,
              coverage: [{ requirement: 'req_verify', tasks: ['leaf_a', 'leaf_b'] }],
              retirements: [],
              invalidateReports: [],
              modificationReport: {
                summary: 'Refined leaf_b instruction based on leaf_a result.',
                changes: [{
                  path: '/contextGraph/bindings/leaf_b/instruction',
                  why: 'Incorporate leaf_a verified findings into leaf_b instruction.',
                  evidence: [{ factId: 'fact_0', pointer: '/summary', quote: 'Completed leaf_a and observed CHECK_OK.' }],
                }],
              },
            }),
          }
        }

        if (role === 'reviewer') {
          return {
            responseId: `flat_rev_${mode}`,
            finish: 'stop',
            text: JSON.stringify({
              verdict: 'APPROVE',
              reason: 'Minimal safe instruction refinement preserving all history and contract requirements.',
              violations: [],
              issues: [],
            }),
          }
        }

        throw new Error(`Unhandled role ${role} in flat REVISE test (${mode})`)
      },
    })

    const engine = new UnitFlowEngine({
      host: ref.host,
      config: makeEngineConfig(),
    })

    // Non-hierarchical dual-graph (no taskGraph.hierarchy)
    engine.submit({
      planningReport: {
        understanding: 'Flat dual-graph test plan.',
        assumptions: ['Memory workspace'],
        design: 'leaf_a followed by leaf_b',
        acceptanceStrategy: 'Verify leaf_a and leaf_b via host_verify',
      },
      taskGraph: {
        title: 'Flat Supervised Dual-Graph',
        nodes: [
          { key: 'root', kind: 'container', label: 'Root' },
          { key: 'leaf_a', kind: 'leaf', label: 'Leaf A', parent: 'root' },
          { key: 'leaf_b', kind: 'leaf', label: 'Leaf B', parent: 'root' },
        ],
        edges: [{ kind: 'prerequisite', from: 'leaf_a', to: 'leaf_b' }],
      },
      contextGraph: {
        nodes: [{ key: 'f_flat', content: 'Flat baseline fact', parents: [] }],
        bindings: [
          { task: 'leaf_a', instruction: 'Run host_verify for leaf_a', contexts: ['f_flat'], inheritReports: [], tools: ['host_verify'], completion: { kind: 'report' } },
          { task: 'leaf_b', instruction: 'Run leaf_b', contexts: ['f_flat'], inheritReports: ['leaf_a'], tools: [], completion: { kind: 'report' } },
        ],
      },
    })

    const res = await engine.runNext({ expectedRevision: 1, choice: 0 })
    assert.equal(res.status, 'RESULT_COMMITTED')
    assert.equal(res.plan, mode === 'NO_CHANGE' ? 'NO_CHANGE' : 'COMMITTED')
    assert.ok(updaterPlanningFact)
    assert.ok(rolesSeen.includes('plan_check'))
    assert.ok(rolesSeen.includes('updater'))
    if (mode === 'COMMIT') assert.ok(rolesSeen.includes('reviewer'))
    assert.equal(engine.graph.read().supervision.phase, 'READY')
    await engine.close()
  }
})

test('[P1 #7] Core single-owner preplanning contract owns plannerSessionId, historySnapshot, PREPLANNING lifecycle save, draft.prepare, and canonical receipt construction', async () => {
  const sessionId = 'session_single_owner_preplan'
  let observedSpec = null
  let lifecycleDuringAdapter = null
  let draftPrepareCalls = 0
  let engineRef = null
  let orchestratorRef = null

  const rootProposal = makeRootV2Proposal(['host_verify'])

  const ref = createReferenceHost({
    capabilities: { nativePreplanner: true, userQuestions: true },
    sessionHistory: [
      { seq: 1, type: 'user/message', data: { message: { id: 'h1', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Earlier discussion context' }] } } },
    ],
    sessionUserMessages: [
      { id: 'u_pre1', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Plan the workflow cleanly.' }] },
    ],
    askUser: async () => ({ selected: ['auto_start'] }),
    runPreplanner: async spec => {
      observedSpec = spec
      lifecycleDuringAdapter = orchestratorRef.record(sessionId)
      spec.onClarification({
        callId: 'q_1',
        questionId: 'scope',
        question: 'Use strict mode?',
        selected: ['yes'],
      })
      // Clean adapter returns raw { sessionId, committed, proposal } WITHOUT receipt!
      return {
        sessionId: spec.plannerSessionId,
        committed: true,
        proposal: rootProposal,
        reason: 'completed',
      }
    },
  })

  const engine = new UnitFlowEngine({
    host: ref.host,
    config: makeEngineConfig(),
    unitWorkflowVersion: 2,
  })
  engine.controller = sessionId
  const orchestrator = new UnitFlowOrchestrator(engine)
  engineRef = engine
  orchestratorRef = orchestrator

  await orchestrator.control(sessionId, 'start')

  // 1. Draft mode: Core generates plannerSessionId, saves PREPLANNING BEFORE calling runPreplanner,
  //    creates historySnapshot, calls draft.prepare, and builds canonical receipt!
  const draft = {
    id: 'draft_req_1',
    prepare(proposal) {
      draftPrepareCalls++
      return proposal
    },
  }
  const draftResult = await runPreplanning({
    orchestrator,
    agent: sessionId,
    runner: engine,
    draft,
  })

  assert.match(observedSpec.plannerSessionId, /^planner-[0-9a-f-]+$/)
  assert.equal(lifecycleDuringAdapter.phase, 'PREPLANNING')
  assert.equal(lifecycleDuringAdapter.plannerSessionId, observedSpec.plannerSessionId)
  assert.equal(observedSpec.sessionId, sessionId)
  assert.ok(typeof observedSpec.systemPrompt === 'string' && observedSpec.systemPrompt.length > 0)
  assert.ok(typeof observedSpec.userPrompt === 'string' && observedSpec.userPrompt.includes('Plan the workflow cleanly.'))
  assert.ok(observedSpec.planningContract)
  assert.ok(observedSpec.historySnapshot)
  assert.equal(observedSpec.historySnapshot.descriptor.plannerSessionId, observedSpec.plannerSessionId)
  assert.equal(observedSpec.runner, undefined)
  assert.equal(observedSpec.orchestrator, undefined)
  assert.equal(observedSpec.coreManaged, true)
  assert.equal(observedSpec.lifecycleSaved, true)
  assert.equal(typeof observedSpec.validateSubmission, 'function')
  assert.ok(Object.isFrozen(observedSpec.preplanningContext))
  assert.equal(observedSpec.preplanningContext.workflowId, engine.workflowId)
  assert.equal(observedSpec.preplanningContext.config, engine.config)
  assert.equal(observedSpec.preplanningContext.roleDirectory, engine.roleDirectory)
  assert.equal(observedSpec.preplanningContext.rolePrompts, engine.rolePrompts)
  assert.equal(observedSpec.preplanningContext.roleTools, engine.roleTools)
  assert.equal(observedSpec.preplanningContext.roleModels, engine.roleModels)
  assert.equal(observedSpec.preplanningContext.toolErrorPolicy, engine.toolErrorPolicy)
  assert.ok(Object.isFrozen(observedSpec.preplanningContext.host))
  assert.equal(observedSpec.preplanningContext.host.storage.blobs, engine.host.storage.blobs)
  assert.equal(typeof observedSpec.preplanningContext.host.tools.catalog, 'function')
  assert.equal(observedSpec.preplanningContext.host.ui, undefined)
  assert.equal(observedSpec.preplanningContext.host.storage.openLedger, undefined)
  assert.equal(observedSpec.preplanningContext.host.session, undefined)
  assert.equal(typeof observedSpec.preplanningContext.graphRead, 'function')
  assert.equal(observedSpec.preplanningContext.submit, undefined)
  assert.equal(observedSpec.preplanningContext.graph, undefined)
  assert.equal(observedSpec.preplanningContext.orchestrator, undefined)
  assert.equal(draftPrepareCalls, 1)
  assert.equal(draftResult.committed, true)
  assert.equal(draftResult.receipt.sessionId, observedSpec.plannerSessionId)
  assert.match(draftResult.receipt.eventsChecksum, /^[a-f0-9]{64}$/)
  assert.ok(draftResult.receipt.clarifications)
  assert.equal(draftResult.receipt.clarifications.answers[0].questionId, 'scope')

  // 2. Re-invoking runPreplanning reuses the EXACT saved lifecycle.plannerSessionId!
  const firstPlannerSessionId = observedSpec.plannerSessionId
  await runPreplanning({ orchestrator, agent: sessionId, runner: engine, draft })
  assert.equal(observedSpec.plannerSessionId, firstPlannerSessionId)
  assert.equal(observedSpec.resuming, true)
  await engine.close()

  // 3. Non-draft mode via orchestrator.drive: raw { committed: true, proposal } -> PLAN_COMMITTED;
  //    raw { committed: false, reason: 'USER_CANCELLED' } -> PLANNING_INCOMPLETE
  const flatProposal = {
    planningReport: { understanding: 'Flat preplan', assumptions: [], design: 'Single leaf', acceptanceStrategy: 'Verify' },
    taskGraph: {
      title: 'Preplanned Flat Graph',
      nodes: [
        { key: 'root', kind: 'container', label: 'Root' },
        { key: 'work', kind: 'leaf', label: 'Work', parent: 'root' },
      ],
      edges: [],
    },
    contextGraph: {
      nodes: [],
      bindings: [{ task: 'work', instruction: 'Do work', contexts: [], inheritReports: [], tools: [], completion: { kind: 'report' } }],
    },
  }
  let attemptMode = 'INCOMPLETE'
  const ref2 = createReferenceHost({
    storageIdentity: 'memory://single-owner-nondraft',
    capabilities: { nativePreplanner: true, userQuestions: true },
    sessionUserMessages: [{ id: 'u2', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Build flat plan' }] }],
    askUser: async () => ({ selected: ['await_approval'] }),
    runPreplanner: async spec => {
      if (attemptMode === 'INCOMPLETE') {
        return { sessionId: spec.plannerSessionId, committed: false, reason: 'USER_CANCELLED' }
      }
      return { sessionId: spec.plannerSessionId, committed: true, proposal: flatProposal, reason: 'completed' }
    },
  })
  const engine2 = new UnitFlowEngine({ host: ref2.host, config: makeEngineConfig({ preplanningAcceptance: false }) })
  engine2.controller = 'sess_nondraft'
  const orch2 = new UnitFlowOrchestrator(engine2)
  await orch2.control('sess_nondraft', 'start')
  await orch2.drive('sess_nondraft')
  assert.equal(orch2.status('sess_nondraft').phase, 'PLANNING_INCOMPLETE')
  assert.equal(orch2.status('sess_nondraft').reason, 'USER_CANCELLED')
  const savedPid = orch2.record('sess_nondraft').plannerSessionId
  assert.match(savedPid, /^planner-[0-9a-f-]+$/)

  // Second attempt commits cleanly and reuses plannerSessionId
  attemptMode = 'COMMIT'
  await orch2.control('sess_nondraft', 'continue')
  await orch2.drive('sess_nondraft')
  assert.equal(orch2.status('sess_nondraft').phase, 'WAITING_PLAN_APPROVAL')
  assert.equal(orch2.record('sess_nondraft').plannerReceipt.sessionId, savedPid)
  assert.equal(engine2.graph.read().revision, 1)
  await engine2.close()

  // 4. Adversarial Codex counterexamples: Core MUST NEVER trust forged adapter receipts,
  //    wrong sessionId, empty events, or fake submitResultSeq!
  // 4a. Wrong sessionId -> throws PREPLANNING_SESSION_MISMATCH
  const refMismatch = createReferenceHost({
    storageIdentity: 'memory://single-owner-mismatch',
    capabilities: { nativePreplanner: true, userQuestions: true },
    sessionUserMessages: [{ id: 'u_bad1', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Adversarial session mismatch' }] }],
    askUser: async () => ({ selected: ['await_approval'] }),
    runPreplanner: async () => ({
      committed: true,
      sessionId: 'other-id',
      events: [],
      submitResultSeq: 17,
      receipt: { summary: 'fake' },
    }),
  })
  const engineMismatch = new UnitFlowEngine({ host: refMismatch.host, config: makeEngineConfig({ preplanningAcceptance: false }) })
  engineMismatch.controller = 'sess_bad1'
  const orchMismatch = new UnitFlowOrchestrator(engineMismatch)
  await orchMismatch.control('sess_bad1', 'start')
  await assert.rejects(
    () => runPreplanning({ orchestrator: orchMismatch, agent: 'sess_bad1', runner: engineMismatch }),
    { code: 'PREPLANNING_SESSION_MISMATCH' },
  )
  assert.equal(engineMismatch.graph.read(), null)
  await engineMismatch.close()

  // 4b. Matching sessionId, yet empty events + fake submitResultSeq: 17 + forged receipt -> committed: false in BOTH draft & non-draft
  const refFake = createReferenceHost({
    storageIdentity: 'memory://single-owner-fake',
    capabilities: { nativePreplanner: true, userQuestions: true },
    sessionUserMessages: [{ id: 'u_bad2', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Adversarial fake commit' }] }],
    askUser: async () => ({ selected: ['await_approval'] }),
    runPreplanner: async spec => ({
      committed: true,
      sessionId: spec.plannerSessionId,
      events: [],
      submitResultSeq: 17,
      receipt: { summary: 'fake' },
    }),
  })
  const engineFake = new UnitFlowEngine({ host: refFake.host, config: makeEngineConfig({ preplanningAcceptance: false }) })
  engineFake.controller = 'sess_bad2'
  const orchFake = new UnitFlowOrchestrator(engineFake)
  await orchFake.control('sess_bad2', 'start')
  const fakeDraftRes = await runPreplanning({
    orchestrator: orchFake,
    agent: 'sess_bad2',
    runner: engineFake,
    draft: { id: 'draft_fake', prepare: p => p },
  })
  assert.equal(fakeDraftRes.committed, false)
  assert.equal(fakeDraftRes.receipt, null)
  assert.equal(fakeDraftRes.reason, 'PREPLANNING_UNVERIFIED_SUBMISSION')

  const fakeNonDraftRes = await runPreplanning({
    orchestrator: orchFake,
    agent: 'sess_bad2',
    runner: engineFake,
  })
  assert.equal(fakeNonDraftRes.committed, false)
  assert.equal(fakeNonDraftRes.receipt, null)
  assert.equal(fakeNonDraftRes.reason, 'PREPLANNING_UNVERIFIED_SUBMISSION')
  assert.equal(engineFake.graph.read(), null)

  await orchFake.drive('sess_bad2')
  assert.equal(orchFake.status('sess_bad2').phase, 'PLANNING_INCOMPLETE')
  assert.equal(orchFake.status('sess_bad2').reason, 'PREPLANNING_UNVERIFIED_SUBMISSION')
  assert.equal(engineFake.graph.read(), null)
  await engineFake.close()

  // 4c. Matching sessionId + valid proposal YET empty events / fake submitResultSeq: 17 -> rejected BEFORE committing graph
  const refFakeWithProposal = createReferenceHost({
    storageIdentity: 'memory://single-owner-fake-prop',
    capabilities: { nativePreplanner: true, userQuestions: true },
    sessionUserMessages: [{ id: 'u_bad3', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Adversarial fake seq' }] }],
    askUser: async () => ({ selected: ['await_approval'] }),
    runPreplanner: async spec => ({
      committed: true,
      sessionId: spec.plannerSessionId,
      proposal: flatProposal,
      events: [],
      submitResultSeq: 17,
      receipt: { summary: 'fake' },
    }),
  })
  const engineFakeProp = new UnitFlowEngine({ host: refFakeWithProposal.host, config: makeEngineConfig({ preplanningAcceptance: false }) })
  engineFakeProp.controller = 'sess_bad3'
  const orchFakeProp = new UnitFlowOrchestrator(engineFakeProp)
  await orchFakeProp.control('sess_bad3', 'start')
  const fakePropRes = await runPreplanning({ orchestrator: orchFakeProp, agent: 'sess_bad3', runner: engineFakeProp })
  assert.equal(fakePropRes.committed, false)
  assert.equal(fakePropRes.reason, 'PREPLANNING_UNVERIFIED_SUBMISSION')
  assert.equal(engineFakeProp.graph.read(), null)
  await engineFakeProp.close()

  // 4c2. Child submit result OMITTING proposalHash MUST fail closed in Core BEFORE runner.submit()!
  const refMissingHash = createReferenceHost({
    storageIdentity: 'memory://single-owner-missing-hash',
    capabilities: { nativePreplanner: true, userQuestions: true },
    sessionUserMessages: [{ id: 'u_bad3b', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Missing proposalHash' }] }],
    askUser: async () => ({ selected: ['await_approval'] }),
    runPreplanner: async spec => ({
      committed: true,
      sessionId: spec.plannerSessionId,
      proposal: flatProposal,
      events: [
        { seq: 0, type: 'turn/start', data: { turn: 1 } },
        { seq: 1, type: 'tool/call', data: { callId: 'call_nohash', name: 'dynamic_context_submit', arguments: { proposal: flatProposal } } },
        {
          seq: 2,
          type: 'tool/result',
          data: {
            callId: 'call_nohash',
            message: {
              isError: false,
              source: { callId: 'call_nohash' },
              content: [{ type: 'text', text: JSON.stringify({ workflowId: spec.preplanningContext.workflowId, planningComplete: true, pendingCoreCommit: true }) }],
            },
          },
        },
        { seq: 3, type: 'turn/end', data: { turn: 1, reason: { kind: 'completed' } } },
      ],
    }),
  })
  const engineMissingHash = new UnitFlowEngine({ host: refMissingHash.host, config: makeEngineConfig({ preplanningAcceptance: false }) })
  engineMissingHash.controller = 'sess_nohash'
  const orchMissingHash = new UnitFlowOrchestrator(engineMissingHash)
  await orchMissingHash.control('sess_nohash', 'start')
  const missingHashRes = await runPreplanning({ orchestrator: orchMissingHash, agent: 'sess_nohash', runner: engineMissingHash })
  assert.equal(missingHashRes.committed, false)
  assert.equal(missingHashRes.receipt, null)
  assert.equal(missingHashRes.reason, 'PREPLANNING_UNVERIFIED_SUBMISSION')
  assert.equal(engineMissingHash.graph.read(), null)
  await engineMissingHash.close()

  // 4d. Adapter receives ZERO mutable runner/orchestrator (only frozen read-only preplanningContext);
  //     returning a forged receipt OR { committed: false } leaves ledger null (NOT revision 1)!
  let forgedSpecObserved = null
  let forgedMode = 'FORGED'
  const refForgedReceipt = createReferenceHost({
    storageIdentity: 'memory://single-owner-forged-receipt',
    capabilities: { nativePreplanner: true, userQuestions: true },
    sessionUserMessages: [{ id: 'u_bad4', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Forged receipt adapter' }] }],
    askUser: async () => ({ selected: ['await_approval'] }),
    runPreplanner: async spec => {
      forgedSpecObserved = spec
      if (forgedMode === 'UNCOMMITTED') {
        return {
          committed: false,
          sessionId: spec.plannerSessionId,
          reason: 'ADAPTER_ABORTED',
        }
      }
      return {
        committed: true,
        sessionId: spec.plannerSessionId,
        receipt: { sessionId: spec.plannerSessionId, submitResultSeq: 7, eventsChecksum: digest(['forged']), summary: 'fake' },
      }
    },
  })
  const engineForged = new UnitFlowEngine({ host: refForgedReceipt.host, config: makeEngineConfig({ preplanningAcceptance: false }) })
  engineForged.controller = 'sess_forged'
  const orchForged = new UnitFlowOrchestrator(engineForged)
  await orchForged.control('sess_forged', 'start')
  const forgedRes = await runPreplanning({ orchestrator: orchForged, agent: 'sess_forged', runner: engineForged })
  assert.equal(forgedSpecObserved.runner, undefined)
  assert.equal(forgedSpecObserved.orchestrator, undefined)
  assert.ok(Object.isFrozen(forgedSpecObserved.preplanningContext))
  assert.equal(forgedSpecObserved.preplanningContext.submit, undefined)
  assert.equal(forgedSpecObserved.preplanningContext.graph, undefined)
  assert.equal(forgedRes.committed, false)
  assert.equal(forgedRes.receipt, null)
  assert.equal(forgedRes.reason, 'PREPLANNING_UNVERIFIED_SUBMISSION')
  assert.equal(engineForged.graph.read(), null)

  forgedMode = 'UNCOMMITTED'
  const uncommittedRes = await runPreplanning({ orchestrator: orchForged, agent: 'sess_forged', runner: engineForged })
  assert.equal(uncommittedRes.committed, false)
  assert.equal(uncommittedRes.receipt, null)
  assert.equal(engineForged.graph.read(), null)
  await engineForged.close()

  // 4e. Genuine dynamic_context_submit transcript events + forged receipt -> Core IGNORES forged receipt and constructs canonical receipt;
  //     mismatched submitResultSeq against the same genuine events -> rejected (committed: false)!
  let badSeqMode = false
  let genuineEvents = null
  const refGenuine = createReferenceHost({
    storageIdentity: 'memory://single-owner-genuine-events',
    capabilities: { nativePreplanner: true, userQuestions: true },
    sessionUserMessages: [{ id: 'u_gen', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Genuine events adapter' }] }],
    askUser: async () => ({ selected: ['await_approval'] }),
    runPreplanner: async spec => {
      assert.equal(spec.runner, undefined)
      assert.equal(spec.orchestrator, undefined)
      const g = spec.preplanningContext.graphRead()
      assert.ok(g, 'Expected already-committed graph readable via read-only preplanningContext.graphRead()')
      genuineEvents = [
        { seq: 0, type: 'tool/call', data: { callId: 'call_sub_1', name: 'dynamic_context_submit', arguments: { proposal: flatProposal } } },
        {
          seq: 1,
          type: 'tool/result',
          data: {
            callId: 'call_sub_1',
            message: {
              isError: false,
              source: { callId: 'call_sub_1' },
              content: [{
                type: 'text',
                text: JSON.stringify({
                  planningComplete: true,
                  workflowId: spec.preplanningContext.workflowId,
                  graphChecksum: g.checksum,
                  revision: g.revision,
                }),
              }],
            },
          },
        },
      ]
      return {
        committed: true,
        sessionId: spec.plannerSessionId,
        proposal: flatProposal,
        events: genuineEvents,
        submitResultSeq: badSeqMode ? 17 : 1,
        receipt: { sessionId: 'forged', submitResultSeq: 99, summary: 'fake' },
      }
    },
  })
  const engineGenuine = new UnitFlowEngine({ host: refGenuine.host, config: makeEngineConfig({ preplanningAcceptance: false }) })
  engineGenuine.controller = 'sess_gen'
  const orchGenuine = new UnitFlowOrchestrator(engineGenuine)
  await orchGenuine.control('sess_gen', 'start')
  engineGenuine.submit(flatProposal, { sourceAgent: 'sess_gen' })

  badSeqMode = true
  const badSeqRes = await runPreplanning({ orchestrator: orchGenuine, agent: 'sess_gen', runner: engineGenuine })
  assert.equal(badSeqRes.committed, false)
  assert.equal(badSeqRes.reason, 'PREPLANNING_UNVERIFIED_SUBMISSION')

  badSeqMode = false
  const goodRes = await runPreplanning({ orchestrator: orchGenuine, agent: 'sess_gen', runner: engineGenuine })
  assert.equal(goodRes.committed, true)
  assert.equal(goodRes.receipt.sessionId, orchGenuine.record('sess_gen').plannerSessionId)
  assert.equal(goodRes.receipt.submitResultSeq, 1)
  assert.equal(goodRes.receipt.eventsChecksum, digest(genuineEvents))
  assert.equal(goodRes.receipt.summary, undefined)
  await engineGenuine.close()

  // 5. Crash recovery between Core runner.submit() and orchestrator.save({ plannerReceipt }):
  //    In coreManaged mode, the child session's dynamic_context_submit tool/result recorded
  //    { status: 'PREPARED', pendingCoreCommit: true } BEFORE Core committed revision 1.
  //    recoverPlannerReceipt MUST verify the tool/call proposal against the committed graph and
  //    reconstruct the canonical plannerSubmissionReceipt instead of entering NEEDS_ATTENTION!
  const crashSessionId = 'sess_crash_pending_commit'
  const crashPlannerId = 'planner-crash-recovery-001'
  let recoveredChildPayload = null
  const refCrash = createReferenceHost({
    storageIdentity: 'memory://single-owner-crash-pending-core-commit',
    capabilities: { nativePreplanner: true, childSessionRecovery: true, userQuestions: true },
    sessionUserMessages: [{ id: 'u_crash', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Recover pending core commit' }] }],
    askUser: async () => ({ selected: ['await_approval'] }),
    recoverChildSession: async childId => (childId === crashPlannerId ? recoveredChildPayload : null),
  })
  const engineCrash = new UnitFlowEngine({ host: refCrash.host, config: makeEngineConfig({ preplanningAcceptance: false }) })
  engineCrash.controller = crashSessionId
  const orchCrash = new UnitFlowOrchestrator(engineCrash)
  await orchCrash.control(crashSessionId, 'start')
  // Persist PREPLANNING lifecycle with plannerSessionId but plannerReceipt: null (simulating crash before save({ plannerReceipt }))
  await orchCrash.save(crashSessionId, {
    phase: 'PREPLANNING',
    plannerSessionId: crashPlannerId,
    plannerReceipt: null,
  })
  const crashChildEvents = [
    { seq: 0, type: 'turn/start', data: { turn: 1 } },
    { seq: 1, type: 'tool/call', data: { callId: 'call_prep_1', name: 'dynamic_context_submit', arguments: { proposal: flatProposal } } },
    {
      seq: 2,
      type: 'tool/result',
      data: {
        callId: 'call_prep_1',
        message: {
          isError: false,
          source: { callId: 'call_prep_1' },
          content: [{
            type: 'text',
            text: JSON.stringify({
              status: 'PREPARED',
              pendingCoreCommit: true,
              workflowId: engineCrash.workflowId,
              proposalHash: digest(flatProposal),
            }),
          }],
        },
      },
    },
    { seq: 3, type: 'turn/end', data: { turn: 1, reason: { kind: 'completed' } } },
  ]
  recoveredChildPayload = {
    live: false,
    header: { parentSession: crashSessionId },
    events: crashChildEvents,
  }

  // Before Core commits graph, pendingCoreCommit MUST NOT recover a receipt
  assert.equal(await recoverPlannerReceipt(engineCrash, crashPlannerId, crashSessionId), null)

  // Now simulate Core having committed revision 1 right before process crash!
  const committedState = engineCrash.submit(flatProposal, { sourceAgent: crashSessionId })
  assert.equal(committedState.revision, 1)

  // Mismatched proposal in child session MUST still return null (fail closed!)
  const wrongProposal = {
    ...flatProposal,
    taskGraph: { ...flatProposal.taskGraph, title: 'Different Tampered Graph' },
  }
  recoveredChildPayload = {
    live: false,
    header: { parentSession: crashSessionId },
    events: [
      { seq: 0, type: 'turn/start', data: { turn: 1 } },
      { seq: 1, type: 'tool/call', data: { callId: 'call_wrong', name: 'dynamic_context_submit', arguments: { proposal: wrongProposal } } },
      {
        seq: 2,
        type: 'tool/result',
        data: {
          callId: 'call_wrong',
          message: {
            isError: false,
            source: { callId: 'call_wrong' },
            content: [{ type: 'text', text: JSON.stringify({ status: 'PREPARED', pendingCoreCommit: true, workflowId: engineCrash.workflowId }) }],
          },
        },
      },
      { seq: 3, type: 'turn/end', data: { turn: 1, reason: { kind: 'completed' } } },
    ],
  }
  assert.equal(await recoverPlannerReceipt(engineCrash, crashPlannerId, crashSessionId), null)

  // Hybrid payload (BOTH planningComplete:true + pendingCoreCommit:true + genuine revision & graphChecksum)
  // MUST STILL reject omitted, empty, null, numeric, or wrong proposalHash!
  for (const badHashEntry of [
    {},
    { proposalHash: '' },
    { proposalHash: null },
    { proposalHash: 12345 },
    { proposalHash: 'deadbeef' },
  ]) {
    recoveredChildPayload = {
      live: false,
      header: { parentSession: crashSessionId },
      events: [
        { seq: 0, type: 'turn/start', data: { turn: 1 } },
        { seq: 1, type: 'tool/call', data: { callId: 'call_hybrid_bad', name: 'dynamic_context_submit', arguments: { proposal: flatProposal } } },
        {
          seq: 2,
          type: 'tool/result',
          data: {
            callId: 'call_hybrid_bad',
            message: {
              isError: false,
              source: { callId: 'call_hybrid_bad' },
              content: [{
                type: 'text',
                text: JSON.stringify({
                  status: 'PREPARED',
                  planningComplete: true,
                  pendingCoreCommit: true,
                  workflowId: engineCrash.workflowId,
                  revision: committedState.revision,
                  graphChecksum: committedState.checksum,
                  ...badHashEntry,
                }),
              }],
            },
          },
        },
        { seq: 3, type: 'turn/end', data: { turn: 1, reason: { kind: 'completed' } } },
      ],
    }
    assert.equal(
      await recoverPlannerReceipt(engineCrash, crashPlannerId, crashSessionId),
      null,
      `hybrid pendingCoreCommit+planningComplete payload MUST reject bad proposalHash=${JSON.stringify(badHashEntry)}`,
    )
  }

  // Codex counterexample: a proposal that REVERSES a committed prerequisite while retaining title & node keys MUST BE REJECTED!
  const twoLeafProposal = {
    planningReport: { understanding: 'Two-step chain', assumptions: [], design: 'A then B', acceptanceStrategy: 'Verify order' },
    taskGraph: {
      title: 'Ordered Two-Leaf Graph',
      nodes: [
        { key: 'root', kind: 'container', label: 'Root' },
        { key: 'step_a', kind: 'leaf', label: 'Step A', parent: 'root' },
        { key: 'step_b', kind: 'leaf', label: 'Step B', parent: 'root' },
      ],
      edges: [{ kind: 'prerequisite', from: 'step_a', to: 'step_b' }],
    },
    contextGraph: {
      nodes: [],
      bindings: [
        { task: 'step_a', instruction: 'Run A', contexts: [], inheritReports: [], tools: [], completion: { kind: 'report' } },
        { task: 'step_b', instruction: 'Run B after A', contexts: [], inheritReports: [], tools: [], completion: { kind: 'report' } },
      ],
    },
  }
  const reversedPrereqProposal = {
    ...twoLeafProposal,
    taskGraph: {
      ...twoLeafProposal.taskGraph,
      edges: [{ kind: 'prerequisite', from: 'step_b', to: 'step_a' }],
    },
  }
  let reversedChildPayload = null
  const refRev = createReferenceHost({
    storageIdentity: 'memory://single-owner-reversed-prereq',
    capabilities: { nativePreplanner: true, userQuestions: true, childSessionRecovery: true },
    sessionUserMessages: [{ id: 'u_rev', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Chain A -> B' }] }],
    recoverChildSession: async () => reversedChildPayload,
  })
  const engineRev = new UnitFlowEngine({ host: refRev.host, config: makeEngineConfig({ preplanningAcceptance: false }) })
  engineRev.controller = 'sess_rev'
  engineRev.submit(twoLeafProposal, { sourceAgent: 'sess_rev' })
  reversedChildPayload = {
    live: false,
    header: { parentSession: 'sess_rev' },
    events: [
      { seq: 0, type: 'turn/start', data: { turn: 1 } },
      { seq: 1, type: 'tool/call', data: { callId: 'call_rev', name: 'dynamic_context_submit', arguments: { proposal: reversedPrereqProposal } } },
      {
        seq: 2,
        type: 'tool/result',
        data: {
          callId: 'call_rev',
          message: {
            isError: false,
            source: { callId: 'call_rev' },
            content: [{ type: 'text', text: JSON.stringify({ status: 'PREPARED', pendingCoreCommit: true, workflowId: engineRev.workflowId }) }],
          },
        },
      },
      { seq: 3, type: 'turn/end', data: { turn: 1, reason: { kind: 'completed' } } },
    ],
  }
  assert.equal(
    await recoverPlannerReceipt(engineRev, 'planner-rev', 'sess_rev'),
    null,
    'recoverPlannerReceipt MUST reject a proposal that reverses a committed prerequisite edge even when title and node keys match',
  )
  // Codex counterexample: planningComplete:true transcript carrying the GENUINE revision & checksum
  // MUST ALSO reject a reversed prerequisite!
  const revCommitted = engineRev.graph.read()
  reversedChildPayload = {
    live: false,
    header: { parentSession: 'sess_rev' },
    events: [
      { seq: 0, type: 'turn/start', data: { turn: 1 } },
      { seq: 1, type: 'tool/call', data: { callId: 'call_rev_pc', name: 'dynamic_context_submit', arguments: { proposal: reversedPrereqProposal } } },
      {
        seq: 2,
        type: 'tool/result',
        data: {
          callId: 'call_rev_pc',
          message: {
            isError: false,
            source: { callId: 'call_rev_pc' },
            content: [{
              type: 'text',
              text: JSON.stringify({
                planningComplete: true,
                workflowId: engineRev.workflowId,
                revision: revCommitted.revision,
                graphChecksum: revCommitted.checksum,
              }),
            }],
          },
        },
      },
      { seq: 3, type: 'turn/end', data: { turn: 1, reason: { kind: 'completed' } } },
    ],
  }
  assert.equal(
    await recoverPlannerReceipt(engineRev, 'planner-rev-pc', 'sess_rev'),
    null,
    'recoverPlannerReceipt MUST reject a planningComplete transcript whose proposal reverses a committed prerequisite even with matching revision/checksum',
  )
  await engineRev.close()

  // Codex counterexample: omitting maxGroupDepth (which commits at default maxDepth=5) MUST NOT recover against committed maxGroupDepth=2!
  const hierDepth2Proposal = {
    taskGraph: {
      title: 'Hierarchy Depth 2 Graph',
      hierarchy: { version: 1, maxGroupDepth: 2 },
      nodes: [
        { key: 'root', kind: 'container', label: 'Root', terminal: 'work', acceptance: 'Done' },
        { key: 'work', kind: 'leaf', label: 'Work', parent: 'root' },
      ],
      edges: [],
    },
    contextGraph: {
      nodes: [],
      bindings: [{ task: 'work', instruction: 'Run work', contexts: [], inheritReports: [], tools: [], completion: { kind: 'report' } }],
    },
  }
  const hierOmittedDepthProposal = {
    ...hierDepth2Proposal,
    taskGraph: {
      ...hierDepth2Proposal.taskGraph,
      hierarchy: { version: 1 },
    },
  }
  let depthChildPayload = null
  const refDepth = createReferenceHost({
    storageIdentity: 'memory://single-owner-depth-mismatch',
    capabilities: { nativePreplanner: true, userQuestions: true, childSessionRecovery: true },
    sessionUserMessages: [{ id: 'u_depth', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Depth check' }] }],
    recoverChildSession: async () => depthChildPayload,
  })
  const engineDepth = new UnitFlowEngine({ host: refDepth.host, config: makeEngineConfig({ supervision: true, supervisionContext: 'legacy', preplanningAcceptance: false }) })
  engineDepth.controller = 'sess_depth'
  engineDepth.submit(hierDepth2Proposal, { sourceAgent: 'sess_depth' })
  assert.equal(engineDepth.graph.read().graph.state.plan.hierarchy.maxGroupDepth, 2)
  depthChildPayload = {
    live: false,
    header: { parentSession: 'sess_depth' },
    events: [
      { seq: 0, type: 'turn/start', data: { turn: 1 } },
      { seq: 1, type: 'tool/call', data: { callId: 'call_depth', name: 'dynamic_context_submit', arguments: { proposal: hierOmittedDepthProposal } } },
      {
        seq: 2,
        type: 'tool/result',
        data: {
          callId: 'call_depth',
          message: {
            isError: false,
            source: { callId: 'call_depth' },
            content: [{ type: 'text', text: JSON.stringify({ status: 'PREPARED', pendingCoreCommit: true, workflowId: engineDepth.workflowId }) }],
          },
        },
      },
      { seq: 3, type: 'turn/end', data: { turn: 1, reason: { kind: 'completed' } } },
    ],
  }
  assert.equal(
    await recoverPlannerReceipt(engineDepth, 'planner-depth', 'sess_depth'),
    null,
    'recoverPlannerReceipt MUST reject omitted maxGroupDepth (effective depth 5) against committed maxGroupDepth=2',
  )
  await engineDepth.close()

  // Codex counterexample: full spec passed to runPreplanner MUST pass opaque ownerSessionId (never raw host agent/ctx)
  // AND runner.output with .runner back-reference MUST NOT leak runner/orchestrator/submit/save anywhere in spec!
  let leakedSpec = null
  const refOutputLeak = createReferenceHost({
    storageIdentity: 'memory://single-owner-output-leak',
    capabilities: { nativePreplanner: true, userQuestions: true },
    sessionUserMessages: [{ id: 'u_leak', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'No runner leak' }] }],
    askUser: async () => ({ selected: ['await_approval'] }),
    runPreplanner: async spec => {
      leakedSpec = spec
      return { sessionId: spec.plannerSessionId, committed: false, reason: 'INSPECT_ONLY' }
    },
  })
  const engineLeak = new UnitFlowEngine({ host: refOutputLeak.host, config: makeEngineConfig({ preplanningAcceptance: false }) })
  const fakeHostAgentOwner = {
    id: 'agent_leak',
    session: { id: 'sess_leak' },
    ctx: { get: () => ({ interaction: { entries: new Map([['agent_leak', { runner: engineLeak }]]) } }) },
  }
  engineLeak.controller = fakeHostAgentOwner
  const fakeLiveOutput = {
    runner: engineLeak,
    nativeEvent() {},
    nativeModel() {},
    interrupt() {},
  }
  engineLeak.output = fakeLiveOutput
  const orchLeak = new UnitFlowOrchestrator(engineLeak)
  await orchLeak.control(fakeHostAgentOwner, 'start')
  await runPreplanning({ orchestrator: orchLeak, agent: fakeHostAgentOwner, runner: engineLeak })
  assert.ok(leakedSpec && leakedSpec.preplanningContext && leakedSpec.preplanningContext.output)
  assert.equal(leakedSpec.owner, 'sess_leak', 'spec.owner MUST be opaque ownerSessionId string, never live host agent')
  assert.equal(leakedSpec.agent, 'sess_leak', 'spec.agent MUST be opaque ownerSessionId string, never live host agent')
  assert.equal(leakedSpec.preplanningContext.output.runner, undefined, 'preplanningContext.output MUST NOT expose .runner')
  assert.equal(typeof leakedSpec.preplanningContext.output.nativeEvent, 'function')
  assert.equal(leakedSpec.preplanningContext.host.ui, undefined, 'preplanningContext.host MUST NOT expose ui.streamOutput')
  // Full recursive DFS over ENTIRE spec confirms 0 reachable runner/orchestrator/submit/save/streamOutput/ctx
  {
    const seen = new Set()
    const leaks = []
    const walk = (val, trail) => {
      if (!val || (typeof val !== 'object' && typeof val !== 'function')) return
      if (val === engineLeak || val === orchLeak || val === fakeHostAgentOwner || val === fakeLiveOutput) leaks.push(trail)
      if (seen.has(val)) return
      seen.add(val)
      for (const k of Reflect.ownKeys(val)) {
        const ks = String(k)
        if (ks === 'runner' || ks === 'orchestrator' || ks === 'submit' || ks === 'save' || ks === 'streamOutput' || ks === 'ctx') {
          leaks.push(trail + '.' + ks)
        }
        // Inspect own data descriptors only (never invoke lazy self-binding getters on class prototypes such as ZodEnum.prototype.parse!).
        const desc = Object.getOwnPropertyDescriptor(val, k)
        if (!desc || !('value' in desc)) continue
        walk(desc.value, trail + '.' + ks)
      }
    }
    walk(leakedSpec, 'spec')
    assert.deepEqual(leaks, [], `Entire runPreplanner spec MUST expose zero mutable/host authority (found: ${JSON.stringify(leaks)})`)
  }
  await engineLeak.close()

  // Restore genuine child session events matching revision 1 -> recoverPlannerReceipt succeeds!
  recoveredChildPayload = {
    live: false,
    header: { parentSession: crashSessionId },
    events: crashChildEvents,
  }
  const recoveredReceipt = await recoverPlannerReceipt(engineCrash, crashPlannerId, crashSessionId)
  assert.ok(recoveredReceipt, 'Expected recoverPlannerReceipt to reconstruct canonical receipt for pendingCoreCommit')
  assert.equal(recoveredReceipt.recovered, true)
  assert.equal(recoveredReceipt.sessionId, crashPlannerId)
  assert.equal(recoveredReceipt.submitResultSeq, 2)
  assert.equal(recoveredReceipt.eventsChecksum, digest(crashChildEvents))

  // End-to-end resume via orchestrator.drive(): recovers plannerReceipt and advances to WAITING_PLAN_APPROVAL (NOT NEEDS_ATTENTION!)
  await orchCrash.control(crashSessionId, 'continue')
  await orchCrash.drive(crashSessionId)
  const resumedStatus = orchCrash.status(crashSessionId)
  assert.notEqual(resumedStatus.phase, 'NEEDS_ATTENTION')
  assert.equal(resumedStatus.phase, 'WAITING_PLAN_APPROVAL')
  assert.equal(orchCrash.record(crashSessionId).plannerReceipt.sessionId, crashPlannerId)
  assert.equal(orchCrash.record(crashSessionId).plannerReceipt.recovered, true)
  assert.equal(orchCrash.record(crashSessionId).plannerReceipt.eventsChecksum, digest(crashChildEvents))
  assert.equal(engineCrash.graph.read().revision, 1)
  assert.equal(engineCrash.graph.read().checksum, committedState.checksum)
  await engineCrash.close()
})
