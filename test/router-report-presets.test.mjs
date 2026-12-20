// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import {
  UnitFlowEngine,
  UnitFlowOrchestrator,
  createControlToolSpecs,
  createReferenceHost,
} from '../index.mjs'
import {
  DELIVERY_PRESET_IDS,
  DELIVERY_PRESET_SPECS,
  requireCoverage,
} from '../engine/acceptance-protocol.mjs'
import {
  validateUnitRouteDecision,
  unitRouteInput,
  saveRouteDeliveryPlan,
  readRouteDeliveryPlan,
} from '../engine/unit-roles.mjs'
import { inspectExecutionReport, parseExecutionDisposition } from '../engine/evidence/report-evidence.mjs'
import { extractUserTaskContract } from '../engine/runtime/guidance-state.mjs'
import { DirectJournal } from '../engine/execution/direct-journal.mjs'
import { nativeSummaryPayload } from '../engine/execution/native-compaction.mjs'
import { RequestContract, taskPrompt, toolFingerprint } from '../engine/execution/request-policy.mjs'
import { readLocalSource, safeReadArchiveSource, safeSearchArchiveSources } from '../engine/policies/context-budget.mjs'

const sha256Text = text => createHash('sha256').update(text, 'utf8').digest('hex')

test('Router Preset #1: validateUnitRouteDecision handles legacy decisions, 4 presets, unknown/duplicate IDs, and anti-double-nesting', () => {
  const baseInput = {
    capacity: { remainingDepth: 2, remainingUnits: 8, allowedActions: ['EXECUTE', 'PLAN'] },
    verificationPlan: {
      version: 1,
      deliveryRequired: true,
      requirements: [
        { id: 'req_file', origin: 'USER', statement: 'Deliver mount_info.py with exact symbols', source: 'user', verification: 'check symbols', required: true },
        { id: 'req_behavior', origin: 'USER', statement: 'Poll at 10000ms not 9999ms', source: 'user', verification: 'run timer test', required: true },
        { id: 'req_fact', origin: 'USER', statement: 'Verify SrcPackage fields offline', source: 'user', verification: 'read type decl', required: true },
        { id: 'req_handoff', origin: 'USER', statement: 'Independent review before release', source: 'user', verification: 'separate audit unit', required: true },
      ],
    },
    parentTopology: { parentKey: null, isRoot: true, alreadyHasSeparateTerminal: false },
  }

  // 1. Legacy decision without goalDeliveryMap remains 100% valid
  const legacy = validateUnitRouteDecision({ action: 'EXECUTE', reason: 'Single cohesive unit' }, baseInput)
  assert.equal(legacy.action, 'EXECUTE')

  // 2. Full 3-preset EXECUTE mapping + omittedUserClauses validates cleanly
  const mappedExec = validateUnitRouteDecision({
    action: 'EXECUTE',
    reason: 'Single unit delivers files, behavior probe, and offline factual citation',
    goalDeliveryMap: [
      {
        requirementId: 'req_file',
        preset: 'FILE_SHA',
        deliverable: 'src/mount_info.py + host SHA-256',
        evidenceCondition: 'Enumerate required symbols from original prompt and verify against final file SHA',
        contractChecklist: ['gen_fstab_entries(lines)', 'parse_mounts(text)'],
      },
      {
        requirementId: 'req_behavior',
        preset: 'BEHAVIOR_CLAIM',
        deliverable: 'Behavior conclusion in executionReport.verification',
        evidenceCondition: 'Probe 9999ms vs 10000ms polling boundary',
        fallbackAllowed: true,
      },
      {
        requirementId: 'req_fact',
        preset: 'FACTUAL_EXPLANATION',
        deliverable: 'Factual explanation citing SrcPackage struct definition',
        evidenceCondition: 'Read src/models.go offline and cite callId + verbatim quote',
      },
    ],
    omittedUserClauses: ['Exact symbol name gen_fstab_entries(lines)'],
  }, baseInput)
  assert.equal(mappedExec.goalDeliveryMap.length, 3)
  assert.equal(mappedExec.omittedUserClauses.length, 1)

  // 3. Unknown requirementId fails with UNIT_ROUTE_UNKNOWN_REQUIREMENT_ID
  assert.throws(
    () => validateUnitRouteDecision({
      action: 'EXECUTE',
      reason: 'bad id',
      goalDeliveryMap: [{ requirementId: 'req_unknown', preset: 'FILE_SHA', deliverable: 'x', evidenceCondition: 'y' }],
    }, baseInput),
    err => err.code === 'UNIT_ROUTE_UNKNOWN_REQUIREMENT_ID' && err.details.allowedRequirementIds.includes('req_file'),
  )

  // 4. Duplicate requirementId fails with UNIT_ROUTE_DUPLICATE_REQUIREMENT_ID
  assert.throws(
    () => validateUnitRouteDecision({
      action: 'EXECUTE',
      reason: 'dup id',
      goalDeliveryMap: [
        { requirementId: 'req_file', preset: 'FILE_SHA', deliverable: 'x', evidenceCondition: 'y' },
        { requirementId: 'req_file', preset: 'BEHAVIOR_CLAIM', deliverable: 'x2', evidenceCondition: 'y2' },
      ],
    }, baseInput),
    err => err.code === 'UNIT_ROUTE_DUPLICATE_REQUIREMENT_ID',
  )

  // 5. INDEPENDENT_HANDOFF with action=EXECUTE on unsplit root fails with UNIT_ROUTE_PRESET_ACTION_CONFLICT
  assert.throws(
    () => validateUnitRouteDecision({
      action: 'EXECUTE',
      reason: 'conflict',
      goalDeliveryMap: [{ requirementId: 'req_handoff', preset: 'INDEPENDENT_HANDOFF', deliverable: 'settled report', evidenceCondition: 'independent gate' }],
    }, baseInput),
    err => err.code === 'UNIT_ROUTE_PRESET_ACTION_CONFLICT',
  )

  // 6. INDEPENDENT_HANDOFF with action=PLAN succeeds
  const planned = validateUnitRouteDecision({
    action: 'PLAN',
    reason: 'Needs separate audit terminal',
    goalDeliveryMap: [{ requirementId: 'req_handoff', preset: 'INDEPENDENT_HANDOFF', deliverable: 'settled report', evidenceCondition: 'independent gate' }],
  }, baseInput)
  assert.equal(planned.action, 'PLAN')

  // 7. When parentTopology.alreadyHasSeparateTerminal=true (B:235), EXECUTE does NOT conflict
  const childInput = {
    ...baseInput,
    parentTopology: { parentKey: 'root', parentTerminalKey: 'audit', siblingKeys: ['implement', 'audit'], alreadyHasSeparateTerminal: true },
  }
  const childExec = validateUnitRouteDecision({
    action: 'EXECUTE',
    reason: 'Parent already has separate audit terminal; do not double-nest',
    goalDeliveryMap: [{ requirementId: 'req_handoff', preset: 'INDEPENDENT_HANDOFF', deliverable: 'settled report to sibling audit', evidenceCondition: 'parent gate' }],
  }, childInput)
  assert.equal(childExec.action, 'EXECUTE')
})

test('Router Preset #2: inspectExecutionReport verifies FACTUAL_EXPLANATION sourceCitations without fake unit tests and rejects forged quotes/failed calls', async () => {
  const modelsGo = 'package models\n\ntype SrcPackage struct {\n\tName string\n\tVersion string\n}\n'
  const modelsSha = sha256Text(modelsGo)
  const plan = {
    version: 1,
    deliveryRequired: false,
    requirements: [
      { id: 'req_fact', origin: 'USER', statement: 'Explain SrcPackage fields offline', source: 'user', verification: 'read models.go', required: true },
      { id: 'req_behavior', origin: 'USER', statement: 'Check API behavior', source: 'user', verification: 'run real probe', required: true },
    ],
  }
  const state = {
    graph: {
      state: {
        plan: { nodes: [{ id: 'root', key: 'root', parent: null, kind: 'leaf', label: 'Root' }] },
      },
    },
    planningRecord: { report: { verification: plan } },
    supervision: { pending: { report: { taskId: 'root' } } },
  }
  const runner = {
    host: {
      workspace: {
        resolvePublicPath: p => p.replace(/^\.\//, ''),
        statFile: () => ({ size: Buffer.byteLength(modelsGo) }),
      },
      storage: {
        evidence: {
          verify: (_scope, ref) => ({ path: ref.ref, sha256: modelsSha, bytes: Buffer.byteLength(modelsGo) }),
        },
      },
    },
  }
  const facts = {
    tools: [
      { callId: 'call_read_models', name: 'read', outcome: 'RETURNED', content: modelsGo },
      { callId: 'call_failed_cmd', name: 'bash', outcome: 'FAILED', content: 'network unreachable' },
      { callId: 'call_probe_ok', name: 'bash', outcome: 'RETURNED', content: 'PASS: behavior_ok=true' },
    ],
  }
  const routeDeliveryPlan = {
    goalDeliveryMap: [
      { requirementId: 'req_fact', preset: 'FACTUAL_EXPLANATION', deliverable: 'Factual explanation', evidenceCondition: 'Read models.go' },
      { requirementId: 'req_behavior', preset: 'BEHAVIOR_CLAIM', deliverable: 'Behavior conclusion', evidenceCondition: 'Run probe' },
    ],
  }

  // Case A: Valid FACTUAL_EXPLANATION with testIds=[] and host-verified sourceCitations PASSES!
  const goodResult = {
    outcome: 'PASS',
    summary: 'Verified SrcPackage fields offline and checked API behavior.',
    artifacts: [{ kind: 'artifact', ref: 'src/models.go', sha256: modelsSha }],
    executionReport: {
      workHistory: ['Read src/models.go and ran API probe.'],
      results: [{ criterion: 'Inspect SrcPackage and API', result: 'SrcPackage has Name and Version only; API probe passed.', artifactRefs: ['src/models.go'], testIds: ['api_probe'] }],
      directories: [],
      tests: [{ id: 'api_probe', criterion: 'API probe', status: 'PASS', expected: 'behavior_ok=true', observed: 'PASS: behavior_ok=true', callId: 'call_probe_ok', quote: 'PASS: behavior_ok=true' }],
      limitations: [],
      verification: [
        {
          requirementId: 'req_fact',
          status: 'VERIFIED',
          method: 'ANALYSIS',
          target: 'src/models.go::SrcPackage',
          environment: 'offline static read',
          testIds: [],
          sourceCitations: [{ callId: 'call_read_models', quote: 'type SrcPackage struct {\n\tName string\n\tVersion string\n}' }],
          limits: [],
          conclusion: 'SrcPackage only contains Name and Version; no Repository field exists.',
        },
        {
          requirementId: 'req_behavior',
          status: 'VERIFIED',
          method: 'REAL_INTERFACE',
          target: 'API entrypoint',
          environment: 'local',
          testIds: ['api_probe'],
          limits: [],
          conclusion: 'API probe returned behavior_ok=true.',
        },
      ],
    },
  }
  const inspected = await inspectExecutionReport(runner, goodResult, facts, undefined, state, { taskId: 'root', routeDeliveryPlan })
  assert.equal(inspected.acceptanceEvidence.sourceCitations.length, 1)
  assert.equal(inspected.acceptanceEvidence.sourceCitations[0].callId, 'call_read_models')
  assert.deepEqual(inspected.programValidation.routeDeliveryPlan, routeDeliveryPlan)
  assert.deepEqual(inspected.programValidation.verification.covered, ['req_fact', 'req_behavior'])

  // Case B: Forged quote in sourceCitations is rejected by SUPERVISION_CITATION_QUOTE_NOT_FOUND
  const forged = structuredClone(goodResult)
  forged.executionReport.verification[0].sourceCitations[0].quote = 'Repository string'
  await assert.rejects(
    () => inspectExecutionReport(runner, forged, facts, undefined, state, { taskId: 'root', routeDeliveryPlan }),
    err => err.code === 'SUPERVISION_CITATION_QUOTE_NOT_FOUND',
  )

  // Case C: Failed tool call in sourceCitations is rejected by SUPERVISION_CITATION_RECEIPT_FAILED
  const failedCite = structuredClone(goodResult)
  failedCite.executionReport.verification[0].sourceCitations[0] = { callId: 'call_failed_cmd', quote: 'network unreachable' }
  await assert.rejects(
    () => inspectExecutionReport(runner, failedCite, facts, undefined, state, { taskId: 'root', routeDeliveryPlan }),
    err => err.code === 'SUPERVISION_CITATION_RECEIPT_FAILED',
  )

  // Case D: BEHAVIOR_CLAIM with method=REAL_INTERFACE and empty testIds=[] is STILL rejected even with sourceCitations
  const badBehavior = structuredClone(goodResult)
  badBehavior.executionReport.verification[1].testIds = []
  badBehavior.executionReport.verification[1].sourceCitations = [{ callId: 'call_read_models', quote: 'Name string' }]
  await assert.rejects(
    () => inspectExecutionReport(runner, badBehavior, facts, undefined, state, { taskId: 'root', routeDeliveryPlan }),
    err => err.code === 'ACCEPTANCE_COVERAGE_INVALID',
  )
})

test('Router Preset #3 (Full Mock-LLM Backend E2E): userTaskContract + 4-preset goalDeliveryMap flows end-to-end through unit_router -> executor -> result_check -> task_reporter -> COMPLETE', async () => {
  const sessionId = 'session_e2e_presets'
  const mountPy = 'def gen_fstab_entries(lines):\n    return list(lines)\n\ndef parse_mounts(text):\n    return text.splitlines()\n'
  const modelsGo = 'package models\n\ntype SrcPackage struct {\n\tName string\n\tVersion string\n}\n'
  const mountSha = sha256Text(mountPy)

  const originalPrompt = [
    'Implement the following three requirements:',
    '1. Deliver src/mount_info.py exporting exact symbols `gen_fstab_entries(lines)` and `parse_mounts(text)`.',
    '2. Verify polling timer does NOT fire at 9999ms and fires once at 10000ms.',
    '3. Explain offline whether `SrcPackage` in src/models.go has a `Repository` field.',
  ].join('\n')

  const observedInputs = {}
  let executorTurn = 0

  const ref = createReferenceHost({
    sessionId,
    capabilities: { nativePreplanner: false, userQuestions: true },
    workspaceFiles: {
      'src/mount_info.py': mountPy,
      'src/models.go': modelsGo,
    },
    sessionUserMessages: [
      { id: 'u_orig', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: originalPrompt }] },
    ],
    nativeTools: [
      {
        name: 'host_read_file',
        description: 'Read a file from workspace',
        parameters: { type: 'object', properties: { path: { type: 'string' } }, required: ['path'], additionalProperties: false },
      },
      {
        name: 'host_run_probe',
        description: 'Run targeted check',
        parameters: { type: 'object', properties: { check: { type: 'string' } }, required: ['check'], additionalProperties: false },
      },
    ],
    toolExecutor: async call => {
      if (call.name === 'host_read_file') {
        const rel = call.args?.path
        return { content: rel === 'src/models.go' ? modelsGo : mountPy, isError: false }
      }
      if (call.name === 'host_run_probe') {
        const chk = call.args?.check
        return {
          content: chk === 'symbols'
            ? 'OK: found gen_fstab_entries(lines) and parse_mounts(text)'
            : 'OK: 9999ms=no_poll 10000ms=first_poll',
          isError: false,
        }
      }
      throw new Error('Unexpected tool call: ' + call.name)
    },
    llmComplete: async (payload, { role }) => {
      const userMsg = payload.messages.find(m => m.role === 'user')?.content ?? ''
      let parsedUser = null
      try { parsedUser = JSON.parse(typeof userMsg === 'string' ? userMsg : '') } catch {}
      if (!observedInputs[role]) observedInputs[role] = parsedUser ?? userMsg

      if (role === 'preplanning') {
        // Deliberately keep label compressed (like 068) so unit_router must consult userTaskContract!
        return {
          responseId: 'r_pre',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{
              id: 'c_pre',
              type: 'function',
              function: {
                name: 'dynamic_context_submit',
                arguments: JSON.stringify({
                  proposal: {
                    planningReport: {
                      understanding: 'Implement mount helpers, verify polling timing, and inspect SrcPackage offline.',
                      assumptions: ['Offline environment'],
                      design: 'Single root unit routed to direct execution.',
                      acceptanceStrategy: 'Verify files, timer behavior, and SrcPackage fields.',
                      verification: {
                        version: 1,
                        deliveryRequired: false,
                        requirements: [
                          { id: 'req_symbols', origin: 'USER', statement: 'Deliver mount helper module', source: 'PR requirement 1', verification: 'check exported symbols', required: true },
                          { id: 'req_timer', origin: 'USER', statement: 'Verify 9999ms/10000ms polling', source: 'PR requirement 2', verification: 'run timer probe', required: true },
                          { id: 'req_srcpkg', origin: 'USER', statement: 'Explain SrcPackage Repository field offline', source: 'PR requirement 3', verification: 'inspect models.go', required: true },
                        ],
                      },
                    },
                    taskGraph: {
                      title: 'Mount helpers + timer + offline type inspection',
                      ruleVersion: 1,
                      hierarchy: { version: 2, maxGroupDepth: 3 },
                      nodes: [{ key: 'root', kind: 'leaf', label: 'Implement mount helpers and verify contracts' }],
                      edges: [],
                    },
                    contextGraph: {
                      nodes: [{ key: 'repo_ctx', content: 'Workspace has src/mount_info.py and src/models.go', parents: [] }],
                      bindings: [{
                        unit: 'root',
                        baseline: {
                          conditions: ['Offline workspace'],
                          objective: 'Satisfy all three user requirements',
                          executionCriteria: ['Check symbols, timer, and SrcPackage'],
                          acceptanceCriteria: ['All 3 requirements covered with appropriate evidence'],
                          facts: ['src/models.go is readable offline'],
                        },
                        instruction: 'Implement and verify all three requirements.',
                        contexts: ['repo_ctx'],
                        inheritReports: [],
                        tools: ['host_read_file', 'host_run_probe'],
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
        return { responseId: 'r_rev', finish: 'stop', text: JSON.stringify({ verdict: 'APPROVE', reason: 'Root baseline preserves user request.' }) }
      }

      if (role === 'unit_router') {
        // Verify unit_router received original userTaskContract + verificationPlan + deliveryPresets + parentTopology!
        assert.ok(parsedUser?.userTaskContract?.text?.includes('gen_fstab_entries(lines)'), 'unit_router must receive original userTaskContract')
        assert.equal(parsedUser?.verificationPlan?.requirements?.length, 3)
        assert.deepEqual(Object.keys(parsedUser?.deliveryPresets ?? {}), DELIVERY_PRESET_IDS)
        assert.equal(parsedUser?.parentTopology?.alreadyHasSeparateTerminal, false)
        return {
          responseId: 'r_route',
          finish: 'stop',
          text: JSON.stringify({
            action: 'EXECUTE',
            reason: 'Cohesive single unit; map each requirement to its minimum sufficient delivery preset.',
            goalDeliveryMap: [
              {
                requirementId: 'req_symbols',
                preset: 'FILE_SHA',
                deliverable: 'src/mount_info.py + host SHA-256',
                evidenceCondition: 'Check every contractChecklist symbol in src/mount_info.py bound to final SHA',
                contractChecklist: ['gen_fstab_entries(lines)', 'parse_mounts(text)'],
              },
              {
                requirementId: 'req_timer',
                preset: 'BEHAVIOR_CLAIM',
                deliverable: 'Timer polling conclusion in executionReport.verification',
                evidenceCondition: 'Probe 9999ms and 10000ms boundary without extra patch packaging',
              },
              {
                requirementId: 'req_srcpkg',
                preset: 'FACTUAL_EXPLANATION',
                deliverable: 'Factual explanation citing SrcPackage struct in src/models.go',
                evidenceCondition: 'Offline read receipt callId + verbatim quote; no unit test required',
              },
            ],
            omittedUserClauses: ['Preplanning compressed exact symbol names gen_fstab_entries(lines) and parse_mounts(text)'],
          }),
        }
      }

      if (role === 'executor') {
        executorTurn++
        if (executorTurn === 1) {
          // Verify executor received routeDeliveryPlan inside its assembly!
          assert.ok(String(userMsg).includes('routeDeliveryPlan'), 'executor must receive routeDeliveryPlan')
          assert.ok(String(userMsg).includes('gen_fstab_entries(lines)'), 'executor must see router contractChecklist')
          return {
            responseId: 'r_exec_1',
            finish: 'tool_calls',
            message: {
              role: 'assistant',
              content: null,
              tool_calls: [
                { id: 'call_read_models', type: 'function', function: { name: 'host_read_file', arguments: JSON.stringify({ path: 'src/models.go' }) } },
                { id: 'call_probe_symbols', type: 'function', function: { name: 'host_run_probe', arguments: JSON.stringify({ check: 'symbols' }) } },
                { id: 'call_probe_timer', type: 'function', function: { name: 'host_run_probe', arguments: JSON.stringify({ check: 'timer' }) } },
              ],
            },
          }
        }
        return {
          responseId: 'r_exec_2',
          finish: 'stop',
          text: JSON.stringify({
            outcome: 'PASS',
            summary: 'Verified symbols in src/mount_info.py, timer boundary at 9999ms/10000ms, and offline SrcPackage struct fields.',
            artifacts: [{ kind: 'artifact', ref: 'src/mount_info.py', sha256: mountSha }],
            executionReport: {
              workHistory: ['Verified required symbols, ran timer probe, and inspected SrcPackage offline.'],
              results: [
                { criterion: 'Export gen_fstab_entries and parse_mounts', result: 'Both exported in src/mount_info.py', artifactRefs: ['src/mount_info.py'], testIds: ['sym_check'] },
                { criterion: 'Polling boundary 9999ms/10000ms', result: 'No poll at 9999ms; first poll at 10000ms', artifactRefs: [], testIds: ['timer_check'] },
                { criterion: 'Explain SrcPackage Repository field', result: 'SrcPackage has only Name and Version (no Repository field)', artifactRefs: [], testIds: [] },
              ],
              directories: [],
              tests: [
                { id: 'sym_check', criterion: 'Check required symbols', status: 'PASS', expected: 'gen_fstab_entries and parse_mounts exist', observed: 'OK: found gen_fstab_entries(lines) and parse_mounts(text)', callId: 'call_probe_symbols', quote: 'OK: found gen_fstab_entries(lines) and parse_mounts(text)' },
                { id: 'timer_check', criterion: 'Check timer boundary', status: 'PASS', expected: '9999ms=no_poll 10000ms=first_poll', observed: 'OK: 9999ms=no_poll 10000ms=first_poll', callId: 'call_probe_timer', quote: 'OK: 9999ms=no_poll 10000ms=first_poll' },
              ],
              limitations: [],
              verification: [
                {
                  requirementId: 'req_symbols',
                  status: 'VERIFIED',
                  method: 'REAL_INTERFACE',
                  target: 'src/mount_info.py',
                  environment: 'local',
                  testIds: ['sym_check'],
                  limits: [],
                  conclusion: 'Both gen_fstab_entries(lines) and parse_mounts(text) verified against final file SHA.',
                },
                {
                  requirementId: 'req_timer',
                  status: 'VERIFIED',
                  method: 'REAL_INTERFACE',
                  target: 'polling timer',
                  environment: 'local',
                  testIds: ['timer_check'],
                  limits: [],
                  conclusion: 'Confirmed no query at 9999ms and first query at 10000ms.',
                },
                {
                  requirementId: 'req_srcpkg',
                  status: 'VERIFIED',
                  method: 'ANALYSIS',
                  target: 'src/models.go::SrcPackage',
                  environment: 'offline static read',
                  testIds: [],
                  sourceCitations: [{ callId: 'call_read_models', quote: 'type SrcPackage struct {\n\tName string\n\tVersion string\n}' }],
                  limits: [],
                  conclusion: 'SrcPackage has only Name and Version fields; no Repository field exists.',
                },
              ],
            },
          }),
        }
      }

      if (role === 'result_check') {
        // Verify result_check receives BOTH original userTaskContract AND routeDeliveryPlan AND verified sourceCitations!
        assert.ok(parsedUser?.userTaskContract?.text?.includes('gen_fstab_entries(lines)'), 'result_check must receive original userTaskContract')
        assert.equal(parsedUser?.routeDeliveryPlan?.goalDeliveryMap?.length, 3)
        assert.equal(parsedUser?.programValidation?.routeDeliveryPlan?.goalDeliveryMap?.[0]?.preset, 'FILE_SHA')
        assert.equal(parsedUser?.acceptanceEvidence?.sourceCitations?.length, 1)
        assert.equal(parsedUser?.acceptanceEvidence?.sourceCitations?.[0]?.callId, 'call_read_models')
        return {
          responseId: 'r_check',
          finish: 'stop',
          text: JSON.stringify({
            verdict: 'ACCEPT',
            reason: 'All three mapped presets verified: FILE_SHA checklist symbols present, timer behavior probed, and SrcPackage factual citation host-verified.',
            issues: [],
          }),
        }
      }

      if (role === 'task_reporter') {
        const rootRef = parsedUser?.reports?.[0]
        const summaryQuote = rootRef?.value?.result?.summary ?? 'Verified symbols in src/mount_info.py, timer boundary at 9999ms/10000ms, and offline SrcPackage struct fields.'
        return {
          responseId: 'r_report',
          finish: 'stop',
          text: JSON.stringify({
            title: 'Router Preset E2E Verification Report',
            summary: 'All three requirements completed and verified.',
            achievements: ['Verified required symbols, timer boundary, and offline SrcPackage fields.'],
            limitations: [],
            verification: ['FILE_SHA, BEHAVIOR_CLAIM, and FACTUAL_EXPLANATION all verified.'],
            nextSteps: [],
            evidence: [{
              source: rootRef.source,
              sha256: rootRef.sha256,
              path: '/result/summary',
              quote: summaryQuote,
            }],
          }),
        }
      }

      throw new Error(`Unexpected role in E2E preset test: ${role}`)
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
    unitWorkflowVersion: 2,
    config: {
      projectRoot: '/workspace',
      provider: 'reference',
      model: 'reference-model',
      transport: 'direct',
      allowedTools: ['host_read_file', 'host_run_probe'],
      direct: { durable: true, runtime: { modules: ['state'] } },
      supervision: true,
      supervisionContext: 'reports',
      revision: {
        policy: {
          objective: 'Satisfy the recorded user request.',
          requirements: [{ id: 'user_task', text: 'Follow the recorded user request.' }],
        },
      },
    },
  })
  engine.controller = sessionId
  const orchestrator = new UnitFlowOrchestrator(engine)
  const specs = createControlToolSpecs(engine, orchestrator)
  const wfTool = specs.find(s => s.name === 'dynamic_context_workflow')
  let finalState = await wfTool.execute({ action: 'start' }, { sessionId })
  await orchestrator.drive(sessionId)
  for (let i = 0; i < 8; i++) {
    finalState = await wfTool.execute({ action: 'status' }, { sessionId })
    if (finalState.phase === 'COMPLETE' || finalState.phase === 'FAILED' || finalState.phase === 'NEEDS_ATTENTION') break
    const act = ['NEEDS_PLAN_APPROVAL', 'WAITING_PLAN_APPROVAL'].includes(finalState.phase) ? 'approve' : 'continue'
    await wfTool.execute({ action: act }, { sessionId })
    await orchestrator.drive(sessionId)
  }
  finalState = await wfTool.execute({ action: 'status' }, { sessionId })

  assert.equal(finalState.phase, 'COMPLETE', `Expected COMPLETE, got ${JSON.stringify(finalState)}`)
  assert.ok(observedInputs.unit_router, 'unit_router must have run')
  assert.ok(observedInputs.executor, 'executor must have run')
  assert.ok(observedInputs.result_check, 'result_check must have run')
  assert.equal(executorTurn, 2, 'executor completed in 2 turns with zero rework or repair loops')

  // Verify routeDeliveryPlan was durably persisted in blobs for root node
  const rootId = engine.graph.read().graph.state.plan.nodes[0].id
  const persisted = readRouteDeliveryPlan(engine, rootId)
  assert.equal(persisted?.goalDeliveryMap?.length, 3)
  assert.equal(persisted?.goalDeliveryMap?.[2]?.preset, 'FACTUAL_EXPLANATION')
})

test('Router Preset #4: unitRouteInput reports alreadyHasSeparateTerminal=true on child implement unit beside sibling audit terminal', () => {
  const runner = {
    config: { revision: { policy: { objective: 'obj', requirements: [] } } },
    graph: {
      workflowLimits: { maxDepth: 3 },
      unitLimit: () => ({ configured: 12 }),
    },
  }
  const state = {
    revision: 3,
    graph: {
      state: {
        plan: {
          title: 'Split task',
          hierarchy: { version: 2, maxDepth: 3 },
          nodes: [
            { id: 'root', key: 'root', parent: null, kind: 'container', label: 'Root', acceptance: 'All done', terminal: 'audit' },
            { id: 'implement', key: 'implement', parent: 'root', kind: 'leaf', label: 'Implement PR', rules: [] },
            { id: 'audit', key: 'audit', parent: 'root', kind: 'leaf', label: 'Independent Audit', rules: [{ id: 'after_impl', when: { node: 'implement', in: ['PASS'] } }] },
          ],
          edges: [],
        },
        leaves: {},
        hierarchy: { groups: {} },
      },
    },
    contexts: {
      version: 'a'.repeat(64),
      nodes: [{ id: 'repo', key: 'repo', content: 'repo', parents: [], mutable: false }],
      bindings: [
        { taskId: 'implement', contexts: ['repo'], inheritReports: [], tools: ['read'], instruction: 'Implement', completion: { kind: 'report' } },
      ],
    },
    supervision: { outcomes: [] },
    planningRecord: {
      report: {
        verification: {
          version: 1,
          deliveryRequired: true,
          requirements: [{ id: 'req_impl', origin: 'USER', statement: 'Implement', source: 'PR', verification: 'test', required: true }],
        },
      },
    },
  }
  const input = unitRouteInput(runner, state, state.graph.state.plan.nodes[1])
  assert.equal(input.parentTopology.alreadyHasSeparateTerminal, true)
  assert.equal(input.parentTopology.parentTerminalKey, 'audit')
  assert.deepEqual(input.parentTopology.siblingKeys, ['implement', 'audit'])
  assert.deepEqual(Object.keys(input.deliveryPresets), DELIVERY_PRESET_IDS)
  assert.equal(input.verificationPlan.requirements[0].id, 'req_impl')
  assert.ok(DELIVERY_PRESET_SPECS.FILE_SHA.evidenceRule.includes('contractChecklist'))
})

test('Router Preset #5: nativeSummaryPayload sets tool_choice=none when !imageTools (keeping tools for KV cache) and passes checkDirectCompaction', () => {
  const config = {
    provider: 'reference',
    model: 'reference-model',
    systemPrompt: 'System prompt',
    maxOutputTokens: 4096,
    direct: {
      durable: true,
      compaction: { strategy: 'dsh-native', contextWindow: 272000 },
    },
  }
  const assembly = {
    protocol: 'dynamic-context-prototype-v1',
    contextVersion: 'b'.repeat(64),
    task: {
      id: 'node_leaf_compact',
      attemptId: 'attempt_compact',
      key: 'root',
      label: 'Compact test',
      instruction: 'Do work',
      completion: { kind: 'report' },
    },
    baseline: {
      conditions: [],
      objective: 'Test compaction',
      executionCriteria: [],
      acceptanceCriteria: [],
      facts: [],
    },
    contexts: [],
    inheritedReports: [],
    tools: ['read'],
    imageTools: false,
  }
  const schemas = [{ name: 'read', description: 'Read file', parameters: { type: 'object', properties: {} } }]
  const prefix = [
    { role: 'system', content: config.systemPrompt },
    { role: 'user', content: taskPrompt(assembly) },
  ]
  const contract = new RequestContract({ config, assembly, seed: prefix, schemas, definitions: [['read', { name: 'read' }]] })
  const payload = nativeSummaryPayload(config, schemas, prefix, undefined, false, true, null, { visualEvidenceToolId: null })
  assert.equal(payload.tool_choice, 'none')
  assert.equal(payload.tools?.length, 1)
  assert.doesNotThrow(() => contract.checkDirectCompaction(payload, prefix))

  const imgPayload = nativeSummaryPayload(config, [{ name: 'read_image', description: 'Read img', parameters: { type: 'object', properties: {} } }], prefix, undefined, true, true, null, { visualEvidenceToolId: 'read_image' })
  assert.equal(imgPayload.tool_choice, undefined)
})

test('Router Preset #6: revision-runtime anchors rolePressureTokens on prior usage.prompt_tokens (no false compaction at >190KB / ~50k real tokens)', async () => {
  const chunk16k = 'alpha beta gamma delta epsilon zeta eta theta iota kappa '.repeat(290) // ~16.5 KB
  const workspaceFiles = Object.fromEntries(
    Array.from({ length: 16 }, (_, i) => [`src/f${i}.py`, `FILE f${i}.py\n${chunk16k}`]),
  )
  const callsByRole = {}
  const sessionId = 'sess_anchored_upper_e2e'
  let maxResultCheckBytes = 0
  const ref = createReferenceHost({
    projectRoot: '/workspace',
    sessionId,
    capabilities: { nativePreplanner: false, userQuestions: true },
    workspaceFiles,
    sessionUserMessages: [
      { id: 'u_anchor', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Check file src/f0.py without premature compaction.' }] },
    ],
    nativeTools: [
      { name: 'host_read', description: 'Read mock file', parameters: { type: 'object', properties: { name: { type: 'string' } }, required: ['name'] } },
    ],
    toolExecutor: async call => ({ content: workspaceFiles[call.args?.name] ?? `FILE ${call.args?.name}\n${chunk16k}`, isError: false }),
    llmComplete: async (payload, { role, purpose }) => {
      callsByRole[role] = (callsByRole[role] ?? 0) + 1
      if (purpose === 'compaction') throw new Error('UNEXPECTED_PREMATURE_COMPACTION')
      const userMsg = payload.messages.find(m => m.role === 'user')?.content ?? ''
      let parsedUser = null
      try { parsedUser = JSON.parse(typeof userMsg === 'string' ? userMsg : '') } catch {}
      if (role === 'preplanning') {
        return {
          responseId: 'r_pre',
          finish: 'tool_calls',
          usage: { prompt_tokens: 1500, completion_tokens: 400 },
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{
              id: 'c_pre',
              type: 'function',
              function: {
                name: 'dynamic_context_submit',
                arguments: JSON.stringify({
                  proposal: {
                    planningReport: {
                      understanding: 'Verify large files without premature compaction.',
                      assumptions: [],
                      design: 'Single leaf',
                      acceptanceStrategy: 'Check behavior',
                      verification: {
                        version: 1,
                        deliveryRequired: false,
                        requirements: [{ id: 'req_1', origin: 'USER', statement: 'Check file', source: 'User', verification: 'inspect', required: true }],
                      },
                    },
                    taskGraph: { title: 'Anchor test', ruleVersion: 1, hierarchy: { version: 2, maxGroupDepth: 2 }, nodes: [{ key: 'root', kind: 'leaf', label: 'Check file' }], edges: [] },
                    contextGraph: {
                      nodes: [{ key: 'ctx', content: 'Repo context', parents: [] }],
                      bindings: [{
                        unit: 'root',
                        baseline: { conditions: [], objective: 'Check file', executionCriteria: ['Read file'], acceptanceCriteria: ['Verified'], facts: [] },
                        instruction: 'Read file and report.',
                        contexts: ['ctx'],
                        inheritReports: [],
                        tools: ['host_read'],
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
        return { responseId: 'r_rev', finish: 'stop', usage: { prompt_tokens: 2000, completion_tokens: 50 }, text: JSON.stringify({ verdict: 'APPROVE', reason: 'ok' }) }
      }
      if (role === 'unit_router') {
        return { responseId: 'r_route', finish: 'stop', usage: { prompt_tokens: 2500, completion_tokens: 80 }, text: JSON.stringify({ action: 'EXECUTE', reason: 'single leaf' }) }
      }
      if (role === 'executor') {
        if (callsByRole.executor === 1) {
          return {
            responseId: 'r_ex1',
            finish: 'tool_calls',
            usage: { prompt_tokens: 3000, completion_tokens: 60 },
            message: {
              role: 'assistant',
              content: null,
              tool_calls: [
                { id: 'c_ex_read_0', type: 'function', function: { name: 'host_read', arguments: '{"name":"src/f0.py"}' } },
                { id: 'c_ex_read_1', type: 'function', function: { name: 'host_read', arguments: '{"name":"src/f1.py"}' } },
                { id: 'c_ex_read_2', type: 'function', function: { name: 'host_read', arguments: '{"name":"src/f2.py"}' } },
                { id: 'c_ex_read_3', type: 'function', function: { name: 'host_read', arguments: '{"name":"src/f3.py"}' } },
              ],
            },
          }
        }
        return {
          responseId: 'r_ex2',
          finish: 'stop',
          usage: { prompt_tokens: 22000, completion_tokens: 200 },
          text: JSON.stringify({
            outcome: 'PASS',
            summary: 'Read src/f0.py..src/f3.py cleanly.',
            artifacts: [],
            executionReport: {
              workHistory: [`Read src/f0.py..src/f3.py via host_read`, chunk16k, chunk16k, chunk16k],
              results: [{ criterion: 'Check file src/f0.py', result: 'Verified FILE f0.py directly', artifactRefs: [], testIds: [] }],
              directories: [],
              tests: [],
              limitations: [],
              verification: [{
                requirementId: 'req_1',
                status: 'VERIFIED',
                method: 'ANALYSIS',
                target: 'src/f0.py',
                environment: 'offline static read',
                testIds: [],
                sourceCitations: [{ callId: 'c_ex_read_0', quote: 'FILE f0.py' }],
                limits: [],
                conclusion: 'Observed FILE f0.py directly.',
              }],
            },
          }),
        }
      }
      if (role === 'result_check') {
        const turn = callsByRole.result_check
        const payloadBytes = Buffer.byteLength(JSON.stringify({ messages: payload.messages, tools: payload.tools }), 'utf8')
        if (payloadBytes > maxResultCheckBytes) maxResultCheckBytes = payloadBytes
        const toolNames = (payload.tools ?? []).map(t => t.function?.name)
        const reportSource = parsedUser?.submission?._reportIndex?.source ?? parsedUser?.execution?._reportIndex?.source
        // Perform 16 distinct 16KB reads (>250KB > 190,080 threshold if measured as 1 byte = 1 token!),
        // while provider reports realistic ~30k..62k real prompt_tokens << 190,080.
        if (turn <= 16) {
          const start = turn * 100
          if (toolNames.includes('dynamic_context_blockage_report') && reportSource) {
            return {
              responseId: `r_rc_${turn}`,
              finish: 'tool_calls',
              usage: { prompt_tokens: 30000 + turn * 2000, completion_tokens: 80 },
              message: {
                role: 'assistant',
                content: null,
                tool_calls: [{ id: `c_rc_${turn}`, type: 'function', function: { name: 'dynamic_context_blockage_report', arguments: JSON.stringify({ source: reportSource, path: '', start, end: start + 16000 }) } }],
              },
            }
          }
          if (toolNames.includes('dynamic_context_read_evidence')) {
            return {
              responseId: `r_rc_${turn}`,
              finish: 'tool_calls',
              usage: { prompt_tokens: 30000 + turn * 2000, completion_tokens: 80 },
              message: {
                role: 'assistant',
                content: null,
                tool_calls: [{ id: `c_rc_${turn}`, type: 'function', function: { name: 'dynamic_context_read_evidence', arguments: JSON.stringify({ id: 'source-000001', start, end: start + 16000 }) } }],
              },
            }
          }
          throw new Error(`No reader tool available on result_check; tools=${JSON.stringify(toolNames)}`)
        }
        return {
          responseId: 'r_rc_done',
          finish: 'stop',
          usage: { prompt_tokens: 64000, completion_tokens: 120 },
          text: JSON.stringify({ verdict: 'ACCEPT', reason: 'Verified src/f0.py evidence directly.', issues: [] }),
        }
      }
      if (role === 'task_reporter') {
        const rootRef = parsedUser?.reports?.[0] ?? parsedUser?.sourceIndex?.sources?.[0] ?? parsedUser?.materialSummary?.reports?.[0]
        const summaryQuote = rootRef?.value?.result?.summary ?? 'Read src/f0.py..src/f3.py cleanly.'
        return {
          responseId: 'r_tr',
          finish: 'stop',
          usage: { prompt_tokens: 4000, completion_tokens: 80 },
          text: JSON.stringify({
            title: 'Anchored Pressure Report',
            summary: 'Verified src/f0.py without false compaction.',
            achievements: ['Checked src/f0.py'],
            limitations: [],
            verification: ['Source citation verified'],
            nextSteps: [],
            evidence: [{ source: rootRef.source, sha256: rootRef.sha256, path: '/result/summary', quote: summaryQuote }],
          }),
        }
      }
      throw new Error(`Unexpected role ${role}`)
    },
  })
  // Simulate Arm B exactMeter: false (no exact provider input token meter)
  const hostNoMeter = {
    ...ref.host,
    capabilities: { ...ref.host.capabilities, userQuestions: true },
    session: { ...ref.host.session, askUser: async () => ({ selected: ['auto_start'] }) },
    llm: {
      resolveRoute: ref.host.llm.resolveRoute,
      complete: ref.host.llm.complete,
    },
  }
  const engine = new UnitFlowEngine({
    host: hostNoMeter,
    unitWorkflowVersion: 2,
    config: {
      projectRoot: '/workspace',
      provider: 'reference',
      model: 'reference-model',
      transport: 'direct',
      maxOutputTokens: 16384,
      dynamicContextMaxBytes: 16384,
      allowedTools: ['host_read'],
      supervision: true,
      supervisionContext: 'reports',
      direct: {
        durable: true,
        contextWindow: 272000,
        compaction: { strategy: 'dsh-native', contextWindow: 272000 },
        runtime: { modules: ['state'] },
      },
      revision: {
        policy: {
          objective: 'Satisfy the recorded user request.',
          requirements: [{ id: 'user_task', text: 'Follow the recorded user request.' }],
        },
      },
    },
  })
  engine.controller = sessionId
  const orchestrator = new UnitFlowOrchestrator(engine)
  const wfTool = createControlToolSpecs(engine, orchestrator).find(t => t.name === 'dynamic_context_workflow')
  await wfTool.execute({ action: 'start' }, { sessionId })
  await orchestrator.drive(sessionId)
  let finalState
  for (let i = 0; i < 8; i++) {
    finalState = await wfTool.execute({ action: 'status' }, { sessionId })
    if (['COMPLETE', 'FAILED', 'NEEDS_ATTENTION'].includes(finalState.phase)) break
    const act = ['NEEDS_PLAN_APPROVAL', 'WAITING_PLAN_APPROVAL'].includes(finalState.phase) ? 'approve' : 'continue'
    await wfTool.execute({ action: act }, { sessionId })
    await orchestrator.drive(sessionId)
  }
  finalState = await wfTool.execute({ action: 'status' }, { sessionId })
  assert.equal(finalState.phase, 'COMPLETE', `Expected COMPLETE, got ${JSON.stringify(finalState)}`)
  assert.ok(maxResultCheckBytes > 195000, `Expected result_check payload >195KB (got ${maxResultCheckBytes} bytes) to exercise anchoredUpper`)
  assert.equal(callsByRole.compaction ?? 0, 0, 'Must NOT trigger premature compaction when anchored prompt_tokens is ~60k << 190k')
})

test('Router Preset #7 (SWE UnitFlow): workspaceAuditSnapshot + registered result_check diff/blackbox probe tools catch a defect -> RETURN(WORK) -> result_work fixes -> ACCEPT -> COMPLETE', async () => {
  const sessionId = 'sess_swe_unitflow_probe_e2e'
  let buggy = true
  let probeCalls = 0
  let digestCalls = 0
  let resultCheckPasses = 0
  const callsByRole = {}

  const ref = createReferenceHost({
    projectRoot: '/workspace',
    sessionId,
    capabilities: { nativePreplanner: false, userQuestions: true },
    workspaceFiles: {
      'src/calc.py': 'def parse(d):\n    return "ia" in d\n',
    },
    sessionUserMessages: [
      { id: 'u_swe', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Fix parse(d) so empty ia=[] returns False.' }] },
    ],
    nativeTools: [
      { name: 'host_edit', description: 'Fix calc.py', parameters: { type: 'object', properties: { fix: { type: 'boolean' } }, required: ['fix'] } },
      { name: 'host_test', description: 'Run test', parameters: { type: 'object', properties: {}, additionalProperties: false } },
    ],
    toolExecutor: async call => {
      if (call.name === 'host_edit') {
        if (call.args?.fix) buggy = false
        return { content: buggy ? 'Wrote buggy parse(d)' : 'Fixed parse(d) to bool(d.get("ia"))', isError: false }
      }
      if (call.name === 'host_test') {
        return { content: '1 passed (non-empty ia case)', isError: false }
      }
      throw new Error('Unexpected tool ' + call.name)
    },
    llmComplete: async (payload, { role }) => {
      callsByRole[role] = (callsByRole[role] ?? 0) + 1
      const userMsg = payload.messages.find(m => m.role === 'user')?.content ?? ''
      let parsedUser = null
      try { parsedUser = JSON.parse(typeof userMsg === 'string' ? userMsg : '') } catch {}

      if (role === 'preplanning') {
        return {
          responseId: 'r_pre',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{
              id: 'c_pre',
              type: 'function',
              function: {
                name: 'dynamic_context_submit',
                arguments: JSON.stringify({
                  proposal: {
                    planningReport: {
                      understanding: 'Fix parse(d) empty list handling',
                      assumptions: [],
                      design: 'Update src/calc.py',
                      acceptanceStrategy: 'Verify empty ia=[] returns False',
                      verification: {
                        version: 1,
                        deliveryRequired: false,
                        requirements: [{ id: 'req_empty_ia', origin: 'USER', statement: 'parse({"ia": []}) returns False', source: 'User', verification: 'test empty ia', required: true }],
                      },
                    },
                    taskGraph: { title: 'Fix parse', ruleVersion: 1, hierarchy: { version: 2, maxGroupDepth: 2 }, nodes: [{ key: 'root', kind: 'leaf', label: 'Fix parse(d)' }], edges: [] },
                    contextGraph: {
                      nodes: [{ key: 'ctx', content: 'src/calc.py', parents: [] }],
                      bindings: [{
                        unit: 'root',
                        baseline: { conditions: [], objective: 'Fix parse(d)', executionCriteria: ['Update parse(d)'], acceptanceCriteria: ['parse({"ia": []}) is False'], facts: [] },
                        instruction: 'Fix parse(d).',
                        contexts: ['ctx'],
                        inheritReports: [],
                        tools: ['host_edit', 'host_test'],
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
      if (role === 'reviewer') return { responseId: 'r_rev', finish: 'stop', text: JSON.stringify({ verdict: 'APPROVE', reason: 'ok' }) }
      if (role === 'unit_router') return { responseId: 'r_route', finish: 'stop', text: JSON.stringify({ action: 'EXECUTE', reason: 'single leaf' }) }
      if (role === 'executor' || role === 'result_work') {
        const turn = callsByRole[role]
        const toolNames = (payload.tools ?? []).map(t => t.function?.name)
        assert.ok(toolNames.includes('swe_changed_files_digest'), `${role} must receive registered swe_changed_files_digest extension`)
        if (turn === 1) {
          const isFix = role === 'result_work'
          return {
            responseId: `r_${role}_1`,
            finish: 'tool_calls',
            message: {
              role: 'assistant',
              content: null,
              tool_calls: [
                { id: `c_${role}_edit`, type: 'function', function: { name: 'host_edit', arguments: JSON.stringify({ fix: isFix }) } },
                { id: `c_${role}_test`, type: 'function', function: { name: 'host_test', arguments: '{}' } },
                { id: `c_${role}_dig`, type: 'function', function: { name: 'swe_changed_files_digest', arguments: '{}' } },
              ],
            },
          }
        }
        return {
          responseId: `r_${role}_2`,
          finish: 'stop',
          text: JSON.stringify({
            outcome: 'PASS',
            summary: role === 'result_work' ? 'Fixed parse(d) to use bool(d.get("ia")).' : 'Updated parse(d).',
            artifacts: [],
            executionReport: {
              workHistory: [role === 'result_work' ? 'Fixed empty ia handling' : 'Initial edit'],
              results: [{ criterion: 'parse empty ia', result: 'Tested', artifactRefs: [], testIds: ['t1'] }],
              directories: [],
              tests: [{ id: 't1', criterion: 'parse', status: 'PASS', expected: 'ok', observed: '1 passed (non-empty ia case)', callId: `c_${role}_test`, quote: '1 passed (non-empty ia case)' }],
              limitations: [],
              verification: [{ requirementId: 'req_empty_ia', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'src/calc.py', environment: 'local', testIds: ['t1'], limits: [], conclusion: 'Checked' }],
            },
          }),
        }
      }
      if (role === 'result_check') {
        const toolNames = (payload.tools ?? []).map(t => t.function?.name)
        assert.ok(toolNames.includes('swe_workspace_diff'), 'result_check must expose swe_workspace_diff')
        assert.ok(toolNames.includes('swe_blackbox_probe'), 'result_check must expose swe_blackbox_probe')
        assert.equal(parsedUser?.workspaceAuditSnapshot?.profile, 'swe-unitflow-v1')
        const hasProbeResult = payload.messages.some(m => m.role === 'tool' && String(m.content).includes('probeExit'))
        if (!hasProbeResult) {
          resultCheckPasses++
          return {
            responseId: `r_rc_probe_${resultCheckPasses}`,
            finish: 'tool_calls',
            message: {
              role: 'assistant',
              content: null,
              tool_calls: [
                { id: `c_rc_diff_${resultCheckPasses}`, type: 'function', function: { name: 'swe_workspace_diff', arguments: '{}' } },
                { id: `c_rc_probe_${resultCheckPasses}`, type: 'function', function: { name: 'swe_blackbox_probe', arguments: '{"command":"python -c assert_empty_ia"}' } },
              ],
            },
          }
        }
        if (buggy) {
          return {
            responseId: 'r_rc_reject',
            finish: 'stop',
            text: JSON.stringify({
              verdict: 'RETURN',
              reason: 'Black-box probe failed: parse({"ia": []}) returned True instead of False.',
              issues: [{ path: '/submission/outcome', item: 'req_empty_ia', reason: 'parse({"ia": []}) returned True instead of False', correction: 'WORK', expected: 'parse({"ia": []}) == False', observed: 'probeExit=1 AssertionError: returned True' }],
            }),
          }
        }
        return {
          responseId: 'r_rc_accept',
          finish: 'stop',
          text: JSON.stringify({ verdict: 'ACCEPT', reason: 'Diff and black-box probe verified cleanly.', issues: [] }),
        }
      }
      if (role === 'task_reporter') {
        const rootRef = parsedUser?.reports?.[0] ?? parsedUser?.sourceIndex?.sources?.[0]
        return {
          responseId: 'r_tr',
          finish: 'stop',
          text: JSON.stringify({
            title: 'SWE UnitFlow Audit Report',
            summary: 'Fixed parse(d) after adversarial probe caught empty ia bug.',
            achievements: ['Fixed parse(d)'],
            limitations: [],
            verification: ['Black-box probe passed after rework'],
            nextSteps: [],
            evidence: [{ source: rootRef.source, sha256: rootRef.sha256, path: '/result/summary', quote: rootRef?.value?.result?.summary ?? 'Fixed parse(d) to use bool(d.get("ia")).' }],
          }),
        }
      }
      throw new Error(`Unexpected role ${role}`)
    },
  })

  const sweHost = {
    ...ref.host,
    capabilities: { ...ref.host.capabilities, userQuestions: true },
    session: { ...ref.host.session, askUser: async () => ({ selected: ['auto_start'] }) },
    workspace: {
      ...ref.host.workspace,
      auditDiffSnapshot: () => ({
        profile: 'swe-unitflow-v1',
        changedFileCount: 1,
        changedFiles: [{ path: 'src/calc.py', status: 'M' }],
        diffPreview: buggy ? '+ return "ia" in d' : '+ return bool(d.get("ia"))',
      }),
    },
  }
  const engine = new UnitFlowEngine({
    host: sweHost,
    unitWorkflowVersion: 2,
    config: {
      projectRoot: '/workspace',
      provider: 'reference',
      model: 'reference-model',
      transport: 'direct',
      allowedTools: ['host_edit', 'host_test'],
      supervision: true,
      supervisionContext: 'reports',
      direct: { durable: true, runtime: { modules: ['state'] } },
      revision: { policy: { objective: 'Fix parse(d)', requirements: [{ id: 'user_task', text: 'Fix parse(d)' }] } },
    },
  })
  engine.roleTools.registerTool({
    pluginId: 'swe-unitflow',
    registrationId: 'swe-digest',
    toolId: 'swe_changed_files_digest',
    roles: ['executor', 'result_work'],
    effect: 'read',
    workspaceRoot: '/workspace',
    schema: { type: 'function', function: { name: 'swe_changed_files_digest', description: 'Digest', parameters: { type: 'object', properties: {}, additionalProperties: false } } },
    authorize: async () => true,
    execute: async () => { digestCalls++; return { changedFileCount: 1, artifactsTemplate: [] } },
  })
  engine.roleTools.registerTool({
    pluginId: 'swe-unitflow',
    registrationId: 'swe-diff',
    toolId: 'swe_workspace_diff',
    roles: ['result_check'],
    effect: 'read',
    workspaceRoot: '/workspace',
    schema: { type: 'function', function: { name: 'swe_workspace_diff', description: 'Diff', parameters: { type: 'object', properties: {}, additionalProperties: false } } },
    authorize: async () => true,
    execute: async () => ({ content: buggy ? '+ return "ia" in d' : '+ return bool(d.get("ia"))' }),
  })
  engine.roleTools.registerTool({
    pluginId: 'swe-unitflow',
    registrationId: 'swe-probe',
    toolId: 'swe_blackbox_probe',
    roles: ['result_check'],
    effect: 'read',
    workspaceRoot: '/workspace',
    schema: { type: 'function', function: { name: 'swe_blackbox_probe', description: 'Probe', parameters: { type: 'object', properties: { command: { type: 'string' } }, required: ['command'], additionalProperties: false } } },
    authorize: async () => true,
    execute: async () => { probeCalls++; return { probeExit: buggy ? 1 : 0, treeUnchanged: true } },
  })

  engine.controller = sessionId
  const orchestrator = new UnitFlowOrchestrator(engine)
  const wfTool = createControlToolSpecs(engine, orchestrator).find(t => t.name === 'dynamic_context_workflow')
  await wfTool.execute({ action: 'start' }, { sessionId })
  await orchestrator.drive(sessionId)
  let finalState
  for (let i = 0; i < 8; i++) {
    finalState = await wfTool.execute({ action: 'status' }, { sessionId })
    if (['COMPLETE', 'FAILED', 'NEEDS_ATTENTION'].includes(finalState.phase)) break
    const act = ['NEEDS_PLAN_APPROVAL', 'WAITING_PLAN_APPROVAL'].includes(finalState.phase) ? 'approve' : 'continue'
    await wfTool.execute({ action: act }, { sessionId })
    await orchestrator.drive(sessionId)
  }
  finalState = await wfTool.execute({ action: 'status' }, { sessionId })
  assert.equal(finalState.phase, 'COMPLETE', `Expected COMPLETE, got ${JSON.stringify(finalState)}`)
  assert.equal(buggy, false, 'result_work must have fixed the bug caught by result_check black-box probe')
  assert.equal(probeCalls, 2, 'result_check must have probed both before and after rework')
  assert.equal(digestCalls, 2, 'executor and result_work both invoked swe_changed_files_digest')
  assert.equal(callsByRole.result_work, 2, 'targeted result_work must have executed')
})

test('Router Preset #8: safeReadArchiveSource, readLocalSource, and safeSearchArchiveSources return structured tool errors instead of throwing on out-of-range reads', () => {
  const ref = createReferenceHost({})
  const journal = new DirectJournal(ref.blobs, 'runs/archive_range_test', {
    taskId: 'node_1',
    attemptId: 'att_range',
    contextVersion: sha256Text('v1'),
    owner: 'owner_1',
    graphRevision: 1,
    sessionId: 'sess_range',
  })
  const arch = journal.archive([
    { role: 'user', content: 'hello world' },
    { role: 'tool', tool_call_id: 'c1', content: 'short payload' },
  ])

  // Low-level journal.readSource stays strict
  assert.throws(
    () => journal.readSource({ archive_id: arch.id, message_index: 194, offset: 0, length: 500 }),
    { code: 'DIRECT_ARCHIVE_READ_RANGE' },
  )

  // safeReadArchiveSource catches out-of-range message_index cleanly (pos-112 turn #105 regression)
  const badIdx = safeReadArchiveSource(journal, { archive_id: arch.id, message_index: 194, offset: 0, length: 500 })
  assert.equal(badIdx.isError, true)
  assert.equal(badIdx.error, 'DIRECT_ARCHIVE_READ_RANGE')
  assert.equal(badIdx.meta.messageCount, 2)
  assert.deepEqual(badIdx.meta.validMessageIndexRange, [0, 1])

  // safeReadArchiveSource catches out-of-range offset cleanly with validOffsetRange
  const badOff = safeReadArchiveSource(journal, { archive_id: arch.id, message_index: 1, offset: 9999, length: 100 })
  assert.equal(badOff.isError, true)
  assert.equal(badOff.error, 'DIRECT_ARCHIVE_READ_RANGE')
  assert.equal(badOff.meta.totalCharacters, 'short payload'.length)
  assert.deepEqual(badOff.meta.validOffsetRange, [0, 'short payload'.length])

  // safeReadArchiveSource catches unknown archive_id cleanly
  const badArch = safeReadArchiveSource(journal, { archive_id: 'nonexistent', message_index: 0, offset: 0, length: 10 })
  assert.equal(badArch.isError, true)
  assert.equal(badArch.error, 'DIRECT_ARCHIVE_NOT_OWNED')
  assert.deepEqual(badArch.meta.availableArchives, [arch.id])

  // readLocalSource also catches out-of-range offset cleanly
  const localErr = readLocalSource(
    journal,
    { materialSummary: { reader: { arguments: { archive_id: arch.id } } } },
    { archive_id: arch.id, message_index: 0, offset: 9999, length: 100 },
  )
  assert.equal(localErr.isError, true)
  assert.equal(localErr.error, 'DIRECT_ARCHIVE_READ_RANGE')

  // safeSearchArchiveSources catches invalid cursor cleanly
  const badSearch = safeSearchArchiveSources(journal, {
    query: 'short',
    cursor: { scope: 'wrong_scope', document: 0, offset: 0 },
  })
  assert.equal(badSearch.isError, true)
  assert.equal(badSearch.error, 'EVIDENCE_SEARCH_ARGUMENT')

  // Valid reads still pass through unmodified
  const ok = safeReadArchiveSource(journal, { archive_id: arch.id, message_index: 1, offset: 0, length: 50 })
  assert.equal(ok.text, 'short payload')
  assert.equal(ok.isError, undefined)
})

test('Router Preset #9: maxWorkReturns caps RETURN(WORK) cycles, preserves unresolved defects, and records honest FAILED without coercing ACCEPT', async () => {
  const sessionId = 'sess_max_work_returns'
  const observedReviewCycles = []
  let workReturnAttempts = 0
  let workExecutions = 0
  let testSeq = 0

  const ref = createReferenceHost({
    projectRoot: '/workspace',
    sessionId,
    capabilities: { nativePreplanner: false, userQuestions: true },
    sessionUserMessages: [
      { id: 'u_cap', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Fix query so tests pass.' }] },
    ],
    nativeTools: [
      {
        name: 'host_test',
        description: 'Run tests',
        parameters: { type: 'object', properties: {}, additionalProperties: false },
      },
    ],
    toolExecutor: async call => {
      if (call.name === 'host_test') return { content: `run ${++testSeq}: 1 passed`, isError: false }
      throw new Error(`unexpected tool ${call.name}`)
    },
    llmComplete: async (payload, options = {}) => {
      const role = options.role
      const userText = payload.messages.find(m => m.role === 'user')?.content ?? ''
      let parsedUser = null
      try { parsedUser = JSON.parse(userText) } catch {}

      if (role === 'preplanning') {
        return {
          responseId: 'r_pp_cap',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{
              id: 'c_pre_cap',
              type: 'function',
              function: {
                name: 'dynamic_context_submit',
                arguments: JSON.stringify({
                  proposal: {
                    planningReport: {
                      understanding: 'Fix query',
                      assumptions: [],
                      design: 'Run host_test',
                      acceptanceStrategy: 'Verify host_test passes',
                      verification: {
                        version: 1,
                        deliveryRequired: false,
                        requirements: [{ id: 'req_q', origin: 'USER', statement: 'Fix query', source: 'User', verification: 'run host_test', required: true }],
                      },
                    },
                    taskGraph: { title: 'Cap rework test', ruleVersion: 1, hierarchy: { version: 2, maxGroupDepth: 2 }, nodes: [{ key: 'root', kind: 'leaf', label: 'Fix query' }], edges: [] },
                    contextGraph: {
                      nodes: [{ key: 'ctx', content: 'Fix query.', parents: [] }],
                      bindings: [{
                        unit: 'root',
                        baseline: { conditions: [], objective: 'Fix query', executionCriteria: ['Run host_test'], acceptanceCriteria: ['host_test passes'], facts: [] },
                        instruction: 'Fix query.',
                        contexts: ['ctx'],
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
      if (role === 'reviewer') {
        return { responseId: 'r_rev_cap', finish: 'stop', text: JSON.stringify({ verdict: 'APPROVE', reason: 'ok' }) }
      }
      if (role === 'unit_router') {
        return {
          responseId: 'r_ur_cap',
          finish: 'stop',
          text: JSON.stringify({
            action: 'EXECUTE',
            reason: 'single unit',
          }),
        }
      }
      if (role === 'executor' || role === 'result_work') {
        const hasTool = payload.messages.some(m => m.role === 'tool' && String(m.content).includes('1 passed'))
        if (!hasTool) {
          if (role === 'result_work') workExecutions++
          return {
            responseId: `r_${role}_call_${testSeq}`,
            finish: 'tool_calls',
            message: {
              role: 'assistant',
              content: null,
              tool_calls: [{ id: `c_${role}_${workExecutions}_${testSeq}`, type: 'function', function: { name: 'host_test', arguments: '{}' } }],
            },
          }
        }
        const toolMsg = payload.messages.findLast(m => m.role === 'tool')
        const callId = toolMsg.tool_call_id
        const observedLine = `run ${testSeq}: 1 passed`
        return {
          responseId: `r_${role}_done_${testSeq}`,
          finish: 'stop',
          text: JSON.stringify({
            outcome: 'PASS',
            summary: `Completed ${role} pass ${workExecutions}.`,
            artifacts: [],
            executionReport: {
              workHistory: [`Ran host_test (${role})`],
              results: [{ criterion: 'Fix query', result: observedLine, artifactRefs: [], testIds: ['t1'] }],
              directories: [],
              tests: [{ id: 't1', criterion: 'Fix query', status: 'PASS', expected: '1 passed', observed: observedLine, callId, quote: observedLine }],
              limitations: [],
              verification: [{ requirementId: 'req_q', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'host_test', environment: 'local', testIds: ['t1'], limits: [], conclusion: observedLine }],
            },
          }),
        }
      }
      if (role === 'result_check') {
        observedReviewCycles.push(structuredClone(parsedUser?.reviewCycle))
        workReturnAttempts++
        // Attempt RETURN(WORK) on cycles 1, 2, AND 3 — cycles 1 & 2 trigger result_work,
        // while cycle 3 is preserved honestly as unresolved FAILED without spawning a 3rd rework!
        return {
          responseId: `r_rc_ret_${workReturnAttempts}`,
          finish: 'stop',
          text: JSON.stringify({
            verdict: 'RETURN',
            reason: `Rework attempt #${workReturnAttempts}`,
            issues: [{
              path: '/submission/outcome',
              item: 'req_q',
              reason: `Cycle ${workReturnAttempts} defect`,
              correction: 'WORK',
              expected: 'improved behavior',
              observed: 'previous behavior',
            }],
          }),
        }
      }
      if (role === 'task_reporter') {
        const rootRef = parsedUser?.reports?.[0] ?? parsedUser?.sourceIndex?.sources?.[0]
        const summaryText = rootRef?.value?.result?.summary ?? 'Rework limit reached (2/2); unresolved audit defects preserved: Rework attempt #3'
        return {
          responseId: 'r_tr_cap',
          finish: 'stop',
          text: JSON.stringify({
            title: 'Rework Cap Report',
            summary: 'Stopped at maxWorkReturns=2 with unresolved defects preserved.',
            achievements: [],
            limitations: ['Cycle 3 defect remained unresolved at rework limit'],
            verification: ['host_test ran'],
            nextSteps: ['Resolve cycle 3 defect'],
            evidence: [{ source: rootRef.source, sha256: rootRef.sha256, path: '/result/summary', quote: summaryText }],
          }),
        }
      }
      throw new Error(`Unexpected role ${role}`)
    },
  })

  const engine = new UnitFlowEngine({
    host: {
      ...ref.host,
      capabilities: { ...ref.host.capabilities, userQuestions: true },
      session: { ...ref.host.session, askUser: async () => ({ selected: ['auto_start'] }) },
    },
    unitWorkflowVersion: 2,
    config: {
      projectRoot: '/workspace',
      provider: 'reference',
      model: 'reference-model',
      transport: 'direct',
      allowedTools: ['host_test'],
      supervision: true,
      maxWorkReturns: 2,
      supervisionContext: 'reports',
      direct: { durable: true, runtime: { modules: ['state'] } },
      revision: { policy: { objective: 'Fix query', requirements: [{ id: 'req_q', text: 'Fix query' }] } },
    },
  })
  engine.controller = sessionId
  const orchestrator = new UnitFlowOrchestrator(engine)
  const wfTool = createControlToolSpecs(engine, orchestrator).find(t => t.name === 'dynamic_context_workflow')
  await wfTool.execute({ action: 'start' }, { sessionId })
  await orchestrator.drive(sessionId)
  let finalState
  for (let i = 0; i < 12; i++) {
    finalState = await wfTool.execute({ action: 'status' }, { sessionId })
    if (['COMPLETE', 'FAILED', 'NEEDS_ATTENTION'].includes(finalState.phase)) break
    const act = ['NEEDS_PLAN_APPROVAL', 'WAITING_PLAN_APPROVAL'].includes(finalState.phase) ? 'approve' : 'continue'
    await wfTool.execute({ action: act }, { sessionId })
    await orchestrator.drive(sessionId)
  }
  finalState = await wfTool.execute({ action: 'status' }, { sessionId })
  assert.equal(finalState.phase, 'COMPLETE', `Expected COMPLETE, got ${JSON.stringify(finalState)}`)
  assert.equal(workExecutions, 2, 'result_work must run at most maxWorkReturns=2 times')
  assert.equal(workReturnAttempts, 3, 'result_check runs 3 cycles (initial + 2 reworks) without in-role limit bounce')
  const savedOutcome = engine.graph.read().supervision.outcomes.at(-1)
  assert.equal(savedOutcome.result.outcome, 'FAILED', 'Exhausted rework with real WORK defects must commit honestly as FAILED, never coerced PASS')
  assert.equal(savedOutcome.check.reworkLimitExhausted, true, 'check receipt must mark reworkLimitExhausted=true')
  assert.ok(
    savedOutcome.result.executionReport.limitations.some(line => line.includes('[UNRESOLVED_AUDIT_DEFECT]') && line.includes('Cycle 3 defect')),
    'Unresolved audit defects must be preserved in executionReport.limitations',
  )
  assert.deepEqual(observedReviewCycles, [
    { priorWorkReturns: 0, maxWorkReturns: 2, workReturnsRemaining: 2 },
    { priorWorkReturns: 1, maxWorkReturns: 2, workReturnsRemaining: 1 },
    { priorWorkReturns: 2, maxWorkReturns: 2, workReturnsRemaining: 0 },
  ])
})

test('Router Preset #10: unit_router recovery after finish=length syncs runUnit version and proceeds to executor without FLOW_STATE_CHANGED', async () => {
  const sessionId = 'sess_unit_router_resume_007'
  let routerCalls = 0
  let executorCalls = 0
  let testSeq = 0

  const ref = createReferenceHost({
    projectRoot: '/workspace',
    sessionId,
    capabilities: { nativePreplanner: false, userQuestions: true },
    sessionUserMessages: [
      { id: 'u_007', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Implement fix cleanly.' }] },
    ],
    nativeTools: [
      {
        name: 'host_test',
        description: 'Run tests',
        parameters: { type: 'object', properties: {}, additionalProperties: false },
      },
    ],
    toolExecutor: async call => {
      if (call.name === 'host_test') return { content: `run ${++testSeq}: ok`, isError: false }
      throw new Error(`unexpected tool ${call.name}`)
    },
    llmComplete: async (payload, options = {}) => {
      const role = options.role
      const userText = payload.messages.find(m => m.role === 'user')?.content ?? ''
      let parsedUser = null
      try { parsedUser = JSON.parse(userText) } catch {}

      if (role === 'preplanning') {
        return {
          responseId: 'r_pp_007',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{
              id: 'c_pre_007',
              type: 'function',
              function: {
                name: 'dynamic_context_submit',
                arguments: JSON.stringify({
                  proposal: {
                    planningReport: {
                      understanding: 'Implement fix',
                      assumptions: [],
                      design: 'Update code',
                      acceptanceStrategy: 'Run host_test',
                      verification: {
                        version: 1,
                        deliveryRequired: false,
                        requirements: [{ id: 'req_fix', origin: 'USER', statement: 'Implement fix', source: 'User', verification: 'run host_test', required: true }],
                      },
                    },
                    taskGraph: { title: 'Resume unit_router test', ruleVersion: 1, hierarchy: { version: 2, maxGroupDepth: 2 }, nodes: [{ key: 'root', kind: 'leaf', label: 'Implement fix' }], edges: [] },
                    contextGraph: {
                      nodes: [{ key: 'ctx', content: 'Implement fix.', parents: [] }],
                      bindings: [{
                        unit: 'root',
                        baseline: { conditions: [], objective: 'Implement fix', executionCriteria: ['Run host_test'], acceptanceCriteria: ['host_test ok'], facts: [] },
                        instruction: 'Implement fix.',
                        contexts: ['ctx'],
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
      if (role === 'reviewer') {
        return { responseId: 'r_rev_007', finish: 'stop', text: JSON.stringify({ verdict: 'APPROVE', reason: 'ok' }) }
      }
      if (role === 'unit_router') {
        routerCalls++
        if (routerCalls === 1) {
          // Simulate pos-007 truncation on 1st call -> leaves runUnit row at prior checksum while supervision enters UNIT_ROUTE
          return { responseId: 'r_ur_trunc', finish: 'length', text: '' }
        }
        return { responseId: 'r_ur_ok', finish: 'stop', text: JSON.stringify({ action: 'EXECUTE', reason: 'single leaf' }) }
      }
      if (role === 'executor') {
        executorCalls++
        const hasTool = payload.messages.some(m => m.role === 'tool' && String(m.content).includes('ok'))
        if (!hasTool) {
          return {
            responseId: 'r_ex_call',
            finish: 'tool_calls',
            message: {
              role: 'assistant',
              content: null,
              tool_calls: [{ id: 'c_ex_test', type: 'function', function: { name: 'host_test', arguments: '{}' } }],
            },
          }
        }
        return {
          responseId: 'r_ex_done',
          finish: 'stop',
          text: JSON.stringify({
            outcome: 'PASS',
            summary: 'Fix implemented and verified.',
            artifacts: [],
            executionReport: {
              workHistory: ['Ran host_test'],
              results: [{ criterion: 'Implement fix', result: 'run 1: ok', artifactRefs: [], testIds: ['t1'] }],
              directories: [],
              tests: [{ id: 't1', criterion: 'Implement fix', status: 'PASS', expected: 'ok', observed: 'run 1: ok', callId: 'c_ex_test', quote: 'run 1: ok' }],
              limitations: [],
              verification: [{ requirementId: 'req_fix', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'host_test', environment: 'local', testIds: ['t1'], limits: [], conclusion: 'ok' }],
            },
          }),
        }
      }
      if (role === 'result_check') {
        return { responseId: 'r_rc_007', finish: 'stop', text: JSON.stringify({ verdict: 'ACCEPT', reason: 'Verified.', issues: [] }) }
      }
      if (role === 'task_reporter') {
        const rootRef = parsedUser?.reports?.[0] ?? parsedUser?.sourceIndex?.sources?.[0]
        return {
          responseId: 'r_tr_007',
          finish: 'stop',
          text: JSON.stringify({
            title: 'Recovered Report',
            summary: 'Recovered after unit_router truncation.',
            achievements: ['Implemented fix'],
            limitations: [],
            verification: ['host_test ok'],
            nextSteps: [],
            evidence: [{ source: rootRef.source, sha256: rootRef.sha256, path: '/result/summary', quote: rootRef?.value?.result?.summary ?? 'Fix implemented and verified.' }],
          }),
        }
      }
      throw new Error(`Unexpected role ${role}`)
    },
  })

  const engine = new UnitFlowEngine({
    host: {
      ...ref.host,
      capabilities: { ...ref.host.capabilities, userQuestions: true },
      session: { ...ref.host.session, askUser: async () => ({ selected: ['auto_start'] }) },
    },
    unitWorkflowVersion: 2,
    config: {
      projectRoot: '/workspace',
      provider: 'reference',
      model: 'reference-model',
      transport: 'direct',
      allowedTools: ['host_test'],
      supervision: true,
      supervisionContext: 'reports',
      direct: { durable: true, runtime: { modules: ['state'] } },
      revision: { policy: { objective: 'Implement fix', requirements: [{ id: 'req_fix', text: 'Implement fix' }] } },
    },
  })
  engine.controller = sessionId
  const orchestrator = new UnitFlowOrchestrator(engine)
  const wfTool = createControlToolSpecs(engine, orchestrator).find(t => t.name === 'dynamic_context_workflow')
  await wfTool.execute({ action: 'start' }, { sessionId })
  await orchestrator.drive(sessionId)

  // First drive hits NEEDS_ATTENTION on unit_router finish=length (exact pos-007 seq=10 behavior)
  let st = await wfTool.execute({ action: 'status' }, { sessionId })
  assert.equal(st.phase, 'NEEDS_ATTENTION')
  assert.equal(st.reason, 'REVISION_ROLE_TOOLS_FORBIDDEN')

  // Continuing must complete unit_router via continueSupervision AND enter executor cleanly without FLOW_STATE_CHANGED!
  await wfTool.execute({ action: 'continue' }, { sessionId })
  await orchestrator.drive(sessionId)
  st = await wfTool.execute({ action: 'status' }, { sessionId })
  assert.equal(st.phase, 'COMPLETE', `Expected COMPLETE after unit_router recovery, got ${JSON.stringify(st)}`)
  assert.equal(routerCalls, 2, 'unit_router must not re-run after releaseUnit')
  assert.equal(executorCalls, 2, 'executor must run cleanly after unit_router recovery')
})

test('Router Preset #11: durable continuation preserves roleToolPolicy when extension tool was also bound in bindings[0].tools (no DIRECT_RESUME_CONTEXT_CHANGED) and misplaced proposal.taskGraph gives actionable error', async () => {
  const sessionId = 'session_resume_ext_tool_r17'
  let preplanCalls = 0
  let seenNestingHint = false
  let executorCalls = 0

  const ref = createReferenceHost({
    projectRoot: '/workspace',
    sessionId,
    capabilities: { nativePreplanner: false, userQuestions: true },
    sessionUserMessages: [
      { id: 'u_r17', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Implement fix cleanly.' }] },
    ],
    nativeTools: [
      {
        name: 'host_test',
        description: 'Run tests',
        parameters: { type: 'object', properties: {}, additionalProperties: false },
      },
    ],
    toolExecutor: async call => {
      if (call.name === 'host_test') return { content: 'ok', isError: false }
      throw new Error(`unexpected tool ${call.name}`)
    },
    llmComplete: async (payload, options = {}) => {
      const role = options.role
      const userMsg = [...payload.messages].reverse().find(m => m.role === 'user')?.content ?? ''
      let parsedUser = null
      try { parsedUser = JSON.parse(userMsg) } catch {}

      if (role === 'preplanning') {
        preplanCalls++
        if (preplanCalls === 1) {
          // Simulate R17-035 mistake: taskGraph placed outside proposal
          return {
            responseId: 'r_pre_bad',
            finish: 'tool_calls',
            message: {
              role: 'assistant',
              content: null,
              tool_calls: [{
                id: 'c_pre_bad',
                type: 'function',
                function: {
                  name: 'dynamic_context_submit',
                  arguments: JSON.stringify({
                    proposal: { planningReport: { understanding: 'Fix', assumptions: [], design: 'Fix', acceptanceStrategy: 'Test', verification: { deliveryRequired: false, requirements: [{ id: 'req_fix', statement: 'Fix', verification: 'Test' }] } } },
                    taskGraph: { title: 'Fix', hierarchy: { version: 2 }, ruleVersion: 1, nodes: [{ key: 'root', kind: 'leaf', label: 'Fix' }], edges: [] },
                  }),
                },
              }],
            },
          }
        }
        const toolMsg = [...payload.messages].reverse().find(m => m.role === 'tool')?.content ?? ''
        if (String(toolMsg).includes('INSIDE the proposal object')) seenNestingHint = true
        return {
          responseId: 'r_pre_ok',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{
              id: 'c_pre_ok',
              type: 'function',
              function: {
                name: 'dynamic_context_submit',
                arguments: JSON.stringify({
                  proposal: {
                    planningReport: {
                      understanding: 'Fix',
                      assumptions: [],
                      design: 'Fix',
                      acceptanceStrategy: 'Test',
                      verification: {
                        version: 1,
                        deliveryRequired: false,
                        requirements: [{ id: 'req_fix', origin: 'USER', statement: 'Fix', source: 'User', verification: 'run host_test', required: true }],
                      },
                    },
                    taskGraph: { title: 'Fix', hierarchy: { version: 2, maxGroupDepth: 2 }, ruleVersion: 1, nodes: [{ key: 'root', kind: 'leaf', label: 'Fix' }], edges: [] },
                    contextGraph: {
                      nodes: [{ key: 'ctx', content: 'Fix target', parents: [] }],
                      bindings: [{
                        unit: 'root',
                        baseline: { conditions: ['repo ready'], objective: 'Fix', executionCriteria: ['Fix'], acceptanceCriteria: ['Test passes'], facts: [] },
                        instruction: 'Fix and test.',
                        contexts: ['ctx'],
                        inheritReports: [],
                        // Exact R17-139/176/218/221 condition: extension tool ALSO included in bindings[0].tools!
                        tools: ['host_test', 'swe_changed_files_digest'],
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
      if (role === 'reviewer') return { responseId: 'r_rev_11', finish: 'stop', text: JSON.stringify({ verdict: 'APPROVE', reason: 'ok' }) }
      if (role === 'unit_router') return { responseId: 'r_ur_11', finish: 'stop', text: JSON.stringify({ action: 'EXECUTE', reason: 'single leaf' }) }
      if (role === 'executor') {
        executorCalls++
        if (executorCalls === 1) {
          return {
            responseId: 'r_ex_1',
            finish: 'tool_calls',
            message: {
              role: 'assistant',
              content: null,
              tool_calls: [{ id: 'c_ex_1', type: 'function', function: { name: 'host_test', arguments: '{}' } }],
            },
          }
        }
        if (executorCalls === 2) {
          // Interrupt mid-execution so durable checkpoint saves continuation with roleToolPolicy
          throw new Error('SIMULATED_TRANSIENT_INTERRUPT')
        }
        return {
          responseId: 'r_ex_done',
          finish: 'stop',
          text: JSON.stringify({
            outcome: 'PASS',
            summary: 'Resumed and verified cleanly.',
            artifacts: [],
            executionReport: {
              workHistory: ['Ran host_test and resumed'],
              results: [{ criterion: 'Fix', result: 'ok', artifactRefs: [], testIds: ['t1'] }],
              directories: [],
              tests: [{ id: 't1', criterion: 'Fix', status: 'PASS', expected: 'ok', observed: 'ok', callId: 'c_ex_1', quote: 'ok' }],
              limitations: [],
              verification: [{ requirementId: 'req_fix', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'host_test', environment: 'local', testIds: ['t1'], limits: [], conclusion: 'ok' }],
            },
          }),
        }
      }
      if (role === 'result_check') return { responseId: 'r_rc_11', finish: 'stop', text: JSON.stringify({ verdict: 'ACCEPT', reason: 'Verified.', issues: [] }) }
      if (role === 'task_reporter') {
        const rootRef = parsedUser?.reports?.[0] ?? parsedUser?.sourceIndex?.sources?.[0]
        return {
          responseId: 'r_tr_11',
          finish: 'stop',
          text: JSON.stringify({
            title: 'Resumed Report',
            summary: 'Resumed cleanly with extension tool in bindings.',
            achievements: ['Fixed'],
            limitations: [],
            verification: ['host_test ok'],
            nextSteps: [],
            evidence: [{ source: rootRef.source, sha256: rootRef.sha256, path: '/result/summary', quote: rootRef?.value?.result?.summary ?? 'Resumed and verified cleanly.' }],
          }),
        }
      }
      throw new Error(`Unexpected role ${role}`)
    },
  })

  const engine = new UnitFlowEngine({
    host: {
      ...ref.host,
      capabilities: { ...ref.host.capabilities, userQuestions: true },
      session: { ...ref.host.session, askUser: async () => ({ selected: ['auto_start'] }) },
    },
    unitWorkflowVersion: 2,
    config: {
      projectRoot: '/workspace',
      provider: 'reference',
      model: 'reference-model',
      transport: 'direct',
      allowedTools: ['host_test'],
      supervision: true,
      supervisionContext: 'reports',
      direct: { durable: true, runtime: { modules: ['state'] } },
      revision: { policy: { objective: 'Fix', requirements: [{ id: 'req_fix', text: 'Fix' }] } },
    },
  })
  engine.roleTools.registerTool({
    pluginId: 'swe-unitflow',
    registrationId: 'swe-digest',
    toolId: 'swe_changed_files_digest',
    roles: ['executor', 'result_work'],
    effect: 'read',
    workspaceRoot: '/workspace',
    schema: { type: 'function', function: { name: 'swe_changed_files_digest', description: 'Digest', parameters: { type: 'object', properties: {}, additionalProperties: false } } },
    authorize: async () => true,
    execute: async () => ({ changedFileCount: 0, artifactsTemplate: [] }),
  })
  engine.controller = sessionId
  const orchestrator = new UnitFlowOrchestrator(engine)
  const wfTool = createControlToolSpecs(engine, orchestrator).find(t => t.name === 'dynamic_context_workflow')
  await wfTool.execute({ action: 'start' }, { sessionId })
  await orchestrator.drive(sessionId)

  let st = await wfTool.execute({ action: 'status' }, { sessionId })
  assert.equal(st.phase, 'NEEDS_ATTENTION', `Expected transient pause before continue, got ${JSON.stringify(st)}`)
  assert.notEqual(st.reason, 'DIRECT_RESUME_CONTEXT_CHANGED')

  await wfTool.execute({ action: 'continue' }, { sessionId })
  await orchestrator.drive(sessionId)
  st = await wfTool.execute({ action: 'status' }, { sessionId })
  assert.equal(st.phase, 'COMPLETE', `Expected COMPLETE after durable resume, got ${JSON.stringify(st)}`)
  assert.equal(seenNestingHint, true, 'Missing proposal.taskGraph must emit actionable nesting hint')
})

test('Router Preset #12: finish=length whitespace-degeneration loops in preplanning (R18-214) and executor (R18-207) recover cleanly without NO_SUBMISSION or 170KB feedback pollution', async () => {
  const sessionId = 'session_length_loop_recovery_r18'
  let preplanCalls = 0
  let executorCalls = 0
  let maxFeedbackLen = 0
  let sawPreplanRecoveryPrompt = false
  let sawExecutorLengthHint = false

  const ref = createReferenceHost({
    projectRoot: '/workspace',
    sessionId,
    capabilities: { nativePreplanner: false, userQuestions: true },
    sessionUserMessages: [
      { id: 'u_r18_len', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Implement fix cleanly.' }] },
    ],
    nativeTools: [
      { name: 'host_test', description: 'Run tests', parameters: { type: 'object', properties: {}, additionalProperties: false } },
    ],
    toolExecutor: async call => {
      if (call.name === 'host_test') return { content: 'ok', isError: false }
      throw new Error(`unexpected tool ${call.name}`)
    },
    llmComplete: async (payload, options = {}) => {
      const role = options.role
      const userMsg = [...payload.messages].reverse().find(m => m.role === 'user')?.content ?? ''
      let parsedUser = null
      try { parsedUser = JSON.parse(userMsg) } catch {}

      if (role === 'preplanning') {
        preplanCalls++
        if (preplanCalls === 1) {
          // Simulate exact R18-214 failure: finish=length with 67KB whitespace loop inside dynamic_context_submit
          return {
            responseId: 'r_pre_len_loop',
            finish: 'length',
            message: {
              role: 'assistant',
              content: null,
              tool_calls: [{
                id: 'c_pre_loop',
                type: 'function',
                function: {
                  name: 'dynamic_context_submit',
                  arguments: '{"proposal":{"planningReport":{' + ' \n '.repeat(22000),
                },
              }],
            },
          }
        }
        if (String(userMsg).includes('finish=length')) sawPreplanRecoveryPrompt = true
        // Ensure the 66KB garbage assistant message was NOT pushed into messages
        assert.ok(JSON.stringify(payload.messages).length < 25000, 'Truncated preplanning loop must not bloat messages')
        return {
          responseId: 'r_pre_ok_12',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{
              id: 'c_pre_ok_12',
              type: 'function',
              function: {
                name: 'dynamic_context_submit',
                arguments: JSON.stringify({
                  proposal: {
                    planningReport: {
                      understanding: 'Fix',
                      assumptions: [],
                      design: 'Fix',
                      acceptanceStrategy: 'Test',
                      verification: {
                        version: 1,
                        deliveryRequired: false,
                        requirements: [{ id: 'req_fix', origin: 'USER', statement: 'Fix', source: 'User', verification: 'run host_test', required: true }],
                      },
                    },
                    taskGraph: { title: 'Fix', hierarchy: { version: 2, maxGroupDepth: 2 }, ruleVersion: 1, nodes: [{ key: 'root', kind: 'leaf', label: 'Fix' }], edges: [] },
                    contextGraph: {
                      nodes: [{ key: 'ctx', content: 'Fix target', parents: [] }],
                      bindings: [{
                        unit: 'root',
                        baseline: { conditions: ['repo ready'], objective: 'Fix', executionCriteria: ['Fix'], acceptanceCriteria: ['Test passes'], facts: [] },
                        instruction: 'Fix and test.',
                        contexts: ['ctx'],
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
      if (role === 'reviewer') return { responseId: 'r_rev_12', finish: 'stop', text: JSON.stringify({ verdict: 'APPROVE', reason: 'ok' }) }
      if (role === 'unit_router') return { responseId: 'r_ur_12', finish: 'stop', text: JSON.stringify({ action: 'EXECUTE', reason: 'single leaf' }) }
      if (role === 'executor') {
        executorCalls++
        if (executorCalls === 1) {
          return {
            responseId: 'r_ex_12_1',
            finish: 'tool_calls',
            message: { role: 'assistant', content: null, tool_calls: [{ id: 'c_ex_12_1', type: 'function', function: { name: 'host_test', arguments: '{}' } }] },
          }
        }
        if (executorCalls === 2) {
          // Simulate exact R18-207 failure: finish=length with 170KB whitespace loop inside dynamic_context_generate_report
          return {
            responseId: 'r_ex_12_loop',
            finish: 'length',
            message: {
              role: 'assistant',
              content: null,
              tool_calls: [{
                id: 'c_ex_12_loop',
                type: 'function',
                function: {
                  name: 'dynamic_context_generate_report',
                  arguments: '{"report":{"outcome":"PASS","summary":"x",' + '  \n   '.repeat(30000),
                },
              }],
            },
          }
        }
        const feedbackMsg = [...payload.messages].reverse().find(m => m.role === 'user' && String(m.content).includes('validation-feedback-v1'))
        if (feedbackMsg) {
          maxFeedbackLen = String(feedbackMsg.content).length
          if (String(feedbackMsg.content).includes('finish=length')) sawExecutorLengthHint = true
        }
        return {
          responseId: 'r_ex_12_done',
          finish: 'stop',
          text: JSON.stringify({
            outcome: 'PASS',
            summary: 'Recovered after truncated JSON loop.',
            artifacts: [],
            executionReport: {
              workHistory: ['Ran host_test and recovered from truncated JSON'],
              results: [{ criterion: 'Fix', result: 'ok', artifactRefs: [], testIds: ['t1'] }],
              directories: [],
              tests: [{ id: 't1', criterion: 'Fix', status: 'PASS', expected: 'ok', observed: 'ok', callId: 'c_ex_12_1', quote: 'ok' }],
              limitations: [],
              verification: [{ requirementId: 'req_fix', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'host_test', environment: 'local', testIds: ['t1'], limits: [], conclusion: 'ok' }],
            },
          }),
        }
      }
      if (role === 'result_check') return { responseId: 'r_rc_12', finish: 'stop', text: JSON.stringify({ verdict: 'ACCEPT', reason: 'Verified.', issues: [] }) }
      if (role === 'task_reporter') {
        const rootRef = parsedUser?.reports?.[0] ?? parsedUser?.sourceIndex?.sources?.[0]
        return {
          responseId: 'r_tr_12',
          finish: 'stop',
          text: JSON.stringify({
            title: 'Recovered Length Loop Report',
            summary: 'Recovered cleanly from truncated loops.',
            achievements: ['Fixed'],
            limitations: [],
            verification: ['host_test ok'],
            nextSteps: [],
            evidence: [{ source: rootRef.source, sha256: rootRef.sha256, path: '/result/summary', quote: rootRef?.value?.result?.summary ?? 'Recovered after truncated JSON loop.' }],
          }),
        }
      }
      throw new Error(`Unexpected role ${role}`)
    },
  })

  const engine = new UnitFlowEngine({
    host: {
      ...ref.host,
      capabilities: { ...ref.host.capabilities, userQuestions: true },
      session: { ...ref.host.session, askUser: async () => ({ selected: ['auto_start'] }) },
    },
    unitWorkflowVersion: 2,
    config: {
      projectRoot: '/workspace',
      provider: 'reference',
      model: 'reference-model',
      transport: 'direct',
      allowedTools: ['host_test'],
      supervision: true,
      supervisionContext: 'reports',
      direct: { durable: true, runtime: { modules: ['state'] } },
      revision: { policy: { objective: 'Fix', requirements: [{ id: 'req_fix', text: 'Fix' }] } },
    },
  })
  engine.controller = sessionId
  const orchestrator = new UnitFlowOrchestrator(engine)
  const wfTool = createControlToolSpecs(engine, orchestrator).find(t => t.name === 'dynamic_context_workflow')
  await wfTool.execute({ action: 'start' }, { sessionId })
  await orchestrator.drive(sessionId)

  const st = await wfTool.execute({ action: 'status' }, { sessionId })
  assert.equal(st.phase, 'COMPLETE', `Expected COMPLETE after length-loop recoveries, got ${JSON.stringify(st)}`)
  assert.equal(sawPreplanRecoveryPrompt, true, 'Preplanning must recover cleanly from finish=length')
  assert.equal(sawExecutorLengthHint, true, 'Executor validation feedback must warn about finish=length')
  assert.ok(maxFeedbackLen > 0 && maxFeedbackLen < 6000, `Expected compact sanitized feedback (<6KB), got ${maxFeedbackLen} bytes`)
})

test('Router Preset #13 (P0-1 + P1-2): single-copy userTaskContract dedups trailing newline, reaches executor/result_work directly, and suppresses empty planning_history tool', async () => {
  const sessionId = 'sess_p01_dedup_executor_contract'
  const exactPrompt = 'Implement exact_public_api(alpha, beta=True) and preserve dispatcher hook get_manager().\n'
  let preplanTools = null
  let preplanUserPrompt = null
  let executorUserText = null
  let executorTools = null
  let routerUserKeys = null
  let routerAcceptsSecondary = false

  // Direct unit check on extractUserTaskContract with trailing newline + identical trimmed commandArgs
  const fakeRunner = {
    host: {
      session: {
        userMessages: () => [{ id: 'u1', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: exactPrompt }] }],
        commandArgs: () => exactPrompt.trim(),
        listRecords: () => [],
      },
    },
  }
  const extracted = extractUserTaskContract(fakeRunner, sessionId, 'cmd_1')
  assert.equal(extracted.text, exactPrompt.trim(), 'Trailing-newline user message + trimmed commandArgs must deduplicate to 1 copy')
  assert.equal(extracted.sources.length, 1, 'Should produce exactly 1 source entry')
  assert.equal(extracted.sources[0].text, undefined, 'Single-source userTaskContract must omit redundant sources[0].text to prevent 2x JSON bloat')

  const ref = createReferenceHost({
    projectRoot: '/workspace',
    sessionId,
    capabilities: { nativePreplanner: false, userQuestions: true },
    sessionUserMessages: [
      { id: 'u_exact', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: exactPrompt }] },
    ],
    nativeTools: [
      { name: 'host_test', description: 'Run tests', parameters: { type: 'object', properties: {}, additionalProperties: false } },
    ],
    toolExecutor: async call => {
      if (call.name === 'host_test') return { content: 'ok: 1 passed', isError: false }
      throw new Error(`unexpected tool ${call.name}`)
    },
    llmComplete: async (payload, options = {}) => {
      const role = options.role
      const userText = payload.messages.find(m => m.role === 'user')?.content ?? ''
      let parsedUser = null
      try { parsedUser = JSON.parse(userText) } catch {}

      if (role === 'preplanning') {
        preplanTools = (payload.tools ?? []).map(t => t.function?.name ?? t.name)
        preplanUserPrompt = userText
        return {
          responseId: 'r_pp_13',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{
              id: 'c_pp_13',
              type: 'function',
              function: {
                name: 'dynamic_context_submit',
                arguments: JSON.stringify({
                  proposal: {
                    planningReport: {
                      understanding: 'Compressed summary omitting exact symbols',
                      assumptions: [],
                      design: 'Single leaf',
                      acceptanceStrategy: 'Run host_test',
                      verification: {
                        version: 1,
                        deliveryRequired: false,
                        requirements: [{ id: 'req_api', origin: 'USER', statement: 'Implement API', source: 'User', verification: 'run host_test', required: true }],
                      },
                    },
                    taskGraph: { title: 'Short title', ruleVersion: 1, hierarchy: { version: 2, maxGroupDepth: 2 }, nodes: [{ key: 'root', kind: 'leaf', label: 'Short label' }], edges: [] },
                    contextGraph: {
                      nodes: [{ key: 'ctx', content: 'Short note.', parents: [] }],
                      bindings: [{
                        unit: 'root',
                        baseline: { conditions: [], objective: 'Short', executionCriteria: ['Run host_test'], acceptanceCriteria: ['Pass'], facts: [] },
                        instruction: 'Short instruction.',
                        contexts: ['ctx'],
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
      if (role === 'reviewer') return { responseId: 'r_rev_13', finish: 'stop', text: JSON.stringify({ verdict: 'APPROVE', reason: 'ok' }) }
      if (role === 'unit_router') {
        routerUserKeys = Object.keys(parsedUser ?? {})
        routerAcceptsSecondary = true
        return {
          responseId: 'r_ur_13',
          finish: 'stop',
          text: JSON.stringify({
            action: 'EXECUTE',
            reason: 'Direct execution with combined FILE_SHA + BEHAVIOR_CLAIM preset.',
            goalDeliveryMap: [{
              requirementId: 'req_api',
              preset: 'FILE_SHA',
              secondaryPresets: ['BEHAVIOR_CLAIM'],
              deliverable: 'exact_public_api verified via host_test',
              evidenceCondition: 'Verify symbol signature and get_manager() live dispatch',
              contractChecklist: ['exact_public_api(alpha, beta=True)', 'get_manager()'],
            }],
          }),
        }
      }
      if (role === 'executor') {
        if (!executorUserText) {
          executorUserText = userText
          executorTools = payload.tools ?? []
        }
        const hasTool = payload.messages.some(m => m.role === 'tool' && String(m.content).includes('ok: 1 passed'))
        if (!hasTool) {
          return {
            responseId: 'r_ex_13_call',
            finish: 'tool_calls',
            message: {
              role: 'assistant',
              content: null,
              tool_calls: [{ id: 'c_ex_13_1', type: 'function', function: { name: 'host_test', arguments: '{}' } }],
            },
          }
        }
        return {
          responseId: 'r_ex_13_done',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{
              id: 'c_ex_13_rep',
              type: 'function',
              function: {
                name: 'dynamic_context_generate_report',
                arguments: JSON.stringify({
                  report: {
                    outcome: 'PASS',
                    summary: 'Implemented exact_public_api and verified get_manager().',
                    artifacts: [],
                    limitations: [], // Deliberately misplaced at top-level to test lossless P1-1 normalization!
                    executionReport: {
                      workHistory: ['Implemented API and ran host_test'],
                      results: [{ criterion: 'API works', result: 'ok: 1 passed', artifactRefs: [], testIds: ['t1'] }],
                      directories: [],
                      tests: [{ id: 't1', criterion: 'API works', status: 'PASS', expected: 'ok: 1 passed', observed: 'ok: 1 passed', callId: 'c_ex_13_1', quote: 'ok: 1 passed' }],
                      verification: [{ requirementId: 'req_api', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'host_test', environment: 'local', testIds: ['t1'], limits: [], conclusion: 'ok: 1 passed' }],
                    },
                  },
                }),
              },
            }],
          },
        }
      }
      if (role === 'result_check') return { responseId: 'r_rc_13', finish: 'stop', text: JSON.stringify({ verdict: 'ACCEPT', reason: 'Verified.', issues: [] }) }
      if (role === 'task_reporter') {
        const rootRef = parsedUser?.reports?.[0] ?? parsedUser?.sourceIndex?.sources?.[0]
        return {
          responseId: 'r_tr_13',
          finish: 'stop',
          text: JSON.stringify({
            title: 'P0-1 + P1-1 Report',
            summary: 'Verified end-to-end.',
            achievements: ['Delivered exact_public_api'],
            limitations: [],
            verification: ['host_test passed'],
            nextSteps: [],
            evidence: [{ source: rootRef.source, sha256: rootRef.sha256, path: '/result/summary', quote: rootRef?.value?.result?.summary ?? 'Implemented exact_public_api and verified get_manager().' }],
          }),
        }
      }
      throw new Error(`Unexpected role ${role}`)
    },
  })

  const engine = new UnitFlowEngine({
    host: {
      ...ref.host,
      capabilities: { ...ref.host.capabilities, userQuestions: true },
      session: { ...ref.host.session, askUser: async () => ({ selected: ['auto_start'] }) },
    },
    unitWorkflowVersion: 2,
    config: {
      projectRoot: '/workspace',
      provider: 'reference',
      model: 'reference-model',
      transport: 'direct',
      allowedTools: ['host_test'],
      supervision: true,
      supervisionContext: 'reports',
      direct: { durable: true, runtime: { modules: ['state'] } },
      revision: { policy: { objective: 'Complete the task requested in this session.', requirements: [{ id: 'placeholder', text: 'Complete the task.' }] } },
    },
  })
  engine.controller = sessionId
  const orchestrator = new UnitFlowOrchestrator(engine)
  const wfTool = createControlToolSpecs(engine, orchestrator).find(t => t.name === 'dynamic_context_workflow')
  await wfTool.execute({ action: 'start' }, { sessionId })
  await orchestrator.drive(sessionId)

  const st = await wfTool.execute({ action: 'status' }, { sessionId })
  assert.equal(st.phase, 'COMPLETE', `Expected COMPLETE, got ${JSON.stringify(st)}`)
  assert.ok(!preplanTools.includes('dynamic_context_planning_history'), 'preplanning must NOT expose empty dynamic_context_planning_history when records === 0')
  assert.equal(preplanUserPrompt.split('exact_public_api').length - 1, 1, 'preplanning user prompt must contain the original prompt exactly once')
  assert.ok(executorUserText.includes('exact_public_api(alpha, beta=True)'), 'executor MUST receive original userTaskContract verbatim even when taskContract & label are compressed')
  assert.equal(executorUserText.split('exact_public_api(alpha, beta=True)').length - 1, 2, 'executor prompt should have 1x userTaskContract + 1x contractChecklist (no 4x duplication)')
  assert.equal(routerAcceptsSecondary, true, 'unit_router must accept secondaryPresets on a single goalDeliveryMap entry')
  assert.ok(routerUserKeys.indexOf('userTaskContract') < routerUserKeys.indexOf('revision'), 'unitRouteInput must place static userTaskContract before dynamic revision for KV prefix caching')
  const genTool = executorTools.find(t => (t.function?.name ?? t.name) === 'dynamic_context_generate_report')
  assert.ok(genTool, 'executor must expose dynamic_context_generate_report')
  const genSpec = genTool.function ?? genTool
  assert.ok(genSpec.description.length < 1000, `dynamic_context_generate_report description must drop duplicate 5KB prose (got ${genSpec.description.length} chars)`)
  assert.ok(genSpec.parameters?.properties?.report?.properties?.executionReport?.properties?.limitations, 'dynamic_context_generate_report must expose structured executionReport JSON schema')
})

test('Router Preset #14 (P1-1): parseExecutionDisposition normalizes misplaced fields and SUPERVISION_TEST_QUOTE_NOT_FOUND provides tailExcerpt on long output', async () => {
  const norm = parseExecutionDisposition(JSON.stringify({
    outcome: 'PASS',
    summary: 'Done',
    artifacts: [],
    limitations: ['offline dep'],
    verification: [{ requirementId: 'r1', status: 'LIMITED', method: 'STATIC', target: 'x', environment: 'local', testIds: [], limits: ['offline'], conclusion: 'ok' }],
    executionReport: { workHistory: ['w'], results: [], directories: [], tests: [] },
  }))
  assert.deepEqual(norm.value.executionReport.limitations, ['offline dep'])
  assert.equal(norm.value.limitations, undefined)
  assert.equal(norm.value.executionReport.verification.length, 1)
  assert.equal(norm.value.verification, undefined)
  assert.ok(norm.envelope?.structuralNormalization?.includes('nested-executionReport-fields'))

  const longOut = 'HEADER_LINE\n' + 'collecting tests...\n'.repeat(40) + '=== 15 passed in 0.42s ===\n'
  const ref = createReferenceHost({ projectRoot: '/workspace', sessionId: 'sess_tail_quote' })
  await assert.rejects(
    () => inspectExecutionReport(
      { host: ref.host },
      {
        outcome: 'PASS',
        summary: 'Done',
        artifacts: [],
        executionReport: {
          workHistory: ['Ran pytest'],
          results: [{ criterion: 'tests', result: 'passed', artifactRefs: [], testIds: ['t1'] }],
          directories: [],
          tests: [{ id: 't1', criterion: 'tests', status: 'PASS', expected: 'pass', observed: 'pass', callId: 'c1', quote: 'all checks succeeded' }],
          limitations: [],
        },
      },
      { tools: [{ callId: 'c1', name: 'bash', arguments: { command: 'pytest' }, content: longOut, outcome: 'RETURNED' }] },
      undefined,
      null,
    ),
    err => {
      assert.equal(err.code, 'SUPERVISION_TEST_QUOTE_NOT_FOUND')
      const tail = err.details?.tailExcerpt ?? err.detail?.tailExcerpt ?? err.diagnostic?.issues?.[0]?.tailExcerpt
      assert.ok(tail?.text?.includes('15 passed in 0.42s'), `tailExcerpt must surface the tail summary of long test output, got ${JSON.stringify(err.diagnostic)}`)
      return true
    },
  )
})
