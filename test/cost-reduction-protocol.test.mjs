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
import {
  createReportDraft,
  draftNavigation,
  REPORT_GENERATE,
  REPORT_READ,
  REPORT_EDIT,
  REPORT_SUBMIT,
} from '../engine/evidence/report-draft.mjs'
import {
  buildReceiptNavigation,
  bindReceipt,
} from '../engine/evidence/receipt-selection.mjs'
import { inspectExecutionReport } from '../engine/evidence/report-evidence.mjs'
import { executionReportDraft } from '../engine/evidence/execution-report-tools.mjs'
import { createRoleContext } from '../engine/policies/role-context.mjs'
import { buildSourceIndex } from '../engine/policies/role-input-index.mjs'
import { roleInputMessages } from '../engine/workflow/visibility.mjs'
import { RoleDirectory } from '../engine/workflow/roles.mjs'
import { prepareScopeProposal, hierarchyContext } from '../engine/runtime/hierarchy-context.mjs'
import { directRevisionRole, readRoleRecord } from '../engine/runtime/revision-runtime.mjs'
import { verifyReferencesBatch } from '../engine/blockage-protocol.mjs'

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
        objective: 'Satisfy the recorded user request.',
        requirements: [{ id: 'user_task', text: 'Follow the recorded user request.' }],
      },
    },
    ...overrides,
  }
}

function makeRootProposal(extraTools = [], { deliveryRequired = false, reqIds = ['req_verify'] } = {}) {
  return {
    planningReport: {
      understanding: 'Verify specification in workspace and deliver a verified report.',
      assumptions: ['Workspace input/spec.txt is readable'],
      design: 'Seed root unit; router decides whether to expand or execute directly.',
      acceptanceStrategy: 'Verify output with host_verify tool and audit report.',
      verification: {
        version: 1,
        requirements: reqIds.map(id => ({
          id,
          origin: 'USER',
          statement: `Satisfy requirement ${id}`,
          source: 'Original user task message',
          verification: 'Run host_verify and confirm VERIFIED_OK',
          required: true,
        })),
        deliveryRequired,
      },
    },
    taskGraph: {
      title: 'Cost Reduction Protocol Test Workflow',
      ruleVersion: 1,
      hierarchy: { version: 2, maxGroupDepth: 3 },
      nodes: [{ key: 'root', kind: 'leaf', label: 'Root Delivery Unit' }],
      edges: [],
    },
    contextGraph: {
      nodes: [{ key: 'spec_fact', content: 'Target specification v1', parents: [] }],
      bindings: [{
        task: 'root',
        instruction: 'Verify input/spec.txt and report results.',
        contexts: ['spec_fact'],
        inheritReports: [],
        tools: extraTools,
        completion: { kind: 'report' },
        baseline: {
          conditions: ['Workspace input/spec.txt exists'],
          objective: 'Verify specification and deliver audited result',
          executionCriteria: ['Run host_verify on input/spec.txt'],
          acceptanceCriteria: ['Report cites VERIFIED_OK'],
          facts: ['input/spec.txt is present'],
        },
      }],
    },
  }
}

async function bootWorkflow(ref, sessionId, { afterPlanning = 'auto_start', configOverrides = {} } = {}) {
  const hostWithAsk = {
    ...ref.host,
    capabilities: { ...ref.host.capabilities, userQuestions: true },
    session: {
      ...ref.host.session,
      askUser: async () => ({ selected: [afterPlanning] }),
    },
  }
  const engine = new UnitFlowEngine({
    host: hostWithAsk,
    config: makeEngineConfig(configOverrides),
    unitWorkflowVersion: 2,
  })
  engine.controller = sessionId
  const orchestrator = new UnitFlowOrchestrator(engine)
  const specs = createControlToolSpecs(engine, orchestrator)
  const wfTool = specs.find(s => s.name === 'dynamic_context_workflow')
  await wfTool.execute({ action: 'start' }, { sessionId })
  await orchestrator.drive(sessionId)
  return { engine, orchestrator }
}

test('1. prepareScopeProposal batches coverage + 9 mixed reference errors with deduplicated hints and rejects each defect individually', async () => {
  const sessionId = 'session_batch_scope'
  const ref = createReferenceHost({
    sessionId,
    capabilities: { nativePreplanner: false, userQuestions: true },
    workspaceFiles: { 'input/spec.txt': 'ok' },
    sessionUserMessages: [
      { id: 'u1', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Verify input/spec.txt' }] },
    ],
    llmComplete: async (_payload, { role }) => {
      if (role === 'preplanning') {
        return {
          responseId: 'r_pre',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{ id: 'c_pre', type: 'function', function: { name: 'dynamic_context_submit', arguments: JSON.stringify({ proposal: makeRootProposal() }) } }],
          },
        }
      }
      if (role === 'reviewer') {
        return { responseId: 'r_rev', finish: 'stop', text: JSON.stringify({ verdict: 'APPROVE', reason: 'ok' }) }
      }
      throw new Error('Unexpected role ' + role)
    },
  })
  const { engine } = await bootWorkflow(ref, sessionId, { afterPlanning: 'await_approval' })

  const state = engine.graph.read()
  const rootId = state.graph.state.plan.nodes[0].id
  const { input, catalog } = hierarchyContext(engine, state, rootId)
  const scopeSha = input.blueprint.sha256

  const badRefs = [
    { source: 'scope', sha256: scopeSha, path: '/contextGraph/bindings/root/instruction', quote: 'Verify' },
    { source: 'scope', sha256: scopeSha, path: '/contextGraph/bindings/root/task', quote: 'root' },
    { source: 'scope', sha256: scopeSha, path: '/contextGraph/bindings/99/instruction', quote: 'Verify' },
    { source: 'scope', sha256: scopeSha, path: '/scope/nonexistent', quote: 'x' },
    { source: 'scope', sha256: '0'.repeat(64), path: '/scope/key', quote: 'root' },
    { source: 'unknown:source', sha256: scopeSha, path: '/scope/key', quote: 'root' },
    { source: 'scope', sha256: scopeSha, path: '/scope/key', quote: 'WRONG_QUOTE' },
    { source: 'scope', sha256: scopeSha, path: 'invalid-pointer', quote: 'root' },
    { source: 'scope', sha256: scopeSha, path: '/contextGraph/bindings/root/baseline', quote: 'Verify' },
  ]
  const candidate = {
    action: 'REVISE',
    terminal: 'child_a',
    nodes: [{ key: 'child_a', parent: 'root', kind: 'leaf', label: 'Child A' }],
    edges: [],
    contextGraph: {
      nodes: [],
      bindings: [{
        task: 'child_a',
        instruction: 'Execute child A',
        contexts: ['spec_fact'],
        inheritReports: [],
        tools: [],
        completion: { kind: 'report' },
        baseline: { conditions: [], objective: 'Child A', executionCriteria: ['Do A'], acceptanceCriteria: ['A done'], facts: [] },
      }],
    },
    modifications: [
      { path: '/taskGraph/terminal', reason: 'Set terminal', evidence: badRefs.slice(0, 5) },
      { path: '/taskGraph/nodes/child_a', reason: 'Add child', evidence: badRefs.slice(5) },
    ],
  }

  let thrown
  try {
    prepareScopeProposal(engine, state, rootId, candidate, catalog)
  } catch (error) {
    thrown = error
  }
  assert.ok(thrown, 'Expected batched rejection')
  assert.equal(thrown.code, 'SCOPED_MODIFICATION_REPORT_INCOMPLETE')
  assert.equal(thrown.diagnostic.protocol, 'validation-feedback-v1')
  assert.equal(thrown.diagnostic.issues.length, 10, 'Expected 1 coverage issue + 9 reference issues in a single rejection')
  assert.equal(thrown.diagnostic.issues[0].code, 'SCOPED_MODIFICATION_REPORT_INCOMPLETE')
  assert.equal(thrown.diagnostic.issues[0].path, '/modifications')
  assert.equal(thrown.diagnostic.issues[1].code, 'BLOCKAGE_EVIDENCE_POINTER_MISSING')
  assert.equal(thrown.diagnostic.issues[1].path, '/modifications/0/evidence/0/path')
  assert.equal(thrown.diagnostic.issues[5].code, 'BLOCKAGE_EVIDENCE_HASH_MISMATCH')
  assert.equal(thrown.diagnostic.issues[6].code, 'BLOCKAGE_EVIDENCE_SOURCE_UNKNOWN')
  assert.equal(thrown.diagnostic.issues[7].code, 'BLOCKAGE_EVIDENCE_QUOTE_MISMATCH')
  assert.equal(thrown.diagnostic.issues[8].code, 'BLOCKAGE_EVIDENCE_POINTER_INVALID')
  assert.ok(Array.isArray(thrown.diagnostic.hints) && thrown.diagnostic.hints.length === 2)
  const scopeHint = thrown.diagnostic.hints.find(h => h.source === 'scope')
  assert.ok(scopeHint && scopeHint.sha256 === scopeSha)
  assert.ok(scopeHint.samplePaths.some(p => p.path === '/scope/key' && p.quote === 'root'))
  assert.ok(scopeHint.samplePaths.some(p => p.path === '/contextGraph/bindings/0/instruction'))

  for (const singleBad of [badRefs[0], badRefs[4], badRefs[5], badRefs[6]]) {
    const res = verifyReferencesBatch([{ ref: singleBad, location: '/evidence/0' }], catalog)
    assert.equal(res.errors.length, 1)
  }
})

test('2. task_reporter omits goalCoverage instruction, gets real leaf/group sourceIndex paths, and batches schema + evidence errors', async () => {
  const sessionId = 'session_task_reporter_batch'
  let taskReporterPayload = null
  let taskReporterTurn = 0
  let reporterRejection = null
  const ref = createReferenceHost({
    sessionId,
    capabilities: { nativePreplanner: false, userQuestions: true },
    workspaceFiles: { 'input/spec.txt': 'ok' },
    nativeTools: [{
      name: 'host_verify',
      description: 'Verify input',
      parameters: { type: 'object', properties: {}, additionalProperties: false },
    }],
    sessionUserMessages: [
      { id: 'u1', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Verify input/spec.txt and report.' }] },
    ],
    toolExecutor: async () => ({ content: 'VERIFIED_OK_123', isError: false }),
    llmComplete: async (payload, { role }) => {
      if (role === 'preplanning') {
        return {
          responseId: 'r_pre',
          finish: 'tool_calls',
          message: { role: 'assistant', content: null, tool_calls: [{ id: 'c_pre', type: 'function', function: { name: 'dynamic_context_submit', arguments: JSON.stringify({ proposal: makeRootProposal(['host_verify']) }) } }] },
        }
      }
      if (role === 'reviewer') return { responseId: 'r_rev', finish: 'stop', text: JSON.stringify({ verdict: 'APPROVE', reason: 'ok' }) }
      if (role === 'unit_router') return { responseId: 'r_route', finish: 'stop', text: JSON.stringify({ action: 'EXECUTE', reason: 'Single leaf suffices.' }) }
      if (role === 'executor') {
        const hasTool = payload.messages.some(m => m.role === 'tool' && m.content.includes('VERIFIED_OK_123'))
        if (!hasTool) {
          return { responseId: 'r_e1', finish: 'tool_calls', message: { role: 'assistant', content: null, tool_calls: [{ id: 'c_hv', type: 'function', function: { name: 'host_verify', arguments: '{}' } }] } }
        }
        return {
          responseId: 'r_e2',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{
              id: 'c_gen',
              type: 'function',
              function: {
                name: REPORT_GENERATE,
                arguments: JSON.stringify({
                  report: {
                    outcome: 'PASS',
                    summary: 'Verified input/spec.txt',
                    artifacts: [],
                    executionReport: {
                      workHistory: ['Ran host_verify'],
                      results: [{ criterion: 'Verify', result: 'VERIFIED_OK_123', artifactRefs: [], testIds: ['t1'] }],
                      directories: [],
                      tests: [{ id: 't1', criterion: 'Verify', status: 'PASS', expected: 'VERIFIED_OK_123', observed: 'VERIFIED_OK_123', callId: 'c_hv', quote: 'VERIFIED_OK_123' }],
                      limitations: [],
                      verification: [{ requirementId: 'req_verify', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'host_verify', environment: 'ref', testIds: ['t1'], limits: [], conclusion: 'Verified end-to-end' }],
                    },
                  },
                }),
              },
            }],
          },
        }
      }
      if (role === 'result_check') return { responseId: 'r_rc', finish: 'stop', text: JSON.stringify({ verdict: 'ACCEPT', reason: 'Verified', issues: [] }) }
      if (role === 'task_reporter') {
        taskReporterTurn++
        if (taskReporterTurn === 1) {
          taskReporterPayload = payload
          const userObj = JSON.parse(payload.messages[1].content)
          const src = userObj.sourceIndex.sources[0]
          return {
            responseId: 'r_tr1',
            finish: 'tool_calls',
            message: {
              role: 'assistant',
              content: null,
              tool_calls: [{
                id: 'c_tr1',
                type: 'function',
                function: {
                  name: REPORT_GENERATE,
                  arguments: JSON.stringify({
                    report: {
                      title: 'Bad Report',
                      summary: 'Has extra key and bad pointers',
                      achievements: ['Verified'],
                      limitations: [],
                      verification: ['VERIFIED_OK_123'],
                      nextSteps: [],
                      goalCoverage: [],
                      evidence: [
                        { source: src.source, sha256: src.sha256, path: '/result/deliveries/0/path', quote: 'nope' },
                        { source: src.source, sha256: '0'.repeat(64), path: '/result/summary', quote: 'Verified' },
                      ],
                    },
                  }),
                },
              }],
            },
          }
        }
        const lastTool = payload.messages.findLast(m => m.role === 'tool')
        reporterRejection = JSON.parse(lastTool.content)
        const userObj = JSON.parse(payload.messages[1].content)
        const src = userObj.sourceIndex.sources[0]
        const summaryPtr = src.pointers.find(p => p.path === '/result/summary')
        return {
          responseId: 'r_tr2',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{
              id: 'c_tr2',
              type: 'function',
              function: {
                name: REPORT_GENERATE,
                arguments: JSON.stringify({
                  report: {
                    title: 'Final Report',
                    summary: 'Verified input/spec.txt cleanly',
                    achievements: ['Ran host_verify'],
                    limitations: [],
                    verification: ['req_verify VERIFIED'],
                    nextSteps: [],
                    evidence: [{ source: src.source, sha256: src.sha256, path: summaryPtr.path, quote: summaryPtr.quote }],
                  },
                }),
              },
            }],
          },
        }
      }
      throw new Error('Unexpected role ' + role)
    },
  })

  await bootWorkflow(ref, sessionId, { afterPlanning: 'auto_start' })

  assert.ok(taskReporterPayload, 'task_reporter must have been called')
  assert.ok(!taskReporterPayload.messages[0].content.includes('增加 goalCoverage 数组'))
  const genTool = taskReporterPayload.tools.find(t => t.function.name === REPORT_GENERATE)
  assert.ok(genTool && !genTool.function.description.includes('增加 goalCoverage 数组'))

  const userObj = JSON.parse(taskReporterPayload.messages[1].content)
  assert.ok(userObj.sourceIndex?.sources?.length >= 1)
  const leafCard = userObj.sourceIndex.sources[0]
  assert.ok(leafCard.source.startsWith('report:'))
  assert.ok(leafCard.pointers.some(p => p.path === '/result/executionReport/verification/0/conclusion'))
  assert.ok(!leafCard.pointers.some(p => p.path.startsWith('/result/deliveries')))

  const groupVal = { taskId: 'node_root', result: { outcome: 'PASS', summary: 'Group ok', deliveries: [{ path: 'out/app.js' }], verification: [{ requirementId: 'r1', conclusion: 'Done' }], audit: { summary: 'Audited', limitations: [] } } }
  const groupIdx = buildSourceIndex('task_reporter', {
    scopeId: 'node_root',
    availableSources: [{ source: 'group:node_root', kind: 'report', taskId: 'node_root' }],
    acceptedRoot: groupVal.result,
    reports: [],
  })
  assert.equal(groupIdx.sources[0].source, 'group:node_root')
  assert.equal(groupIdx.sources[0].sha256, digest(groupVal))
  assert.ok(groupIdx.sources[0].pointers.some(p => p.path === '/result/deliveries/0/path' && p.quote === 'out/app.js'))

  assert.ok(reporterRejection?.diagnostic?.issues?.length >= 3)
  assert.ok(reporterRejection.diagnostic.issues.some(i => i.path === '/goalCoverage'))
  assert.ok(reporterRejection.diagnostic.issues.some(i => i.code === 'BLOCKAGE_EVIDENCE_POINTER_MISSING' && i.path === '/evidence/0/path'))
  assert.ok(reporterRejection.diagnostic.issues.some(i => i.code === 'BLOCKAGE_EVIDENCE_HASH_MISMATCH' && i.path === '/evidence/1/sha256'))
  assert.ok(reporterRejection.diagnostic.hints?.length >= 1)
})

test('3. result_repair repairNavigation handles duplicate callIds, surrogate pairs, NOT_RUN exclusion, RECEIPT_BINDING_CONFLICT guidance, and preserves security checks', async () => {
  const emojiBody = 'PASS 😀🚀 verified ok'
  const facts = {
    trace: { sha256: 'a'.repeat(64) },
    tools: [
      { callId: 'call_dup', name: 'bash', outcome: 'RETURNED', receiptScope: 'seg_1', content: 'first segment output' },
      { callId: 'call_dup', name: 'bash', outcome: 'RETURNED', receiptScope: 'seg_2', content: emojiBody },
      { callId: 'call_skip', name: 'bash', outcome: 'NOT_RUN', receiptScope: 'seg_2', content: 'never executed' },
      { callId: 'call_fail', name: 'bash', outcome: 'FAILED', receiptScope: 'seg_2', content: 'exit code 1' },
    ],
  }
  const prevSub = JSON.stringify({
    outcome: 'PASS',
    summary: 'Done',
    artifacts: [],
    executionReport: {
      workHistory: ['Ran check'],
      results: [{ criterion: 'check', result: 'ok', artifactRefs: [], testIds: ['t_ok'] }],
      directories: [],
      tests: [{ id: 't_ok', criterion: 'check', status: 'PASS', expected: 'ok', observed: 'ok', callId: 'call_dup', quote: 'stale quote' }],
      limitations: [],
    },
  })
  const feedback = { issues: [{ path: '/submission/executionReport/tests/0', reason: 'Ambiguous callId' }] }
  const receiptNav = buildReceiptNavigation(facts, prevSub, feedback)
  const draftNav = draftNavigation(prevSub, feedback)

  assert.ok(!receiptNav.receipts.some(r => r.callId === 'call_skip'))
  const dupRows = receiptNav.receipts.filter(r => r.callId === 'call_dup')
  assert.equal(dupRows.length, 2)
  assert.notEqual(dupRows[0].id, dupRows[1].id)
  const seg2Row = dupRows.find(r => r.excerpt.text.includes('😀'))
  assert.ok(seg2Row)
  const bound = bindReceipt({ id: seg2Row.id, sourceSha256: seg2Row.sourceSha256, start: seg2Row.excerpt.start, end: seg2Row.excerpt.end }, facts)
  assert.equal(bound.callId, 'call_dup')
  assert.equal(bound.quote, seg2Row.excerpt.text)

  const testTarget = draftNav.targets.find(t => t.path === '/executionReport/tests/0')
  assert.ok(testTarget)
  assert.ok(testTarget.allowedEdits.includes('remove /executionReport/tests/0/callId'))
  assert.ok(testTarget.allowedEdits.includes('remove /executionReport/tests/0/quote'))

  const ref = createReferenceHost({ workspaceFiles: {} })
  const conflictSubmission = {
    outcome: 'PASS',
    summary: 'Done',
    artifacts: [],
    executionReport: {
      workHistory: ['Ran'],
      results: [{ criterion: 'c', result: 'ok', artifactRefs: [], testIds: ['t_ok', 't_fail'] }],
      directories: [],
      tests: [
        {
          id: 't_ok',
          criterion: 'c',
          status: 'PASS',
          expected: 'ok',
          observed: 'ok',
          callId: 'call_dup',
          quote: 'stale quote',
          evidence: { id: seg2Row.id, sourceSha256: seg2Row.sourceSha256, start: seg2Row.excerpt.start, end: seg2Row.excerpt.end },
        },
        {
          id: 't_fail',
          criterion: 'c2',
          status: 'PASS',
          expected: 'ok',
          observed: 'ok',
          callId: 'call_fail',
          quote: 'exit code 1',
        },
      ],
      limitations: [],
    },
  }
  let conflictErr
  try {
    await inspectExecutionReport({ host: ref.host }, conflictSubmission, facts)
  } catch (e) { conflictErr = e }
  assert.equal(conflictErr.code, 'RECEIPT_BINDING_CONFLICT')
  assert.deepEqual(conflictErr.details.conflictingFields, ['quote'])
  assert.deepEqual(conflictErr.details.removePaths, ['/executionReport/tests/0/quote'])
  assert.equal(conflictErr.diagnostic.issues.length, 2)
  assert.equal(conflictErr.diagnostic.issues[1].code, 'SUPERVISION_TEST_RECEIPT_FAILED')

  assert.throws(() => bindReceipt({ id: seg2Row.id, sourceSha256: 'f'.repeat(64), start: 0, end: 4 }, facts), { code: 'RECEIPT_BINDING_SOURCE' })
  const emojiIdx = emojiBody.indexOf('😀')
  assert.throws(() => bindReceipt({ id: seg2Row.id, sourceSha256: seg2Row.sourceSha256, start: 0, end: emojiIdx + 1 }, facts), { code: 'RECEIPT_BINDING_RANGE' })

  const draft = createReportDraft(prevSub, { requireReport: true, generate: true, validateResult: v => inspectExecutionReport({ host: ref.host }, v, facts).then(() => v) })
  const editRes = await draft.execute(REPORT_EDIT, JSON.stringify({
    expectedRevision: 0,
    edits: [
      { op: 'set', path: '/executionReport/tests/0/evidence', value: { id: seg2Row.id, sourceSha256: seg2Row.sourceSha256, start: seg2Row.excerpt.start, end: seg2Row.excerpt.end } },
      { op: 'remove', path: '/executionReport/tests/0/callId' },
      { op: 'remove', path: '/executionReport/tests/0/quote' },
    ],
  }))
  assert.equal(editRes.revision, 1)
  const subRes = await draft.execute(REPORT_SUBMIT, JSON.stringify({ expectedRevision: 1 }))
  assert.equal(subRes.submitted, true)
})

test('4. createReportDraft batches independent edit errors atomically with nearestValidParent and rejects prototype/stale edits', () => {
  const initial = JSON.stringify({ outcome: 'PASS', summary: 's', artifacts: [], executionReport: { workHistory: ['w'], results: [], directories: [], tests: [{ id: 't1', criterion: 'c', status: 'NOT_RUN', expected: 'e', observed: 'o' }], limitations: [] } })
  const draft = createReportDraft(initial, { requireReport: true })
  const snapBefore = draft.snapshot()

  const res = draft.execute(REPORT_EDIT, JSON.stringify({
    expectedRevision: 0,
    edits: [
      { op: 'remove', path: '/executionReport/tests/5' },
      { op: 'set', path: '/executionReport/nonexistent/field', value: 1 },
      { op: 'remove', path: '/executionReport/tests/9' },
    ],
  }))
  assert.equal(res.error, 'REPORT_ARRAY_INDEX_INVALID')
  assert.equal(res.unchanged, true)
  assert.equal(res.diagnostic.issues.length, 3)
  assert.equal(res.diagnostic.issues[0].nearestValidParent, '/executionReport/tests')
  assert.equal(res.diagnostic.issues[0].arrayLength, 1)
  assert.equal(res.diagnostic.issues[1].code, 'REPORT_POINTER_MISSING')
  assert.equal(res.diagnostic.issues[1].nearestValidParent, '/executionReport')
  assert.ok(res.diagnostic.issues[1].availableKeys.includes('tests'))
  assert.equal(res.diagnostic.issues[2].dependsOnFailedEdit, 0)
  assert.equal(draft.snapshot().sha256, snapBefore.sha256)
  assert.equal(draft.snapshot().revision, 0)

  const stale = draft.execute(REPORT_EDIT, JSON.stringify({ expectedRevision: 9, edits: [{ op: 'set', path: '/summary', value: 'x' }] }))
  assert.equal(stale.error, 'REPORT_STALE_REVISION')
  const proto = draft.execute(REPORT_EDIT, JSON.stringify({ expectedRevision: 0, edits: [{ op: 'set', path: '/__proto__/polluted', value: 1 }] }))
  assert.equal(proto.error, 'REPORT_POINTER_INVALID')
  const badRead = draft.execute(REPORT_READ, JSON.stringify({ path: '/executionReport/bogus' }))
  assert.equal(badRead.error, 'REPORT_POINTER_MISSING')
  assert.equal(badRead.diagnostic.issues[0].nearestValidParent, '/executionReport')
  assert.ok(badRead.diagnostic.issues[0].availableKeys.includes('tests'))
})

test('5. sourceIndex and repairNavigation survive materialSummary archiving and respect visibility projection, escaped keys, and revoked reports', async () => {
  const bigPadding = 'X'.repeat(4000)
  const rawInput = {
    protocol: 'unit-terminal-v2',
    scopeId: 'node_root',
    blueprint: {
      source: 'scope',
      sha256: digest({ scope: { key: 'root', label: 'Root' }, contextGraph: { nodes: [{ key: 'a/b~c', content: 'Escaped' }], bindings: [{ task: 'root', instruction: 'Do work' }] } }),
      value: { scope: { key: 'root', label: 'Root' }, contextGraph: { nodes: [{ key: 'a/b~c', content: 'Escaped' }], bindings: [{ task: 'root', instruction: 'Do work' }] } },
    },
    reports: [
      {
        source: 'report:attempt_revoked',
        sha256: digest({ taskId: 'node_c1', attemptId: 'attempt_revoked', revoked: true, result: { outcome: 'PASS', summary: 'Old revoked', executionReport: { delivery: { items: [{ path: 'stale/file.txt' }] } } } }),
        value: { taskId: 'node_c1', attemptId: 'attempt_revoked', revoked: true, result: { outcome: 'PASS', summary: 'Old revoked', executionReport: { delivery: { items: [{ path: 'stale/file.txt' }] } } } },
      },
      {
        source: 'report:attempt_live',
        sha256: digest({ taskId: 'node_c2', attemptId: 'attempt_live', result: { outcome: 'PASS', summary: 'Live result ' + bigPadding, executionReport: { delivery: { items: [{ path: 'live/out.txt' }] }, verification: [{ requirementId: 'r1', conclusion: 'Live ok' }] } } }),
        value: { taskId: 'node_c2', attemptId: 'attempt_live', result: { outcome: 'PASS', summary: 'Live result ' + bigPadding, executionReport: { delivery: { items: [{ path: 'live/out.txt' }] }, verification: [{ requirementId: 'r1', conclusion: 'Live ok' }] } } },
      },
    ],
  }

  const ctx = createRoleContext({
    config: { model: 'mock', workflowLimits: { dynamicMaterialBytes: 1024 } },
    messages: [{ role: 'system', content: 'You are task_reporter.' }, { role: 'user', content: JSON.stringify(rawInput) }],
    role: 'task_reporter',
    navigationIndex: true,
    call: async () => { throw new Error('unused') },
  })
  const payload = await ctx.prepare()
  const sent = JSON.parse(payload.messages[1].content)
  assert.ok(sent.materialSummary, 'Large payload should archive into materialSummary')
  assert.ok(sent.sourceIndex, 'sourceIndex MUST survive archiving on turn 1')
  assert.equal(sent.sourceIndex.sources[0].source, 'report:attempt_live')
  assert.ok(sent.sourceIndex.sources[0].pointers.some(p => p.path === '/result/executionReport/delivery/items/0/path' && p.quote === 'live/out.txt'))
  const revokedCard = sent.sourceIndex.sources.find(s => s.source === 'report:attempt_revoked')
  if (revokedCard) {
    assert.equal(revokedCard.revoked, true)
    assert.ok(!revokedCard.pointers.some(p => p.path.includes('delivery')))
  }

  const dir = new RoleDirectory({ roles: { restricted_planner: { type: 'reporting', context: 'Restricted planner', information: ['contract'] } } })
  const projectedMsgs = roleInputMessages({ roleDirectory: dir }, 'restricted_planner', [
    { role: 'system', content: 'Restricted planner' },
    { role: 'user', content: JSON.stringify(rawInput) },
  ])
  const projectedInput = JSON.parse(projectedMsgs[1].content)
  assert.equal(projectedInput.reports, undefined)
  const restrictedIdx = buildSourceIndex('unit_planner', projectedInput)
  assert.ok(restrictedIdx.sources.every(s => s.source === 'scope'))
  assert.ok(!JSON.stringify(restrictedIdx).includes('Live result'))
})

test('6. Legacy and new ticket pause/resume preserve exact replay hashes and legacy receipt reconstruction', async () => {
  const prev = JSON.stringify({ outcome: 'PASS', summary: 's', artifacts: [], executionReport: { workHistory: ['w'], results: [], directories: [], tests: [], limitations: [] } })
  const legacyDraft = createReportDraft(prev, { requireReport: true, generate: true, batchDiagnostics: false })
  const badArgs = JSON.stringify({ expectedRevision: 0, edits: [{ op: 'remove', path: '/executionReport/missing' }] })
  legacyDraft.execute(REPORT_EDIT, badArgs)
  const legacySnap = legacyDraft.snapshot()
  const replayed = createReportDraft(prev, { requireReport: true, generate: true, replayReceipts: legacySnap.receipts })
  replayed.execute(REPORT_EDIT, badArgs)
  assert.equal(digest(replayed.snapshot()), digest(legacySnap), 'Legacy failed edit receipt must reconstruct identically')

  let calls = 0
  const seenPayloads = []
  const ref = createReferenceHost({
    workspaceFiles: {},
    llmComplete: async payload => {
      calls++
      seenPayloads.push(payload)
      if (calls === 1) {
        return {
          responseId: 'r_p1',
          finish: 'tool_calls',
          message: { role: 'assistant', content: null, tool_calls: [{ id: 'c_read', type: 'function', function: { name: REPORT_READ, arguments: JSON.stringify({ path: '' }) } }] },
        }
      }
      return {
        responseId: 'r_p2',
        finish: 'stop',
        text: JSON.stringify({ title: 'T', summary: 'S', achievements: [], limitations: [], verification: [], nextSteps: [], evidence: [{ source: 'report:a1', sha256: digest({ taskId: 'n1', result: { summary: 'ok' } }), path: '/result/summary', quote: 'ok' }] }),
      }
    },
  })
  const engine = new UnitFlowEngine({ host: ref.host, config: makeEngineConfig() })
  const inputObj = {
    protocol: 'unit-terminal-v2',
    scopeId: 'n1',
    reports: [{ source: 'report:a1', sha256: digest({ taskId: 'n1', result: { summary: 'ok' } }), value: { taskId: 'n1', result: { summary: 'ok' } } }],
  }
  const msgs = [{ role: 'system', content: 'Reporter' }, { role: 'user', content: JSON.stringify(inputObj) }]
  const runId = 'revision_task_reporter_00000000-0000-4000-8000-000000000001'
  let paused = false
  engine.workflowControl = { beforeRequest() { if (calls >= 1) { paused = true; const e = new Error('PAUSED'); e.code = 'WORKFLOW_PAUSE_REQUESTED'; throw e } } }
  try {
    await directRevisionRole(engine, { runId, role: 'task_reporter', messages: msgs, signal: new AbortController().signal, validateOutput: false })
  } catch (e) {
    assert.equal(e.code, 'WORKFLOW_PAUSE_REQUESTED')
  }
  assert.equal(paused, true)
  assert.equal(calls, 1)
  const rec = readRoleRecord(engine, runId)
  assert.equal(rec.navigationIndexVersion, 1)
  assert.equal(rec.reportDraftDiagnosticsVersion, 2)
  assert.ok(JSON.parse(seenPayloads[0].messages[1].content).sourceIndex)

  engine.workflowControl = null
  const finalVal = await directRevisionRole(engine, { runId, role: 'task_reporter', messages: msgs, signal: new AbortController().signal, validateOutput: false })
  assert.equal(calls, 2, 'Resume must not replay already-delivered request #1')
  assert.equal(finalVal.title, 'T')

  // 6c. Legacy paused ticket (created before navigationIndexVersion existed) resumes WITHOUT injecting sourceIndex!
  const legacyRunId = 'revision_task_reporter_00000000-0000-4000-8000-000000000002'
  let legacySent = null
  const legacyRef = createReferenceHost({
    workspaceFiles: {},
    llmComplete: async payload => {
      legacySent = payload
      return {
        responseId: 'r_leg',
        finish: 'stop',
        text: JSON.stringify({ title: 'Legacy', summary: 'S', achievements: [], limitations: [], verification: [], nextSteps: [], evidence: [{ source: 'report:a1', sha256: digest({ taskId: 'n1', result: { summary: 'ok' } }), path: '/result/summary', quote: 'ok' }] }),
      }
    },
  })
  const legacyEngine = new UnitFlowEngine({ host: legacyRef.host, config: makeEngineConfig() })
  const legacyPayload = {
    model: 'reference-model',
    messages: msgs,
    max_tokens: legacyEngine.config.revision?.maxOutputTokens ?? legacyEngine.config.maxOutputTokens,
    response_format: { type: 'json_object' },
    stream: true,
    stream_options: { include_usage: true },
  }
  const legacyRecord = {
    role: 'task_reporter',
    runId: legacyRunId,
    phase: 'PAUSED',
    requestHash: digest(legacyPayload),
    payload: legacyPayload,
    calls: [],
    baseMessagesHash: digest(msgs),
    baseInputHash: digest(msgs.slice(1)),
    formattedReports: false,
  }
  legacyRef.host.storage.blobs.writeBytes(`revisions/${legacyRunId}/role.json`, new TextEncoder().encode(JSON.stringify(legacyRecord)))
  const legacyResult = await directRevisionRole(legacyEngine, { runId: legacyRunId, role: 'task_reporter', messages: msgs, signal: new AbortController().signal, validateOutput: false })
  assert.equal(legacyResult.title, 'Legacy')
  assert.equal(JSON.parse(legacySent.messages[1].content).sourceIndex, undefined, 'Legacy paused ticket must NOT inject sourceIndex')
})

test('7. Root audit receives real user taskContract alongside generic policy, and rejection feeds previousProposal back to preplanning', async () => {
  const sessionId = 'session_root_task_contract'
  const realPrompt = 'Implement deterministic checksum verifier in src/check.py; keep single-owner execution.'
  const reviewerInputs = []
  const preplanningPrompts = []
  let reviewRound = 0
  let preplanRound = 0

  const ref = createReferenceHost({
    sessionId,
    capabilities: { nativePreplanner: false, userQuestions: true },
    workspaceFiles: { 'src/check.py': 'pass\n' },
    sessionUserMessages: [
      { id: 'u_real', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: realPrompt }] },
    ],
    llmComplete: async (payload, { role }) => {
      if (role === 'preplanning') {
        preplanRound++
        preplanningPrompts.push(payload.messages[1].content)
        const prop = makeRootProposal()
        if (preplanRound === 2) prop.planningReport.understanding = 'Revised understanding covering src/check.py'
        return {
          responseId: 'r_pre_' + preplanRound,
          finish: 'tool_calls',
          message: { role: 'assistant', content: null, tool_calls: [{ id: 'c_pre_' + preplanRound, type: 'function', function: { name: 'dynamic_context_submit', arguments: JSON.stringify({ proposal: prop }) } }] },
        }
      }
      if (role === 'reviewer') {
        reviewRound++
        const parsed = JSON.parse(payload.messages[1].content)
        reviewerInputs.push({ system: payload.messages[0].content, user: parsed })
        if (reviewRound === 1) {
          return { responseId: 'r_rev_1', finish: 'stop', text: JSON.stringify({ verdict: 'REJECT', reason: 'Missing src/check.py in planningReport.understanding' }) }
        }
        return { responseId: 'r_rev_2', finish: 'stop', text: JSON.stringify({ verdict: 'APPROVE', reason: 'Matches user taskContract.' }) }
      }
      throw new Error('Unexpected role ' + role)
    },
  })

  await bootWorkflow(ref, sessionId, { afterPlanning: 'await_approval' })

  assert.equal(reviewerInputs.length, 2)
  assert.equal(reviewerInputs[0].user.contract.objective, 'Satisfy the recorded user request.')
  assert.equal(reviewerInputs[0].user.taskContract.text, realPrompt)
  assert.equal(reviewerInputs[0].user.taskContract.sha256, digest(realPrompt))
  assert.ok(reviewerInputs[0].system.includes('taskContract'))
  assert.equal(preplanningPrompts.length, 2)
  assert.ok(preplanningPrompts[1].includes('Missing src/check.py'))
  assert.ok(preplanningPrompts[1].includes('Cost Reduction Protocol Test Workflow'))

  // 7b. ROOT_SETUP example syntax (kind: "unit" + binding.unit) normalizes cleanly through rootDraft instead of failing with UNIT_ROOT_SEED_REQUIRED!
  const unitSessionId = 'session_root_kind_unit'
  const unitProposal = makeRootProposal()
  unitProposal.taskGraph.nodes[0].kind = 'unit'
  const { task: _t, ...restBinding } = unitProposal.contextGraph.bindings[0]
  unitProposal.contextGraph.bindings[0] = { unit: 'root', ...restBinding }
  const unitRef = createReferenceHost({
    sessionId: unitSessionId,
    capabilities: { nativePreplanner: false, userQuestions: true },
    workspaceFiles: { 'src/check.py': 'pass\n' },
    sessionUserMessages: [{ id: 'u_unit', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: realPrompt }] }],
    llmComplete: async (_payload, { role }) => {
      if (role === 'preplanning') {
        return {
          responseId: 'r_unit_pre',
          finish: 'tool_calls',
          message: { role: 'assistant', content: null, tool_calls: [{ id: 'c_unit_pre', type: 'function', function: { name: 'dynamic_context_submit', arguments: JSON.stringify({ proposal: unitProposal }) } }] },
        }
      }
      if (role === 'reviewer') return { responseId: 'r_unit_rev', finish: 'stop', text: JSON.stringify({ verdict: 'APPROVE', reason: 'Normalized kind:unit cleanly.' }) }
      throw new Error('Unexpected role ' + role)
    },
  })
  const { engine: unitEngine } = await bootWorkflow(unitRef, unitSessionId, { afterPlanning: 'await_approval' })
  assert.equal(unitEngine.graph.read().graph.state.plan.nodes[0].kind, 'leaf')
})

test('8. Executor terminal-leaf draft validation catches missing verification requirementId and delivery upfront in one rejection', async () => {
  const sessionId = 'session_exec_early_coverage'
  const ref = createReferenceHost({
    sessionId,
    capabilities: { nativePreplanner: false, userQuestions: true },
    workspaceFiles: { 'input/spec.txt': 'ok' },
    sessionUserMessages: [
      { id: 'u1', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Deliver checked file.' }] },
    ],
    llmComplete: async (_payload, { role }) => {
      if (role === 'preplanning') {
        return {
          responseId: 'r_pre',
          finish: 'tool_calls',
          message: { role: 'assistant', content: null, tool_calls: [{ id: 'c_pre', type: 'function', function: { name: 'dynamic_context_submit', arguments: JSON.stringify({ proposal: makeRootProposal([], { deliveryRequired: true, reqIds: ['req_a', 'req_b'] }) }) } }] },
        }
      }
      if (role === 'reviewer') return { responseId: 'r_rev', finish: 'stop', text: JSON.stringify({ verdict: 'APPROVE', reason: 'ok' }) }
      throw new Error('Unexpected role ' + role)
    },
  })
  const { engine } = await bootWorkflow(ref, sessionId, { afterPlanning: 'await_approval' })
  const rootId = engine.graph.read().graph.state.plan.nodes[0].id

  const trace = {
    assembly: { task: { id: rootId }, reportProtocol: 'report-scoped-v1', ruleVersion: 1 },
    events: [
      { type: 'tool/call', data: { callId: 'c1', name: 'check', arguments: {} } },
      { type: 'tool/result', data: { callId: 'c1', name: 'check', content: 'ALL_OK', isError: false } },
    ],
  }
  const draft = executionReportDraft(engine, trace, new AbortController().signal, () => {})
  const res = await draft.execute(REPORT_GENERATE, JSON.stringify({
    report: {
      outcome: 'PASS',
      summary: 'Done',
      artifacts: [],
      executionReport: {
        workHistory: ['Checked'],
        results: [{ criterion: 'c', result: 'ok', artifactRefs: [], testIds: ['t1'] }],
        directories: [],
        tests: [{ id: 't1', criterion: 'c', status: 'PASS', expected: 'ALL_OK', observed: 'ALL_OK', callId: 'c1', quote: 'ALL_OK' }],
        limitations: [],
        verification: [{ requirementId: 'req_a', status: 'VERIFIED', method: 'REAL_INTERFACE', target: 'check', environment: 'ref', testIds: ['t1'], limits: [], conclusion: 'ok' }],
      },
    },
  }))
  assert.equal(res.error, 'ACCEPTANCE_FINAL_COVERAGE_REQUIRED')
  assert.equal(res.diagnostic.issues.length, 2, 'Should catch BOTH missing req_b AND missing delivery on terminal leaf inside executor')
  assert.deepEqual(res.diagnostic.issues[0].missing, ['req_b'])
  assert.equal(res.diagnostic.issues[1].code, 'ACCEPTANCE_DELIVERY_REQUIRED')

  // Paraphrased test quote returns verbatim availableExcerpt pointing to the real recorded line!
  const ref2 = createReferenceHost({ workspaceFiles: {} })
  let quoteErr
  try {
    await inspectExecutionReport({ host: ref2.host }, {
      outcome: 'PASS',
      summary: 'Done',
      artifacts: [],
      executionReport: {
        workHistory: ['Ran'],
        results: [{ criterion: 'c', result: 'ok', artifactRefs: [], testIds: ['default_missing_download'] }],
        directories: [],
        tests: [{ id: 'default_missing_download', criterion: 'c', status: 'PASS', expected: 'ok', observed: 'ok', callId: 'c_run', quote: 'paraphrased download output' }],
        limitations: [],
      },
    }, {
      tools: [{ callId: 'c_run', name: 'bash', outcome: 'RETURNED', content: 'header line\nPASS default_missing_download: real exact output line\nfooter\n' }],
    })
  } catch (e) { quoteErr = e }
  assert.equal(quoteErr.code, 'SUPERVISION_TEST_QUOTE_NOT_FOUND')
  assert.ok(quoteErr.details.availableExcerpt.text.includes('PASS default_missing_download: real exact output line'))
})
