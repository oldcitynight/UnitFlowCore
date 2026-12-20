// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import {
  TransactionGraph,
  UnitFlowCore,
  digest,
  legalNext,
  reworkClosure,
  formatGraphView,
  graphPresentation,
  branchLayout,
  createReferenceHost,
} from '../index.mjs'
import { MemoryGraphStore } from '../graph/memory-store.mjs'
import { expansionDepth, revisedPlan } from '../graph/core.mjs'
import { runtimeRules, evaluate, inspectRules } from '../graph/rules.mjs'
import { workflowLimitsSchema, resolveWorkflowLimits } from '../graph/workflow-limits.mjs'
import { needsReleaseUpdate, installedGraphRelease } from '../graph/workflow-compatibility.mjs'
import { parseModelJSON } from '../graph/validation.mjs'

const sha256 = str => createHash('sha256').update(str).digest('hex')

function makeBasicProposal({ mutable = true, extraTools = [] } = {}) {
  return {
    taskGraph: {
      title: 'Two-step Graph',
      nodes: [
        { key: 'root', kind: 'container', label: 'Root' },
        { key: 'step_a', kind: 'leaf', label: 'Step A', parent: 'root' },
        { key: 'step_b', kind: 'leaf', label: 'Step B', parent: 'root' },
      ],
      edges: [{ kind: 'prerequisite', from: 'step_a', to: 'step_b' }],
    },
    contextGraph: {
      nodes: [
        { key: 'base_fact', content: 'Immutable baseline fact', parents: [] },
        { key: 'shared_note', content: 'Initial shared note v1', parents: ['base_fact'], ...(mutable ? { mutable: true } : {}) },
      ],
      bindings: [
        {
          task: 'step_a',
          instruction: 'Execute step A',
          contexts: ['shared_note'],
          inheritReports: [],
          tools: [...extraTools],
        },
        {
          task: 'step_b',
          instruction: 'Execute step B using step A report',
          contexts: ['shared_note'],
          inheritReports: ['step_a'],
          tools: [],
        },
      ],
    },
  }
}

function makeSupervisedFlatProposal() {
  const base = makeBasicProposal()
  base.planningReport = {
    understanding: 'Deliver two linked tasks.',
    assumptions: ['Workspace is readable'],
    design: 'Run step_a then step_b',
    acceptanceStrategy: 'Verify step_a and step_b reports',
  }
  for (const b of base.contextGraph.bindings) {
    b.completion = { kind: 'report' }
  }
  return base
}

function makeUnitV2RootProposal() {
  return {
    planningReport: {
      understanding: 'Root v2 unit task.',
      assumptions: ['Host is in-memory'],
      design: 'Start with root unit seed.',
      acceptanceStrategy: 'Verify root acceptance criteria.',
    },
    taskGraph: {
      title: 'Unit V2 Root',
      ruleVersion: 1,
      hierarchy: { version: 2, maxGroupDepth: 3 },
      nodes: [
        { key: 'root', kind: 'leaf', label: 'Root Unit' },
      ],
      edges: [],
    },
    contextGraph: {
      nodes: [
        { key: 'user_spec', content: 'Original specification v1', parents: [] },
      ],
      bindings: [
        {
          task: 'root',
          instruction: 'Complete the root unit.',
          baseline: {
            conditions: ['In-memory host ready'],
            objective: 'Produce verified output',
            executionCriteria: ['Follow user_spec'],
            acceptanceCriteria: ['Output matches spec'],
            facts: ['user_spec is bound'],
          },
          contexts: ['user_spec'],
          inheritReports: [],
          tools: [],
          completion: { kind: 'report' },
        },
      ],
    },
  }
}

test('TransactionGraph lifecycle, legalNext ordering, and reworkClosure propagation', () => {
  const store = new MemoryGraphStore()
  const graph = new TransactionGraph(store)
  const created = graph.create({
    operationId: 'op_create',
    definition: {
      title: 'Pipeline',
      nodes: [
        { key: 'root', kind: 'container', label: 'Root' },
        { key: 'a', kind: 'leaf', label: 'Leaf A', parent: 'root' },
        { key: 'b', kind: 'leaf', label: 'Leaf B', parent: 'root' },
        { key: 'c', kind: 'leaf', label: 'Leaf C', parent: 'root' },
      ],
      edges: [
        { kind: 'prerequisite', from: 'a', to: 'b' },
        { kind: 'prerequisite', from: 'b', to: 'c' },
      ],
    },
  })
  assert.equal(created.revision, 1)
  assert.equal(created.legalNext.length, 1)
  const nodeA = created.nodes.find(n => n.key === 'a')
  const nodeB = created.nodes.find(n => n.key === 'b')
  const nodeC = created.nodes.find(n => n.key === 'c')
  assert.equal(created.legalNext[0].id, nodeA.id)

  // Execute A -> B becomes legalNext
  const refA = { kind: 'artifact', ref: 'mem://ledger/a.json', sha256: sha256('a') }
  graph.begin({ expectedRevision: 1, operationId: 'op_begin_a', choice: 0 })
  assert.deepEqual(legalNext(store.read().state), [])
  const afterA = graph.finish({ expectedRevision: 2, operationId: 'op_finish_a', outcome: 'complete', evidence: [refA], note: 'A done' })
  assert.equal(afterA.legalNext.length, 1)
  assert.equal(afterA.legalNext[0].id, nodeB.id)

  // Execute B -> C becomes legalNext
  const refB = { kind: 'artifact', ref: 'mem://ledger/b.json', sha256: sha256('b') }
  graph.begin({ expectedRevision: 3, operationId: 'op_begin_b', choice: 0 })
  graph.finish({ expectedRevision: 4, operationId: 'op_finish_b', outcome: 'complete', evidence: [refB], note: 'B done' })

  // Execute C
  const refC = { kind: 'artifact', ref: 'mem://ledger/c.json', sha256: sha256('c') }
  graph.begin({ expectedRevision: 5, operationId: 'op_begin_c', choice: 0 })
  graph.finish({ expectedRevision: 6, operationId: 'op_finish_c', outcome: 'complete', evidence: [refC], note: 'C done' })

  // reworkClosure on A propagates through B and C
  const closure = reworkClosure(store.read().state, [nodeA.id])
  assert.deepEqual(closure, [nodeA.id, nodeB.id, nodeC.id].sort())

  // reworkClosure on B only affects B and C (not A)
  assert.deepEqual(reworkClosure(store.read().state, [nodeB.id]), [nodeB.id, nodeC.id].sort())
})

test('Hierarchy v2 expansion depth, parent-child structure, and terminal-last priority', () => {
  const store = new MemoryGraphStore()
  const graph = new TransactionGraph(store, { workflowLimits: { maxDepth: 2, maxUnits: 10 } })

  // Start with unexpanded v2 root leaf (expansionDepth === 0)
  const v0 = graph.create({
    operationId: 'op_v2_create',
    definition: {
      title: 'Hierarchy V2',
      ruleVersion: 1,
      hierarchy: { version: 2, maxGroupDepth: 2 },
      nodes: [{ key: 'root', kind: 'leaf', label: 'Root Unit' }],
      edges: [],
    },
  })
  assert.equal(expansionDepth(store.read().state.plan), 0)
  assert.equal(v0.legalNext.length, 1)
  assert.equal(v0.legalNext[0].label, 'Root Unit')

  // Expand root into a planned container with two ordinary siblings + a terminal child (depth === 1)
  const expandedDef = {
    title: 'Hierarchy V2',
    ruleVersion: 1,
    hierarchy: { version: 2, maxGroupDepth: 2 },
    nodes: [
      { key: 'root', kind: 'container', label: 'Root Unit', terminal: 'final_step', acceptance: 'All children verified' },
      { key: 'work_a', kind: 'leaf', label: 'Work A', parent: 'root' },
      { key: 'final_step', kind: 'leaf', label: 'Final Step', parent: 'root' },
    ],
    edges: [],
  }
  const doc = store.read()
  const nextPlan = revisedPlan(doc, expandedDef)
  assert.equal(expansionDepth(nextPlan), 1)

  const review = {
    verdict: 'APPROVE',
    baseRevision: doc.revision,
    planChecksum: digest(nextPlan),
    proposalHash: digest(expandedDef),
    updaterRunId: 'upd_1',
    reviewerRunId: 'rev_1',
  }
  const v1 = graph.revise({ expectedRevision: 1, operationId: 'op_expand_root', plan: nextPlan, review })

  // Terminal-last priority: both work_a and final_step have no rules, so work_a MUST be chosen first
  // and final_step MUST be deferred with TERMINAL_DEFERRED!
  const workA = v1.nodes.find(n => n.key === 'work_a')
  const finalStep = v1.nodes.find(n => n.key === 'final_step')
  assert.deepEqual(v1.legalNext.map(n => n.id), [workA.id])
  assert.ok(v1.pendingButBlocked.some(row => row.id === finalStep.id && row.reason === 'TERMINAL_DEFERRED'))

  // Expanding beyond maxDepth = 2 should be rejected with UNIT_DEPTH_LIMIT
  const tooDeepDef = {
    title: 'Too Deep',
    ruleVersion: 1,
    hierarchy: { version: 2, maxGroupDepth: 2 },
    nodes: [
      { key: 'root', kind: 'container', label: 'L1', terminal: 'g1', acceptance: 'L1' },
      { key: 'g1', kind: 'container', label: 'L2', parent: 'root', terminal: 'g2', acceptance: 'L2' },
      { key: 'g2', kind: 'container', label: 'L3', parent: 'g1', terminal: 'leaf', acceptance: 'L3' },
      { key: 'leaf', kind: 'leaf', label: 'Leaf', parent: 'g2' },
    ],
    edges: [],
  }
  assert.throws(
    () => new TransactionGraph(new MemoryGraphStore(), { workflowLimits: { maxDepth: 2 } })
      .create({ operationId: 'op_too_deep', definition: tooDeepDef }),
    { code: 'UNIT_DEPTH_LIMIT' },
  )
})

test('runtimeRules evaluates all/any/not, PASS/FAILED/BLOCK, and preserves unknown (null) under not', () => {
  // Direct 3-valued logic test on evaluate()
  const exprNotPass = { not: { node: 'a', in: ['PASS'] } }
  // When 'a' is unsettled (null), NOT must preserve unknown (null), NOT return true!
  assert.equal(evaluate(exprNotPass, () => null), null)
  assert.equal(evaluate(exprNotPass, () => 'PASS'), false)
  assert.equal(evaluate(exprNotPass, () => 'FAILED'), true)
  assert.equal(evaluate(exprNotPass, () => 'BLOCK'), true)

  // all/any short-circuiting with unknown
  const exprAll = { all: [{ node: 'a', in: ['PASS'] }, { node: 'b', in: ['PASS'] }] }
  assert.equal(evaluate(exprAll, k => (k === 'a' ? 'FAILED' : null)), false) // short-circuits false
  assert.equal(evaluate(exprAll, k => (k === 'a' ? 'PASS' : null)), null)    // waits on b
  assert.equal(evaluate(exprAll, () => 'PASS'), true)

  const exprAny = { any: [{ node: 'a', in: ['PASS'] }, { node: 'b', in: ['FAILED'] }] }
  assert.equal(evaluate(exprAny, k => (k === 'a' ? 'PASS' : null)), true)    // short-circuits true
  assert.equal(evaluate(exprAny, k => (k === 'a' ? 'FAILED' : null)), null)  // waits on b
  assert.equal(evaluate(exprAny, k => (k === 'a' ? 'FAILED' : 'PASS')), false)

  // inspectRules rejects contradiction
  assert.throws(
    () => inspectRules([{ id: 'contra', when: { all: [{ node: 'a', in: ['PASS'] }, { not: { node: 'a', in: ['PASS'] } }] } }]),
    { code: 'RULE_CONTRADICTION' },
  )

  // Full runtimeRules integration on a hierarchical rule graph
  const store = new MemoryGraphStore()
  const tg = new TransactionGraph(store)
  tg.create({
    operationId: 'op_rules',
    definition: {
      title: 'Rule Graph',
      ruleVersion: 1,
      hierarchy: { version: 2, maxGroupDepth: 2 },
      nodes: [
        { key: 'root', kind: 'container', label: 'Root', terminal: 'finish', acceptance: 'Done' },
        { key: 'check', kind: 'leaf', label: 'Check', parent: 'root' },
        { key: 'happy', kind: 'leaf', label: 'Happy', parent: 'root', rules: [{ id: 'on_pass', when: { node: 'check', in: ['PASS'] } }] },
        { key: 'fallback', kind: 'leaf', label: 'Fallback', parent: 'root', rules: [{ id: 'not_pass', when: { not: { node: 'check', in: ['PASS'] } } }] },
        { key: 'after_happy', kind: 'leaf', label: 'After Happy', parent: 'root', rules: [{ id: 'need_happy', when: { node: 'happy', in: ['PASS'] } }] },
        { key: 'finish', kind: 'leaf', label: 'Finish', parent: 'root', rules: [{ id: 'either', when: { any: [{ node: 'after_happy', in: ['PASS', 'BLOCK'] }, { node: 'fallback', in: ['PASS'] }] } }] },
      ],
      edges: [],
    },
  })

  const state0 = store.read().state
  const byKey = Object.fromEntries(state0.plan.nodes.map(n => [n.key, n.id]))
  const r0 = runtimeRules(state0)
  // Initially check is unsettled -> fallback (under `not`) MUST be WAITING (entry === null), not READY!
  assert.equal(r0.entry(byKey.check), true)
  assert.equal(r0.entry(byKey.happy), null)
  assert.equal(r0.entry(byKey.fallback), null)
  assert.equal(r0.branch(byKey.fallback), 'WAITING')

  // Fail 'check' -> happy becomes BLOCK (entry false), after_happy becomes BLOCK, fallback becomes READY (entry true)
  const ev = [{ kind: 'artifact', ref: 'mem://ledger/fail.json', sha256: sha256('fail') }]
  tg.begin({ expectedRevision: 1, operationId: 'op_b1', choice: 0 })
  tg.finish({ expectedRevision: 2, operationId: 'op_f1', outcome: 'incomplete', disposition: 'FAILED', evidence: ev, note: 'Check failed' })

  const r1 = runtimeRules(store.read().state)
  assert.equal(r1.outcome(byKey.check), 'FAILED')
  assert.equal(r1.entry(byKey.happy), false)
  assert.equal(r1.outcome(byKey.happy), 'BLOCK')
  assert.equal(r1.branch(byKey.happy), 'NOT_SELECTED')
  assert.equal(r1.outcome(byKey.after_happy), 'BLOCK')
  assert.equal(r1.entry(byKey.fallback), true)
  assert.equal(r1.branch(byKey.fallback), 'SELECTED')
})

test('workflowLimitsSchema, resolveWorkflowLimits, and needsReleaseUpdate compatibility checks', () => {
  const defaults = workflowLimitsSchema.parse(undefined)
  assert.ok(defaults.maxUnits >= 1)
  assert.ok(defaults.maxDepth >= 0)
  assert.equal(defaults.preloadBytes, 10240)
  const fromEmpty = workflowLimitsSchema.parse({})
  assert.deepEqual(fromEmpty, defaults)
  assert.deepEqual(resolveWorkflowLimits(fromEmpty), defaults)
  const withPreload = workflowLimitsSchema.parse({ preloadBytes: 2048 })
  assert.equal(withPreload.preloadBytes, 2048)
  assert.equal(resolveWorkflowLimits(withPreload).preloadBytes, 2048)

  const custom = resolveWorkflowLimits({ maxUnits: 50, maxDepth: 4 })
  assert.equal(custom.maxUnits, 50)
  assert.equal(custom.maxDepth, 4)
  assert.ok(Object.isFrozen(custom))
  assert.throws(() => resolveWorkflowLimits({ maxUnits: 0 }), TypeError)
  assert.throws(() => resolveWorkflowLimits({ unknownKey: 1 }), TypeError)
  assert.throws(() => resolveWorkflowLimits(null), TypeError)

  const installed = installedGraphRelease()
  assert.equal(installed.workflowCompatibilityEpoch, 1)
  assert.equal(needsReleaseUpdate(undefined, installed), true)
  assert.equal(needsReleaseUpdate(installed, installed), false)

  // Newer installed patch version triggers release update
  assert.equal(
    needsReleaseUpdate(
      { workflowCompatibilityEpoch: 1, pluginVersions: { 'unitflow-core': '0.9.0' } },
      { workflowCompatibilityEpoch: 1, pluginVersions: { 'unitflow-core': '1.0.0' } },
    ),
    true,
  )
  // Downgrade throws WORKFLOW_PLUGIN_DOWNGRADE
  assert.throws(
    () => needsReleaseUpdate(
      { workflowCompatibilityEpoch: 1, pluginVersions: { 'unitflow-core': '2.0.0' } },
      { workflowCompatibilityEpoch: 1, pluginVersions: { 'unitflow-core': '1.0.0' } },
    ),
    { code: 'WORKFLOW_PLUGIN_DOWNGRADE' },
  )
  // Epoch mismatch throws WORKFLOW_COMPATIBILITY_EPOCH_MISMATCH
  assert.throws(
    () => needsReleaseUpdate(
      { workflowCompatibilityEpoch: 2, pluginVersions: { 'unitflow-core': '1.0.0' } },
      { workflowCompatibilityEpoch: 1, pluginVersions: { 'unitflow-core': '1.0.0' } },
    ),
    { code: 'WORKFLOW_COMPATIBILITY_EPOCH_MISMATCH' },
  )
})

test('parseModelJSON handles unique repairs and rejects ambiguous/duplicate JSON with diagnostics', () => {
  // Trailing comma + BOM + fenced json envelope
  const fenced = '\uFEFFHere is the object:\n```json\n{"a": 1, "b": [2, 3,],}\n```\n'
  const repaired = parseModelJSON(fenced, { envelope: true })
  assert.deepEqual(repaired.value, { a: 1, b: [2, 3] })
  assert.ok(repaired.repairs.some(r => r.kind === 'leading_bom'))
  assert.ok(repaired.repairs.some(r => r.kind === 'single_json_envelope'))
  assert.equal(repaired.repairs.filter(r => r.kind === 'trailing_comma').length, 2)

  // Literal control character inside string is uniquely repaired
  const ctrl = parseModelJSON('{"msg": "line1\nline2"}')
  assert.equal(ctrl.value.msg, 'line1\nline2')
  assert.ok(ctrl.repairs.some(r => r.kind === 'literal_control_character'))

  // Duplicate keys MUST be rejected with MODEL_JSON_DUPLICATE_KEY and diagnostic info
  assert.throws(
    () => parseModelJSON('{"k": 1, "k": 2}'),
    err => err.code === 'MODEL_JSON_DUPLICATE_KEY' && err.diagnostic?.category === 'syntax' && err.diagnostic.issues[0].path === '/k',
  )
  // Ambiguous escape rejected
  assert.throws(
    () => parseModelJSON('{"k": "\\x"}'),
    err => err.code === 'MODEL_JSON_AMBIGUOUS_ESCAPE',
  )
  // Trailing junk rejected
  assert.throws(
    () => parseModelJSON('{"a":1}{"b":2}'),
    err => err.code === 'MODEL_JSON_SYNTAX',
  )
})

test('UnitFlowCore: submit, begin, assemble, mutable shared context & pinning across revisions', () => {
  const ref = createReferenceHost()
  const core = new UnitFlowCore({ projectRoot: '/workspace', host: ref.host })
  const submitted = core.submit(makeBasicProposal())
  assert.equal(submitted.revision, 1)

  // Begin step_a and assemble its context closure (base_fact -> shared_note)
  core.begin({ expectedRevision: 1, choice: 0 })
  const assembly1 = core.assemble()
  assert.equal(assembly1.task.key, 'step_a')
  assert.equal(assembly1.contexts.length, 2)
  const sharedNode = assembly1.contexts.find(c => c.key === 'shared_note')
  assert.equal(sharedNode.revision, 1)
  assert.equal(sharedNode.content, 'Initial shared note v1')

  // Update mutable shared context during active attempt
  const upd1 = core.sharedContext(assembly1, { id: sharedNode.id, content: 'Updated shared note v2', reason: 'Observed fact' }, 'call_1')
  assert.equal(upd1.status, 'APPLIED')
  assert.equal(upd1.revision, 2)

  // Idempotent replay with same callId & identical payload succeeds
  const replay = core.sharedContext(assembly1, { id: sharedNode.id, content: 'Updated shared note v2', reason: 'Observed fact' }, 'call_1')
  assert.equal(replay.status, 'APPLIED')
  assert.equal(replay.revision, 2)

  // Reusing same callId with different content fails
  assert.throws(
    () => core.sharedContext(assembly1, { id: sharedNode.id, content: 'Different', reason: 'Observed fact' }, 'call_1'),
    { code: 'SHARED_CONTEXT_CALL_REUSED' },
  )

  // Read revision 1 vs latest revision 2
  const r1 = core.sharedContext(assembly1, { id: sharedNode.id, revision: 1 })
  assert.equal(r1.status, 'FOUND')
  assert.equal(r1.content, 'Initial shared note v1')
  assert.equal(r1.latestRevision, 2)
  const rLatest = core.sharedContext(assembly1, { id: sharedNode.id })
  assert.equal(rLatest.content, 'Updated shared note v2')

  // Assembling with `prior` pins the original revision 1 from assembly1, whereas fresh assemble sees revision 2
  const pinnedAssembly = core.assemble(assembly1)
  assert.equal(pinnedAssembly.contexts.find(c => c.id === sharedNode.id).revision, 1)
  assert.equal(pinnedAssembly.contexts.find(c => c.id === sharedNode.id).content, 'Initial shared note v1')
  const freshAssembly = core.assemble()
  assert.equal(freshAssembly.contexts.find(c => c.id === sharedNode.id).revision, 2)
  assert.equal(freshAssembly.contexts.find(c => c.id === sharedNode.id).content, 'Updated shared note v2')
})

test('UnitFlowCore.applyUserFact supports string, DSH array parts, and { id, text } while rejecting non-user', () => {
  const ref = createReferenceHost()
  const core = new UnitFlowCore({
    projectRoot: '/workspace',
    host: ref.host,
    supervision: true,
    supervisionContext: 'reports',
  })
  const proposal = makeUnitV2RootProposal()
  const approval = { verdict: 'APPROVE', proposalHash: digest(proposal), runId: 'rev_root_1', reason: 'Approved' }
  const state = core.submit(proposal, approval)
  const rootId = state.graph.state.plan.nodes[0].id
  const specNode = state.contexts.nodes[0]

  // 1. Plain string content
  const s2 = core.applyUserFact(
    { scopeId: rootId, id: specNode.id, expectedRevision: 1, content: 'Use UTF-8' },
    { id: 'msg_1', role: 'user', source: { kind: 'user' }, content: 'Please make sure to Use UTF-8 encoding.' },
    'guid_1',
  )
  assert.equal(s2.sharedContextHistory.length, 1)
  assert.equal(s2.sharedContextHistory[0].revision, 2)

  // 2. DSH array parts content
  const s3 = core.applyUserFact(
    { scopeId: rootId, id: specNode.id, expectedRevision: 2, content: 'Strict JSON' },
    { id: 'msg_2', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Output must be Strict JSON.' }] },
    'guid_2',
  )
  assert.equal(s3.sharedContextHistory.length, 2)
  assert.equal(s3.sharedContextHistory[1].revision, 3)

  // 3. { id, text } message format
  const s4 = core.applyUserFact(
    { scopeId: rootId, id: specNode.id, expectedRevision: 3, content: 'No trailing spaces' },
    { id: 'msg_3', text: 'Ensure No trailing spaces anywhere.' },
    'guid_3',
  )
  assert.equal(s4.sharedContextHistory.length, 3)
  assert.equal(s4.sharedContextHistory[2].revision, 4)

  // Reject non-user role
  assert.throws(
    () => core.applyUserFact(
      { scopeId: rootId, id: specNode.id, expectedRevision: 4, content: 'Injected' },
      { id: 'msg_4', role: 'assistant', content: 'Injected text' },
      'guid_4',
    ),
    { code: 'USER_FACT_ORIGINAL_REQUIRED' },
  )
  // Reject non-user source.kind
  assert.throws(
    () => core.applyUserFact(
      { scopeId: rootId, id: specNode.id, expectedRevision: 4, content: 'Tool output' },
      { id: 'msg_5', role: 'user', source: { kind: 'tool' }, content: 'Tool output' },
      'guid_5',
    ),
    { code: 'USER_FACT_ORIGINAL_REQUIRED' },
  )
  // Reject content not actually contained in the user message
  assert.throws(
    () => core.applyUserFact(
      { scopeId: rootId, id: specNode.id, expectedRevision: 4, content: 'Fabricated fact' },
      { id: 'msg_6', role: 'user', source: { kind: 'user' }, content: 'Something else entirely' },
      'guid_6',
    ),
    { code: 'USER_FACT_ORIGINAL_REQUIRED' },
  )
})

test('UnitFlowCore: finishSupervised, reopenReports, and assemble() reading rework via evidence.readText(ledger, ref.ref)', () => {
  const ref = createReferenceHost()
  const readTextCalls = []
  // Wrap host.storage.evidence so verify() returns a DIFFERENT proof.path than ref.ref,
  // explicitly asserting that UnitFlowCore.assemble() passes ref.ref (NOT proof.path) to readText!
  const originalEvidence = ref.host.storage.evidence
  const wrappedHost = {
    ...ref.host,
    storage: {
      ...ref.host.storage,
      evidence: {
        verify(scope, evidenceRef, signal, opts) {
          const verified = originalEvidence.verify(scope, evidenceRef, signal, opts)
          return { ...verified, path: '/fake-os-path/should-not-be-passed-to-readText.json' }
        },
        current: originalEvidence.current,
        same: originalEvidence.same,
        readText(scope, targetRef) {
          readTextCalls.push({ scope, targetRef })
          assert.notEqual(targetRef, '/fake-os-path/should-not-be-passed-to-readText.json', 'assemble() must pass ref.ref, not proof.path!')
          return originalEvidence.readText(scope, targetRef)
        },
      },
    },
  }

  const core = new UnitFlowCore({
    projectRoot: '/workspace',
    host: wrappedHost,
    supervision: true,
    supervisionContext: 'reports',
  })
  const s1 = core.submit(makeSupervisedFlatProposal())
  const stepA = s1.graph.state.plan.nodes.find(n => n.key === 'step_a')

  // Begin step_a
  const s2 = core.begin({ expectedRevision: 1, choice: 0 })
  const active = s2.graph.state.active

  // Write a trace artifact into blobs and finish step_a via finishSupervised
  const traceReceipt = ref.blobs.writeBytes('runs/a1/trace.json', JSON.stringify({ ok: true }))
  const report = {
    taskId: stepA.id,
    attemptId: active.attemptId,
    sessionId: 'sess_a1',
    contextVersion: s2.contexts.version,
    text: JSON.stringify({ outcome: 'COMPLETE', summary: 'Step A completed', artifacts: [] }),
    acceptance: 'UNVERIFIED_MODEL_REPORT',
    evidence: [traceReceipt],
  }
  const checkRunId = 'revision_result_check_1'
  const sCheck = core.updateSupervision(s2, {
    phase: 'CHECK_RESULT',
    outcomes: [],
    pending: { report, authorityHash: digest({ auth: 1 }) },
    roleRunId: checkRunId,
  })
  const sFinished = core.finishSupervised({
    state: sCheck,
    result: { outcome: 'COMPLETE', summary: 'Step A verified', artifacts: [] },
    check: {
      runId: checkRunId,
      requestHash: sha256('req'),
      resultHash: sha256('res'),
      submissionHash: digest(report),
    },
  })
  assert.equal(sFinished.reports.length, 1)
  assert.equal(sFinished.supervision.phase, 'CHECK_PLAN')

  // Return supervision phase to READY so we can reopen step_a
  const sReady = core.updateSupervision(sFinished, { phase: 'READY', outcomes: sFinished.supervision.outcomes })

  // Store rework decision evidence in blobs and call reopenReports
  const decisionId = 'blockage_round_1'
  const reworkDoc = {
    roundId: decisionId,
    decision: {
      action: 'REWORK',
      report: {
        findings: [{ taskId: stepA.id, issue: 'Missing edge case verification' }],
      },
    },
  }
  const reworkRef = ref.blobs.writeBytes('rework/round-1/rework-decision.json', JSON.stringify(reworkDoc))
  const sReopened = core.reopenReports({
    expectedRevision: sReady.revision,
    baseChecksum: sReady.checksum,
    nodeIds: [stepA.id],
    decisionId,
    evidence: [reworkRef],
  })
  assert.equal(sReopened.reports.length, 0)
  assert.equal(sReopened.reportArchive.length, 1)

  // Begin step_a again and assemble() -> must read rework evidence via evidence.readText('ledger', reworkRef.ref)
  core.begin({ expectedRevision: sReopened.revision, choice: 0 })
  const reassembled = core.assemble()
  assert.ok(reassembled.reworkRequest)
  assert.equal(reassembled.reworkRequest.previousAttempt, active.attemptId)
  assert.deepEqual(reassembled.reworkRequest.findings, reworkDoc.decision.report.findings)
  assert.equal(reassembled.reworkRequest.source.ref, reworkRef.ref)
  assert.ok(readTextCalls.some(c => c.scope === 'ledger' && c.targetRef === reworkRef.ref))
})

test('View-model projections: formatGraphView, graphPresentation, and branchLayout', () => {
  const store = new MemoryGraphStore()
  const tg = new TransactionGraph(store)
  const display = tg.create({
    operationId: 'op_vm',
    definition: {
      title: 'Visual Graph',
      ruleVersion: 1,
      hierarchy: { version: 2, maxGroupDepth: 2 },
      nodes: [
        { key: 'root', kind: 'container', label: 'Root', terminal: 'step_c', acceptance: 'All complete' },
        { key: 'step_a', kind: 'leaf', label: 'Step A', parent: 'root' },
        { key: 'step_b', kind: 'leaf', label: 'Step B', parent: 'root', rules: [{ id: 'after_a', when: { node: 'step_a', in: ['PASS'] } }] },
        { key: 'step_c', kind: 'leaf', label: 'Step C', parent: 'root', rules: [{ id: 'after_b', when: { node: 'step_b', in: ['PASS'] } }] },
      ],
      edges: [],
    },
  })
  const plan = store.read().state.plan
  const formatted = formatGraphView(display, plan)
  assert.equal(formatted.title, 'Visual Graph')
  assert.equal(formatted.hierarchy.version, 2)
  assert.equal(formatted.nodes.length, 4)
  assert.ok(formatted.nodes.every(n => n.kind === 'unit'))
  assert.equal(formatted.nodes.find(n => n.label === 'Root').mode, 'planned')
  assert.equal(formatted.nodes.find(n => n.label === 'Step A').mode, 'direct')
  assert.equal(formatted.nodes.find(n => n.label === 'Step C').isTerminal, true)
  assert.equal(formatted.edges.length, 2)
  assert.ok(formatted.edges.every(e => e.kind === 'rule' && e.reference === 'PENDING'))

  const pres = graphPresentation(formatted)
  assert.equal(pres.progress.total, 4)
  assert.equal(pres.progress.ready, 1)
  assert.equal(pres.selected.label, 'Step A')

  const rootId = formatted.nodes.find(n => n.label === 'Root').id
  const layout = branchLayout(formatted, rootId)
  assert.equal(layout.cards.length, 3)
  assert.equal(layout.wires.length, 2)
  assert.equal(layout.cards.find(c => c.node.label === 'Step A').column, 0)
  assert.equal(layout.cards.find(c => c.node.label === 'Step B').column, 1)
  assert.equal(layout.cards.find(c => c.node.label === 'Step C').column, 2)
  assert.ok(layout.width > 0 && layout.height > 0)

  // Expanded grouped layout also produces clean coordinates
  const grouped = branchLayout(formatted, rootId, { expandedGroups: true })
  assert.equal(grouped.cards.length, 3)
  assert.ok(grouped.width > 0 && grouped.height > 0)
})
