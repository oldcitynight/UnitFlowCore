// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import {
  UnitFlowEngine,
  FlowJournal,
  MemoryFlowJournalStore,
  RoleDirectory,
  WorkflowRuntime,
  createFlowRegistry,
  digest,
  createReferenceHost,
} from '../index.mjs'
import { withRoleBinding, withoutRoleBinding, roleSession, pinRoleSession } from '../engine/workflow/roles.mjs'
import { visibleHostTools, projectRootProposal } from '../engine/workflow/visibility.mjs'
import { RuleDrafts } from '../engine/rules/rule-editor.mjs'
import { ToolErrorPolicy, matchToolErrorRules, toolErrorBlock } from '../engine/policies/tool-error-policy.mjs'
import {
  DIRECTORY_HASH_SCHEME,
  directoryDigest,
  issueDirectorySnapshot,
  directoryDifference,
  snapshotDirectoryEvidence,
} from '../engine/evidence/directory-digest.mjs'
import { workspaceAuditTools, WORKSPACE_TOOLS } from '../engine/evidence/workspace-audit.mjs'
import { proposalDocument, readProposal } from '../engine/workflow/proposals.mjs'

const sha256 = v => createHash('sha256').update(v).digest('hex')

function makeV2RootProposal() {
  return {
    planningReport: {
      understanding: 'Execute v2 root unit workflow.',
      assumptions: ['Memory host'],
      design: 'Single root unit seed.',
      acceptanceStrategy: 'Verify output report.',
    },
    taskGraph: {
      title: 'SDK Test Workflow',
      ruleVersion: 1,
      hierarchy: { version: 2, maxGroupDepth: 2 },
      nodes: [{ key: 'root', kind: 'leaf', label: 'Root Unit' }],
      edges: [],
    },
    contextGraph: {
      nodes: [{ key: 'fact_a', content: 'Initial fact A', parents: [] }],
      bindings: [
        {
          task: 'root',
          instruction: 'Complete root unit.',
          baseline: {
            conditions: ['Memory host ready'],
            objective: 'Deliver verified result',
            executionCriteria: ['Use fact_a'],
            acceptanceCriteria: ['Report passes review'],
            facts: ['fact_a'],
          },
          contexts: ['fact_a'],
          inheritReports: [],
          tools: [],
          completion: { kind: 'report' },
        },
      ],
    },
  }
}

function makeSupervisedV2Engine(ref, extraConfig = {}, registryOpts = {}) {
  const config = {
    projectRoot: '/workspace',
    provider: 'reference',
    model: 'reference-model',
    transport: 'direct',
    direct: { durable: true, runtime: { modules: ['state'] } },
    supervision: true,
    supervisionContext: 'reports',
    revision: {
      policy: {
        objective: 'Complete unit workflow cleanly.',
        requirements: [{ id: 'req_1', text: 'Stay within workspace and verify output' }],
      },
    },
    ...extraConfig,
  }
  const flows = createFlowRegistry(config, registryOpts)
  const engine = new UnitFlowEngine({
    host: ref.host,
    config,
    roleRegistries: { flows },
    unitWorkflowVersion: 2,
  })
  engine.controller = 'session_ctrl'
  return { engine, flows }
}

test('FlowJournal over MemoryFlowJournalStore: transactions, rollback, replay, queries, and scriptRecovery', () => {
  const store = new MemoryFlowJournalStore()
  const journal = new FlowJournal(store)

  // Re-entrant tx commits nested writes; throwing inside tx rolls back everything atomically
  journal.tx(() => {
    journal.setOwner('scope_1', 'owner_a', 1)
    journal.tx(() => {
      journal.setOwner('scope_2', 'owner_b', 1)
    })
  })
  assert.deepEqual(journal.getOwner('scope_1'), { scope: 'scope_1', owner: 'owner_a', generation: 1 })
  assert.deepEqual(journal.getOwner('scope_2'), { scope: 'scope_2', owner: 'owner_b', generation: 1 })

  assert.throws(() => {
    journal.tx(() => {
      journal.setOwner('scope_1', 'owner_corrupt', 99)
      journal.tx(() => {
        journal.setOwner('scope_3', 'owner_temp', 1)
        throw new Error('BOOM')
      })
    })
  }, /BOOM/)
  assert.equal(journal.getOwner('scope_1').owner, 'owner_a')
  assert.equal(journal.getOwner('scope_3'), undefined)

  // Async transaction is forbidden
  assert.throws(() => journal.tx(async () => {}), { code: 'FLOW_ASYNC_TRANSACTION' })

  // bind / save / step / atomic replay & FLOW_REPLAY_DIVERGED
  const profile = { executor: { id: 'executor', enabled: true } }
  const profileHash = digest(profile)
  const invRow = {
    id: 'inv_1',
    hook: 'runUnit',
    scope: 'unit_1',
    key: 'k1',
    profile: profileHash,
    binding: { kind: 'bundle', hook: 'runUnit', version: 'v1' },
    status: 'running',
    event: { kind: 'unit' },
  }
  const bound = journal.bind(invRow, profile)
  assert.equal(bound.id, 'inv_1')
  assert.deepEqual(journal.profile(profileHash), profile)

  let atomicCalls = 0
  const hash1 = digest(['step', 0, 'op_a'])
  const v1 = journal.atomic('inv_1', '0', hash1, () => { atomicCalls++; return { ok: 1 } })
  assert.deepEqual(v1, { ok: 1 })
  // Replaying with same hash returns cached value without re-invoking action
  const v1Replay = journal.atomic('inv_1', '0', hash1, () => { atomicCalls++; return { ok: 2 } })
  assert.deepEqual(v1Replay, { ok: 1 })
  assert.equal(atomicCalls, 1)
  // Replaying with different hash throws FLOW_REPLAY_DIVERGED
  assert.throws(
    () => journal.atomic('inv_1', '0', digest(['different']), () => ({ ok: 3 })),
    { code: 'FLOW_REPLAY_DIVERGED' },
  )
  assert.equal(journal.step('inv_1', '0').phase, 'done')

  // put / list / getMaterial + projectRootProposal on v2 root contract
  const v2Proposal = makeV2RootProposal()
  const matId = journal.put('session', 'contract', 'root-candidate', v2Proposal)
  const listed = journal.list(['session'], { kinds: ['contract'] })
  assert.equal(listed.rows.length, 1)
  assert.equal(listed.rows[0].id, matId)
  // Unrestricted getMaterial returns full proposal
  assert.deepEqual(journal.getMaterial(['session'], matId), v2Proposal)
  // Restricted kinds triggers projectRootProposal (e.g. ['contract'] omits planningReport, taskGraph, shared nodes)
  const projected = journal.getMaterial(['session'], matId, ['contract'])
  assert.equal(projected.taskGraph, undefined)
  assert.equal(projected.planningReport, undefined)
  assert.equal(projected.contextGraph.nodes, undefined)
  assert.equal(projected.contextGraph.bindings.length, 1)
  assert.deepEqual(projected, projectRootProposal(v2Proposal, ['contract']))
  // Disallowed kind throws FLOW_MATERIAL_NOT_VISIBLE
  assert.throws(() => journal.getMaterial(['session'], matId, ['tool']), { code: 'FLOW_MATERIAL_NOT_VISIBLE' })

  // Query methods: findLatestActive, findDetachedBoundaries, findLatestWithField, findLatestActiveStage, findReadyWaitingInput, listRunning
  journal.save({ ...bound, customField: 'hello' })
  assert.equal(journal.findLatestActive('runUnit', 'unit_1')?.id, 'inv_1')
  assert.equal(journal.findLatestWithField('runUnit', 'unit_1', 'customField')?.id, 'inv_1')

  // Detached boundary (betweenUnits with non-stage event)
  journal.bind({
    id: 'inv_boundary',
    hook: 'betweenUnits',
    scope: 'unit_1',
    key: 'b1',
    profile: profileHash,
    binding: { kind: 'bundle', hook: 'betweenUnits', version: 'v1' },
    status: 'running',
    event: { kind: 'proposal', proposal: 'abc' },
  }, profile)
  assert.deepEqual(journal.findDetachedBoundaries().map(r => r.id), ['inv_boundary'])

  // Active stage invocation (betweenUnits with event.kind === 'stage')
  journal.bind({
    id: 'inv_stage',
    hook: 'betweenUnits',
    scope: 'unit_1',
    key: 's1',
    profile: profileHash,
    binding: { kind: 'bundle', hook: 'betweenUnits', version: 'v1' },
    status: 'running',
    event: { kind: 'stage', stage: 'UPDATE' },
  }, profile)
  assert.equal(journal.findLatestActiveStage('unit_1', 'UPDATE')?.id, 'inv_stage')
  // Stage event is NOT a detached boundary
  assert.deepEqual(journal.findDetachedBoundaries().map(r => r.id), ['inv_boundary'])

  // Ready waiting input invocation
  journal.bind({
    id: 'inv_input',
    hook: 'onUserInput',
    scope: 'unit_1',
    key: 'u1',
    profile: profileHash,
    binding: { kind: 'bundle', hook: 'onUserInput', version: 'v1' },
    status: 'waiting',
    waitKind: 'event',
    waitStep: 'step_42',
    wake: { step: 'step_42', name: 'confirm', value: { ok: true } },
    event: { kind: 'user' },
  }, profile)
  assert.equal(journal.findReadyWaitingInput()?.id, 'inv_input')

  // listRunning with and without excludeHooks
  const allRunning = journal.listRunning()
  assert.equal(allRunning.length, 4)
  const noInput = journal.listRunning({ excludeHooks: ['onUserInput'] })
  assert.equal(noInput.length, 3)
  assert.ok(!noInput.some(r => r.hook === 'onUserInput'))

  // scriptRecovery / recordScriptRecovery: initial, idempotent, extending, and conflict
  const body1 = new TextEncoder().encode('export function runUnit() { return true }')
  const sha1 = sha256(body1)
  const receipt1 = { sha256: sha1, provenance: 'archive', sourceRef: 'file://a.mjs', scopeId: 'unit_1', extends: undefined }
  journal.recordScriptRecovery('origin_1', 'bind_hash_1', body1, receipt1)
  const rec1 = journal.scriptRecovery('origin_1')
  assert.equal(rec1.sha256, sha1)
  assert.equal(rec1.sourceRef, 'file://a.mjs')
  assert.deepEqual(rec1.body, body1)

  // Idempotent replay succeeds
  journal.recordScriptRecovery('origin_1', 'bind_hash_1', body1, receipt1)

  // Extending previous recovery succeeds when receipt.extends === prior.sha256
  const body2 = new TextEncoder().encode('export function runUnit() { return false }')
  const sha2 = sha256(body2)
  const receipt2 = { sha256: sha2, provenance: 'archive', sourceRef: 'file://a.mjs', scopeId: 'unit_1', extends: sha1 }
  journal.recordScriptRecovery('origin_1', 'bind_hash_1', body2, receipt2)
  assert.equal(journal.scriptRecovery('origin_1').sha256, sha2)

  // Conflicting recovery without matching extends throws FLOW_SCRIPT_RECOVERY_CONFLICT
  const body3 = new TextEncoder().encode('conflict')
  assert.throws(
    () => journal.recordScriptRecovery('origin_1', 'bind_hash_1', body3, {
      sha256: sha256(body3),
      provenance: 'archive',
      sourceRef: 'file://a.mjs',
      scopeId: 'unit_1',
      extends: 'wrong_parent_hash',
    }),
    { code: 'FLOW_SCRIPT_RECOVERY_CONFLICT' },
  )
})

test('RoleDirectory: hostToolDefaults merging, UTF-8 preload limit, reserved sources, and ALS bindings', () => {
  // Merging both array form and { add, remove } form
  const dir = new RoleDirectory({}, 20, {
    hostToolDefaults: {
      unit_router: ['host_probe_a', 'host_probe_b'],
      executor: { add: ['host_forbidden_tool'], remove: ['dynamic_context_workflow'] },
    },
  })
  const routerRole = dir.resolve('unit_router')
  assert.ok(routerRole.tools.ids.includes('host_probe_a'))
  assert.ok(routerRole.tools.ids.includes('host_probe_b'))
  assert.ok(routerRole.tools.ids.includes('dynamic_context_generate_report'))

  const execRole = dir.resolve('executor')
  assert.equal(execRole.tools.mode, 'blacklist')
  assert.ok(execRole.tools.ids.includes('host_forbidden_tool'))
  assert.ok(!execRole.tools.ids.includes('dynamic_context_workflow'))

  // UTF-8 byte limit: 7 CJK chars = 21 bytes > 20 bytes limit, even though string.length === 7!
  assert.throws(
    () => dir.registerRole('custom_too_long', { type: 'review', context: '中文字符测试七', enabled: true }, 'test-plugin'),
    /ROLE_PRELOAD_LIMIT/,
  )
  // 6 CJK chars = 18 bytes <= 20 bytes succeeds
  const disposeRole = dir.registerRole('custom_ok', { type: 'review', context: '中文字符测试', enabled: true }, 'test-plugin')
  assert.equal(dir.resolve('custom_ok').enabled, true)

  // Reserved sources rejected
  assert.throws(
    () => dir.registerRole('reserved_1', { type: 'review', context: 'ok', enabled: true }, 'dsh-dynamic-context'),
    /ROLE_SOURCE_RESERVED/,
  )
  assert.throws(
    () => dir.registerRole('reserved_2', { type: 'review', context: 'ok', enabled: true }, 'unitflow-core'),
    /ROLE_SOURCE_RESERVED/,
  )

  // withRoleBinding / withoutRoleBinding / roleSession / pinRoleSession
  const snapshotProfile = dir.profile()
  disposeRole() // remove custom_ok from live directory
  assert.throws(() => dir.resolve('custom_ok'), /ROLE_UNKNOWN/)

  // Inside withRoleBinding, frozen snapshot profile still resolves custom_ok
  withRoleBinding(dir, snapshotProfile, () => {
    assert.equal(dir.resolve('custom_ok').id, 'custom_ok')
    assert.throws(() => dir.resolve('nonexistent_role'), /ROLE_NOT_BOUND/)
    // withoutRoleBinding exits the binding temporarily
    withoutRoleBinding(() => {
      assert.throws(() => dir.resolve('custom_ok'), /ROLE_UNKNOWN/)
    })
  })

  // pinRoleSession requires active roleSession
  assert.throws(() => pinRoleSession(dir, snapshotProfile), /ROLE_SESSION_REQUIRED/)
  roleSession(dir, () => {
    // Before pinning, live directory is queried
    assert.throws(() => dir.resolve('custom_ok'), /ROLE_UNKNOWN/)
    pinRoleSession(dir, snapshotProfile)
    // After pinning, frozen profile is used
    assert.equal(dir.resolve('custom_ok').id, 'custom_ok')
  })
})

test('visibleHostTools honors parameterized visualEvidenceToolId and does NOT hardcode read_image', () => {
  const executed = []
  const collection = {
    tools: [
      { type: 'function', function: { name: 'read_image' } },
      { type: 'function', function: { name: 'custom_vision_tool' } },
      { type: 'function', function: { name: 'dynamic_context_workspace_read' } },
      { type: 'function', function: { name: 'dynamic_context_blockage_report' } },
      { type: 'function', function: { name: 'dynamic_context_set_rule_tree' } },
    ],
    execute(call) {
      executed.push(call.function.name)
      return { ok: true }
    },
  }

  // With visualEvidenceToolId = null (default), read_image MUST NOT be exposed even when 'tool' is allowed!
  const withNull = visibleHostTools(collection, ['tool', 'report'], { visualEvidenceToolId: null })
  assert.deepEqual(
    withNull.tools.map(t => t.function.name),
    ['dynamic_context_workspace_read', 'dynamic_context_blockage_report'],
  )
  assert.throws(() => withNull.execute({ function: { name: 'read_image' } }), /ROLE_TOOL_NOT_VISIBLE/)
  assert.throws(() => withNull.execute({ function: { name: 'custom_vision_tool' } }), /ROLE_TOOL_NOT_VISIBLE/)

  // With visualEvidenceToolId = 'custom_vision_tool', custom_vision_tool IS exposed when 'tool' is allowed, read_image still NOT!
  const withCustom = visibleHostTools(collection, ['tool', 'contract', 'event'], { visualEvidenceToolId: 'custom_vision_tool' })
  assert.deepEqual(
    withCustom.tools.map(t => t.function.name),
    ['custom_vision_tool', 'dynamic_context_workspace_read', 'dynamic_context_set_rule_tree'],
  )
  assert.deepEqual(withCustom.execute({ function: { name: 'custom_vision_tool' } }), { ok: true })
  assert.deepEqual(executed, ['custom_vision_tool'])

  // Without 'tool' in kinds, even custom_vision_tool is filtered out
  const withoutToolKind = visibleHostTools(collection, ['report'], { visualEvidenceToolId: 'custom_vision_tool' })
  assert.deepEqual(withoutToolKind.tools.map(t => t.function.name), ['dynamic_context_blockage_report'])
})

test('RuleDrafts, ToolErrorPolicy, directoryDigest, workspaceAuditTools, and proposalDocument', async () => {
  const ref = createReferenceHost({
    workspaceFiles: {
      'deliverable/a.txt': 'Alpha content',
      'deliverable/sub/b.txt': 'Beta content',
    },
  })

  // 1. RuleDrafts over MemoryBlobStore
  const drafts = new RuleDrafts({ host: ref.host, graph: { read: () => null } })
  const holeEdit = drafts.edit('edit_rule_part', {
    target: 'deliver',
    expected_revision: 0,
    id: 'r1',
    when: { all: [{ node: 'inspect', in: ['PASS'] }, { hole: 'second_cond' }] },
  })
  assert.equal(holeEdit.status, 'editing')
  assert.deepEqual(holeEdit.holes, [{ rule: 'r1', slot: 'second_cond' }])

  // Fill the hole
  const filled = drafts.edit('edit_rule_part', {
    target: 'deliver',
    expected_revision: holeEdit.revision,
    id: 'r1',
    slot: 'second_cond',
    when: { node: 'check', in: ['PASS', 'FAILED'] },
  })
  assert.deepEqual(filled.holes, [])

  // Confirm the rule
  const confirmed = drafts.edit('manage_rules', { target: 'deliver', expected_revision: filled.revision, action: 'confirm' })
  assert.equal(confirmed.status, 'confirmed')

  // Stale revision rejected
  assert.throws(
    () => drafts.edit('manage_rules', { target: 'deliver', expected_revision: 0, action: 'reopen' }),
    { code: 'RULE_DRAFT_STALE' },
  )

  // bind(proposal) attaches confirmed rules
  const boundProp = drafts.bind({
    taskGraph: {
      title: 'Ruled Plan',
      hierarchy: { version: 1, maxGroupDepth: 2 },
      nodes: [
        { key: 'root', kind: 'container', label: 'Root', terminal: 'deliver', acceptance: 'Done' },
        { key: 'inspect', kind: 'leaf', label: 'Inspect', parent: 'root' },
        { key: 'check', kind: 'leaf', label: 'Check', parent: 'root' },
        { key: 'deliver', kind: 'leaf', label: 'Deliver', parent: 'root' },
      ],
      edges: [],
    },
    contextGraph: { nodes: [], bindings: [] },
  })
  assert.equal(boundProp.taskGraph.ruleVersion, 1)
  assert.equal(boundProp.taskGraph.nodes.find(n => n.key === 'deliver').rules.length, 1)

  // 2. ToolErrorPolicy with host-supplied defaultRules
  const policy = new ToolErrorPolicy({
    mode: 'blacklist',
    includeDefaults: true,
    defaultRules: [
      { pluginId: 'host/defaults', ruleId: 'sandbox-denied', toolId: 'host_exec', errorCode: 'EACCES', reason: 'Permission denied' },
    ],
  })
  const unregister = policy.register({
    pluginId: 'ext/plugin',
    ruleId: 'rate-limit',
    toolId: 'host_fetch',
    when: { '/value/status': 429 },
    reason: 'Rate limited',
  })
  const snap = policy.snapshot()
  const matchDefault = matchToolErrorRules(snap, 'host_exec', { isError: true, error: { code: 'EACCES' } })
  assert.ok(matchDefault)
  assert.equal(matchDefault.rules[0].ruleId, 'sandbox-denied')

  const block = toolErrorBlock(snap, { isError: true, value: { status: 429 } }, { toolId: 'host_fetch', role: 'executor', callId: 'c1' })
  assert.ok(block)
  assert.equal(block.action, 'BLOCKED')
  assert.equal(block.requiresHumanResume, true)
  unregister()
  assert.equal(matchToolErrorRules(policy.snapshot(), 'host_fetch', { isError: true, value: { status: 429 } }), null)

  // 3. directoryDigest & issueDirectorySnapshot & directoryDifference
  assert.equal(DIRECTORY_HASH_SCHEME, 'dsh-directory-sha256-v1')
  const issued = await issueDirectorySnapshot(ref.host, 'deliverable')
  assert.equal(issued.directory.hashScheme, 'dsh-directory-sha256-v1')
  assert.equal(issued.counts.files, 2)
  assert.match(issued.directory.sha256, /^[a-f0-9]{64}$/)

  const manualDigest = directoryDigest([
    { path: 'sub/b.txt', kind: 'file', sha256: sha256('Beta content') },
    { path: 'a.txt', kind: 'file', sha256: sha256('Alpha content') },
  ])
  assert.equal(issued.directory.sha256, manualDigest)

  // Modify workspace file and verify directoryDifference detects change
  ref.workspaceBlobs.writeBytes('deliverable/a.txt', 'Alpha content MODIFIED')
  ref.workspaceBlobs.writeBytes('deliverable/c.txt', 'Gamma content')
  const afterSnap = await snapshotDirectoryEvidence(ref.host, 'deliverable')
  const diff = directoryDifference(ref.host, afterSnap, issued.directory.sha256)
  assert.equal(diff.baselineAvailable, true)
  assert.deepEqual(diff.added, ['c.txt'])
  assert.deepEqual(diff.removed, [])
  assert.equal(diff.changed.length, 1)
  assert.equal(diff.changed[0].path, 'a.txt')

  // 4. workspaceAuditTools: list, read, missing observation, and checkCurrent staleness detection
  const catalog = new Map()
  const audit = workspaceAuditTools(ref.host, 'audit-run-1', catalog)
  const listRes = await audit.execute({
    id: 'call_list',
    function: { name: WORKSPACE_TOOLS.list, arguments: JSON.stringify({ path: 'deliverable' }) },
  })
  assert.ok(listRes.source.startsWith('workspace:audit-run-1:'))
  assert.ok(listRes.value.entries.some(e => e.name === 'a.txt'))

  const readRes = await audit.execute({
    id: 'call_read',
    function: { name: WORKSPACE_TOOLS.read, arguments: JSON.stringify({ path: 'deliverable/a.txt', start: 0, end: 100 }) },
  })
  assert.equal(readRes.value.text, 'Alpha content MODIFIED')
  assert.ok(catalog.has(readRes.source))
  // checkCurrent passes while file unchanged
  audit.checkCurrent({ action: 'PASS', ref: { source: readRes.source } })
  // Mutate file -> checkCurrent throws WORKSPACE_OBSERVATION_STALE
  ref.workspaceBlobs.writeBytes('deliverable/a.txt', 'Changed mid-audit!')
  assert.throws(
    () => audit.checkCurrent({ action: 'PASS', ref: { source: readRes.source } }),
    { code: 'WORKSPACE_OBSERVATION_STALE' },
  )

  // 5. proposalDocument / readProposal
  const docBody = { unitId: 'node_1', attemptId: 'attempt_1', result: { outcome: 'PASS', summary: 'ok', artifacts: [] } }
  const propRef = proposalDocument(ref.host, 'prop_1', docBody)
  assert.equal(propRef.kind, 'artifact')
  assert.deepEqual(readProposal(ref.host, 'prop_1'), docBody)
  // Idempotent write with identical body succeeds
  assert.deepEqual(proposalDocument(ref.host, 'prop_1', docBody), propRef)
  // Differing body for same ID throws FLOW_REPLAY_DIVERGED
  assert.throws(() => proposalDocument(ref.host, 'prop_1', { ...docBody, extra: true }), { code: 'FLOW_REPLAY_DIVERGED' })
})

test('WorkflowRuntime with createFlowRegistry: attach dedup, inspect, claim fencing, submit actions, and custom hooks', async () => {
  // 1. Storage identity deduplication in registry.attach
  const refA = createReferenceHost({ storageIdentity: 'memory://store-A' })
  const refB = createReferenceHost({ storageIdentity: 'memory://store-B' })
  const sharedRegistry = createFlowRegistry({})
  const rtA1 = new WorkflowRuntime({ workflowId: 'wf_same', host: refA.host, config: {}, closed: false }, sharedRegistry)
  const rtA2 = new WorkflowRuntime({ workflowId: 'wf_same', host: refA.host, config: {}, closed: false }, sharedRegistry)
  const rtB = new WorkflowRuntime({ workflowId: 'wf_same', host: refB.host, config: {}, closed: false }, sharedRegistry)

  const detach1 = sharedRegistry.attach(rtA1)
  const detach2 = sharedRegistry.attach(rtA2) // Same storage identity succeeds
  assert.throws(() => sharedRegistry.attach(rtB), { code: 'FLOW_WORKFLOW_ALREADY_MOUNTED' })
  detach1()
  detach2()

  // 2. Full WorkflowRuntime on UnitFlowEngine with custom runUnit, betweenUnits, and onUserInput providers
  const ref = createReferenceHost({
    storageIdentity: 'memory://wf-sdk-e2e',
    sessionUserMessages: [{ id: 'u0', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'Run custom hooks' }] }],
  })
  const { engine, flows } = makeSupervisedV2Engine(ref)

  // Commit v2 root proposal directly via UnitFlowCore approval
  const proposal = makeV2RootProposal()
  const approval = { verdict: 'APPROVE', proposalHash: digest(proposal), runId: 'rev_root_sdk', reason: 'Approved for SDK test' }
  const initialState = engine.graph.submit(proposal, approval)
  const rootId = initialState.graph.state.plan.nodes[0].id

  // inspect() on 'session' and rootId
  const sessionView = engine.workflow.inspect('session')
  assert.equal(sessionView.scope, 'session')
  assert.equal(sessionView.version, initialState.checksum)
  const unitView = engine.workflow.inspect(rootId)
  assert.equal(unitView.scope, rootId)
  assert.ok(unitView.list().rows.length >= 1)
  assert.throws(() => engine.workflow.inspect('nonexistent_unit'), { code: 'FLOW_SCOPE_UNKNOWN' })

  // claim() generation fencing
  const token1 = engine.workflow.claim(rootId, 'ext-controller-1', { previousGeneration: 0 })
  assert.deepEqual(token1, { scope: rootId, owner: 'ext-controller-1', generation: 1 })
  // Stale previousGeneration fails
  assert.throws(() => engine.workflow.claim(rootId, 'ext-controller-2', { previousGeneration: 0 }), { code: 'FLOW_OWNER_STALE' })
  // Correct previousGeneration advances generation and invalidates token1
  const token2 = engine.workflow.claim(rootId, 'ext-controller-2', { previousGeneration: 1 })
  assert.equal(token2.generation, 2)
  assert.throws(
    () => engine.workflow.submit(token1, { eventId: 'ev_stale', version: engine.graph.read().checksum, action: 'propose', args: { pass: true } }),
    { code: 'FLOW_OWNER_STALE' },
  )

  // Custom runUnit hook that waits for an external wake event, then returns true
  let runUnitResumedValue = null
  flows.register({
    pluginId: 'test-plugin',
    id: 'custom-run-unit',
    version: '1.0.0',
    hook: 'runUnit',
    enabled: true,
    offer: () => ({
      binding: { mode: 'wait-then-pass' },
      instance: async sdk => {
        const wakeVal = await sdk.wait('external-go')
        runUnitResumedValue = wakeVal
        return true
      },
    }),
    restore: () => async sdk => {
      const wakeVal = await sdk.wait('external-go')
      runUnitResumedValue = wakeVal
      return true
    },
  })

  // Custom betweenUnits hook that auto-commits a flow proposal
  let betweenUnitsRan = false
  flows.register({
    pluginId: 'test-plugin',
    id: 'custom-between-units',
    version: '1.0.0',
    hook: 'betweenUnits',
    enabled: true,
    offer: () => ({
      binding: { mode: 'auto-commit' },
      instance: async (sdk, event) => {
        betweenUnitsRan = true
        await sdk.commit({ proposal: event.proposal, reason: 'Verified by custom betweenUnits hook' })
      },
    }),
    restore: () => async (sdk, event) => {
      betweenUnitsRan = true
      await sdk.commit({ proposal: event.proposal, reason: 'Verified by custom betweenUnits hook' })
    },
  })

  // Custom onUserInput hook that replies and updates a fact
  let userInputReplies = []
  flows.register({
    pluginId: 'test-plugin',
    id: 'custom-user-input',
    version: '1.0.0',
    hook: 'onUserInput',
    enabled: true,
    offer: () => ({
      binding: { mode: 'reply-and-fact' },
      instance: async (sdk, event) => {
        await sdk.updateFact({
          scopeId: rootId,
          id: engine.graph.read().contexts.nodes[0].id,
          expectedRevision: 1,
          content: 'Updated by user',
        })
        await sdk.reply('Acknowledged: ' + event.message.text)
      },
    }),
    restore: () => async sdk => {
      await sdk.reply('Restored reply')
    },
  })

  // 2a. Invoke custom runUnit -> yields waiting for 'external-go'
  const firstRun = await engine.workflow.invoke('runUnit', rootId, 'custom_run_1', { kind: 'unit', unitId: rootId })
  assert.equal(firstRun.pending, 'event')
  assert.equal(firstRun.result.reason, 'WORKFLOW_AWAITING_EVENT')
  assert.equal(firstRun.result.name, 'external-go')

  // submit('wake') wakes the waiting runUnit invocation
  const wakeRes = engine.workflow.submit(token2, {
    eventId: 'ev_wake_1',
    version: engine.graph.read().checksum,
    action: 'wake',
    args: { invocation: firstRun.result.invocation, name: 'external-go', step: firstRun.result.step, value: { approved: true } },
  })
  assert.equal(wakeRes.invocation, firstRun.result.invocation)

  // Resume custom runUnit -> receives wake value and completes!
  const resumedRun = await engine.workflow.invoke('runUnit', rootId, 'custom_run_1', { kind: 'unit', unitId: rootId })
  assert.equal(resumedRun.value, true)
  assert.deepEqual(runUnitResumedValue, { approved: true })

  // 2b. Invoke custom onUserInput -> updates fact & calls reply port
  const userMsg = { id: 'msg_u1', role: 'user', source: { kind: 'user' }, text: 'Please use Updated by user' }
  const inputRun = await engine.workflow.invoke(
    'onUserInput',
    rootId,
    'guid_custom_1',
    { kind: 'user', message: userMsg, guidanceId: 'guid_custom_1' },
    { reply: async text => { userInputReplies.push(text); return { value: 'replied' } } },
  )
  assert.equal(inputRun.value, undefined)
  assert.deepEqual(userInputReplies, ['Acknowledged: Please use Updated by user'])
  assert.equal(engine.graph.read().sharedContextHistory.length, 1)

  // 2c. submit('propose') proposes PASS for rootId -> moves supervision to CHECK_RESULT
  const propRes = engine.workflow.submit(token2, {
    eventId: 'ev_propose_1',
    version: engine.graph.read().checksum,
    action: 'propose',
    args: { unitId: rootId, pass: true, summary: 'External pass proposal' },
  })
  assert.equal(propRes.outcome, 'PASS')
  assert.equal(engine.graph.read().supervision.phase, 'CHECK_RESULT')

  // 2d. Invoke custom betweenUnits on the pending proposal -> commits PASS via sdk.commit!
  const betweenRes = await engine.workflow.invoke(
    'betweenUnits',
    rootId,
    'between_1',
    { kind: 'proposal', unitId: rootId, proposal: propRes.proposal },
  )
  assert.equal(betweenUnitsRan, true)
  assert.equal(betweenRes.value, undefined)
  assert.equal(engine.graph.read().reports.length, 1)

  // Return supervision phase from HIERARCHY to READY so we can test reopen & requestChange
  const afterCommit = engine.graph.read()
  engine.graph.updateSupervision(afterCommit, { phase: 'READY', outcomes: afterCommit.supervision.outcomes })

  // 2e. submit('reopen') reopens completed rootId with ledger evidence
  const reopenEvidence = ref.blobs.writeBytes('reopen/ev.json', JSON.stringify({ reason: 'Need re-verification' }))
  const reopenRes = engine.workflow.submit(token2, {
    eventId: 'ev_reopen_1',
    version: engine.graph.read().checksum,
    action: 'reopen',
    args: { unitIds: [rootId], evidence: [reopenEvidence] },
  })
  assert.ok(reopenRes.revision > afterCommit.revision)
  assert.equal(engine.graph.read().reports.length, 0)
  assert.equal(engine.graph.read().reportArchive.length, 1)

  // 2f. submit('requestChange') moves scope into HIERARCHY / UPDATE stage
  const reqChangeRes = engine.workflow.submit(token2, {
    eventId: 'ev_req_change_1',
    version: engine.graph.read().checksum,
    action: 'requestChange',
    args: { scopeId: rootId, reason: 'Add verification child unit' },
  })
  assert.equal(reqChangeRes.requested, 'requestChange')
  assert.equal(engine.graph.read().supervision.phase, 'HIERARCHY')
  assert.equal(engine.graph.read().supervision.hierarchy.stage, 'UPDATE')

  await engine.close()
})
