// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import { createRoleContext } from '../engine/policies/role-context.mjs'
import { finalAuditMandate, prepareScopeProposal } from '../engine/runtime/hierarchy-context.mjs'
import { baselineAuditInput } from '../engine/unit-roles.mjs'

test('P0-1: finalAuditMandate exposes authoritative goalCoverageRequirementIds matching acceptancePlan', () => {
  const state = {
    graph: {
      state: {
        plan: {
          title: 'Root task',
          hierarchy: { version: 2, maxDepth: 3 },
          nodes: [{ id: 'root', key: 'root', parent: null, kind: 'container', label: 'Root', acceptance: 'All reqs satisfied', terminal: 'c1' }],
        },
        hierarchy: { groups: {} },
      },
    },
    planningRecord: {
      report: {
        understanding: 'Understand task',
        verification: {
          version: 1,
          deliveryRequired: true,
          requirements: [
            { id: 'req_a', origin: 'USER', statement: 'A', source: 'user', verification: 'check A', required: true },
            { id: 'req_b', origin: 'USER', statement: 'B', source: 'user', verification: 'check B', required: true },
          ],
        },
      },
    },
  }
  const mandate = finalAuditMandate(state, 'root')
  assert.deepEqual(mandate.goalCoverageRequirementIds, ['req_a', 'req_b'])
  assert.match(mandate.goalCoverageRule, /user_task/)
})

test('P0-2: createRoleContext auditLoopGuard deduplicates 3rd+ identical read-only call and tracks inspectionState', async () => {
  let readExecutions = 0
  const readOnlyTools = {
    tools: [{
      type: 'function',
      function: {
        name: 'dynamic_context_workspace_read',
        description: 'Read file',
        parameters: { type: 'object', properties: { path: { type: 'string' }, start: { type: 'integer' }, end: { type: 'integer' } } },
      },
    }],
    execute: async () => {
      readExecutions += 1
      return { path: 'src/app.py', content: 'def ok(): return 1\n', bytes: 19 }
    },
  }
  const ctx = createRoleContext({
    config: { model: 'test-model', direct: {} },
    messages: [
      { role: 'system', content: 'audit' },
      { role: 'user', content: JSON.stringify({ protocol: 'test', input: 'x' }) },
    ],
    role: 'unit_audit',
    readOnlyTools,
    auditLoopGuard: true,
    call: async () => { throw new Error('unused') },
  })
  await ctx.prepare()
  const makeCompleted = id => ({
    finish: 'tool_calls',
    message: {
      role: 'assistant',
      content: null,
      tool_calls: [{ id, type: 'function', function: { name: 'dynamic_context_workspace_read', arguments: JSON.stringify({ path: 'src/app.py', start: 0, end: 100 }) } }],
    },
  })
  // 1st and 2nd identical reads execute normally
  await ctx.continueRead(makeCompleted('c1'))
  await ctx.continueRead(makeCompleted('c2'))
  assert.equal(readExecutions, 2)
  // 3rd identical read is deduplicated without calling readOnlyTools.execute again
  await ctx.continueRead(makeCompleted('c3'))
  assert.equal(readExecutions, 2)
  const payload = await ctx.prepare()
  const lastTool = payload.messages.findLast(m => m.role === 'tool')
  const parsed = JSON.parse(lastTool.content)
  assert.equal(parsed.deduplicated, true)
  assert.equal(parsed.repeatCount, 3)
  assert.ok(parsed.previousSha256)
  // injectNotice appends deterministic user notice
  ctx.injectNotice('ROLE_BUDGET_WARNING: submit now')
  const payload2 = await ctx.prepare()
  assert.match(payload2.messages.at(-1).content, /ROLE_BUDGET_WARNING/)
})

test('P0-3: prepareScopeProposal batches multiple schema errors and multiple SCOPED_REVISION_BOUNDARY errors in one throw', () => {
  const runner = {
    graph: { checkUnitLimit() {} },
    host: { storage: { blobs: { exists: () => false } } },
  }
  const state = {
    revision: 1,
    supervision: { hierarchy: {} },
    graph: {
      state: {
        plan: {
          title: 'Root',
          hierarchy: { version: 2, maxDepth: 3 },
          nodes: [
            { id: 'root', key: 'root', parent: null, kind: 'container', label: 'Root', acceptance: 'done', terminal: 'n_a', switchCases: [] },
            { id: 'n_a', key: 'child_a', parent: 'root', kind: 'leaf', label: 'A', switchCases: [] },
            { id: 'n_b', key: 'child_b', parent: 'root', kind: 'container', label: 'B', acceptance: 'b', terminal: 'n_b1', switchCases: [] },
            { id: 'n_b1', key: 'b_leaf', parent: 'n_b', kind: 'leaf', label: 'B1', switchCases: [] },
          ],
          edges: [],
        },
        leaves: {},
        hierarchy: { groups: {} },
      },
    },
    contexts: {
      version: 'a'.repeat(64),
      nodes: [
        { id: 'shared', key: 'shared', content: 'original', parents: [], mutable: false },
        { id: 'other_ctx', key: 'other_ctx', content: 'protected', parents: [], mutable: false },
      ],
      bindings: [
        { taskId: 'root', contexts: ['shared'], inheritReports: [], tools: [], instruction: 'root', completion: { kind: 'report' }, baseline: { conditions: [], objective: 'root', executionCriteria: ['a'], acceptanceCriteria: ['b'], facts: [] } },
        { taskId: 'n_a', contexts: ['shared'], inheritReports: [], tools: [], instruction: 'a', completion: { kind: 'report' } },
        { taskId: 'n_b1', contexts: ['other_ctx'], inheritReports: [], tools: [], instruction: 'b1', completion: { kind: 'report' } },
      ],
    },
  }
  const catalog = new Map()

  const dummyMod = [{ path: '/taskGraph/nodes/child_a', reason: 'edit', evidence: [{ source: 'scope', sha256: 'a'.repeat(64), path: '/scope/key', quote: 'root' }] }]

  // Case A: Multiple schema errors across /nodes/0 AND /contextGraph/nodes/0
  let caughtSchema = null
  try {
    prepareScopeProposal(runner, state, 'root', {
      action: 'REVISE',
      terminal: 'child_a',
      nodes: [{ key: 'child_b', retainSubtree: true, parent: 'root' }],
      edges: [],
      contextGraph: {
        nodes: [{ key: 'shared', content: 'original', parents: [], sha256: 'b'.repeat(64) }],
        bindings: [],
      },
      modifications: dummyMod,
    }, catalog)
  } catch (err) {
    caughtSchema = err
  }
  assert.ok(caughtSchema)
  assert.equal(caughtSchema.code, 'SCHEMA_VALIDATION_FAILED')
  const schemaPaths = caughtSchema.diagnostic.issues.map(i => i.path)
  assert.ok(schemaPaths.some(p => p.startsWith('/nodes/0')), `expected /nodes/0 in ${schemaPaths}`)
  assert.ok(schemaPaths.some(p => p.startsWith('/contextGraph/nodes/0')), `expected /contextGraph/nodes/0 in ${schemaPaths}`)

  // Case B: Multiple SCOPED_REVISION_BOUNDARY errors across bindings + protected context
  let caughtBoundary = null
  try {
    prepareScopeProposal(runner, state, 'root', {
      action: 'REVISE',
      terminal: 'child_a',
      nodes: [
        { key: 'child_a', kind: 'leaf', parent: 'root', label: 'A' },
        { key: 'child_b', retainSubtree: true },
      ],
      edges: [],
      contextGraph: {
        nodes: [
          { key: 'other_ctx', content: 'mutated!', parents: [] },
        ],
        bindings: [
          { task: 'root', instruction: 'bad', contexts: ['shared'], inheritReports: [], tools: [], completion: { kind: 'report' } },
          { task: 'b_leaf', instruction: 'bad2', contexts: ['other_ctx'], inheritReports: [], tools: [], completion: { kind: 'report' } },
        ],
      },
      modifications: dummyMod,
    }, catalog)
  } catch (err) {
    caughtBoundary = err
  }
  assert.ok(caughtBoundary)
  assert.equal(caughtBoundary.code, 'SCOPED_REVISION_BOUNDARY')
  const bPaths = caughtBoundary.diagnostic.issues.map(i => i.path)
  assert.ok(bPaths.includes('/contextGraph/bindings/0/task'), `missing binding 0 in ${bPaths}`)
  assert.ok(bPaths.includes('/contextGraph/bindings/1/task'), `missing binding 1 in ${bPaths}`)
  assert.ok(bPaths.includes('/contextGraph/nodes/0'), `missing protected context in ${bPaths}`)
})

test('P0-4: baselineAuditInput includes proposedTopology with PROPOSED_NOT_YET_EXECUTED status when candidate provided', () => {
  const runner = { config: { revision: { policy: { objective: 'obj', requirements: [] } } } }
  const state = {
    revision: 2,
    graph: {
      state: {
        plan: {
          nodes: [
            { id: 'root', key: 'root', parent: null, kind: 'container' },
            { id: 'verify', key: 'verify', parent: 'root', kind: 'leaf' },
          ],
        },
      },
    },
  }
  const pending = {
    baseline: { unitId: 'verify', key: 'verify', kind: 'leaf', field: 'baseline', before: {}, after: {} },
    hash: 'c'.repeat(64),
    modification: { path: '/contextGraph/bindings/verify', reason: 'add reconcile gate', evidence: [] },
  }
  const candidate = {
    proposal: {
      terminal: 'verify',
      nodes: [
        { key: 'reconcile', kind: 'leaf', label: 'Reconcile' },
        { key: 'verify', kind: 'leaf', label: 'Verify', rules: [{ id: 'after_reconcile', when: { node: 'reconcile', in: ['PASS'] } }] },
      ],
      contextGraph: {
        bindings: [{ task: 'verify', inheritReports: ['reconcile'], contexts: ['repo'] }],
      },
    },
  }
  const out = baselineAuditInput(runner, state, 'root', pending, new Map(), candidate)
  assert.equal(out.proposedTopology.status, 'PROPOSED_NOT_YET_EXECUTED')
  assert.equal(out.proposedTopology.terminal, 'verify')
  assert.deepEqual(out.proposedTopology.targetBinding.inheritReports, ['reconcile'])
  assert.equal(out.proposedTopology.nodes.length, 2)
})
