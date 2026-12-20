// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import {
  DirectJournal,
  runDurableLoop,
  recoverDirectCheckpoint,
  UnitFlowEngine,
  digest,
  createReferenceHost,
} from '../index.mjs'
import { RequestContract, taskPrompt, toolFingerprint } from '../engine/execution/request-policy.mjs'
import {
  compactDirectHistory,
  CHECKPOINT_PROTOCOL,
  VALIDATION_FEEDBACK_PROTOCOL,
} from '../engine/execution/checkpoints.mjs'
import {
  compactNativeHistory,
  summarySendWithRetry,
} from '../engine/execution/native-compaction.mjs'
import {
  REPORT_GENERATE,
  REPORT_EDIT,
  REPORT_SUBMIT,
  createReportDraft,
} from '../engine/evidence/report-draft.mjs'
import { ToolErrorPolicy } from '../engine/policies/tool-error-policy.mjs'

const sha256 = str => createHash('sha256').update(str).digest('hex')

function makeAssembly({ taskId = 'node_leaf_1', attemptId = 'attempt_1', tools = [], extra = {} } = {}) {
  return {
    protocol: 'dynamic-context-prototype-v1',
    contextVersion: sha256('ctx-v1'),
    task: {
      id: taskId,
      key: 'leaf_1',
      label: 'Leaf 1',
      attemptId,
      instruction: 'Perform the durable work and submit report.',
    },
    contexts: [],
    inheritedReports: [],
    tools: [...tools],
    ...extra,
  }
}

function makeContractAndTrace({ config, assembly, schemas, definitions }) {
  const seed = { role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: taskPrompt(assembly) }] }
  const contract = new RequestContract({ config, assembly, seed, schemas, definitions })
  const trace = {
    schema: 2,
    source: 'plugin-direct-http-task',
    transport: 'direct',
    sessionId: 'sess_durable_1',
    assembly,
    contract: {
      hash: contract.hash,
      policy: structuredClone(config),
      systemPrompt: config.systemPrompt,
      seed,
      schemas,
      provider: config.provider,
      model: config.model,
      maxOutputTokens: config.maxOutputTokens,
    },
    requests: [],
    events: [],
    status: 'STARTED',
    semanticAcceptance: 'NOT_EVALUATED',
  }
  return { contract, trace }
}

test('DirectJournal over MemoryBlobStore: hash-chained records, checkpointing, archives, search, and externalizeTrace', async () => {
  const ref = createReferenceHost()
  const identity = {
    taskId: 'node_1',
    attemptId: 'attempt_1',
    contextVersion: sha256('v1'),
    owner: 'owner_1',
    graphRevision: 1,
    sessionId: 'sess_1',
  }
  const journal = new DirectJournal(ref.blobs, 'runs/attempt_1', identity)

  // Append hash-chained records across all phases
  const r1 = journal.append('PREPARING')
  assert.equal(r1.sequence, 1)
  assert.equal(r1.previous, null)

  const payload1 = { model: 'm1', messages: [{ role: 'system', content: 'sys' }, { role: 'user', content: 'go' }] }
  const payload2 = { model: 'm1', messages: [{ role: 'system', content: 'sys' }, { role: 'user', content: 'go2' }] }
  const req1 = { ordinal: 1, purpose: 'task', bodySha256: sha256(JSON.stringify(payload1)), payload: payload1, status: 'COMPLETE' }
  const req2 = { ordinal: 2, purpose: 'task', bodySha256: sha256(JSON.stringify(payload2)), payload: payload2, status: 'COMPLETE' }

  const r2 = journal.checkpoint('READY', { nextStep: 1, trace: { requests: [req1] }, history: [] })
  assert.equal(r2.sequence, 2)
  assert.equal(r2.previous, r1.checksum)

  const r3 = journal.append('MODEL_PENDING', { ordinal: 2 })
  const r4 = journal.append('TOOL_PENDING', { callId: 'c1', tool: 'my_tool' })
  const r5 = journal.checkpoint('PAUSED', { nextStep: 2, trace: { requests: [req1, req2] }, history: [] })
  const r6 = journal.checkpoint('REPORT_READY', { nextStep: 2, reportText: 'final', trace: { requests: [req1, req2] }, history: [] })
  const r7 = journal.append('BLOCKED', { code: 'TEST_BLOCKED' })

  assert.equal(r7.sequence, 7)
  assert.equal(r7.previous, r6.checksum)

  // Reopen journal and verify inspectHead & loadResumeCheckpoint
  const reopened = DirectJournal.open(ref.blobs, 'runs/attempt_1', { attemptId: 'attempt_1', taskId: 'node_1' })
  const { head, checkpoint, records } = reopened.inspectHead({ collectRecords: true })
  assert.equal(head.phase, 'BLOCKED')
  assert.equal(checkpoint.phase, 'REPORT_READY')
  assert.equal(records.length, 7)
  assert.deepEqual(
    records.map(r => r.phase),
    ['PREPARING', 'READY', 'MODEL_PENDING', 'TOOL_PENDING', 'PAUSED', 'REPORT_READY', 'BLOCKED'],
  )

  const hydrated = await reopened.loadResumeCheckpoint(checkpoint, { hydratePayloads: true })
  assert.equal(hydrated.reportText, 'final')
  assert.deepEqual(hydrated.trace.requests[0].payload, payload1)
  assert.deepEqual(hydrated.trace.requests[1].payload, payload2)

  const refsOnly = await reopened.loadResumeCheckpoint(r5, { hydratePayloads: false })
  assert.equal(refsOnly.trace.requests[0].payload, undefined)
  assert.ok(refsOnly.trace.requests[0].savedPayload)
  assert.deepEqual(refsOnly.trace.requests[1].payload, payload2) // latest stays resident

  // Wrong expected identity rejects with DIRECT_CHECKPOINT_SCOPE_MISMATCH
  assert.throws(
    () => DirectJournal.open(ref.blobs, 'runs/attempt_1', { attemptId: 'attempt_other' }),
    { code: 'DIRECT_CHECKPOINT_SCOPE_MISMATCH' },
  )

  // archive / readSource / searchSources
  const arch = journal.archive([
    { role: 'assistant', content: 'Checking alpha_token_999', reasoning_content: 'thinking deep' },
    { role: 'tool', tool_call_id: 'c1', content: 'Result line: needle_value_42 found here' },
  ])
  const slice = journal.readSource({ archive_id: arch.id, message_index: 1, offset: 0, length: 50, field: 'content' })
  assert.equal(slice.text, 'Result line: needle_value_42 found here')
  assert.equal(slice.nextOffset, null)

  const searchRes = journal.searchSources({ query: 'needle_value_42' })
  assert.equal(searchRes.hits.length, 1)
  assert.equal(searchRes.hits[0].message_index, 1)
  assert.equal(searchRes.hits[0].read.tool, 'dynamic_context_source_read')

  // externalizeTrace deduplicates payloads into request-<sha>.json and strips older inline payloads
  const traceToExt = { schema: 2, requests: [structuredClone(req1), structuredClone(req2)] }
  const externalized = journal.externalizeTrace(traceToExt)
  assert.equal(externalized.schema, 3)
  assert.equal(externalized.payloadEncoding, 'request-files-v1')
  assert.equal(traceToExt.requests[0].payload, undefined)
  assert.ok(traceToExt.requests[0].savedPayload)
  assert.ok(traceToExt.requests[1].payload)
  assert.ok(traceToExt.requests[1].savedPayload)
})

test('runDurableLoop: multi-turn tool execution, VALIDATION_FEEDBACK_PROTOCOL, JSON repair, and reportDraft submission', async () => {
  const workCalls = []
  let turn = 0

  const ref = createReferenceHost({
    nativeTools: [
      {
        name: 'compute_sum',
        description: 'Sum two integers',
        parameters: {
          type: 'object',
          properties: { a: { type: 'integer' }, b: { type: 'integer' } },
          required: ['a', 'b'],
          additionalProperties: false,
        },
      },
    ],
    toolExecutor: async call => {
      if (call.name === 'compute_sum') {
        workCalls.push(call.args)
        return { content: JSON.stringify({ sum: call.args.a + call.args.b }), isError: false }
      }
      throw new Error('Unexpected tool: ' + call.name)
    },
    llmComplete: async payload => {
      turn++
      if (turn === 1) {
        // Turn 1: Intentionally violate schema (missing required `b`) -> triggers VALIDATION_FEEDBACK_PROTOCOL without executing tool!
        return {
          responseId: 'resp_1',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{ id: 'call_bad', type: 'function', function: { name: 'compute_sum', arguments: '{"a": 5}' } }],
          },
        }
      }
      if (turn === 2) {
        // Verify validation feedback message was injected into history
        const lastMsg = payload.messages.at(-1)
        assert.equal(lastMsg.role, 'user')
        const fb = JSON.parse(lastMsg.content)
        assert.equal(fb.protocol, VALIDATION_FEEDBACK_PROTOCOL)
        assert.equal(fb.execution, 'NOT_EXECUTED')
        assert.equal(fb.diagnostic.code, 'DIRECT_TOOL_ARGUMENT_SCHEMA_MISMATCH')

        // Turn 2: Valid call WITH trailing comma JSON -> uniquely repaired & normalized!
        return {
          responseId: 'resp_2',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{ id: 'call_good', type: 'function', function: { name: 'compute_sum', arguments: '{"a": 17, "b": 25,}' } }],
          },
        }
      }
      if (turn === 3) {
        // Turn 3: Call REPORT_GENERATE with invalid report (missing summary) -> draft retained with revision 1
        return {
          responseId: 'resp_3',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{
              id: 'call_rep_gen',
              type: 'function',
              function: { name: REPORT_GENERATE, arguments: JSON.stringify({ report: { outcome: 'PASS', artifacts: [] } }) },
            }],
          },
        }
      }
      if (turn === 4) {
        // Turn 4: Fix missing summary via REPORT_EDIT
        return {
          responseId: 'resp_4',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{
              id: 'call_rep_edit',
              type: 'function',
              function: {
                name: REPORT_EDIT,
                arguments: JSON.stringify({ expectedRevision: 1, edits: [{ op: 'set', path: '/summary', value: 'Computed sum = 42' }] }),
              },
            }],
          },
        }
      }
      // Turn 5: Finalize via REPORT_SUBMIT
      return {
        responseId: 'resp_5',
        finish: 'tool_calls',
        message: {
          role: 'assistant',
          content: null,
          tool_calls: [{
            id: 'call_rep_sub',
            type: 'function',
            function: { name: REPORT_SUBMIT, arguments: JSON.stringify({ expectedRevision: 2 }) },
          }],
        },
      }
    },
  })

  const config = {
    provider: 'reference',
    model: 'reference-model',
    systemPrompt: 'Worker system prompt',
    maxOutputTokens: 512,
    maxRequestsPerTask: 10,
    direct: { durable: true, agentlessTools: [] },
  }

  let traceRef
  const draft = createReportDraft('{}', {
    generate: true,
    validateResult: raw => {
      if (!raw.summary) {
        const err = new Error('Summary required')
        err.code = 'SUMMARY_REQUIRED'
        throw err
      }
      return raw
    },
  })
  const reportDefs = draft.tools.map(({ function: spec }) => ({
    ...structuredClone(spec),
    execute: async args => {
      const val = await draft.execute(spec.name, JSON.stringify(args))
      traceRef.reportDraft = draft.snapshot()
      return val
    },
  }))
  const reportDraft = { ...draft, definitions: reportDefs, needsPlanReview: () => false }

  const toolNames = ['compute_sum', ...reportDefs.map(d => d.name)]
  const assembly = makeAssembly({ tools: toolNames, extra: { formattedReports: true } })
  const executionScope = await ref.host.tools.createExecutionScope({
    sessionId: 'sess_multi',
    allowedTools: toolNames,
    coreTools: reportDefs,
  })
  const definitions = toolNames.map(name => [name, { name }])
  const { contract, trace } = makeContractAndTrace({
    config,
    assembly,
    schemas: executionScope.toolSchemas,
    definitions,
  })
  traceRef = trace

  const journal = new DirectJournal(ref.blobs, 'runs/multi', {
    taskId: assembly.task.id,
    attemptId: assembly.task.attemptId,
    contextVersion: assembly.contextVersion,
    owner: 'owner_1',
    graphRevision: 1,
    sessionId: trace.sessionId,
  })
  journal.append('PREPARING')

  const result = await runDurableLoop({
    host: ref.host,
    config,
    contract,
    trace,
    control: new AbortController(),
    persist: () => journal.writeTrace(trace),
    executionScope,
    journal,
    configHash: sha256('cfg'),
    pluginVersions: { 'unitflow-core': '1.0.0' },
    workflowCompatibilityEpoch: 1,
    reportDraft,
  })

  // Tool executed ONLY once (rejected turn 1 was NOT executed), with repaired arguments
  assert.deepEqual(workCalls, [{ a: 17, b: 25 }])
  assert.ok(trace.events.some(e => e.type === 'tool/arguments-normalized' && e.data.callId === 'call_good'))
  assert.ok(trace.events.some(e => e.type === 'task/validation-rejected'))
  assert.ok(trace.structuredSubmission)
  assert.deepEqual(JSON.parse(result), { outcome: 'PASS', summary: 'Computed sum = 42', artifacts: [] })
  assert.equal(journal.latest().phase, 'REPORT_READY')
})

test('runDurableLoop: pauseAfterRequests: 1 -> close -> reopen DirectJournal -> resume without replaying completed turns/tools', async () => {
  const modelCalls = []
  const sideEffects = []

  const ref = createReferenceHost({
    nativeTools: [
      {
        name: 'write_record',
        description: 'Side-effecting write',
        parameters: { type: 'object', properties: { key: { type: 'string' } }, required: ['key'], additionalProperties: false },
      },
    ],
    toolExecutor: async call => {
      sideEffects.push({ id: call.id, key: call.args.key })
      return { content: `Wrote ${call.args.key}`, isError: false }
    },
    llmComplete: async payload => {
      modelCalls.push(payload.messages.length)
      if (modelCalls.length === 1) {
        return {
          responseId: 'resp_p1',
          finish: 'tool_calls',
          message: {
            role: 'assistant',
            content: null,
            tool_calls: [{ id: 'call_fx_1', type: 'function', function: { name: 'write_record', arguments: '{"key":"alpha"}' } }],
          },
        }
      }
      return {
        responseId: 'resp_p2',
        finish: 'stop',
        text: 'Completed after durable resume.',
      }
    },
  })

  const config = {
    provider: 'reference',
    model: 'reference-model',
    systemPrompt: 'Durable worker',
    maxOutputTokens: 256,
    maxRequestsPerTask: 6,
    direct: { durable: true, agentlessTools: [] },
  }
  const assembly = makeAssembly({ tools: ['write_record'] })
  const scope1 = await ref.host.tools.createExecutionScope({ sessionId: 's_p1', allowedTools: ['write_record'] })
  const { contract: contract1, trace: trace1 } = makeContractAndTrace({
    config,
    assembly,
    schemas: scope1.toolSchemas,
    definitions: [['write_record', { name: 'write_record' }]],
  })
  const identity = {
    taskId: assembly.task.id,
    attemptId: assembly.task.attemptId,
    contextVersion: assembly.contextVersion,
    owner: 'owner_p',
    graphRevision: 1,
    sessionId: trace1.sessionId,
  }
  const journal1 = new DirectJournal(ref.blobs, 'runs/pause_resume', identity)
  journal1.append('PREPARING')

  // Phase 1: Run with pauseAfterRequests: 1 -> executes 1 model call + 1 tool call, then pauses cleanly!
  const paused = await runDurableLoop({
    host: ref.host,
    config,
    contract: contract1,
    trace: trace1,
    control: new AbortController(),
    persist: () => journal1.writeTrace(trace1),
    executionScope: scope1,
    journal: journal1,
    configHash: sha256('cfg-pr'),
    pluginVersions: { 'unitflow-core': '1.0.0' },
    workflowCompatibilityEpoch: 1,
    pauseAfterRequests: 1,
  })
  assert.equal(paused.paused, true)
  const pausedRecord = journal1.checkpoint('PAUSED', paused.continuationState)
  assert.equal(modelCalls.length, 1)
  assert.deepEqual(sideEffects, [{ id: 'call_fx_1', key: 'alpha' }])

  // Phase 2: Reopen journal fresh from blobs, load checkpoint, and resume!
  const journal2 = DirectJournal.open(ref.blobs, 'runs/pause_resume', { attemptId: assembly.task.attemptId })
  const head = journal2.latest()
  assert.equal(head.checksum, pausedRecord.checksum)
  assert.equal(head.phase, 'PAUSED')
  const continuation = await journal2.loadResumeCheckpoint(head)

  const scope2 = await ref.host.tools.createExecutionScope({ sessionId: 's_p2', allowedTools: ['write_record'] })
  const { contract: contract2 } = makeContractAndTrace({
    config,
    assembly,
    schemas: scope2.toolSchemas,
    definitions: [['write_record', { name: 'write_record' }]],
  })
  assert.equal(toolFingerprint(contract2), continuation.toolFingerprint)

  const finalReport = await runDurableLoop({
    host: ref.host,
    config,
    contract: contract2,
    trace: structuredClone(continuation.trace),
    control: new AbortController(),
    persist: () => journal2.writeTrace(continuation.trace),
    executionScope: scope2,
    journal: journal2,
    continuation,
    configHash: sha256('cfg-pr'),
    pluginVersions: { 'unitflow-core': '1.0.0' },
    workflowCompatibilityEpoch: 1,
  })

  assert.equal(finalReport, 'Completed after durable resume.')
  // Total model calls = 2 (no replay of step 1), side effects STILL exactly 1 (never replayed!)
  assert.equal(modelCalls.length, 2)
  assert.deepEqual(sideEffects, [{ id: 'call_fx_1', key: 'alpha' }])
})

test('Compaction: compactDirectHistory (extractive) AND compactNativeHistory (with custom metering & summarySendWithRetry)', async () => {
  const ref = createReferenceHost()
  const assembly = makeAssembly({ tools: ['read_file'] })
  const schemas = [{ name: 'read_file', description: 'Read file', parameters: { type: 'object', properties: {} } }]
  const definitions = [['read_file', { name: 'read_file' }]]

  // 1. Extractive compactDirectHistory
  const extractiveConfig = {
    provider: 'reference',
    model: 'reference-model',
    systemPrompt: 'System',
    maxOutputTokens: 256,
    direct: {
      durable: true,
      compaction: {
        triggerCharacters: 2000,
        retainRecentExchanges: 1,
        maxCompactions: 4,
        maxCheckpointCharacters: 12000,
      },
    },
  }
  const { contract: extContract } = makeContractAndTrace({ config: extractiveConfig, assembly, schemas, definitions })
  const extJournal = new DirectJournal(ref.blobs, 'runs/compact_ext', { attemptId: 'a_ext', sessionId: 's_ext' })
  extJournal.append('PREPARING')

  const bigOutput = 'PASS: observed large output ' + 'X'.repeat(5000)
  const history = [
    { role: 'system', content: extractiveConfig.systemPrompt },
    { role: 'user', content: taskPrompt(assembly) },
    { role: 'assistant', content: null, tool_calls: [{ id: 'c1', type: 'function', function: { name: 'read_file', arguments: '{"path":"a.txt"}' } }] },
    { role: 'tool', tool_call_id: 'c1', content: bigOutput },
    { role: 'assistant', content: null, tool_calls: [{ id: 'c2', type: 'function', function: { name: 'read_file', arguments: '{"path":"b.txt"}' } }] },
    { role: 'tool', tool_call_id: 'c2', content: 'Recent retained result' },
  ]

  const extRes = compactDirectHistory({
    history,
    contract: extContract,
    journal: extJournal,
    approved: extContract.checkpoints,
    count: 0,
  })
  assert.ok(extRes.afterCharacters < extRes.beforeCharacters)
  // [system, user, checkpoint, retained_assistant, retained_tool]
  assert.equal(extRes.history.length, 5)
  const cpData = JSON.parse(extRes.message.content)
  assert.equal(cpData.protocol, CHECKPOINT_PROTOCOL)
  assert.equal(cpData.historicalToolFacts.length, 1)
  assert.equal(cpData.historicalToolFacts[0].callId, 'c1')
  assert.ok(cpData.historicalToolFacts[0].observedStatusTerms.includes('PASS'))
  // Original content can be read verbatim from archive
  const archived = extJournal.readSource(cpData.historicalToolFacts[0].sourceRead.head)
  assert.ok(archived.text.startsWith('PASS: observed large output'))

  // 2. Native compactNativeHistory with custom metering + summarySendWithRetry
  const nativeConfig = {
    provider: 'reference',
    model: 'reference-model',
    systemPrompt: 'System',
    maxOutputTokens: 4096,
    direct: {
      durable: true,
      compaction: { strategy: 'dsh-native', contextWindow: 131072 },
    },
  }
  const { contract: natContract } = makeContractAndTrace({ config: nativeConfig, assembly, schemas, definitions })
  const natJournal = new DirectJournal(ref.blobs, 'runs/compact_nat', { attemptId: 'a_nat', sessionId: 's_nat' })
  natJournal.append('PREPARING')

  let summaryAttempts = 0
  let retryMetaSeen = null
  const retryingSend = summarySendWithRetry(async (_payload, retryMeta) => {
    summaryAttempts++
    if (summaryAttempts === 1) {
      // Thinking-only stop triggers automatic retry!
      return { finish: 'stop', text: '', reasoning: 'Still reasoning only...', responseId: 'sum_think_1', message: { role: 'assistant', content: null, reasoning_content: 'Still reasoning only...' } }
    }
    retryMetaSeen = retryMeta
    return { finish: 'stop', text: 'Concise summary: read a.txt (PASS).', responseId: 'sum_ok_2', message: { role: 'assistant', content: 'Concise summary: read a.txt (PASS).' } }
  })

  // Custom metering that scales message length so multi-exchange history crosses threshold cleanly
  const customMetering = {
    estimateMessage: msg => JSON.stringify(msg).length * 10,
    estimateTools: () => 100,
    estimateImage: () => 1024,
  }

  const natHistory = [
    { role: 'system', content: nativeConfig.systemPrompt },
    { role: 'user', content: taskPrompt(assembly) },
    { role: 'assistant', content: null, tool_calls: [{ id: 'n1', type: 'function', function: { name: 'read_file', arguments: '{"path":"a.txt"}' } }] },
    { role: 'tool', tool_call_id: 'n1', content: 'Detailed evidence log 1: ' + 'Y'.repeat(7000) },
    { role: 'assistant', content: null, tool_calls: [{ id: 'n2', type: 'function', function: { name: 'read_file', arguments: '{"path":"b.txt"}' } }] },
    { role: 'tool', tool_call_id: 'n2', content: 'Recent small result' },
  ]

  const natEvents = []
  const natRes = await compactNativeHistory({
    history: natHistory,
    contract: natContract,
    journal: natJournal,
    count: 0,
    summarize: retryingSend,
    onEvent: (type, data) => natEvents.push({ type, data }),
    metering: customMetering,
  })
  assert.equal(summaryAttempts, 2)
  assert.equal(retryMetaSeen?.summaryRetry?.reason, 'THINKING_ONLY')
  assert.equal(natRes.count, 1)
  assert.ok(natRes.actions.some(a => a.kind === 'llm-summary'))
  assert.ok(natEvents.some(e => e.type === 'compaction/summarized'))
  assert.ok(natEvents.some(e => e.type === 'compaction/task-reanchored'))
})

test('ToolErrorPolicy blocking (DIRECT_TOOL_ERROR_BLOCKED) persists toolErrorBlock on BLOCKED head', async () => {
  const ref = createReferenceHost({
    nativeTools: [
      {
        name: 'deploy_service',
        description: 'Deploy',
        parameters: { type: 'object', properties: { env: { type: 'string' } }, required: ['env'], additionalProperties: false },
      },
    ],
    defaultToolErrorRules: [
      {
        pluginId: 'host/safety',
        ruleId: 'auth-expired',
        toolId: 'deploy_service',
        errorCode: 'ERR_AUTH_EXPIRED',
        reason: 'Host credentials expired; human re-authentication required.',
      },
    ],
    toolExecutor: async () => ({
      isError: true,
      content: 'Auth expired',
      error: { code: 'ERR_AUTH_EXPIRED', message: 'Token expired' },
    }),
    llmComplete: async () => ({
      responseId: 'resp_err',
      finish: 'tool_calls',
      message: {
        role: 'assistant',
        content: null,
        tool_calls: [{ id: 'call_deploy', type: 'function', function: { name: 'deploy_service', arguments: '{"env":"prod"}' } }],
      },
    }),
  })

  const engine = new UnitFlowEngine({
    host: ref.host,
    config: {
      projectRoot: '/workspace',
      provider: 'reference',
      model: 'reference-model',
      transport: 'direct',
      allowedTools: ['deploy_service'],
      direct: { durable: true, runtime: { modules: ['state'] } },
    },
  })

  engine.submit({
    taskGraph: {
      title: 'Deploy Flow',
      nodes: [
        { key: 'root', kind: 'container', label: 'Root' },
        { key: 'deploy', kind: 'leaf', label: 'Deploy', parent: 'root' },
      ],
      edges: [],
    },
    contextGraph: {
      nodes: [],
      bindings: [{ task: 'deploy', instruction: 'Deploy to prod', contexts: [], inheritReports: [], tools: ['deploy_service'] }],
    },
  })

  await assert.rejects(
    () => engine.runNext({ expectedRevision: 1, choice: 0 }),
    err => err.code === 'DIRECT_TOOL_ERROR_BLOCKED' && err.details?.rules?.[0]?.ruleId === 'auth-expired',
  )

  // Verify BLOCKED head persists toolErrorBlock and status reports requiresHumanResume
  const st = engine.status()
  assert.equal(st.continuation.phase, 'BLOCKED')
  assert.equal(st.continuation.requiresHumanResume, true)
  assert.equal(st.continuation.toolErrorBlock.rules[0].ruleId, 'auth-expired')

  await engine.close()
})

test('Crash recovery (recoverDirectCheckpoint) after MODEL_PENDING crash and TOOL_PENDING crash without replaying side effects', async () => {
  const ref = createReferenceHost()
  const config = {
    provider: 'reference',
    model: 'reference-model',
    systemPrompt: 'Crash recovery test',
    maxOutputTokens: 256,
    maxRequestsPerTask: 6,
    direct: { durable: true, agentlessTools: [] },
  }
  const schemas = [
    { name: 'tool_a', description: 'A', parameters: { type: 'object', properties: {} } },
    { name: 'tool_b', description: 'B', parameters: { type: 'object', properties: {} } },
    { name: 'tool_c', description: 'C', parameters: { type: 'object', properties: {} } },
  ]
  const definitions = schemas.map(s => [s.name, { name: s.name }])
  const assembly = makeAssembly({ tools: ['tool_a', 'tool_b', 'tool_c'] })

  // --- Scenario A: Crash during MODEL_PENDING (lost response before assistant/response recorded) ---
  {
    const { contract, trace } = makeContractAndTrace({ config, assembly, schemas, definitions })
    const journal = new DirectJournal(ref.blobs, 'runs/crash_model', {
      taskId: assembly.task.id,
      attemptId: assembly.task.attemptId,
      contextVersion: assembly.contextVersion,
      owner: 'owner_m',
      graphRevision: 1,
      sessionId: trace.sessionId,
    })
    journal.append('PREPARING')
    const baseHistory = [
      { role: 'system', content: config.systemPrompt },
      { role: 'user', content: taskPrompt(assembly) },
    ]
    journal.checkpoint('READY', {
      configHash: sha256('cfg'),
      assembly,
      contractHash: contract.hash,
      toolFingerprint: toolFingerprint(contract),
      trace: structuredClone(trace),
      history: baseHistory,
      usedCallIds: [],
      nextStep: 0,
      compactions: 0,
      approvedCheckpoints: [],
      archives: [],
    })
    // Simulate uncommitted MODEL_PENDING request that died mid-flight
    const reqPayload = { model: config.model, messages: baseHistory, tools: schemas.map(s => ({ type: 'function', function: s })), max_tokens: 256 }
    const reqBody = JSON.stringify(reqPayload)
    trace.requests.push({
      ordinal: 1,
      taskOrdinal: 1,
      purpose: 'task',
      payload: reqPayload,
      bodySha256: sha256(reqBody),
      status: 'SENT',
      finish: null,
    })
    journal.writeTrace(trace)
    journal.append('MODEL_PENDING', { ordinal: 1, taskOrdinal: 1, bodySha256: sha256(reqBody) })

    const { state, recovery } = await recoverDirectCheckpoint({ journal, host: ref.host })
    assert.equal(recovery.kind, 'model')
    assert.equal(recovery.repeatedTools, false)
    assert.equal(state.nextStep, 0) // Retries step 0 cleanly
    assert.equal(state.history.length, 2)
    assert.ok(state.trace.events.some(e => e.type === 'task/interruption-recovered'))
  }

  // --- Scenario B: Crash during TOOL_PENDING (tool_a returned, tool_b started without receipt -> UNKNOWN, tool_c never started -> NOT_EXECUTED) ---
  {
    const { contract, trace } = makeContractAndTrace({ config, assembly, schemas, definitions })
    const journal = new DirectJournal(ref.blobs, 'runs/crash_tool', {
      taskId: assembly.task.id,
      attemptId: assembly.task.attemptId,
      contextVersion: assembly.contextVersion,
      owner: 'owner_t',
      graphRevision: 1,
      sessionId: trace.sessionId,
    })
    journal.append('PREPARING')
    const baseHistory = [
      { role: 'system', content: config.systemPrompt },
      { role: 'user', content: taskPrompt(assembly) },
    ]
    journal.checkpoint('READY', {
      configHash: sha256('cfg'),
      assembly,
      contractHash: contract.hash,
      toolFingerprint: toolFingerprint(contract),
      trace: structuredClone(trace),
      history: baseHistory,
      usedCallIds: [],
      nextStep: 0,
      compactions: 0,
      approvedCheckpoints: [],
      archives: [],
    })

    const assistantMsg = {
      role: 'assistant',
      content: null,
      tool_calls: [
        { id: 'c_a', type: 'function', function: { name: 'tool_a', arguments: '{}' } },
        { id: 'c_b', type: 'function', function: { name: 'tool_b', arguments: '{}' } },
        { id: 'c_c', type: 'function', function: { name: 'tool_c', arguments: '{}' } },
      ],
    }
    const reqPayload = { model: config.model, messages: baseHistory, tools: schemas.map(s => ({ type: 'function', function: s })), max_tokens: 256 }
    const reqBody = JSON.stringify(reqPayload)
    trace.requests.push({
      ordinal: 1,
      taskOrdinal: 1,
      purpose: 'task',
      payload: reqPayload,
      bodySha256: sha256(reqBody),
      responseId: 'resp_crash',
      responseMessageSha256: digest(assistantMsg),
      status: 'COMPLETE',
      finish: 'tool_calls',
    })
    trace.events.push(
      { seq: 0, time: 1, type: 'assistant/response', data: { finish: 'tool_calls', message: assistantMsg, text: '' } },
      { seq: 1, time: 2, type: 'tool/call', data: { callId: 'c_a', name: 'tool_a', arguments: {} } },
      { seq: 2, time: 3, type: 'tool/result', data: { callId: 'c_a', name: 'tool_a', isError: false, content: [{ type: 'text', text: 'A succeeded' }] } },
      { seq: 3, time: 4, type: 'tool/call', data: { callId: 'c_b', name: 'tool_b', arguments: {} } },
      // Crash happens here before tool_b's tool/result or tool_c's tool/call!
    )
    journal.writeTrace(trace)
    journal.append('MODEL_PENDING', { ordinal: 1 })
    journal.append('TOOL_PENDING', { callId: 'c_a', tool: 'tool_a' })
    journal.append('TOOL_PENDING', { callId: 'c_b', tool: 'tool_b' })

    const { state, recovery } = await recoverDirectCheckpoint({ journal, host: ref.host })
    assert.equal(recovery.kind, 'tools')
    assert.equal(recovery.repeatedTools, false)
    assert.deepEqual(recovery.calls, [
      { callId: 'c_a', outcome: 'RETURNED' },
      { callId: 'c_b', outcome: 'UNKNOWN' },
      { callId: 'c_c', outcome: 'NOT_EXECUTED' },
    ])
    assert.equal(state.nextStep, 1)
    assert.deepEqual(state.usedCallIds, ['c_a', 'c_b', 'c_c'])

    // Verify tool messages in recovered history preserve receipts and mark c_b UNKNOWN without replaying
    const toolMsgs = state.history.filter(m => m.role === 'tool')
    assert.equal(toolMsgs.length, 3)
    assert.ok(toolMsgs[0].content.includes('"outcome":"RETURNED"') && toolMsgs[0].content.includes('A succeeded'))
    assert.ok(toolMsgs[1].content.includes('"outcome":"UNKNOWN"'))
    assert.ok(toolMsgs[2].content.includes('"outcome":"NOT_EXECUTED"'))
  }
})

test('[P2 #5] DirectJournal sequential appends run in O(N) blob reads and reopen catches tampering (record-1 & snapshot)', () => {
  const ref = createReferenceHost()
  let readBytesCalls = 0
  let readTextCalls = 0
  const rawBlobs = ref.blobs
  const countedBlobs = new Proxy(rawBlobs, {
    get(target, prop) {
      if (prop === 'readBytes') {
        return key => {
          readBytesCalls++
          return target.readBytes(key)
        }
      }
      if (prop === 'readText') {
        return key => {
          readTextCalls++
          return target.readText(key)
        }
      }
      const val = target[prop]
      return typeof val === 'function' ? val.bind(target) : val
    },
  })

  const identity = {
    taskId: 'node_perf',
    attemptId: 'att_perf_64',
    contextVersion: sha256('ctx-perf'),
    owner: 'owner_perf',
    graphRevision: 1,
    sessionId: 'sess_perf',
  }
  const journal = new DirectJournal(countedBlobs, 'runs/perf64', identity)

  // Append 64 sequential records (mix of PREPARING, checkpoint READY, MODEL_PENDING, TOOL_PENDING)
  journal.append('PREPARING')
  const cpRecord = journal.checkpoint('READY', { nextStep: 1, history: [], trace: { requests: [] } })
  for (let i = 3; i <= 64; i++) {
    journal.append(i % 2 === 0 ? 'TOOL_PENDING' : 'MODEL_PENDING', { step: i })
  }

  const totalReads = readBytesCalls + readTextCalls
  assert.equal(journal.latest().sequence, 64)
  // Previously O(N^2) caused 2,079 reads for 64 appends; O(1) per append keeps total strictly < 160!
  assert.ok(readBytesCalls < 160, `Expected O(N) readBytes (< 160) for 64 appends, observed ${readBytesCalls}`)
  assert.ok(totalReads < 160, `Expected O(N) total blob reads (< 160) for 64 appends, observed ${totalReads}`)

  // Strict readBytes & readText spy counter across 16, 32, and 64 independent sequential appends
  // on BOTH MemoryBlobStore (write-time generation) AND a transactional SQLite-style BlobStore
  // (where tx(fn) increments generation() ONLY on outermost COMMIT, matching workflow-database.mjs)!
  const makeCommitTimeTxBlobs = base => {
    let txDepth = 0
    let commitGen = 0
    const dataVersion = 1
    const tx = fn => {
      txDepth++
      try {
        const res = fn()
        if (txDepth === 1) commitGen++
        return res
      } finally {
        txDepth--
      }
    }
    return new Proxy(base, {
      get(target, prop) {
        if (prop === 'generation') return () => `${dataVersion}:${commitGen}`
        if (prop === 'tx') return tx
        if (prop === 'writeBytes') return (k, b, o) => tx(() => target.writeBytes(k, b, o))
        if (prop === 'delete') return k => tx(() => target.delete(k))
        const val = target[prop]
        return typeof val === 'function' ? val.bind(target) : val
      },
    })
  }
  const spyReads = store => {
    const counts = { readBytes: 0, readText: 0 }
    const proxy = new Proxy(store, {
      get(target, prop) {
        if (prop === 'readBytes') {
          return key => {
            counts.readBytes++
            return target.readBytes(key)
          }
        }
        if (prop === 'readText') {
          return key => {
            counts.readText++
            return target.readText(key)
          }
        }
        const val = target[prop]
        return typeof val === 'function' ? val.bind(target) : val
      },
    })
    return { proxy, counts }
  }

  for (const mode of ['memory', 'transactional-commit-gen']) {
    const measured = {}
    for (const n of [16, 32, 64]) {
      const r = createReferenceHost()
      const base = mode === 'transactional-commit-gen' ? makeCommitTimeTxBlobs(r.blobs) : r.blobs
      const { proxy, counts } = spyReads(base)
      const j = new DirectJournal(proxy, `runs/${mode}_${n}`, identity)
      for (let i = 1; i <= n; i++) {
        j.append(i === 1 ? 'PREPARING' : (i % 2 === 0 ? 'MODEL_PENDING' : 'TOOL_PENDING'), { step: i })
      }
      measured[n] = { ...counts }
      assert.equal(j.latest().sequence, n)
      // 1 readBytes per append after first (head.json only); strictly linear O(N), NEVER N(N+1)/2 - 1!
      assert.equal(counts.readText, 0)
      assert.ok(counts.readBytes <= n, `Expected <= ${n} readBytes for ${n} ${mode} appends, observed ${counts.readBytes}`)
    }
    assert.ok(measured[64].readBytes < 160, `Expected < 160 readBytes for 64 ${mode} appends, observed ${measured[64].readBytes}`)
    // Verify linear scaling (ratio 64/16 <= 5, whereas O(N^2) gives 2079/135 = 15.4!)
    assert.ok(measured[64].readBytes / Math.max(1, measured[16].readBytes) <= 5)
  }

  // Transactional commit-time store: tampering record-1.json after 3 appends causes 4th append
  // on the SAME instance to throw DIRECT_JOURNAL_CHECKSUM BEFORE writing record-4.json,
  // AND tampering inside an OUTER tx ALSO throws DIRECT_JOURNAL_CHECKSUM before writing next record!
  {
    const txRef = createReferenceHost()
    const txBlobs = makeCommitTimeTxBlobs(txRef.blobs)
    const txJournal = new DirectJournal(txBlobs, 'runs/tx_tamper', identity)
    txJournal.append('PREPARING')
    txJournal.append('MODEL_PENDING', { step: 2 })
    txJournal.append('TOOL_PENDING', { step: 3 })
    const txRec1Key = 'runs/tx_tamper/continuation/record-1.json'
    const txOrig1 = JSON.parse(new TextDecoder().decode(txRef.blobs.readBytes(txRec1Key)))
    txBlobs.writeBytes(txRec1Key, new TextEncoder().encode(JSON.stringify({ ...txOrig1, data: { tamperedTx: true } }) + '\n'), { replace: true })
    assert.throws(
      () => txJournal.append('MODEL_PENDING', { step: 4 }),
      { code: 'DIRECT_JOURNAL_CHECKSUM' },
    )
    assert.equal(txRef.blobs.exists('runs/tx_tamper/continuation/record-4.json'), false)

    // Outer transaction wrapping sequential appends + mid-tx external tamper invalidates cache
    // because afterTxGen === beforeTxGen, catching tamper before writing record-4!
    const outerRef = createReferenceHost()
    const outerBlobs = makeCommitTimeTxBlobs(outerRef.blobs)
    const outerJournal = new DirectJournal(outerBlobs, 'runs/outer_tx', identity)
    outerBlobs.tx(() => {
      outerJournal.append('PREPARING')
      outerJournal.append('MODEL_PENDING', { step: 2 })
      outerJournal.append('TOOL_PENDING', { step: 3 })
      const k1 = 'runs/outer_tx/continuation/record-1.json'
      const o1 = JSON.parse(new TextDecoder().decode(outerRef.blobs.readBytes(k1)))
      outerBlobs.writeBytes(k1, new TextEncoder().encode(JSON.stringify({ ...o1, data: { outerTamper: true } }) + '\n'), { replace: true })
      assert.throws(
        () => outerJournal.append('MODEL_PENDING', { step: 4 }),
        { code: 'DIRECT_JOURNAL_CHECKSUM' },
      )
      assert.equal(outerRef.blobs.exists('runs/outer_tx/continuation/record-4.json'), false)
    })
  }

  // Reopen fresh -> verify full chain passes cleanly
  const reopenedClean = DirectJournal.open(rawBlobs, 'runs/perf64', { attemptId: 'att_perf_64' })
  assert.equal(reopenedClean.latest().sequence, 64)
  assert.equal(reopenedClean.latestCheckpoint().checksum, cpRecord.checksum)

  // Tamper #1: Corrupt checkpoint snapshot bytes -> reopen catches DIRECT_CHECKPOINT_HASH_MISMATCH
  const snapKey = rawBlobs.keyFromRef(cpRecord.data.snapshot.ref)
  const originalSnap = rawBlobs.readBytes(snapKey)
  rawBlobs.writeBytes(snapKey, Buffer.from(JSON.stringify({ tampered: true })), { replace: true })
  const reopenedSnapTamper = DirectJournal.open(rawBlobs, 'runs/perf64', { attemptId: 'att_perf_64' })
  assert.throws(
    () => reopenedSnapTamper.readCheckpoint(reopenedSnapTamper.latestCheckpoint()),
    { code: 'DIRECT_CHECKPOINT_HASH_MISMATCH' },
  )
  rawBlobs.writeBytes(snapKey, originalSnap, { replace: true })

  // Tamper #2: Re-seal record-1.json with a tampered payload and recomputed valid checksum ->
  // fresh DirectJournal.open() + inspectHead() runs full chain verification and catches DIRECT_JOURNAL_CHAIN!
  const rec1Key = 'runs/perf64/continuation/record-1.json'
  const origRec1Bytes = rawBlobs.readBytes(rec1Key)
  const origRec1 = JSON.parse(new TextDecoder().decode(origRec1Bytes))
  const { checksum: _oldCsum, ...rec1Body } = origRec1
  const resealedBody = { ...rec1Body, data: { tampered: true } }
  const resealedRec1 = { ...resealedBody, checksum: digest(resealedBody) }
  rawBlobs.writeBytes(rec1Key, new TextEncoder().encode(JSON.stringify(resealedRec1) + '\n'), { replace: true })
  const reopenedChainTamper = DirectJournal.open(rawBlobs, 'runs/perf64', { attemptId: 'att_perf_64' })
  assert.throws(
    () => reopenedChainTamper.inspectHead(),
    { code: 'DIRECT_JOURNAL_CHAIN' },
  )

  // Tamper #3: Corrupt record-1.json bytes without valid checksum -> caught immediately on reopen with DIRECT_JOURNAL_CHECKSUM
  rawBlobs.writeBytes(rec1Key, new TextEncoder().encode(JSON.stringify({ ...origRec1, data: { corrupted: true } }) + '\n'), { replace: true })
  assert.throws(
    () => DirectJournal.open(rawBlobs, 'runs/perf64', { attemptId: 'att_perf_64' }),
    { code: 'DIRECT_JOURNAL_CHECKSUM' },
  )

  // Codex counterexample: Same DirectJournal instance MUST detect external tampering of record-1.json
  // BEFORE writing record #4 (using BlobStore.generation() mutation counter)!
  const sameInstRef = createReferenceHost()
  const sameBlobs = sameInstRef.blobs
  const gen0 = sameBlobs.generation()
  assert.equal(typeof gen0, 'number')
  const sameId = {
    taskId: 'node_same_inst',
    attemptId: 'att_same_inst',
    contextVersion: sha256('ctx-same'),
    owner: 'owner_same',
    graphRevision: 1,
    sessionId: 'sess_same',
  }
  const sameJournal = new DirectJournal(sameBlobs, 'runs/same3', sameId)
  sameJournal.append('PREPARING')
  const sameCp = sameJournal.checkpoint('READY', { nextStep: 1, history: [], trace: { requests: [] } })
  sameJournal.append('MODEL_PENDING', { step: 3 })
  assert.equal(sameJournal.latest().sequence, 3)
  const genAfter3 = sameBlobs.generation()
  assert.ok(genAfter3 > gen0)

  const sameRec1Key = 'runs/same3/continuation/record-1.json'
  const sameRec4Key = 'runs/same3/continuation/record-4.json'
  const origSameRec1Bytes = sameBlobs.readBytes(sameRec1Key)
  const origSameRec1 = JSON.parse(new TextDecoder().decode(origSameRec1Bytes))

  // External tamper A: Corrupt record-1.json bytes on the SAME instance -> append #4 throws DIRECT_JOURNAL_CHECKSUM, record-4 NOT written!
  sameBlobs.writeBytes(sameRec1Key, new TextEncoder().encode(JSON.stringify({ ...origSameRec1, data: { evil: true } }) + '\n'), { replace: true })
  assert.ok(sameBlobs.generation() > genAfter3)
  assert.throws(
    () => sameJournal.append('TOOL_PENDING', { step: 4 }),
    { code: 'DIRECT_JOURNAL_CHECKSUM' },
  )
  assert.equal(sameBlobs.exists(sameRec4Key), false)

  // External tamper B: Re-seal record-1.json with a valid checksum -> append #4 on the SAME instance throws DIRECT_JOURNAL_CHAIN, record-4 NOT written!
  const { checksum: _sOld, ...sameRec1Body } = origSameRec1
  const resealedSameBody = { ...sameRec1Body, data: { evilResealed: true } }
  const resealedSameRec1 = { ...resealedSameBody, checksum: digest(resealedSameBody) }
  sameBlobs.writeBytes(sameRec1Key, new TextEncoder().encode(JSON.stringify(resealedSameRec1) + '\n'), { replace: true })
  assert.throws(
    () => sameJournal.append('TOOL_PENDING', { step: 4 }),
    { code: 'DIRECT_JOURNAL_CHAIN' },
  )
  assert.equal(sameBlobs.exists(sameRec4Key), false)

  // External tamper C: Restore record-1.json, tamper checkpoint snapshot -> readCheckpoint on SAME instance throws DIRECT_CHECKPOINT_HASH_MISMATCH
  sameBlobs.writeBytes(sameRec1Key, origSameRec1Bytes, { replace: true })
  const sameSnapKey = sameBlobs.keyFromRef(sameCp.data.snapshot.ref)
  sameBlobs.writeBytes(sameSnapKey, Buffer.from(JSON.stringify({ tampered: true })), { replace: true })
  assert.throws(
    () => sameJournal.readCheckpoint(sameJournal.latestCheckpoint()),
    { code: 'DIRECT_CHECKPOINT_HASH_MISMATCH' },
  )

  // Verify generation() also advances on delete()
  const genBeforeDelete = sameBlobs.generation()
  sameBlobs.delete(sameSnapKey)
  assert.equal(sameBlobs.generation(), genBeforeDelete + 1)

  // BlobStore WITHOUT generation() MUST never take the fast path and STILL catches same-instance tampering before record #4!
  const noGenRef = createReferenceHost()
  const noGenRaw = noGenRef.blobs
  const noGenBlobs = new Proxy(noGenRaw, {
    get(target, prop) {
      if (prop === 'generation') return undefined
      const val = target[prop]
      return typeof val === 'function' ? val.bind(target) : val
    },
  })
  const noGenJournal = new DirectJournal(noGenBlobs, 'runs/nogen3', sameId)
  noGenJournal.append('PREPARING')
  noGenJournal.append('MODEL_PENDING', { step: 2 })
  noGenJournal.append('TOOL_PENDING', { step: 3 })
  const noGenRec1Key = 'runs/nogen3/continuation/record-1.json'
  const noGenOrig1 = JSON.parse(new TextDecoder().decode(noGenRaw.readBytes(noGenRec1Key)))
  noGenRaw.writeBytes(noGenRec1Key, new TextEncoder().encode(JSON.stringify({ ...noGenOrig1, data: { tampered: true } }) + '\n'), { replace: true })
  assert.throws(
    () => noGenJournal.append('MODEL_PENDING', { step: 4 }),
    { code: 'DIRECT_JOURNAL_CHECKSUM' },
  )
  assert.equal(noGenRaw.exists('runs/nogen3/continuation/record-4.json'), false)
})
