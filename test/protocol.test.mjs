// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { fileURLToPath } from 'node:url'
import {
  HOST_PROTOCOL,
  hostProtocol,
  bindHost,
  negotiateCapabilities,
  MemoryBlobStore,
  MemoryLedgerStore,
  MemoryFlowJournalStore,
  UnitFlowCore,
  UnitFlowEngine,
  RoleDirectory,
  FlowRegistry,
  createReferenceHost,
  digest,
} from '../index.mjs'
import { defaultRoleTools, RoleToolRegistry } from '../engine/policies/role-policy.mjs'
import {
  createRolePolicies,
  hostExecutionConfig,
  resolveRolePolicy,
  getResolvedRolePolicy,
  bindResolvedRolePolicy,
} from '../engine/policies/role-configuration.mjs'
import { unitSnapshotCodec } from '../engine/unit-storage.mjs'
import { reconcileActive, collectOrphans } from '../engine/runtime/administration.mjs'
import { UserGuidanceCoordinator } from '../engine/runtime/user-guidance.mjs'
import { GUIDANCE_RECORD } from '../engine/runtime/guidance-state.mjs'
import { verifyRecoveryRequest, imageRecoveryByteLimit } from '../engine/execution/recovery.mjs'
import { directContextWindow } from '../engine/execution/compaction-policy.mjs'
import { inspectDelivery, zipInventory } from '../engine/evidence/delivery-evidence.mjs'
import { inspectExecutionReport } from '../engine/evidence/report-evidence.mjs'
import { runDurableLoop, DirectJournal, validateCoreConfig, durableConfigHash } from '../index.mjs'
import { RequestContract, taskPrompt } from '../engine/execution/request-policy.mjs'
import { crc32 } from 'node:zlib'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const CORE_ROOT = path.resolve(__dirname, '..')

function makeMinimalRawHost(overrides = {}) {
  const blobs = new MemoryBlobStore('mem://minimal')
  const ledger = new MemoryLedgerStore()
  const journal = new MemoryFlowJournalStore()
  return {
    id: 'minimal-test-host',
    protocol: { major: 1, minor: 0 },
    storage: {
      openLedger: () => ledger,
      openJournal: () => journal,
      blobs,
      evidence: {
        verify: () => ({ kind: 'artifact', ref: '', sha256: '0'.repeat(64) }),
        current: () => ({ status: 'UNCHANGED' }),
        same: (scope, a, b) => a === b,
        readText: () => '',
      },
    },
    llm: {
      resolveRoute: () => ({ provider: 'test', model: 'test-model', transportKind: 'direct' }),
      complete: async () => ({ finish: 'stop', text: 'ok' }),
    },
    tools: {
      catalog: () => ({ nativeTools: [], nativeRoleDefaults: {}, defaultToolErrorRules: [] }),
      createExecutionScope: async () => ({
        toolSchemas: [],
        executeTool: async () => ({ content: '' }),
        dispose: async () => {},
      }),
    },
    workspace: {
      resolvePublicPath: p => p,
      statFile: () => ({ path: 'a', size: 0, sha256: '0'.repeat(64) }),
      readTextPage: () => ({ path: 'a', text: '', offset: 0, next: null, totalLength: 0, sha256: '0'.repeat(64) }),
      listDirectory: () => ({ path: '.', entries: [] }),
      snapshotDirectory: async () => ({ path: '.', entries: [] }),
      inspectZip: async () => ({ entries: [] }),
    },
    session: {
      history: () => [],
      userMessages: () => [],
      appendRecord: () => {},
      listRecords: () => [],
      flush: async () => true,
      authority: () => ({}),
      authorityHash: () => digest({}),
      isController: () => true,
    },
    env: {
      installedRelease: () => ({ workflowCompatibilityEpoch: 1, pluginVersions: { 'unitflow-core': '1.0.0' } }),
    },
    ...overrides,
  }
}

test('HOST_PROTOCOL version constants are frozen v1.0', () => {
  assert.deepEqual(HOST_PROTOCOL, { major: 1, minor: 0 })
  assert.equal(hostProtocol, HOST_PROTOCOL)
  assert.ok(Object.isFrozen(HOST_PROTOCOL))
})

test('bindHost rejects missing host, invalid protocol major/minor, and missing id', () => {
  assert.throws(() => bindHost(null), { code: 'UNITFLOW_HOST_REQUIRED' })
  assert.throws(() => bindHost(undefined), { code: 'UNITFLOW_HOST_REQUIRED' })
  assert.throws(() => bindHost('not-an-object'), { code: 'UNITFLOW_HOST_REQUIRED' })

  for (const badProtocol of [
    undefined,
    null,
    {},
    { major: 0, minor: 0 },
    { major: 2, minor: 0 },
    { major: '1', minor: 0 },
    { major: 1, minor: -1 },
    { major: 1, minor: 1.5 },
    { major: 1, minor: NaN },
    { major: 1, minor: '0' },
  ]) {
    assert.throws(
      () => bindHost(makeMinimalRawHost({ protocol: badProtocol })),
      { code: 'UNITFLOW_HOST_PROTOCOL_MISMATCH' },
      `expected protocol ${JSON.stringify(badProtocol)} to fail`,
    )
  }

  for (const badId of [undefined, null, '', '   ', 123]) {
    assert.throws(
      () => bindHost(makeMinimalRawHost({ id: badId })),
      { code: 'UNITFLOW_HOST_ID_REQUIRED' },
      `expected id ${JSON.stringify(badId)} to fail`,
    )
  }
})

test('bindHost enforces every required Host Protocol v1 port and method', () => {
  const required = {
    storage: ['openLedger', 'openJournal'],
    'storage.blobs': ['exists', 'stat', 'list', 'readBytes', 'readText', 'writeBytes', 'usageBytes', 'refFor'],
    'storage.evidence': ['verify', 'current', 'same', 'readText'],
    llm: ['resolveRoute', 'complete'],
    tools: ['catalog', 'createExecutionScope'],
    workspace: ['resolvePublicPath', 'statFile', 'readTextPage', 'listDirectory', 'snapshotDirectory', 'inspectZip'],
    session: ['history', 'userMessages', 'appendRecord', 'listRecords', 'flush', 'authority', 'authorityHash', 'isController'],
    env: ['installedRelease'],
  }

  for (const [portPath, methods] of Object.entries(required)) {
    // Missing port object entirely
    {
      const host = makeMinimalRawHost()
      const parts = portPath.split('.')
      let cursor = host
      for (const p of parts.slice(0, -1)) cursor = cursor[p]
      cursor[parts.at(-1)] = null
      assert.throws(() => bindHost(host), { code: 'UNITFLOW_HOST_CAPABILITY_REQUIRED' }, `missing ${portPath}`)
    }
    // Missing each individual method
    for (const method of methods) {
      const host = makeMinimalRawHost()
      const parts = portPath.split('.')
      let cursor = host
      for (const p of parts) cursor = cursor[p]
      // For class instances like MemoryBlobStore, clone onto a plain object without the method
      if (Object.getPrototypeOf(cursor) !== Object.prototype) {
        const plain = {}
        for (const m of methods) {
          if (m !== method) plain[m] = cursor[m].bind(cursor)
        }
        let parent = host
        for (const p of parts.slice(0, -1)) parent = parent[p]
        parent[parts.at(-1)] = plain
      } else {
        delete cursor[method]
      }
      assert.throws(
        () => bindHost(host),
        err => err.code === 'UNITFLOW_HOST_CAPABILITY_REQUIRED' && err.message.includes(`${portPath}.${method}`),
        `missing ${portPath}.${method}`,
      )
    }
  }
})

test('bindHost accepts additive minor versions (1.x forward compatibility)', () => {
  const bound = bindHost(makeMinimalRawHost({ protocol: { major: 1, minor: 9 }, version: '2.3.4', platform: 'wasm' }))
  assert.deepEqual(bound.protocol, { major: 1, minor: 9 })
  assert.equal(bound.id, 'minimal-test-host')
  assert.equal(bound.version, '2.3.4')
  assert.equal(bound.platform, 'wasm')
  assert.ok(Object.isFrozen(bound))
  assert.ok(Object.isFrozen(bound.protocol))
})

test('negotiateCapabilities provides safe defaults and capability inference', () => {
  const emptyCaps = negotiateCapabilities({})
  assert.deepEqual(emptyCaps, {
    durableLease: false,
    backupAtBoundary: false,
    processIsolation: 'none',
    nativeCompaction: false,
    visualEvidence: false,
    nativePreplanner: false,
    childSessionRecovery: false,
    userQuestions: false,
    liveUnitLimit: false,
    streamingOutput: false,
  })
  assert.ok(Object.isFrozen(emptyCaps))

  // Invalid processIsolation defaults safely to 'none'
  assert.equal(negotiateCapabilities({ capabilities: { processIsolation: 'sandbox-invalid' } }).processIsolation, 'none')
  assert.equal(negotiateCapabilities({ capabilities: { processIsolation: 'partial' } }).processIsolation, 'partial')
  assert.equal(negotiateCapabilities({ capabilities: { processIsolation: 'full' } }).processIsolation, 'full')

  // Method-presence inference
  const inferred = negotiateCapabilities({
    storage: { acquireLease: async () => {}, backupAtBoundary: async () => {} },
    tools: { runPreplanner: async () => {} },
    session: { recoverChildSession: async () => {}, askUser: async () => {} },
    env: { readLiveUnitLimit: async () => 10 },
    ui: { streamOutput: { model: () => {} } },
  })
  assert.equal(inferred.durableLease, true)
  assert.equal(inferred.backupAtBoundary, true)
  assert.equal(inferred.nativePreplanner, true)
  assert.equal(inferred.childSessionRecovery, true)
  assert.equal(inferred.userQuestions, true)
  assert.equal(inferred.liveUnitLimit, true)
  assert.equal(inferred.streamingOutput, true)

  // Explicit false overrides method presence
  const overridden = negotiateCapabilities({
    capabilities: { durableLease: false, nativePreplanner: false },
    storage: { acquireLease: async () => {} },
    tools: { runPreplanner: async () => {} },
  })
  assert.equal(overridden.durableLease, false)
  assert.equal(overridden.nativePreplanner, false)

  // Explicit true WITHOUT the corresponding port method/surface MUST still negotiate to false
  const misconfigured = negotiateCapabilities({
    capabilities: {
      durableLease: true,
      backupAtBoundary: true,
      nativePreplanner: true,
      childSessionRecovery: true,
      userQuestions: true,
      liveUnitLimit: true,
      streamingOutput: true,
    },
    storage: {},
    tools: {},
    session: {},
    env: {},
    ui: {},
  })
  assert.equal(misconfigured.durableLease, false)
  assert.equal(misconfigured.backupAtBoundary, false)
  assert.equal(misconfigured.nativePreplanner, false)
  assert.equal(misconfigured.childSessionRecovery, false)
  assert.equal(misconfigured.userQuestions, false)
  assert.equal(misconfigured.liveUnitLimit, false)
  assert.equal(misconfigured.streamingOutput, false)
})

test('import(unitflow-core/protocol) and FlowRegistry have zero workflow-script/node:fs/node:module coupling and require loadScript for custom scripts', async () => {
  const protocolMod = await import('unitflow-core/protocol')
  assert.equal(protocolMod.HOST_PROTOCOL, HOST_PROTOCOL)
  assert.equal(typeof protocolMod.bindHost, 'function')
  assert.equal(typeof protocolMod.negotiateCapabilities, 'function')

  // Verify static & dynamic import graph of protocol.mjs and graph/workflow-sdk.mjs contains zero workflow-script/node:fs/node:module/acorn
  const protocolSrc = fs.readFileSync(path.join(CORE_ROOT, 'protocol.mjs'), 'utf8')
  const flowErrorSrc = fs.readFileSync(path.join(CORE_ROOT, 'graph/flow-error.mjs'), 'utf8')
  const workflowSdkSrc = fs.readFileSync(path.join(CORE_ROOT, 'graph/workflow-sdk.mjs'), 'utf8')

  assert.match(protocolSrc, /from '\.\/graph\/flow-error\.mjs'/)
  assert.doesNotMatch(protocolSrc, /workflow-sdk\.mjs|workflow-script\.mjs|node:fs|node:module|node:path|acorn/)
  assert.doesNotMatch(flowErrorSrc, /\bimport\b|node:fs|node:module|node:path|acorn/)
  assert.doesNotMatch(workflowSdkSrc, /workflow-script\.mjs/)

  // Built-in default hooks work with ZERO loadScript injected
  const defaultHooks = {
    version: 'v1',
    enterRoot: () => 'root',
    runUnit: () => 'unit',
    betweenUnits: () => 'between',
    onBlockage: () => 'block',
    onUserInput: () => 'input',
  }
  const noLoaderRegistry = new FlowRegistry({ defaults: defaultHooks })
  for (const hook of ['enterRoot', 'runUnit', 'betweenUnits', 'onBlockage', 'onUserInput']) {
    const sel = await noLoaderRegistry.select(hook, { workflowId: 'wf1', scopeId: 's1', event: { kind: 'unit' }, roles: [] })
    assert.equal(sel.binding.kind, 'bundle')
    assert.equal(sel.binding.hook, hook)
  }

  // Custom scripts WITHOUT an injected loadScript MUST fail explicitly with FLOW_SCRIPT_LOADER_REQUIRED
  const unbackedScriptRegistry = new FlowRegistry({
    defaults: defaultHooks,
    scripts: { runUnit: 'virtual://custom-unit.mjs' },
  })
  await assert.rejects(
    () => unbackedScriptRegistry.select('runUnit', { workflowId: 'wf1', scopeId: 's1', event: { kind: 'unit' }, roles: [] }),
    { code: 'FLOW_SCRIPT_LOADER_REQUIRED' },
  )

  // Verify FlowRegistry invokes injected loadScript with 4 positional args (file, expected, recovery, signal)
  const calls = []
  const ac = new AbortController()
  const registry = new FlowRegistry({
    defaults: { version: 'v1', runUnit: () => true },
    scripts: { runUnit: 'virtual://custom-unit.mjs' },
    loadScript: async (file, expected, recovery, signal) => {
      calls.push([file, expected, recovery, signal])
      return {
        module: { runUnit: () => true },
        binding: { hash: 'a'.repeat(64), dependencies: {} },
      }
    },
  })
  const selected = await registry.select('runUnit', { workflowId: 'wf1', scopeId: 's1', event: { kind: 'unit' }, roles: [] }, ac.signal)
  assert.equal(selected.binding.kind, 'script')
  assert.equal(calls.length, 1)
  assert.equal(calls[0].length, 4)
  assert.equal(calls[0][0], 'virtual://custom-unit.mjs')
  assert.equal(calls[0][1], undefined)
  assert.equal(calls[0][2], undefined)
  assert.equal(calls[0][3], ac.signal)
})

test('bindPort preserves live getter descriptors on llm.accounting, llm.reconciliation, ui, and class prototypes', () => {
  let liveAccounting = null
  let liveReconciliation = null
  let liveStream = null

  class LiveSessionPort {
    #flag = false
    get liveFlag() { return this.#flag }
    flip(val) { this.#flag = val }
    history() { return [] }
    userMessages() { return [] }
    appendRecord() {}
    listRecords() { return [] }
    async flush() { return true }
    authority() { return {} }
    authorityHash() { return digest({}) }
    isController() { return true }
  }

  const raw = makeMinimalRawHost()
  raw.llm = {
    resolveRoute: () => ({ provider: 'test', model: 'test-model', transportKind: 'direct' }),
    complete: async () => ({ finish: 'stop', text: 'ok' }),
    get accounting() { return liveAccounting },
    get reconciliation() { return liveReconciliation },
  }
  raw.ui = {
    get streamOutput() { return liveStream },
  }
  const sessionInst = new LiveSessionPort()
  raw.session = sessionInst

  const bound = bindHost(raw)
  assert.equal(bound.llm.accounting, null)
  assert.equal(bound.llm.reconciliation, null)
  assert.equal(bound.ui.streamOutput, null)
  assert.equal(bound.session.liveFlag, false)

  // Descriptor on bound port remains a live getter (not a frozen static snapshot)
  assert.equal(typeof Object.getOwnPropertyDescriptor(bound.llm, 'accounting')?.get, 'function')
  assert.equal(typeof Object.getOwnPropertyDescriptor(bound.llm, 'reconciliation')?.get, 'function')
  assert.equal(typeof Object.getOwnPropertyDescriptor(bound.ui, 'streamOutput')?.get, 'function')

  // Mutate backing values AFTER bindHost() and verify bound ports reflect live values
  const accObj = { beforeRequest() {}, afterResponse() {}, onFailure() {} }
  const recObj = { verify: async () => ({ verified: true }) }
  const streamObj = { model: () => {} }
  liveAccounting = accObj
  liveReconciliation = recObj
  liveStream = streamObj
  sessionInst.flip(true)

  assert.equal(bound.llm.accounting, accObj)
  assert.equal(bound.llm.reconciliation, recObj)
  assert.equal(bound.ui.streamOutput, streamObj)
  assert.equal(bound.session.liveFlag, true)
})

test('bindHost preserves class-instance prototype methods and private fields', async () => {
  class CustomBlobStore extends MemoryBlobStore {
    #tag = 'custom-tag'
    customTag() {
      return this.#tag
    }
  }
  class CustomEvidencePort {
    #prefix = 'verified:'
    verify(_scope, ref) { return { kind: 'artifact', ref: this.#prefix + ref.ref, sha256: ref.sha256 } }
    current() { return { status: 'UNCHANGED' } }
    same(_scope, a, b) { return a === b }
    readText(_scope, ref) { return this.#prefix + ref }
  }

  const raw = makeMinimalRawHost()
  raw.storage.blobs = new CustomBlobStore('mem://proto')
  raw.storage.evidence = new CustomEvidencePort()
  const bound = bindHost(raw)

  // Destructured methods retain `this` binding and access private fields
  const { writeBytes, readText, writeJson, readJson, customTag, keyFromRef } = bound.storage.blobs
  assert.equal(customTag(), 'custom-tag')
  const receipt = writeBytes('hello/world.txt', new TextEncoder().encode('hi'))
  assert.equal(readText('hello/world.txt'), 'hi')
  assert.equal(keyFromRef(receipt.ref), 'hello/world.txt')

  writeJson('data/obj.json', { ok: true, count: 42 })
  assert.deepEqual(readJson('data/obj.json'), { ok: true, count: 42 })

  const { verify, readText: readEv } = bound.storage.evidence
  assert.equal(verify('ledger', { kind: 'artifact', ref: 'x', sha256: 'a'.repeat(64) }).ref, 'verified:x')
  assert.equal(readEv('ledger', 'abc'), 'verified:abc')

  // Also test createReferenceHost()'s bound MemoryBlobStore & MemoryLedgerStore
  const ref = createReferenceHost()
  const { exists, writeBytes: refWrite } = ref.host.storage.blobs
  assert.equal(exists('missing.txt'), false)
  refWrite('present.txt', 'hello')
  assert.equal(exists('present.txt'), true)
})

test('bindHost attaches safe optional defaults for ui, llm.metering, env.clock, and env.logger', async () => {
  const bound = bindHost(makeMinimalRawHost())

  // ui defaults
  assert.equal(bound.ui.notify({ type: 'test' }), undefined)
  assert.equal(await bound.ui.publishText('s1', 'text', {}), undefined)
  assert.equal(bound.ui.recordActivity({ stage: 'EXECUTING' }), undefined)
  assert.equal(bound.ui.streamOutput, null)
  assert.equal(bound.ui.performance, null)

  // llm.metering defaults
  assert.equal(bound.llm.metering.measureInput, null)
  assert.equal(bound.llm.metering.fingerprint(), null)
  assert.equal(bound.llm.metering.estimateImage(), 1024)
  assert.equal(bound.llm.metering.estimateMessage(null), 0)
  const msgEst = bound.llm.metering.estimateMessage({
    role: 'assistant',
    content: [
      { type: 'text', text: 'hello world' },
      { type: 'thinking', thinking: 'let me think' },
      { type: 'image', data: 'abc' },
    ],
    reasoning_content: 'more reasoning',
    tool_calls: [{ id: 'c1', function: { name: 't', arguments: '{}' } }],
  })
  assert.ok(Number.isInteger(msgEst) && msgEst > 1000)
  assert.equal(bound.llm.metering.estimateTools([]), 0)
  assert.ok(bound.llm.metering.estimateTools([{ name: 'tool_a', description: 'desc' }]) > 0)

  // env.clock & env.logger defaults
  assert.ok(typeof bound.env.clock.now() === 'number' && bound.env.clock.now() > 0)
  await bound.env.clock.sleep(1)
  const ac = new AbortController()
  const pendingSleep = bound.env.clock.sleep(5000, ac.signal)
  ac.abort(new Error('ABORTED_SLEEP'))
  await assert.rejects(pendingSleep, /ABORTED_SLEEP/)

  assert.equal(bound.env.logger.info('info'), undefined)
  assert.equal(bound.env.logger.warn('warn'), undefined)
  assert.equal(bound.env.logger.error('error'), undefined)
})

test('Static Purity Audit: UnitFlowCore contains zero DSH, SQLite, OS syscall, or leaked tool references', () => {
  const mjsFiles = []
  function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (['node_modules', '.git', 'scripts', 'test'].includes(entry.name)) continue
      const full = path.join(dir, entry.name)
      if (entry.isDirectory()) walk(full)
      else if (entry.name.endsWith('.mjs')) mjsFiles.push(full)
    }
  }
  walk(CORE_ROOT)
  assert.ok(mjsFiles.length >= 50, `Expected at least 50 .mjs files in UnitFlowCore, found ${mjsFiles.length}`)

  const violations = []
  for (const fullPath of mjsFiles) {
    const rel = path.relative(CORE_ROOT, fullPath).replaceAll('\\', '/')
    const text = fs.readFileSync(fullPath, 'utf8')
    const noComments = text
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .replace(/\/\/.*$/gm, '')

    if (/@deepseek-ai\//.test(text)) violations.push(`DSH import in ${rel}`)
    if (/\bnode:sqlite\b/.test(text)) violations.push(`node:sqlite import in ${rel}`)
    if (/\b(?:CREATE TABLE|SELECT\b[\s\S]{0,80}\bFROM flow_|INSERT INTO flow_|UPDATE flow_|BEGIN IMMEDIATE)\b/.test(noComments)) {
      violations.push(`raw SQL in ${rel}`)
    }
    if (/\bnode:fs\b/.test(text) && rel !== 'graph/workflow-script.mjs') {
      violations.push(`node:fs import outside graph/workflow-script.mjs in ${rel}`)
    }
    if (/\bnode:path\b/.test(text) && rel !== 'graph/workflow-script.mjs') {
      violations.push(`node:path import outside graph/workflow-script.mjs in ${rel}`)
    }
    if (/\bnode:module\b/.test(text) && rel !== 'graph/workflow-script.mjs') {
      violations.push(`node:module import outside graph/workflow-script.mjs in ${rel}`)
    }
    if (/workflow-script\.mjs/.test(noComments) && rel !== 'graph/workflow-script.mjs') {
      violations.push(`Core kernel imports optional Node helper graph/workflow-script.mjs in ${rel}`)
    }
    if (/z\.enum\([^)]*['"]sqlite['"]/.test(noComments) || /storageFormat[^\n]*['"]sqlite['"]/.test(noComments)) {
      violations.push(`sqlite storage enum leaked into Core in ${rel}`)
    }
    if (/\bapi\s*===?\s*['"]deepseek['"]/.test(noComments)) {
      violations.push(`provider-specific api === 'deepseek' inference in ${rel}`)
    }
    if (/\b(?:flock|bwrap|O_NOFOLLOW|O_DIRECTORY)\b/.test(noComments)) {
      violations.push(`OS syscall in ${rel}`)
    }
    if (/\bhost\.controls\b|\bhost\.roles\b/.test(noComments)) {
      violations.push(`executable host.controls/host.roles reference in ${rel}`)
    }
    if (/host\.id\s*===?\s*['"]dsh['"]/.test(noComments)) {
      violations.push(`host.id === 'dsh' branch in ${rel}`)
    }
  }

  for (const policyRel of ['engine/policies/roles.json', 'engine/policies/workflow-tool-defaults.json']) {
    const text = fs.readFileSync(path.join(CORE_ROOT, policyRel), 'utf8')
    const leaked = text.match(/\b(?:bash|pwsh|office_\w+|document_\w+|read_image|cordis_inspect\w*|timeline_\w+|ralph|subagent|transaction_graph_\w+)\b/g)
    if (leaked) violations.push(`DSH/retired tool IDs in ${policyRel}: ${[...new Set(leaked)].join(', ')}`)
  }

  assert.deepEqual(violations, [], `Purity audit failed:\n${violations.join('\n')}`)
})

test('Flow Manifest Integrity: manifest.json matches actual digests of default.mjs and enter-root.mjs', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(CORE_ROOT, 'engine/flows/manifest.json'), 'utf8'))
  const defaultSrc = fs.readFileSync(path.join(CORE_ROOT, 'engine/flows/default.mjs'), 'utf8')
  const enterRootSrc = fs.readFileSync(path.join(CORE_ROOT, 'engine/flows/enter-root.mjs'), 'utf8')

  const defaultDigest = digest(defaultSrc)
  const enterRootDigest = digest(enterRootSrc)

  assert.equal(manifest.default, defaultDigest)
  assert.ok(manifest.default.startsWith('7664ee1d'), `unexpected default digest: ${manifest.default}`)
  assert.equal(manifest.enterRoot, enterRootDigest)
  assert.ok(manifest.enterRoot.startsWith('11a1ce7a'), `unexpected enterRoot digest: ${manifest.enterRoot}`)
})

test('RoleDirectory and defaultRoleTools apply { add, remove } nativeRoleDefaults without duplicates', () => {
  const nativeRoleDefaults = {
    catalog: [
      { family: 'vision', tools: ['vision_read'], roles: ['controller', 'unit_router', 'executor'] },
      { family: 'forbidden_orchestration', tools: ['spawn_agent', 'workflow_nested'], roles: [] },
    ],
    roles: {
      controller: {
        add: ['vision_read', 'host_probe', 'dynamic_context_status'], // dynamic_context_status already in base -> must not duplicate
        remove: ['dynamic_context_maintenance'],
      },
      executor: {
        add: ['spawn_agent', 'custom_blocked_tool', 'dynamic_context_workflow'], // blacklist role -> add adds to blacklist
        remove: ['dynamic_context_submit'], // remove removes from blacklist
      },
      unit_router: {
        add: ['vision_read'],
        remove: ['dynamic_context_search_evidence'],
      },
    },
  }

  // 1. RoleDirectory accepts nested { catalog, roles } shape
  const dir = new RoleDirectory({}, undefined, { nativeRoleDefaults })
  const ctrlRole = dir.resolve('controller')
  assert.ok(ctrlRole.tools.ids.includes('vision_read'))
  assert.ok(ctrlRole.tools.ids.includes('host_probe'))
  assert.ok(!ctrlRole.tools.ids.includes('dynamic_context_maintenance'))
  assert.equal(new Set(ctrlRole.tools.ids).size, ctrlRole.tools.ids.length)

  const execRole = dir.resolve('executor')
  assert.equal(execRole.tools.mode, 'blacklist')
  assert.ok(execRole.tools.ids.includes('spawn_agent'))
  assert.ok(execRole.tools.ids.includes('custom_blocked_tool'))
  assert.ok(!execRole.tools.ids.includes('dynamic_context_submit'))
  assert.equal(new Set(execRole.tools.ids).size, execRole.tools.ids.length)

  // 2. defaultRoleTools applies { add, remove } even when declared came from plain bundledRoles (no RoleDirectory patch)
  const plainDir = new RoleDirectory()
  const ctrlTools = defaultRoleTools('controller', 'whitelist', [], plainDir.resolve('controller').tools, nativeRoleDefaults)
  assert.equal(ctrlTools.allows('vision_read'), true)
  assert.equal(ctrlTools.allows('host_probe'), true)
  assert.equal(ctrlTools.allows('dynamic_context_maintenance'), false)
  assert.equal(new Set(ctrlTools.whitelist).size, ctrlTools.whitelist.length)

  const execTools = defaultRoleTools('executor', 'blacklist', [], plainDir.resolve('executor').tools, nativeRoleDefaults)
  assert.equal(execTools.allows('spawn_agent'), false)
  assert.equal(execTools.allows('custom_blocked_tool'), false)
  assert.equal(execTools.allows('dynamic_context_submit'), true)
  assert.equal(new Set(execTools.blacklist).size, execTools.blacklist.length)

  const routerTools = defaultRoleTools('unit_router', 'whitelist', [], plainDir.resolve('unit_router').tools, nativeRoleDefaults)
  assert.equal(routerTools.allows('vision_read'), true)
  assert.equal(routerTools.allows('dynamic_context_search_evidence'), false)

  // 3. Flat { [role]: { add, remove } } shape and createRolePolicies integration
  const flatDefaults = {
    unit_router: { add: ['flat_tool_a'], remove: ['dynamic_context_read_evidence'] },
  }
  const policies = createRolePolicies({ projectRoot: '/workspace', nativeRoleDefaults: flatDefaults })
  const sel = policies.tools.select('unit_router', ['flat_tool_a', 'dynamic_context_read_evidence', 'dynamic_context_generate_report'])
  assert.ok(sel.allowed.includes('flat_tool_a'))
  assert.ok(sel.allowed.includes('dynamic_context_generate_report'))
  assert.ok(!sel.allowed.includes('dynamic_context_read_evidence'))

  // Direct RoleToolRegistry with plain bundledRoles + nativeRoleDefaults
  const reg = new RoleToolRegistry({}, plainDir, { nativeRoleDefaults: flatDefaults })
  assert.ok(reg.defaults('unit_router').whitelist.includes('flat_tool_a'))
  assert.ok(reg.defaults('unit_router').blacklist.includes('dynamic_context_read_evidence'))
})

test('MemoryFlowJournalStore supports dotted-path field lookups and safe non-numeric listStepsOrdered', () => {
  const store = new MemoryFlowJournalStore()
  const profile = { executor: { id: 'executor' } }
  const profileHash = digest(profile)

  store.bindInvocation({
    id: 'inv_a',
    hook: 'runUnit',
    scope: 'unit_1',
    profile: profileHash,
    status: 'done',
    nested: { worker: { attempt: 'att_1', seq: 0 } },
  }, profile)
  store.bindInvocation({
    id: 'inv_b',
    hook: 'runUnit',
    scope: 'unit_1',
    profile: profileHash,
    status: 'done',
    nested: { worker: { attempt: 'att_2', seq: 1 } },
  }, profile)
  store.bindInvocation({
    id: 'inv_c',
    hook: 'runUnit',
    scope: 'unit_1',
    profile: profileHash,
    status: 'done',
    nested: { worker: null },
  }, profile)

  assert.equal(store.findInvocationByField('runUnit', 'unit_1', 'nested.worker.attempt', 'att_1')?.id, 'inv_a')
  assert.equal(store.findInvocationByField('runUnit', 'unit_1', 'nested.worker.attempt', 'att_2')?.id, 'inv_b')
  assert.equal(store.findInvocationByField('runUnit', 'unit_1', 'nested.worker.seq', 0)?.id, 'inv_a')
  assert.equal(store.findInvocationByField('runUnit', 'unit_1', 'nested.missing.path', 'x'), undefined)
  assert.equal(store.findLatestInvocationWithField('runUnit', 'unit_1', 'nested.worker.attempt')?.id, 'inv_b')
  assert.equal(store.findLatestInvocationWithField('runUnit', 'unit_1', 'nested.missing.path'), undefined)

  // Mixed numeric and non-numeric step keys sort deterministically without NaN corruption
  for (const key of ['10', 'step_beta', '2', 'step_alpha', '0']) {
    store.startStep('inv_a', key, digest(['h', key]))
  }
  const ordered = store.listStepsOrdered('inv_a').map(row => row.k)
  assert.deepEqual(ordered, ['0', '2', '10', 'step_alpha', 'step_beta'])

  // Pure non-numeric step keys sort lexicographically
  for (const key of ['zeta', 'alpha', 'mu']) {
    store.startStep('inv_b', key, digest(['h', key]))
  }
  assert.deepEqual(store.listStepsOrdered('inv_b').map(row => row.k), ['alpha', 'mu', 'zeta'])
})

test('WorkflowRuntime.submit isolates post-commit host.ui.notify errors via microtask', async () => {
  let notifyCalls = 0
  const ref = createReferenceHost({ storageIdentity: 'memory://microtask-notify' })
  const raw = {
    ...ref.host,
    ui: {
      ...ref.host.ui,
      notify() {
        notifyCalls++
        throw new Error('UI_NOTIFY_BOOM')
      },
    },
  }
  const engine = new UnitFlowEngine({
    host: bindHost(raw),
    config: {
      projectRoot: '/workspace',
      provider: 'reference',
      model: 'reference-model',
      transport: 'direct',
      direct: { durable: true, runtime: { modules: ['state'] } },
      supervision: true,
      supervisionContext: 'reports',
      revision: { policy: { objective: 'Test', requirements: [{ id: 'r1', text: 'Verify' }] } },
    },
    unitWorkflowVersion: 2,
  })
  const proposal = {
    planningReport: { understanding: 'U', assumptions: [], design: 'D', acceptanceStrategy: 'A' },
    taskGraph: {
      title: 'Notify Test',
      ruleVersion: 1,
      hierarchy: { version: 2, maxGroupDepth: 2 },
      nodes: [{ key: 'root', kind: 'leaf', label: 'Root' }],
      edges: [],
    },
    contextGraph: {
      nodes: [{ key: 'f1', content: 'Fact 1', parents: [] }],
      bindings: [{
        task: 'root',
        instruction: 'Work',
        baseline: { conditions: ['c'], objective: 'o', executionCriteria: ['e'], acceptanceCriteria: ['a'], facts: ['f1'] },
        contexts: ['f1'],
        inheritReports: [],
        tools: [],
        completion: { kind: 'report' },
      }],
    },
  }
  const initial = engine.graph.submit(proposal, { verdict: 'APPROVE', proposalHash: digest(proposal), runId: 'r_notify', reason: 'ok' })
  const rootId = initial.graph.state.plan.nodes[0].id
  const token = engine.workflow.claim(rootId, 'owner-1', { previousGeneration: 0 })

  // submit('propose') triggers notification — must NOT throw synchronously despite throwing notify!
  const result = engine.workflow.submit(token, {
    eventId: 'ev_notify_1',
    version: engine.graph.read().checksum,
    action: 'propose',
    args: { unitId: rootId, pass: true, summary: 'Done' },
  })
  assert.equal(result.outcome, 'PASS')
  assert.equal(notifyCalls, 0) // Deferred to microtask
  await Promise.resolve()
  assert.equal(notifyCalls, 1) // Invoked in microtask and swallowed cleanly
  assert.equal(engine.graph.read().supervision.phase, 'CHECK_RESULT')
  await engine.close()
})

test('UnitFlowCore passes unitSnapshotCodec to openLedger and acquireLease("workflow") enforces mutual exclusion across engine, administration, and guidance', async () => {
  const leaseKeys = []
  let openLedgerOpts = null
  const ref = createReferenceHost({ storageIdentity: 'memory://lease-mutex' })
  const origAcquire = ref.host.storage.acquireLease
  const origOpenLedger = ref.host.storage.openLedger
  const host = bindHost({
    ...ref.host,
    storage: {
      ...ref.host.storage,
      openLedger(opts) {
        openLedgerOpts = opts
        return origOpenLedger(opts)
      },
      async acquireLease(scopeKey, opts) {
        leaseKeys.push(scopeKey)
        return origAcquire(scopeKey, opts)
      },
    },
    llm: {
      ...ref.host.llm,
      reconciliation: { verify: async () => ({ verified: true }) },
    },
  })

  // Verify UnitFlowCore forwards unitSnapshotCodec to openLedger
  const core = new UnitFlowCore({ projectRoot: '/workspace', host })
  assert.equal(openLedgerOpts?.codec, unitSnapshotCodec)
  assert.ok(core)

  const engine = new UnitFlowEngine({
    host,
    config: {
      projectRoot: '/workspace',
      provider: 'reference',
      model: 'reference-model',
      transport: 'direct',
      direct: { durable: true },
      supervision: true,
      supervisionContext: 'reports',
      revision: { policy: { objective: 'Lease test', requirements: [{ id: 'r1', text: 'Verify' }] } },
    },
    unitWorkflowVersion: 2,
  })
  engine.controller = 'session_ctrl'

  // Hold canonical 'workflow' lease (as engine/supervision/guidance/administration all acquire)
  const held = await host.storage.acquireLease('workflow')
  try {
    // 1. engine.restoreGraphs must contend on the SAME 'workflow' lease key
    await assert.rejects(
      () => engine.restoreGraphs({ sourceAgent: 'session_ctrl' }),
      { code: 'DIRECT_EXECUTION_LEASE_HELD' },
    )
    // 2. administration.reconcileActive must contend on the SAME 'workflow' lease key
    await assert.rejects(
      () => reconcileActive(engine, { expectedRevision: 1, expectedAttemptId: 'att_1', note: 'check lease' }),
      { code: 'DIRECT_EXECUTION_LEASE_HELD' },
    )
    // 3. UserGuidanceCoordinator.handle must contend on the SAME 'workflow' lease key
    const coordinator = new UserGuidanceCoordinator({ host })
    const userMsg = { id: 'm1', role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'ping' }] }
    host.session.appendRecord('session_ctrl', GUIDANCE_RECORD, {
      version: 1,
      id: 'guid_lease_1',
      workflowId: engine.workflowId,
      sessionId: 'session_ctrl',
      phase: 'RECEIVED',
      message: userMsg,
      messageHash: digest(userMsg),
      jobs: [],
    })
    await assert.rejects(
      () => coordinator.handle('session_ctrl', engine),
      { code: 'DIRECT_EXECUTION_LEASE_HELD' },
    )
  } finally {
    await held.release()
  }

  // Every single lease acquisition across engine, administration, and guidance used canonical 'workflow'
  assert.ok(leaseKeys.length >= 4)
  assert.ok(leaseKeys.every(key => key === 'workflow'), `Expected all lease keys to be 'workflow', got ${JSON.stringify(leaseKeys)}`)
  await engine.close()
})

test('verifyRecoveryRequest forwards exact normalizedHistory.protocol and imageRecoveryByteLimit honors HTTP 413', () => {
  const history = [
    { role: 'system', content: 'sys' },
    { role: 'user', content: 'hello' },
  ]
  const schemas = []
  const payload = { model: 'm1', messages: history, tools: [], max_tokens: 1024 }
  const rawSha = createHash('sha256').update(JSON.stringify(payload)).digest('hex')
  const state = {
    history,
    trace: { contract: { schemas }, imageFailures: [] },
  }

  // 1. When normalizedHistory.protocol is undefined, serializeRequest MUST receive { protocol: undefined } (NOT 'messages')
  const seenProtocols = []
  const taskNoProto = {
    payload,
    bodySha256: rawSha,
    normalizedHistory: {
      length: history.length,
      sha256: digest(history),
      toolsSha256: digest([]),
    },
  }
  verifyRecoveryRequest(taskNoProto, state, null, [], {
    serializeRequest: (p, opts) => {
      seenProtocols.push(opts.protocol)
      return p
    },
  })
  assert.deepEqual(seenProtocols, [undefined])

  // 2. When normalizedHistory.protocol is set and serializeRequest is omitted, bodySha256 mismatch STILL fails
  const taskCustomProto = {
    payload,
    bodySha256: '0'.repeat(64),
    normalizedHistory: {
      protocol: 'messages',
      length: history.length,
      sha256: digest(history),
      toolsSha256: digest([]),
    },
  }
  assert.throws(
    () => verifyRecoveryRequest(taskCustomProto, state, null, []),
    { code: 'DIRECT_REQUEST_PAYLOAD_MISMATCH' },
  )

  // Valid bodySha256 with custom protocol and no serializer succeeds after checking bodySha256 + normalizedHistory
  verifyRecoveryRequest({ ...taskCustomProto, bodySha256: rawSha }, state, null, [])

  // 3. imageRecoveryByteLimit handles HTTP 413 both with directReceipt and standalone httpStatus=413
  const continuation = {
    nextStep: 0,
    history: [{ role: 'user', content: 'img', images: [{ attachmentId: 'sha256:' + 'a'.repeat(64), mediaType: 'image/png', bytes: 100, width: 10, height: 10 }] }],
  }
  const limit = imageRecoveryByteLimit(
    continuation,
    [{ purpose: 'task', taskOrdinal: 1, httpStatus: 413, inputBytes: 10000 }],
    { compaction: { strategy: 'dsh-native' }, maxRequestBytes: 20000 },
  )
  assert.equal(limit, 8000)
})

test('runDurableLoop sets request.httpStatus from error.status and triggers 413 image recovery consistently', async () => {
  let attempt = 0
  const ref = createReferenceHost({
    llmComplete: async (_payload, { purpose }) => {
      if (purpose === 'compaction') {
        return {
          finish: 'stop',
          text: '<compacted-summary>short summary</compacted-summary>',
          httpStatus: 200,
          usage: { prompt_tokens: 20, completion_tokens: 10, total_tokens: 30 },
        }
      }
      attempt++
      if (attempt === 1) {
        // Error with .status = 413 (no .httpStatus and no .directReceipt)
        throw Object.assign(new Error('Payload Too Large'), { status: 413, code: 'HTTP_413' })
      }
      return {
        finish: 'stop',
        text: 'Recovered final report after 413',
        status: 200,
        usage: { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 },
      }
    },
  })
  const config = {
    provider: 'reference',
    model: 'ref-model',
    maxOutputTokens: 1024,
    systemPrompt: 'sys',
    direct: { compaction: { strategy: 'dsh-native', contextWindow: 131072 } },
  }
  const assembly = {
    protocol: 'dynamic-context-prototype-v1',
    contextVersion: 'a'.repeat(64),
    task: { id: 't1', key: 'leaf', label: 'Leaf', attemptId: 'att_413', instruction: 'Inspect image', contexts: [] },
    contexts: [],
    inheritedReports: [],
    tools: [],
  }
  const seed = { role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: taskPrompt(assembly) }] }
  const contract = new RequestContract({ config, assembly, seed, schemas: [], definitions: new Map() })
  const imgRef = { attachmentId: 'sha256:' + 'b'.repeat(64), mediaType: 'image/png', bytes: 2048, width: 64, height: 64 }
  const continuation = {
    history: [
      { role: 'system', content: 'sys' },
      { role: 'user', content: taskPrompt(assembly) },
      { role: 'assistant', content: null, tool_calls: [{ id: 'c1', type: 'function', function: { name: 'vision', arguments: '{}' } }] },
      { role: 'tool', tool_call_id: 'c1', content: 'x'.repeat(12000), images: [imgRef] },
      { role: 'assistant', content: null, tool_calls: [{ id: 'c2', type: 'function', function: { name: 'vision', arguments: '{}' } }] },
      { role: 'tool', tool_call_id: 'c2', content: 'y'.repeat(12000), images: [imgRef] },
    ],
    usedCallIds: ['c1', 'c2'],
    nextStep: 2,
    compactions: 0,
    approvedCheckpoints: [],
  }
  const trace = { sessionId: 's_413', events: [], requests: [], imageFailures: [], contract: { hash: contract.hash, schemas: [] } }
  const journal = new DirectJournal(ref.blobs, 'runs/att_413', {
    taskId: 't1',
    attemptId: 'att_413',
    contextVersion: 'a'.repeat(64),
    owner: 'owner_1',
    graphRevision: 1,
    sessionId: 's_413',
  })
  const report = await runDurableLoop({
    host: ref.host,
    config,
    contract,
    trace,
    journal,
    control: new AbortController(),
    continuation,
  })
  assert.equal(report, 'Recovered final report after 413')
  const taskReqs = trace.requests.filter(r => r.purpose === 'task')
  assert.equal(taskReqs[0].httpStatus, 413)
  assert.equal(taskReqs[0].status, 'REJECTED_IMAGE_PAYLOAD')
  assert.equal(taskReqs[1].httpStatus, 200)
  assert.ok(trace.events.some(e => e.type === 'compaction/image-size-recovery'))
})

function buildStoredZip(entries) {
  const locals = []
  const centrals = []
  let offset = 0
  for (const { name, content } of entries) {
    const nameBuf = Buffer.from(name, 'utf8')
    const dataBuf = Buffer.isBuffer(content) ? content : Buffer.from(content, 'utf8')
    const crcVal = crc32(dataBuf) >>> 0
    const local = Buffer.alloc(30 + nameBuf.length)
    local.writeUInt32LE(0x04034b50, 0)
    local.writeUInt16LE(20, 4)
    local.writeUInt16LE(2048, 6) // UTF-8 flag
    local.writeUInt16LE(0, 8)    // stored
    local.writeUInt32LE(crcVal, 14)
    local.writeUInt32LE(dataBuf.length, 18)
    local.writeUInt32LE(dataBuf.length, 22)
    local.writeUInt16LE(nameBuf.length, 26)
    local.writeUInt16LE(0, 28)
    nameBuf.copy(local, 30)
    locals.push(local, dataBuf)

    const central = Buffer.alloc(46 + nameBuf.length)
    central.writeUInt32LE(0x02014b50, 0)
    central.writeUInt16LE(20, 4)
    central.writeUInt16LE(20, 6)
    central.writeUInt16LE(2048, 8)
    central.writeUInt16LE(0, 10)
    central.writeUInt32LE(crcVal, 16)
    central.writeUInt32LE(dataBuf.length, 20)
    central.writeUInt32LE(dataBuf.length, 24)
    central.writeUInt16LE(nameBuf.length, 28)
    central.writeUInt32LE(offset, 42)
    nameBuf.copy(central, 46)
    centrals.push(central)
    offset += local.length + dataBuf.length
  }
  const cdSize = centrals.reduce((sum, buf) => sum + buf.length, 0)
  const eocd = Buffer.alloc(22)
  eocd.writeUInt32LE(0x06054b50, 0)
  eocd.writeUInt16LE(entries.length, 8)
  eocd.writeUInt16LE(entries.length, 10)
  eocd.writeUInt32LE(cdSize, 12)
  eocd.writeUInt32LE(offset, 16)
  return Buffer.concat([...locals, ...centrals, eocd])
}

test('[P1 #1] Delivery verification never false-positives inputBytesMatched=true on ZIP_NOT_SUPPORTED or single-file byte mismatch', async () => {
  const zipBytes = buildStoredZip([{ name: 'entry.txt', content: 'expected delivered entry payload' }])
  const zipSha = createHash('sha256').update(zipBytes).digest('hex')
  assert.equal(zipInventory(zipBytes).length, 1)
  assert.equal(zipInventory(zipBytes)[0].path, 'entry.txt')

  // 1. Codex counterexample: valid ZIP containing entry.txt, independent consumer dir containing only other.txt on ReferenceHost (ZIP_NOT_SUPPORTED)
  const ref = createReferenceHost({
    workspaceFiles: {
      'dist/release.zip': zipBytes,
      'consumer/other.txt': 'completely unrelated consumer bytes',
      'dist/app.txt': 'canonical single file deliverable',
      'consumer-mismatch/app.txt': 'tampered consumer single file',
      'consumer-missing/other.txt': 'wrong filename',
      'consumer-match/app.txt': 'canonical single file deliverable',
    },
  })

  const zipReport = {
    tests: [{ id: 't_zip', status: 'PASS', criterion: 'Check zip', expected: 'ok', observed: 'ok', callId: 'c1', quote: 'ok' }],
    delivery: {
      items: [{
        id: 'zip_pkg',
        path: 'dist/release.zip',
        kind: 'file',
        sha256: zipSha,
        entrypoints: [],
        requiredFiles: [],
        externalRequirements: [],
        userSteps: ['Unzip and inspect entry.txt'],
        testIds: ['t_zip'],
        consumerCheck: { root: 'consumer', testId: 't_zip', isolation: 'Independent consumer directory' },
      }],
    },
  }
  const zipChecks = await inspectDelivery(ref.host, zipReport)
  assert.equal(zipChecks.length, 1)
  assert.equal(zipChecks[0].archive, null)
  assert.equal(zipChecks[0].archiveInspection, 'UNSUPPORTED')
  assert.equal(zipChecks[0].consumer.inputBytesMatched, false)
  assert.equal(zipChecks[0].consumer.archiveInspection, 'UNSUPPORTED')
  assert.equal(zipChecks[0].consumer.unverifiedReason, 'ZIP_NOT_SUPPORTED')

  // Same counterexample through inspectExecutionReport surfaces unverifiedConsumerDeliveries
  const execState = {
    planningRecord: {
      report: {
        understanding: 'Deliver zip',
        assumptions: [],
        design: 'Zip package',
        acceptanceStrategy: 'Verify zip',
        verification: {
          version: 1,
          requirements: [{ id: 'req_1', origin: 'USER', statement: 'Deliver', source: 'user', verification: 'test', required: true }],
          deliveryRequired: true,
        },
      },
    },
    graph: {
      state: { plan: { nodes: [{ id: 'n1', key: 'root', parent: null, kind: 'leaf' }] } },
      events: [],
    },
    supervision: { pending: { report: { taskId: 'n1' } }, outcomes: [] },
  }
  const inspectedReport = await inspectExecutionReport(
    { host: ref.host, graph: { read: () => execState } },
    {
      outcome: 'PASS',
      summary: 'Delivered zip',
      artifacts: [{ kind: 'artifact', ref: 'dist/release.zip', sha256: zipSha }],
      executionReport: {
        workHistory: ['Built zip'],
        results: [{ criterion: 'Delivered', result: 'ok', artifactRefs: ['dist/release.zip'], testIds: ['t_zip'] }],
        directories: [],
        tests: zipReport.tests,
        limitations: ['Host cannot inspect zip members'],
        verification: [{ requirementId: 'req_1', status: 'LIMITED', method: 'CONSUMER_PATH', target: 'dist/release.zip', environment: 'mem', testIds: ['t_zip'], limits: ['zip unverified'], conclusion: 'partial' }],
        delivery: zipReport.delivery,
      },
    },
    { tools: [{ callId: 'c1', name: 'check', outcome: 'RETURNED', content: 'ok' }] },
    undefined,
    execState,
  )
  assert.equal(inspectedReport.programValidation.deliveries[0].consumer.inputBytesMatched, false)
  assert.deepEqual(inspectedReport.programValidation.unverifiedConsumerDeliveries, [{ id: 'zip_pkg', reason: 'ZIP_NOT_SUPPORTED' }])

  // 2a. Host inspectZip returning { entries } (or bare array) WITHOUT whole-archive sha256 MUST NOT mark VERIFIED / inputBytesMatched=true
  ref.workspaceBlobs.writeBytes('consumer-zip-ok/entry.txt', 'expected delivered entry payload')
  const zipReportMatchedConsumer = {
    ...zipReport,
    delivery: {
      items: [{ ...zipReport.delivery.items[0], consumerCheck: { root: 'consumer-zip-ok', testId: 't_zip', isolation: 'Extracted zip' } }],
    },
  }
  const hostWithZipNoSha = bindHost({
    ...ref.host,
    workspace: {
      ...ref.host.workspace,
      async inspectZip(relPath, sig) {
        return { entries: zipInventory(ref.workspaceBlobs.readBytes(relPath), sig) }
      },
    },
  })
  const zipNoShaChecks = await inspectDelivery(hostWithZipNoSha, zipReportMatchedConsumer)
  assert.equal(zipNoShaChecks[0].archive, null)
  assert.equal(zipNoShaChecks[0].archiveInspection, 'UNVERIFIED_DIGEST')
  assert.equal(zipNoShaChecks[0].unverifiedReason, 'ZIP_ARCHIVE_DIGEST_REQUIRED')
  assert.equal(zipNoShaChecks[0].consumer.inputBytesMatched, false)
  assert.equal(zipNoShaChecks[0].consumer.archiveInspection, 'UNVERIFIED_DIGEST')
  assert.equal(zipNoShaChecks[0].consumer.unverifiedReason, 'ZIP_ARCHIVE_DIGEST_REQUIRED')

  const hostWithZipBareArray = bindHost({
    ...ref.host,
    workspace: {
      ...ref.host.workspace,
      async inspectZip(relPath, sig) {
        return zipInventory(ref.workspaceBlobs.readBytes(relPath), sig)
      },
    },
  })
  const zipBareArrayChecks = await inspectDelivery(hostWithZipBareArray, zipReportMatchedConsumer)
  assert.equal(zipBareArrayChecks[0].archiveInspection, 'UNVERIFIED_DIGEST')
  assert.equal(zipBareArrayChecks[0].consumer.inputBytesMatched, false)
  assert.equal(zipBareArrayChecks[0].consumer.unverifiedReason, 'ZIP_ARCHIVE_DIGEST_REQUIRED')

  // 2b. Host WITH single-read inspectZip returning { isZip: true, sha256: exactSha, entries } rejects mismatched consumer bytes and passes matching consumer bytes
  const hostWithZip = bindHost({
    ...ref.host,
    workspace: {
      ...ref.host.workspace,
      async inspectZip(relPath, sig) {
        const buf = ref.workspaceBlobs.readBytes(relPath)
        return {
          isZip: true,
          sha256: createHash('sha256').update(buf).digest('hex'),
          size: buf.byteLength,
          entries: zipInventory(buf, sig),
        }
      },
    },
  })
  await assert.rejects(
    () => inspectDelivery(hostWithZip, zipReport),
    err => err.code === 'DELIVERY_EVIDENCE_INVALID' && /Consumer input does not match/.test(err.message),
  )
  const zipMatchedChecks = await inspectDelivery(hostWithZip, zipReportMatchedConsumer)
  assert.equal(zipMatchedChecks[0].archiveInspection, 'VERIFIED')
  assert.equal(zipMatchedChecks[0].consumer.inputBytesMatched, true)
  assert.equal(zipMatchedChecks[0].consumer.archiveInspection, 'VERIFIED')

  // Empty string, null, and non-64-hex sha256 from inspectZip MUST ALL fail closed with DELIVERY_ARTIFACT_CHANGED_DURING_INSPECTION
  for (const badSha of ['', null, 'not-a-valid-64-hex-sha']) {
    const hostWithBadSha = bindHost({
      ...ref.host,
      workspace: {
        ...ref.host.workspace,
        async inspectZip(relPath, sig) {
          return { isZip: true, sha256: badSha, entries: zipInventory(ref.workspaceBlobs.readBytes(relPath), sig) }
        },
      },
    })
    await assert.rejects(
      () => inspectDelivery(hostWithBadSha, zipReportMatchedConsumer),
      err => err.code === 'DELIVERY_ARTIFACT_CHANGED_DURING_INSPECTION',
      `inspectZip with malformed sha256=${JSON.stringify(badSha)} must throw DELIVERY_ARTIFACT_CHANGED_DURING_INSPECTION`,
    )
  }

  // 3. Regular non-archive single file: mismatch (false), missing (false), and exact SHA-256 match (true)
  const fileSha = createHash('sha256').update('canonical single file deliverable').digest('hex')
  const makeFileReport = consumerRoot => ({
    tests: [{ id: 't_file', status: 'PASS', criterion: 'Run app.txt', expected: 'ok', observed: 'ok', callId: 'c1', quote: 'ok' }],
    delivery: {
      items: [{
        id: 'single_file',
        path: 'dist/app.txt',
        kind: 'file',
        sha256: fileSha,
        entrypoints: [],
        requiredFiles: [],
        externalRequirements: [],
        userSteps: ['Read app.txt'],
        testIds: ['t_file'],
        consumerCheck: { root: consumerRoot, testId: 't_file', isolation: 'Separate dir' },
      }],
    },
  })
  const mismatchCheck = await inspectDelivery(ref.host, makeFileReport('consumer-mismatch'))
  assert.equal(mismatchCheck[0].consumer.inputBytesMatched, false)
  assert.equal(mismatchCheck[0].consumer.unverifiedReason, 'CONSUMER_FILE_BYTES_MISMATCH')

  const missingCheck = await inspectDelivery(ref.host, makeFileReport('consumer-missing'))
  assert.equal(missingCheck[0].consumer.inputBytesMatched, false)
  assert.equal(missingCheck[0].consumer.unverifiedReason, 'CONSUMER_FILE_MISSING')

  const matchedCheck = await inspectDelivery(ref.host, makeFileReport('consumer-match'))
  assert.equal(matchedCheck[0].consumer.inputBytesMatched, true)
  assert.equal(matchedCheck[0].consumer.matchedFile, 'app.txt')

  // 4. Atomic single-read ZIP TOCTOU closure: swapping between two valid ZIPs between verify & inspectZip MUST fail closed
  const swappedZipBytes = buildStoredZip([{ name: 'entry.txt', content: 'swapped evil payload' }])
  const swappedZipSha = createHash('sha256').update(swappedZipBytes).digest('hex')
  const toctouRef = createReferenceHost({
    workspaceFiles: {
      'dist/release.zip': zipBytes,
      'consumer-swapped/entry.txt': 'swapped evil payload',
      'consumer-orig/entry.txt': 'expected delivered entry payload',
    },
    inspectZip: async (_relPath, sig) => ({
      isZip: true,
      sha256: swappedZipSha, // Different SHA from verified dist/release.zip (simulating atomic swap)
      size: swappedZipBytes.byteLength,
      entries: zipInventory(swappedZipBytes, sig),
    }),
  })
  await assert.rejects(
    () => inspectDelivery(toctouRef.host, {
      ...zipReport,
      delivery: {
        items: [{ ...zipReport.delivery.items[0], consumerCheck: { root: 'consumer-swapped', testId: 't_zip', isolation: 'Separate dir' } }],
      },
    }),
    err => err.code === 'DELIVERY_ARTIFACT_CHANGED_DURING_INSPECTION',
  )

  // Valid single-read ZIP with matching sha256 passes matching consumer and rejects mismatched consumer
  const atomicZipRef = createReferenceHost({
    workspaceFiles: {
      'dist/release.zip': zipBytes,
      'consumer-ok/entry.txt': 'expected delivered entry payload',
      'consumer-bad/entry.txt': 'wrong bytes',
    },
    inspectZip: async (relPath, sig, { workspaceBlobs, sha256: hash }) => {
      const buf = workspaceBlobs.readBytes(relPath)
      return { isZip: true, sha256: hash(buf), size: buf.byteLength, entries: zipInventory(buf, sig) }
    },
  })
  const atomicOk = await inspectDelivery(atomicZipRef.host, {
    ...zipReport,
    delivery: {
      items: [{ ...zipReport.delivery.items[0], consumerCheck: { root: 'consumer-ok', testId: 't_zip', isolation: 'Separate dir' } }],
    },
  })
  assert.equal(atomicOk[0].archiveInspection, 'VERIFIED')
  assert.equal(atomicOk[0].consumer.inputBytesMatched, true)
  await assert.rejects(
    () => inspectDelivery(atomicZipRef.host, {
      ...zipReport,
      delivery: {
        items: [{ ...zipReport.delivery.items[0], consumerCheck: { root: 'consumer-bad', testId: 't_zip', isolation: 'Separate dir' } }],
      },
    }),
    err => err.code === 'DELIVERY_EVIDENCE_INVALID' && /Consumer input does not match/.test(err.message),
  )

  // 5. Plain JSON single file returning { isZip: false, sha256, entries: [] }: NOT misrejected as corrupt ZIP!
  const jsonPayload = JSON.stringify({ status: 'ok', count: 42 })
  const jsonSha = createHash('sha256').update(jsonPayload).digest('hex')
  const jsonRef = createReferenceHost({
    workspaceFiles: {
      'dist/result.json': jsonPayload,
      'consumer-json-ok/result.json': jsonPayload,
      'consumer-json-bad/result.json': JSON.stringify({ status: 'tampered', count: 0 }),
    },
    inspectZip: async (relPath, _sig, { workspaceBlobs, sha256: hash }) => {
      const buf = workspaceBlobs.readBytes(relPath)
      return { isZip: false, sha256: hash(buf), size: buf.byteLength, entries: [] }
    },
  })
  const makeJsonReport = consumerRoot => ({
    tests: [{ id: 't_json', status: 'PASS', criterion: 'Check result.json', expected: 'ok', observed: 'ok', callId: 'c1', quote: 'ok' }],
    delivery: {
      items: [{
        id: 'json_file',
        path: 'dist/result.json',
        kind: 'file',
        sha256: jsonSha,
        entrypoints: [],
        requiredFiles: [],
        externalRequirements: [],
        userSteps: ['Read result.json'],
        testIds: ['t_json'],
        consumerCheck: { root: consumerRoot, testId: 't_json', isolation: 'Separate dir' },
      }],
    },
  })
  const jsonMatch = await inspectDelivery(jsonRef.host, makeJsonReport('consumer-json-ok'))
  assert.equal(jsonMatch[0].archive, null)
  assert.equal(jsonMatch[0].consumer.inputBytesMatched, true)
  assert.equal(jsonMatch[0].consumer.matchedFile, 'result.json')

  const jsonMismatch = await inspectDelivery(jsonRef.host, makeJsonReport('consumer-json-bad'))
  assert.equal(jsonMismatch[0].archive, null)
  assert.equal(jsonMismatch[0].consumer.inputBytesMatched, false)
  assert.equal(jsonMismatch[0].consumer.unverifiedReason, 'CONSUMER_FILE_BYTES_MISMATCH')

  // TOCTOU swap on plain JSON single file also fails closed
  const jsonToctouRef = createReferenceHost({
    workspaceFiles: {
      'dist/result.json': jsonPayload,
      'consumer-json-ok/result.json': jsonPayload,
    },
    inspectZip: async () => ({
      isZip: false,
      sha256: createHash('sha256').update('{"swapped":true}').digest('hex'),
      size: 16,
      entries: [],
    }),
  })
  await assert.rejects(
    () => inspectDelivery(jsonToctouRef.host, makeJsonReport('consumer-json-ok')),
    err => err.code === 'DELIVERY_ARTIFACT_CHANGED_DURING_INSPECTION',
  )
})

test('[P1 #5] File-based rolePolicyFile works cleanly in durable UnitFlowEngine and matches durableConfigHash across reopen & convert', async () => {
  const policyJson = JSON.stringify({
    version: 1,
    roleStrategies: { executor: 'blacklist' },
    toolErrors: { mode: 'blacklist', includeDefaults: false, rules: [] },
  })
  const readCalls = []
  const readPolicyFile = filePath => {
    readCalls.push(filePath)
    if (filePath.endsWith('/policy.json') || filePath === 'policy.json') return policyJson
    throw new Error('ENOENT: ' + filePath)
  }

  let turn = 0
  const ref = createReferenceHost({
    readPolicyFile,
    llmComplete: async () => {
      turn++
      return {
        responseId: `resp_pol_${turn}`,
        finish: 'stop',
        text: `Completed step ${turn} with rolePolicyFile`,
      }
    },
  })

  const rawConfig = {
    projectRoot: '/workspace',
    provider: 'reference',
    model: 'reference-model',
    transport: 'direct',
    rolePolicyFile: 'policy.json',
    direct: { durable: true, agentlessTools: [] },
  }
  const engine = new UnitFlowEngine({ host: ref.host, config: rawConfig })

  // Verify WeakMap cache bound directly to frozen engine.config matches explicit { readFile } and convert.mjs inline-reader style
  const versions = ref.host.env.installedRelease().pluginVersions
  const hashCached = durableConfigHash(engine.config, null, versions)
  const hashExplicit = durableConfigHash(engine.config, null, versions, false, { readFile: readPolicyFile })
  const hashConvertStyle = durableConfigHash({ ...validateCoreConfig(rawConfig), readFile: readPolicyFile }, null, versions)
  assert.equal(hashCached, hashExplicit)
  assert.equal(hashCached, hashConvertStyle)
  assert.deepEqual(hostExecutionConfig(engine.config).rolePolicy.roleStrategies, { executor: 'blacklist' })
  assert.deepEqual(hostExecutionConfig(engine.config, true).rolePolicy.roleStrategies, { executor: 'blacklist' })

  engine.submit({
    taskGraph: {
      title: 'Role Policy File Durable Flow',
      nodes: [
        { key: 'root', kind: 'container', label: 'Root' },
        { key: 'leaf', kind: 'leaf', label: 'Leaf', parent: 'root' },
      ],
      edges: [],
    },
    contextGraph: {
      nodes: [],
      bindings: [{ task: 'leaf', instruction: 'Execute durable task', contexts: [], inheritReports: [], tools: [] }],
    },
  })

  const runResult = await engine.runNext({ expectedRevision: 1, choice: 0 })
  assert.equal(runResult.report.text, 'Completed step 1 with rolePolicyFile')
  assert.ok(readCalls.length >= 1)
  await engine.close()

  // Async env.readPolicyFile is rejected explicitly with ROLE_POLICY_FILE_READER_SYNC_REQUIRED
  const asyncRef = createReferenceHost({
    readPolicyFile: async () => policyJson,
  })
  assert.throws(
    () => new UnitFlowEngine({ host: asyncRef.host, config: rawConfig }),
    { code: 'ROLE_POLICY_FILE_READER_SYNC_REQUIRED' },
  )

  // Codex counterexample: readPolicyFile returns whitelist on call #1 and blacklist on call #2.
  // UnitFlowEngine + submit + runNext MUST read rolePolicyFile EXACTLY ONCE so durableConfigHash
  // and engine.roleTools both strictly reflect call #1's whitelist!
  const whitelistPolicy = JSON.stringify({
    version: 1,
    roleStrategies: { executor: 'whitelist' },
    toolErrors: { mode: 'blacklist', includeDefaults: false, rules: [] },
  })
  const blacklistPolicy = JSON.stringify({
    version: 1,
    roleStrategies: { executor: 'blacklist' },
    toolErrors: { mode: 'blacklist', includeDefaults: false, rules: [] },
  })
  let flipCalls = 0
  const flippingReader = () => {
    flipCalls++
    return flipCalls === 1 ? whitelistPolicy : blacklistPolicy
  }
  const flipRef = createReferenceHost({
    readPolicyFile: flippingReader,
    llmComplete: async () => ({ responseId: 'r_flip_1', finish: 'stop', text: 'Single-read policy ok' }),
  })
  const flipEngine = new UnitFlowEngine({ host: flipRef.host, config: rawConfig })
  assert.equal(flipCalls, 1)
  assert.equal(flipEngine.roleTools.strategy('executor'), 'whitelist')
  assert.equal(hostExecutionConfig(flipEngine.config).rolePolicy.roleStrategies.executor, 'whitelist')
  assert.equal(getResolvedRolePolicy(flipEngine.config)?.roleStrategies?.executor, 'whitelist')
  // Repeated resolveRolePolicy / hostExecutionConfig / createRolePolicies / durableConfigHash on the same config MUST reuse cache (0 extra reads)
  assert.equal(resolveRolePolicy(flipEngine.config).roleStrategies.executor, 'whitelist')
  assert.equal(createRolePolicies(flipEngine.config).tools.strategy('executor'), 'whitelist')
  const expectedWhitelistHash = durableConfigHash(
    { ...validateCoreConfig(rawConfig), readFile: () => whitelistPolicy },
    null,
    flipRef.host.env.installedRelease().pluginVersions,
  )
  const expectedBlacklistHash = durableConfigHash(
    { ...validateCoreConfig(rawConfig), readFile: () => blacklistPolicy },
    null,
    flipRef.host.env.installedRelease().pluginVersions,
  )
  assert.notEqual(expectedWhitelistHash, expectedBlacklistHash)
  const observedHash = durableConfigHash(flipEngine.config, null, flipRef.host.env.installedRelease().pluginVersions)
  assert.equal(observedHash, expectedWhitelistHash)

  flipEngine.submit({
    taskGraph: {
      title: 'Single-Read RolePolicy Flow',
      nodes: [
        { key: 'root', kind: 'container', label: 'Root' },
        { key: 'leaf', kind: 'leaf', label: 'Leaf', parent: 'root' },
      ],
      edges: [],
    },
    contextGraph: {
      nodes: [],
      bindings: [{ task: 'leaf', instruction: 'Execute single-read task', contexts: [], inheritReports: [], tools: [] }],
    },
  })
  const flipRun = await flipEngine.runNext({ expectedRevision: 1, choice: 0 })
  assert.equal(flipRun.report.text, 'Single-read policy ok')
  assert.equal(flipCalls, 1, `Expected readPolicyFile to be called EXACTLY ONCE, observed ${flipCalls}`)
  assert.equal(flipEngine.roleTools.strategy('executor'), 'whitelist')
  await flipEngine.close()

  // Pre-resolved shared config passed into createRolePolicies + hostExecutionConfig + UnitFlowEngine also reads EXACTLY ONCE
  // AND preserves the EXACT SAME frozen role policy object identity (Object.is) across all layers!
  let sharedCalls = 0
  const sharedConfig = Object.freeze({ ...rawConfig })
  const sharedReader = () => {
    sharedCalls++
    return sharedCalls === 1 ? whitelistPolicy : blacklistPolicy
  }
  const sharedPolicy = resolveRolePolicy(sharedConfig, { readFile: sharedReader })
  assert.equal(sharedPolicy.roleStrategies.executor, 'whitelist')
  assert.ok(Object.isFrozen(sharedPolicy))
  assert.equal(Object.is(getResolvedRolePolicy(sharedConfig), sharedPolicy), true)
  assert.equal(createRolePolicies(sharedConfig).tools.strategy('executor'), 'whitelist')
  // Passing { resolvedPolicy } explicitly into createRolePolicies also reuses the exact frozen policy with 0 extra reads
  const explicitPolicyOpts = { ...rawConfig, resolvedPolicy: sharedPolicy, readFile: sharedReader }
  assert.equal(createRolePolicies(explicitPolicyOpts).tools.strategy('executor'), 'whitelist')
  assert.equal(Object.is(getResolvedRolePolicy(explicitPolicyOpts), sharedPolicy), true)
  assert.equal(hostExecutionConfig(sharedConfig, false, { readFile: sharedReader }).rolePolicy.roleStrategies.executor, 'whitelist')
  const sharedRef = createReferenceHost({ readPolicyFile: sharedReader })
  const sharedEngine = new UnitFlowEngine({ host: sharedRef.host, config: sharedConfig })
  assert.equal(sharedCalls, 1)
  assert.equal(Object.is(getResolvedRolePolicy(sharedConfig), getResolvedRolePolicy(sharedEngine.config)), true)
  assert.equal(Object.is(sharedPolicy, getResolvedRolePolicy(sharedEngine.config)), true)
  assert.equal(sharedEngine.roleTools.strategy('executor'), 'whitelist')
  assert.equal(hostExecutionConfig(sharedEngine.config, false, { readFile: sharedReader }).rolePolicy.roleStrategies.executor, 'whitelist')
  assert.equal(sharedCalls, 1)
  await sharedEngine.close()

  // bindResolvedRolePolicy propagates the exact frozen object identity (Object.is) without cloning or re-reading,
  // and preserves Object.is on public engine.config.rolePolicy when matching the resolved policy!
  const boundTarget = Object.freeze({ ...rawConfig, rolePolicy: sharedPolicy })
  const boundReturned = bindResolvedRolePolicy(boundTarget, sharedPolicy)
  assert.equal(Object.is(boundReturned, sharedPolicy), true)
  assert.equal(Object.is(getResolvedRolePolicy(boundTarget), sharedPolicy), true)
  assert.equal(hostExecutionConfig(boundTarget, false, { readFile: sharedReader }).rolePolicy.roleStrategies.executor, 'whitelist')
  const boundEngine = new UnitFlowEngine({ host: sharedRef.host, config: boundTarget })
  assert.equal(Object.is(getResolvedRolePolicy(boundTarget), getResolvedRolePolicy(boundEngine.config)), true)
  assert.equal(Object.is(sharedPolicy, getResolvedRolePolicy(boundEngine.config)), true)
  assert.equal(Object.is(boundEngine.config.rolePolicy, sharedPolicy), true)
  assert.equal(sharedCalls, 1)
  await boundEngine.close()

  // Option B live purity probe: Core rolePrompt/roleTools MUST NEVER query runner.ctx.get(...) for DSH service names!
  const { rolePrompt, roleTools } = await import('../engine/policies/role-policy.mjs')
  const ctxQueries = []
  const fakeRunnerWithCtx = {
    ctx: { get(key) { ctxQueries.push(key); return undefined } },
  }
  rolePrompt(fakeRunnerWithCtx, 'executor', 'Base prompt')
  roleTools(fakeRunnerWithCtx)
  assert.deepEqual(ctxQueries, [], `UnitFlowCore must NEVER probe runner.ctx for DSH service names (observed: ${JSON.stringify(ctxQueries)})`)
})

test('[P1 #9] bindHost gates disabled capabilities and UnitFlowEngine fails closed on DIRECT_DURABLE_LEASE_UNSUPPORTED without calling spy probes', async () => {
  const spyCalls = {
    acquireLease: 0,
    backupAtBoundary: 0,
    readLiveUnitLimit: 0,
    runPreplanner: 0,
    recoverChildSession: 0,
    askUser: 0,
    streamOutput: 0,
    readAuditImage: 0,
  }
  const ref = createReferenceHost({
    visualEvidenceToolId: 'host_img_reader',
    llmComplete: async () => ({ responseId: 'r_nd', finish: 'stop', text: 'Non-durable ok' }),
  })
  const rawGated = {
    ...ref.host,
    capabilities: {
      durableLease: false,
      backupAtBoundary: false,
      nativePreplanner: false,
      childSessionRecovery: false,
      userQuestions: false,
      liveUnitLimit: false,
      streamingOutput: false,
      visualEvidence: false,
    },
    storage: {
      ...ref.host.storage,
      async acquireLease() { spyCalls.acquireLease++; return { check() {}, release() {} } },
      async backupAtBoundary() { spyCalls.backupAtBoundary++ },
    },
    tools: {
      ...ref.host.tools,
      catalog() {
        return {
          ...ref.host.tools.catalog(),
          visualEvidenceToolId: 'host_img_reader',
          nativeLeafImageAvailable: true,
        }
      },
      async runPreplanner() { spyCalls.runPreplanner++; return { committed: false } },
    },
    workspace: {
      ...ref.host.workspace,
      async readAuditImage() { spyCalls.readAuditImage++; return { data: 'png' } },
    },
    session: {
      ...ref.host.session,
      async recoverChildSession() { spyCalls.recoverChildSession++; return null },
      async askUser() { spyCalls.askUser++; return null },
    },
    env: {
      ...ref.host.env,
      async readLiveUnitLimit() { spyCalls.readLiveUnitLimit++; return 99 },
    },
    ui: {
      ...ref.host.ui,
      get streamOutput() { spyCalls.streamOutput++; return { model() {} } },
    },
  }

  const bound = bindHost(rawGated)
  assert.equal(bound.capabilities.durableLease, false)
  assert.equal(bound.capabilities.backupAtBoundary, false)
  assert.equal(bound.capabilities.nativePreplanner, false)
  assert.equal(bound.capabilities.childSessionRecovery, false)
  assert.equal(bound.capabilities.userQuestions, false)
  assert.equal(bound.capabilities.liveUnitLimit, false)
  assert.equal(bound.capabilities.streamingOutput, false)
  assert.equal(bound.capabilities.visualEvidence, false)

  // Every disabled capability method MUST be omitted (undefined) or null on the bound host
  assert.equal(bound.storage.acquireLease, undefined)
  assert.equal(bound.storage.backupAtBoundary, undefined)
  assert.equal(bound.tools.runPreplanner, undefined)
  assert.equal(bound.session.recoverChildSession, undefined)
  assert.equal(bound.session.askUser, undefined)
  assert.equal(bound.env.readLiveUnitLimit, undefined)
  assert.equal(bound.ui.streamOutput, null)
  // visualEvidence=false strictly omits workspace.readAuditImage and forces catalog visualEvidenceToolId=null
  assert.equal(bound.workspace.readAuditImage, undefined)
  assert.equal(bound.tools.catalog().visualEvidenceToolId, null)
  assert.equal(bound.tools.catalog().nativeLeafImageAvailable, false)

  // Verify visualEvidence=true preserves readAuditImage and visualEvidenceToolId
  const boundVisualOn = bindHost({
    ...rawGated,
    capabilities: { ...rawGated.capabilities, visualEvidence: true },
  })
  assert.equal(boundVisualOn.capabilities.visualEvidence, true)
  assert.equal(typeof boundVisualOn.workspace.readAuditImage, 'function')
  assert.equal(boundVisualOn.tools.catalog().visualEvidenceToolId, 'host_img_reader')
  assert.equal(boundVisualOn.tools.catalog().nativeLeafImageAvailable, true)

  // Durable UnitFlowEngine fails closed with DIRECT_DURABLE_LEASE_UNSUPPORTED and NEVER calls spies
  const durableEngine = new UnitFlowEngine({
    host: rawGated,
    config: {
      projectRoot: '/workspace',
      provider: 'reference',
      model: 'reference-model',
      transport: 'direct',
      direct: { durable: true },
    },
  })
  durableEngine.submit({
    taskGraph: {
      title: 'Gated Durable',
      nodes: [
        { key: 'root', kind: 'container', label: 'Root' },
        { key: 'leaf', kind: 'leaf', label: 'Leaf', parent: 'root' },
      ],
      edges: [],
    },
    contextGraph: {
      nodes: [],
      bindings: [{ task: 'leaf', instruction: 'Go', contexts: [], inheritReports: [], tools: [] }],
    },
  })
  await durableEngine.refreshUnitLimit()
  durableEngine.publish('paused')
  await assert.rejects(
    () => durableEngine.runNext({ expectedRevision: 1, choice: 0 }),
    { code: 'DIRECT_DURABLE_LEASE_UNSUPPORTED' },
  )
  await assert.rejects(
    () => durableEngine.restoreGraphs({}),
    { code: 'DIRECT_DURABLE_LEASE_UNSUPPORTED' },
  )

  // Codex counterexample: collectOrphans & reconcileActive MUST fail closed with DIRECT_DURABLE_LEASE_UNSUPPORTED
  // and delete ZERO blobs when capabilities.durableLease=false (even if raw host has acquireLease)!
  ref.blobs.writeBytes('att_orphan/continuation/snapshot-00000000-0000-0000-0000-000000000001.json', '{"orphan":true}')
  const keysBeforeOrphanCollect = ref.blobs.keys()
  await assert.rejects(
    () => collectOrphans(durableEngine, { expectedRevision: 1 }),
    { code: 'DIRECT_DURABLE_LEASE_UNSUPPORTED' },
  )
  await assert.rejects(
    () => reconcileActive(durableEngine, {
      expectedRevision: 1,
      expectedAttemptId: 'att_orphan',
      checkpointChecksum: 'deadbeef',
      note: 'Attempt reconcile without lease',
    }),
    { code: 'DIRECT_DURABLE_LEASE_UNSUPPORTED' },
  )
  assert.deepEqual(ref.blobs.keys(), keysBeforeOrphanCollect)
  await durableEngine.close()

  // Non-durable UnitFlowEngine runs cleanly without calling acquireLease/backupAtBoundary/readLiveUnitLimit
  const nonDurableRef = createReferenceHost({
    llmComplete: async () => ({ responseId: 'r_nd2', finish: 'stop', text: 'Non-durable complete' }),
  })
  const nonDurableEngine = new UnitFlowEngine({
    host: {
      ...rawGated,
      storage: { ...nonDurableRef.host.storage, acquireLease: rawGated.storage.acquireLease, backupAtBoundary: rawGated.storage.backupAtBoundary },
      llm: nonDurableRef.host.llm,
    },
    config: {
      projectRoot: '/workspace',
      provider: 'reference',
      model: 'reference-model',
      transport: 'direct',
      direct: { durable: false },
    },
  })
  nonDurableEngine.submit({
    taskGraph: {
      title: 'Gated Non-Durable',
      nodes: [
        { key: 'root', kind: 'container', label: 'Root' },
        { key: 'leaf', kind: 'leaf', label: 'Leaf', parent: 'root' },
      ],
      edges: [],
    },
    contextGraph: {
      nodes: [],
      bindings: [{ task: 'leaf', instruction: 'Go', contexts: [], inheritReports: [], tools: [] }],
    },
  })
  const ndRes = await nonDurableEngine.runNext({ expectedRevision: 1, choice: 0 })
  assert.equal(ndRes.report.text, 'Non-durable complete')
  await nonDurableEngine.close()

  assert.deepEqual(spyCalls, {
    acquireLease: 0,
    backupAtBoundary: 0,
    readLiveUnitLimit: 0,
    runPreplanner: 0,
    recoverChildSession: 0,
    askUser: 0,
    streamOutput: 0,
    readAuditImage: 0,
  })
})

test('[P1 #8, P2 #3, P2 #4] package.json exports, engines, host-opaque storageFormat, directContextWindow, pure view-model-browser, and protocol.d.ts contract alignment', async () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(CORE_ROOT, 'package.json'), 'utf8'))
  assert.equal(pkg.engines.node, '^22.19.0 || >=24.0.0')
  assert.equal(pkg.exports['./node-script-loader'], './graph/workflow-script.mjs')
  assert.equal(pkg.exports['./view-model'], './engine/view-model.mjs')
  assert.equal(pkg.exports['./view-model-browser'], './engine/view-model-browser.mjs')

  // Host-opaque storageFormat accepts arbitrary strings without hardcoding sqlite in Core
  const parsedCfg = validateCoreConfig({
    storageFormat: 'custom-cloud-kv-v2',
    transport: 'direct',
    direct: {},
  })
  assert.equal(parsedCfg.storageFormat, 'custom-cloud-kv-v2')

  // directContextWindow does NOT infer 1048576 from direct.api === 'deepseek'; route owns window size
  assert.equal(directContextWindow({ direct: { api: 'deepseek' } }, null), null)
  assert.equal(directContextWindow({ direct: { api: 'deepseek' } }, { contextWindow: 262144 }), 262144)
  assert.equal(directContextWindow({ direct: { contextWindow: 131072 } }, { contextWindow: 262144 }), 131072)
  assert.equal(directContextWindow({ direct: { compaction: { contextWindow: 524288 }, contextWindow: 131072 } }, { contextWindow: 262144 }), 524288)

  // Pure browser-safe view-model-browser has ZERO imports and exact parity with view-model
  const browserSrc = fs.readFileSync(path.join(CORE_ROOT, 'engine/view-model-browser.mjs'), 'utf8')
  assert.doesNotMatch(browserSrc, /^\s*import\b/m)
  const browserVm = await import('unitflow-core/view-model-browser')
  const fullVm = await import('unitflow-core/view-model')
  const nodeLoader = await import('unitflow-core/node-script-loader')
  assert.equal(fullVm.expandedUnit, browserVm.expandedUnit)
  assert.equal(fullVm.directUnit, browserVm.directUnit)
  assert.equal(fullVm.graphPresentation, browserVm.graphPresentation)
  assert.equal(fullVm.branchLayout, browserVm.branchLayout)
  assert.equal(typeof fullVm.formatGraphView, 'function')
  assert.equal(typeof nodeLoader.workflowScript, 'function')
  assert.equal(typeof nodeLoader.createWorkflowScriptArchive, 'function')

  // protocol.d.ts sync/async alignment: resolveRoute allows sync | Promise, readPolicyFile is strictly sync string
  const dts = fs.readFileSync(path.join(CORE_ROOT, 'protocol.d.ts'), 'utf8')
  assert.match(dts, /export interface ResolvedModelRoute\b/)
  assert.match(dts, /resolveRoute\([^)]*\):\s*ResolvedModelRoute\s*\|\s*Promise<ResolvedModelRoute>/)
  assert.match(dts, /readPolicyFile\?\([^)]*\):\s*string\b/)
  assert.doesNotMatch(dts, /readPolicyFile\?\([^)]*\):[^\n]*Promise</)

  // Verify async llm.resolveRoute works at runtime in UnitFlowEngine
  const asyncRouteRef = createReferenceHost({
    llmResolveRoute: async req => ({
      provider: req?.baseConfig?.provider ?? 'async-prov',
      model: req?.baseConfig?.model ?? 'async-model',
      transportKind: 'direct',
      contextWindow: 262144,
      receipt: { provider: 'async-prov', model: 'async-model', transport: 'direct' },
    }),
    llmComplete: async () => ({ responseId: 'r_async_route', finish: 'stop', text: 'Async route ok' }),
  })
  const asyncRouteEngine = new UnitFlowEngine({
    host: asyncRouteRef.host,
    config: { projectRoot: '/workspace', transport: 'direct', direct: { durable: true } },
  })
  asyncRouteEngine.submit({
    taskGraph: {
      title: 'Async Route',
      nodes: [
        { key: 'root', kind: 'container', label: 'Root' },
        { key: 'leaf', kind: 'leaf', label: 'Leaf', parent: 'root' },
      ],
      edges: [],
    },
    contextGraph: {
      nodes: [],
      bindings: [{ task: 'leaf', instruction: 'Run', contexts: [], inheritReports: [], tools: [] }],
    },
  })
  const asyncRes = await asyncRouteEngine.runNext({ expectedRevision: 1, choice: 0 })
  assert.equal(asyncRes.report.text, 'Async route ok')
  await asyncRouteEngine.close()
})
