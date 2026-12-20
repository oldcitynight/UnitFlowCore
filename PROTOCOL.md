# UnitFlowCore Host Protocol v1

`UnitFlowCore` (`unitflow-core`) is a host-independent, platform-independent single workflow kernel.
All host, operating-system, database, network/SSE, sandbox, UI, and long-tail host-version compatibility concerns live exclusively in thin Host Adapters (such as `dsh-unitflow` for DeepSeek Harness or a future `opencode-unitflow` adapter for OpenCode).

## Versioning & Long-Term Evolution Rules

1. **Major/Minor Compatibility (`HOST_PROTOCOL = { major: 1, minor: 0 }`)**:
   - Adapters declare `host.protocol = { major: 1, minor: N }`.
   - `UnitFlowCore` `1.x` minor upgrades are strictly additive: new workflow hooks, roles, supervision/acceptance/compaction policies, and optional capabilities MUST have deterministic Core defaults and MUST NOT break existing `1.0` adapters.
   - Major version bumps (`2.0`) are reserved exclusively for breaking removals or semantic changes to required port methods.
2. **Irreducible Primitives Only (Zero Domain Callbacks)**:
   - The protocol contains **zero** domain-policy callbacks (`host.controls` does not exist).
   - Core owns all task/context graph transitions, supervision, hierarchy routing, revision, blockage diagnosis, user guidance, prerequisite rule editing/audit, role policy/visibility/model-binding, tool-error policy evaluation, report/evidence/delivery verification, durable execution loop, continuation journal, compaction, and crash recovery state machines.
   - Core NEVER branches on `host.id` and NEVER imports host SDKs (`@deepseek-ai/*`, OpenCode SDK, `node:sqlite`, `flock`, `bwrap`).
3. **Capability Negotiation (`host.capabilities`)**:
   - Optional host features are declared in `host.capabilities` and normalized by `bindHost(host)` via `negotiateCapabilities(host)`. Port-backed capabilities require **both** non-`false` declaration (defaulting to `true` when omitted) **and** the corresponding port method/surface to actually exist, so a misconfigured adapter can never advertise a missing capability:
     - `durableLease: boolean` — crash-released exclusive execution lease (`storage.acquireLease`, canonical scope key `'workflow'`)
     - `backupAtBoundary: boolean` — boundary backups (`storage.backupAtBoundary`)
     - `processIsolation: 'full' | 'partial' | 'none'` — OS sandbox/privacy isolation level
     - `nativeCompaction: boolean` — host supplies token/image metering parity
     - `visualEvidence: boolean` — host supports image reading & transport
     - `nativePreplanner: boolean` — host supplies a native interactive preplanning runner (`tools.runPreplanner`)
     - `childSessionRecovery: boolean` — host can repair premature child-session closes (`session.recoverChildSession`)
     - `userQuestions: boolean` — host supports interactive structured user prompts (`session.askUser`)
     - `liveUnitLimit: boolean` — host can refresh `maxUnits` from live config (`env.readLiveUnitLimit`)
     - `streamingOutput: boolean` — host renders incremental live execution output (`ui.streamOutput`)

## Five Orthogonal Primitive Ports

### 1. `storage` (`StoragePort`)
- `identity?(): string` — canonical storage identity string (used for mount deduplication instead of filesystem paths).
- `openLedger({ validate, validateUpdate, codec? }): LedgerStore` — atomic CAS document store with optional `unitSnapshotCodec` encoding and witness/recovery (`read`, `compareAndSwap`, `compareAndSwapPrepared?`, `inspect`, `recoveryPlan?`, `restore?`, `close?`).
- `openJournal(): FlowJournalStore` — database-agnostic transactional workflow journal store (re-entrant `tx(fn)`, typed invocation/step/event/material/owner/source/index/script-recovery operations; zero SQL in Core).
- `blobs: BlobStore` — logical POSIX-key blob storage scoped to the workflow instance (`exists`, `stat`, `list`, `readBytes`, `readText`, `readJson?`, `readRange?`, `writeBytes`, `writeJson?`, `delete?`, `usageBytes`, `refFor`, `keyFromRef?`, `generation?`).
- `evidence: EvidencePort` — immutable evidence verification (`verify`, `current`, `same`, `readText`) over `'ledger' | 'workspace'` scopes.
- Optional: `acquireLease(scopeKey, options?)` (Core uses canonical scope key `'workflow'`), `admitRelease(installed, opts)`, `hasFrozenRelease()`, `backupAtBoundary(reason)`.

### 2. `llm` (`LlmPort`)
- `resolveRoute({ role, scope, hook, baseConfig, savedReceipt, sourceSessionId, signal })` — resolves host model route, context window, reasoning effort, and image capability.
- `complete(request, { route, role, purpose, signal, onDelta, onProgress, onTransportEvent, request })` — executes a model completion over the adapter's transport (direct HTTP/SSE, OAuth/API key, host-native LLM bridge, etc.) and returns normalized `{ message, reasoning, toolCalls, usage, finishReason, model, requestBytes, responseBytes, httpStatus, wireMeta, imageFailures }`.
- `metering?`: `{ measureInput?, estimateMessage?, estimateTools?, estimateImage?, fingerprint?, observe? }` (Core supplies deterministic fallback estimators when omitted).
- Optional wire/transport & governance hooks (live getters on `accounting`/`reconciliation` are preserved by `bindHost`):
  - `prepareRequest?(payload, options?)` — transforms canonical Core request payloads into host wire format (e.g. image attachment hydration, provider-specific wire formatting).
  - `serializeRequest?(payload, options?, images?)` — deterministic wire serializer matching `prepareRequest` for crash-recovery request verification (`options.protocol` carries `normalizedHistory.protocol`).
  - `shouldRetryTransport?(request, error, { signal, persist, route })` — host transport retry/backoff policy after transient network failures.
  - `executeNativeGuarded?(spec)` — host-native guarded transport runner when `config.transport === 'native-guarded'`.
  - `validateBackend?(backend)`, `accounting?`, `reconciliation?`.

### 3. `tools` (`ToolsPort`)
- `catalog(scope?)` — returns `{ nativeTools, nativeRoleDefaults, defaultToolErrorRules, visualEvidenceToolId, nativeLeafImageAvailable, toolAliases, validateArgs?, createCallId? }`.
- `createExecutionScope(spec)` — creates a pinned `ExecutionScope`:
  - Core surface: `{ scopeId?, toolSchemas, systemPromptAdditions?, permissionsSnapshot?, checkPermissionsChanged?, permissionUpdate?, onToolSurfaceInvalidated?, executeTool, snapshotChildEvents?, complete?, dispose?, close? }`.
  - Optional durable-loop lifecycle hooks: `start?`, `verifyTools?(contract, signal?)`, `preflight?(calls)`, `authorize?(toolName, args)`, `assistant?(completed)`, `toolCall?`, `toolResult?`, `check?`, `projectResult?`, `endStep?()`, `beforeRequest?(step)`, `beforeAuxiliaryRequest?()`, `checkpoint?(data)`, `snapshot?()`.
- Optional: `runPreplanner?(spec)` — native interactive preplanning runner; hosts without one use Core's standard completion/tool loop.

### 4. `workspace` (`WorkspacePort`)
- `resolvePublicPath(relPath)`, `statFile(relPath)`, `readTextPage(relPath, opts)`, `listDirectory(relPath, opts)`, `snapshotDirectory(relPath, signal)`, `inspectZip(relPath, signal)`.
- Optional: `readAuditImage?(relPath, route, signal)`, `readSkillFile?(skillId, relPath)`.

### 5. `session` (`SessionPort`), `env` (`EnvPort`), and optional `ui` (`UiPort`)
- `session`: `history`, `userMessages`, `commandArgs?`, `appendRecord`, `listRecords`, `flush`, `authority`, `authorityHash`, `isController`, `isPlanOnly?`, `matchesHistoricalAuthority?(sessionId, expectedHash, current, hashCandidate)`, `scheduleMaintenance?`, `cancelActive?`, `recoverChildSession?`, `askUser?`.
- `env`: `installedRelease`, `legacyFallbackVersions?()`, `matchLegacyCheckpoint?`, `readLiveUnitLimit?`, `readPolicyFile?(file, meta?)`, `loadScript?(file, expected?, recovery?, signal?)`, `readScriptArchive?`, `clock?`, `logger?`.
- `ui` (optional, safe no-op defaults; live getters on `streamOutput`/`performance` preserved): `notify`, `publishText`, `recordActivity`, `streamOutput`, `performance`.

## Reference Host

`unitflow-core/testing/reference-host` exports `MemoryFlowJournalStore`, `MemoryBlobStore`, `MemoryLedgerStore`, and `createReferenceHost()`, enabling full end-to-end execution of `UnitFlowCore` completely in memory with zero external host dependencies.
