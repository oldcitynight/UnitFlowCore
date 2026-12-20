// SPDX-License-Identifier: GPL-3.0-only
export const HOST_PROTOCOL: Readonly<{ major: 1; minor: 0 }>
export const hostProtocol: Readonly<{ major: 1; minor: 0 }>

export interface HostCapabilities {
  readonly durableLease?: boolean
  readonly backupAtBoundary?: boolean
  readonly processIsolation?: 'full' | 'partial' | 'none'
  readonly nativeCompaction?: boolean
  readonly visualEvidence?: boolean
  readonly nativePreplanner?: boolean
  readonly childSessionRecovery?: boolean
  readonly userQuestions?: boolean
  readonly liveUnitLimit?: boolean
  readonly streamingOutput?: boolean
  readonly roleHandoff?: boolean
}

export interface RoleHandoffDelivery {
  readonly leaseId: string
  readonly generation: number
  readonly intentHash: string
  readonly submissionId?: string
  readonly entityTier?: string
  readonly result?: unknown
  readonly rawText?: string
  readonly toolEvents?: Array<Record<string, unknown>>
}

export interface RoleHandoffPort {
  offer(spec: Record<string, unknown>): Promise<Record<string, unknown>>
  inspect(handoffId: string): Promise<Record<string, unknown> | null>
  reconcile(
    handoffId: string,
    context?: Record<string, unknown>
  ): Promise<{ status: 'DELIVERED'; delivery: RoleHandoffDelivery } | { status: 'PENDING'; handoff?: Record<string, unknown> | null }>
  revoke(handoffId: string, reason?: string): Promise<Record<string, unknown>>
}

export interface EvidenceRef {
  readonly kind: 'artifact'
  readonly ref: string
  readonly sha256: string
}

export interface LedgerStore<TState = unknown> {
  read(options?: Record<string, unknown>): TState | null
  compareAndSwap(expectedRevision: number, update: (previous: TState | null) => TState): TState
  compareAndSwapPrepared?(
    expectedRevision: number,
    update: (previous: TState | null) => TState,
    prepare: (previous: TState | null, next: TState) => void
  ): TState
  inspect?(options?: Record<string, unknown>): Record<string, unknown>
  recoveryPlan?(inspection?: Record<string, unknown>): Record<string, unknown>
  restore?(expectedWitnessChecksum?: string): TState
  close?(): void
}

export interface FlowJournalStore {
  tx<T>(fn: () => T): T
  getInvocation(id: string): Record<string, unknown> | undefined
  bindInvocation(row: Record<string, unknown>, profile: Record<string, unknown>): Record<string, unknown>
  saveInvocation(row: Record<string, unknown>): Record<string, unknown>
  findLatestActiveInvocation(hook: string, scope: string): Record<string, unknown> | undefined
  findDetachedBoundaries(): Record<string, unknown>[]
  findInvocationByField(hook: string, scope: string, field: string, value: unknown): Record<string, unknown> | undefined
  findLatestInvocationWithField(hook: string, scope: string, field: string): Record<string, unknown> | undefined
  findLatestActiveStageInvocation(scope: string, stage: string): Record<string, unknown> | undefined
  findReadyWaitingInputInvocation(): Record<string, unknown> | undefined
  listRunningInvocations(options?: { hook?: string; excludeHooks?: string[] }): Record<string, unknown>[]
  getBindingProfile(hash: string): Record<string, unknown> | undefined
  getStep(invId: string, key: string): { hash: string; phase: string; value: unknown } | undefined
  listStepKeys(invId: string): string[]
  listStepsOrdered(invId: string): Array<{ k: string; hash: string; phase: string; value: unknown }>
  startStep(invId: string, key: string, hash: string): void
  finishStep(invId: string, key: string, hash: string, value: unknown): boolean
  copyStep(toInvId: string, step: { k: string; hash: string; phase: string; value: unknown }): void
  countSteps(invId: string): number
  appendEvent(id: string, scope: string, kind: string, value: unknown): void
  hasWaitEvent(scope: string, invocationId: string, name: string): { step: string } | null
  putMaterial(id: string, scope: string, kind: string, preview: string, body: string): void
  queryEntries(
    table: 'event' | 'material',
    scopes: string[],
    options: { cursor?: number; through?: number; limit?: number; kinds?: string[] }
  ): { rows: Array<Record<string, unknown>>; cursor: number; through: number }
  readMaterial(id: string, scopes: string[]): { body: string; kind: string } | undefined
  getOwner(scope: string): { scope: string; owner: string; generation: number } | undefined
  setOwner(scope: string, owner: string, generation: number): void
  hasSource(id: string): boolean
  markSource(id: string, scope: string): void
  getIndexVersion(scope: string): string | undefined
  setIndexVersion(scope: string, version: string): void
  getScriptRecovery(origin: string, eventId: string): Record<string, unknown> | undefined
  recordScriptRecovery(origin: string, bindingHash: string, body: Uint8Array, receipt: Record<string, unknown>, eventId: string): void
  close(): void
}

export interface BlobStore {
  exists(key: string): boolean
  stat(key: string): { size: number; mtimeMs?: number; isDirectory?: boolean } | null
  list(prefix: string): string[]
  readBytes(key: string): Uint8Array
  readText(key: string): string
  readJson?<T = unknown>(key: string): T
  readRange?(key: string, start: number, end: number): Uint8Array
  writeBytes(key: string, bytes: Uint8Array, options?: { exclusive?: boolean; replace?: boolean }): EvidenceRef
  writeJson?(key: string, value: unknown, options?: { exclusive?: boolean; replace?: boolean }): EvidenceRef
  delete?(key: string): void
  usageBytes(prefix?: string): number
  refFor(key: string): string
  keyFromRef?(ref: string): string | null
  generation?(): string | number | null
}

export interface EvidencePort {
  verify(scope: 'ledger' | 'workspace', ref: EvidenceRef, signal?: AbortSignal, options?: Record<string, unknown>): Record<string, unknown>
  current(scope: 'ledger' | 'workspace', ref: EvidenceRef, signal?: AbortSignal, options?: Record<string, unknown>): Record<string, unknown>
  same(scope: 'ledger' | 'workspace', a: string, b: string): boolean
  readText(scope: 'ledger' | 'workspace', ref: string): string
}

export interface StoragePort {
  identity?(): string
  openLedger<T = unknown>(options: {
    validate: (value: T) => T
    validateUpdate: (previous: T | null, next: T) => void
    codec?: { encode(doc: T): unknown; decode(raw: unknown): T }
  }): LedgerStore<T>
  openJournal(): FlowJournalStore
  readonly blobs: BlobStore
  readonly evidence: EvidencePort
  acquireLease?(scopeKey: string, options?: Record<string, unknown>): Promise<{ check(): void; release(): Promise<void> | void }>
  admitRelease?(installed: Record<string, unknown>, options?: Record<string, unknown>): void
  hasFrozenRelease?(): boolean
  backupAtBoundary?(reason: string): Promise<void>
  close?(): Promise<void> | void
}

export interface ResolvedModelRoute {
  readonly provider?: string
  readonly model?: string
  readonly transportKind?: string
  readonly contextWindow?: number | null
  readonly reasoningEffort?: string | null
  readonly supportsImages?: boolean
  readonly receipt?: Record<string, unknown>
  readonly [key: string]: unknown
}

export interface LlmPort {
  resolveRoute(request: Record<string, unknown>): ResolvedModelRoute | Promise<ResolvedModelRoute>
  complete(request: Record<string, unknown>, options: Record<string, unknown>): Promise<Record<string, unknown>>
  prepareRequest?(payload: Record<string, unknown>, options?: Record<string, unknown>): Promise<Record<string, unknown>> | Record<string, unknown>
  serializeRequest?(payload: Record<string, unknown>, options?: { protocol?: string }, images?: unknown): Record<string, unknown>
  shouldRetryTransport?(
    request: Record<string, unknown>,
    error: unknown,
    options?: { signal?: AbortSignal; persist?: () => void; route?: Record<string, unknown> | null }
  ): Promise<boolean> | boolean
  executeNativeGuarded?(spec: Record<string, unknown>): Promise<{ reportText?: string } & Record<string, unknown>>
  readonly metering?: {
    measureInput?(payload: Record<string, unknown>, options?: Record<string, unknown>): Promise<number | Record<string, unknown> | null>
    estimateMessage?(message: Record<string, unknown>): number
    estimateTools?(tools: unknown[]): number
    estimateImage?(imageRef: unknown): number
    fingerprint?(): string | null
    observe?(value: unknown): void
  }
  readonly accounting?: {
    beforeRequest(payloadOrMeta: Record<string, unknown>, meta?: Record<string, unknown>): unknown
    afterResponse(resultOrMeta: Record<string, unknown>, metaOrResult?: Record<string, unknown>): unknown
    onFailure(errorOrMeta: unknown, metaOrError?: unknown): unknown
  }
  readonly reconciliation?: {
    verify(attestation: Record<string, unknown>): Promise<unknown>
  }
  validateBackend?(backend: unknown): unknown
}

export interface ExecutionScope {
  readonly scopeId?: string
  readonly toolSchemas: Array<{ name: string; description?: string; parameters?: unknown; deferLoading?: boolean }>
  readonly systemPromptAdditions?: string[]
  readonly permissionsSnapshot?: Record<string, unknown>
  readonly facts?: Record<string, unknown>
  readonly nativeModules?: string[]
  readonly agent?: unknown
  checkPermissionsChanged?(): Record<string, unknown> | null
  permissionUpdate?(): Record<string, unknown> | null
  onToolSurfaceInvalidated?(listener: (detail?: Record<string, unknown>) => void): () => void
  executeTool(call: Record<string, unknown>, context?: Record<string, unknown>): Promise<Record<string, unknown>>
  snapshotChildEvents?(): unknown[]
  start?(contract: Record<string, unknown>): void
  verifyTools?(contract: Record<string, unknown>, signal?: AbortSignal): Promise<void> | void
  preflight?(calls: unknown[]): Promise<string | undefined | void> | string | undefined | void
  authorize?(toolName: string, args: unknown): void
  assistant?(completed: Record<string, unknown>): void
  toolCall?(call: Record<string, unknown>): Promise<void> | void
  toolResult?(call: Record<string, unknown>, result: Record<string, unknown>): void
  check?(): void
  projectResult?(result: Record<string, unknown>, toolName: string): string | { content: string; images?: unknown[] }
  endStep?(): void
  beforeRequest?(step: number): Promise<void> | void
  beforeAuxiliaryRequest?(): Promise<void> | void
  checkpoint?(data: Record<string, unknown>): void
  snapshot?(): Promise<Record<string, unknown>> | Record<string, unknown>
  complete?(): Promise<void> | void
  dispose?(): Promise<void> | void
  close?(): Promise<void> | void
}

export interface ToolsPort {
  catalog(scope?: Record<string, unknown>): {
    nativeTools?: Array<{ name: string; description?: string; parameters?: unknown; nativeModule?: string; origin?: string }>
    nativeRoleDefaults?: Record<string, unknown>
    defaultToolErrorRules?: Array<Record<string, unknown>>
    visualEvidenceToolId?: string | null
    nativeLeafImageAvailable?: boolean
    toolAliases?: Record<string, string | string[]>
    validateArgs?(schema: unknown, value: unknown): { valid: boolean; violations?: string[] } | string[]
    createCallId?(raw: string): string
  }
  createExecutionScope(spec: Record<string, unknown>): Promise<ExecutionScope>
  runPreplanner?(spec: Record<string, unknown>): Promise<Record<string, unknown>>
}

export interface WorkspacePort {
  resolvePublicPath(relPath: string): string
  statFile(relPath: string): Record<string, unknown>
  readTextPage(relPath: string, options?: { offset?: number; limit?: number }): Record<string, unknown>
  listDirectory(relPath: string, options?: Record<string, unknown>): Record<string, unknown>
  snapshotDirectory(relPath: string, signal?: AbortSignal): Promise<Record<string, unknown>>
  inspectZip(relPath: string, signal?: AbortSignal): Promise<{
    isZip?: boolean
    sha256?: string
    size?: number
    entries?: Array<{ path: string; kind: 'file' | 'directory'; sha256: string }>
    [key: string]: unknown
  }>
  readAuditImage?(relPath: string, route: Record<string, unknown>, signal?: AbortSignal): Promise<Record<string, unknown>>
  readSkillFile?(skillId: string, relPath: string): Promise<string | null>
}

export interface SessionPort {
  history(sessionId: string, commandId?: string): unknown[]
  userMessages(sessionId: string): Array<{ id: string; text: string; raw?: unknown }>
  commandArgs?(sessionId: string, commandId: string): string | null
  appendRecord(sessionId: string, recordType: string, data: unknown): void
  listRecords(sessionId: string, recordType: string): Array<{ seq?: number; data: unknown }>
  flush(sessionId: string): Promise<boolean>
  authority(sessionId: string): Record<string, unknown>
  authorityHash(sessionId: string): string
  isController(sessionId: string): boolean
  isPlanOnly?(sessionId: string): boolean
  matchesHistoricalAuthority?(
    sessionId: string,
    expectedHash: string,
    current: Record<string, unknown> | null,
    hashCandidate: (candidate: Record<string, unknown>) => string
  ): boolean
  scheduleMaintenance?(sessionId: string, fn: (signal: AbortSignal) => Promise<void>): Promise<void>
  cancelActive?(sessionId: string, reason?: string): void
  recoverChildSession?(childSessionId: string, savedRuntime: Record<string, unknown>, signal?: AbortSignal): Promise<Record<string, unknown>>
  askUser?(sessionId: string, prompt: Record<string, unknown>, signal?: AbortSignal): Promise<unknown>
}

export interface UiPort {
  notify?(event: Record<string, unknown>): void
  publishText?(sessionId: string, text: string, meta?: Record<string, unknown>): Promise<void>
  recordActivity?(activity: Record<string, unknown>): void
  streamOutput?: Record<string, unknown> | null
  performance?: Record<string, unknown> | null
}

export interface EnvPort {
  installedRelease(): { workflowCompatibilityEpoch: number; pluginVersions: Record<string, string> }
  legacyFallbackVersions?(): Record<string, string>
  matchLegacyCheckpoint?(savedHash: string, config: unknown, meter: unknown, versions: unknown, recover?: boolean): Record<string, unknown> | undefined
  readLiveUnitLimit?(): Promise<number | undefined>
  readPolicyFile?(filePath: string, meta?: Record<string, unknown>): string
  loadScript?(
    file: string,
    expected?: Record<string, unknown>,
    recovery?: Record<string, unknown>,
    signal?: AbortSignal
  ): Promise<{ module: Record<string, unknown>; binding: Record<string, unknown> }>
  readScriptArchive?(archiveRef: string, signal?: AbortSignal): Promise<Uint8Array>
  clock?: { now(): number; sleep(ms: number, signal?: AbortSignal): Promise<void> }
  logger?: { info?(msg: string): void; warn?(msg: string): void; error?(msg: string): void }
}

export interface AssuranceDomainPack {
  readonly id: string
  readonly version?: string
  readonly digest?: string
  readonly partitioner?: {
    partition(input: Record<string, unknown>): { partition?: unknown; facts?: Record<string, unknown>[] }
  } | null
  readonly gateEvaluator?: {
    evaluate(input: Record<string, unknown>): { findings?: Record<string, unknown>[]; metrics?: Record<string, unknown> }
  } | null
  readonly isVerificationCall?: ((call: Record<string, unknown>) => boolean) | null
  readonly metadata?: Record<string, unknown>
}

export interface UnitFlowHost {
  readonly id: string
  readonly version?: string | null
  readonly platform?: string | null
  readonly protocol: { readonly major: 1; readonly minor: number }
  readonly capabilities?: HostCapabilities
  readonly storage: StoragePort
  readonly llm: LlmPort
  readonly tools: ToolsPort
  readonly workspace: WorkspacePort
  readonly session: SessionPort
  readonly ui?: UiPort
  readonly env: EnvPort
  readonly roleHandoff?: RoleHandoffPort
  readonly assurance?: AssuranceDomainPack
}

export function negotiateCapabilities(host: UnitFlowHost): Readonly<Required<HostCapabilities>>
export function bindHost(host: UnitFlowHost): Readonly<UnitFlowHost & { capabilities: Readonly<Required<HostCapabilities>> }>
