// SPDX-License-Identifier: GPL-3.0-only
import { createHash, randomUUID } from 'node:crypto'
import { z } from 'zod'
import { canonical, digest } from 'unitflow-core/graph'
import { needsReleaseUpdate, installedGraphRelease } from 'unitflow-core/compatibility'
import { isHierarchical } from 'unitflow-core/hierarchy'
import { workflowLimitsSchema } from 'unitflow-core/limits'
import { bindHost } from '../../protocol.mjs'
import { UnitFlowCore, fail } from '../core.mjs'
import { GRAPH_COMMIT_RECORD } from '../graph-presence.mjs'
import { acceptanceEnabled, archiveCorrectionInput, CORRECTION_SOURCE_TOOL } from '../acceptance-protocol.mjs'
import { originalUserTaskContract } from '../unit-roles.mjs'
import { activeOriginRevision, suspensionSource } from '../suspension.mjs'
import {
  RequestContract,
  executionInstructions,
  deepFreeze,
  taskPrompt,
  toolFingerprint,
  wireTools
} from '../execution/request-policy.mjs'
import { DirectJournal, SEARCH_DESCRIPTION, SEARCH_PARAMETERS } from '../execution/direct-journal.mjs'
import { runDurableLoop } from '../execution/durable-loop.mjs'
import { recoverDirectCheckpoint } from '../execution/recovery.mjs'
import {
  ROLE_HANDOFF_SUSPENDED,
  isRoleHandoffSuspended,
  assertExternalDeliveryEnvelope,
  buildRoleHandoffPause,
} from './role-handoff.mjs'
import { requestParameters, measureInput, resolveReasoningPolicy } from '../execution/api-protocol.mjs'
import { COMPACTION_INSTRUCTION, directContextWindow, nativeCompactSpec } from '../execution/compaction-policy.mjs'
import { imageReadInstruction, imageWindowPayload } from '../execution/image-window.mjs'
import { TOOL_ERROR_POLICY_SERVICE } from '../policies/tool-error-policy.mjs'
import { ROLE_MODELS_SERVICE, bindRoleModel, roleReasoningSource } from '../policies/role-models.mjs'
import {
  hostExecutionConfig,
  createRolePolicies,
  getResolvedRolePolicy,
  bindResolvedRolePolicy,
  resolveRolePolicy,
  inlineRolePolicySchema
} from '../policies/role-configuration.mjs'
import {
  ROLE_PROMPTS_SERVICE,
  ROLE_TOOLS_SERVICE,
  rolePrompt,
  roleTools,
  roleScope,
  unitBindingTools,
  assertPreloadBudget
} from '../policies/role-policy.mjs'
import { INHERITED_REPORT_READER, chooseRoleEvidence, inheritedReportCandidate } from '../policies/role-input-index.mjs'
import { rolePressureTokens } from '../policies/role-context.mjs'
import { validateCleanSlateS0Bundle, validateCleanSlateAuthorityMatch } from './candidate-snapshot-store.mjs'
import {
  executionMaterial,
  materialBundle,
  materialView,
  materialLimit,
  localSourceSchema,
  readLocalSource,
  safeReadArchiveSource,
  safeSearchArchiveSources
} from '../policies/context-budget.mjs'
import { executionReportDraft, EXECUTION_REPORT_TOOLS, EXECUTION_REPORT_TOOLS_V3, EXECUTION_REPORT_TOOLS_V3_EXCLUSIVE } from '../evidence/execution-report-tools.mjs'
import { AssuranceKernel } from '../evidence/assurance-kernel.mjs'
import {
  DIRECTORY_SNAPSHOT_TOOL,
  DIRECTORY_SNAPSHOT_DESCRIPTION,
  DIRECTORY_SNAPSHOT_SCHEMA,
  issueDirectorySnapshot
} from '../evidence/directory-digest.mjs'
import { draftsFor } from '../rules/rule-editor.mjs'
import { ROLE_DIRECTORY, roleSession, pinRoleSession } from '../workflow/roles.mjs'
import { priorScriptSettings, priorScriptVariants } from '../workflow/script-recovery.mjs'
import { FLOW_SERVICE, flowSettings, WorkflowRuntime, createFlowRegistry } from '../workflow/runtime.mjs'
import { isUnitFlow, enterUnit } from '../workflow/boundaries.mjs'
import { restricted, projectInput } from '../workflow/visibility.mjs'
import { indexWorker } from '../workflow/materials.mjs'
import { rootApproval } from '../workflow/root-entry.mjs'
import { applicableGuidance } from './guidance-state.mjs'
import { reconcileActive, collectOrphans } from './administration.mjs'
import { revisionPolicySchema } from './revision.mjs'
import { reviseWorkflow, revisionRecoveryState, abandonRevisionRole } from './revision-runtime.mjs'
import {
  continueSupervision,
  superviseResult,
  supervisionAuthority,
  assertAuthority,
  executionFacts
} from './supervision-runtime.mjs'
import { beginHierarchyBlockage, routeReadyUnit } from './hierarchy-runtime.mjs'
import { handleBlockage } from './blockage-runtime.mjs'
import { FalsificationLedger } from './falsification-ledger.mjs'

const encoder = new TextEncoder()
const utf8Bytes = text => encoder.encode(String(text ?? '')).byteLength
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex')

function sessionIdOf(agentOrSessionId) {
  if (typeof agentOrSessionId === 'string') return agentOrSessionId
  return agentOrSessionId?.session?.id ?? agentOrSessionId?.id ?? null
}

function joinKey(...parts) {
  return parts
    .filter(part => typeof part === 'string' && part.length > 0)
    .map(part => part.replaceAll('\\', '/').replace(/^\/+|\/+$/g, ''))
    .filter(Boolean)
    .join('/')
}

const directConfigSchema = z.object({
  agentlessTools: z.array(z.string()).refine(values => new Set(values).size === values.length).default([]),
  runtime: z.record(z.string(), z.unknown()).optional(),
  durable: z.boolean().default(false),
  tracePayloads: z.enum(['inline', 'references']).default('inline'),
  maxJournalBytes: z.null().default(null),
  contextWindow: z.number().int().min(131072).max(1048576).optional(),
  compaction: z.union([
    z.object({
      strategy: z.literal('dsh-native'),
      contextWindow: z.number().int().min(131072).max(1048576),
      instruction: z.string().trim().min(1).max(16384).optional(),
    }).strict(),
    z.object({
      triggerCharacters: z.number().int().min(1024).max(256000),
      retainRecentExchanges: z.number().int().min(0).max(4).default(0),
      maxCompactions: z.number().int().min(1).max(8).default(4),
      maxCheckpointCharacters: z.number().int().min(1024).max(64000).default(12000),
    }).strict(),
  ]).optional(),
  maxRequestBytes: z.number().int().positive().nullable().default(null),
  maxResponseBytes: z.number().int().positive().nullable().default(null),
  streamIdleTimeoutMs: z.number().int().min(1).max(2147483647).optional(),
  reserveFinalReport: z.boolean().default(false),
}).passthrough()

const coreCurrentConfig = z.object({
  storageFormat: z.string().optional(),
  projectRoot: z.string().default('.'),
  storageRoot: z.string().optional(),
  directory: z.string().default('workflow'),
  enabled: z.boolean().default(true),
  workflowFlows: flowSettings.optional(),
  rolePolicyFile: z.string().trim().min(1).optional(),
  rolePolicy: inlineRolePolicySchema.optional(),
  workflowLimits: workflowLimitsSchema,
  hierarchy: z.object({ maxGroupDepth: z.number().int().positive() }).strict().optional(),
  provider: z.string().min(1).default('default'),
  model: z.string().min(1).default('default'),
  transport: z.enum(['native-guarded', 'direct']).default('direct'),
  direct: directConfigSchema.optional(),
  systemPrompt: z.string().min(1).default('You are a UnitFlow execution worker.'),
  allowedTools: z.array(z.string()).default([]),
  exposeControlTools: z.boolean().default(true),
  interaction: z.object({
    mode: z.enum(['interactive', 'host']).default('host'),
    orchestration: z.boolean().default(true),
    commandMode: z.literal('full').optional(),
  }).strict().default({ mode: 'host', orchestration: true }),
  supervision: z.boolean().default(false),
  maxWorkReturns: z.number().int().min(0).max(20).optional(),
  preplanningAcceptance: z.boolean().optional(),
  unitFinalReport: z.boolean().default(true),
  supervisionContext: z.enum(['reports', 'legacy']).default('reports'),
  revision: z.object({
    policy: revisionPolicySchema,
    maxOutputTokens: z.number().int().min(1).max(393216).default(8192),
  }).strict().optional(),
  interop: z.object({
    enabled: z.literal(true).default(true),
    workflowId: z.string().regex(/^[a-z][a-z0-9_-]{0,79}$/).optional(),
  }).strict().default({ enabled: true }),
  maxInputTokens: z.number().int().min(1).max(1000000).optional(),
  maxOutputTokens: z.number().int().min(1).max(393216).default(512),
  maxRequestsPerTask: z.number().int().min(1).max(256).nullable().default(4),
  timeoutMs: z.number().int().min(10).max(1800000).nullable().default(10000),
  closeout: z.object({
    protocol: z.enum(['legacy', 'semantic-claim-v2']).default('legacy'),
  }).strict().optional(),
  v3Dynamics: z.object({
    visibilityProfile: z.enum(['legacy', 'strict-v3']).optional(),
    autoCompileReport: z.boolean().optional(),
    exclusiveSemanticClaim: z.boolean().optional(),
    enablePreAuditPartition: z.boolean().optional(),
    sixStateTerminalGate: z.boolean().optional(),
    parallelReadTools: z.boolean().optional(),
    fastSingleLeafEntry: z.boolean().optional(),
    candidateSnapshots: z.boolean().optional(),
    falsificationLedger: z.boolean().optional(),
    adaptiveFission: z.boolean().optional(),
    deterministicTaskReporter: z.boolean().optional(),
    hardAuditGate: z.boolean().optional(),
    reworkStrategy: z.enum(['in-place', 'clean-slate-select']).optional(),
    cleanSlateRetryIncludeObjections: z.boolean().optional(),
    cleanSlateSelectorIncludeChallenges: z.boolean().optional(),
    cleanSlateForcedSlotOrder: z.enum(['S0_FIRST', 'S1_FIRST']).nullable().optional(),
    requireExportReconciliation: z.boolean().optional(),
    requireIntermediateExport: z.boolean().optional(),
    maxWorkflowSplits: z.number().int().min(0).max(8).optional(),
    taskBudgetUsd: z.number().positive().optional(),
    finalRevalidationReserveUsd: z.number().nonnegative().optional(),
  }).strict().optional(),
}).strict().superRefine((config, ctx) => {
  if (config.interaction.mode === 'interactive' && config.transport !== 'direct')
    ctx.addIssue({ code: 'custom', message: 'Interactive graph selection requires the direct route; native-guarded is a host-only development comparison' })
  if (config.transport !== 'direct' && [config.maxRequestsPerTask, config.timeoutMs].includes(null))
    ctx.addIssue({ code: 'custom', message: 'Explicitly disabled extra limits require the direct route' })
  if (config.direct?.reserveFinalReport && config.maxRequestsPerTask === null)
    ctx.addIssue({ code: 'custom', message: 'A reserved final request requires a finite request limit' })
  if (config.direct?.tracePayloads === 'references' && !config.direct.durable)
    ctx.addIssue({ code: 'custom', message: 'Referenced trace payloads require durable request storage' })
  if (config.transport === 'direct' && !config.direct)
    ctx.addIssue({ code: 'custom', message: 'Direct transport requires a direct configuration section' })
  if (config.supervision && (config.transport !== 'direct' || !config.direct?.durable || !config.revision))
    ctx.addIssue({ code: 'custom', message: 'Supervision requires the durable direct route and a revision policy' })
  if (config.direct?.agentlessTools.some(name => !config.allowedTools.includes(name)))
    ctx.addIssue({ code: 'custom', message: 'Direct agentless tools must be a subset of host allowedTools' })
  if (config.exposeControlTools && config.transport !== 'direct')
    ctx.addIssue({ code: 'custom', message: 'Controller tools require the direct route' })
  if (config.direct?.compaction?.strategy === 'dsh-native' && !config.direct.durable)
    ctx.addIssue({ code: 'custom', message: 'Native compaction requires durable request and archive storage' })
  const runtimeModules = Array.isArray(config.direct?.runtime?.modules) ? config.direct.runtime.modules : []
  if (config.direct?.compaction && config.direct.compaction.strategy !== 'dsh-native' && (!config.direct.durable || !runtimeModules.includes('state')
      || !config.allowedTools.includes('dynamic_context_source_read')))
    ctx.addIssue({ code: 'custom', message: 'Compaction requires durability, the state module and an explicitly allowed source reader' })
  if (config.direct?.compaction && config.direct.compaction.maxCheckpointCharacters >= config.direct.compaction.triggerCharacters)
    ctx.addIssue({ code: 'custom', message: 'Checkpoint limit must be smaller than the history trigger' })
  if (config.maxInputTokens && config.transport !== 'direct')
    ctx.addIssue({ code: 'custom', message: 'Explicit input token budgets require the direct meter port' })
})

// Profiles from older packages may still contain retired quotas.
export const coreConfigSchema = z.preprocess(input => {
  if (!input || typeof input !== 'object') return input
  const { maxLeafTasks, maxStateBytes, maxContextCharacters, maxReportCharacters, dynamicContextMaxBytes, ...config } = input
  const workflowLimits = {
    ...(config.hierarchy ? { maxDepth: config.hierarchy.maxGroupDepth } : {}),
    ...(dynamicContextMaxBytes === undefined ? {} : { dynamicMaterialBytes: dynamicContextMaxBytes }),
    ...config.workflowLimits,
  }
  const normalized = { ...config, workflowLimits }
  if (normalized.closeout?.protocol === 'semantic-claim-v2') {
    normalized.v3Dynamics = {
      ...(normalized.v3Dynamics ?? {}),
      autoCompileReport: true,
      exclusiveSemanticClaim: true,
    }
  }
  if (normalized.direct) {
    normalized.direct = { ...normalized.direct, maxJournalBytes: null }
    for (const key of ['runtime', 'compaction', 'thinking']) if (normalized.direct[key] === null) delete normalized.direct[key]
  } else if (normalized.direct === null) delete normalized.direct
  if (normalized.revision === null) delete normalized.revision
  return normalized
}, coreCurrentConfig)

export const validateCoreConfig = input => coreConfigSchema.parse(input)

function meterIdentity(meter) {
  if (!meter) return null
  if (typeof meter.measure === 'function') {
    return {
      version: meter.version,
      implementation: sha256(Function.prototype.toString.call(meter.measure)),
      observer: meter.observe ? sha256(Function.prototype.toString.call(meter.observe)) : null,
      ...(meter.configurationFingerprint === undefined ? {} : { configurationFingerprint: meter.configurationFingerprint }),
    }
  }
  if (typeof meter.measureInput === 'function' || typeof meter.fingerprint === 'function') {
    const fp = meter.fingerprint?.() ?? null
    return fp ? { fingerprint: fp } : null
  }
  return null
}

function hashExecutionConfig(config, meter, implementation) {
  const {
    workflowLimits: { maxUnits, maxDepth, ...materialLimits } = {},
    host: _host,
    readFile: _readFile,
    resolvePath: _resolvePath,
    resolvedPolicy: _resolvedPolicy,
    ...rest
  } = config
  const executionConfig = { ...rest, workflowLimits: materialLimits }
  return digest({
    config: JSON.parse(JSON.stringify(executionConfig)),
    meter: meterIdentity(meter),
    code: implementation ?? installedGraphRelease().pluginVersions,
  })
}

export function durableConfigHash(config, meter, implementation, legacy = Array.isArray(implementation), options = {}) {
  return hashExecutionConfig(legacy ? priorScriptSettings(config) : hostExecutionConfig(config, false, options), meter, implementation)
}

export function checkCheckpointRelease(checkpoint, installed, versionFallback) {
  if (Object.hasOwn(checkpoint, 'workflowCompatibilityEpoch')) {
    needsReleaseUpdate(checkpoint, installed)
    return
  }
  const expected = Object.hasOwn(checkpoint, 'pluginVersions') ? checkpoint.pluginVersions : versionFallback
  if (expected !== undefined && canonical(expected) !== canonical(installed.pluginVersions)) {
    fail('DIRECT_RESUME_CONFIGURATION_CHANGED', {
      path: '/continuation/pluginVersions',
      expected,
      observed: installed.pluginVersions,
      reason: 'An untagged checkpoint requires the exact saved versions for its first admission.',
    })
  }
}

function matchesLegacyConfig(saved, config, meter, implementation, options = {}) {
  return (!Array.isArray(implementation) && hashExecutionConfig(hostExecutionConfig(config, true, options), meter, implementation) === saved)
    || priorScriptVariants(config).some(prior => durableConfigHash(prior, meter, implementation, true, options) === saved)
}

async function indexInheritedReports({ assembly, config, host, route, meter, journal, signal, schemas }) {
  const candidate = inheritedReportCandidate(assembly.inheritedReports)
  if (!candidate) return { decision: { mode: 'inline', basis: 'no-savings' } }
  const visualEvidenceToolId = host.tools.catalog()?.visualEvidenceToolId ?? null
  const extraParams = requestParameters(config, route)
  const payload = value => ({
    ...(config.direct?.generation ?? {}),
    ...extraParams,
    model: config.model,
    messages: [{ role: 'system', content: config.systemPrompt }, { role: 'user', content: taskPrompt(value) }],
    tools: wireTools(schemas),
    max_tokens: config.maxOutputTokens,
    stream: true,
    stream_options: { include_usage: true },
  })
  const prepare = async value => {
    if (typeof host.llm.prepareRequest === 'function') {
      return host.llm.prepareRequest(value, { route, config, signal })
    }
    return imageWindowPayload(value, { visualEvidenceToolId })
  }
  const full = payload(assembly)
  const index = { archiveId: '0'.repeat(64), cards: candidate.cards }
  const indexed = payload({ ...assembly, inheritedReportIndex: index })
  const fullWire = await prepare(full)
  const indexedWire = await prepare(indexed)
  const window = directContextWindow(config, route)
  const pressure = config.direct?.compaction?.strategy === 'dsh-native'
    ? nativeCompactSpec(window, config.maxOutputTokens).thresholdTokens
    : window ? window - config.maxOutputTokens : Infinity
  const threshold = Math.min(pressure, config.maxInputTokens ?? Infinity)
  const metering = meter ?? host.llm.metering
  const decision = await chooseRoleEvidence({
    full,
    indexed,
    dynamicMaterialBytes: materialLimit(config),
    threshold: Number.isFinite(threshold) ? threshold : null,
    maxRequestBytes: config.direct?.maxRequestBytes ?? null,
    fullBytes: utf8Bytes(JSON.stringify(fullWire)),
    indexedBytes: utf8Bytes(JSON.stringify(indexedWire)),
    measure: async value => rolePressureTokens(
      value,
      await measureInput(metering, value === full ? fullWire : indexedWire, signal),
      undefined,
      metering,
      { visualEvidenceToolId },
    ),
  })
  if (decision.mode === 'inline') return { decision }
  const archive = journal.archive(candidate.messages)
  return {
    decision: { ...decision, indexedReports: candidate.cards.length },
    index: { ...index, archiveId: archive.id },
  }
}

function buildCoreRuntimeTools(engine, { assembly, journal, localSource, trace, signal }) {
  const tools = []
  const want = name => assembly.tools.includes(name)
  if (localSource && want(localSource)) {
    tools.push({
      ...localSourceSchema,
      execute: args => readLocalSource(journal, assembly, args),
    })
  } else if (journal) {
    if (want('dynamic_context_source_read')) {
      tools.push({
        name: 'dynamic_context_source_read',
        description: 'Read a UTF-16 slice from an archived execution material or history entry owned by this attempt.',
        parameters: {
          type: 'object',
          additionalProperties: false,
          required: ['archive_id', 'message_index'],
          properties: {
            archive_id: { type: 'string' },
            message_index: { type: 'integer', minimum: 0 },
            field: { type: 'string', enum: ['content', 'tool_calls', 'reasoning_content'] },
            offset: { type: 'integer', minimum: 0 },
            length: { type: 'integer', minimum: 1 },
          },
        },
        execute: args => safeReadArchiveSource(journal, args),
      })
    }
    if (want('dynamic_context_source_search')) {
      tools.push({
        name: 'dynamic_context_source_search',
        description: SEARCH_DESCRIPTION,
        parameters: SEARCH_PARAMETERS,
        execute: args => safeSearchArchiveSources(journal, args),
      })
    }
  }
  if (want('dynamic_context_shared_read')) {
    tools.push({
      name: 'dynamic_context_shared_read',
      description: 'Read the latest or specified revision of a bound mutable shared context node by its actual node ID.',
      parameters: {
        type: 'object',
        additionalProperties: false,
        required: ['id'],
        properties: {
          id: { type: 'string', minLength: 1 },
          revision: { type: 'integer', minimum: 1 },
        },
      },
      execute: (args, ctx) => engine.graph.sharedContext(
        assembly,
        { id: args.id, revision: args.revision },
        ctx?.callId,
        trace.executionSegment,
        { excludeInitialSegmentSharedContext: Boolean(trace?.cleanSlateRetry || assembly?.correction?.mode === 'clean-slate-retry') },
      ),
    })
  }
  if (want('dynamic_context_shared_update')) {
    tools.push({
      name: 'dynamic_context_shared_update',
      description: 'Publish a new revision of a bound mutable shared context node by its actual node ID.',
      parameters: {
        type: 'object',
        additionalProperties: false,
        required: ['id', 'content'],
        properties: {
          id: { type: 'string', minLength: 1 },
          content: { type: 'string', minLength: 1 },
          reason: { type: 'string', minLength: 1 },
        },
      },
      execute: (args, ctx) => engine.graph.sharedContext(
        assembly,
        args,
        ctx?.callId ?? `shared_${randomUUID()}`,
        trace.executionSegment,
        { excludeInitialSegmentSharedContext: Boolean(trace?.cleanSlateRetry || assembly?.correction?.mode === 'clean-slate-retry') },
      ),
    })
  }
  if (want(DIRECTORY_SNAPSHOT_TOOL)) {
    tools.push({
      name: DIRECTORY_SNAPSHOT_TOOL,
      description: DIRECTORY_SNAPSHOT_DESCRIPTION,
      parameters: DIRECTORY_SNAPSHOT_SCHEMA,
      execute: args => issueDirectorySnapshot(engine.host, args.path, signal),
    })
  }
  return tools
}

/**
 * Host-independent recursive unit workflow engine driven strictly by Host Protocol v1.
 */
function createCleanSlateAuthorityJournal(blobs, key, { disabled = false } = {}) {
  const canPersist = !disabled && Boolean(blobs && typeof blobs.writeBytes === 'function')
  const load = () => {
    if (!disabled && blobs && typeof blobs.exists === 'function' && typeof blobs.readText === 'function' && blobs.exists(key)) {
      try {
        const parsed = JSON.parse(blobs.readText(key))
        if (parsed && typeof parsed === 'object' && parsed.v === 1) {
          return {
            v: 1,
            attempts: parsed.attempts && typeof parsed.attempts === 'object' ? parsed.attempts : {},
            tournaments: parsed.tournaments && typeof parsed.tournaments === 'object' ? parsed.tournaments : {},
          }
        }
      } catch {
        return { v: 1, attempts: {}, tournaments: {}, corrupted: true }
      }
    }
    return { v: 1, attempts: {}, tournaments: {} }
  }
  let state = load()
  const persist = () => {
    if (!canPersist) return
    blobs.writeBytes(key, new TextEncoder().encode(JSON.stringify(state) + '\n'), { replace: true })
  }
  const attemptKeyOf = (taskId, attemptId) => `${taskId}:${attemptId ?? ''}`
  return {
    get corrupted() { return Boolean(state.corrupted) },
    getAttempt(taskId, attemptId = null) {
      if (!taskId) return null
      const rec = state.attempts[attemptKeyOf(taskId, attemptId)] ?? null
      return rec ? structuredClone(rec) : null
    },
    recordS0(taskId, attemptId, data = {}) {
      if (!taskId) return false
      const akey = attemptKeyOf(taskId, attemptId)
      const prev = state.attempts[akey]
      if (prev?.tournament?.frozenTournamentId) return false
      state.attempts[akey] = {
        taskId: String(taskId),
        attemptId: attemptId ? String(attemptId) : null,
        generation: Math.max(1, (prev?.generation ?? 0) + 1),
        s0TraceSha256: data.s0TraceSha256 ?? prev?.s0TraceSha256 ?? null,
        s0DeclarationDigest: data.s0DeclarationDigest ?? prev?.s0DeclarationDigest ?? null,
        s0SnapshotIdentity: data.s0SnapshotIdentity ?? prev?.s0SnapshotIdentity ?? null,
        s0BundleSeal: data.s0BundleSeal ?? prev?.s0BundleSeal ?? null,
        s0RepairGeneration: prev?.s0RepairGeneration ?? 0,
        exportReconciliationRequired: Boolean(prev?.exportReconciliationRequired || data.exportReconciliationRequired),
        intermediateExportRequired: Boolean(prev?.intermediateExportRequired || data.intermediateExportRequired),
      }
      persist()
      return true
    },
    recordTournamentFreeze(taskId, attemptId, data = {}) {
      if (!taskId || !data?.frozenTournamentId) return false
      const akey = attemptKeyOf(taskId, attemptId)
      const prev = state.attempts[akey] ?? {
        taskId: String(taskId),
        attemptId: attemptId ? String(attemptId) : null,
        generation: 1,
        s0RepairGeneration: 0,
        exportReconciliationRequired: false,
        intermediateExportRequired: false,
      }
      if (prev.tournament?.frozenTournamentId && prev.tournament.frozenTournamentId !== data.frozenTournamentId) {
        return false
      }
      const tid = String(data.frozenTournamentId)
      const prevT = state.tournaments[tid]
      const minProbeUsage = Math.max(prev.tournament?.minProbeUsage ?? 0, prevT?.minProbeUsage ?? 0)
      const provenanceFailed = Boolean(prev.tournament?.provenanceFailed || prevT?.provenanceFailed || data.provenanceFailed)
      prev.generation = (prev.generation ?? 0) + 1
      prev.exportReconciliationRequired = Boolean(prev.exportReconciliationRequired || data.exportReconciliationRequired)
      prev.intermediateExportRequired = Boolean(prev.intermediateExportRequired || data.intermediateExportRequired)
      if (data.s0BundleSeal && (!prev.s0BundleSeal || data.policyPromoted === true)) {
        prev.s0BundleSeal = data.s0BundleSeal
      }
      prev.tournament = {
        frozenTournamentId: tid,
        slotOrder: Array.isArray(data.slotOrder) ? [...data.slotOrder] : prev.tournament?.slotOrder ?? null,
        s0SnapshotIdentity: data.s0SnapshotIdentity ?? prev.tournament?.s0SnapshotIdentity ?? prev.s0SnapshotIdentity ?? null,
        s1SnapshotIdentity: data.s1SnapshotIdentity ?? prev.tournament?.s1SnapshotIdentity ?? null,
        frozenTournamentSeal: data.frozenTournamentSeal ?? prev.tournament?.frozenTournamentSeal ?? null,
        minProbeUsage,
        provenanceFailed,
        reviewGeneration: prev.tournament?.reviewGeneration ?? 0,
        consumedReviewRunIds: prev.tournament?.consumedReviewRunIds ?? [],
      }
      state.attempts[akey] = prev
      state.tournaments[tid] = { attemptKey: akey, minProbeUsage, provenanceFailed }
      persist()
      return true
    },
    promotePolicies(taskId, attemptId, { exportReconciliationRequired = false, intermediateExportRequired = false, s0BundleSeal = null, frozenTournamentSeal = null } = {}) {
      if (!taskId) return false
      const akey = attemptKeyOf(taskId, attemptId)
      const prev = state.attempts[akey]
      if (!prev) return false
      let changed = false
      if (exportReconciliationRequired && !prev.exportReconciliationRequired) {
        prev.exportReconciliationRequired = true
        changed = true
      }
      if (intermediateExportRequired && !prev.intermediateExportRequired) {
        prev.intermediateExportRequired = true
        changed = true
      }
      if (s0BundleSeal && prev.s0BundleSeal !== s0BundleSeal) {
        prev.s0BundleSeal = s0BundleSeal
        changed = true
      }
      if (frozenTournamentSeal && prev.tournament && prev.tournament.frozenTournamentSeal !== frozenTournamentSeal) {
        prev.tournament.frozenTournamentSeal = frozenTournamentSeal
        changed = true
      }
      if (changed) {
        prev.generation = (prev.generation ?? 0) + 1
        persist()
      }
      return changed
    },
    recordS0Repair(taskId, attemptId, { s0DeclarationDigest, s0BundleSeal, s0RepairGeneration, consumedReviewRunId = null } = {}) {
      if (!taskId) return false
      const akey = attemptKeyOf(taskId, attemptId)
      const prev = state.attempts[akey]
      if (!prev) return false
      prev.generation = (prev.generation ?? 0) + 1
      if (s0DeclarationDigest) prev.s0DeclarationDigest = s0DeclarationDigest
      if (s0BundleSeal) prev.s0BundleSeal = s0BundleSeal
      if (Number.isSafeInteger(s0RepairGeneration) && s0RepairGeneration > (prev.s0RepairGeneration ?? 0)) {
        prev.s0RepairGeneration = s0RepairGeneration
      }
      if (consumedReviewRunId && prev.tournament) {
        if (!prev.tournament.consumedReviewRunIds.includes(consumedReviewRunId)) {
          prev.tournament.consumedReviewRunIds.push(consumedReviewRunId)
        }
      }
      persist()
      return true
    },
    recordProbeUsage(tournamentId, count) {
      if (!tournamentId || !Number.isSafeInteger(count) || count < 0) return false
      const tid = String(tournamentId)
      const cur = state.tournaments[tid] ?? { attemptKey: null, minProbeUsage: 0, provenanceFailed: false }
      const next = Math.max(cur.minProbeUsage ?? 0, count)
      cur.minProbeUsage = next
      state.tournaments[tid] = cur
      if (cur.attemptKey && state.attempts[cur.attemptKey]?.tournament) {
        state.attempts[cur.attemptKey].tournament.minProbeUsage = Math.max(
          state.attempts[cur.attemptKey].tournament.minProbeUsage ?? 0,
          next,
        )
      }
      persist()
      return true
    },
    getMinProbeUsage(tournamentId) {
      if (!tournamentId) return 0
      return state.tournaments[String(tournamentId)]?.minProbeUsage ?? 0
    },
    markProvenanceFailed(tournamentId, detail = {}) {
      if (!tournamentId) return false
      const tid = String(tournamentId)
      const cur = state.tournaments[tid] ?? {
        attemptKey: detail?.taskId ? attemptKeyOf(detail.taskId, detail.attemptId) : null,
        minProbeUsage: 0,
        provenanceFailed: false,
      }
      cur.provenanceFailed = true
      state.tournaments[tid] = cur
      for (const att of Object.values(state.attempts)) {
        if (att?.tournament?.frozenTournamentId === tid || (detail?.taskId && att?.taskId === String(detail.taskId) && (!detail.attemptId || att.attemptId === String(detail.attemptId)))) {
          if (att.tournament) att.tournament.provenanceFailed = true
        }
      }
      persist()
      return true
    },
    isProvenanceFailed(tournamentId) {
      if (!tournamentId) return false
      return Boolean(state.tournaments[String(tournamentId)]?.provenanceFailed)
    },
    clearAttempt(taskId, attemptId = null) {
      if (!taskId) return false
      const akey = attemptKeyOf(taskId, attemptId)
      if (!Object.hasOwn(state.attempts, akey)) return false
      delete state.attempts[akey]
      persist()
      return true
    },
  }
}

export class UnitFlowEngine {
  constructor({ host, config = {}, roleRegistries = {}, toolErrorPolicy, workflowId, unitWorkflowVersion, template = false, resolvedPolicy: explicitResolvedPolicy } = {}) {
    this.host = bindHost(host)
    const preResolvedPolicy = getResolvedRolePolicy(config)
      ?? explicitResolvedPolicy
      ?? roleRegistries?.resolvedPolicy
      ?? (config && typeof config === 'object' ? config.resolvedPolicy : undefined)
    const configInput = config && typeof config === 'object' && Object.hasOwn(config, 'resolvedPolicy')
      ? (() => { const { resolvedPolicy: _rp, ...rest } = config; return rest })()
      : config
    const executionConfig = validateCoreConfig(configInput)
    const resolvedPolicy = preResolvedPolicy
      ?? resolveRolePolicy(executionConfig, { host: this.host, readFile: this.host.env.readPolicyFile })
    if (executionConfig.rolePolicy && canonical(executionConfig.rolePolicy) === canonical(resolvedPolicy)) {
      executionConfig.rolePolicy = resolvedPolicy
    }
    this.config = deepFreeze(executionConfig)
    bindResolvedRolePolicy(this.config, resolvedPolicy)
    hostExecutionConfig(this.config, false, { host: this.host, readFile: this.host.env.readPolicyFile, resolvedPolicy })
    const prompts = roleRegistries.prompts
    const tools = roleRegistries.tools
    const errors = toolErrorPolicy ?? roleRegistries.errors
    const models = roleRegistries.models
    const directories = [
      roleRegistries.directory,
      prompts?.directory,
      tools?.directory,
      models?.directory,
      errors?.directory,
    ].filter(Boolean)
    if (new Set(directories).size > 1) fail('ROLE_DIRECTORY_MISMATCH')
    const directory = directories[0]
    const fallback = prompts && tools && errors && models && directory
      ? null
      : createRolePolicies({ ...this.config, host: this.host, resolvedPolicy }, resolvedPolicy, directory)
    this.roleDirectory = directory ?? fallback.directory
    this.rolePrompts = prompts ?? fallback.prompts
    this.roleTools = tools ?? fallback.tools
    this.roleModels = models ?? fallback.models
    this.toolErrorPolicy = errors ?? fallback.errors
    const storageId = this.host.storage.identity?.() ?? this.config.directory
    this.workflowId = workflowId ?? this.config.interop.workflowId ?? `workflow_${digest(storageId).slice(0, 40)}`
    const blobs = this.host.storage?.blobs ?? null
    const assuranceKey = `assurance-kernel/${this.workflowId}.json`
    const persistAssurance = (!template && blobs && typeof blobs.writeBytes === 'function')
      ? snap => {
          // Fail closed on persistence write errors so live ledger/soft-block state never silently diverges from storage.
          blobs.writeBytes(assuranceKey, new TextEncoder().encode(JSON.stringify(snap) + '\n'), { replace: true })
        }
      : null
    let savedAssurance = null
    if (!template && blobs && typeof blobs.exists === 'function' && typeof blobs.readText === 'function' && blobs.exists(assuranceKey)) {
      try {
        savedAssurance = JSON.parse(blobs.readText(assuranceKey))
      } catch (err) {
        fail('KERNEL_ASSURANCE_SNAPSHOT_CORRUPT', { key: assuranceKey, cause: String(err?.message ?? err) })
      }
    }
    this.assuranceKernel = savedAssurance
      ? AssuranceKernel.restore(savedAssurance, { pack: this.host.assurance ?? null, onMutate: persistAssurance })
      : new AssuranceKernel({ pack: this.host.assurance ?? null, onMutate: persistAssurance })
    this._v3CandidateStore = null
    this.cleanSlateAuthorityJournal = createCleanSlateAuthorityJournal(
      blobs,
      `clean-slate-authority/${this.workflowId}.json`,
      { disabled: Boolean(template) },
    )
    this.v3FalsificationLedger = this.config?.v3Dynamics?.falsificationLedger === false
      ? null
      : new FalsificationLedger({ snapshotGeneration: 0 })
    this.workflow = new WorkflowRuntime(
      this,
      roleRegistries.flows ?? createFlowRegistry(this.config, { loadScript: this.host.env.loadScript }),
    )
    this.unitWorkflowVersion = unitWorkflowVersion
    this.template = Boolean(template)
    this.inputMeter = null
    this.reconciliationVerifier = null
    this.revisionAccounting = null
    this.workflowReleaseBlock = null
    this.controller = null
    this.interaction = null
    this.workflowControl = null
    this.activity = null
    this.pauseRequested = false
    try {
      if (!this.template) this.workflow.detach = this.workflow.registry.attach(this.workflow)
      if (!this.template && this.host.storage.hasFrozenRelease?.()) {
        try { this.admitWorkflowRelease() } catch (error) { if (!this.workflowReleaseBlock) throw error }
      }
      this.graph = new UnitFlowCore({ ...this.config, host: this.host })
    } catch (error) {
      this.workflow.close()
      throw error
    }
    this.busy = false
    this.closed = false
    this.current = null
    this.listeners = new Set()
    this.output = this.host.ui.streamOutput ?? null
  }

  get v3CandidateStore() {
    return this._v3CandidateStore
  }

  set v3CandidateStore(store) {
    this._v3CandidateStore = store ?? null
    if (this._v3CandidateStore && typeof this._v3CandidateStore.setAuthorityJournal === 'function') {
      this._v3CandidateStore.setAuthorityJournal(this.cleanSlateAuthorityJournal)
    }
  }

  controllerSessionId(sourceAgent = this.controller) {
    return sessionIdOf(sourceAgent)
  }

  effectiveMeter() {
    return this.inputMeter ?? (this.host.llm.metering?.measureInput ? this.host.llm.metering : null)
  }

  assertBase() {
    if (this.closed) fail('DYNAMIC_CONTEXT_RUNNER_CLOSED')
  }

  assertController(agent) {
    this.assertBase()
    if (this.config.interaction.mode === 'host') return
    const sessionId = sessionIdOf(agent)
    const controllerId = sessionIdOf(this.controller)
    if (
      !sessionId
      || (controllerId && sessionId !== controllerId)
      || !this.host.session.isController(sessionId)
      || (this.interaction && this.interaction.mode?.(agent) !== 'full')
    ) {
      fail('DYNAMIC_CONTEXT_FULL_MODE_REQUIRED')
    }
  }

  graphPresence(inspection) {
    const presence = typeof this.graph.store.recoveryPlan === 'function'
      ? this.graph.store.recoveryPlan(inspection)
      : (() => {
          const present = this.graph.read() !== null
          return { state: present ? 'READY' : 'NEVER_CREATED', previouslyCommitted: present, recoveryRequired: false, canRestore: false }
        })()
    const sessionId = this.controllerSessionId()
    if (
      presence.state === 'NEVER_CREATED'
      && sessionId
      && this.host.session.listRecords(sessionId, GRAPH_COMMIT_RECORD).some(row => row?.data?.workflowId === this.workflowId)
    ) {
      return { state: 'GRAPH_AND_WITNESS_LOST_AFTER_COMMIT', previouslyCommitted: true, recoveryRequired: true, canRestore: false }
    }
    return presence
  }

  graphSnapshot(options) {
    const inspection = typeof this.graph.store.inspect === 'function' ? this.graph.store.inspect(options) : undefined
    const graphPresence = this.graphPresence(inspection)
    return { graphPresence, state: graphPresence.recoveryRequired ? null : this.graph.read(inspection) }
  }

  assertWorkflowVersion(state) {
    if (this.unitWorkflowVersion !== 2) return
    if (
      (this.interaction && this.interaction.record?.(this.controller)?.unitWorkflowVersion !== 2)
      || (state && state.graph.state.plan.hierarchy?.version !== 2)
    ) {
      fail('LEGACY_WORKFLOW_UNSUPPORTED')
    }
  }

  checkInitialCheckpointRelease(installed) {
    if (!this.config.direct?.durable) return
    const state = this.graphSnapshot().state
    if (!state?.graph.state.active) return
    const runPrefix = this.activeRunPrefix(state)
    if (!this.host.storage.blobs.exists(joinKey(runPrefix, 'continuation', 'record-1.json'))) return
    const journal = DirectJournal.open(this.host.storage.blobs, runPrefix, { attemptId: state.graph.state.active.attemptId })
    const record = journal.latestCheckpoint()
    if (!record) return
    const saved = journal.readCheckpoint(record).state
    const fallback = !Object.hasOwn(saved, 'pluginVersions') && !Object.hasOwn(saved, 'workflowCompatibilityEpoch')
      ? this.host.env.legacyFallbackVersions?.()
      : undefined
    checkCheckpointRelease(saved, installed, fallback)
  }

  admitWorkflowRelease(installed, options) {
    try {
      installed ??= this.host.env.installedRelease()
      if (typeof this.host.storage.admitRelease === 'function') {
        this.host.storage.admitRelease(installed, {
          ...options,
          beforeFirstFreeze: () => this.checkInitialCheckpointRelease(installed),
        })
      } else {
        this.checkInitialCheckpointRelease(installed)
      }
      this.workflowReleaseBlock = null
    } catch (error) {
      if ([
        'WORKFLOW_COMPATIBILITY_EPOCH_MISMATCH',
        'WORKFLOW_PLUGIN_DOWNGRADE',
        'WORKFLOW_INVALID_FROZEN_RELEASE',
        'WORKFLOW_INVALID_COMPATIBILITY_EPOCH',
        'DIRECT_INVALID_PLUGIN_VERSION',
      ].includes(error.code)) {
        this.workflowReleaseBlock = { code: error.code, message: error.message, ...error.details }
      }
      throw error
    }
  }

  assertGraphEvidence() {
    if (this.graphPresence().recoveryRequired) fail('GRAPH_RECOVERY_REQUIRED')
    if (this.unitWorkflowVersion === 2) this.assertWorkflowVersion(this.graph.read())
  }

  async restoreGraphs({ sourceAgent, expectedWitnessChecksum, signal } = {}) {
    this.assertController(sourceAgent)
    signal?.throwIfAborted()
    this.admitWorkflowRelease()
    if (this.busy) fail('SERIAL_CONTEXT_RUN_IN_PROGRESS')
    this.busy = true
    let releaseDrain, lease
    this.drained = new Promise(resolve => { releaseDrain = resolve })
    try {
      if (this.config.direct?.durable) {
        if (!this.host.capabilities.durableLease || typeof this.host.storage.acquireLease !== 'function') {
          fail('DIRECT_DURABLE_LEASE_UNSUPPORTED')
        }
        lease = await this.host.storage.acquireLease('workflow', { purpose: 'restore-graphs' })
      }
      signal?.throwIfAborted()
      this.assertBase()
      if (typeof this.graph.store.restore !== 'function') fail('GRAPH_RESTORE_UNAVAILABLE')
      return this.graph.store.restore(expectedWitnessChecksum)
    } finally {
      await lease?.release?.()
      this.busy = false
      releaseDrain()
    }
  }

  subscribe(callback) {
    this.listeners.add(callback)
    return () => this.listeners.delete(callback)
  }

  registerInputMeter({ version, measure, observe, configurationFingerprint }) {
    if (this.busy || this.inputMeter || typeof version !== 'string' || !version.trim() || version.length > 128 || typeof measure !== 'function') {
      fail('DIRECT_INPUT_METER_REGISTRATION_INVALID')
    }
    if (observe !== undefined && typeof observe !== 'function') fail('DIRECT_INPUT_OBSERVER_INVALID')
    if (configurationFingerprint !== undefined && (typeof configurationFingerprint !== 'string' || !configurationFingerprint.trim())) {
      fail('DIRECT_INPUT_METER_FINGERPRINT_INVALID')
    }
    const meter = Object.freeze({
      version,
      measure,
      ...(observe ? { observe } : {}),
      ...(configurationFingerprint === undefined ? {} : { configurationFingerprint }),
    })
    this.inputMeter = meter
    return () => {
      if (this.busy) fail('DIRECT_INPUT_METER_IN_USE')
      if (this.inputMeter === meter) this.inputMeter = null
    }
  }

  registerReconciliationVerifier({ version, verify }) {
    if (this.closed || this.busy || this.reconciliationVerifier || typeof version !== 'string' || !version.trim() || version.length > 128 || typeof verify !== 'function') {
      fail('DIRECT_RECONCILIATION_VERIFIER_INVALID')
    }
    const verifier = Object.freeze({ version, verify })
    this.reconciliationVerifier = verifier
    return () => {
      if (this.busy) fail('DIRECT_RECONCILIATION_VERIFIER_IN_USE')
      if (this.reconciliationVerifier === verifier) this.reconciliationVerifier = null
    }
  }

  registerRevisionAccounting(adapter) {
    if (this.busy || this.revisionAccounting || typeof adapter?.beforeRequest !== 'function'
        || typeof adapter.afterResponse !== 'function' || typeof adapter.onFailure !== 'function') {
      fail('REVISION_ACCOUNTING_ADAPTER_INVALID')
    }
    this.revisionAccounting = adapter
    return () => {
      if (this.busy) fail('REVISION_ACCOUNTING_IN_USE')
      if (this.revisionAccounting === adapter) this.revisionAccounting = null
    }
  }

  reconcileActive(request) {
    this.assertController(request?.sourceAgent)
    this.assertGraphEvidence()
    this.admitWorkflowRelease()
    return reconcileActive(this, request)
  }

  collectOrphans(request) {
    this.assertController(request?.sourceAgent)
    this.assertGraphEvidence()
    this.admitWorkflowRelease()
    return collectOrphans(this, request)
  }

  revise(request) {
    this.assertController(request?.sourceAgent)
    this.assertGraphEvidence()
    this.admitWorkflowRelease()
    return reviseWorkflow(this, request)
  }

  async continueSupervision(request) {
    this.assertController(request?.sourceAgent)
    const { graphPresence, state } = this.graphSnapshot()
    if (graphPresence.recoveryRequired) fail('GRAPH_RECOVERY_REQUIRED')
    this.assertWorkflowVersion(state)
    this.admitWorkflowRelease()
    if (this.workflowControl) return continueSupervision(this, request, state)
    await this.refreshUnitLimit()
    return continueSupervision(this, request)
  }

  async refreshUnitLimit() {
    const reader = this.readConfiguredUnitLimit
      ?? (this.host.capabilities.liveUnitLimit ? this.host.env.readLiveUnitLimit : null)
    if (typeof reader !== 'function') return
    if (this.busy || this.closed) fail('UNIT_LIMIT_UPDATE_BUSY')
    let maximum
    try { maximum = await reader() } catch {
      fail('UNIT_LIMIT_CONFIG_INVALID', {
        path: '/workflowLimits/maxUnits',
        reason: 'Check host workflowLimits.maxUnits configuration; it requires a positive integer.',
      })
    }
    if (this.busy || this.closed) fail('UNIT_LIMIT_UPDATE_BUSY')
    if (maximum !== undefined) this.graph.setMaxUnits(maximum)
  }

  handleBlockage(request) {
    this.assertController(request?.sourceAgent)
    this.assertGraphEvidence()
    this.admitWorkflowRelease()
    if (!isHierarchical(this.graph.read()?.graph.state.plan)) return handleBlockage(this, request)
    if (this.busy || this.closed) fail('HIERARCHY_BLOCKAGE_BUSY')
    if (!beginHierarchyBlockage(this, request)) return Promise.resolve({ status: 'WAITING_USER' })
    const state = this.graph.read()
    return continueSupervision(this, { ...request, expectedRevision: state.revision, checkpointChecksum: state.checksum })
  }

  revisionRecovery() {
    return this.busy ? [] : revisionRecoveryState(this)
  }

  abandonRevisionRole(request) {
    this.assertBase()
    this.assertGraphEvidence()
    this.admitWorkflowRelease()
    return abandonRevisionRole(this, request)
  }

  publish(type) {
    if (['paused', 'group-accepted', 'result-committed', 'task-reported'].includes(type)
        && this.host.capabilities.backupAtBoundary
        && typeof this.host.storage.backupAtBoundary === 'function') {
      void this.host.storage.backupAtBoundary(type).catch(error =>
        this.host.env.logger.warn('WORKFLOW_BACKUP_DEFERRED ' + (error?.code ?? error?.message)),
      )
    }
    this.host.ui.notify({ type, workflowId: this.workflowId })
    for (const callback of this.listeners) {
      try { callback({ type }) } catch (error) {
        this.host.env.logger.warn(`dynamic context listener failed: ${error?.code ?? error?.name}`)
      }
    }
  }

  supervisionStatus(state = this.graph.read()) {
    const control = state?.supervision
    if (!control) return null
    return {
      phase: control.phase,
      ...(control.hierarchy ? { hierarchy: structuredClone(control.hierarchy) } : {}),
      ...(control.finalReport ? { finalReport: structuredClone(control.finalReport.report) } : {}),
      ...(control.phase === 'READY' && !this.workflow?.detachedBoundary(state) ? {} : { checkpointChecksum: state.checksum, needsContinuation: true }),
      ...(control.feedback ? { feedback: control.feedback } : {}),
      outcomes: control.outcomes.map(row => ({
        taskId: row.taskId,
        attemptId: row.attemptId,
        revision: row.revision,
        outcome: row.result.outcome,
      })),
    }
  }

  status({ graphPresence, state } = this.graphSnapshot()) {
    if (this.workflowReleaseBlock) {
      return {
        transport: this.config.transport,
        revision: state?.revision ?? 0,
        graphPresence,
        busy: this.busy,
        closed: this.closed,
        legalNext: [],
        code: this.workflowReleaseBlock.code,
        workflowReleaseBlock: this.workflowReleaseBlock,
      }
    }
    if (graphPresence.recoveryRequired) {
      return {
        transport: this.config.transport,
        busy: this.busy,
        closed: this.closed,
        graphPresence,
        legalNext: [],
        recoveryRequired: true,
        code: 'GRAPH_RECOVERY_REQUIRED',
      }
    }
    return {
      transport: this.config.transport,
      revision: state?.revision ?? 0,
      graphPresence,
      busy: this.busy,
      closed: this.closed,
      taskGraph: this.graph.status(state),
      unitLimit: this.graph.unitLimit(state),
      ...(this.config.supervision ? { supervision: this.supervisionStatus(state) } : {}),
      contextVersion: state?.contexts.version ?? null,
      revisionRecovery: this.revisionRecovery(),
      reportStates: (state?.reports ?? []).map(report => ({
        taskId: report.taskId,
        task: state.graph.state.plan.nodes.find(node => node.id === report.taskId).key,
        contextVersion: report.contextVersion,
        validity: state.invalidatedReports?.includes(report.taskId) ? 'INVALIDATED' : 'UNVERIFIED',
      })),
      semanticAcceptance: 'NOT_EVALUATED',
      ...(this.config.direct?.durable ? { continuation: this.checkpointStatus(state) } : {}),
    }
  }

  activeRunPrefix(state) {
    const active = state?.graph?.state?.active
    if (!active) return null
    const base = active.attemptId
    return state?.supervision?.correction ? `${base}_${state.supervision.correction.id}` : base
  }

  activeRunBlobKey(state) { return this.activeRunPrefix(state) }
  activeRunDirectory(state) { return this.activeRunPrefix(state) }

  checkpointStatus(state = this.graph.read()) {
    const active = state?.graph.state.active
    if (!active || !this.config.direct?.durable) return null
    try {
      const journal = DirectJournal.open(this.host.storage.blobs, this.activeRunPrefix(state), {
        taskId: active.nodeId,
        attemptId: active.attemptId,
        contextVersion: state.contexts.version,
        owner: active.owner,
        graphRevision: activeOriginRevision(state),
      })
      const { head, checkpoint } = journal.inspectHead()
      return {
        phase: head?.phase ?? 'NO_CHECKPOINT',
        checksum: head?.checksum ?? null,
        resumablePhase: (!state.supervision || ['READY', 'REWORK_RESULT'].includes(state.supervision.phase)) && ['READY', 'PAUSED', 'REPORT_READY'].includes(head?.phase),
        recoverable: (!state.supervision || ['READY', 'REWORK_RESULT'].includes(state.supervision.phase)) && Boolean(checkpoint),
        ...(head?.data?.toolErrorBlock ? { toolErrorBlock: head.data.toolErrorBlock, requiresHumanResume: true } : {}),
        exclusiveLeaseRequired: true,
        storageBytes: journal.usage(),
        maxJournalBytes: this.config.direct.maxJournalBytes,
      }
    } catch (error) {
      return { phase: 'UNAVAILABLE', resumablePhase: false, error: error.code ?? 'DIRECT_CHECKPOINT_INVALID' }
    }
  }

  pauseActive({ expectedRevision } = {}) {
    this.assertBase()
    const { graphPresence, state } = this.graphSnapshot()
    if (graphPresence.recoveryRequired) fail('GRAPH_RECOVERY_REQUIRED')
    if (!this.config.direct?.durable || this.config.transport !== 'direct') fail('DIRECT_PAUSE_REQUIRES_DURABILITY')
    if (
      state?.revision !== expectedRevision
      || !this.busy
      || !this.current
      || (state.supervision && (!state.graph.state.active || !['READY', 'REWORK_RESULT'].includes(state.supervision.phase)))
    ) {
      fail('DIRECT_PAUSE_STALE_OR_NOT_RUNNING')
    }
    this.pauseRequested = true
    return { status: 'PAUSE_REQUESTED', boundary: 'after a complete model/tool exchange' }
  }

  checkSubmissionPolicy(proposal) {
    if (this.unitWorkflowVersion === 2 && proposal.taskGraph?.hierarchy?.version !== 2) fail('LEGACY_WORKFLOW_UNSUPPORTED')
    if (this.config.supervision && this.config.supervisionContext === 'reports' && !proposal.planningReport) {
      fail('SUPERVISION_PLANNING_REPORT_REQUIRED')
    }
    if (this.closed || this.busy) fail('DYNAMIC_CONTEXT_RUNNER_UNAVAILABLE')
    const allowedTools = unitBindingTools(this)
    for (const binding of proposal?.contextGraph?.bindings ?? []) {
      const unauthorized = (binding.tools ?? []).filter(tool => !allowedTools.includes(tool))
      if (unauthorized.length) {
        fail('CONTEXT_CANNOT_GRANT_TOOL_PERMISSION', {
          path: '/contextGraph/bindings/' + proposal.contextGraph.bindings.indexOf(binding) + '/tools',
          reason: 'A context binding cannot grant tools outside the host allowlist.',
          task: binding.task,
          field: 'contextGraph.bindings[].tools',
          unauthorized,
          allowedTools,
        })
      }
      if (this.config.direct?.compaction && this.config.direct.compaction.strategy !== 'dsh-native' && !(binding.tools ?? []).includes('dynamic_context_source_read')) {
        fail('DIRECT_COMPACTION_REQUIRES_SOURCE_READER_BINDING')
      }
      if (this.config.transport === 'direct' && !this.config.direct?.runtime && (binding.tools ?? []).some(tool => !this.config.direct.agentlessTools.includes(tool))) {
        fail('DIRECT_TOOL_REQUIRES_EXPLICIT_AGENTLESS_PERMISSION')
      }
      if (binding.completion?.kind === 'artifact') {
        const rawPath = String(binding.completion.path ?? '').trim()
        const segments = rawPath.split(/[\\/]/).filter(Boolean)
        const invalidLexical = !rawPath || rawPath === '.' || rawPath === '..' || rawPath === './'
          || /[\\/]$/.test(rawPath) || segments.includes('..') || rawPath.split(/\s+/).length >= 4
        let isDir = false
        if (!invalidLexical && typeof this.host?.workspace?.isDirectory === 'function') {
          try { isDir = Boolean(this.host.workspace.isDirectory(rawPath)) } catch {}
        }
        if (invalidLexical || isDir) {
          fail('COMPLETION_ARTIFACT_MUST_BE_FILE', {
            path: '/contextGraph/bindings/' + proposal.contextGraph.bindings.indexOf(binding) + '/completion/path',
            task: binding.task,
            item: rawPath,
            reason: 'completion.kind="artifact" must name one concrete file path (not a directory like "." or "src", and not prose). Use { "kind": "report" } for multi-file repository changes.',
          })
        }
      }
    }
    if (
      proposal.planningReport?.verification
      && (this.config.transport !== 'direct' || !this.config.direct?.durable || !this.config.direct.runtime || this.config.supervisionContext !== 'reports' || !proposal.taskGraph.hierarchy)
    ) {
      fail('ACCEPTANCE_PROTOCOL_REQUIRES_HIERARCHICAL_DURABLE_REPORTS', {
        path: '/planningReport/verification',
        reason: 'Verification v1 requires a hierarchical task graph, report supervision, durable direct transport and its native execution host for scoped correction evidence access.',
      })
    }
  }

  submit(proposal, { sourceAgent, rootEntryId } = {}) {
    this.assertController(sourceAgent)
    this.assertGraphEvidence()
    this.checkSubmissionPolicy(proposal)
    const sessionId = sessionIdOf(sourceAgent)
    const entry = sourceAgent && (
      this.interaction?.orchestrator?.record?.(sourceAgent)?.rootEntryId
      ?? (sessionId
        ? (this.host.session.listRecords(sessionId, 'plugin:dsh-dynamic-context/lifecycle-v1') ?? [])
            .findLast(row => row?.data?.sessionId === sessionId)?.data?.rootEntryId
        : undefined)
    )
    if ((entry || rootEntryId) && rootEntryId !== entry) fail('FLOW_ROOT_ENTRY_REQUIRED')
    if (proposal.taskGraph?.ruleVersion || this.ruleDrafts?.read().targets.length) proposal = draftsFor(this).bind(proposal)
    this.admitWorkflowRelease()
    const result = this.graph.submit(
      proposal,
      rootEntryId
        ? () => rootApproval(this, rootEntryId, proposal)
        : proposal.taskGraph?.ruleVersion ? () => draftsFor(this).read().approval : undefined,
    )
    if (sessionId) {
      this.host.session.appendRecord(sessionId, GRAPH_COMMIT_RECORD, {
        workflowId: this.workflowId,
        graphId: result.graph.state.plan.id,
        firstChecksum: result.checksum,
        revision: result.revision,
      })
    }
    this.publish('created')
    return result
  }

  runNext(options = {}) {
    return this.execute({ ...options, resume: false })
  }

  async resumeActive(options = {}) {
    if (!this.workflowControl) await this.refreshUnitLimit()
    return this.execute({ ...options, resume: true })
  }

  execute(options = {}) {
    return roleSession(this.roleDirectory, () => this.executeWithLease(options))
  }

  async executeWithLease({
    expectedRevision,
    choice = 0,
    signal,
    sourceAgent,
    routeOnly = false,
    pauseAfterRequests,
    checkpointChecksum,
    resume,
    recover = false,
    correction = false,
    correctionChecksum,
    acknowledgeToolError,
  } = {}) {
    this.assertController(sourceAgent)
    this.assertGraphEvidence()
    if (this.closed) fail('DYNAMIC_CONTEXT_RUNNER_CLOSED')
    if (this.busy) fail('SERIAL_CONTEXT_RUN_IN_PROGRESS')
    if ((resume || pauseAfterRequests !== undefined) && (this.config.transport !== 'direct' || !this.config.direct?.durable)) {
      fail('DIRECT_RESUME_REQUIRES_DURABILITY')
    }
    if (pauseAfterRequests !== undefined && (!Number.isSafeInteger(pauseAfterRequests) || pauseAfterRequests < 1)) {
      fail('DIRECT_PAUSE_REQUEST_COUNT')
    }
    if (resume && !/^[a-f0-9]{64}$/.test(checkpointChecksum ?? '')) {
      fail('DIRECT_RESUME_CHECKPOINT_REQUIRED')
    }
    if (this.config.transport === 'native-guarded' && typeof this.host.llm.executeNativeGuarded !== 'function') {
      fail('NATIVE_WIRE_GUARD_UNAVAILABLE')
    }
    signal?.throwIfAborted()
    this.busy = true
    let resolveDrained
    this.drained = new Promise(resolve => { resolveDrained = resolve })
    const control = new AbortController()
    let handle, executionScope, timer, onAbort, trace, contract, runPrefix, traceSaved = false
    let lease, journal, continuation, configHash, installedRelease, pluginVersions, authorityHash, correctionInput
    let durableStarted = false, supervising = false
    const now = () => this.host.env.clock.now()
    const meter = this.effectiveMeter()
    this.pauseRequested = false
    this.current = { sourceAgent, dispose: async () => { control.abort(new Error('DYNAMIC_CONTEXT_RUNNER_CLOSED')) } }
    onAbort = () => { control.abort(signal.reason); if (handle?.dispose) void handle.dispose() }
    signal?.addEventListener('abort', onAbort, { once: true })
    try {
      const policyOptions = { readFile: this.host.env.readPolicyFile }
      if (this.config.transport === 'direct' && this.config.direct.durable) {
        if (!this.host.capabilities.durableLease || typeof this.host.storage.acquireLease !== 'function') {
          fail('DIRECT_DURABLE_LEASE_UNSUPPORTED')
        }
        lease = await this.host.storage.acquireLease('workflow', { purpose: 'execution' })
        installedRelease = this.host.env.installedRelease()
        pluginVersions = installedRelease.pluginVersions
        this.admitWorkflowRelease(installedRelease, { checkOnly: resume })
        configHash = durableConfigHash(this.config, meter, pluginVersions, false, policyOptions)
      } else {
        this.admitWorkflowRelease()
      }
      control.signal.throwIfAborted()
      const initialState = this.config.supervision || resume ? this.graph.read() : null
      if (this.config.supervision) {
        const state = initialState
        correction ||= acceptanceEnabled(state) && state.supervision.phase === 'REWORK_RESULT'
        if (state && state.supervision.phase !== 'READY' && !correction) fail('SUPERVISION_SCHEDULING_BLOCKED')
        if (
          correction
          && (!acceptanceEnabled(state) || state.supervision.phase !== 'REWORK_RESULT' || state.revision !== expectedRevision
            || (correctionChecksum && state.checksum !== correctionChecksum))
        ) {
          fail('SUPERVISION_CORRECTION_STALE')
        }
        authorityHash = supervisionAuthority(this, sourceAgent)
        if (state?.unitRoleVersion && !resume && !correction) {
          if (revisionRecoveryState(this).length && !this.workflowControl?.recoverModel) {
            fail('REVISION_UNKNOWN_ROLE_REQUIRES_RECONCILIATION')
          }
          const assert = (pinned = authorityHash) => assertAuthority(this, pinned, sourceAgent, control.signal)
          const routed = isUnitFlow(this, state)
            ? await enterUnit(this, state, expectedRevision, choice, authorityHash, control.signal, assert, routeOnly)
            : await routeReadyUnit(this, state, expectedRevision, choice, authorityHash, control.signal, assert)
          if (routed) return routed
          if (routeOnly) return { status: 'UNIT_READY' }
          if (this.workflowControl) {
            this.activity = { stage: 'EXECUTING', kind: 'boundary', sessionId: null, step: 0, tool: null, at: new Date(now()).toISOString() }
            this.host.ui.recordActivity(this.activity)
          }
        }
      }
      if (routeOnly) fail('UNIT_ROUTE_NOT_READY')
      const beforeWorker = this.graph.read()
      const targetId = beforeWorker?.graph.state.active?.nodeId ?? beforeWorker?.supervision?.routedUnit?.taskId
      const binding = targetId && isUnitFlow(this, beforeWorker)
        && (beforeWorker.graph.state.active ? this.workflow.workerFor(beforeWorker) : this.workflow.active('runUnit', targetId))
      if (binding) pinRoleSession(this.roleDirectory, this.workflow.journal.profile(binding.profile))

      const catalog = this.host.tools.catalog() ?? {}
      const visualEvidenceToolId = catalog.visualEvidenceToolId ?? null

      if (resume) {
        const state = initialState
        const active = state?.graph.state.active
        if (state?.revision !== expectedRevision || !active) fail('DIRECT_RESUME_STALE_OR_DIFFERENT_ATTEMPT')
        runPrefix = this.activeRunPrefix(state)
        journal = DirectJournal.open(this.host.storage.blobs, runPrefix, {
          taskId: active.nodeId,
          attemptId: active.attemptId,
          contextVersion: state.contexts.version,
          owner: active.owner,
          graphRevision: activeOriginRevision(state),
        })
        const boundary = journal.inspectHead()
        const { head } = boundary
        if (head?.checksum !== checkpointChecksum) fail('DIRECT_RESUME_CHECKPOINT_CHANGED')
        if (head.data?.toolErrorBlock && acknowledgeToolError !== head.checksum) {
          fail('DIRECT_TOOL_ERROR_BLOCKED', head.data.toolErrorBlock)
        }
        if (recover && !['READY', 'PAUSED', 'REPORT_READY'].includes(head.phase)) {
          const recovered = await recoverDirectCheckpoint({
            journal,
            host: this.host,
            signal: control.signal,
            boundary,
            visualEvidenceToolId,
          })
          continuation = recovered.state
        } else {
          continuation = await journal.loadResumeCheckpoint(head, {
            hydratePayloads: this.config.direct.tracePayloads !== 'references',
            signal: control.signal,
          })
          journal.assertHeadUnchanged(head)
        }
        const versioned = Object.hasOwn(continuation, 'pluginVersions')
        checkCheckpointRelease(continuation, installedRelease, this.host.env.legacyFallbackVersions?.())
        const savedSettingsHash = versioned && canonical(continuation.pluginVersions) !== canonical(pluginVersions)
          ? durableConfigHash(this.config, meter, continuation.pluginVersions, false, policyOptions)
          : configHash
        if (continuation.configHash !== configHash || continuation.configHash !== savedSettingsHash) {
          const migration = versioned
            ? (savedSettingsHash === continuation.configHash
              || matchesLegacyConfig(continuation.configHash, this.config, meter, continuation.pluginVersions, policyOptions)) && { inputsAndPolicyUnchanged: true }
            : this.host.env.matchLegacyCheckpoint?.(continuation.configHash, this.config, meter, pluginVersions, recover)
          if (!migration) {
            fail('DIRECT_RESUME_CONFIGURATION_CHANGED', {
              path: '/continuation/configHash',
              expected: continuation.configHash,
              observed: configHash,
              reason: 'The checkpoint does not match the current execution settings, input meter or a known legacy build. This mismatch alone does not prove that the model changed.',
            })
          }
          continuation.trace.events.push({
            seq: continuation.trace.events.length,
            time: now(),
            type: 'task/code-migration',
            data: {
              from: continuation.configHash,
              to: configHash,
              ...installedRelease,
              previousPluginVersions: continuation.pluginVersions,
              ...migration,
            },
          })
          continuation.configHash = configHash
        }
        if (!Number.isSafeInteger(continuation.nextStep) || continuation.nextStep < 0
            || (this.config.maxRequestsPerTask !== null && continuation.nextStep > this.config.maxRequestsPerTask)) {
          fail('DIRECT_RESUME_STATE_INVALID')
        }
        this.admitWorkflowRelease(installedRelease)
        journal.restoreArchives(continuation.archives)
        this.graph.adoptCheckpoint({ expectedRevision, attemptId: active.attemptId, owner: active.owner })
      } else if (!correction) {
        this.graph.begin({ expectedRevision, choice })
        // Clean-Slate Select: capture unit-entry baseline w_0 (preserving upstream work) before initial execution
        const cleanSlateEnabled = this.config.v3Dynamics?.reworkStrategy === 'clean-slate-select'
        if (this.v3CandidateStore && this.host.workspace?.incrementalSnapshotter) {
          const begunAct = this.graph.read().graph.state.active
          if (begunAct?.nodeId) {
            const baseCap = this.v3CandidateStore.captureUnitEntryBaseline(this.host.workspace.incrementalSnapshotter, {
              taskId: begunAct.nodeId,
              attemptId: begunAct.attemptId,
            })
            if (cleanSlateEnabled && (!baseCap?.ok || !baseCap?.provenanceValid)) {
              fail('CLEAN_SLATE_BASELINE_CAPTURE_FAILED', {
                taskId: begunAct.nodeId,
                attemptId: begunAct.attemptId,
                reason: baseCap?.reason ?? baseCap?.errorCode ?? 'Failed capturing unit-entry baseline w_0 for clean-slate-select.',
              })
            }
          }
        } else if (cleanSlateEnabled) {
          fail('CLEAN_SLATE_INFRASTRUCTURE_MISSING', {
            reason: 'reworkStrategy="clean-slate-select" requires v3CandidateStore and incrementalSnapshotter.',
          })
        }
      } else {
        const state = this.graph.read()
        this.graph.adoptCheckpoint({ expectedRevision, attemptId: state.graph.state.active.attemptId, owner: state.graph.state.active.owner })
      }

      this.publish(resume ? 'resumed' : 'begun')
      const durableMode = Boolean(this.config.transport === 'direct' && this.config.direct?.durable)
      const mayIndex = Boolean(durableMode && !continuation && !correction)
      const currentActive = this.graph.read().graph.state.active
      const cleanSlateMode = this.config.v3Dynamics?.reworkStrategy === 'clean-slate-select'
      if (correction && cleanSlateMode && (this.v3CandidateStore?.storeCorrupted || this.cleanSlateAuthorityJournal?.corrupted)) {
        fail('CLEAN_SLATE_STORE_CORRUPTED', {
          taskId: currentActive?.nodeId ?? null,
          attemptId: currentActive?.attemptId ?? null,
          reason: 'Candidate snapshot store or authority journal is corrupted; refusing clean-slate retry dispatch.',
        })
      }
      const savedS0ForExec = (correction && cleanSlateMode && currentActive?.nodeId)
        ? (this.v3CandidateStore?.getCleanSlateCandidate?.(currentActive.nodeId, currentActive.attemptId) ?? null)
        : null
      const isCleanSlateRetry = Boolean(savedS0ForExec)
      if (correction && cleanSlateMode && !isCleanSlateRetry) {
        fail('CLEAN_SLATE_STATE_LOST', {
          taskId: currentActive?.nodeId ?? null,
          attemptId: currentActive?.attemptId ?? null,
          reason: 'Clean-slate candidate state (S0) missing at correction dispatch; failing closed rather than silently downgrading to result_work.',
        })
      }
      if (correction && cleanSlateMode && savedS0ForExec) {
        const stg = savedS0ForExec.lifecycleStage
        if (stg === 'BASELINE_RESTORE_IN_PROGRESS' || stg === 'BASELINE_RESTORE_FAILED') {
          fail('CLEAN_SLATE_BASELINE_RESTORE_FAILED', {
            taskId: currentActive?.nodeId ?? null,
            attemptId: currentActive?.attemptId ?? null,
            lifecycleStage: stg,
            reason: 'Unit-entry baseline restoration did not complete cleanly; refusing clean-slate retry dispatch.',
          })
        }
        if (stg === 'TOURNAMENT_ACTIVE' || stg === 'COMMIT_S0_PENDING') {
          fail('CLEAN_SLATE_TOURNAMENT_ALREADY_EVALUATED', {
            taskId: currentActive?.nodeId ?? null,
            attemptId: currentActive?.attemptId ?? null,
            lifecycleStage: stg,
            reason: 'Pairwise tournament already evaluated S0 and S1; refusing a third executor dispatch.',
          })
        }
        // Astra Stage-0 Pass-6 (P0-02 + P1-06): validate complete canonical S0 bundle schema,
        // cross-field report/localFacts/inspected hashes, and provenance-valid snapshot before retry dispatch!
        if (stg !== 'RETRY_DISPATCHED') {
          fail('CLEAN_SLATE_ILLEGAL_LIFECYCLE_STAGE', {
            taskId: currentActive?.nodeId ?? null,
            attemptId: currentActive?.attemptId ?? null,
            lifecycleStage: stg ?? null,
            reason: `Clean-slate retry dispatch requires explicit lifecycleStage="RETRY_DISPATCHED", got ${String(stg ?? 'MISSING')}.`,
          })
        }
        const curGraphState = this.graph.read()
        const s0Check = validateCleanSlateS0Bundle(savedS0ForExec, {
          taskId: currentActive?.nodeId ?? null,
          attemptId: currentActive?.attemptId ?? null,
          expectedSegmentTraceSha: curGraphState?.supervision?.correction?.previousReport?.evidence?.[0]?.sha256 ?? null,
          requireSegmentTrace: true,
          storeCorrupted: Boolean(this.v3CandidateStore?.storeCorrupted || this.cleanSlateAuthorityJournal?.corrupted),
        })
        if (!s0Check.ok) {
          fail(s0Check.code === 'CLEAN_SLATE_S1_EXECUTION_MISSING' ? 'CLEAN_SLATE_STATE_INCOMPLETE' : s0Check.code, {
            taskId: currentActive?.nodeId ?? null,
            attemptId: currentActive?.attemptId ?? null,
            reason: s0Check.reason,
          })
        }
        const authCheck = validateCleanSlateAuthorityMatch(savedS0ForExec, {
          graphAuthority: curGraphState?.supervision?.cleanSlateAuthority ?? null,
          journalAuthority: this.cleanSlateAuthorityJournal?.getAttempt?.(currentActive?.nodeId, currentActive?.attemptId) ?? null,
          storeRawProbeUsage: savedS0ForExec.frozenTournamentId
            ? (this.v3CandidateStore?.getRawTournamentProbeUsage?.(savedS0ForExec.frozenTournamentId) ?? 0)
            : 0,
          storeRawProvenanceFailed: savedS0ForExec.frozenTournamentId
            ? Boolean(this.v3CandidateStore?.hasRawTournamentProvenanceFailed?.(savedS0ForExec.frozenTournamentId))
            : false,
        })
        if (!authCheck.ok) {
          fail(authCheck.code, {
            taskId: currentActive?.nodeId ?? null,
            attemptId: currentActive?.attemptId ?? null,
            reason: authCheck.reason,
          })
        }
      }
      let assembly = this.graph.assemble(continuation?.assembly, { excludeInitialSegmentSharedContext: isCleanSlateRetry })
      if (!continuation) {
        const userTaskContract = originalUserTaskContract(this)
        if (userTaskContract) assembly = { protocol: assembly.protocol, userTaskContract, ...assembly }
      } else if (continuation.assembly.userTaskContract) {
        assembly = { protocol: assembly.protocol, userTaskContract: continuation.assembly.userTaskContract, ...assembly }
      }
      if (continuation?.assembly.inheritedReportIndex) {
        assembly = { ...assembly, inheritedReportIndex: continuation.assembly.inheritedReportIndex }
      }
      if (continuation?.assembly.materialSummary) assembly.materialSummary = continuation.assembly.materialSummary
      const info = continuation?.assembly.information ?? restricted(this.roleDirectory, (correction && !isCleanSlateRetry) ? 'result_work' : 'executor')
      if (info) {
        assembly = {
          ...assembly,
          information: info,
          tools: assembly.tools.filter(id => info.includes('shared') || !['dynamic_context_shared_read', 'dynamic_context_shared_update'].includes(id)),
        }
      }
      const background = !continuation && materialBundle(info ? projectInput(assembly, info) : assembly, materialLimit(this.config), executionMaterial)
      if (background && !durableMode) fail('EXECUTION_MATERIAL_READER_REQUIRED', { tool: INHERITED_REPORT_READER })
      if (correction) {
        if (isCleanSlateRetry) {
          // Anti-anchoring Clean-Slate Retry: conceal CORRECTION_SOURCE_TOOL, previousSubmission,
          // and prior tool receipts; expose ONLY the sanitized behavioral pitfall brief.
          if (continuation) {
            assembly = { ...assembly, correction: continuation.assembly.correction }
          } else {
            const state = this.graph.read()
            assembly = {
              ...assembly,
              correction: {
                protocol: 'clean-slate-retry-v1',
                mode: 'clean-slate-retry',
                feedback: state.supervision.feedback,
              },
            }
          }
        } else {
          assembly = { ...assembly, tools: [...new Set([...assembly.tools, CORRECTION_SOURCE_TOOL])] }
          if (continuation) {
            assembly = { ...assembly, correction: continuation.assembly.correction }
          } else {
            const state = this.graph.read()
            const request = state.supervision.correction
            correctionInput = { request, feedback: state.supervision.feedback, facts: executionFacts(this, request.previousReport, control.signal, state) }
          }
        }
      }

      const runtimeModules = Array.isArray(this.config.direct?.runtime?.modules) ? this.config.direct.runtime.modules : []
      const localSource = !this.config.direct?.runtime && (background || assembly.materialSummary) ? localSourceSchema.name : null
      const nativeArchiveTools = localSource
        ? [localSource]
        : this.config.transport === 'direct' && this.config.direct?.runtime
          && (this.config.direct.compaction?.strategy === 'dsh-native' || assembly.unitBaseline || assembly.interruptedWork || background || assembly.materialSummary)
          ? (continuation
              ? continuation.assembly.tools.filter(name => ['dynamic_context_source_read', 'dynamic_context_source_search'].includes(name))
              : ['dynamic_context_source_read', 'dynamic_context_source_search'])
          : []
      if (nativeArchiveTools.length) assembly = { ...assembly, tools: [...new Set([...assembly.tools, ...nativeArchiveTools])] }

      const sharedReader = continuation
        ? continuation.assembly.tools.includes('dynamic_context_shared_read')
        : assembly.unitBaseline && assembly.contexts.length && runtimeModules.includes('state')
          && unitBindingTools(this).includes('dynamic_context_shared_read')
      if (sharedReader && (!info || info.includes('shared'))) {
        assembly = { ...assembly, tools: [...new Set([...assembly.tools, 'dynamic_context_shared_read'])] }
      }

      const formattedReports = this.config.transport === 'direct' && Boolean(this.config.direct?.runtime)
        && (continuation ? continuation.assembly.formattedReports : Boolean(assembly.reportProtocol || assembly.completion))
      if (formattedReports) {
        const exclusiveSemanticClaim = continuation
          ? Boolean(continuation.assembly.exclusiveSemanticClaim)
          : Boolean(this.config.v3Dynamics?.autoCompileReport && this.config.v3Dynamics?.exclusiveSemanticClaim)
        const reportToolSet = exclusiveSemanticClaim
          ? EXECUTION_REPORT_TOOLS_V3_EXCLUSIVE
          : (this.config.v3Dynamics?.autoCompileReport ? EXECUTION_REPORT_TOOLS_V3 : EXECUTION_REPORT_TOOLS)
        assembly = {
          ...assembly,
          formattedReports: true,
          ...(exclusiveSemanticClaim ? { exclusiveSemanticClaim: true } : {}),
          tools: [...new Set([...assembly.tools, ...reportToolSet])],
        }
      }

      const nativeLeafImage = Boolean(visualEvidenceToolId && (catalog.nativeLeafImageAvailable ?? this.host.capabilities.visualEvidence))
      const imageTools = continuation
        ? Boolean(visualEvidenceToolId && this.config.transport === 'direct' && continuation.assembly.imageTools)
        : Boolean(this.config.transport === 'direct' && this.config.direct?.runtime && nativeLeafImage)
      if (imageTools && visualEvidenceToolId) {
        assembly = { ...assembly, imageTools: true, tools: [...new Set([...assembly.tools, visualEvidenceToolId])] }
      }
      if (imageTools && visualEvidenceToolId && (continuation
          ? continuation.assembly.compactionImageTools === false
          : !roleTools(this).select('compaction', [visualEvidenceToolId], roleScope(this, { task: assembly.task })).allowed.includes(visualEvidenceToolId))) {
        assembly = { ...assembly, compactionImageTools: false }
      }
      if (continuation?.assembly.interruptedWork) assembly = { ...assembly, interruptedWork: continuation.assembly.interruptedWork }

      const executionRole = (correction && !isCleanSlateRetry) ? 'result_work' : 'executor'
      const promptPolicy = continuation
        ? continuation.assembly.rolePrompt ?? { contributions: [] }
        : rolePrompt(this, executionRole, executionInstructions(assembly, false), { task: assembly.task })
      if (promptPolicy.content) {
        assembly = { ...assembly, rolePrompt: promptPolicy, ...(!continuation || continuation.assembly.roleContextVersion === 2 ? { roleContextVersion: 2 } : {}) }
      }
      const defaultCompactInstruction = this.config.direct?.compaction?.instruction ?? COMPACTION_INSTRUCTION
      const compactPrompt = continuation
        ? continuation.assembly.compactionPrompt ?? { contributions: [] }
        : rolePrompt(this, 'compaction', defaultCompactInstruction, { task: assembly.task })
      if (compactPrompt.content) assembly = { ...assembly, compactionPrompt: compactPrompt }

      const registry = roleTools(this)
      const policyScope = roleScope(this, { task: assembly.task })
      const compactTools = continuation?.assembly.compactionToolPolicy
        ?? (visualEvidenceToolId
          ? registry.select('compaction', [visualEvidenceToolId], policyScope, this.config.projectRoot)
          : { role: 'compaction', scope: policyScope, allowed: [], policies: [] })
      if (!continuation && imageTools && compactTools.policies?.length) assembly = { ...assembly, compactionToolPolicy: compactTools }
      if (continuation?.assembly.compactionToolPolicy) assembly = { ...assembly, compactionToolPolicy: compactTools }

      const imagePrompt = continuation
        ? continuation.assembly.compactionImagePrompt
        : imageTools && rolePrompt(this, 'compaction', imageReadInstruction(visualEvidenceToolId), { task: assembly.task }, 'image')
      assertPreloadBudget(compactPrompt, imagePrompt)
      if (imagePrompt?.contributions?.length) assembly = { ...assembly, compactionImagePrompt: imagePrompt }

      const extIds = continuation ? [] : registry.extensions(executionRole, policyScope, this.config.projectRoot).map(row => row.toolId)
      const candidateTools = extIds.length ? [...new Set([...assembly.tools, ...extIds])] : assembly.tools
      const toolsPolicy = continuation
        ? continuation.assembly.roleToolPolicy ?? { policies: [] }
        : registry.select(executionRole, candidateTools, policyScope, this.config.projectRoot)
      if ((continuation && continuation.assembly.roleToolPolicy) || toolsPolicy.policies.length || (toolsPolicy.allowed && (toolsPolicy.allowed.length !== assembly.tools.length || extIds.length > 0))) {
        assembly = { ...assembly, tools: Array.isArray(toolsPolicy.allowed) ? [...toolsPolicy.allowed] : assembly.tools, roleToolPolicy: toolsPolicy }
      }
      const issuedTools = assembly.roleToolPolicy ?? { role: executionRole, scope: policyScope, allowed: assembly.tools, policies: [] }
      const admitCall = (name, args) => args === undefined
        ? issuedTools.allowed.includes(name) && registry.select(executionRole, [name], policyScope, this.config.projectRoot).allowed.includes(name)
        : registry.admits(issuedTools, name, args, this.config.projectRoot)

      const sessionId = `dynamic-context-${randomUUID()}`
      if (continuation && digest(assembly) !== digest(continuation.assembly)) fail('DIRECT_RESUME_CONTEXT_CHANGED')

      runPrefix = this.activeRunPrefix(this.graph.read())
      trace = continuation
        ? structuredClone(continuation.trace)
        : {
            schema: 2,
            source: this.config.transport === 'direct' ? 'plugin-direct-http-task' : 'native-dsh-task-session',
            transport: this.config.transport,
            sessionId,
            assembly,
            requests: [],
            events: [],
            status: 'STARTED',
            semanticAcceptance: 'NOT_EVALUATED',
            ...(correction ? {
              executionSegment: this.graph.read().supervision.correction.id,
              previousReport: this.graph.read().supervision.correction.previousReport,
              ...(isCleanSlateRetry ? { cleanSlateRetry: true } : {}),
            } : {}),
          }
      if (resume) {
        trace.resumptions ??= []
        trace.resumptions.push({ fromSessionId: trace.sessionId, sessionId, checkpointChecksum, time: new Date(now()).toISOString() })
        trace.sessionId = sessionId
        trace.status = 'STARTED'
      }
      if (durableMode && !journal) {
        journal = new DirectJournal(this.host.storage.blobs, runPrefix, {
          taskId: assembly.task.id,
          attemptId: assembly.task.attemptId,
          contextVersion: assembly.contextVersion,
          owner: this.graph.owner,
          graphRevision: this.graph.read().revision,
          sessionId,
        })
        journal.append('PREPARING')
      }
      if (background) {
        if (!assembly.tools.includes(INHERITED_REPORT_READER)) fail('EXECUTION_MATERIAL_READER_REQUIRED', { tool: INHERITED_REPORT_READER })
        const archive = journal.archive([{ role: 'user', content: background.text }])
        const reader = { tool: INHERITED_REPORT_READER, arguments: { archive_id: archive.id, message_index: 0, field: 'content', offset: 0, length: 1024 } }
        const { materialSummary, materialNavigation } = materialView(assembly, background, reader, materialLimit(this.config), true)
        assembly = {
          ...assembly,
          materialSummary: {
            ...materialSummary,
            ...(materialNavigation ? { navigation: materialNavigation } : {}),
            omittedFields: background.cards.map(card => card.field),
          },
        }
        trace.assembly = assembly
      }
      if (assembly.interruptedWork) {
        if (continuation) {
          assembly = { ...assembly, interruptedWork: continuation.assembly.interruptedWork }
        } else {
          const saved = suspensionSource(this, { evidence: assembly.interruptedWork.evidence }, control.signal)
          const archive = journal.archive([{ role: 'user', content: JSON.stringify(saved) }])
          assembly = {
            ...assembly,
            interruptedWork: {
              ...assembly.interruptedWork,
              sourceRead: { archive_id: archive.id, message_index: 0, offset: 0, length: 8000, field: 'content' },
            },
          }
        }
        trace.assembly = assembly
      }
      if (correctionInput) {
        assembly = { ...assembly, correction: archiveCorrectionInput(journal, correctionInput.request, correctionInput.feedback, correctionInput.facts) }
        trace.assembly = assembly
      }

      const modelRoute = bindRoleModel(this, executionRole, policyScope, this.config, continuation ? continuation.trace.modelRoute ?? null : undefined)
      if (modelRoute.receipt) trace.modelRoute = modelRoute.receipt
      const reasoningSource = roleReasoningSource(this.config, modelRoute.config, sourceAgent ?? this.controller)
      const reasoning = await resolveReasoningPolicy({
        config: modelRoute.config,
        host: this.host,
        role: executionRole,
        scope: policyScope,
        sourceSessionId: sessionIdOf(reasoningSource),
        signal: control.signal,
        previous: continuation?.trace.reasoningPolicy,
      })
      if (reasoning.receipt) trace.reasoningPolicy = reasoning.receipt

      const persist = () => this.saveTrace(runPrefix, trace, 'trace.json', journal)
      persist()
      signal?.throwIfAborted()
      if (this.config.timeoutMs !== null) {
        timer = setTimeout(() => {
          trace.status = 'TIMEOUT_UNKNOWN'
          control.abort(new Error('TASK_TIMEOUT'))
          if (handle?.dispose) void handle.dispose()
        }, this.config.timeoutMs)
      }

      const reportDraft = formattedReports ? executionReportDraft(this, trace, control.signal, persist, correctionInput?.facts?.tools) : null
      const allowedTools = unitBindingTools(this)
      const roleExtensions = registry.nativeDefinitions(executionRole, policyScope, {
        runner: this,
        host: this.host,
        sourceAgent,
        signal: control.signal,
        directory: runPrefix,
        savedToolSchemas: continuation && new Map([[executionRole, new Map((continuation.trace.contract?.schemas ?? []).map(row => [row.name, row]))]]),
      })
      const coreWorkflowTools = buildCoreRuntimeTools(this, { assembly, journal, localSource, trace, signal: control.signal })
      const coreTools = [...(reportDraft?.definitions ?? []), ...roleExtensions, ...coreWorkflowTools]

      if (this.config.transport === 'direct') {
        executionScope = await this.host.tools.createExecutionScope({
          config: reasoning.config,
          assembly,
          sessionId,
          sourceSessionId: sessionIdOf(sourceAgent),
          sourceAgent,
          control,
          allowedTools: assembly.tools,
          unitAllowedTools: allowedTools,
          coreTools,
          reportTools: reportDraft?.definitions ?? [],
          roleExtensions,
          resumeState: continuation?.runtime,
          sourceReader: journal,
          correctionSource: correction,
          runtimeConfigured: Boolean(this.config.direct?.runtime),
          credentialEnvironment: () => [
            this.config.direct?.apiKeyEnv,
            reasoning.config.direct?.apiKeyEnv,
            ...this.roleModels.credentialEnvironment(),
          ].filter(Boolean),
          runtimeGuidance: base => {
            if (continuation) return trace.runtimePrompt?.content ?? base
            const snapshot = rolePrompt(this, executionRole, base, { task: assembly.task }, 'runtime')
            assertPreloadBudget(assembly.rolePrompt, snapshot)
            if (snapshot.contributions.length) trace.runtimePrompt = snapshot
            return snapshot.content
          },
          sharedContext: (args, callId) => this.graph.sharedContext(assembly, args, callId, trace.executionSegment),
          record: (type, data) => {
            trace.events.push({ seq: trace.events.length, time: now(), type, data: structuredClone(data) })
            persist()
          },
        })
        if (executionScope?.agent) this.current.agent = executionScope.agent
      }

      const scopeSchemas = executionScope?.toolSchemas ?? (catalog.nativeTools ?? [])
      const availableToolNames = new Set(scopeSchemas.map(tool => tool.name))
      if (localSource) availableToolNames.add(localSource)
      for (const tool of coreTools) availableToolNames.add(tool.name)

      const allowedReportTools = assembly.exclusiveSemanticClaim
        ? EXECUTION_REPORT_TOOLS_V3_EXCLUSIVE
        : (this.config.v3Dynamics?.autoCompileReport ? EXECUTION_REPORT_TOOLS_V3 : EXECUTION_REPORT_TOOLS)
      if (assembly.tools.some(tool => (
        (!(correction && tool === CORRECTION_SOURCE_TOOL)
          && !nativeArchiveTools.includes(tool)
          && !(formattedReports && allowedReportTools.includes(tool))
          && !allowedTools.includes(tool))
        || !availableToolNames.has(tool)
      ))) {
        fail('TASK_TOOL_NOT_AVAILABLE')
      }
      if (
        this.config.transport === 'direct'
        && !this.config.direct?.runtime
        && assembly.tools.some(tool => tool !== localSource && !this.config.direct.agentlessTools.includes(tool))
      ) {
        fail('DIRECT_TOOL_REQUIRES_EXPLICIT_AGENTLESS_PERMISSION')
      }

      const schemaMap = new Map()
      for (const tool of scopeSchemas) schemaMap.set(tool.name, tool)
      for (const tool of coreTools) {
        if (!schemaMap.has(tool.name)) {
          schemaMap.set(tool.name, { name: tool.name, description: tool.description ?? '', parameters: tool.parameters ?? { type: 'object', properties: {} } })
        }
      }
      if (localSource) schemaMap.set(localSource, localSourceSchema)

      const schemas = assembly.tools.map(name => {
        const tool = schemaMap.get(name)
        if (!tool) fail('TASK_TOOL_NOT_AVAILABLE', { toolId: name })
        if (this.config.transport !== 'direct') return tool
        const { deferLoading, effects, effect, origin, ...schema } = tool
        return schema
      })

      const catalogEffects = new Map((catalog.nativeTools ?? []).filter(t => t?.name).map(t => [t.name, t.effects ?? (t.effect ? [t.effect] : undefined)]))
      const coreToolMap = new Map(coreTools.map(tool => [tool.name, tool]))
      const definitions = assembly.tools.map(name => {
        if (name === localSource) return [name, { name, effects: ['read'], execute: readLocalSource }]
        if (coreToolMap.has(name)) return [name, coreToolMap.get(name)]
        const effects = schemaMap.get(name)?.effects ?? catalogEffects.get(name)
        if (executionScope?.executeTool) {
          return [name, {
            name,
            ...(effects ? { effects } : {}),
            execute: (args, ctx) => executionScope.executeTool(
              { id: ctx?.callId, callId: ctx?.callId, name, args, arguments: JSON.stringify(args), role: ctx?.role },
              ctx,
            ),
          }]
        }
        return [name, { name, ...(effects ? { effects } : {}) }]
      })

      const resolvedSystemPrompt = continuation?.history[0]?.content
        ?? executionScope?.systemPrompt
        ?? (executionScope?.systemPromptAdditions?.length
          ? [reasoning.config.systemPrompt, ...executionScope.systemPromptAdditions].join('\n\n')
          : reasoning.config.systemPrompt)
      const requestConfig = deepFreeze({ ...reasoning.config, systemPrompt: resolvedSystemPrompt })

      if (mayIndex && (!info || info.includes('report')) && !assembly.materialSummary && assembly.inheritedReports.length && assembly.tools.includes(INHERITED_REPORT_READER)) {
        const { decision, index } = await indexInheritedReports({
          assembly,
          config: requestConfig,
          host: this.host,
          route: reasoning.route,
          meter,
          journal,
          signal: control.signal,
          schemas,
        })
        trace.inheritedReportPlacement = decision
        if (index) {
          assembly = { ...assembly, inheritedReportIndex: index }
          trace.assembly = assembly
        }
      }

      const seed = { role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: taskPrompt(assembly) }] }
      contract = new RequestContract({
        config: requestConfig,
        assembly,
        seed,
        schemas,
        definitions,
        visualEvidenceToolId,
        requestParameters: requestParameters(requestConfig, reasoning.route),
      })
      if (continuation && toolFingerprint(contract) !== continuation.toolFingerprint) fail('DIRECT_RESUME_TOOL_DEFINITIONS_CHANGED')
      trace.contract = {
        hash: contract.hash,
        policy: structuredClone(requestConfig),
        systemPrompt: requestConfig.systemPrompt,
        seed: structuredClone(seed),
        schemas: structuredClone(schemas),
        provider: requestConfig.provider,
        model: requestConfig.model,
        maxOutputTokens: requestConfig.maxOutputTokens,
      }
      if (executionScope?.facts) trace.executionHost = executionScope.facts
      persist()

      let reportText
      // Seam 3: Capability-gated external roleHandoff for leaf execution (executor / result_work).
      if (this.host.capabilities?.roleHandoff && this.host.roleHandoff) {
        const handoffId = `exec:${runPrefix}`
        const inputHash = digest({
          role: executionRole,
          taskId: assembly.task.id,
          attemptId: assembly.task.attemptId,
          contextVersion: assembly.contextVersion,
          runPrefix,
        })
        const reconciled = await this.host.roleHandoff.reconcile(handoffId, {
          workflowId: this.workflowId,
          role: executionRole,
          taskId: assembly.task.id,
          attemptId: assembly.task.attemptId,
          runPrefix,
          inputHash,
        })
        if (reconciled?.status === 'DELIVERED') {
          const delivery = assertExternalDeliveryEnvelope(reconciled.delivery ?? reconciled, inputHash)
          trace.proofType = 'external-role-v1'
          trace.handoff = {
            leaseId: delivery.leaseId,
            generation: delivery.generation,
            intentHash: delivery.intentHash,
            submissionId: delivery.submissionId ?? delivery.leaseId,
            entityTier: delivery.entityTier ?? 'E1',
            role: executionRole,
          }
          if (Array.isArray(delivery.toolEvents) && delivery.toolEvents.length) {
            trace.events = [...trace.events, ...structuredClone(delivery.toolEvents)]
          }
          trace.status = 'EXTERNAL_SUBMITTED'
          reportText = typeof delivery.rawText === 'string' && delivery.rawText.trim()
            ? delivery.rawText
            : (delivery.result !== undefined ? JSON.stringify(delivery.result) : '')
          if (executionScope) {
            await executionScope.complete?.()
            if (executionScope.snapshotChildEvents) {
              trace.executionEvents = structuredClone(executionScope.snapshotChildEvents())
            }
          }
        } else {
          const offered = await this.host.roleHandoff.offer({
            handoffId,
            workflowId: this.workflowId,
            role: executionRole,
            runId: runPrefix,
            taskId: assembly.task.id,
            attemptId: assembly.task.attemptId,
            authority: 'workspace-write',
            systemPrompt: requestConfig.systemPrompt,
            taskPrompt: seed.content?.[0]?.text ?? '',
            allowedTools: [...assembly.tools],
            inputHash,
          })
          await (executionScope?.close?.() ?? executionScope?.dispose?.())
          trace.proofType = 'external-role-v1'
          trace.status = ROLE_HANDOFF_SUSPENDED
          trace.pendingHandoff = offered ?? { handoffId, role: executionRole, runId: runPrefix }
          persist()
          let checkpointInfo = null
          if (journal) {
            const pausedState = {
              configHash,
              pluginVersions,
              workflowCompatibilityEpoch: installedRelease?.workflowCompatibilityEpoch,
              assembly: contract.assembly,
              contractHash: contract.hash,
              toolFingerprint: toolFingerprint(contract),
              trace: structuredClone(trace),
              history: continuation?.history ?? [{ role: 'system', content: requestConfig.systemPrompt }, seed],
              usedCallIds: continuation?.usedCallIds ?? [],
              nextStep: continuation?.nextStep ?? 0,
              compactions: continuation?.compactions ?? 0,
              approvedCheckpoints: contract.checkpoints,
              archives: [...journal.archives.values()],
              runtime: null,
              externalHandoff: offered ?? { handoffId, role: executionRole, runId: runPrefix },
            }
            const paused = journal.checkpoint('PAUSED', pausedState)
            checkpointInfo = { phase: paused.phase, checksum: paused.checksum, snapshot: paused.data.snapshot }
          }
          this.publish('paused')
          return buildRoleHandoffPause(offered ?? { handoffId, role: executionRole, runId: runPrefix }, {
            ...(checkpointInfo ? { checkpoint: checkpointInfo } : {}),
            trace,
            runPrefix,
            runDirectory: runPrefix,
            revision: this.graph.read().revision,
          })
        }
      } else if (this.config.transport === 'direct') {
        durableStarted = true
        const startingStep = continuation?.nextStep ?? 0
        reportText = await runDurableLoop({
          host: this.host,
          route: reasoning.route,
          config: requestConfig,
          contract,
          trace,
          control,
          persist,
          executionScope,
          journal,
          continuation,
          configHash,
          pluginVersions,
          workflowCompatibilityEpoch: installedRelease?.workflowCompatibilityEpoch,
          reportDraft,
          meter,
          output: this.output,
          toolErrorPolicy: this.toolErrorPolicy,
          ...(this.v3PrecomputeCache ? { precomputeCache: this.v3PrecomputeCache } : {}),
          executionRole,
          toolAdmission: admitCall,
          compactionToolAdmission: (name, args) => registry.admits(compactTools, name, args, this.config.projectRoot),
          beforeTool: () => this.workflowControl?.beforeTool?.(),
          userGuidance: readFact => (!info || info.includes('event')) ? applicableGuidance(this, executionRole, { task: assembly.task }, readFact) : [],
          shouldPause: step => this.pauseRequested || this.workflowControl?.guidancePending?.()
            || (pauseAfterRequests !== undefined && step - startingStep >= pauseAfterRequests),
        })
        if (reportText?.paused) {
          await (executionScope?.close?.() ?? executionScope?.dispose?.())
          if (executionScope?.snapshotChildEvents) {
            trace.executionEvents = executionScope.snapshotChildEvents()
            if (reportText.continuationState.runtime?.native) {
              reportText.continuationState.runtime.native.events = trace.executionEvents
            }
          }
          reportText.continuationState.trace = structuredClone(trace)
          const paused = journal.checkpoint('PAUSED', reportText.continuationState)
          persist()
          this.publish('paused')
          return {
            paused: true,
            ...(reportText.reason ? { reason: reportText.reason } : {}),
            checkpoint: { phase: paused.phase, checksum: paused.checksum, snapshot: paused.data.snapshot },
            trace,
            runPrefix,
            runDirectory: runPrefix,
            revision: this.graph.read().revision,
          }
        }
        if (executionScope) {
          await executionScope.complete?.()
          if (executionScope.snapshotChildEvents) {
            trace.executionEvents = structuredClone(executionScope.snapshotChildEvents())
          }
        }
      } else {
        const nativeResult = await this.host.llm.executeNativeGuarded({
          sessionId,
          config: requestConfig,
          assembly,
          seed,
          contract,
          trace,
          control,
          persist,
          executionRole,
          toolErrorPolicy: this.toolErrorPolicy,
          admitCall,
          setCurrentHandle: h => { handle = h; this.current = h },
        })
        reportText = nativeResult?.reportText
      }

      if (!reportText?.trim()) fail('TASK_REPORT_EMPTY')
      if (trace.proofType !== 'external-role-v1') {
        trace.status = 'RESPONSE_RECEIVED'
      }
      const evidence = this.saveTrace(runPrefix, trace, 'trace.json', journal)
      traceSaved = true
      const report = {
        taskId: assembly.task.id,
        attemptId: assembly.task.attemptId,
        sessionId,
        contextVersion: assembly.contextVersion,
        text: reportText,
        acceptance: 'UNVERIFIED_MODEL_REPORT',
        evidence: [evidence],
      }
      this.workflowControl?.beforeCommit?.()
      this.workflowControl?.roleComplete?.(executionRole, sessionId, { taskId: assembly.task.id }, report)
      if (this.config.supervision) {
        clearTimeout(timer)
        await (executionScope?.close?.() ?? executionScope?.dispose?.())
        supervising = true
        if (isUnitFlow(this, this.graph.read())) indexWorker(this, report, trace, journal)
        const outcome = await superviseResult(this, { report, authorityHash, sourceAgent, signal: control.signal })
        const committed = this.graph.read().reports.find(row => row.attemptId === report.attemptId)
        return { ...outcome, ...(committed ? { report: committed } : {}), trace, runPrefix, runDirectory: runPrefix }
      }
      this.assertBase()
      this.graph.finish({ expectedRevision: this.graph.read().revision, report })
      this.publish('report-committed')
      return { report, trace, runPrefix, runDirectory: runPrefix, revision: this.graph.read().revision }
    } catch (error) {
      if (isRoleHandoffSuspended(error)) {
        this.publish('paused')
        return buildRoleHandoffPause(error.details?.handoff, {
          ...(trace ? { trace } : {}),
          ...(runPrefix ? { runPrefix, runDirectory: runPrefix } : {}),
          revision: this.graph.read()?.revision ?? expectedRevision,
        })
      }
      if (supervising) {
        this.publish('supervision-blocked')
        throw error
      }
      if (journal && durableStarted) {
        try {
          journal.append('BLOCKED', {
            code: error.code ?? 'DIRECT_EXECUTION_UNKNOWN_OR_FAILED',
            ...(error.code === 'DIRECT_TOOL_ERROR_BLOCKED' ? { toolErrorBlock: error.details } : {}),
          })
        } catch {
          /* Keep the prior durable fence; never replace it with a guessed outcome. */
        }
      }
      if (trace) {
        this.publish('blocked')
        if (executionScope) {
          try { await (executionScope.close?.() ?? executionScope.dispose?.()) } catch (cleanupError) {
            trace.cleanupError = cleanupError.code ?? 'DIRECT_RUNTIME_CLEANUP_FAILED'
          }
          if (executionScope.snapshotChildEvents) {
            trace.executionEvents = structuredClone(executionScope.snapshotChildEvents())
          }
        }
        trace.status = trace.status === 'TIMEOUT_UNKNOWN' ? trace.status : 'EXECUTION_UNKNOWN_OR_FAILED'
        trace.error = {
          code: error.code ?? 'DYNAMIC_CONTEXT_RUN_FAILED',
          ...(error.code === 'DIRECT_TOOL_ERROR_BLOCKED' ? { toolErrorBlock: error.details } : {}),
          message: this.config.transport === 'direct' ? (error.code ?? 'Direct task execution failed') : error.message,
        }
        if (contract?.violation) trace.contractRejection = contract.violation
        this.saveTrace(runPrefix, trace, traceSaved ? 'failure.json' : 'trace.json', journal)
      }
      throw error
    } finally {
      clearTimeout(timer)
      if (onAbort) signal?.removeEventListener('abort', onAbort)
      try {
        if (handle?.dispose) await handle.dispose()
        if (executionScope) await (executionScope.close?.() ?? executionScope.dispose?.())
      } finally {
        await lease?.release?.()
        this.current = null
        this.busy = false
        resolveDrained()
      }
    }
  }

  saveTrace(runPrefix, trace, fileName = 'trace.json', journal) {
    const stored = this.config.direct?.tracePayloads === 'references' && journal ? journal.externalizeTrace(trace) : trace
    const key = joinKey(runPrefix, fileName)
    const bytes = encoder.encode(JSON.stringify(stored, null, 2) + '\n')
    const receipt = this.host.storage.blobs.writeBytes(key, bytes, { replace: true })
    return {
      kind: 'artifact',
      ref: receipt?.ref ?? this.host.storage.blobs.refFor(key),
      sha256: receipt?.sha256 ?? sha256(bytes),
    }
  }

  close() {
    if (this.closing) return this.closing
    this.closed = true
    this.closing = Promise.resolve().then(async () => {
      try {
        if (this.interaction?.template === this) await this.interaction.close?.()
      } finally {
        if (this.current?.dispose) await this.current.dispose()
        if (this.busy) await this.drained
        this.output?.interrupt?.()
        this.listeners.clear()
        this.workflow.close()
        await this.host.storage.close?.()
      }
    })
    return this.closing
  }
}

export { UnitFlowEngine as DynamicContextRuntime, UnitFlowEngine as DynamicContextPrototype }
