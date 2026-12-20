// SPDX-License-Identifier: GPL-3.0-only

// Host Protocol v1
export { HOST_PROTOCOL, hostProtocol, bindHost, negotiateCapabilities } from './protocol.mjs'

// Core Ledger, Engine, Orchestrator & Declarative Control Tools
export {
  UnitFlowCore,
  UnitFlowCore as DynamicContextCore,
  UnitFlowError,
  DynamicContextError,
  fail,
  proposalSchema,
  validateState,
} from './engine/core.mjs'
export {
  UnitFlowEngine,
  DynamicContextRuntime,
  DynamicContextPrototype,
  validateCoreConfig,
  durableConfigHash,
  checkCheckpointRelease,
} from './engine/runtime/engine.mjs'
export {
  ROLE_HANDOFF_SUSPENDED,
  isRoleHandoffSuspended,
  roleHandoffSuspendedError,
  buildRoleHandoffPause,
  assertExternalDeliveryEnvelope,
} from './engine/runtime/role-handoff.mjs'
export {
  UnitFlowOrchestrator,
  WorkflowOrchestrator,
  LIFECYCLE_RECORD,
  EXECUTION_OPTIONS,
  MANAGED_GUIDANCE,
} from './engine/runtime/orchestrator.mjs'
export {
  createControlToolSpecs,
  submissionDescription,
  interactiveProposalSchema,
} from './engine/runtime/control-tool-specs.mjs'

// Workflow SDK & Roles
export {
  WorkflowRuntime,
  createFlowRegistry,
  FLOW_SERVICE,
  LEGACY_FLOW_SERVICE,
  flowSettings,
  flowSignal,
  stableUuid,
  profileDeclaration,
} from './engine/workflow/runtime.mjs'
export { FlowJournal } from './engine/workflow/journal.mjs'
export { MemoryFlowJournalStore } from './engine/workflow/memory-journal-store.mjs'
export { RoleDirectory, ROLE_DIRECTORY, UNITFLOW_ROLE_DIRECTORY } from './engine/workflow/roles.mjs'
export { hooks, stages, flowError, FlowRegistry, ManagedSteps } from './graph/workflow-sdk.mjs'

// Graph & View Model
export { TransactionGraph, digest, canonical, copy, legalNext, reworkClosure } from './graph/core.mjs'
export { formatGraphView, graphPresentation, branchLayout } from './engine/view-model.mjs'

// Durable Execution
export { DirectJournal } from './engine/execution/direct-journal.mjs'
export { runDurableLoop, capValidationFeedbackEnvelope, isPureReadTool } from './engine/execution/durable-loop.mjs'
export {
  DEFAULT_ADMISSION_GUARD_OPTIONS,
  formatAdmissionPinpoint,
  computeAdmissionFingerprint,
  AdmissionLoopGuard,
} from './engine/execution/admission-guard.mjs'
export { recoverDirectCheckpoint } from './engine/execution/recovery.mjs'

// Kernel v2 Domain-Agnostic Assurance Primitives & Workflow Ports
export {
  KERNEL_PROVENANCE_TIER,
  KERNEL_PROVENANCE_RANK,
  normalizeProvenanceTier,
  createAssuranceContext,
  matchesAssuranceEpoch,
  AppendOnlyEvidenceLedger,
} from './engine/evidence/evidence-ledger.mjs'
export {
  DEFAULT_MAX_SOFT_BLOCKS,
  AssuranceKernel,
} from './engine/evidence/assurance-kernel.mjs'
export { bindUnitDelivery, createAssuranceLayerPorts } from './engine/workflow/assurance-ports.mjs'
export { prepareWorkHandoff } from './engine/runtime/supervision-runtime.mjs'
export {
  dynamicPrecomputeThreshold,
  PrecomputeSummaryCache,
  computeSplitBoundPressure,
} from './engine/execution/native-compaction.mjs'

// UnitFlow v3 Dynamics & Operators (O1-O7)
export {
  SEMANTIC_CLAIM_TOOL,
  semanticClaimSchema,
  compileHostExecutionReport,
  selectVerbatimReceiptQuote,
} from './engine/evidence/auto-report-compiler.mjs'
export {
  EVIDENCE_PROVENANCE,
  EVIDENCE_PROVENANCE_RANK,
  createEvidenceEntry,
  isEvidenceFresh,
  EvidenceLattice,
  buildPreAuditTaintPartition,
  scanMissingExternalDepSignals,
} from './engine/evidence/taint-and-provenance.mjs'
export {
  TERMINAL_STATES,
  PROVENANCE_RANK,
  compareUntaintedCandidates,
  evaluateMechanicalCandidateDominance,
  evaluateSixStateTerminalGate,
  CandidateSnapshotStore,
} from './engine/runtime/candidate-snapshot-store.mjs'
export {
  DEFAULT_LEDGER_PROMPT_MAX_UTF8_BYTES,
  DEFAULT_WARM_PREFIX_TOKEN_CAP,
  shouldUseWarmPrefixRework,
  FalsificationLedger,
} from './engine/runtime/falsification-ledger.mjs'
export {
  PREDICATE_STRENGTH_RANK,
  requirementTextSha256,
  createThreeLayerContract,
  validateNonWeakeningRebaseline,
  ContractRebaselineHub,
  evaluateFastSingleLeafEntry,
} from './engine/runtime/contract-rebaseline.mjs'
export { AdaptiveFissionController } from './engine/runtime/adaptive-fission.mjs'
export {
  EPISTEMIC_ESCALATION_ROLES,
  V22_COGNITIVE_ESCALATION_ROLES,
  promptSuppliesExactExternalSpecs,
  TaskBudgetEscalationGuard,
} from './engine/policies/budget-escalation-guard.mjs'
export { STRICT_V3_ROLE_INFORMATION, resolveStrictV3Information } from './engine/workflow/visibility.mjs'
export { evaluateHardAuditGate } from './engine/runtime/supervision-runtime.mjs'

// Reference Host (in-memory Host Protocol v1 implementation)
export { MemoryBlobStore, MemoryLedgerStore, createReferenceHost } from './testing/reference-host.mjs'
