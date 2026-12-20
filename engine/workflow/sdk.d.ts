import type { Hook } from 'unitflow-core/registry'
export type { Hook } from 'unitflow-core/registry'
export type Json = null | boolean | number | string | Json[] | { [key: string]: Json }
import type { Entry, Event, Page, PageRequest } from 'unitflow-core/registry'
export type { Event, Page, PageRequest, Entry } from 'unitflow-core/registry'
export interface Scope<R extends string> {
  readonly id: string
  readonly scopeId: string
  readonly signal?: AbortSignal
  readonly event: Event
  list(options?: PageRequest): Promise<Page>
  read(id: string): Promise<Json>
  events(options?: PageRequest): Promise<Page>
  role(id: R, input?: Json, options?: { materials?: string[] }): Promise<Json>
  deliver(target: { pluginId: string; id: string; version: string }, data: Json): Promise<Json>
  wait(name: string): Promise<Json>
  requestChange(args: { reason: string; scopeId?: string }): Promise<Json>
  requestRebaseline(args: { reason: string; scopeId?: string }): Promise<Json>
}
export interface Unit<R extends string> extends Scope<R> {
  route(): Promise<'planned' | 'execute'>
  plan(): Promise<'planned'>
  bindDelivery(args?: { deliveries?: Json[]; reason?: string }): Promise<Json>
  report(value: {
    summary: string
    artifacts?: Json[]
    failedCallId?: string
    executionReport?: Json
  }): Promise<void>
  execute(): Promise<boolean>
  children(): Promise<boolean>
}
export interface RootReview {
  verdict: 'APPROVE' | 'REJECT'
  reason: string
}
export interface RootEntryEvent extends Event {
  kind: 'rootEntry'
  input: {
    contractId: string
    historyThrough: number
    afterPlanning: 'auto_start' | 'await_approval'
    acceptanceVersion: 1 | null
  }
}
export interface RootEntry<R extends string>
  extends Omit<Scope<R>, 'requestChange' | 'requestRebaseline' | 'event'> {
  readonly event: RootEntryEvent
  design(feedback?: string): Promise<Json>
  review(proposal: Json, role?: R): Promise<RootReview>
  submitReview(proposal: Json, decision: RootReview): Promise<RootReview>
}
export interface Layer<R extends string> extends Scope<R> {
  reviewResult(): Promise<void>
  reviewGate(): Promise<void>
  inspectResult(): Promise<Json>
  partitionEvidence(options?: { policy?: Json }): Promise<Json>
  requestReview(options?: {
    profile?: { duty?: 'result_check'; routeAlias?: string; promptOverride?: string }
    partition?: Json
    maxWorkReturns?: number
    enforceGates?: boolean
  }): Promise<Json>
  evaluateGates(options?: {
    review?: Json
    partition?: Json
    remaining?: number
    recordSoftBlock?: boolean
  }): Promise<Json>
  resolve(options: {
    action: 'COMMIT' | 'REWORK' | 'REPAIR_REPORT' | 'REPLAN'
    assessment?: Json
    review?: Json
    outcome?: 'PASS' | 'FAILED' | 'COMPLETE' | 'BLOCKED'
    reworkLimitExhausted?: boolean
    maxWorkReturns?: number
    reason?: string
    issues?: Json[]
  }): Promise<Json>
  commit(args: { proposal: string; reason: string }): Promise<Json>
  returnProposal(args: {
    proposal: string
    reason: string
    issues?: { path: string; reason: string; item?: string }[]
  }): Promise<Json>
  commitGate(args: { reason: string; decision?: Json; report?: Json }): Promise<Json>
  reopen(args: { unitIds: string[]; evidence: Json[] }): Promise<Json>
}
export interface StageScope<R extends string>
  extends Pick<
    Scope<R>,
    'id' | 'scopeId' | 'event' | 'signal' | 'role' | 'list' | 'read' | 'events' | 'deliver' | 'wait'
  > {
  submitStage(decision: Json): Promise<Json>
  runStage(role?: R): Promise<Json>
  editRules?(
    tool:
      | 'dynamic_context_set_rule_tree'
      | 'dynamic_context_set_rule'
      | 'dynamic_context_set_named_rule'
      | 'dynamic_context_edit_rule_part'
      | 'dynamic_context_read_rules'
      | 'dynamic_context_manage_rules',
    args: Json
  ): Promise<Json>
}
export interface Blockage<R extends string> extends Scope<R> {
  reviewBlockage(): Promise<void>
  reopen(args: { unitIds: string[]; evidence: Json[] }): Promise<Json>
}
export interface UserInput<R extends string> extends Scope<R> {
  reply(summary: string): Promise<string>
  dispatch(
    jobs: { role: R; unitId?: string; instruction: string; when: 'now' | 'when_ready' }[]
  ): Promise<string>
  dispatchUser(event: Event): Promise<void>
  updateFact(args: { scopeId: string; id: string; expectedRevision: number; content: string }): Promise<Json>
}
export interface Workflow<R extends string> {
  enterRoot?(root: RootEntry<R>, event: RootEntryEvent): Promise<void>
  stages?: Partial<
    Record<
      import('unitflow-core/registry').Stage,
      (scope: StageScope<R>, event: Event) => Promise<void>
    >
  >
  runUnit(unit: Unit<R>): Promise<boolean>
  betweenUnits(layer: Layer<R>, event: Event): Promise<void>
  onBlockage(scope: Blockage<R>, incident: Event): Promise<void>
  onUserInput(scope: UserInput<R>, message: Event): Promise<void>
}
export function profileDeclaration(ids: string[]): string

export interface Owner {
  scope: string
  owner: string
  generation: number
}
export interface Inspection {
  scope: string
  version: string | null
  list(request?: PageRequest): Page
  events(request?: PageRequest): Page
  read(id: string): Json
}
export interface WorkflowControl {
  inspect(scope: string, options?: { descendants?: boolean }): Inspection
  claim(scope: string, owner: string, options?: { previousGeneration?: number }): Owner
  submit(
    token: Owner,
    input: {
      eventId: string
      version: string | null
      action: 'wake' | 'propose' | 'requestChange' | 'requestRebaseline' | 'reopen'
      args: Json
    }
  ): Json
  subscribe(
    scope: string,
    options?: {
      cursor?: number
      limit?: number
      descendants?: boolean
      signal?: AbortSignal
      intervalMs?: number
    }
  ): AsyncIterable<Entry>
}
export type WorkflowService = import('unitflow-core/registry').FlowRegistry & {
  forWorkflow(id: string): WorkflowControl
}
export function createFlowRegistry(config: {
  projectRoot?: string
  workflowFlows?: {
    scripts?: Partial<Record<Hook, string>>
    deadlineMs?: number
    legacyScriptRecovery?: {
      workflowId: string
      invocationId: string
      archive: string
      sha256: string
      extends?: string
      provenance: 'original-environment' | 'release-copy'
      sourceRef: string
    }[]
  }
}): WorkflowService
export const FLOW_SERVICE: 'dynamicContextWorkflows'
