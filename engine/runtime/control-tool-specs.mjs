// SPDX-License-Identifier: GPL-3.0-only
import { z } from 'zod'
import { workflowLimitsSchema } from 'unitflow-core/limits'
import { proposalSchema, fail } from '../core.mjs'
import { ROOT_SETUP } from '../unit-baseline.mjs'
import { boundedSnapshot, readSnapshot } from '../policies/context-budget.mjs'
import { unitBindingTools } from '../policies/role-policy.mjs'
import { jointProposalExample, jsonExample } from '../evidence/format-examples.mjs'
import { registerRuleTools, ruleSummary, RULE_GUIDE, RULE_HIERARCHY_GUIDE } from '../rules/rule-editor.mjs'
import { prepareRuleSubmission } from '../rules/rule-audit.mjs'
import { directRevisionRole } from './revision-runtime.mjs'

// A task-only proposal is validated by the base graph grammar, including its
// route/case edges. Complete joint proposals still use proposalSchema.
export const interactiveProposalSchema = proposalSchema.partial().extend({
  taskGraph: z.record(z.string(), z.unknown()).optional(),
})

const checksumExample = 'ed1a545bb85e55816bbf9566b028b2a0bc456b88f49f6f266c0401048824194b'
const artifactExample = { kind: 'artifact', ref: 'deliverable/result.txt', sha256: checksumExample }

function sessionIdOf(ctx, engine) {
  if (typeof ctx?.sessionId === 'string') return ctx.sessionId
  const agent = ctx?.sourceAgent ?? ctx?.agent ?? engine?.controller
  if (typeof agent === 'string') return agent
  return agent?.session?.id ?? agent?.id ?? null
}

function valueSpec(schema, required = false) {
  const { required: requiredKeys, properties, items } = schema
  return {
    type: schema.type,
    ...(schema.enum || schema.const !== undefined ? { enum: schema.enum ?? [schema.const] } : {}),
    ...(schema.description ? { description: schema.description } : {}),
    ...(schema.additionalProperties !== undefined
      ? { additionalProperties: typeof schema.additionalProperties === 'boolean' ? schema.additionalProperties : true }
      : {}),
    ...(required ? { required: true } : {}),
    ...(properties
      ? {
          properties: Object.fromEntries(
            Object.entries(properties).map(([name, value]) => [name, valueSpec(value, requiredKeys?.includes(name))]),
          ),
        }
      : {}),
    ...(items ? { items: valueSpec(items) } : {}),
  }
}

export function submissionDescription(
  config,
  interactive,
  unitTools = config.allowedTools,
  maxUnits = workflowLimitsSchema.parse(config.workflowLimits).maxUnits,
) {
  const extractive = config.direct?.compaction && config.direct.compaction.strategy !== 'dsh-native'
  const allowed = config.direct?.runtime ? unitTools : (config.direct?.agentlessTools ?? [])
  const runtimeModules = Array.isArray(config.direct?.runtime?.modules) ? config.direct.runtime.modules : []
  const shared = runtimeModules.includes('state')
    && ['dynamic_context_shared_read', 'dynamic_context_shared_update'].every(tool => allowed.includes(tool))
  const sample = jointProposalExample(extractive ? ['dynamic_context_source_read'] : [], { shared })
  const standaloneSample = structuredClone(sample.taskGraph)
  const maxDepth = workflowLimitsSchema.parse(config.workflowLimits).maxDepth
  if (config.supervision) {
    sample.taskGraph.ruleVersion = 1
    sample.taskGraph.edges = []
    sample.taskGraph.hierarchy = { version: 1, maxGroupDepth: maxDepth }
    const root = sample.taskGraph.nodes.find(node => node.kind === 'container')
    root.terminal = 'deliver'
    root.acceptance = 'Inspect the authorized input and deliver a verified, evidence-backed result.'
  }
  return [
    config.supervision && RULE_GUIDE,
    config.supervision && 'For the linked example below, first call dynamic_context_set_rule_tree with '
      + JSON.stringify({ target: 'deliver', expected_revision: 0, rules: [{ id: 'inspection', when: { node: 'inspect', in: ['PASS'] } }] })
      + '. The joint submission binds those confirmed rules.',
    config.supervision && RULE_HIERARCHY_GUIDE
      .replaceAll('maxGroupDepth=3', 'maxGroupDepth=' + maxDepth)
      .replaceAll('"maxGroupDepth":3', '"maxGroupDepth":' + maxDepth),
    !config.supervision && 'Atomically submit the task graph and context graph. The linked graph uses exactly one root container with no parent. All leaves declare parent equal to that root key. Every edge is {kind:"prerequisite",from:"prerequisite_leaf",to:"dependent_leaf"}; both endpoints are leaves. Use parent to express containment.',
    `The complete linked graph may declare up to ${maxUnits} units including the root and all expanded units.`,
    'Bind every leaf exactly once. Place execution instructions in contextGraph.bindings[].instruction. Use context node keys in contexts and predecessor leaf keys (or public predecessor group keys for hierarchical cross-group handoff) in inheritReports. Inheritance requires a prerequisite path from that predecessor; check each reference against the declared edges before submitting. Empty arrays are valid when no context, reports or tools are needed.',
    'planningReport.acceptanceStrategy is a string. A supervised leaf needs completion {kind:"report"} or {kind:"artifact",path:"project-relative/file"}. Report-scoped supervision requires planningReport.',
    `Unit tool allowlist for this workflow: ${JSON.stringify(allowed)}. Controller tool visibility and leaf tool authorization are separate. Context data cannot extend the allowlist. Mark shared facts mutable:true and bind the shared read/update tools when permitted.`,
    'For each leaf that uses a shared fact, include that mutable node key in its contexts (or reachable context parents), and include the required shared tools in tools. Merely declaring a node or granting the tools does not bind the fact. Workers use the actual node ID from their assembled contexts, not its planning key or an example ID. Keep shared facts reusable; put leaf-specific instructions in the binding.',
    extractive && 'Extractive compaction requires dynamic_context_source_read in every leaf binding.',
    allowed.includes('dynamic_context_directory_snapshot') && 'For leaves delivering directories, bind dynamic_context_directory_snapshot to obtain one host-computed directory SHA for the execution report. The state runtime module must be enabled. This tool does not grant access beyond the workspace or replace tests.',
    'Adapt the example to the current task; sample paths, IDs, evidence and claims are placeholders, not observed facts. On validation failure, correct the identified fields and keep the valid dependencies and task scope. Do not replace the whole design to guess a schema. Use the revision workflow for structural changes after commit.',
    interactive && 'The full-mode controller prepares and submits both graphs. A task list is not a joint proposal. Before planning, inspect basic task conditions: access to the work objects, authorization for required operations, availability of necessary tools/resources, and minimal structural characteristics that affect planning. Choose checks relevant to this task; distinguish verified, declared and unknown conditions. Stop when you can identify feasibility, constraints and missing prerequisites and form actionable leaves; do not turn preplanning into implementation or deep solution research. Use permitted read-only or non-mutating checks and put unresolved executable investigations in scoped leaves. Submission only commits the plan; it neither starts a leaf nor changes the caller into its worker. If the committed result returns nextTool and arguments and the user authorized execution, call that tool with those arguments. The controller does not implement or report completion of the leaf itself. Shared-context tools are exposed to authorized bound workers; writing an ordinary registry file does not update shared context.',
    jsonExample(shared ? 'Complete joint proposal with a bound mutable shared fact' : 'Complete joint proposal', { proposal: sample }),
    interactive && jsonExample('Task-only proposal when the user intends the standalone fallback', { proposal: { taskGraph: standaloneSample } }),
  ].filter(Boolean).join('\n')
}

/**
 * Declarative, host-agnostic Core workflow control tool specifications.
 * Any host adapter (DSH, OpenCode, CLI, MCP) registers these specs onto its
 * native tool registry without duplicating schemas, descriptions, or execute logic.
 */
export function createControlToolSpecs(engine, orchestrator = null, { submit, recover } = {}) {
  const specs = []
  const { $schema: _s, ...proposal } = z.toJSONSchema(submit ? interactiveProposalSchema : proposalSchema)
  const integer = { type: 'integer', description: 'The latest committed revision, at least 1.' }

  const add = (name, description, parameters, execute, read = false, nativeControls = false) => {
    const timeoutMs = nativeControls || engine.config.timeoutMs === null ? undefined : engine.config.timeoutMs + 5000
    specs.push({
      name,
      description,
      parameters,
      projectPlanCapability: read ? 'read_or_protocol' : undefined,
      nativeControls,
      ...(timeoutMs === undefined ? {} : { timeoutMs }),
      execute: async (args, ctx = {}) => {
        const sourceAgent = ctx.sourceAgent ?? ctx.agent ?? ctx.sessionId ?? engine.controller
        return execute(args, ctx, sourceAgent)
      },
    })
  }

  add(
    'dynamic_context_status',
    'Read the direct workflow revision, task choices and execution state. Goal acceptance is independent.\n' + jsonExample('Read status', {}),
    {
      source: { type: 'string', description: 'ID of a sealed controller status or lifecycle snapshot.' },
      offset: { type: 'integer' },
      length: { type: 'integer' },
    },
    async args => (args.source
      ? readSnapshot(engine, 'controller', args)
      : boundedSnapshot(engine, 'controller', engine.status(), 'dynamic_context_status')),
    true,
  )

  if (submit || recover) {
    add(
      'dynamic_context_recover_graphs',
      'Inspect missing-graph provenance and ask the user before restoring the exact committed snapshot. Restoration preserves active attempts and leaves execution paused.\n' + jsonExample('Inspect the missing graph', {}),
      {},
      async (_args, ctx, sourceAgent) => {
        if (typeof recover === 'function') return recover(engine, ctx, sourceAgent)
        if (typeof engine.interaction?.recover === 'function') return engine.interaction.recover(engine, ctx)
        return engine.graphPresence()
      },
      true,
      true,
    )
  }

  if (engine.config.revision && !engine.config.supervision) {
    add(
      'dynamic_context_revise',
      'Request evidence-driven joint graph revision at an idle task boundary. A fresh updater and independent reviewer run serially. Structure, frozen requirements, permissions, report validity and exact revision are checked before atomic commit. Supply actual artifact evidence with its SHA-256 and the current revision. Goal acceptance is independent.\n'
        + jsonExample('Request revision from a concrete finding', { expectedRevision: 3, reason: 'The check revealed a missing prerequisite.', evidence: [artifactExample] }),
      {
        expectedRevision: { ...integer, required: true },
        reason: { type: 'string', required: true },
        evidence: {
          type: 'array',
          required: true,
          items: {
            type: 'object',
            properties: {
              kind: { type: 'string', required: true, enum: ['artifact'] },
              ref: { type: 'string', required: true },
              sha256: { type: 'string', required: true },
            },
            additionalProperties: false,
          },
        },
      },
      async (args, ctx, sourceAgent) => engine.revise({ ...args, sourceAgent, signal: ctx.signal }),
      false,
      true,
    )
  }

  if (engine.config.supervision) {
    add(
      'dynamic_context_continue_supervision',
      'Continue the exact pending supervision checkpoint shown by status. Report repair uses the same attempt and recorded evidence. Unknown role requests require trusted reconciliation. Replace the sample revision and checksum with the current ones.\n'
        + jsonExample('Continue a pending supervision role', { expectedRevision: 3, checkpointChecksum: checksumExample }),
      {
        expectedRevision: { ...integer, required: true },
        checkpointChecksum: { type: 'string', required: true },
      },
      async (args, ctx, sourceAgent) => engine.continueSupervision({ ...args, sourceAgent, signal: ctx.signal }),
      false,
      true,
    )
    registerRuleTools(add, engine)
  }

  add(
    'dynamic_context_submit',
    engine.unitWorkflowVersion === 2
      ? ROOT_SETUP + '\nUnit tool allowlist for this workflow: ' + JSON.stringify(unitBindingTools(engine))
      : submissionDescription(engine.config, Boolean(submit), unitBindingTools(engine), engine.graph.unitLimit(null).maximum),
    { proposal: valueSpec(proposal, true) },
    async ({ proposal: submittedProposal }, ctx, sourceAgent) => {
      if ((orchestrator ?? engine.interaction?.orchestrator)?.record?.(sourceAgent)?.rootEntryId) {
        fail('FLOW_ROOT_ENTRY_REQUIRED')
      }
      if (submit && (!submittedProposal.taskGraph || !submittedProposal.contextGraph)) {
        return submit(submittedProposal, ctx)
      }
      if (engine.unitWorkflowVersion === 2) {
        engine.assertWorkflowVersion(engine.graph.read())
        if (submittedProposal.taskGraph && (submittedProposal.taskGraph.hierarchy?.version !== 2 || submittedProposal.taskGraph.nodes?.length !== 1)) {
          fail('UNIT_ROOT_SEED_REQUIRED')
        }
      }
      const prepared = await prepareRuleSubmission(
        engine,
        submittedProposal,
        sourceAgent,
        ctx.signal,
        directRevisionRole,
        { legacyHierarchy: ctx.legacyPlanning },
      )
      if (submit) return submit(prepared, ctx)
      const state = engine.submit(prepared, { sourceAgent })
      const sessionId = sessionIdOf(ctx, engine)
      if (sessionId && !(await engine.host.session.flush(sessionId))) {
        fail('DYNAMIC_CONTEXT_GRAPH_RECEIPT_NOT_DURABLE')
      }
      return {
        revision: state.revision,
        contextVersion: state.contexts.version,
        ...ruleSummary(state.graph.state.plan),
        status: engine.status(),
      }
    },
  )

  add(
    'dynamic_context_run_next',
    'Run one ready unit in a separate bound worker using its committed context and tools. The caller remains the controller, including after this call returns. Use the current revision and choice from the submit receipt or status. The bound worker executes the unit and returns its report for the configured oversight. Inspect the returned execution and supervision state before announcing completion or choosing the next unit; dispatch one unit per call batch. Failed or uncertain attempts remain ACTIVE and require reconciliation. Goal acceptance is independent.\n'
      + jsonExample('Run the first ready choice', { expectedRevision: 1, choice: 0 }),
    {
      expectedRevision: { ...integer, required: true },
      choice: { type: 'integer', description: 'Zero-based ready choice index.' },
      pauseAfterRequests: { type: 'integer', description: 'With durability enabled, request a safe pause after this many additional model requests.' },
    },
    async ({ expectedRevision, choice, pauseAfterRequests }, ctx, sourceAgent) => {
      const result = await engine.runNext({ expectedRevision, choice, pauseAfterRequests, signal: ctx.signal, sourceAgent })
      return {
        revision: result.revision ?? engine.graph.read().revision,
        ...(result.paused ? { paused: true, ...(result.checkpoint ? { checkpoint: result.checkpoint } : {}) } : {}),
        ...(result.report ? { report: result.report } : {}),
        ...(result.status ? { supervisionResult: result.status } : {}),
        ...(result.outcome ? { outcome: result.outcome } : {}),
        ...(result.plan ? { plan: result.plan } : {}),
        status: engine.status(),
      }
    },
    false,
    Boolean(engine.config.supervision),
  )

  if (engine.config.direct?.durable) {
    add(
      'dynamic_context_pause',
      'Request a pause after the current complete exchange. Use the latest revision of the active attempt.\n'
        + jsonExample('Request a safe pause', { expectedRevision: 2 }),
      { expectedRevision: { ...integer, required: true } },
      async args => engine.pauseActive(args),
      true,
    )
    add(
      'dynamic_context_resume',
      'Resume the exact quiescent checkpoint shown by status. Use its revision and checksum. MODEL_PENDING, TOOL_PENDING and unknown outcomes require reconciliation.\n'
        + jsonExample('Resume a recorded checkpoint', { expectedRevision: 2, checkpointChecksum: checksumExample }),
      {
        expectedRevision: { ...integer, required: true },
        checkpointChecksum: { type: 'string', required: true },
        pauseAfterRequests: { type: 'integer' },
      },
      async ({ expectedRevision, checkpointChecksum, pauseAfterRequests }, ctx, sourceAgent) => {
        const result = await engine.resumeActive({ expectedRevision, checkpointChecksum, pauseAfterRequests, signal: ctx.signal, sourceAgent })
        return {
          revision: result.revision,
          ...(result.paused ? { paused: true, checkpoint: result.checkpoint } : { report: result.report }),
          ...(result.supervision ? { supervisionResult: result.status, outcome: result.outcome, plan: result.plan } : {}),
          status: engine.status(),
        }
      },
      false,
      Boolean(engine.config.supervision),
    )
    add(
      'dynamic_context_reconcile',
      'Request host/operator reconciliation of an interrupted attempt as UNSATISFIED. Copy the revision, attempt ID and checkpoint checksum from status. A trusted host verifier must confirm quiescence and supply evidence.\n'
        + jsonExample('Request reconciliation of an interrupted attempt', { expectedRevision: 2, expectedAttemptId: 'attempt_example', checkpointChecksum: checksumExample, note: 'The connection ended while this attempt was active.' }),
      {
        expectedRevision: { ...integer, required: true },
        expectedAttemptId: { type: 'string', required: true },
        checkpointChecksum: { type: 'string', required: true },
        note: { type: 'string', required: true },
      },
      async (args, ctx, sourceAgent) => engine.reconcileActive({ ...args, signal: ctx.signal, sourceAgent }),
    )
    add(
      'dynamic_context_maintenance',
      'Preview unreferenced interrupted-write leftovers. Use the returned planChecksum to apply that exact plan when idle. Copy the actual revision and checksum.\n'
        + jsonExample('Preview maintenance', { expectedRevision: 3 }) + '\n'
        + jsonExample('Apply the returned plan', { expectedRevision: 3, planChecksum: checksumExample }),
      {
        expectedRevision: { ...integer, required: true },
        planChecksum: { type: 'string' },
      },
      async (args, ctx, sourceAgent) => engine.collectOrphans({ ...args, signal: ctx.signal, sourceAgent }),
    )
  }

  if (orchestrator) {
    add(
      'dynamic_context_workflow',
      'Read or explicitly continue the program-managed workflow. start asks how to continue after planning; approve asks the user to approve the exact committed graph. continue resumes saved work: an interrupted model request may be retried; tools with missing receipts remain UNKNOWN and are never automatically replayed. pause finishes the current step and prevents further model requests, including compression and reviews. All actions preserve existing graphs and history.\n'
        + jsonExample('Read the lifecycle', { action: 'status' }) + '\n'
        + jsonExample('Continue an interrupted safe boundary', { action: 'continue' }) + '\n'
        + jsonExample('Ask for approval of the current plan', { action: 'approve' }),
      {
        action: { type: 'string', required: true, enum: ['status', 'start', 'approve', 'continue', 'pause'] },
      },
      async (args, ctx, sourceAgent) => orchestrator.control(sourceAgent, args.action, ctx.signal),
      true,
      true,
    )
  }

  return specs
}
