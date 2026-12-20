// SPDX-License-Identifier: GPL-3.0-only
import { randomUUID, createHash } from 'node:crypto'
import { digest } from 'unitflow-core/graph'
import { located } from 'unitflow-core/validation'

const sha = bytes => createHash('sha256').update(bytes).digest('hex')

function joinKey(...parts) {
  return parts
    .filter(part => typeof part === 'string' && part.length > 0)
    .map(part => part.replaceAll('\\', '/').replace(/^\/+|\/+$/g, ''))
    .filter(Boolean)
    .join('/')
}

function normalizeRunPrefix(runner, state, blobs) {
  const raw = typeof runner.activeRunBlobKey === 'function'
    ? runner.activeRunBlobKey(state)
    : typeof runner.activeRunDirectory === 'function'
      ? runner.activeRunDirectory(state)
      : null
  if (typeof raw !== 'string' || !raw.trim()) {
    throw located('GUIDANCE_SUSPENSION_TRACE_MISSING', { path: '/active', reason: 'Active run trace key is unavailable.' })
  }
  const fromRef = typeof blobs.keyFromRef === 'function' ? blobs.keyFromRef(raw) : null
  return joinKey(fromRef ?? raw)
}

export function activeOriginRevision(state) {
  const active = state.graph.state.active
  return state.graph.events.find(row => row.type === 'BEGUN' && row.data.attemptId === active?.attemptId)?.seq ?? state.revision
}

export function suspendForGuidance(runner, guidance, job) {
  const state = runner.graph.read(), active = state.graph.state.active
  if (!active || !['READY', 'REWORK_RESULT'].includes(state.supervision?.phase) || !runner.checkpointStatus()?.resumablePhase) {
    throw located('GUIDANCE_SUSPENSION_NOT_SAFE', { path: '/active', reason: 'A durable tool boundary with a known result is required before suspending the current attempt.' })
  }
  const blobs = runner.host.storage.blobs
  const sourceKey = joinKey(normalizeRunPrefix(runner, state, blobs), 'trace.json')
  const bytes = blobs.readBytes(sourceKey)
  const key = `suspensions/${randomUUID()}.json`
  const receipt = blobs.writeBytes(key, bytes, { exclusive: true })
  const evidence = { kind: 'artifact', ref: receipt.ref, sha256: receipt.sha256 ?? sha(bytes) }
  runner.graph.adoptCheckpoint({ expectedRevision: state.revision, attemptId: active.attemptId, owner: active.owner })
  runner.graph.suspend({
    expectedRevision: state.revision,
    evidence: [evidence],
    note: 'User guidance suspended unfinished work before blueprint revision.',
    metadata: {
      contextVersion: state.contexts.version,
      contextHash: digest(state.contexts),
      scopeId: job.scopeId,
      guidanceId: guidance.id,
      userMessage: guidance.message,
      checkpoint: runner.checkpointStatus().checksum,
    },
  })
  return runner.graph.read()
}

export function suspensionSource(runner, held, signal) {
  const ref = held.evidence[0]
  const evidencePort = runner.host.storage.evidence
  evidencePort.verify('ledger', ref, signal, runner.graph?.artifactOptions)
  const trace = JSON.parse(evidencePort.readText('ledger', ref.ref))
  evidencePort.verify('ledger', ref, signal, runner.graph?.artifactOptions)
  return trace
}

export function resolveGuidanceSuspension(runner) {
  const state = runner.graph.read(), held = state.graph.state.suspended
  if (!held || state.supervision.phase !== 'READY') return null
  const id = held.active.nodeId, node = state.graph.state.plan.nodes.find(row => row.id === id)
  const same = digest(node ?? null) === digest(held.node) && digest(state.graph.state.plan.edges.filter(row => row.to === id)) === digest(held.incoming)
    && held.metadata.contextVersion === state.contexts.version && held.metadata.contextHash === digest(state.contexts)
  const mode = same ? 'resume' : 'supersede'
  runner.graph.resolveSuspension({ expectedRevision: state.revision, attemptId: held.active.attemptId, mode })
  runner.publish?.('guidance-suspension-' + mode)
  return { mode, held }
}
