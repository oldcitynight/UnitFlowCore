// SPDX-License-Identifier: GPL-3.0-only
import { digest, GraphError } from 'unitflow-core/graph'

export const GRAPH_COMMIT_RECORD = 'plugin:dsh-dynamic-context/graphs-committed-v1'

export const GRAPH_PRESENCE_STATES = Object.freeze([
  'NEVER_CREATED',
  'READY',
  'WITNESS_INVALID',
  'INVALID_AFTER_COMMIT',
  'UNVERIFIED_GRAPH_DATA',
  'TASK_GRAPH_LOST',
  'CONTEXT_GRAPH_LOST',
  'COMMIT_WITNESS_MISSING',
  'COMMIT_REQUIRES_RECONCILIATION',
  'BOTH_GRAPHS_LOST',
  'GRAPH_WITNESS_CONFLICT',
])

export const isGraphPresenceReady = state => state === 'NEVER_CREATED' || state === 'READY'

export function classifyGraphReadError({ priorCommitted = false, rawObject = null, error = null } = {}) {
  let kind = priorCommitted ? 'INVALID_AFTER_COMMIT' : 'UNVERIFIED_GRAPH_DATA'
  if (priorCommitted && rawObject && typeof rawObject === 'object') {
    if (!rawObject.graph && rawObject.contexts) kind = 'TASK_GRAPH_LOST'
    else if (rawObject.graph && !rawObject.contexts) kind = 'CONTEXT_GRAPH_LOST'
  }
  return {
    state: kind,
    previouslyCommitted: Boolean(priorCommitted),
    code: error?.code ?? error?.name ?? 'UNKNOWN',
  }
}

export function classifyGraphPresence({ witness = null, state = null, witnessError = null, readError = null, rawObject = null } = {}) {
  if (witnessError) {
    return { state: 'WITNESS_INVALID', previouslyCommitted: null, code: witnessError.code ?? witnessError.name ?? 'WITNESS_INVALID' }
  }
  const prior = Boolean(witness?.committed)
  if (readError) {
    return classifyGraphReadError({ priorCommitted: prior, rawObject, error: readError })
  }
  if (!witness) {
    return { state: state ? 'COMMIT_WITNESS_MISSING' : 'NEVER_CREATED', previouslyCommitted: state ? null : false }
  }
  if (witness.phase === 'PREPARED') {
    return {
      state: 'COMMIT_REQUIRES_RECONCILIATION',
      previouslyCommitted: prior,
      canReconcile: Boolean(state && state.checksum === witness.candidateChecksum),
    }
  }
  if (!state) {
    return {
      state: 'BOTH_GRAPHS_LOST',
      previouslyCommitted: true,
      lastRevision: witness.committed.revision,
      witnessChecksum: witness.checksum,
    }
  }
  if (state.checksum !== witness.committed.checksum) {
    return { state: 'GRAPH_WITNESS_CONFLICT', previouslyCommitted: true }
  }
  return {
    state: 'READY',
    previouslyCommitted: true,
    revision: state.revision,
    witnessChecksum: witness.checksum,
  }
}

export function buildRecoveryPlan({ witness = null, presence }) {
  return {
    ...presence,
    recoveryRequired: !isGraphPresenceReady(presence.state),
    canRestore: witness?.phase === 'COMMITTED' && Boolean(witness.committed),
    ...(witness?.phase === 'COMMITTED'
      ? {
          expectedWitnessChecksum: witness.checksum,
          restoreRevision: witness.committed.revision,
          activeAttemptPreserved: Boolean(witness.committed.graph?.state?.active),
        }
      : {}),
    instruction: 'Never create a replacement graph or downgrade a previously committed workflow because files are missing. Restore an exact verified snapshot or investigate; restoration does not resume execution or clear an active/unknown attempt.',
  }
}

export function validateWitnessRecord(value, { binding, validateState, verifiedState } = {}) {
  const fail = code => { throw new GraphError(code) }
  if (!value || !Number.isSafeInteger(value.revision) || value.revision < 1
      || (binding !== undefined && value.binding !== binding)
      || !['PREPARED', 'COMMITTED'].includes(value.phase)) fail('GRAPH_WITNESS_INVALID')
  const { checksum, ...body } = value
  if (checksum !== digest(body) || !/^[a-f0-9]{64}$/.test(value.candidateChecksum)) fail('GRAPH_WITNESS_INVALID')
  if (value.committed && value.committed !== verifiedState && typeof validateState === 'function') {
    validateState(value.committed)
  }
  if (value.phase === 'COMMITTED' && value.committed?.checksum !== value.candidateChecksum) fail('GRAPH_WITNESS_INVALID')
  return value
}
