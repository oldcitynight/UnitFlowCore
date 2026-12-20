// SPDX-License-Identifier: GPL-3.0-only
import { digest } from 'unitflow-core/graph'
import { activeOriginRevision } from '../suspension.mjs'
import { acceptanceEnabled } from '../acceptance-protocol.mjs'
import { DirectJournal } from '../execution/direct-journal.mjs'
import { fail } from '../core.mjs'
import { supervisionAuthority } from './supervision-runtime.mjs'

const normKey = key => String(key ?? '').replaceAll('\\', '/').replace(/^\/+/, '').replace(/\/+$/, '').replace(/\/+/g, '/')
const dirnameKey = key => { const k = normKey(key); const i = k.lastIndexOf('/'); return i === -1 ? '' : k.slice(0, i) }
const basenameKey = key => { const k = normKey(key); const i = k.lastIndexOf('/'); return i === -1 ? k : k.slice(i + 1) }
const resolveSessionId = target => (typeof target === 'string' ? target : target?.session?.id ?? target?.id ?? null)

async function exclusive(runner, action, signal) {
  if (runner.closed || runner.busy || runner.config.transport !== 'direct' || !runner.config.direct?.durable) {
    fail('DIRECT_ADMIN_REQUIRES_IDLE_DURABLE_RUNNER')
  }
  if (!runner.host.capabilities?.durableLease || typeof runner.host.storage?.acquireLease !== 'function') {
    fail('DIRECT_DURABLE_LEASE_UNSUPPORTED')
  }
  signal?.throwIfAborted()
  runner.busy = true
  const control = new AbortController()
  let drained
  let lease
  let timer
  runner.drained = new Promise(resolve => { drained = resolve })
  runner.current = { dispose: async () => control.abort(new Error('DYNAMIC_CONTEXT_RUNNER_CLOSED')) }
  const abort = () => control.abort(signal.reason)
  signal?.addEventListener('abort', abort, { once: true })
  try {
    lease = await runner.host.storage.acquireLease('workflow')
    if (runner.config.timeoutMs !== null && runner.config.timeoutMs !== undefined) {
      timer = setTimeout(() => control.abort(new Error('DIRECT_ADMIN_TIMEOUT')), runner.config.timeoutMs)
    }
    control.signal.throwIfAborted()
    return await action(control.signal)
  } finally {
    clearTimeout(timer)
    signal?.removeEventListener('abort', abort)
    await lease?.release?.()
    runner.current = null
    runner.busy = false
    drained()
  }
}

function activeRunPrefix(runner, state) {
  const blobs = runner.host.storage.blobs
  const raw = typeof runner.activeRunBlobKey === 'function'
    ? runner.activeRunBlobKey(state)
    : typeof runner.activeRunDirectory === 'function'
      ? runner.activeRunDirectory(state)
      : state.graph.state.active?.attemptId
  const key = typeof blobs.keyFromRef === 'function' ? (blobs.keyFromRef(raw) ?? raw) : raw
  return normKey(key)
}

function journalFor(runner, state, active) {
  return DirectJournal.open(runner.host.storage.blobs, activeRunPrefix(runner, state), {
    taskId: active.nodeId,
    attemptId: active.attemptId,
    contextVersion: state.contexts.version,
    owner: active.owner,
    graphRevision: activeOriginRevision(state),
  })
}

function controllerAuthority(runner, sourceAgent) {
  if (!sourceAgent) return null // Direct program API is a trusted host port.
  const sid = resolveSessionId(sourceAgent)
  if (!sid || !runner.host.session.isController(sid)) fail('DIRECT_RECONCILE_CONTROLLER_CHANGED')
  return runner.host.session.authorityHash(sid)
}

/** Close UNKNOWN as UNSATISFIED, never fabricate a successful tool result or retry. */
export async function reconcileActive(runner, { expectedRevision, expectedAttemptId, checkpointChecksum, note, signal, sourceAgent } = {}) {
  if (runner.config.transport === 'direct' && runner.config.direct?.durable
      && (!runner.host.capabilities?.durableLease || typeof runner.host.storage?.acquireLease !== 'function')) {
    fail('DIRECT_DURABLE_LEASE_UNSUPPORTED')
  }
  const verifier = runner.reconciliationVerifier ?? runner.host?.llm?.reconciliation
  if (!verifier || typeof note !== 'string' || !note.trim() || note.length > 1000) fail('DIRECT_TRUSTED_RECONCILIATION_REQUIRED')
  return exclusive(runner, async lifecycle => {
    const state = runner.graph.read()
    const active = state?.graph.state.active
    if (state?.revision !== expectedRevision || active?.attemptId !== expectedAttemptId) {
      fail('DIRECT_RECONCILE_STALE_OR_DIFFERENT_ATTEMPT')
    }
    if (state.supervision && !['READY', ...(acceptanceEnabled(state) ? ['REWORK_RESULT'] : [])].includes(state.supervision.phase)) {
      fail('SUPERVISION_SCHEDULING_BLOCKED')
    }
    const journal = journalFor(runner, state, active)
    const head = journal.latest()
    if (!head || checkpointChecksum !== head.checksum) fail('DIRECT_RESUME_CHECKPOINT_CHANGED')
    const owner = controllerAuthority(runner, sourceAgent)
    const evidencePort = runner.host.storage.evidence
    let abort
    let attestation
    try {
      const cancelled = new Promise((_, reject) => {
        abort = () => reject(lifecycle.reason)
        lifecycle.addEventListener('abort', abort, { once: true })
        if (lifecycle.aborted) abort()
      })
      attestation = await Promise.race([
        verifier.verify(Object.freeze({
          taskId: active.nodeId,
          attemptId: active.attemptId,
          expectedRevision,
          checkpointChecksum,
          phase: head.phase,
          outcome: 'incomplete',
          disposition: 'UNSATISFIED',
          note,
          sourceAgent,
          signal: lifecycle,
        })),
        cancelled,
      ])
    } finally {
      lifecycle.removeEventListener('abort', abort)
    }
    lifecycle.throwIfAborted()
    if ((runner.reconciliationVerifier ?? runner.host?.llm?.reconciliation) !== verifier
        || attestation?.confirmedQuiescent !== true || attestation?.closeUnverified !== true
        || !Array.isArray(attestation.evidence) || !attestation.evidence.length || attestation.evidence.length > 4) {
      fail('DIRECT_RECONCILIATION_NOT_ATTESTED')
    }
    if (runner.graph.read().checksum !== state.checksum || journal.latest().checksum !== head.checksum
        || controllerAuthority(runner, sourceAgent) !== owner) {
      fail('DIRECT_RECONCILE_STATE_CHANGED')
    }
    for (const reference of attestation.evidence) {
      if (reference.kind !== 'artifact') fail('DIRECT_RECONCILIATION_ARTIFACT_REQUIRED')
      evidencePort.verify('ledger', reference, lifecycle, runner.graph?.artifactOptions)
    }
    const evidence = structuredClone(attestation.evidence)
    const pending = journal.append('RECONCILE_PENDING', {
      checkpointChecksum,
      verifierVersion: verifier.version,
      evidence,
      disposition: 'UNSATISFIED',
    })
    const result = await runner.graph.reconcile({
      expectedRevision,
      expectedAttemptId,
      note,
      evidence,
      ...(state.supervision ? { authorityHash: supervisionAuthority(runner, sourceAgent) } : {}),
      precommit: () => {
        lifecycle.throwIfAborted()
        if ((runner.reconciliationVerifier ?? runner.host?.llm?.reconciliation) !== verifier
            || journal.latest().checksum !== pending.checksum
            || controllerAuthority(runner, sourceAgent) !== owner) {
          fail('DIRECT_RECONCILE_STATE_CHANGED')
        }
        for (const reference of evidence) evidencePort.verify('ledger', reference, lifecycle, runner.graph?.artifactOptions)
      },
    })
    journal.append('RECONCILED', {
      graphRevision: result.revision,
      graphChecksum: result.graph.checksum,
      disposition: 'UNSATISFIED',
      originalEffects: 'NOT_RECLASSIFIED',
      verifierVersion: verifier.version,
      evidence,
    })
    runner.publish('reconciled')
    return { revision: result.revision, disposition: 'UNSATISFIED', semanticAcceptance: 'NOT_EVALUATED', goalReached: false }
  }, signal)
}

/** Remove only unreferenced interrupted-write leftovers, never committed history. */
export async function collectOrphans(runner, { expectedRevision, planChecksum, signal } = {}) {
  return exclusive(runner, async lifecycle => {
    const state = runner.graph.read()
    if (state?.revision !== expectedRevision) fail('DIRECT_MAINTENANCE_STALE_REVISION')
    if (state.graph.state.active) fail('DIRECT_MAINTENANCE_ACTIVE_ATTEMPT')
    const blobs = runner.host.storage.blobs
    const evidencePort = runner.host.storage.evidence
    const attempts = Object.entries(state.graph.state.leaves)
      .filter(([, leaf]) => leaf.attemptId)
      .map(([nodeId, leaf]) => ({ nodeId, attemptId: leaf.attemptId }))
    const normalizeEvidence = evidence => evidence.filter(reference => reference?.kind === 'artifact')
    const references = normalizeEvidence([
      ...state.reports.flatMap(report => report.evidence),
      ...state.graph.events.flatMap(event => Array.isArray(event.data.evidence) ? event.data.evidence : []),
    ])
    const journals = new Map(attempts.map(item => [normKey(item.attemptId), { ...item, contextVersion: state.contexts.version }]))
    const visited = new Set()
    for (let i = 0; i < references.length; i++) {
      const ref = references[i]
      const rawKey = typeof blobs.keyFromRef === 'function' ? blobs.keyFromRef(ref.ref) : ref.ref
      if (typeof rawKey !== 'string' || !rawKey) continue
      const key = normKey(rawKey)
      const parentPrefix = dirnameKey(key)
      if (visited.has(key) || basenameKey(key) !== 'trace.json' || !parentPrefix || dirnameKey(parentPrefix) !== '') continue
      visited.add(key)
      evidencePort.verify('ledger', ref, lifecycle, runner.graph?.artifactOptions)
      const trace = JSON.parse(evidencePort.readText('ledger', ref.ref))
      if (!trace.assembly?.task) continue
      journals.set(parentPrefix, {
        nodeId: trace.assembly.task.id,
        attemptId: trace.assembly.task.attemptId,
        contextVersion: trace.assembly.contextVersion,
      })
      if (trace.previousReport) references.push(...normalizeEvidence(trace.previousReport.evidence))
    }
    const files = []
    for (const [runPrefix, item] of journals) {
      lifecycle.throwIfAborted()
      const journal = DirectJournal.open(blobs, runPrefix, {
        taskId: item.nodeId,
        attemptId: item.attemptId,
        contextVersion: item.contextVersion,
      })
      files.push(...journal.orphans(references))
    }
    const plan = { expectedRevision, stateChecksum: state.checksum, files }
    const checksum = digest(plan)
    if (planChecksum === undefined) {
      return { ...plan, planChecksum: checksum, dryRun: true, bytes: files.reduce((sum, row) => sum + row.bytes, 0) }
    }
    if (planChecksum !== checksum || runner.graph.read().checksum !== state.checksum) fail('DIRECT_MAINTENANCE_PLAN_CHANGED')
    const remove = () => {
      if (typeof blobs.delete !== 'function') fail('UNITFLOW_HOST_CAPABILITY_REQUIRED', 'storage.blobs.delete')
      for (const file of files) {
        lifecycle.throwIfAborted()
        const key = file.key ?? normKey(typeof blobs.keyFromRef === 'function' ? (blobs.keyFromRef(file.ref) ?? file.ref) : file.ref)
        const info = blobs.stat(key)
        if (!info || info.isDirectory || info.isSymbolicLink
            || (info.nlink !== undefined && Number(info.nlink) !== 1)
            || (file.ino !== undefined && info.ino !== file.ino)
            || info.size !== file.bytes
            || (file.mtimeMs !== undefined && info.mtimeMs !== file.mtimeMs)) {
          fail('DIRECT_MAINTENANCE_FILE_CHANGED')
        }
        blobs.delete(key)
      }
    }
    if (typeof blobs.tx === 'function') blobs.tx(remove)
    else remove()
    runner.publish('maintenance-completed')
    return { planChecksum: checksum, dryRun: false, removed: files.length, bytes: files.reduce((sum, row) => sum + row.bytes, 0) }
  }, signal)
}
