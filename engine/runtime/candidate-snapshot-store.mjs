// SPDX-License-Identifier: GPL-3.0-only
// O6b / O6c: Immutable entry baseline w_0, untainted S_best candidate snapshot
// store (with O3 revision invalidation and O2 pre-split backup/rollback), and
// Six-State Terminal Delivery Gate (VERIFIED | LIMITED | UNRESOLVED | FAILED |
// BUDGET_EXHAUSTED | PROVENANCE_FAILED).

import { digest } from 'unitflow-core/graph'
import { dispositionSchema } from '../supervision-state.mjs'

export const TERMINAL_STATES = Object.freeze({
  VERIFIED: 'VERIFIED',
  LIMITED: 'LIMITED',
  UNRESOLVED: 'UNRESOLVED',
  FAILED: 'FAILED',
  BUDGET_EXHAUSTED: 'BUDGET_EXHAUSTED',
  PROVENANCE_FAILED: 'PROVENANCE_FAILED',
})

export const PROVENANCE_RANK = Object.freeze({
  REPO_NATIVE_TEST: 3,
  REPO_ANCHORED_PROBE: 2,
  SYNTHETIC_PROBE: 1,
  EXECUTOR_SELF_TEST: 0,
  UNVERIFIED: 0,
})

function rankOf(tier) {
  return PROVENANCE_RANK[tier] ?? 0
}

function snapDigestOf(snap) {
  return snap?.integrityDigest ?? snap?.digest ?? null
}

/**
 * Astra Stage-0 Pass-8 (P7-NEW-P0-07): complete cryptographic snapshot identity binding primary
 * content, auxiliary inventory digest, root directory mode, schema version, baseHead, and modeBasis.
 */
export function extractSnapshotIdentity(snap) {
  if (!snap || typeof snap !== 'object') return null
  const primary = snapDigestOf(snap)
  if (!primary) return null
  return digest({
    v: 3,
    completeSnapshotDigest: typeof snap.completeSnapshotDigest === 'string' ? snap.completeSnapshotDigest : null,
    restorePayloadDigest: typeof snap.restorePayloadDigest === 'string' ? snap.restorePayloadDigest : null,
    integrityDigest: typeof snap.integrityDigest === 'string' ? snap.integrityDigest : null,
    digest: typeof snap.digest === 'string' ? snap.digest : null,
    auxInventoryDigest: typeof snap.auxInventoryDigest === 'string' ? snap.auxInventoryDigest : null,
    rootDirMode: typeof snap.rootDirMode === 'number' ? snap.rootDirMode : null,
    snapshotSchemaVersion: snap.snapshotSchemaVersion ?? null,
    baseHead: typeof snap.baseHead === 'string' ? snap.baseHead : null,
    modeBasis: snap.modeBasis && typeof snap.modeBasis === 'object' ? snap.modeBasis : null,
  })
}

export function computeS0DeclarationDigest(report) {
  if (!report || typeof report !== 'object' || typeof report.text !== 'string') return null
  try {
    const parsed = dispositionSchema.safeParse(JSON.parse(report.text))
    if (!parsed.success) return null
    const traceSha = typeof report.evidence?.[0]?.sha256 === 'string' ? report.evidence[0].sha256.toLowerCase() : null
    return digest({
      v: 1,
      taskId: report.taskId ?? null,
      attemptId: report.attemptId ?? null,
      traceSha,
      submission: parsed.data,
    })
  } catch {
    return null
  }
}

/**
 * Compare two admitted candidates strictly on UNTAINTED verification signals.
 * Executor self-written test counts are NEVER part of the ranking tuple (O1 x O6).
 * Returns > 0 if `a` strictly dominates `b`.
 */
export function compareUntaintedCandidates(a, b) {
  if (!b) return 1
  if (!a) return -1
  const checks = [
    (a.verifiedUntaintedCount ?? 0) - (b.verifiedUntaintedCount ?? 0),
    (a.untaintedRepoTestsPassed ?? 0) - (b.untaintedRepoTestsPassed ?? 0),
    rankOf(a.provenanceTier) - rankOf(b.provenanceTier),
    (a.untaintedAnchoredProbesPassed ?? 0) - (b.untaintedAnchoredProbesPassed ?? 0),
    // Tie-breaker: smaller production churn preferred for equal untainted evidence
    (b.productionChurnLines ?? Number.MAX_SAFE_INTEGER) - (a.productionChurnLines ?? Number.MAX_SAFE_INTEGER),
  ]
  for (const delta of checks) {
    if (delta !== 0) return delta
  }
  return 0
}

/**
 * Six-State Terminal Gate (O6c + Red-Team Landmine #4 fix).
 *
 * Precedence invariants:
 * 1. `PROVENANCE_FAILED` strictly dominates `BUDGET_EXHAUSTED` and all success states.
 * 2. Partial `LIMITED` (`verifiedUntaintedCount >= 1` and no confirmed defect) delivers
 *    cleanly as `LIMITED` (prevents killing 18/42 true passes in R27-B replay!).
 * 3. `ALL_LIMITED` (`verifiedUntaintedCount === 0` with only `LIMITED`/`NOT_VERIFIED` or
 *    `SYNTHETIC_PROBE`-only claims) NEVER promotes to `VERIFIED` — resolves to `UNRESOLVED`
 *    (blocks 3/10 FP with 0 TP killed!).
 */
export function evaluateSixStateTerminalGate({
  provenanceValid = true,
  budgetExhausted = false,
  hasConfirmedDefect = false,
  verificationRows = [],
  untaintedRepoTestsPassed = 0,
  untaintedRepoTestsFailed = 0,
  untaintedAnchoredProbesPassed = 0,
  provenanceTier = 'UNVERIFIED',
  restoredBestCandidate = null,
} = {}) {
  // Precedence #1: Fail-closed provenance ALWAYS overrides budget & success states
  if (provenanceValid === false) {
    return {
      terminalState: TERMINAL_STATES.PROVENANCE_FAILED,
      canDeliver: false,
      allLimitedBlocked: false,
      reason: 'Cryptographic tree/artifact provenance check failed (PROVENANCE_FAILED > BUDGET_EXHAUSTED).',
    }
  }

  const effectiveFailed = untaintedRepoTestsFailed > 0 || hasConfirmedDefect
  let verifiedUntainted = 0
  let limitedCount = 0
  let notVerifiedCount = 0
  let failedRowCount = 0

  for (const row of verificationRows ?? []) {
    const rowTier = row.provenanceTier ?? provenanceTier
    const isUntainted = rankOf(rowTier) >= PROVENANCE_RANK.REPO_ANCHORED_PROBE
    if (row.status === 'FAILED') {
      failedRowCount++
    } else if (row.status === 'VERIFIED' && isUntainted) {
      verifiedUntainted++
    } else if (row.status === 'VERIFIED' && !isUntainted) {
      // Synthetic-only or tainted self-test cannot promote seam contract to VERIFIED
      limitedCount++
    } else if (row.status === 'LIMITED') {
      limitedCount++
    } else {
      notVerifiedCount++
    }
  }

  // Fallback when no structured verificationRows were supplied (e.g., legacy leaf)
  if (!verificationRows || verificationRows.length === 0) {
    if (untaintedRepoTestsPassed > 0 || untaintedAnchoredProbesPassed > 0) {
      verifiedUntainted = 1
    } else if (rankOf(provenanceTier) === PROVENANCE_RANK.SYNTHETIC_PROBE) {
      limitedCount = 1
    } else {
      notVerifiedCount = 1
    }
  }

  if (budgetExhausted) {
    return {
      terminalState: TERMINAL_STATES.BUDGET_EXHAUSTED,
      canDeliver: Boolean(restoredBestCandidate),
      deliveredCandidateId: restoredBestCandidate?.id ?? null,
      allLimitedBlocked: false,
      verifiedUntainted,
      limitedCount,
      notVerifiedCount,
      reason: restoredBestCandidate
        ? 'Task budget exhausted; restored and revalidated best untainted candidate S_best.'
        : 'Task budget exhausted with no admissible S_best candidate; baseline preserved.',
    }
  }

  if (effectiveFailed || failedRowCount > 0) {
    if (restoredBestCandidate) {
      const bestState = (restoredBestCandidate.limitedCount ?? 0) > 0
        ? TERMINAL_STATES.LIMITED
        : TERMINAL_STATES.VERIFIED
      return {
        terminalState: bestState,
        canDeliver: true,
        deliveredCandidateId: restoredBestCandidate.id,
        allLimitedBlocked: false,
        restoredFromReworkExhaustion: true,
        reason: `Current attempt failed, but restored and revalidated superior untainted candidate ${restoredBestCandidate.id}.`,
      }
    }
    return {
      terminalState: TERMINAL_STATES.FAILED,
      canDeliver: false,
      allLimitedBlocked: false,
      verifiedUntainted,
      limitedCount,
      notVerifiedCount,
      reason: 'Confirmed reproducible defect or failing unmodified repository test with no valid S_best.',
    }
  }

  // Zero untainted VERIFIED items -> ALL_LIMITED / NOT_VERIFIED -> block promotion to VERIFIED!
  if (verifiedUntainted === 0) {
    return {
      terminalState: TERMINAL_STATES.UNRESOLVED,
      canDeliver: false,
      allLimitedBlocked: true,
      verifiedUntainted: 0,
      limitedCount,
      notVerifiedCount,
      reason: 'Zero untainted VERIFIED requirements (ALL_LIMITED / synthetic-only); blocked from VERIFIED delivery.',
    }
  }

  // Partial LIMITED (>= 1 untainted VERIFIED, remaining explicitly LIMITED/NOT_VERIFIED, zero defects)
  if (limitedCount > 0 || notVerifiedCount > 0) {
    return {
      terminalState: TERMINAL_STATES.LIMITED,
      canDeliver: true,
      allLimitedBlocked: false,
      verifiedUntainted,
      limitedCount,
      notVerifiedCount,
      reason: `Delivered as LIMITED (${verifiedUntainted} untainted VERIFIED, ${limitedCount} LIMITED, ${notVerifiedCount} NOT_VERIFIED, 0 confirmed defects).`,
    }
  }

  return {
    terminalState: TERMINAL_STATES.VERIFIED,
    canDeliver: true,
    allLimitedBlocked: false,
    verifiedUntainted,
    limitedCount: 0,
    notVerifiedCount: 0,
    reason: `All ${verifiedUntainted} requirements verified by untainted repository/anchored evidence.`,
  }
}

/**
 * Deterministic mechanical dominance comparison between blinded slots A and B.
 * Compares strictly on attributable untainted evidence (never raw duplicate run counts,
 * never mistakes missing evidence for failure).
 */
export function evaluateMechanicalCandidateDominance(metricsA, metricsB) {
  if (!metricsA?.partitionAvailable || !metricsB?.partitionAvailable) {
    return { winner: 'TIE_OR_INCOMPARABLE', reason: 'One or both candidates lack untainted partition evidence.' }
  }
  const aClean = (metricsA.existingSuitePassedCount ?? 0) > 0
    && (metricsA.unresolvedLocalFailureCount ?? 0) === 0
    && (metricsA.failedRepoNativeProbeCount ?? 0) === 0
  const bClean = (metricsB.existingSuitePassedCount ?? 0) > 0
    && (metricsB.unresolvedLocalFailureCount ?? 0) === 0
    && (metricsB.failedRepoNativeProbeCount ?? 0) === 0
  const aFailed = (metricsA.unresolvedLocalFailureCount ?? 0) > 0
    || (metricsA.failedRepoNativeProbeCount ?? 0) > 0
  const bFailed = (metricsB.unresolvedLocalFailureCount ?? 0) > 0
    || (metricsB.failedRepoNativeProbeCount ?? 0) > 0
  if (aClean && bFailed) {
    return { winner: 'A', reason: 'Candidate A passed unmodified repository tests with 0 unresolved failures while Candidate B has attributable untainted failures.' }
  }
  if (bClean && aFailed) {
    return { winner: 'B', reason: 'Candidate B passed unmodified repository tests with 0 unresolved failures while Candidate A has attributable untainted failures.' }
  }
  return { winner: 'TIE_OR_INCOMPARABLE', reason: 'No mechanical dominance on comparable untainted repository evidence; decide by blinded contract & probe comparison.' }
}

export class CandidateSnapshotStore {
  constructor({ contractRev = 1, accRev = 1, onPersist = null } = {}) {
    this.contractRev = contractRev
    this.accRev = accRev
    this._onPersist = typeof onPersist === 'function' ? onPersist : null
    this._persistDirty = false
    this.storeCorrupted = false
    this.authorityJournal = null
    this.baseline = null
    this.bestCandidate = null // S_best := null initially (NEVER w_0!)
    this.candidates = []
    this.preReworkCheckpoints = []
    this.unitEntryBaselines = new Map()
    this.cleanSlateCandidates = new Map()
    this.tournamentProbeCounts = new Map()
    this.failedProvenanceTournaments = new Map()
    this.exportedCandidateGenerations = new Set()
    this.disqualifiedDigests = new Set()
    this.disqualifiedPreReworkDigests = new Set()
    this.splitBackups = new Map()
    this.invalidationLog = []
  }

  setAuthorityJournal(journal) {
    this.authorityJournal = journal ?? null
  }

  _persist() {
    if (!this._onPersist) return
    this._persistDirty = true
    this._onPersist(this.serializeState())
    this._persistDirty = false
  }

  captureBaseline(driver, meta = {}) {
    if (!driver || typeof driver.captureBaseline !== 'function') {
      return { ok: false, provenanceValid: false, errorCode: 'PROVENANCE_FAILED', reason: 'Snapshot driver missing captureBaseline.' }
    }
    const snap = driver.captureBaseline({ ...meta, contractRev: this.contractRev, accRev: this.accRev })
    if (!snap?.ok || !snap?.provenanceValid) {
      this.baseline = null
      return snap
    }
    this.baseline = snap
    this._persist()
    return snap
  }

  /**
   * O3 x O6 invariant: any contractRev or accRev advance immediately invalidates S_best
   * so stale candidates certified under an obsolete contract can NEVER be delivered.
   */
  invalidateOnRevision(nextContractRev, nextAccRev, reason = 'CONTRACT_REBASELINED') {
    const changed = nextContractRev !== this.contractRev || nextAccRev !== this.accRev
    if (!changed) return { invalidated: false, priorBestId: this.bestCandidate?.id ?? null }
    const priorBestId = this.bestCandidate?.id ?? null
    this.invalidationLog.push({
      from: { contractRev: this.contractRev, accRev: this.accRev },
      to: { contractRev: nextContractRev, accRev: nextAccRev },
      priorBestId,
      reason,
      at: Date.now(),
    })
    this.contractRev = nextContractRev
    this.accRev = nextAccRev
    this.bestCandidate = null
    for (const c of this.candidates) c.invalidatedByRevision = true
    for (const cp of this.preReworkCheckpoints) cp.invalidatedByRevision = true
    for (const cs of this.cleanSlateCandidates.values()) cs.invalidatedByRevision = true
    return { invalidated: true, priorBestId }
  }

  /**
   * Admit and rank a candidate snapshot strictly on untainted evidence.
   */
  recordCandidate({
    id,
    snapshot,
    contractRev = this.contractRev,
    accRev = this.accRev,
    provenanceValid = snapshot?.provenanceValid ?? false,
    provenanceTier = 'UNVERIFIED',
    verifiedUntaintedCount = 0,
    limitedCount = 0,
    untaintedRepoTestsPassed = 0,
    untaintedRepoTestsFailed = 0,
    untaintedAnchoredProbesPassed = 0,
    taintedSelfTestsPassed = 0, // recorded for audit transparency ONLY — never ranked!
    hasConfirmedDefect = false,
    measurementValid = true,
    productionChurnLines = null,
    meta = {},
  }) {
    if (!provenanceValid || !snapshot?.ok || !snapshot?.provenanceValid) {
      return { admitted: false, reason: 'PROVENANCE_FAILED' }
    }
    if (contractRev !== this.contractRev || accRev !== this.accRev) {
      return { admitted: false, reason: 'STALE_CONTRACT_REVISION' }
    }
    const snapDig = snapDigestOf(snapshot)
    if (untaintedRepoTestsFailed > 0 || hasConfirmedDefect) {
      if (snapDig) this.disqualifiedDigests.add(snapDig)
      return { admitted: false, reason: 'CONFIRMED_DEFECT_OR_FAILING_REPO_TEST' }
    }
    if (snapDig && this.disqualifiedDigests.has(snapDig)) {
      return { admitted: false, reason: 'CANDIDATE_DIGEST_DISQUALIFIED_BY_DEFECT' }
    }
    // Untainted minimum floor: synthetic-only or executor-self-test-only cannot enter S_best
    const hasUntaintedProof = verifiedUntaintedCount > 0
      || untaintedRepoTestsPassed > 0
      || (untaintedAnchoredProbesPassed > 0 && rankOf(provenanceTier) >= PROVENANCE_RANK.REPO_ANCHORED_PROBE)
    if (!hasUntaintedProof) {
      return { admitted: false, reason: 'NO_UNTAINTED_VERIFICATION_SIGNAL' }
    }

    const entry = {
      id: id ?? snapshot.id,
      snapshot,
      contractRev,
      accRev,
      provenanceValid: true,
      provenanceTier,
      verifiedUntaintedCount,
      limitedCount,
      untaintedRepoTestsPassed,
      untaintedRepoTestsFailed: 0,
      untaintedAnchoredProbesPassed,
      taintedSelfTestsPassed,
      measurementValid: Boolean(measurementValid),
      productionChurnLines: Boolean(measurementValid) && typeof productionChurnLines === 'number' && Number.isFinite(productionChurnLines)
        ? productionChurnLines
        : null,
      invalidatedByRevision: false,
      disqualifiedByDefect: false,
      defectReason: null,
      auditCaveat: false,
      meta: structuredClone(meta),
      recordedAt: Date.now(),
    }
    this.candidates.push(entry)
    this.#recomputeBest()
    const promoted = this.bestCandidate?.id === entry.id
    return { admitted: true, promoted, bestCandidateId: this.bestCandidate?.id ?? null }
  }

  #recomputeBest() {
    let best = null
    for (const c of this.candidates) {
      if (c.invalidatedByRevision || c.disqualifiedByDefect) continue
      if (c.contractRev !== this.contractRev || c.accRev !== this.accRev) continue
      if (!best || compareUntaintedCandidates(c, best) > 0) best = c
    }
    this.bestCandidate = best
    return best
  }

  /**
   * Disqualify any admitted candidate matching the given treeDigest or candidate id
   * once an independent audit confirms a defect or failing test/probe on it (U-P0-4).
   */
  markCandidateDefective(digestOrId, reason = 'AUDITED_CONFIRMED_DEFECT') {
    let disqualifiedCount = 0
    if (typeof digestOrId === 'string' && digestOrId.trim()) {
      this.disqualifiedDigests.add(digestOrId)
    }
    for (const c of this.candidates) {
      const cDig = snapDigestOf(c.snapshot)
      if (c.id === digestOrId || cDig === digestOrId) {
        if (cDig) this.disqualifiedDigests.add(cDig)
        if (!c.disqualifiedByDefect) {
          c.disqualifiedByDefect = true
          c.defectReason = String(reason)
          disqualifiedCount++
        }
      }
    }
    this.#recomputeBest()
    return { disqualifiedCount, bestCandidateId: this.bestCandidate?.id ?? null }
  }

  /**
   * Mark a candidate as carrying an unresolved non-defect audit caveat (cannot be promoted to VERIFIED on fallback restore; capped at LIMITED).
   */
  markCandidateAuditCaveat(digestOrId, reason = 'UNRESOLVED_AUDIT_RETURN') {
    let updatedCount = 0
    for (const c of this.candidates) {
      const cDig = snapDigestOf(c.snapshot)
      if (c.id === digestOrId || cDig === digestOrId) {
        c.auditCaveat = true
        c.limitedCount = Math.max(1, c.limitedCount ?? 0)
        c.auditCaveatReason = String(reason)
        updatedCount++
      }
    }
    this.#recomputeBest()
    return { updatedCount, bestCandidateId: this.bestCandidate?.id ?? null }
  }

  /**
   * W2 Anti-Breakage Shield: record a read-only pre-rework workspace checkpoint
   * strictly separate from ACCEPT-certified S_best (preserves Theorem B.6: a RETURN'd
   * checkpoint can NEVER be promoted to PASS, only restored on strict rework regression
   * while truthfully committing FAILED).
   */
  recordPreReworkCheckpoint({
    taskId,
    attemptId = null,
    priorWorkReturns = 0,
    snapshot = null,
    contractRev = this.contractRev,
    accRev = this.accRev,
    existingSuitePassedCount = 0,
    existingSuitePassedCommands = [],
    unresolvedLocalFailureCount = 0,
    failedRepoNativeProbeCount = 0,
    failedAnchoredProbeCount = 0,
    measurementValid = true,
    addedProductionLines = null,
    auditReturnIssues = [],
    meta = {},
  } = {}) {
    if (typeof taskId !== 'string' || !taskId.trim() || !snapshot?.ok || !snapshot?.provenanceValid) {
      return { recorded: false, reason: 'PROVENANCE_FAILED_OR_MISSING_TASK' }
    }
    if (contractRev !== this.contractRev || accRev !== this.accRev) {
      return { recorded: false, reason: 'STALE_CONTRACT_REVISION' }
    }
    const isSafeNonNegInt = v => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0
    // Astra Stage-0 Pass-15 (P14-NEW-P2-01): enforce identical safe non-negative integer invariants at
    // checkpoint creation time as `hydrateState` so unsafe counts (`2**53`, `Infinity`, `NaN`, `-1`)
    // NEVER serialize an unhydratable checkpoint!
    if (!isSafeNonNegInt(existingSuitePassedCount)
        || !isSafeNonNegInt(priorWorkReturns)
        || !isSafeNonNegInt(unresolvedLocalFailureCount)
        || !isSafeNonNegInt(failedRepoNativeProbeCount)
        || !isSafeNonNegInt(failedAnchoredProbeCount)) {
      return { recorded: false, reason: 'INVALID_CHECKPOINT_METRICS' }
    }
    if (Boolean(measurementValid) && addedProductionLines !== null && addedProductionLines !== undefined
        && !isSafeNonNegInt(addedProductionLines)) {
      return { recorded: false, reason: 'INVALID_CHECKPOINT_METRICS' }
    }
    const cleanCmds = Array.isArray(existingSuitePassedCommands)
      ? [...new Set(existingSuitePassedCommands.map(c => String(c ?? '').trim()).filter(Boolean))].slice(0, 8)
      : []
    const rawPassedCount = existingSuitePassedCount
    // Astra Stage-0 Pass-14 (P13-NEW-P1-01): keep persisted command manifest bounded by rawPassedCount so
    // recordPreReworkCheckpoint ALWAYS serializes a self-consistent, round-trip hydratable checkpoint!
    const effectiveCmds = rawPassedCount === 0 ? [] : cleanCmds.slice(0, rawPassedCount)
    const uniqueSuiteCount = rawPassedCount === 0
      ? 0
      : (effectiveCmds.length > 0 ? Math.min(effectiveCmds.length, rawPassedCount) : Math.min(1, rawPassedCount))
    const entry = {
      id: `pre_rework_${taskId}_c${priorWorkReturns}_${this.preReworkCheckpoints.length}`,
      taskId: String(taskId),
      attemptId: attemptId ? String(attemptId) : null,
      priorWorkReturns,
      snapshot,
      contractRev,
      accRev,
      existingSuitePassedCount: rawPassedCount,
      uniqueExistingSuiteCount: uniqueSuiteCount,
      existingSuitePassedCommands: effectiveCmds,
      unresolvedLocalFailureCount,
      failedRepoNativeProbeCount,
      failedAnchoredProbeCount,
      measurementValid: Boolean(measurementValid),
      addedProductionLines: Boolean(measurementValid) && addedProductionLines !== null && addedProductionLines !== undefined
        ? addedProductionLines
        : null,
      auditReturnIssues: Array.isArray(auditReturnIssues) ? structuredClone(auditReturnIssues.slice(0, 8)) : [],
      invalidatedByRevision: false,
      meta: structuredClone(meta),
      recordedAt: Date.now(),
    }
    this.preReworkCheckpoints.push(entry)
    return { recorded: true, checkpointId: entry.id, integrityDigest: snapDigestOf(snapshot) }
  }

  disqualifyPreReworkDigest(digestVal) {
    if (typeof digestVal === 'string' && digestVal.trim()) {
      this.disqualifiedPreReworkDigests.add(digestVal.trim())
    }
  }

  latestPreReworkCheckpoint(taskId, attemptId = null) {
    if (!taskId) return null
    const tid = String(taskId)
    const aid = attemptId ? String(attemptId) : null
    for (let i = this.preReworkCheckpoints.length - 1; i >= 0; i--) {
      const cp = this.preReworkCheckpoints[i]
      if (cp.invalidatedByRevision) continue
      if (cp.taskId !== tid) continue
      if (aid && cp.attemptId && cp.attemptId !== aid) continue
      if (cp.contractRev !== this.contractRev || cp.accRev !== this.accRev) continue
      return cp
    }
    return null
  }

  /**
   * P2-10: Accumulate deduplicated prior audit issues across all non-invalidated
   * rework cycles for this (taskId, attemptId) so Cycle 2+ convergence retains history.
   */
  listPreReworkAuditIssues(taskId, attemptId = null, maxItems = 12) {
    if (!taskId) return []
    const tid = String(taskId)
    const aid = attemptId ? String(attemptId) : null
    const out = []
    const seen = new Set()
    for (const cp of this.preReworkCheckpoints) {
      if (cp.invalidatedByRevision) continue
      if (cp.taskId !== tid) continue
      if (aid && cp.attemptId && cp.attemptId !== aid) continue
      if (cp.contractRev !== this.contractRev || cp.accRev !== this.accRev) continue
      for (const iss of cp.auditReturnIssues ?? []) {
        const key = `${iss?.path ?? ''}|${iss?.item ?? ''}|${iss?.expected ?? ''}`
        if (seen.has(key)) continue
        seen.add(key)
        out.push({ ...structuredClone(iss), cycle: cp.priorWorkReturns + 1 })
        if (out.length >= maxItems) return out
      }
    }
    return out
  }

  /**
   * W2 Strict Regression Detector (P0-1 / P1-6 / P1-8 hardened):
   * Identifies a strictly cleaner pre-rework checkpoint ONLY when:
   *  1. Partition evidence is available (never confuse unknown/null with failed),
   *  2. The checkpoint passed >= 1 unmodified repository test suite with 0 unresolved local
   *     failures and 0 failing repo-native probes, belongs to the same (taskId, attemptId,
   *     contractRev, accRev), and is neither identical to currentDigest nor disqualified, AND
   *  3. The current exhausted rework attempt has concrete attributable untainted failures
   *     (unresolved local failure, failing REPO_NATIVE_TEST probe, or failing REPO_ANCHORED_PROBE;
   *     missing evidence or SYNTHETIC_PROBE failures NEVER trigger rollback).
   */
  findStrictRegressionRollbackTarget({
    taskId,
    attemptId = null,
    partitionAvailable = true,
    currentUnresolvedLocalFailureCount = 0,
    currentFailedRepoNativeProbeCount = 0,
    currentFailedAnchoredProbeCount = 0,
    currentDigest = null,
  } = {}) {
    if (!taskId) return { shouldRollback: false, target: null, reason: 'MISSING_TASK_ID' }
    if (!partitionAvailable) return { shouldRollback: false, target: null, reason: 'PARTITION_UNAVAILABLE' }
    const tid = String(taskId)
    const aid = attemptId ? String(attemptId) : null
    // Astra Stage-0 Pass-13/Pass-14 (P12-NEW-P1-01 + P13-NEW-P1-01): ALWAYS derive effective unique suite count
    // from authoritative `existingSuitePassedCommands` when present, bound by `existingSuitePassedCount`, and
    // NEVER allow >1 unique suites when `existingSuitePassedCommands` is missing or empty (strictly cap at 1)!
    const effectiveUniqueSuites = cp => {
      const rawCount = Number.isSafeInteger(cp?.existingSuitePassedCount) && cp.existingSuitePassedCount >= 0
        ? cp.existingSuitePassedCount
        : 0
      if (rawCount === 0) return 0
      if (Array.isArray(cp?.existingSuitePassedCommands) && cp.existingSuitePassedCommands.length > 0) {
        const uniq = new Set(cp.existingSuitePassedCommands.map(c => String(c ?? '').trim()).filter(Boolean)).size
        return Math.min(uniq, rawCount)
      }
      if (Number.isSafeInteger(cp?.uniqueExistingSuiteCount) && cp.uniqueExistingSuiteCount >= 0) {
        return Math.min(1, cp.uniqueExistingSuiteCount, rawCount)
      }
      return Math.min(1, rawCount)
    }
    const eligible = []
    for (const cp of this.preReworkCheckpoints) {
      if (cp.invalidatedByRevision) continue
      if (cp.taskId !== tid) continue
      if (aid && cp.attemptId && cp.attemptId !== aid) continue
      if (cp.contractRev !== this.contractRev || cp.accRev !== this.accRev) continue
      if (!cp.snapshot?.ok || !cp.snapshot?.provenanceValid) continue
      const cpDigest = snapDigestOf(cp.snapshot)
      if (currentDigest && cpDigest && cpDigest === currentDigest) continue
      if (cpDigest && (this.disqualifiedDigests.has(cpDigest) || this.disqualifiedPreReworkDigests.has(cpDigest))) continue
      if (effectiveUniqueSuites(cp) <= 0) continue
      if (cp.unresolvedLocalFailureCount > 0 || cp.failedRepoNativeProbeCount > 0) continue

      const reasons = []
      if (currentUnresolvedLocalFailureCount > cp.unresolvedLocalFailureCount) {
        reasons.push(`unresolvedLocalFailures ${cp.unresolvedLocalFailureCount}->${currentUnresolvedLocalFailureCount}`)
      }
      if (currentFailedRepoNativeProbeCount > cp.failedRepoNativeProbeCount) {
        reasons.push(`failedRepoNativeProbes ${cp.failedRepoNativeProbeCount}->${currentFailedRepoNativeProbeCount}`)
      }
      if ((cp.failedAnchoredProbeCount ?? 0) === 0 && currentFailedAnchoredProbeCount > 0) {
        reasons.push(`failedAnchoredProbes 0->${currentFailedAnchoredProbeCount}`)
      }
      if (reasons.length > 0) {
        eligible.push({ cp, reasons })
      }
    }
    if (eligible.length === 0) {
      return { shouldRollback: false, target: null, reason: 'NO_STRICT_UNTAINTED_REGRESSION' }
    }
    // P0-1 fix: rank by unique comparable suite count (never cumulative raw duplicates),
    // then prefer zero anchored probe failures, then EARLIEST clean pre-rework cycle (X0 > X2),
    // then smallest production churn!
    eligible.sort((a, b) => {
      const aSuites = effectiveUniqueSuites(a.cp)
      const bSuites = effectiveUniqueSuites(b.cp)
      if (bSuites !== aSuites) return bSuites - aSuites
      if ((a.cp.failedAnchoredProbeCount ?? 0) !== (b.cp.failedAnchoredProbeCount ?? 0)) {
        return (a.cp.failedAnchoredProbeCount ?? 0) - (b.cp.failedAnchoredProbeCount ?? 0)
      }
      if (a.cp.priorWorkReturns !== b.cp.priorWorkReturns) {
        return a.cp.priorWorkReturns - b.cp.priorWorkReturns
      }
      // Astra Stage-0 Pass-10/Pass-11 (P9-NEW-P1-04): finite measured churn ALWAYS strictly beats unknown/invalid
      // churn (even at Number.MAX_SAFE_INTEGER — ZERO sentinel tie!)!
      const aKnown = a.cp.measurementValid !== false && typeof a.cp.addedProductionLines === 'number' && Number.isFinite(a.cp.addedProductionLines)
      const bKnown = b.cp.measurementValid !== false && typeof b.cp.addedProductionLines === 'number' && Number.isFinite(b.cp.addedProductionLines)
      if (aKnown !== bKnown) return aKnown ? -1 : 1
      if (aKnown && bKnown && a.cp.addedProductionLines !== b.cp.addedProductionLines) {
        return a.cp.addedProductionLines - b.cp.addedProductionLines
      }
      return 0
    })
    const best = eligible[0]
    return {
      shouldRollback: true,
      target: best.cp,
      reason: best.reasons.join(', '),
    }
  }

  /**
   * Fail-closed atomic restore + cryptographic revalidation to a pre-rework checkpoint.
   */
  async rollbackToPreReworkCheckpoint(driver, target) {
    if (!target?.snapshot?.ok || !target?.snapshot?.provenanceValid) {
      return { ok: false, provenanceValid: false, errorCode: 'PROVENANCE_FAILED', reason: 'Invalid pre-rework checkpoint snapshot.' }
    }
    if (target.invalidatedByRevision || target.contractRev !== this.contractRev || target.accRev !== this.accRev) {
      return { ok: false, provenanceValid: false, errorCode: 'STALE_CONTRACT_REVISION', reason: 'Pre-rework checkpoint invalidated by contract revision.' }
    }
    if (!driver || typeof driver.restoreCandidate !== 'function' || typeof driver.revalidateCandidate !== 'function') {
      return { ok: false, provenanceValid: false, errorCode: 'CANDIDATE_RESTORE_DRIVER_REQUIRED', reason: 'Fail-closed: restoreCandidate and revalidateCandidate drivers are required.' }
    }
    const res = await driver.restoreCandidate(target.snapshot)
    if (!res?.ok || !res?.provenanceValid) {
      return { ok: false, provenanceValid: false, errorCode: 'PROVENANCE_FAILED', restoreError: res }
    }
    const reval = await driver.revalidateCandidate(target.snapshot)
    if (!reval?.ok || !reval?.provenanceValid) {
      return { ok: false, provenanceValid: false, errorCode: 'PROVENANCE_FAILED', revalidationError: reval }
    }
    return {
      ok: true,
      provenanceValid: true,
      restoredCheckpointId: target.id,
      restoredCycle: target.priorWorkReturns,
      integrityDigest: reval.observedDigest ?? snapDigestOf(target.snapshot),
    }
  }

  /**
   * Clean-Slate Select (Option 2): capture unit-entry baseline w_0 scoped by (taskId, attemptId)
   * so clean-slate retries preserve upstream unit work rather than resetting to session start.
   */
  captureUnitEntryBaseline(driver, { taskId, attemptId = null } = {}) {
    if (!taskId || !driver || typeof driver.captureCandidate !== 'function') {
      return { ok: false, provenanceValid: false, errorCode: 'PROVENANCE_FAILED', reason: 'Missing taskId or captureCandidate driver.' }
    }
    const key = `${taskId}:${attemptId ?? ''}`
    const snap = driver.captureCandidate({
      isUnitEntryBaseline: true,
      taskId: String(taskId),
      attemptId: attemptId ? String(attemptId) : null,
      contractRev: this.contractRev,
      accRev: this.accRev,
    })
    if (!snap?.ok || !snap?.provenanceValid) return snap
    this.unitEntryBaselines.set(key, {
      taskId: String(taskId),
      attemptId: attemptId ? String(attemptId) : null,
      contractRev: this.contractRev,
      accRev: this.accRev,
      snapshot: snap,
      capturedAt: Date.now(),
    })
    this._persist()
    return snap
  }

  getUnitEntryBaseline(taskId, attemptId = null) {
    if (!taskId) return null
    const exact = this.unitEntryBaselines.get(`${taskId}:${attemptId ?? ''}`)
    if (exact && exact.snapshot?.ok && exact.snapshot?.provenanceValid) return exact.snapshot
    return null
  }

  recordCleanSlateCandidate({
    taskId,
    attemptId = null,
    snapshot = null,
    report = null,
    localFacts = null,
    inspected = null,
    workspaceAuditSnapshot = null,
    exportReceipt = null,
    exportReconciliationRequired = false,
    intermediateExportRequired = false,
    partition = null,
    review = null,
    auditIssues = [],
    untaintedMetrics = null,
    lifecycleStage = 'S0_RECORDED',
    s0TraceSha256 = null,
    contractRev = this.contractRev,
    accRev = this.accRev,
  } = {}) {
    if (!taskId || snapshot?.ok !== true || snapshot?.provenanceValid !== true) {
      return { recorded: false, reason: 'PROVENANCE_FAILED_OR_MISSING_TASK' }
    }
    if (contractRev !== this.contractRev || accRev !== this.accRev) {
      return { recorded: false, reason: 'STALE_CONTRACT_REVISION' }
    }
    const key = `${taskId}:${attemptId ?? ''}`
    const rawTrace = s0TraceSha256 ?? report?.evidence?.[0]?.sha256 ?? null
    const clonedReport = report ? structuredClone(report) : null
    const clonedLocalFacts = localFacts ? structuredClone(localFacts) : null
    const clonedInspected = inspected ? structuredClone(inspected) : null
    const clonedAuditSnap = workspaceAuditSnapshot ? structuredClone(workspaceAuditSnapshot) : null
    const clonedExportRec = exportReceipt ? structuredClone(exportReceipt) : null
    const clonedPartition = partition ? structuredClone(partition) : null
    const clonedAuditIssues = Array.isArray(auditIssues) ? structuredClone(auditIssues.slice(0, 8)) : []
    const clonedUntaintedMetrics = untaintedMetrics ? structuredClone(untaintedMetrics) : null
    const bundle = {
      id: `cs_s0_${taskId}_${snapDigestOf(snapshot)?.slice(0, 12) ?? Date.now()}`,
      taskId: String(taskId),
      attemptId: attemptId ? String(attemptId) : null,
      contractRev,
      accRev,
      lifecycleStage: String(lifecycleStage || 'S0_RECORDED'),
      s0TraceSha256: typeof rawTrace === 'string' ? rawTrace.toLowerCase() : null,
      snapshot,
      report: clonedReport,
      localFacts: clonedLocalFacts,
      inspected: clonedInspected,
      s0ReportHash: clonedReport ? digest(clonedReport) : null,
      s0LocalFactsHash: clonedLocalFacts ? digest(clonedLocalFacts) : null,
      s0InspectedHash: clonedInspected ? digest(clonedInspected) : null,
      workspaceAuditSnapshot: clonedAuditSnap,
      exportReceipt: clonedExportRec,
      exportReconciliationRequired: Boolean(exportReconciliationRequired || clonedAuditSnap?.exportReconciliation),
      intermediateExportRequired: Boolean(intermediateExportRequired || clonedExportRec?.enabled),
      partition: clonedPartition,
      s0HadPartition: Boolean(clonedPartition && typeof clonedPartition === 'object'),
      review: review ? structuredClone(review) : null,
      auditIssues: clonedAuditIssues,
      untaintedMetrics: clonedUntaintedMetrics,
      s0BundleSeal: null,
      tournamentFrozen: false,
      frozenTournamentSlotOrder: null,
      frozenTournamentId: null,
      frozenS1Digest: null,
      frozenS1Snapshot: null,
      frozenS1WorkspaceAuditSnapshot: null,
      frozenS1Partition: null,
      frozenS1ExportReceipt: null,
      frozenTournamentSeal: null,
      s1HadAuditSnapshot: false,
      s1HadPartition: false,
      tournamentProvenanceFailed: false,
      pendingRepairOrigin: null,
      pendingRepairBinding: null,
      invalidatedByRevision: false,
      recordedAt: Date.now(),
    }
    bundle.s0BundleSeal = computeS0BundleSeal(bundle)
    this.cleanSlateCandidates.set(key, bundle)
    this._persist()
    return { recorded: true, candidateId: bundle.id, integrityDigest: snapDigestOf(snapshot) }
  }

  lockCleanSlateTournamentSlotOrder(
    taskId,
    attemptId = null,
    slotOrder = null,
    tournamentId = null,
    s1Digest = null,
    s1Snapshot = null,
    s1WorkspaceAuditSnapshot = null,
    s1ExportReceipt = null,
    {
      s1Partition = null,
      exportReconciliationRequired = false,
      intermediateExportRequired = false,
    } = {},
  ) {
    const bundle = this.getCleanSlateCandidate(taskId, attemptId)
    if (!bundle) return null
    // Astra Stage-0 Pass-7 P6-NEW-P0-02/P0-03: once frozen, tournament identity/permutation/evidence are IMMUTABLE!
    if (bundle.tournamentFrozen) {
      return {
        slotOrder: bundle.frozenTournamentSlotOrder ? [...bundle.frozenTournamentSlotOrder] : null,
        tournamentId: bundle.frozenTournamentId ?? null,
        ...(bundle.frozenS1Digest ? { frozenS1Digest: bundle.frozenS1Digest } : {}),
      }
    }
    // Astra Stage-0 Pass-10 P9-NEW-P0-01: reject ANY pre-populated frozen S1 field BEFORE initial freeze!
    // Never silently inherit pre-populated frozenS1Partition / frozenS1WorkspaceAuditSnapshot / frozenS1ExportReceipt!
    if (hasAnyFrozenS1BundleField(bundle)) {
      this.storeCorrupted = true
      return {
        corrupted: true,
        slotOrder: null,
        tournamentId: null,
      }
    }
    if (!isValidSlotPermutation(slotOrder) || typeof tournamentId !== 'string' || tournamentId.length === 0) {
      return null
    }
    // Atomic initial freeze installation of ALL authorized S1 values in one transaction!
    bundle.frozenTournamentSlotOrder = [...slotOrder]
    bundle.frozenTournamentId = tournamentId
    bundle.frozenS1Digest = (typeof s1Digest === 'string' && s1Digest.length > 0) ? s1Digest : null
    bundle.frozenS1Snapshot = (s1Snapshot && typeof s1Snapshot === 'object') ? s1Snapshot : null
    bundle.frozenS1WorkspaceAuditSnapshot = (s1WorkspaceAuditSnapshot && typeof s1WorkspaceAuditSnapshot === 'object')
      ? structuredClone(s1WorkspaceAuditSnapshot)
      : null
    bundle.s1HadAuditSnapshot = Boolean(bundle.frozenS1WorkspaceAuditSnapshot)
    bundle.frozenS1Partition = (s1Partition && typeof s1Partition === 'object')
      ? structuredClone(s1Partition)
      : null
    bundle.s1HadPartition = Boolean(bundle.frozenS1Partition)
    bundle.frozenS1ExportReceipt = (s1ExportReceipt && typeof s1ExportReceipt === 'object')
      ? structuredClone(s1ExportReceipt)
      : null
    let changed = true
    let policyPromoted = false
    if ((exportReconciliationRequired || s1WorkspaceAuditSnapshot?.exportReconciliation) && !bundle.exportReconciliationRequired) {
      bundle.exportReconciliationRequired = true
      policyPromoted = true
      changed = true
    }
    if ((intermediateExportRequired || s1ExportReceipt?.enabled) && !bundle.intermediateExportRequired) {
      bundle.intermediateExportRequired = true
      policyPromoted = true
      changed = true
    }
    bundle.tournamentFrozen = true
    bundle.s0BundleSeal = computeS0BundleSeal(bundle)
    bundle.frozenTournamentSeal = computeFrozenTournamentSeal(bundle)
    changed = true
    this.authorityJournal?.recordTournamentFreeze?.(bundle.taskId, bundle.attemptId, {
      frozenTournamentId: bundle.frozenTournamentId,
      slotOrder: bundle.frozenTournamentSlotOrder,
      s0SnapshotIdentity: extractSnapshotIdentity(bundle.snapshot),
      s1SnapshotIdentity: extractSnapshotIdentity(bundle.frozenS1Snapshot),
      s0BundleSeal: bundle.s0BundleSeal,
      policyPromoted,
      frozenTournamentSeal: bundle.frozenTournamentSeal,
      exportReconciliationRequired: Boolean(bundle.exportReconciliationRequired),
      intermediateExportRequired: Boolean(bundle.intermediateExportRequired),
    })
    if (changed) this._persist()
    return {
      slotOrder: bundle.frozenTournamentSlotOrder ? [...bundle.frozenTournamentSlotOrder] : null,
      tournamentId: bundle.frozenTournamentId ?? null,
      ...(bundle.frozenS1Digest ? { frozenS1Digest: bundle.frozenS1Digest } : {}),
    }
  }

  promoteCleanSlatePolicies(taskId, attemptId = null, { exportReconciliationRequired = false, intermediateExportRequired = false } = {}) {
    const bundle = this.getCleanSlateCandidate(taskId, attemptId)
    if (!bundle) return false
    let changed = false
    if (exportReconciliationRequired && !bundle.exportReconciliationRequired) {
      bundle.exportReconciliationRequired = true
      changed = true
    }
    if (intermediateExportRequired && !bundle.intermediateExportRequired) {
      bundle.intermediateExportRequired = true
      changed = true
    }
    if (!changed) return false
    bundle.s0BundleSeal = computeS0BundleSeal(bundle)
    if (bundle.tournamentFrozen) {
      bundle.frozenTournamentSeal = computeFrozenTournamentSeal(bundle)
    }
    this.authorityJournal?.promotePolicies?.(bundle.taskId, bundle.attemptId, {
      exportReconciliationRequired: Boolean(bundle.exportReconciliationRequired),
      intermediateExportRequired: Boolean(bundle.intermediateExportRequired),
      s0BundleSeal: bundle.s0BundleSeal,
      ...(bundle.tournamentFrozen ? { frozenTournamentSeal: bundle.frozenTournamentSeal } : {}),
    })
    this._persist()
    return true
  }

  setPendingCleanSlateRepairTarget(taskId, attemptId = null, origin = null, binding = null) {
    const bundle = this.getCleanSlateCandidate(taskId, attemptId)
    if (!bundle) return false
    const validOrigin = (origin === 'S0' || origin === 'S1') ? origin : null
    bundle.pendingRepairOrigin = validOrigin
    if (validOrigin && binding && typeof binding === 'object') {
      const cloned = structuredClone(binding)
      bundle.pendingRepairBinding = { ...cloned, bindingHash: digest(cloned) }
    } else {
      bundle.pendingRepairBinding = null
    }
    this._persist()
    return true
  }

  updateCleanSlateS0Report(taskId, attemptId = null, nextReport = null, nextInspected = null) {
    const bundle = this.getCleanSlateCandidate(taskId, attemptId)
    if (!bundle || !nextReport) return false
    const clonedReport = structuredClone(nextReport)
    bundle.report = clonedReport
    bundle.s0ReportHash = digest(clonedReport)
    if (nextInspected) {
      const clonedInspected = structuredClone(nextInspected)
      bundle.inspected = clonedInspected
      bundle.s0InspectedHash = digest(clonedInspected)
    }
    bundle.s0BundleSeal = computeS0BundleSeal(bundle)
    // Astra Stage-0 P1-01A: do NOT clear pendingRepairOrigin here! Clear it ONLY AFTER
    // graph.updateSupervision commits phase='CHECK_RESULT' so an interrupted repair never flips to S1!
    this._persist()
    return true
  }

  setCleanSlateLifecycleStage(taskId, attemptId = null, stage = 'S0_RECORDED') {
    const bundle = this.getCleanSlateCandidate(taskId, attemptId)
    if (!bundle) return false
    bundle.lifecycleStage = String(stage)
    this._persist()
    return true
  }

  markTournamentProvenanceFailed(tournamentId, detail = {}) {
    if (!tournamentId) return false
    const key = String(tournamentId)
    const existed = this.failedProvenanceTournaments.has(key)
    if (!existed) {
      this.failedProvenanceTournaments.set(key, {
        failedAt: Date.now(),
        ...(detail && typeof detail === 'object' ? structuredClone(detail) : {}),
      })
    }
    // Astra Stage-0 Pass-7 P6-NEW-P0-02: mirror monotonic failure directly onto the matching bundle too!
    let bundleTouched = false
    for (const bundle of this.cleanSlateCandidates.values()) {
      if (bundle && (bundle.frozenTournamentId === key || (detail?.taskId && bundle.taskId === String(detail.taskId) && (!detail.attemptId || bundle.attemptId === String(detail.attemptId))))) {
        if (!bundle.tournamentProvenanceFailed) {
          bundle.tournamentProvenanceFailed = true
          bundleTouched = true
        }
      }
    }
    this.authorityJournal?.markProvenanceFailed?.(key, detail)
    // Astra Stage-0 P0-05B: retry persistence whenever _persistDirty remained set from an earlier write failure!
    if (!existed || bundleTouched || this._persistDirty) {
      this._persist()
    }
    return true
  }

  isTournamentProvenanceFailed(tournamentId) {
    if (!tournamentId) return false
    const key = String(tournamentId)
    return this.failedProvenanceTournaments.has(key) || Boolean(this.authorityJournal?.isProvenanceFailed?.(key))
  }

  getRawTournamentProbeUsage(tournamentId) {
    if (!tournamentId) return 0
    return this.tournamentProbeCounts.get(String(tournamentId)) ?? 0
  }

  hasRawTournamentProvenanceFailed(tournamentId) {
    if (!tournamentId) return false
    return this.failedProvenanceTournaments.has(String(tournamentId))
  }

  markCandidateGenerationExported(generationId) {
    if (!generationId) return false
    const key = String(generationId)
    const existed = this.exportedCandidateGenerations.has(key)
    if (!existed) this.exportedCandidateGenerations.add(key)
    if (!existed || this._persistDirty) this._persist()
    return true
  }

  isCandidateGenerationExported(generationId) {
    if (!generationId) return false
    return this.exportedCandidateGenerations.has(String(generationId))
  }

  getTournamentProbeUsage(tournamentId) {
    if (!tournamentId) return 0
    const key = String(tournamentId)
    return Math.max(
      this.tournamentProbeCounts.get(key) ?? 0,
      this.authorityJournal?.getMinProbeUsage?.(key) ?? 0,
    )
  }

  incrementTournamentProbeUsage(tournamentId, maxProbes = 8) {
    if (!tournamentId) return { allowed: false, used: 0, remaining: 0 }
    if (this.storeCorrupted) return { allowed: false, used: maxProbes, remaining: 0 }
    const key = String(tournamentId)
    const journalMin = this.authorityJournal?.getMinProbeUsage?.(key) ?? 0
    const cur = Math.max(this.tournamentProbeCounts.get(key) ?? 0, journalMin)
    if (cur >= maxProbes) {
      return { allowed: false, used: cur, remaining: 0 }
    }
    const next = cur + 1
    this.tournamentProbeCounts.set(key, next)
    this.authorityJournal?.recordProbeUsage?.(key, next)
    this._persist()
    return { allowed: true, used: next, remaining: Math.max(0, maxProbes - next) }
  }

  getCleanSlateCandidate(taskId, attemptId = null) {
    if (!taskId) return null
    const bundle = this.cleanSlateCandidates.get(`${taskId}:${attemptId ?? ''}`) ?? null
    if (!bundle || bundle.invalidatedByRevision) return null
    if (bundle.contractRev !== this.contractRev || bundle.accRev !== this.accRev) return null
    return bundle
  }

  hasCleanSlateCandidate(taskId, attemptId = null) {
    return Boolean(this.getCleanSlateCandidate(taskId, attemptId))
  }

  clearCleanSlateCandidate(taskId, attemptId = null) {
    if (!taskId) return false
    const deleted = this.cleanSlateCandidates.delete(`${taskId}:${attemptId ?? ''}`)
    if (deleted) this._persist()
    return deleted
  }

  serializeState() {
    const encodeSnap = snap => {
      if (!snap || typeof snap !== 'object') return snap
      const out = {}
      for (const [k, v] of Object.entries(snap)) {
        if (Buffer.isBuffer(v) || v instanceof Uint8Array) {
          out[k] = { __ufBufferBase64: Buffer.from(v).toString('base64') }
        } else {
          out[k] = structuredClone(v)
        }
      }
      return out
    }
    return structuredClone({
      schemaVersion: 2,
      storeCorrupted: Boolean(this.storeCorrupted),
      contractRev: this.contractRev,
      accRev: this.accRev,
      baseline: encodeSnap(this.baseline),
      candidates: this.candidates.map(c => ({ ...c, snapshot: encodeSnap(c.snapshot) })),
      preReworkCheckpoints: this.preReworkCheckpoints.map(cp => ({ ...cp, snapshot: encodeSnap(cp.snapshot) })),
      unitEntryBaselines: [...this.unitEntryBaselines.entries()].map(([k, v]) => [k, { ...v, snapshot: encodeSnap(v.snapshot) }]),
      cleanSlateCandidates: [...this.cleanSlateCandidates.entries()].map(([k, v]) => [
        k,
        {
          ...v,
          snapshot: encodeSnap(v.snapshot),
          ...(v.frozenS1Snapshot ? { frozenS1Snapshot: encodeSnap(v.frozenS1Snapshot) } : {}),
        },
      ]),
      tournamentProbeCounts: [...this.tournamentProbeCounts.entries()],
      failedProvenanceTournaments: [...this.failedProvenanceTournaments.entries()],
      exportedCandidateGenerations: [...this.exportedCandidateGenerations],
      disqualifiedDigests: [...this.disqualifiedDigests],
      disqualifiedPreReworkDigests: [...this.disqualifiedPreReworkDigests],
      bestCandidateId: this.bestCandidate?.id ?? null,
    })
  }

  hydrateState(saved) {
    // Astra Stage-0 Pass-8/Pass-9 (P7-NEW-P0-06 + P8-NEW-P1-01): strictly atomic fail-closed hydration!
    // Require explicit schemaVersion (1|2), all required registries, plain-object entries, zero
    // duplicate map keys, non-negative safe-integer probe counts, and validate into temporary
    // structures BEFORE mutating any field on `this`. Never throw unstructured TypeErrors!
    const failHydrate = () => {
      this.storeCorrupted = true
      return false
    }
    const isPlainObj = v => Boolean(v && typeof v === 'object' && !Array.isArray(v))
    if (!isPlainObj(saved)) return failHydrate()
    const schemaVersion = saved.schemaVersion
    if (schemaVersion !== 1 && schemaVersion !== 2) return failHydrate()
    const hasCleanSlate = Array.isArray(saved.cleanSlateCandidates) && saved.cleanSlateCandidates.length > 0
    const strictV2 = schemaVersion === 2 || hasCleanSlate
    if (strictV2 && (
      !Array.isArray(saved.candidates)
      || !Array.isArray(saved.preReworkCheckpoints)
      || !Array.isArray(saved.unitEntryBaselines)
      || !Array.isArray(saved.cleanSlateCandidates)
      || !Array.isArray(saved.failedProvenanceTournaments)
      || !Array.isArray(saved.tournamentProbeCounts)
    )) {
      return failHydrate()
    }
    if (saved.contractRev !== undefined && (!Number.isSafeInteger(saved.contractRev) || saved.contractRev < 1)) {
      return failHydrate()
    }
    if (saved.accRev !== undefined && (!Number.isSafeInteger(saved.accRev) || saved.accRev < 1)) {
      return failHydrate()
    }
    if (saved.baseline !== undefined && saved.baseline !== null && !isPlainObj(saved.baseline)) {
      return failHydrate()
    }
    const decodeSnap = snap => {
      if (!snap || typeof snap !== 'object') return snap
      const out = {}
      for (const [k, v] of Object.entries(snap)) {
        if (v && typeof v === 'object' && typeof v.__ufBufferBase64 === 'string') {
          out[k] = Buffer.from(v.__ufBufferBase64, 'base64')
        } else {
          out[k] = structuredClone(v)
        }
      }
      return out
    }
    const nextProbeCounts = new Map()
    if (saved.tournamentProbeCounts !== undefined) {
      if (!Array.isArray(saved.tournamentProbeCounts)) return failHydrate()
      for (const entry of saved.tournamentProbeCounts) {
        if (!Array.isArray(entry) || entry.length !== 2) return failHydrate()
        const [k, v] = entry
        if (typeof k !== 'string' || k.trim().length === 0 || !Number.isSafeInteger(v) || v < 0) return failHydrate()
        if (nextProbeCounts.has(k)) return failHydrate()
        nextProbeCounts.set(k, v)
      }
    }
    const nextFailedProv = new Map()
    if (saved.failedProvenanceTournaments !== undefined) {
      if (!Array.isArray(saved.failedProvenanceTournaments)) return failHydrate()
      for (const entry of saved.failedProvenanceTournaments) {
        if (!Array.isArray(entry) || entry.length !== 2) return failHydrate()
        const [k, v] = entry
        if (typeof k !== 'string' || k.trim().length === 0 || !isPlainObj(v)) return failHydrate()
        if (nextFailedProv.has(k)) return failHydrate()
        nextFailedProv.set(k, structuredClone(v))
      }
    }
    const nextUnitEntryBaselines = new Map()
    if (saved.unitEntryBaselines !== undefined) {
      if (!Array.isArray(saved.unitEntryBaselines)) return failHydrate()
      for (const entry of saved.unitEntryBaselines) {
        if (!Array.isArray(entry) || entry.length !== 2 || typeof entry[0] !== 'string' || !entry[0].trim() || !isPlainObj(entry[1])) {
          return failHydrate()
        }
        if (nextUnitEntryBaselines.has(entry[0])) return failHydrate()
        nextUnitEntryBaselines.set(entry[0], { ...structuredClone(entry[1]), snapshot: decodeSnap(entry[1].snapshot) })
      }
    }
    const nextCleanSlate = new Map()
    if (saved.cleanSlateCandidates !== undefined) {
      if (!Array.isArray(saved.cleanSlateCandidates)) return failHydrate()
      for (const entry of saved.cleanSlateCandidates) {
        if (!Array.isArray(entry) || entry.length !== 2 || typeof entry[0] !== 'string' || !entry[0].trim() || !isPlainObj(entry[1])) {
          return failHydrate()
        }
        const [k, v] = entry
        if (nextCleanSlate.has(k)) return failHydrate()
        nextCleanSlate.set(k, {
          ...structuredClone(v),
          snapshot: decodeSnap(v.snapshot),
          ...(v.frozenS1Snapshot ? { frozenS1Snapshot: decodeSnap(v.frozenS1Snapshot) } : {}),
        })
      }
    }
    // Astra Stage-0 Pass-12 (P11-NEW-P1-01): require non-negative SAFE INTEGERS for ALL count-valued
    // ranking fields (rejects fractional `1.5`, huge `1e30`, NaN, negative, and `{ toString: 0 }`)!
    const isNonNegSafeInt = v => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0
    const nextCandidates = []
    if (saved.candidates !== undefined) {
      if (!Array.isArray(saved.candidates)) return failHydrate()
      for (const c of saved.candidates) {
        // Astra Stage-0 Pass-10/Pass-12 (P9-NEW-P1-01 + P11-NEW-P1-01): strictly validate mandatory candidate
        // structure & safe-integer count ranking fields BEFORE committing or invoking compareUntaintedCandidates!
        if (!isPlainObj(c)
            || typeof c.id !== 'string' || !c.id.trim()
            || !isPlainObj(c.snapshot)
            || !Number.isSafeInteger(c.contractRev) || c.contractRev < 1
            || !Number.isSafeInteger(c.accRev) || c.accRev < 1
            || typeof c.provenanceTier !== 'string' || !Object.prototype.hasOwnProperty.call(PROVENANCE_RANK, c.provenanceTier)
            || !isNonNegSafeInt(c.verifiedUntaintedCount)
            || !isNonNegSafeInt(c.untaintedRepoTestsPassed)
            || !isNonNegSafeInt(c.untaintedAnchoredProbesPassed)
            || (c.limitedCount !== undefined && !isNonNegSafeInt(c.limitedCount))
            || (c.untaintedRepoTestsFailed !== undefined && !isNonNegSafeInt(c.untaintedRepoTestsFailed))
            || (c.taintedSelfTestsPassed !== undefined && !isNonNegSafeInt(c.taintedSelfTestsPassed))
            || (c.productionChurnLines !== undefined && c.productionChurnLines !== null && !isNonNegSafeInt(c.productionChurnLines))) {
          return failHydrate()
        }
        nextCandidates.push({ ...structuredClone(c), snapshot: decodeSnap(c.snapshot) })
      }
    }
    const nextPreRework = []
    if (saved.preReworkCheckpoints !== undefined) {
      if (!Array.isArray(saved.preReworkCheckpoints)) return failHydrate()
      for (const cp of saved.preReworkCheckpoints) {
        // Astra Stage-0 Pass-11/Pass-12/Pass-13 (P10-NEW-P1-01 + P11-NEW-P1-01 + P12-NEW-P1-01):
        // Validate EVERY comparator-consumed checkpoint count field as a non-negative safe integer,
        // reject missing `uniqueExistingSuiteCount` on v2 stores, reject self-contradictory counts
        // (`uniqueExistingSuiteCount > existingSuitePassedCount`, or `existingSuitePassedCount === 0`
        // with non-empty commands or positive unique count), AND cross-check `uniqueExistingSuiteCount`
        // against authoritative `existingSuitePassedCommands` BEFORE committing!
        if (!isPlainObj(cp)
            || typeof cp.id !== 'string' || !cp.id.trim()
            || typeof cp.taskId !== 'string' || !cp.taskId.trim()
            || !isPlainObj(cp.snapshot)
            || !Number.isSafeInteger(cp.contractRev) || cp.contractRev < 1
            || !Number.isSafeInteger(cp.accRev) || cp.accRev < 1
            || !isNonNegSafeInt(cp.priorWorkReturns)
            || !isNonNegSafeInt(cp.existingSuitePassedCount)
            || !isNonNegSafeInt(cp.unresolvedLocalFailureCount)
            || (cp.uniqueExistingSuiteCount !== undefined && !isNonNegSafeInt(cp.uniqueExistingSuiteCount))
            || (strictV2 && cp.uniqueExistingSuiteCount === undefined && (cp.existingSuitePassedCommands !== undefined || cp.existingSuitePassedCount > 1))
            || (cp.failedRepoNativeProbeCount !== undefined && !isNonNegSafeInt(cp.failedRepoNativeProbeCount))
            || (cp.failedAnchoredProbeCount !== undefined && !isNonNegSafeInt(cp.failedAnchoredProbeCount))
            || (cp.measurementValid !== undefined && typeof cp.measurementValid !== 'boolean')
            || (cp.addedProductionLines !== undefined && cp.addedProductionLines !== null && !isNonNegSafeInt(cp.addedProductionLines))) {
          return failHydrate()
        }
        if (cp.uniqueExistingSuiteCount !== undefined && cp.uniqueExistingSuiteCount > cp.existingSuitePassedCount) {
          return failHydrate()
        }
        let normalizedUniqueCount = cp.uniqueExistingSuiteCount
        if (cp.existingSuitePassedCommands !== undefined) {
          if (!Array.isArray(cp.existingSuitePassedCommands)
              || !cp.existingSuitePassedCommands.every(cmd => typeof cmd === 'string' && cmd.trim().length > 0)) {
            return failHydrate()
          }
          if (cp.existingSuitePassedCount === 0 && cp.existingSuitePassedCommands.length > 0) {
            return failHydrate()
          }
          const expectedUnique = cp.existingSuitePassedCount === 0
            ? 0
            : (cp.existingSuitePassedCommands.length > 0
                ? new Set(cp.existingSuitePassedCommands.map(cmd => cmd.trim())).size
                : Math.min(1, cp.existingSuitePassedCount))
          if (cp.existingSuitePassedCount < expectedUnique) {
            return failHydrate()
          }
          if (cp.uniqueExistingSuiteCount !== undefined && cp.uniqueExistingSuiteCount !== expectedUnique) {
            return failHydrate()
          }
          normalizedUniqueCount = expectedUnique
        } else {
          // Astra Stage-0 Pass-14 (P13-NEW-P1-01): without an authoritative command manifest, NEVER accept >1
          // unique suites on v2 (`failHydrate()`), and clamp legacy v1 strictly to `Math.min(1, ...)`!
          if (strictV2 && normalizedUniqueCount !== undefined && normalizedUniqueCount > 1) {
            return failHydrate()
          }
          normalizedUniqueCount = normalizedUniqueCount === undefined
            ? Math.min(1, cp.existingSuitePassedCount)
            : Math.min(1, normalizedUniqueCount, cp.existingSuitePassedCount)
        }
        nextPreRework.push({ ...structuredClone(cp), uniqueExistingSuiteCount: normalizedUniqueCount, snapshot: decodeSnap(cp.snapshot) })
      }
    }
    const nextExportedGens = new Set()
    if (saved.exportedCandidateGenerations !== undefined) {
      if (!Array.isArray(saved.exportedCandidateGenerations)) return failHydrate()
      for (const g of saved.exportedCandidateGenerations) {
        if (typeof g !== 'string' || !g.trim()) return failHydrate()
        nextExportedGens.add(g)
      }
    }
    const nextDisq = new Set()
    if (saved.disqualifiedDigests !== undefined) {
      if (!Array.isArray(saved.disqualifiedDigests)) return failHydrate()
      for (const d of saved.disqualifiedDigests) {
        if (typeof d !== 'string' || !d.trim()) return failHydrate()
        nextDisq.add(d)
      }
    }
    const nextDisqPre = new Set()
    if (saved.disqualifiedPreReworkDigests !== undefined) {
      if (!Array.isArray(saved.disqualifiedPreReworkDigests)) return failHydrate()
      for (const d of saved.disqualifiedPreReworkDigests) {
        if (typeof d !== 'string' || !d.trim()) return failHydrate()
        nextDisqPre.add(d)
      }
    }
    // Decode baseline and compute prospective bestCandidate BEFORE mutating any `this.*` field!
    const nextContractRev = Number.isSafeInteger(saved.contractRev) ? saved.contractRev : this.contractRev
    const nextAccRev = Number.isSafeInteger(saved.accRev) ? saved.accRev : this.accRev
    let nextBaseline = this.baseline
    let prospectiveBest = null
    try {
      if (saved.baseline) nextBaseline = decodeSnap(saved.baseline)
      for (const c of nextCandidates) {
        if (c.invalidatedByRevision || c.disqualifiedByDefect) continue
        if (c.contractRev !== nextContractRev || c.accRev !== nextAccRev) continue
        if (!prospectiveBest || compareUntaintedCandidates(c, prospectiveBest) > 0) prospectiveBest = c
      }
    } catch {
      return failHydrate()
    }
    // Astra Stage-0 Pass-11 P10-NEW-P1-01: reject corrupted serialized state BEFORE committing any
    // prospective registry so a rejected hydration preserves 100% of prior store state atomically!
    if (saved.storeCorrupted === true) {
      return failHydrate()
    }
    // Commit atomically ONLY after 100% validation, decoding, and prospective ranking succeed!
    this.storeCorrupted = false
    this.contractRev = nextContractRev
    this.accRev = nextAccRev
    this.baseline = nextBaseline
    this.candidates = nextCandidates
    this.preReworkCheckpoints = nextPreRework
    this.unitEntryBaselines = nextUnitEntryBaselines
    this.cleanSlateCandidates = nextCleanSlate
    this.tournamentProbeCounts = nextProbeCounts
    this.failedProvenanceTournaments = nextFailedProv
    this.exportedCandidateGenerations = nextExportedGens
    this.disqualifiedDigests = nextDisq
    this.disqualifiedPreReworkDigests = nextDisqPre
    this.bestCandidate = prospectiveBest
    return true
  }

  /** O2 x O6: Atomic pre-split backup before spawning child fission units. */
  capturePreSplitBackup(driver, splitId) {
    const snap = this.bestCandidate?.snapshot ?? driver?.captureCandidate?.({ preSplitBackup: splitId })
    if (!snap?.ok || !snap?.provenanceValid) {
      return { ok: false, errorCode: 'PROVENANCE_FAILED' }
    }
    this.splitBackups.set(splitId, {
      splitId,
      snapshot: snap,
      bestCandidateAtSplit: this.bestCandidate,
      contractRev: this.contractRev,
      accRev: this.accRev,
    })
    return { ok: true, splitId, snapshotId: snap.id }
  }

  /** O2 x O6: Atomic rollback & revalidation on child merge failure. */
  async rollbackMergeFailure(driver, splitId) {
    const backup = this.splitBackups.get(splitId)
    if (!backup) return { ok: false, errorCode: 'PROVENANCE_FAILED', reason: `No pre-split backup found for ${splitId}.` }
    if (!driver || typeof driver.restoreCandidate !== 'function') {
      return { ok: false, errorCode: 'PROVENANCE_FAILED', reason: 'Snapshot driver missing restoreCandidate.' }
    }
    const restored = await driver.restoreCandidate(backup.snapshot)
    if (!restored.ok || !restored.provenanceValid) {
      return { ok: false, errorCode: 'PROVENANCE_FAILED', restored }
    }
    if (backup.contractRev === this.contractRev && backup.accRev === this.accRev) {
      this.bestCandidate = backup.bestCandidateAtSplit
    }
    return { ok: true, restored, snapshotId: backup.snapshot.id }
  }

  /**
   * Final delivery coordinator: enforces PROVENANCE_FAILED > BUDGET_EXHAUSTED,
   * restores S_best when valid and needed, or rolls back to w_0 when S_best === null.
   */
  async finalizeDelivery({
    driver = null,
    provenanceValid = true,
    budgetExhausted = false,
    hasConfirmedDefect = false,
    verificationRows = [],
    untaintedRepoTestsPassed = 0,
    untaintedRepoTestsFailed = 0,
    untaintedAnchoredProbesPassed = 0,
    provenanceTier = 'UNVERIFIED',
    preferBestCandidateRestore = false,
    currentCandidateDigest = null,
    alreadyActiveSnapshotDigest = null,
  } = {}) {
    if (provenanceValid === false) {
      return {
        ...evaluateSixStateTerminalGate({ provenanceValid: false, budgetExhausted }),
        deliveredCandidate: null,
        restoredBaseline: false,
      }
    }

    this.#recomputeBest()
    const activeBest = this.bestCandidate
      && this.bestCandidate.contractRev === this.contractRev
      && this.bestCandidate.accRev === this.accRev
      && !this.bestCandidate.invalidatedByRevision
      && !this.bestCandidate.disqualifiedByDefect
      ? this.bestCandidate
      : null

    let restoredBest = null
    let restoredBaseline = false

    const needsFallbackRestore = preferBestCandidateRestore || budgetExhausted || hasConfirmedDefect || untaintedRepoTestsFailed > 0
    const activeBestDigest = snapDigestOf(activeBest?.snapshot)
    // Never "fallback restore" the exact same failed candidate digest that just failed verification!
    const fallbackCandidate = activeBest
      && (!hasConfirmedDefect || !currentCandidateDigest || activeBestDigest !== currentCandidateDigest)
      ? activeBest
      : null

    if (needsFallbackRestore && fallbackCandidate) {
      const fbDigest = snapDigestOf(fallbackCandidate.snapshot)
      const alreadyVerifiedActive = Boolean(
        !hasConfirmedDefect
        && alreadyActiveSnapshotDigest
        && fbDigest
        && alreadyActiveSnapshotDigest === fbDigest
        && !this.disqualifiedDigests.has(alreadyActiveSnapshotDigest),
      )
      if (alreadyVerifiedActive) {
        restoredBest = fallbackCandidate
      } else {
        // F6 fix: FAIL CLOSED when restoreCandidate or revalidateCandidate driver is missing!
        if (!driver || typeof driver.restoreCandidate !== 'function' || typeof driver.revalidateCandidate !== 'function') {
          return {
            ...evaluateSixStateTerminalGate({ provenanceValid: false, budgetExhausted }),
            deliveredCandidate: null,
            restoredBaseline: false,
            restoreError: {
              ok: false,
              code: 'CANDIDATE_RESTORE_DRIVER_REQUIRED',
              reason: 'Fail-closed: cannot certify candidate restoration without both restoreCandidate and revalidateCandidate drivers.',
            },
          }
        }
        const res = await driver.restoreCandidate(fallbackCandidate.snapshot)
        if (!res?.ok || !res?.provenanceValid) {
          return {
            ...evaluateSixStateTerminalGate({ provenanceValid: false, budgetExhausted }),
            deliveredCandidate: null,
            restoredBaseline: false,
            restoreError: res,
          }
        }
        const reval = await driver.revalidateCandidate(fallbackCandidate.snapshot)
        if (!reval?.ok || !reval?.provenanceValid) {
          return {
            ...evaluateSixStateTerminalGate({ provenanceValid: false, budgetExhausted }),
            deliveredCandidate: null,
            restoredBaseline: false,
            revalidationError: reval,
          }
        }
        restoredBest = fallbackCandidate
      }
    } else if (needsFallbackRestore && !fallbackCandidate && this.baseline) {
      if (!driver || typeof driver.restoreBaseline !== 'function') {
        return {
          ...evaluateSixStateTerminalGate({ provenanceValid: false, budgetExhausted }),
          deliveredCandidate: null,
          restoredBaseline: false,
          baselineRestoreError: {
            ok: false,
            code: 'BASELINE_RESTORE_DRIVER_REQUIRED',
            reason: 'Fail-closed: cannot certify baseline rollback without restoreBaseline driver.',
          },
        }
      }
      const baseRes = await driver.restoreBaseline()
      if (!baseRes?.ok || !baseRes?.provenanceValid) {
        return {
          ...evaluateSixStateTerminalGate({ provenanceValid: false, budgetExhausted }),
          deliveredCandidate: null,
          restoredBaseline: false,
          baselineRestoreError: baseRes,
        }
      }
      restoredBaseline = true
    }

    const currentDisqualified = Boolean(currentCandidateDigest && this.disqualifiedDigests.has(currentCandidateDigest))
    const effectiveHasConfirmedDefect = Boolean(hasConfirmedDefect || currentDisqualified)
    const gate = evaluateSixStateTerminalGate({
      provenanceValid: true,
      budgetExhausted,
      hasConfirmedDefect: effectiveHasConfirmedDefect,
      verificationRows,
      untaintedRepoTestsPassed,
      untaintedRepoTestsFailed,
      untaintedAnchoredProbesPassed,
      provenanceTier,
      restoredBestCandidate: restoredBest,
    })

    const matchingCurrent = currentCandidateDigest
      ? this.candidates.findLast(c =>
        !c.invalidatedByRevision
        && !c.disqualifiedByDefect
        && c.contractRev === this.contractRev
        && c.accRev === this.accRev
        && snapDigestOf(c.snapshot) === currentCandidateDigest)
      : null

    return {
      ...gate,
      deliveredCandidate: restoredBest ?? (gate.canDeliver ? (matchingCurrent ?? activeBest) : null),
      restoredBaseline,
    }
  }
}

/**
 * Astra Stage-0 Pass-10 (P9-NEW-P0-01): complete predicate detecting ANY frozen S1 / tournament
 * field on a clean-slate bundle. Pre-populating ANY of these fields before authorized initial freeze
 * triggers frozen-bundle validation & authority rejection instead of surviving into a newly sealed tournament!
 */
export function hasAnyFrozenS1BundleField(bundle) {
  if (!bundle || typeof bundle !== 'object') return false
  return Boolean(
    bundle.tournamentFrozen === true
    || bundle.lifecycleStage === 'TOURNAMENT_ACTIVE'
    || bundle.lifecycleStage === 'COMMIT_S0_PENDING'
    || (bundle.frozenTournamentId !== null && bundle.frozenTournamentId !== undefined)
    || (bundle.frozenTournamentSlotOrder !== null && bundle.frozenTournamentSlotOrder !== undefined)
    || (bundle.frozenS1Digest !== null && bundle.frozenS1Digest !== undefined)
    || (bundle.frozenS1Snapshot !== null && bundle.frozenS1Snapshot !== undefined)
    || (bundle.frozenS1WorkspaceAuditSnapshot !== null && bundle.frozenS1WorkspaceAuditSnapshot !== undefined)
    || (bundle.frozenS1Partition !== null && bundle.frozenS1Partition !== undefined)
    || (bundle.frozenS1ExportReceipt !== null && bundle.frozenS1ExportReceipt !== undefined)
    || (bundle.frozenTournamentSeal !== null && bundle.frozenTournamentSeal !== undefined)
    || bundle.s1HadAuditSnapshot === true
    || bundle.s1HadPartition === true
    || bundle.tournamentProvenanceFailed === true
    || (bundle.pendingRepairOrigin !== null && bundle.pendingRepairOrigin !== undefined)
    || (bundle.pendingRepairBinding !== null && bundle.pendingRepairBinding !== undefined),
  )
}

export function isValidSlotPermutation(slotOrder) {
  return Array.isArray(slotOrder)
    && slotOrder.length === 2
    && ((slotOrder[0] === 'S0' && slotOrder[1] === 'S1') || (slotOrder[0] === 'S1' && slotOrder[1] === 'S0'))
}

export function computeS0BundleSeal(bundle) {
  if (!bundle || typeof bundle !== 'object') return null
  return digest({
    v: 3,
    taskId: bundle.taskId ?? null,
    attemptId: bundle.attemptId ?? null,
    contractRev: bundle.contractRev ?? null,
    accRev: bundle.accRev ?? null,
    s0TraceSha256: bundle.s0TraceSha256 ?? null,
    snapshotDigest: snapDigestOf(bundle.snapshot),
    snapshotIdentity: extractSnapshotIdentity(bundle.snapshot),
    report: bundle.report ?? null,
    localFacts: bundle.localFacts ?? null,
    inspected: bundle.inspected ?? null,
    workspaceAuditSnapshot: bundle.workspaceAuditSnapshot ?? null,
    exportReceipt: bundle.exportReceipt ?? null,
    exportReconciliationRequired: Boolean(bundle.exportReconciliationRequired),
    intermediateExportRequired: Boolean(bundle.intermediateExportRequired),
    partition: bundle.partition ?? null,
    s0HadPartition: Boolean(bundle.s0HadPartition),
    auditIssues: Array.isArray(bundle.auditIssues) ? bundle.auditIssues : [],
    untaintedMetrics: bundle.untaintedMetrics ?? null,
  })
}

export function computeFrozenTournamentSeal(bundle) {
  if (!bundle || typeof bundle !== 'object') return null
  return digest({
    v: 4,
    taskId: bundle.taskId ?? null,
    attemptId: bundle.attemptId ?? null,
    frozenTournamentId: bundle.frozenTournamentId ?? null,
    frozenTournamentSlotOrder: bundle.frozenTournamentSlotOrder ?? null,
    s0Digest: snapDigestOf(bundle.snapshot),
    s0SnapshotIdentity: extractSnapshotIdentity(bundle.snapshot),
    s0Partition: bundle.partition ?? null,
    auditIssues: Array.isArray(bundle.auditIssues) ? bundle.auditIssues : [],
    frozenS1Digest: bundle.frozenS1Digest ?? null,
    s1SnapshotDigest: snapDigestOf(bundle.frozenS1Snapshot),
    s1SnapshotIdentity: extractSnapshotIdentity(bundle.frozenS1Snapshot),
    frozenS1WorkspaceAuditSnapshot: bundle.frozenS1WorkspaceAuditSnapshot ?? null,
    frozenS1Partition: bundle.frozenS1Partition ?? null,
    frozenS1ExportReceipt: bundle.frozenS1ExportReceipt ?? null,
    s1HadAuditSnapshot: Boolean(bundle.s1HadAuditSnapshot),
    s1HadPartition: Boolean(bundle.s1HadPartition),
    exportReconciliationRequired: Boolean(bundle.exportReconciliationRequired),
    intermediateExportRequired: Boolean(bundle.intermediateExportRequired),
  })
}

/**
 * Astra Stage-0 Pass-8/Pass-9 (P7-NEW-P0-06/07 + P7-NEW-P1-02/04 + P8-NEW-P0-01):
 * Independently verify a hydrated clean-slate bundle against persisted graph & journal authority!
 * Rejects rolled-back pre-freeze stores, probe-budget resets, erased provenance failures,
 * coordinated S0 declaration rewrites, re-sealed S0 partition/auditIssues replacements, and
 * swapped auxiliary snapshot states.
 */
export function validateCleanSlateAuthorityMatch(
  bundle,
  {
    graphAuthority = null,
    journalAuthority = null,
    storeRawProbeUsage = 0,
    storeRawProvenanceFailed = false,
  } = {},
) {
  const failRes = (code, reason) => ({ ok: false, code, reason })
  if (!bundle || typeof bundle !== 'object') {
    return failRes('CLEAN_SLATE_STATE_LOST', 'Clean-slate bundle missing during authority reconciliation.')
  }
  const checkOne = (auth, sourceLabel) => {
    if (!auth || typeof auth !== 'object') return null
    if (auth.taskId && bundle.taskId !== auth.taskId) {
      return failRes('CLEAN_SLATE_STORE_STALE_OR_ROLLBACK', `${sourceLabel} taskId mismatches candidate store.`)
    }
    if (auth.attemptId && bundle.attemptId !== auth.attemptId) {
      return failRes('CLEAN_SLATE_STORE_STALE_OR_ROLLBACK', `${sourceLabel} attemptId mismatches candidate store.`)
    }
    if (auth.s0TraceSha256 && bundle.s0TraceSha256 !== auth.s0TraceSha256) {
      return failRes('CLEAN_SLATE_STORE_STALE_OR_ROLLBACK', `${sourceLabel} s0TraceSha256 contradicts candidate store.`)
    }
    const curS0Identity = extractSnapshotIdentity(bundle.snapshot)
    if (auth.s0SnapshotIdentity && curS0Identity !== auth.s0SnapshotIdentity) {
      return failRes('CLEAN_SLATE_STORE_STALE_OR_ROLLBACK', `${sourceLabel} complete S0 snapshot identity contradicts candidate store.`)
    }
    const curS0Decl = computeS0DeclarationDigest(bundle.report)
    if (auth.s0DeclarationDigest && curS0Decl !== auth.s0DeclarationDigest) {
      return failRes('CLEAN_SLATE_S0_DECLARATION_MISMATCH', `${sourceLabel} accepted S0 declaration digest contradicts candidate store report (possible coordinated store rewrite).`)
    }
    if (auth.s0BundleSeal && bundle.s0BundleSeal !== auth.s0BundleSeal) {
      return failRes('CLEAN_SLATE_STORE_STALE_OR_ROLLBACK', `${sourceLabel} s0BundleSeal contradicts candidate store (possible re-sealed partition/auditIssues replacement).`)
    }
    if (auth.exportReconciliationRequired === true && bundle.exportReconciliationRequired !== true) {
      return failRes('CLEAN_SLATE_STORE_STALE_OR_ROLLBACK', `${sourceLabel} mandatory exportReconciliation policy missing on candidate store.`)
    }
    if (auth.intermediateExportRequired === true && bundle.intermediateExportRequired !== true) {
      return failRes('CLEAN_SLATE_STORE_STALE_OR_ROLLBACK', `${sourceLabel} mandatory intermediateExport policy missing on candidate store.`)
    }
    const tAuth = auth.tournament
    if ((!tAuth || typeof tAuth !== 'object' || !tAuth.frozenTournamentId) && hasAnyFrozenS1BundleField(bundle)) {
      return failRes('CLEAN_SLATE_STORE_STALE_OR_ROLLBACK', `${sourceLabel} records pre-freeze state, refusing bundle with unexpected pre-populated frozen S1 fields.`)
    }
    if (tAuth && typeof tAuth === 'object' && tAuth.frozenTournamentId) {
      if (bundle.tournamentFrozen !== true || bundle.frozenTournamentId !== tAuth.frozenTournamentId) {
        return failRes('CLEAN_SLATE_STORE_STALE_OR_ROLLBACK', `${sourceLabel} already records frozen tournament ${tAuth.frozenTournamentId}, refusing stale or pre-freeze store regeneration.`)
      }
      if (!isValidSlotPermutation(bundle.frozenTournamentSlotOrder)
          || JSON.stringify(bundle.frozenTournamentSlotOrder) !== JSON.stringify(tAuth.slotOrder)) {
        return failRes('CLEAN_SLATE_STORE_STALE_OR_ROLLBACK', `${sourceLabel} frozen tournament slotOrder contradicts candidate store.`)
      }
      const curS1Identity = extractSnapshotIdentity(bundle.frozenS1Snapshot)
      if (tAuth.s1SnapshotIdentity && curS1Identity !== tAuth.s1SnapshotIdentity) {
        return failRes('CLEAN_SLATE_STORE_STALE_OR_ROLLBACK', `${sourceLabel} complete S1 snapshot identity contradicts candidate store.`)
      }
      if (tAuth.frozenTournamentSeal && bundle.frozenTournamentSeal !== tAuth.frozenTournamentSeal) {
        return failRes('CLEAN_SLATE_STORE_STALE_OR_ROLLBACK', `${sourceLabel} frozenTournamentSeal contradicts candidate store.`)
      }
      if (typeof tAuth.minProbeUsage === 'number' && storeRawProbeUsage < tAuth.minProbeUsage) {
        return failRes('CLEAN_SLATE_STORE_STALE_OR_ROLLBACK', `${sourceLabel} recorded probe usage ${tAuth.minProbeUsage}, refusing rolled-back store usage ${storeRawProbeUsage}.`)
      }
      if (tAuth.provenanceFailed === true && !storeRawProvenanceFailed && bundle.tournamentProvenanceFailed !== true) {
        return failRes('CLEAN_SLATE_STORE_STALE_OR_ROLLBACK', `${sourceLabel} recorded monotonic tournament provenance failure, refusing rolled-back clean store.`)
      }
    }
    return null
  }
  const gErr = checkOne(graphAuthority, 'Graph authority')
  if (gErr) return gErr
  const jErr = checkOne(journalAuthority, 'Authority journal')
  if (jErr) return jErr
  return { ok: true }
}

/**
 * Astra Stage-0 Pass-7 (P0-02 + P1-06 + P1-01 + P6-NEW-P0-02/03): canonical persisted S0 bundle validator.
 * Enforces strict lowercase 64-hex trace identity, full dispositionSchema completeness + exact report/inspection
 * parity, cryptographic bundle seal (covering partition, audit snapshot, policies, auditIssues, untaintedMetrics),
 * preceding execution segment binding, task/attempt IDs, and store integrity.
 */
export function validateCleanSlateS0Bundle(
  bundle,
  {
    taskId = null,
    attemptId = null,
    expectedSegmentTraceSha = null,
    requireSegmentTrace = false,
    s1TraceSha = null,
    storeCorrupted = false,
  } = {},
) {
  const failRes = (code, reason) => ({ ok: false, code, reason })
  if (storeCorrupted === true) {
    return failRes('CLEAN_SLATE_STORE_CORRUPTED', 'Candidate snapshot store state is corrupted or missing required registries.')
  }
  if (!bundle || typeof bundle !== 'object') {
    return failRes('CLEAN_SLATE_STATE_LOST', 'Clean-slate S0 bundle is missing.')
  }
  if (taskId && bundle.taskId !== String(taskId)) {
    return failRes('CLEAN_SLATE_STATE_INCOMPLETE', 'S0 bundle taskId does not match active task.')
  }
  if (attemptId && bundle.attemptId !== String(attemptId)) {
    return failRes('CLEAN_SLATE_STATE_INCOMPLETE', 'S0 bundle attemptId does not match active attempt.')
  }
  const isLowerSha64 = v => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v)
  const isAnySha64 = v => typeof v === 'string' && /^[a-f0-9]{64}$/i.test(v)
  if (!isLowerSha64(bundle.s0TraceSha256)) {
    return failRes('CLEAN_SLATE_S1_EXECUTION_MISSING', 'S0 bundle lacks a canonical lowercase 64-hex s0TraceSha256.')
  }
  const s0Trace = bundle.s0TraceSha256
  if (bundle.snapshot?.ok !== true
      || bundle.snapshot?.provenanceValid !== true
      || typeof bundle.snapshot?.integrityDigest !== 'string'
      || bundle.snapshot.integrityDigest.trim().length === 0) {
    return failRes('CLEAN_SLATE_S0_SNAPSHOT_MISSING', 'S0 bundle lacks a provenance-valid snapshot with non-empty integrityDigest.')
  }
  const rep = bundle.report
  if (!rep || typeof rep !== 'object' || typeof rep.text !== 'string' || rep.text.trim().length === 0) {
    return failRes('CLEAN_SLATE_S0_METADATA_INCOMPLETE', 'S0 bundle lacks a valid report with non-empty text.')
  }
  if (taskId && rep.taskId !== String(taskId)) {
    return failRes('CLEAN_SLATE_S0_METADATA_INCOMPLETE', 'S0 report taskId mismatches active task.')
  }
  if (attemptId && rep.attemptId !== String(attemptId)) {
    return failRes('CLEAN_SLATE_S0_METADATA_INCOMPLETE', 'S0 report attemptId mismatches active attempt.')
  }
  const repTraceRaw = rep.evidence?.[0]?.sha256
  if (!isAnySha64(repTraceRaw) || repTraceRaw.toLowerCase() !== s0Trace) {
    return failRes('CLEAN_SLATE_S1_EXECUTION_MISSING', 'S0 report evidence trace SHA does not match s0TraceSha256.')
  }
  let parsedRep = null
  try {
    parsedRep = JSON.parse(rep.text)
  } catch {
    return failRes('CLEAN_SLATE_S0_METADATA_INCOMPLETE', 'S0 report.text is not valid JSON.')
  }
  const repSchemaRes = dispositionSchema.safeParse(parsedRep)
  if (!repSchemaRes.success) {
    return failRes('CLEAN_SLATE_S0_METADATA_INCOMPLETE', 'S0 report.text fails canonical dispositionSchema validation.')
  }
  if (!isLowerSha64(bundle.s0ReportHash) || digest(rep) !== bundle.s0ReportHash) {
    return failRes('CLEAN_SLATE_S0_METADATA_INCOMPLETE', 'Persisted S0 report hash is missing or mismatches report (tampered or unlinked report).')
  }
  const lf = bundle.localFacts
  if (!lf || typeof lf !== 'object' || !Array.isArray(lf.tools)) {
    return failRes('CLEAN_SLATE_S0_METADATA_INCOMPLETE', 'S0 bundle lacks valid localFacts with tools array.')
  }
  const lfTraceRaw = lf.trace?.sha256
  if (!isAnySha64(lfTraceRaw) || lfTraceRaw.toLowerCase() !== s0Trace) {
    return failRes('CLEAN_SLATE_S1_EXECUTION_MISSING', 'S0 localFacts.trace.sha256 contradicts s0TraceSha256.')
  }
  if (!isLowerSha64(bundle.s0LocalFactsHash) || digest(lf) !== bundle.s0LocalFactsHash) {
    return failRes('CLEAN_SLATE_S0_METADATA_INCOMPLETE', 'Persisted S0 localFacts hash is missing or mismatches localFacts.')
  }
  const insp = bundle.inspected
  const sub = insp?.submission
  const subSchemaRes = dispositionSchema.safeParse(sub)
  if (!insp || typeof insp !== 'object' || !subSchemaRes.success) {
    return failRes('CLEAN_SLATE_S0_METADATA_INCOMPLETE', 'S0 bundle lacks schema-valid inspected.submission.')
  }
  if (digest(repSchemaRes.data) !== digest(subSchemaRes.data)) {
    return failRes('CLEAN_SLATE_S0_METADATA_INCOMPLETE', 'S0 inspected.submission contradicts canonical S0 report.text.')
  }
  if (!isLowerSha64(bundle.s0InspectedHash) || digest(insp) !== bundle.s0InspectedHash) {
    return failRes('CLEAN_SLATE_S0_METADATA_INCOMPLETE', 'Persisted S0 inspected hash is missing or mismatches inspected (foreign or unlinked inspection).')
  }
  if (bundle.s0HadPartition === true && (!bundle.partition || typeof bundle.partition !== 'object' || Object.keys(bundle.partition).length === 0)) {
    return failRes('CLEAN_SLATE_S0_METADATA_INCOMPLETE', 'Persisted S0 partition evidence is missing or empty.')
  }
  if (!isLowerSha64(bundle.s0BundleSeal) || computeS0BundleSeal(bundle) !== bundle.s0BundleSeal) {
    return failRes('CLEAN_SLATE_S0_METADATA_INCOMPLETE', 'Persisted S0 bundle cryptographic seal mismatch (tampered partition, audit snapshot, or policy).')
  }
  if (requireSegmentTrace) {
    if (!isAnySha64(expectedSegmentTraceSha) || expectedSegmentTraceSha.toLowerCase() !== s0Trace) {
      return failRes('CLEAN_SLATE_S1_EXECUTION_MISSING', 'Preceding execution segment trace SHA is missing or contradicts s0TraceSha256.')
    }
  }
  if (s1TraceSha !== null) {
    if (!isAnySha64(s1TraceSha) || s1TraceSha.toLowerCase() === s0Trace) {
      return failRes('CLEAN_SLATE_S1_EXECUTION_MISSING', 'S1 trace SHA is invalid or identical to s0TraceSha256.')
    }
  }
  return { ok: true, s0Trace }
}

/**
 * Astra Stage-0 Pass-7 (P6-NEW-P0-02 + P6-NEW-P0-03): immutable frozen pairwise tournament validator.
 * Prohibits regenerating missing tournament IDs, duplicate slot permutations (`['S1','S1']`),
 * missing/replaced frozen S1 snapshots or audit snapshots, and tampered partition/policy fields.
 */
export function validateFrozenTournamentBundle(
  bundle,
  { hostProvidesAuditSnap = false, storeCorrupted = false } = {},
) {
  const failRes = (code, reason) => ({ ok: false, code, reason })
  if (storeCorrupted === true) {
    return failRes('CLEAN_SLATE_STORE_CORRUPTED', 'Candidate snapshot store is corrupted or missing required registries.')
  }
  if (!bundle || typeof bundle !== 'object') {
    return failRes('CLEAN_SLATE_TOURNAMENT_CORRUPTED', 'Frozen tournament bundle is missing.')
  }
  const isLowerSha64 = v => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v)
  if (typeof bundle.frozenTournamentId !== 'string' || bundle.frozenTournamentId.trim().length === 0) {
    return failRes('CLEAN_SLATE_TOURNAMENT_CORRUPTED', 'Frozen pairwise tournament is missing persisted frozenTournamentId; refusing regeneration.')
  }
  if (!isValidSlotPermutation(bundle.frozenTournamentSlotOrder)) {
    return failRes('CLEAN_SLATE_TOURNAMENT_CORRUPTED', 'Frozen pairwise tournament slotOrder must be an exact permutation of ["S0","S1"].')
  }
  if (bundle.frozenS1Snapshot?.ok !== true
      || bundle.frozenS1Snapshot?.provenanceValid !== true
      || typeof bundle.frozenS1Snapshot?.integrityDigest !== 'string'
      || bundle.frozenS1Snapshot.integrityDigest.trim().length === 0) {
    return failRes('CLEAN_SLATE_FROZEN_S1_MISSING', 'Frozen pairwise tournament is missing persisted frozenS1Snapshot; refusing S1 recapture.')
  }
  if ((bundle.s1HadAuditSnapshot === true || hostProvidesAuditSnap) && !bundle.frozenS1WorkspaceAuditSnapshot) {
    return failRes('CLEAN_SLATE_FROZEN_S1_AUDIT_MISSING', 'Frozen pairwise tournament is missing persisted frozenS1WorkspaceAuditSnapshot; refusing replacement of S1 reviewed baseline.')
  }
  if (bundle.s1HadPartition === true && (!bundle.frozenS1Partition || typeof bundle.frozenS1Partition !== 'object' || Object.keys(bundle.frozenS1Partition).length === 0)) {
    return failRes('CLEAN_SLATE_TOURNAMENT_CORRUPTED', 'Frozen pairwise tournament is missing persisted frozenS1Partition evidence.')
  }
  if (!isLowerSha64(bundle.frozenTournamentSeal) || computeFrozenTournamentSeal(bundle) !== bundle.frozenTournamentSeal) {
    return failRes('CLEAN_SLATE_TOURNAMENT_CORRUPTED', 'Frozen pairwise tournament cryptographic seal mismatch (mutated slotOrder, identity, S1 audit snapshot, partition, or policy).')
  }
  return { ok: true }
}
