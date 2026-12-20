// SPDX-License-Identifier: GPL-3.0-only
// O2: Observable Closed-Loop Adaptive Fission Controller.
// Tracks versioned per-requirement regression vectors e~(k), triggers bounded
// fission ONLY on reproducible cross-boundary regressions with positive net
// utility G(h) = E[ΔP|h] - E[ΔC_split+merge|h]/λ > 0, and enforces all
// O1xO2, O2xO3, O2xO4, O2xO5, O2xO6, and O2xO7 invariants.

export class AdaptiveFissionController {
  constructor({
    contractRev = 1,
    accRev = 1,
    maxWorkflowSplits = 2,
    lambdaUsdPerPass = 1.0,
  } = {}) {
    this.contractRev = contractRev
    this.accRev = accRev
    this.maxWorkflowSplits = Math.max(0, Number(maxWorkflowSplits) || 0)
    this.lambdaUsdPerPass = lambdaUsdPerPass > 0 ? lambdaUsdPerPass : 1.0
    this.splitsPerformed = 0
    this.ledger = [] // versioned regression snapshots e~(k)
    this.activeSplits = new Map()
    this.rebaselineBarrierActive = false
  }

  /**
   * O2 x O3: Serialize fission across O3 rebaseline barrier and clear stale
   * regression history recorded under an obsolete contract revision.
   */
  setRebaselineBarrier(active) {
    this.rebaselineBarrierActive = Boolean(active)
  }

  onContractRebaseline(nextContractRev, nextAccRev) {
    const changed = nextContractRev !== this.contractRev || nextAccRev !== this.accRev
    this.contractRev = nextContractRev
    this.accRev = nextAccRev
    this.rebaselineBarrierActive = false
    if (changed) {
      this.ledger = []
    }
    return true
  }

  /**
   * Record one iteration's requirement outcome vector e~(k).
   * `requirementResults`: Record<reqId, 'PASS' | 'FAIL'>
   * `subsystemByReq`: Record<reqId, string>
   */
  recordObservation({
    iteration = this.ledger.length + 1,
    contractRev = this.contractRev,
    accRev = this.accRev,
    requirementResults = {},
    subsystemByReq = {},
  }) {
    if (contractRev !== this.contractRev || accRev !== this.accRev) {
      return { recorded: false, reason: 'STALE_CONTRACT_REVISION' }
    }
    const entry = {
      iteration,
      contractRev,
      accRev,
      requirementResults: { ...requirementResults },
      subsystemByReq: { ...subsystemByReq },
      recordedAt: Date.now(),
    }
    this.ledger.push(entry)
    return { recorded: true, observationCount: this.ledger.length }
  }

  /**
   * Detect reproducible cross-boundary regressions:
   * Fixing a previously failing requirement in subsystem A flips a previously
   * passing requirement in a DIFFERENT subsystem B from PASS -> FAIL.
   */
  detectCrossBoundaryRegression() {
    if (this.ledger.length < 2) {
      return { detected: false, pairs: [], oscillatingSubsystems: [] }
    }
    const pairs = []
    const subsystems = new Set()
    for (let i = 1; i < this.ledger.length; i++) {
      const prev = this.ledger[i - 1]
      const curr = this.ledger[i]
      const fixed = []
      const regressed = []
      const allReqs = new Set([
        ...Object.keys(prev.requirementResults),
        ...Object.keys(curr.requirementResults),
      ])
      for (const reqId of allReqs) {
        const before = prev.requirementResults[reqId]
        const after = curr.requirementResults[reqId]
        const sub = curr.subsystemByReq[reqId] ?? prev.subsystemByReq[reqId] ?? 'default'
        if (before === 'FAIL' && after === 'PASS') fixed.push({ reqId, subsystem: sub })
        if (before === 'PASS' && after === 'FAIL') regressed.push({ reqId, subsystem: sub })
      }
      for (const f of fixed) {
        for (const r of regressed) {
          if (f.subsystem !== r.subsystem) {
            pairs.push({
              iteration: curr.iteration,
              fixedReqId: f.reqId,
              fixedSubsystem: f.subsystem,
              regressedReqId: r.reqId,
              regressedSubsystem: r.subsystem,
            })
            subsystems.add(f.subsystem)
            subsystems.add(r.subsystem)
          }
        }
      }
    }
    return {
      detected: pairs.length > 0,
      pairs,
      oscillatingSubsystems: [...subsystems],
    }
  }

  /**
   * Evaluate net utility gate:
   *   G(h) = E[ΔP | h] - E[ΔC_split+merge | h] / λ > 0
   * gated by cross-boundary regression detection, O2xO4 maxWorkflowSplits,
   * O2xO3 rebaseline serialization barrier, and O2xO7 remaining budget.
   */
  evaluateFissionDecision({
    expectedPassGain = 0,
    expectedSplitMergeCostUsd = 0,
    remainingBudgetUsd = Infinity,
    activeRebaselineInProgress = this.rebaselineBarrierActive,
  } = {}) {
    if (activeRebaselineInProgress) {
      return { shouldSplit: false, reason: 'O3_REBASELINE_BARRIER_ACTIVE', utility: 0 }
    }
    if (this.splitsPerformed >= this.maxWorkflowSplits) {
      return {
        shouldSplit: false,
        reason: `MAX_WORKFLOW_SPLITS_REACHED (${this.splitsPerformed}/${this.maxWorkflowSplits})`,
        utility: 0,
      }
    }
    if (expectedSplitMergeCostUsd > remainingBudgetUsd) {
      return {
        shouldSplit: false,
        reason: `INSUFFICIENT_BUDGET_FOR_SPLIT (${expectedSplitMergeCostUsd} > ${remainingBudgetUsd})`,
        utility: 0,
      }
    }
    const regression = this.detectCrossBoundaryRegression()
    if (!regression.detected) {
      return {
        shouldSplit: false,
        reason: 'NO_CROSS_BOUNDARY_REGRESSION_OBSERVED',
        regression,
        utility: 0,
      }
    }
    const utility = Number((expectedPassGain - expectedSplitMergeCostUsd / this.lambdaUsdPerPass).toFixed(6))
    const shouldSplit = utility > 0
    return {
      shouldSplit,
      utility,
      regression,
      reason: shouldSplit
        ? `Cross-boundary regression across [${regression.oscillatingSubsystems.join(', ')}] with positive net utility G(h)=${utility}.`
        : `Negative or zero net utility G(h)=${utility}; keeping single-leaf execution.`,
    }
  }

  /**
   * Begin a bounded split with atomic O2xO6 pre-split backup, O1xO2 root caller
   * inheritance, O2xO5 disjoint unitScopes, and O2xO7 escalation non-propagation.
   */
  beginSplit({
    splitId,
    candidateStore = null,
    snapshotDriver = null,
    rootCallerBindings = [],
    childSpecs = [],
  } = {}) {
    if (!splitId) return { started: false, reason: 'SPLIT_ID_REQUIRED' }
    if (this.rebaselineBarrierActive) return { started: false, reason: 'O3_REBASELINE_BARRIER_ACTIVE' }
    if (this.splitsPerformed >= this.maxWorkflowSplits) {
      return { started: false, reason: 'MAX_WORKFLOW_SPLITS_REACHED' }
    }

    // O2 x O6: capture pre-split atomic backup BEFORE spawning children
    let backup = null
    if (candidateStore) {
      backup = candidateStore.capturePreSplitBackup(snapshotDriver, splitId)
      if (!backup?.ok) {
        return { started: false, errorCode: 'PROVENANCE_FAILED', reason: 'Pre-split atomic backup failed.', backup }
      }
    }

    const normalizedChildren = childSpecs.map((spec, idx) => ({
      ...spec,
      childId: spec.childId ?? `child_${idx + 1}`,
      // O2 x O5: disjoint scope id for FalsificationLedger isolation
      unitScope: `${splitId}:${spec.childId ?? `child_${idx + 1}`}`,
      // O1 x O2: inherit root repo caller/seam bindings verbatim
      inheritedRootCallerBindings: structuredClone(rootCallerBindings),
      // O2 x O7: escalated models NEVER auto-propagate to fission children
      inheritEscalatedModel: false,
      modelTier: 'base',
      contractRev: this.contractRev,
      accRev: this.accRev,
    }))

    this.splitsPerformed++
    const record = {
      splitId,
      backup,
      children: normalizedChildren,
      status: 'ACTIVE',
      contractRev: this.contractRev,
      accRev: this.accRev,
      startedAt: Date.now(),
    }
    this.activeSplits.set(splitId, record)
    return { started: true, split: structuredClone(record) }
  }

  /**
   * O2 x O6: Atomically roll back to the pre-split S_best snapshot when child
   * integration/merge fails, verifying cryptographic SHA-256 integrity.
   */
  async abortMergeAndRollback({ splitId, candidateStore, snapshotDriver, reason = 'MERGE_FAILED' } = {}) {
    const split = this.activeSplits.get(splitId)
    if (!split) return { rolledBack: false, errorCode: 'UNKNOWN_SPLIT', reason: `Unknown splitId ${splitId}.` }
    if (!candidateStore || !snapshotDriver) {
      return { rolledBack: false, errorCode: 'PROVENANCE_FAILED', reason: 'candidateStore and snapshotDriver required for rollback.' }
    }
    const res = await candidateStore.rollbackMergeFailure(snapshotDriver, splitId)
    split.status = res.ok ? 'ROLLED_BACK' : 'PROVENANCE_FAILED'
    split.rollbackReason = reason
    return { rolledBack: Boolean(res.ok), ...res }
  }
}
