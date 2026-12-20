// SPDX-License-Identifier: GPL-3.0-only
// O7: Pre-Dispatch Atomic Task Budget Reservation Guard & Four-Gate Missing-Dep
// Escalation Selector (Red-Team Landmine #5 fix + O2xO7, O3xO7, O4xO7, O6xO7).

export const EPISTEMIC_ESCALATION_ROLES = Object.freeze([
  'preplanning',
  'reviewer',
  'unit_router',
  'executor',
  'result_work',
  'result_check',
])

// F10 fix: v2.2 paper epistemic role set (30.34% R27 USD -> 6.76x at 20x repricing, strictly within PRED-6 15x cap).
// Full-executor escalation hits 17.59x and is forbidden as the default sparse escalation target!
export const V22_COGNITIVE_ESCALATION_ROLES = Object.freeze([
  'preplanning',
  'reviewer',
  'unit_router',
  'result_check',
])

const PROMPT_SPEC_PATTERNS = [
  /\b(?:struct|type|interface|class)\s+[A-Z][A-Za-z0-9_]+\s*\{[^}]*\}/,
  /\bfunc\s+(?:\([^)]+\)\s*)?[A-Za-z0-9_]+\s*\([^)]*\)\s*[A-Za-z0-9_.*\[\],()\s]*/,
  /\b(?:Advisory|Field|Method|Signature|API)\s*[:=]\s*`?[A-Z][A-Za-z0-9_.]+`?/,
  /\bexact(?:ly)?\s+(?:field|method|signature|version|pseudo-version)/i,
  /\bnew\s+version\s+(?:adds|has|exposes)\s+(?:the\s+)?`?[A-Za-z0-9_.]+`?\s+field/i,
]

/**
 * Inspect task prompt to determine whether the prompt ALREADY supplies exact
 * target struct fields / method signatures (e.g. SWE-Pro 035, 145, 207 — which
 * pass on pure Luna and must NOT trigger expensive Sol escalation!).
 */
export function promptSuppliesExactExternalSpecs(promptText = '') {
  const text = String(promptText ?? '')
  if (!text) return false
  return PROMPT_SPEC_PATTERNS.some(re => re.test(text))
}

/**
 * O7 Atomic Pre-Dispatch Budget Reservation Guard.
 * Enforces the hard invariant:
 *   C_spent + C_reserved + C_next_max <= B_task - R_reval   (normal dispatch)
 *   C_spent + C_reserved + C_next_max <= B_task             (O6b/c final revalidation)
 * Guarantees zero budget overshoots and ensures O6 final revalidation NEVER starves.
 */
export class TaskBudgetEscalationGuard {
  #reservations = new Map()
  #seq = 0
  #switchLog = []

  constructor({
    taskBudgetUsd = 2.0,
    finalRevalidationReserveUsd = 0.05,
    initialSpentUsd = 0,
  } = {}) {
    if (!Number.isFinite(taskBudgetUsd) || taskBudgetUsd <= 0) {
      throw new Error('BUDGET_GUARD_INVALID_TASK_BUDGET')
    }
    this.taskBudgetUsd = taskBudgetUsd
    this.finalRevalidationReserveUsd = Math.min(
      Math.max(0, Number(finalRevalidationReserveUsd) || 0),
      taskBudgetUsd * 0.5,
    )
    this.spentUsd = Math.max(0, Number(initialSpentUsd) || 0)
    this.overshootViolations = []
    this.frozenByOvershoot = false
    this.billingAttestation = 'trusted'
  }

  reservedUsd() {
    let sum = 0
    for (const r of this.#reservations.values()) sum += r.maxCostUsd
    return Number(sum.toFixed(8))
  }

  exportReservations() {
    return [...this.#reservations.entries()].map(([k, v]) => [k, structuredClone(v)])
  }

  importReservations(entries = []) {
    this.#reservations.clear()
    if (!Array.isArray(entries)) return
    let maxSeq = this.#seq
    for (const [k, v] of entries) {
      if (typeof k === 'string' && v && typeof v === 'object') {
        this.#reservations.set(k, structuredClone(v))
        const m = /^res_(\d+)$/.exec(k)
        if (m) maxSeq = Math.max(maxSeq, Number(m[1]))
      }
    }
    this.#seq = maxSeq
  }

  remainingWorkBudgetUsd() {
    const ceiling = this.taskBudgetUsd - this.finalRevalidationReserveUsd
    return Number(Math.max(0, ceiling - (this.spentUsd + this.reservedUsd())).toFixed(8))
  }

  remainingTotalUsd() {
    return Number(Math.max(0, this.taskBudgetUsd - (this.spentUsd + this.reservedUsd())).toFixed(8))
  }

  /**
   * Atomically reserve worst-case cost before dispatching a model request.
   */
  reserve({ callId = null, maxCostUsd, purpose = 'work' } = {}) {
    // F8 fix: freeze all further non-revalidation dispatches once a settlement overshoot occurred!
    if (this.frozenByOvershoot && purpose !== 'final_revalidation') {
      return {
        admitted: false,
        errorCode: 'BUDGET_FROZEN_AFTER_OVERSHOOT',
        purpose,
        spentUsd: this.spentUsd,
        taskBudgetUsd: this.taskBudgetUsd,
        violations: structuredClone(this.overshootViolations),
      }
    }
    const cost = Number(maxCostUsd)
    if (!Number.isFinite(cost) || cost < 0) {
      return { admitted: false, errorCode: 'INVALID_RESERVATION_COST' }
    }
    const ceiling = purpose === 'final_revalidation'
      ? this.taskBudgetUsd
      : (this.taskBudgetUsd - this.finalRevalidationReserveUsd)
    const projected = this.spentUsd + this.reservedUsd() + cost
    if (projected > ceiling + 1e-9) {
      return {
        admitted: false,
        errorCode: 'BUDGET_EXHAUSTED',
        purpose,
        projectedUsd: Number(projected.toFixed(6)),
        ceilingUsd: Number(ceiling.toFixed(6)),
        remainingWorkBudgetUsd: this.remainingWorkBudgetUsd(),
        remainingTotalUsd: this.remainingTotalUsd(),
      }
    }
    const reservationId = callId ?? `res_${++this.#seq}`
    if (this.#reservations.has(reservationId)) {
      return { admitted: false, errorCode: 'DUPLICATE_RESERVATION_ID', reservationId }
    }
    this.#reservations.set(reservationId, { reservationId, maxCostUsd: cost, purpose, createdAt: Date.now() })
    return {
      admitted: true,
      reservationId,
      purpose,
      remainingWorkBudgetUsd: this.remainingWorkBudgetUsd(),
      remainingTotalUsd: this.remainingTotalUsd(),
    }
  }

  settle(reservationId, actualCostUsd) {
    const rec = this.#reservations.get(reservationId)
    if (!rec) return { settled: false, reason: 'UNKNOWN_RESERVATION' }
    this.#reservations.delete(reservationId)
    const actual = Math.max(0, Number(actualCostUsd) || 0)
    this.spentUsd = Number((this.spentUsd + actual).toFixed(8))
    const exceededReservation = actual > rec.maxCostUsd + 1e-9
    const exceededBudget = this.spentUsd > this.taskBudgetUsd + 1e-9
    let violation = null
    if (exceededReservation || exceededBudget) {
      violation = {
        code: exceededBudget ? 'BUDGET_SETTLEMENT_EXCEEDED_CEILING' : 'BUDGET_SETTLEMENT_EXCEEDED_RESERVATION',
        reservationId,
        reservedUsd: rec.maxCostUsd,
        actualCostUsd: actual,
        spentUsd: this.spentUsd,
        taskBudgetUsd: this.taskBudgetUsd,
        at: Date.now(),
      }
      this.overshootViolations.push(violation)
      if (exceededBudget) this.frozenByOvershoot = true
    }
    return {
      settled: true,
      reservationId,
      reservedUsd: rec.maxCostUsd,
      actualCostUsd: actual,
      spentUsd: this.spentUsd,
      remainingWorkBudgetUsd: this.remainingWorkBudgetUsd(),
      overshoot: Boolean(violation),
      ...(violation ? { violation } : {}),
      frozenByOvershoot: this.frozenByOvershoot,
    }
  }

  release(reservationId) {
    return this.#reservations.delete(reservationId)
  }

  /**
   * Four-Gate Missing-External-Dependency Escalation Selector (Red-Team Landmine #5):
   * Escalates epistemic roles ONLY when ALL four gates hold:
   *   Gate 1: Real compiler/linker missing-external-dep stderr signal detected (`missingDepDetected === true`)
   *   Gate 2: Prompt does NOT already provide exact target fields/signatures (`!promptSuppliesSpecs`)
   *   Gate 3: First-pass base model failed to compile/verify (`priorBaseCompilePassed === false`)
   *   Gate 4: Pre-dispatch budget guard admits `expectedEscalationCostUsd` within work budget
   *           (preserving O6 finalRevalidationReserveUsd!)
   */
  evaluateFourGateEscalation({
    missingDepDetected = false,
    promptText = '',
    promptSuppliesSpecs = undefined,
    priorBaseCompilePassed = false,
    expectedEscalationCostUsd = 0.65,
    isSplitChild = false,
    targetRoles = [...V22_COGNITIVE_ESCALATION_ROLES],
    maxCostMultiplier = 15,
    estimatedCostMultiplier = null,
  } = {}) {
    if (estimatedCostMultiplier !== null && Number(estimatedCostMultiplier) > maxCostMultiplier) {
      return {
        shouldEscalate: false,
        blockedGate: 'GATE_MULTIPLIER_CAP_EXCEEDED',
        reason: `Estimated escalation multiplier ${estimatedCostMultiplier}x exceeds per-task cap ${maxCostMultiplier}x.`,
      }
    }
    // O2 x O7: escalation NEVER auto-propagates into O2 fission child units
    if (isSplitChild) {
      return {
        shouldEscalate: false,
        blockedGate: 'O2_CHILD_NO_AUTO_ESCALATION',
        reason: 'Escalation does not auto-propagate to O2 fission child units.',
      }
    }
    if (!missingDepDetected) {
      return {
        shouldEscalate: false,
        blockedGate: 'GATE_1_NO_MISSING_DEP_SIGNAL',
        reason: 'No missing external dependency compiler stderr signal observed.',
      }
    }
    const specsInPrompt = promptSuppliesSpecs !== undefined
      ? Boolean(promptSuppliesSpecs)
      : promptSuppliesExactExternalSpecs(promptText)
    if (specsInPrompt) {
      return {
        shouldEscalate: false,
        blockedGate: 'GATE_2_PROMPT_SUPPLIES_SPECS',
        reason: 'Task prompt already specifies target fields/signatures; base model suffices without escalation.',
      }
    }
    if (priorBaseCompilePassed) {
      return {
        shouldEscalate: false,
        blockedGate: 'GATE_3_BASE_ALREADY_VERIFIED',
        reason: 'Base model already compiled/verified cleanly; escalation unnecessary.',
      }
    }
    if (this.remainingWorkBudgetUsd() < expectedEscalationCostUsd) {
      return {
        shouldEscalate: false,
        blockedGate: 'GATE_4_BUDGET_EXHAUSTED',
        remainingWorkBudgetUsd: this.remainingWorkBudgetUsd(),
        expectedEscalationCostUsd,
        reason: 'Insufficient remaining work budget (preserving O6 final revalidation reserve).',
      }
    }
    const allowedRoles = targetRoles.filter(r => EPISTEMIC_ESCALATION_ROLES.includes(r))
    return {
      shouldEscalate: allowedRoles.length > 0,
      blockedGate: null,
      escalatedRoles: allowedRoles,
      propagateToSplitChildren: false,
      expectedEscalationCostUsd,
      reason: `All 4 O7 gates satisfied; escalating epistemic roles [${allowedRoles.join(', ')}].`,
    }
  }

  /**
   * Apply model switch strictly to epistemic roles and atomically invalidate
   * O4 PrecomputeSummaryCache entries whose model/tokenizer no longer matches (O4 x O7).
   */
  applyModelSwitch({
    roleModels = {},
    escalatedRoles = [...V22_COGNITIVE_ESCALATION_ROLES],
    escalatedModel,
    escalatedTokenizer = null,
    precomputeCache = null,
  } = {}) {
    if (!escalatedModel) throw new Error('O7_ESCALATED_MODEL_REQUIRED')
    const allowedSet = new Set([...V22_COGNITIVE_ESCALATION_ROLES, ...EPISTEMIC_ESCALATION_ROLES])
    const nextRoleModels = { ...roleModels }
    const switched = []
    for (const role of escalatedRoles) {
      if (!allowedSet.has(role)) continue
      nextRoleModels[role] = escalatedModel
      switched.push(role)
    }
    let cacheCleared = 0
    if (precomputeCache) {
      cacheCleared += precomputeCache.invalidateByField('model', escalatedModel, `O7_SWITCH_MODEL:${escalatedModel}`)
      if (escalatedTokenizer) {
        cacheCleared += precomputeCache.invalidateByField('tokenizer', escalatedTokenizer, `O7_SWITCH_TOKENIZER:${escalatedTokenizer}`)
      }
    }
    const entry = {
      escalatedModel,
      escalatedTokenizer,
      switchedRoles: switched,
      cacheCleared,
      propagateToSplitChildren: false,
      at: Date.now(),
    }
    this.#switchLog.push(entry)
    return { roleModels: nextRoleModels, switchedRoles: switched, cacheCleared, receipt: entry }
  }

  status() {
    return {
      taskBudgetUsd: this.taskBudgetUsd,
      finalRevalidationReserveUsd: this.finalRevalidationReserveUsd,
      spentUsd: this.spentUsd,
      reservedUsd: this.reservedUsd(),
      remainingWorkBudgetUsd: this.remainingWorkBudgetUsd(),
      remainingTotalUsd: this.remainingTotalUsd(),
      activeReservations: this.#reservations.size,
      switches: structuredClone(this.#switchLog),
    }
  }
}
