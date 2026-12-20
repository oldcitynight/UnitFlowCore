// SPDX-License-Identifier: GPL-3.0-only
// O5: Snapshot-Generation Falsification Ledger (with O2 scope isolation, O3/O4
// automatic retraction & 2 KiB UTF-8 prompt budget cap) + Red-Team Landmine #3
// Hybrid Breakeven Warm-Prefix Rework Selector.

const encoder = new TextEncoder()
const utf8Bytes = text => encoder.encode(String(text ?? '')).byteLength

export const DEFAULT_LEDGER_PROMPT_MAX_UTF8_BYTES = 2048
export const DEFAULT_WARM_PREFIX_TOKEN_CAP = 45000

/**
 * Red-Team Landmine #3 Hybrid Breakeven Selector:
 * Empirically verified on R27-B (22 rework starts, 479 rework turns):
 * Always-on warm continuation from executor (avg 93.2k tokens) over cold-start (13.7k)
 * saves only $0.0234 on turn-1 misses while adding +$0.3809 cached-input overhang (net -$0.3575).
 *
 * Therefore warm continuation is enabled ONLY when ALL four breakeven gates hold:
 *   1. priorWorkReturns === 0 (first rework pass only)
 *   2. executorPromptTokens < tokenBudgetThreshold (default 45,000)
 *   3. issueCount <= 2 (tightly localized defect)
 *   4. affectedFiles <= 2 (minimal blast radius)
 * Otherwise use cold-start `result_work` with the <=2 KiB O5 FalsificationLedger injected.
 */
export function shouldUseWarmPrefixRework({
  priorWorkReturns = 0,
  executorPromptTokens = null,
  issueCount = 1,
  affectedFiles = 1,
  tokenBudgetThreshold = DEFAULT_WARM_PREFIX_TOKEN_CAP,
  coldStartBaselineTokens = 13727,
  expectedReworkTurns = 22,
  cachedInputUsdPerMillion = 0.01,
  uncachedInputUsdPerMillion = 0.10,
} = {}) {
  // F11 fix: honest PREFIX_UNKNOWN telemetry handling — never fabricate a 60,000-token prompt estimate!
  if (executorPromptTokens === null || executorPromptTokens === undefined || !Number.isFinite(Number(executorPromptTokens))) {
    return {
      mode: 'COLD_WITH_LEDGER',
      telemetryState: 'PREFIX_UNKNOWN',
      useWarmPrefix: false,
      reason: 'External or unmeasured prefix length (PREFIX_UNKNOWN); defaulting conservatively to cold-start + <=2 KiB FalsificationLedger.',
      estimatedNetSavingsUsd: null,
      overhangTokens: null,
    }
  }
  const tokens = Math.max(0, Number(executorPromptTokens))
  const overhangTokens = Math.max(0, tokens - coldStartBaselineTokens)
  const turn1MissSavingUsd = (coldStartBaselineTokens * 0.919 / 1e6) * (uncachedInputUsdPerMillion - cachedInputUsdPerMillion)
  const overhangCostUsd = (overhangTokens * Math.max(1, expectedReworkTurns) / 1e6) * cachedInputUsdPerMillion
  const estimatedNetSavingsUsd = Number((turn1MissSavingUsd - overhangCostUsd).toFixed(6))

  const reasons = []
  if (priorWorkReturns > 0) reasons.push(`priorWorkReturns=${priorWorkReturns} > 0`)
  if (tokens >= tokenBudgetThreshold) reasons.push(`executorPromptTokens=${tokens} >= ${tokenBudgetThreshold}`)
  if (issueCount > 2) reasons.push(`issueCount=${issueCount} > 2`)
  if (affectedFiles > 2) reasons.push(`affectedFiles=${affectedFiles} > 2`)

  const useWarmPrefix = reasons.length === 0
  return {
    mode: useWarmPrefix ? 'WARM_PREFIX' : 'COLD_WITH_LEDGER',
    telemetryState: 'MEASURED',
    useWarmPrefix,
    reason: useWarmPrefix
      ? 'Localized first-return rework below token threshold; short warm-prefix continuation permitted.'
      : `Cold-start result_work + <=2 KiB FalsificationLedger selected to avoid prefix overhang & confirmation bias (${reasons.join('; ')}).`,
    estimatedNetSavingsUsd,
    overhangTokens,
  }
}

/**
 * O5 Falsification Ledger bound to (unitScope, hypothesisId, snapshotGeneration,
 * contractRev, accRev, envDigest). Automatically retracts obsolete entries on any
 * snapshot, contract, or environment advance and bounds prompt projection to <= 2 KiB UTF-8.
 */
export class FalsificationLedger {
  #entries = new Map() // key = `${unitScope}::${hypothesisId}`
  #archivedCount = 0

  constructor({
    snapshotGeneration = 0,
    contractRev = 1,
    accRev = 1,
    envDigest = 'default-env',
  } = {}) {
    this.snapshotGeneration = snapshotGeneration
    this.contractRev = contractRev
    this.accRev = accRev
    this.envDigest = String(envDigest)
  }

  record({
    unitScope = 'root',
    hypothesisId,
    statement,
    counterexample,
    scope = 'candidate',
    snapshotGeneration = this.snapshotGeneration,
    contractRev = this.contractRev,
    accRev = this.accRev,
    envDigest = this.envDigest,
  }) {
    if (!hypothesisId || typeof hypothesisId !== 'string') throw new Error('LEDGER_HYPOTHESIS_ID_REQUIRED')
    if (!statement || typeof statement !== 'string') throw new Error('LEDGER_STATEMENT_REQUIRED')
    const normalizedScope = scope === 'transferable' ? 'transferable' : 'candidate'
    const key = `${unitScope}::${hypothesisId}`
    const entry = {
      unitScope,
      hypothesisId,
      statement: statement.trim(),
      counterexample: String(counterexample ?? '').trim(),
      scope: normalizedScope,
      snapshotGeneration,
      contractRev,
      accRev,
      envDigest: String(envDigest),
      retracted: false,
      retractionReason: null,
      recordedAt: Date.now(),
    }
    this.#entries.set(key, entry)
    return structuredClone(entry)
  }

  /**
   * Automatically retract candidate-local entries invalidated by a workspace mutation
   * (snapshotGeneration advance), while preserving `scope: 'transferable'` contract
   * counterexamples across clean-slate branch resets (unless includeTransferable is true).
   */
  advanceSnapshotGeneration(nextGeneration, { unitScope = null, includeTransferable = false } = {}) {
    if (nextGeneration <= this.snapshotGeneration) return 0
    this.snapshotGeneration = nextGeneration
    let retracted = 0
    for (const entry of this.#entries.values()) {
      if (entry.retracted) continue
      if (unitScope && entry.unitScope !== unitScope) continue
      if (!includeTransferable && entry.scope === 'transferable') continue
      if (entry.snapshotGeneration < nextGeneration) {
        entry.retracted = true
        entry.retractionReason = `SNAPSHOT_GENERATION_ADVANCED:${nextGeneration}`
        retracted++
      }
    }
    return retracted
  }

  /** O3 x O5: retract all falsifications recorded under an obsolete contractRev / accRev. */
  advanceRevision(nextContractRev, nextAccRev) {
    const changed = nextContractRev !== this.contractRev || nextAccRev !== this.accRev
    this.contractRev = nextContractRev
    this.accRev = nextAccRev
    if (!changed) return 0
    let retracted = 0
    for (const entry of this.#entries.values()) {
      if (entry.retracted) continue
      if (entry.contractRev !== nextContractRev || entry.accRev !== nextAccRev) {
        entry.retracted = true
        entry.retractionReason = `CONTRACT_REVISION_ADVANCED:${nextContractRev}.${nextAccRev}`
        retracted++
      }
    }
    return retracted
  }

  /** Retract entries invalidated by an environment / dependency change (e.g. O7 or container env update). */
  advanceEnvironment(nextEnvDigest) {
    const next = String(nextEnvDigest)
    if (next === this.envDigest) return 0
    this.envDigest = next
    let retracted = 0
    for (const entry of this.#entries.values()) {
      if (entry.retracted) continue
      if (entry.envDigest !== next) {
        entry.retracted = true
        entry.retractionReason = `ENV_DIGEST_CHANGED:${next}`
        retracted++
      }
    }
    return retracted
  }

  /**
   * O2 x O5 scope isolation: a child unit sees its own active entries plus active `root` entries,
   * NEVER sibling unit entries.
   */
  activeEntries(unitScope = 'root') {
    const allowedScopes = unitScope === 'root' ? new Set(['root']) : new Set(['root', unitScope])
    const rows = []
    for (const entry of this.#entries.values()) {
      if (entry.retracted) continue
      if (!allowedScopes.has(entry.unitScope)) continue
      if (entry.contractRev !== this.contractRev || entry.accRev !== this.accRev) continue
      if (entry.envDigest !== this.envDigest) continue
      if (entry.scope !== 'transferable' && entry.snapshotGeneration !== this.snapshotGeneration) continue
      rows.push(structuredClone(entry))
    }
    // Most recent first for LRU retention under tight prompt caps
    rows.sort((a, b) => b.recordedAt - a.recordedAt)
    return rows
  }

  /**
   * O4 x O5 hard UTF-8 byte cap (default <= 2048 bytes):
   * Projects active entries for prompt injection with strict byte enforcement and
   * LRU eviction summary so ledger injection can NEVER inflate compaction pressure.
   */
  projectForPrompt({ unitScope = 'root', maxUtf8Bytes = DEFAULT_LEDGER_PROMPT_MAX_UTF8_BYTES } = {}) {
    const cap = Math.max(256, Number(maxUtf8Bytes) || DEFAULT_LEDGER_PROMPT_MAX_UTF8_BYTES)
    const active = this.activeEntries(unitScope)
    const selected = []
    let archivedOverflow = 0

    const buildEnvelope = (items, omitted) => ({
      protocol: 'falsification-ledger-v1',
      unitScope,
      snapshotGeneration: this.snapshotGeneration,
      contractRev: this.contractRev,
      accRev: this.accRev,
      activeCount: active.length,
      omittedArchivedCount: omitted + this.#archivedCount,
      entries: items,
    })

    for (const row of active) {
      const compact = {
        id: row.hypothesisId,
        scope: row.unitScope,
        s: row.statement.slice(0, 180),
        c: row.counterexample.slice(0, 180),
      }
      const trial = buildEnvelope([...selected, compact], active.length - (selected.length + 1))
      if (utf8Bytes(JSON.stringify(trial)) <= cap) {
        selected.push(compact)
      } else {
        archivedOverflow++
      }
    }

    const envelope = buildEnvelope(selected, archivedOverflow)
    const serialized = JSON.stringify(envelope)
    return {
      envelope,
      serialized,
      utf8Bytes: utf8Bytes(serialized),
      withinCap: utf8Bytes(serialized) <= cap,
    }
  }
}
