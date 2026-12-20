// SPDX-License-Identifier: GPL-3.0-only
// Kernel v2 Domain-Agnostic Assurance Context & Append-Only Evidence Ledger.
// Maintains monotonic fact sets (L_{t+1} = L_t U dE_t) with deterministic logical
// sequence ordering and explicit failure reconciliation. Zero domain assumptions.

import { digest } from 'unitflow-core/graph'
import { located } from 'unitflow-core/validation'

export const KERNEL_PROVENANCE_TIER = Object.freeze({
  AUTHORITATIVE_NATIVE: 'AUTHORITATIVE_NATIVE',
  ANCHORED_INDEPENDENT: 'ANCHORED_INDEPENDENT',
  SYNTHETIC_ISOLATED: 'SYNTHETIC_ISOLATED',
  SELF_ATTESTED: 'SELF_ATTESTED',
  UNVERIFIED: 'UNVERIFIED',
})

export const KERNEL_PROVENANCE_RANK = Object.freeze({
  AUTHORITATIVE_NATIVE: 4,
  ANCHORED_INDEPENDENT: 3,
  SYNTHETIC_ISOLATED: 2,
  SELF_ATTESTED: 1,
  UNVERIFIED: 0,
})

const PROVENANCE_RANK_TO_TIER = Object.freeze({
  4: KERNEL_PROVENANCE_TIER.AUTHORITATIVE_NATIVE,
  3: KERNEL_PROVENANCE_TIER.ANCHORED_INDEPENDENT,
  2: KERNEL_PROVENANCE_TIER.SYNTHETIC_ISOLATED,
  1: KERNEL_PROVENANCE_TIER.SELF_ATTESTED,
  0: KERNEL_PROVENANCE_TIER.UNVERIFIED,
})

const VALID_OUTCOMES = new Set(['PASS', 'FAIL', 'LIMITED', 'UNKNOWN', 'INFO'])

export function normalizeProvenanceTier(tier, explicitRank = null) {
  if (typeof tier === 'string' && Object.hasOwn(KERNEL_PROVENANCE_RANK, tier)) {
    return { tier, rank: KERNEL_PROVENANCE_RANK[tier] }
  }
  if (Number.isInteger(explicitRank) && explicitRank >= 0 && explicitRank <= 4) {
    return { tier: PROVENANCE_RANK_TO_TIER[explicitRank], rank: explicitRank }
  }
  return { tier: KERNEL_PROVENANCE_TIER.UNVERIFIED, rank: 0 }
}

export function createAssuranceContext({
  workflowId = 'default-workflow',
  unitId,
  attemptId = 'default-attempt',
  branchId = 'main',
  authorityHash = null,
  immutableContractHash = null,
  contractRev = 1,
  acceptanceRev = 1,
  snapshotDigest = 'default-snapshot',
  environmentDigest = 'default-env',
  policyDigest = 'default-policy',
} = {}) {
  if (!unitId || typeof unitId !== 'string') {
    throw located('KERNEL_ASSURANCE_CONTEXT_INVALID', { path: '/unitId', reason: 'AssuranceContext requires a non-empty unitId.' })
  }
  if (!Number.isInteger(contractRev) || contractRev < 1) {
    throw located('KERNEL_ASSURANCE_CONTEXT_INVALID', { path: '/contractRev', reason: 'AssuranceContext requires contractRev >= 1.' })
  }
  if (!Number.isInteger(acceptanceRev) || acceptanceRev < 1) {
    throw located('KERNEL_ASSURANCE_CONTEXT_INVALID', { path: '/acceptanceRev', reason: 'AssuranceContext requires acceptanceRev >= 1.' })
  }
  if (!snapshotDigest || typeof snapshotDigest !== 'string') {
    throw located('KERNEL_ASSURANCE_CONTEXT_INVALID', { path: '/snapshotDigest', reason: 'AssuranceContext requires a non-empty snapshotDigest.' })
  }
  const core = {
    workflowId: String(workflowId),
    unitId: String(unitId),
    attemptId: String(attemptId),
    branchId: String(branchId),
    authorityHash: authorityHash ? String(authorityHash) : null,
    immutableContractHash: immutableContractHash ? String(immutableContractHash) : null,
    contractRev,
    acceptanceRev,
    snapshotDigest: String(snapshotDigest),
    environmentDigest: String(environmentDigest),
    policyDigest: String(policyDigest),
  }
  return Object.freeze({
    ...core,
    contextDigest: digest(core),
  })
}

export function matchesAssuranceEpoch(fact, context, { matchPolicy = false, matchBranch = true } = {}) {
  if (!fact || !context) return false
  const fctx = fact.context
  if (!fctx) return false
  if (matchBranch && String(fctx.branchId ?? 'main') !== String(context.branchId ?? 'main')) return false
  if (fctx.contractRev !== context.contractRev) return false
  if (fctx.acceptanceRev !== context.acceptanceRev) return false
  if (fctx.snapshotDigest !== context.snapshotDigest) return false
  if (fctx.environmentDigest !== String(context.environmentDigest ?? 'default-env')) return false
  if (matchPolicy && context.policyDigest && fctx.policyDigest !== String(context.policyDigest)) return false
  return true
}

/**
 * Append-Only Evidence Ledger.
 * - Facts are immutable once appended (no destructive delete or mutation).
 * - Ordering uses deterministic monotonic logical `seq` (never wall-clock timestamps).
 * - A `FAIL` fact remains unresolved until a strictly later `PASS` fact in the same
 *   epoch explicitly cites `fail.factId` in `resolves` with equal-or-higher provenance rank.
 */
export class AppendOnlyEvidenceLedger {
  #facts = []
  #factIds = new Set()
  #seq = 0

  hasFact(factId) {
    return this.#factIds.has(factId)
  }

  findFact(factId) {
    if (!this.#factIds.has(factId)) return null
    return this.#facts.find(f => f.factId === factId) ?? null
  }

  append({
    factId = null,
    kind = 'verification',
    scopeKey = 'default',
    subjectId = '*',
    outcome = 'UNKNOWN',
    provenanceTier = KERNEL_PROVENANCE_TIER.UNVERIFIED,
    provenanceRank = null,
    context,
    refs = [],
    resolves = [],
    detail = null,
    metadata = null,
  } = {}) {
    if (!context || typeof context !== 'object' || !context.snapshotDigest) {
      throw located('KERNEL_EVIDENCE_CONTEXT_REQUIRED', { path: '/context', reason: 'Every ledger fact must bind to an AssuranceContext.' })
    }
    if (!VALID_OUTCOMES.has(outcome)) {
      throw located('KERNEL_EVIDENCE_OUTCOME_INVALID', { path: '/outcome', reason: `Invalid evidence outcome: ${outcome}` })
    }
    const norm = normalizeProvenanceTier(provenanceTier, provenanceRank)
    const nextSeq = this.#seq + 1
    const cleanRefs = Array.isArray(refs) ? refs.map(r => String(r)).filter(Boolean) : []
    const cleanResolves = Array.isArray(resolves) ? [...new Set(resolves.map(r => String(r)).filter(Boolean))] : []
    const boundContext = Object.freeze({
      unitId: String(context.unitId ?? 'root'),
      branchId: String(context.branchId ?? 'main'),
      contractRev: context.contractRev,
      acceptanceRev: context.acceptanceRev,
      snapshotDigest: String(context.snapshotDigest),
      environmentDigest: String(context.environmentDigest ?? 'default-env'),
      policyDigest: String(context.policyDigest ?? 'default-policy'),
    })
    const computedId = factId && typeof factId === 'string'
      ? factId
      : `fact_${nextSeq}_${digest({ kind, scopeKey, subjectId, outcome, tier: norm.tier, boundContext, cleanRefs, cleanResolves, detail }).slice(0, 16)}`
    if (this.#factIds.has(computedId)) {
      throw located('KERNEL_EVIDENCE_DUPLICATE_FACT_ID', { path: '/factId', item: computedId, reason: `Duplicate immutable factId: ${computedId}` })
    }
    this.#seq = nextSeq
    const fact = Object.freeze({
      factId: computedId,
      seq: nextSeq,
      kind: String(kind),
      scopeKey: String(scopeKey),
      subjectId: String(subjectId),
      outcome,
      provenanceTier: norm.tier,
      provenanceRank: norm.rank,
      contextDigest: context.contextDigest ?? digest(boundContext),
      context: boundContext,
      refs: Object.freeze(cleanRefs),
      resolves: Object.freeze(cleanResolves),
      detail: detail === undefined ? null : structuredClone(detail),
      metadata: metadata === undefined ? null : structuredClone(metadata),
    })
    this.#facts.push(fact)
    this.#factIds.add(computedId)
    return fact
  }

  appendMany(inputs = []) {
    const appended = []
    for (const input of inputs ?? []) {
      appended.push(this.append(input))
    }
    return appended
  }

  get size() {
    return this.#facts.length
  }

  get lastSeq() {
    return this.#seq
  }

  allFacts() {
    return [...this.#facts]
  }

  factsForContext(context, options = {}) {
    return this.#facts.filter(fact => matchesAssuranceEpoch(fact, context, options))
  }

  /**
   * Returns all FAIL facts in the active epoch not explicitly resolved by a strictly
   * later PASS fact in the same epoch with equal-or-higher provenance rank.
   */
  unresolvedFailures(context, { subjectId = null, minFailureRank = 0 } = {}) {
    const epochFacts = this.factsForContext(context)
    const failures = epochFacts.filter(f =>
      f.outcome === 'FAIL'
      && f.provenanceRank >= minFailureRank
      && (subjectId === null || f.subjectId === subjectId || f.subjectId === '*'),
    )
    if (!failures.length) return []
    const passes = epochFacts.filter(f => f.outcome === 'PASS' && f.resolves.length > 0)
    return failures.filter(failFact => !passes.some(passFact =>
      passFact.seq > failFact.seq
      && passFact.provenanceRank >= failFact.provenanceRank
      && passFact.resolves.includes(failFact.factId),
    ))
  }

  /**
   * Returns the highest-ranked fresh PASS fact for a subject (breaking ties by highest logical seq).
   */
  bestPassFor(subjectId, context) {
    const candidates = this.factsForContext(context).filter(
      f => f.outcome === 'PASS' && (f.subjectId === subjectId || f.subjectId === '*'),
    )
    if (!candidates.length) return null
    candidates.sort((a, b) => (b.provenanceRank - a.provenanceRank) || (b.seq - a.seq))
    return candidates[0]
  }

  /**
   * Only fresh PASS facts at or above `minRank` (default: ANCHORED_INDEPENDENT = 3)
   * with zero unresolved failures at `minFailureRank` may verify a subject.
   */
  canVerifySubject(subjectId, context, { minRank = KERNEL_PROVENANCE_RANK.ANCHORED_INDEPENDENT, minFailureRank = 1 } = {}) {
    if (this.unresolvedFailures(context, { subjectId, minFailureRank }).length > 0) return false
    const best = this.bestPassFor(subjectId, context)
    return Boolean(best && best.provenanceRank >= minRank)
  }

  evidenceRoot() {
    return digest(this.#facts.map(f => ({
      factId: f.factId,
      seq: f.seq,
      outcome: f.outcome,
      provenanceRank: f.provenanceRank,
      contextDigest: f.contextDigest,
      resolves: f.resolves,
    })))
  }

  snapshot() {
    return {
      seq: this.#seq,
      facts: structuredClone(this.#facts),
    }
  }

  static restore(saved) {
    const ledger = new AppendOnlyEvidenceLedger()
    if (saved && typeof saved === 'object' && Array.isArray(saved.facts)) {
      for (const row of saved.facts) {
        const frozen = Object.freeze({
          ...structuredClone(row),
          context: Object.freeze(structuredClone(row.context)),
          refs: Object.freeze([...(row.refs ?? [])]),
          resolves: Object.freeze([...(row.resolves ?? [])]),
        })
        ledger.#facts.push(frozen)
        ledger.#factIds.add(frozen.factId)
        if (Number.isInteger(frozen.seq) && frozen.seq > ledger.#seq) {
          ledger.#seq = frozen.seq
        }
      }
      if (Number.isInteger(saved.seq) && saved.seq > ledger.#seq) {
        ledger.#seq = saved.seq
      }
    }
    return ledger
  }
}
