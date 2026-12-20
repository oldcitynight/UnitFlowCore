// SPDX-License-Identifier: GPL-3.0-only
// O3: Three-Layer Non-Weakening Contract Rebaseline Validator, Transitive
// Invalidation Hub (O1/O2/O4/O5/O6), and Deterministic Fast Single-Leaf Entry Gate.

import { createHash } from 'node:crypto'
import { digest } from 'unitflow-core/graph'

export const PREDICATE_STRENGTH_RANK = Object.freeze({
  STRICT: 3,
  EXACT: 3,
  BOUNDED: 2,
  RELAXED: 1,
  APPROX: 1,
})

function strengthRank(value) {
  const key = String(value ?? 'STRICT').toUpperCase()
  return Object.hasOwn(PREDICATE_STRENGTH_RANK, key) ? PREDICATE_STRENGTH_RANK[key] : 0
}

function requirementTextOf(req) {
  if (!req || typeof req !== 'object') return ''
  return String(req.text ?? req.statement ?? req.description ?? '').trim()
}

export function requirementTextSha256(req) {
  const txt = requirementTextOf(req)
  if (!txt) return null
  return createHash('sha256').update(txt).digest('hex')
}

function freezeImmutableRequirement(req) {
  if (!req || typeof req !== 'object') return req
  const copy = structuredClone(req)
  // Always compute canonical Layer-1 hashes from actual text whenever text is present
  // (prevents stale or spoofed textSha256 / statementHash).
  const computedTextSha = requirementTextSha256(copy)
  const resolvedTextSha = computedTextSha ?? copy.textSha256 ?? null
  if (resolvedTextSha) copy.textSha256 = resolvedTextSha
  const text = requirementTextOf(copy)
  if (text) copy.statementHash = digest(text)
  if (copy.scope !== undefined && !copy.scopeHash) copy.scopeHash = digest(copy.scope)
  if (!copy.minimumPredicateHash && copy.predicateStrength) {
    copy.minimumPredicateHash = digest(String(copy.predicateStrength).toUpperCase())
  }
  return copy
}

/**
 * Create a canonical 3-layer contract state:
 *   Layer 1: immutableRequirements (user intent — 100% reqId + textSha256/statementHash coverage mandatory)
 *   Layer 2: revisableHypotheses (engineering assumptions — revisable with evidence)
 *   Layer 3: acceptanceMapping (reqId -> verification check & predicate strength)
 */
export function createThreeLayerContract({
  contractRev = 1,
  accRev = 1,
  immutableRequirements = [],
  revisableHypotheses = [],
  acceptanceMapping = [],
} = {}) {
  return structuredClone({
    contractRev,
    accRev,
    immutableRequirements: (immutableRequirements ?? []).map(freezeImmutableRequirement),
    revisableHypotheses,
    acceptanceMapping,
  })
}

/**
 * O3 Deterministic Non-Weakening Rebaseline Gate (Model-Independent — O3 x O7!).
 * Applies identical mathematical invariants regardless of whether Luna, Sol, Astra,
 * or any escalated model proposed the revision:
 *   1. 100% of prior `immutableRequirements` reqIds MUST be preserved (zero silent drops).
 *   2. Every `reqId` MUST remain mapped in `acceptanceMapping`.
 *   3. Any mandatory requirement flipped to optional is REJECTED.
 *   4. Any Layer-1 text/statement/scope mutation or stripping is REJECTED unless
 *      `userAuthorizedRevision: true`.
 *   5. Any predicate narrowing (e.g. STRICT -> RELAXED) or unknown predicateStrength
 *      is REJECTED unless accompanied by explicit `disposition: 'NARROWED_WITH_JUSTIFICATION'`,
 *      non-empty `justification`, and `requiresExplicitLimitation: true`.
 *   6. Explicit conflicting clauses (124-class) require an explicit `conflictRule` citing
 *      deterministic boundary precedence rather than silent omission.
 *   7. Revisions must advance monotonically.
 */
export function validateNonWeakeningRebaseline(prev, next, { modelId = 'unknown', userAuthorizedRevision = false } = {}) {
  const violations = []
  if (!prev || !next) {
    return { valid: false, modelId, violations: [{ code: 'REBASELINE_MISSING_CONTRACT', reason: 'Both prev and next contracts are required.' }] }
  }

  const prevRev = prev.contractRev ?? 1
  const prevAcc = prev.accRev ?? 1
  const nextRev = next.contractRev ?? prevRev
  const nextAcc = next.accRev ?? prevAcc

  if (nextRev < prevRev || nextAcc < prevAcc || (nextRev === prevRev && nextAcc === prevAcc)) {
    violations.push({
      code: 'REBASELINE_REVISION_NOT_MONOTONIC',
      reason: `Revision must strictly advance (prev=${prevRev}.${prevAcc}, next=${nextRev}.${nextAcc}).`,
    })
  }

  const nextReqById = new Map((next.immutableRequirements ?? []).map(r => [r.reqId, r]))
  const prevAccById = new Map((prev.acceptanceMapping ?? []).map(a => [a.reqId, a]))
  const nextAccById = new Map((next.acceptanceMapping ?? []).map(a => [a.reqId, a]))

  const narrowedReqIds = []

  for (const prevReq of prev.immutableRequirements ?? []) {
    const kept = nextReqById.get(prevReq.reqId)
    if (!kept) {
      violations.push({
        code: 'REBASELINE_REQUIREMENT_DROPPED',
        reqId: prevReq.reqId,
        reason: `Immutable requirement "${prevReq.reqId}" was silently dropped during rebaseline.`,
      })
      continue
    }
    if (prevReq.mandatory !== false && kept.mandatory === false) {
      violations.push({
        code: 'REBASELINE_MANDATORY_DOWNGRADED',
        reqId: prevReq.reqId,
        reason: `Mandatory requirement "${prevReq.reqId}" cannot be downgraded to optional.`,
      })
    }
    if (!userAuthorizedRevision) {
      // F7 fix (hardened): ALWAYS recompute SHA-256 from actual normalized text so passing a stale textSha256 with mutated or stripped text is caught.
      const prevComputed = requirementTextSha256(prevReq)
      const nextComputed = requirementTextSha256(kept)
      const prevHash = prevComputed ?? prevReq.textSha256 ?? null
      const nextHash = nextComputed ?? kept.textSha256 ?? null
      if (prevComputed && !nextComputed) {
        violations.push({
          code: 'REBASELINE_REQUIREMENT_TEXT_MISSING',
          reqId: prevReq.reqId,
          expectedSha256: prevComputed,
          reason: `Immutable Layer-1 requirement text for "${prevReq.reqId}" was emptied or stripped during rebaseline.`,
        })
      } else if (nextComputed && kept.textSha256 && kept.textSha256 !== nextComputed) {
        violations.push({
          code: 'REBASELINE_REQUIREMENT_TEXT_MUTATED',
          reqId: prevReq.reqId,
          expectedSha256: kept.textSha256,
          observedSha256: nextComputed,
          reason: `Immutable Layer-1 requirement "${prevReq.reqId}" supplied textSha256 does not match actual requirement text.`,
        })
      } else if (prevHash && nextHash && prevHash !== nextHash) {
        violations.push({
          code: 'REBASELINE_REQUIREMENT_TEXT_MUTATED',
          reqId: prevReq.reqId,
          expectedSha256: prevHash,
          observedSha256: nextHash,
          reason: `Immutable Layer-1 requirement text for "${prevReq.reqId}" was mutated (sha256 mismatch).`,
        })
      } else if (prevHash && !nextHash) {
        violations.push({
          code: 'REBASELINE_REQUIREMENT_TEXT_MISSING',
          reqId: prevReq.reqId,
          expectedSha256: prevHash,
          reason: `Immutable Layer-1 requirement text/hash for "${prevReq.reqId}" was stripped during rebaseline.`,
        })
      } else if (prevReq.statementHash && kept.statementHash && prevReq.statementHash !== kept.statementHash) {
        violations.push({
          code: 'REBASELINE_REQUIREMENT_TEXT_MUTATED',
          reqId: prevReq.reqId,
          reason: `Immutable Layer-1 requirement "${prevReq.reqId}" statementHash mutated without user-authorized revision.`,
        })
      }
      if (prevReq.scopeHash && kept.scopeHash && prevReq.scopeHash !== kept.scopeHash) {
        violations.push({
          code: 'REBASELINE_REQUIREMENT_SCOPE_MUTATED',
          reqId: prevReq.reqId,
          reason: `Immutable requirement "${prevReq.reqId}" scopeHash mutated without user-authorized revision.`,
        })
      }
    }
    const mapped = nextAccById.get(prevReq.reqId)
    if (!mapped) {
      violations.push({
        code: 'REBASELINE_ACCEPTANCE_UNMAPPED',
        reqId: prevReq.reqId,
        reason: `Requirement "${prevReq.reqId}" has no acceptanceMapping entry in next contract.`,
      })
      continue
    }
    const prevMapped = prevAccById.get(prevReq.reqId)
    const prevRank = strengthRank(prevMapped?.predicateStrength ?? prevReq.predicateStrength ?? 'STRICT')
    const nextRank = strengthRank(mapped.predicateStrength ?? 'STRICT')
    if (nextRank === 0) {
      violations.push({
        code: 'REBASELINE_UNKNOWN_PREDICATE_STRENGTH',
        reqId: prevReq.reqId,
        reason: `Unrecognized predicateStrength "${mapped.predicateStrength}" for "${prevReq.reqId}" is rejected fail-closed.`,
      })
      continue
    }
    if (nextRank < prevRank) {
      const explicitlyJustified = mapped.disposition === 'NARROWED_WITH_JUSTIFICATION'
        && typeof mapped.justification === 'string'
        && mapped.justification.trim().length > 0
        && mapped.requiresExplicitLimitation === true
      if (!explicitlyJustified) {
        violations.push({
          code: 'REBASELINE_SILENT_PREDICATE_WEAKENING',
          reqId: prevReq.reqId,
          reason: `Acceptance predicate for "${prevReq.reqId}" weakened (${prevMapped?.predicateStrength ?? 'STRICT'} -> ${mapped.predicateStrength}) without explicit NARROWED_WITH_JUSTIFICATION + requiresExplicitLimitation=true.`,
        })
      } else {
        narrowedReqIds.push(prevReq.reqId)
      }
    }
    if (mapped.disposition === 'CONFLICT_RESOLVED') {
      if (typeof mapped.conflictRule !== 'string' || !mapped.conflictRule.trim()) {
        violations.push({
          code: 'REBASELINE_CONFLICT_RULE_REQUIRED',
          reqId: prevReq.reqId,
          reason: `Conflicting requirement "${prevReq.reqId}" must declare an explicit conflictRule precedence.`,
        })
      }
    }
  }

  return {
    valid: violations.length === 0,
    modelId,
    contractRev: nextRev,
    accRev: nextAcc,
    preservedReqCount: (prev.immutableRequirements ?? []).length - violations.filter(v => v.code === 'REBASELINE_REQUIREMENT_DROPPED').length,
    narrowedReqIds,
    requiresLimitationDelivery: narrowedReqIds.length > 0,
    violations,
  }
}

/**
 * O3 Transitive Invalidation Hub:
 * Atomically propagates contractRev/accRev advances across ALL downstream operators:
 *   O1 (EvidenceLattice), O2 (AdaptiveFissionController), O4 (PrecomputeSummaryCache),
 *   O5 (FalsificationLedger), and O6 (CandidateSnapshotStore).
 */
export class ContractRebaselineHub {
  constructor(initialContract, subscribers = {}) {
    this.current = createThreeLayerContract(initialContract)
    this.subscribers = { ...subscribers }
    this.history = []
  }

  attach(name, subscriber) {
    this.subscribers[name] = subscriber
  }

  applyRebaseline(nextContract, { modelId = 'unknown', reason = 'CONTRACT_REBASELINED', userAuthorizedRevision = false } = {}) {
    // Normalize omitted revision components against this.current BEFORE validation and storage
    // so partial contract-only or acceptance-only advancements never reset the omitted component to 1.
    const normalizedNext = nextContract && typeof nextContract === 'object'
      ? {
          ...nextContract,
          contractRev: nextContract.contractRev ?? this.current.contractRev,
          accRev: nextContract.accRev ?? this.current.accRev,
        }
      : nextContract
    const check = validateNonWeakeningRebaseline(this.current, normalizedNext, { modelId, userAuthorizedRevision })
    if (!check.valid) {
      return { committed: false, check, invalidations: null }
    }

    const prevRev = { contractRev: this.current.contractRev, accRev: this.current.accRev }
    this.current = createThreeLayerContract(normalizedNext)
    const nextRev = { contractRev: this.current.contractRev, accRev: this.current.accRev }

    const invalidations = {
      evidenceLatticeCleared: this.subscribers.evidenceLattice?.invalidateForRevision?.(nextRev.contractRev, nextRev.accRev) ?? 0,
      fissionBarrierNotified: Boolean(this.subscribers.fissionController?.onContractRebaseline?.(nextRev.contractRev, nextRev.accRev)),
      precomputeCacheCleared: this.subscribers.precomputeCache?.invalidateByField?.('contractRev', nextRev.contractRev, `O3_REBASELINE:${nextRev.contractRev}.${nextRev.accRev}`) ?? 0,
      falsificationLedgerRetracted: this.subscribers.falsificationLedger?.advanceRevision?.(nextRev.contractRev, nextRev.accRev) ?? 0,
      candidateStoreInvalidated: this.subscribers.candidateStore?.invalidateOnRevision?.(nextRev.contractRev, nextRev.accRev, reason) ?? { invalidated: false },
    }

    const receipt = {
      from: prevRev,
      to: nextRev,
      modelId,
      reason,
      narrowedReqIds: check.narrowedReqIds,
      invalidations,
      committedAt: Date.now(),
    }
    this.history.push(receipt)
    return { committed: true, check, receipt, invalidations }
  }
}

/**
 * Deterministic Fast Single-Leaf Entry Gate (P1 dynamics optimization):
 * Opt-in bypass of redundant initial `unit_router` turn for coherent single-leaf
 * repository tasks, while leaving O2 adaptive fission ready to split on runtime regressions.
 */
export function evaluateFastSingleLeafEntry({
  enabled = false,
  hasMultiUnitHandoff = false,
  needsClarification = false,
  hasConflictingClauses = false,
  estimatedFileSpread = 1,
  maxSingleLeafFileSpread = 8,
} = {}) {
  if (!enabled) {
    return { fastEntry: false, route: 'UNIT_ROUTER', reason: 'fastSingleLeafEntry is disabled (default).' }
  }
  const blockers = []
  if (hasMultiUnitHandoff) blockers.push('hasMultiUnitHandoff')
  if (needsClarification) blockers.push('needsClarification')
  if (hasConflictingClauses) blockers.push('hasConflictingClauses')
  if (estimatedFileSpread > maxSingleLeafFileSpread) blockers.push(`estimatedFileSpread=${estimatedFileSpread} > ${maxSingleLeafFileSpread}`)

  if (blockers.length > 0) {
    return {
      fastEntry: false,
      route: 'UNIT_ROUTER',
      reason: `Full routing retained (${blockers.join(', ')}).`,
    }
  }
  return {
    fastEntry: true,
    route: 'EXECUTE_SINGLE_LEAF',
    reason: 'Coherent single-leaf repo task eligible for deterministic fast-entry; O2 runtime fission remains armed.',
  }
}
