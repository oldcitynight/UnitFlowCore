// SPDX-License-Identifier: GPL-3.0-only
// O1: 7-Tuple Evidence Lattice.
// Legacy SWE partition helpers are re-exported from engine/compat/v1-swe-compat.mjs
// for backward compatibility; new hosts should use AssuranceKernel + Host SPI v2.

export {
  isTestFilePath,
  scanMissingExternalDepSignals,
  buildPreAuditTaintPartition,
} from '../compat/v1-swe-compat.mjs'

export const EVIDENCE_PROVENANCE = Object.freeze({
  REPO_NATIVE_TEST: 'REPO_NATIVE_TEST',
  REPO_ANCHORED_PROBE: 'REPO_ANCHORED_PROBE',
  SYNTHETIC_PROBE: 'SYNTHETIC_PROBE',
  EXECUTOR_SELF_TEST: 'EXECUTOR_SELF_TEST',
  UNVERIFIED: 'UNVERIFIED',
})

export const EVIDENCE_PROVENANCE_RANK = Object.freeze({
  REPO_NATIVE_TEST: 4,
  REPO_ANCHORED_PROBE: 3,
  SYNTHETIC_PROBE: 2,
  EXECUTOR_SELF_TEST: 1,
  UNVERIFIED: 0,
})

/**
 * Create an immutable 7-tuple Evidence Lattice record:
 *   E = (reqId, contractRev, accRev, snapDigest, envDigest, provenance, result)
 */
export function createEvidenceEntry({
  reqId,
  contractRev,
  accRev,
  snapDigest,
  envDigest = 'default-env',
  provenance = EVIDENCE_PROVENANCE.UNVERIFIED,
  result = 'UNKNOWN',
  testId = null,
  callId = null,
  detail = null,
}) {
  if (!reqId || typeof reqId !== 'string') throw new Error('EVIDENCE_REQ_ID_REQUIRED')
  if (!Number.isInteger(contractRev) || contractRev < 1) throw new Error('EVIDENCE_CONTRACT_REV_INVALID')
  if (!Number.isInteger(accRev) || accRev < 1) throw new Error('EVIDENCE_ACC_REV_INVALID')
  if (!snapDigest || typeof snapDigest !== 'string') throw new Error('EVIDENCE_SNAP_DIGEST_REQUIRED')
  if (!Object.hasOwn(EVIDENCE_PROVENANCE_RANK, provenance)) throw new Error(`EVIDENCE_PROVENANCE_INVALID: ${provenance}`)
  return Object.freeze({
    reqId,
    contractRev,
    accRev,
    snapDigest,
    envDigest: String(envDigest),
    provenance,
    result,
    testId,
    callId,
    detail,
    recordedAt: Date.now(),
  })
}

export function isEvidenceFresh(entry, { contractRev, accRev, snapDigest, envDigest = 'default-env' }) {
  if (!entry) return false
  return entry.contractRev === contractRev
    && entry.accRev === accRev
    && entry.snapDigest === snapDigest
    && entry.envDigest === String(envDigest)
}

export class EvidenceLattice {
  #entries = []

  add(input) {
    const entry = createEvidenceEntry(input)
    this.#entries.push(entry)
    return entry
  }

  invalidateForRevision(contractRev, accRev) {
    const before = this.#entries.length
    this.#entries = this.#entries.filter(e => e.contractRev === contractRev && e.accRev === accRev)
    return before - this.#entries.length
  }

  invalidateForSnapshot(snapDigest) {
    const before = this.#entries.length
    this.#entries = this.#entries.filter(e => e.snapDigest === snapDigest)
    return before - this.#entries.length
  }

  freshEntries(context) {
    return this.#entries.filter(e => isEvidenceFresh(e, context))
  }

  bestEvidenceFor(reqId, context) {
    const candidates = this.#entries.filter(e => e.reqId === reqId && isEvidenceFresh(e, context))
    if (!candidates.length) return null
    candidates.sort((a, b) => {
      const rankDiff = EVIDENCE_PROVENANCE_RANK[b.provenance] - EVIDENCE_PROVENANCE_RANK[a.provenance]
      if (rankDiff !== 0) return rankDiff
      return b.recordedAt - a.recordedAt
    })
    return candidates[0]
  }

  hasUntaintedFailure(reqId, context) {
    return this.#entries.some(e =>
      e.reqId === reqId
      && isEvidenceFresh(e, context)
      && EVIDENCE_PROVENANCE_RANK[e.provenance] >= EVIDENCE_PROVENANCE_RANK.REPO_ANCHORED_PROBE
      && e.result === 'FAIL',
    )
  }

  canPromoteToVerified(reqId, context) {
    if (this.hasUntaintedFailure(reqId, context)) return false
    const best = this.bestEvidenceFor(reqId, context)
    if (!best) return false
    return best.result === 'PASS' && EVIDENCE_PROVENANCE_RANK[best.provenance] >= EVIDENCE_PROVENANCE_RANK.REPO_ANCHORED_PROBE
  }

  allEntries() {
    return [...this.#entries]
  }
}
