// SPDX-License-Identifier: GPL-3.0-only
// Kernel v2 Domain-Agnostic Assurance Kernel, Host SPI v2 Registry & Unified CommitPermit Authority.
// Enforces kernel hard invariants (provenance, contract immutability, snapshot integrity,
// monotonic evidence ledger, and unforgeable CommitPermits) while delegating all domain
// classification and domain gate logic strictly to registered Host SPI v2 domain packs.

import { randomBytes } from 'node:crypto'
import { digest } from 'unitflow-core/graph'
import { located } from 'unitflow-core/validation'
import { AppendOnlyEvidenceLedger, normalizeProvenanceTier } from './evidence-ledger.mjs'

export const DEFAULT_MAX_SOFT_BLOCKS = 2

const VALID_SEVERITIES = new Set(['HARD', 'SOFT', 'INFO'])

function canonicalFactContentDigest({
  kind,
  scopeKey,
  subjectId,
  outcome,
  provenanceTier,
  provenanceRank,
  contextDigest,
  refs,
  resolves,
  detail,
  metadata,
}) {
  const norm = normalizeProvenanceTier(provenanceTier, provenanceRank)
  const cleanRefs = Array.isArray(refs) ? refs.map(r => String(r)).filter(Boolean) : []
  const cleanResolves = Array.isArray(resolves) ? [...new Set(resolves.map(r => String(r)).filter(Boolean))] : []
  return digest({
    kind: String(kind),
    scopeKey: String(scopeKey),
    subjectId: String(subjectId),
    outcome,
    provenanceTier: norm.tier,
    provenanceRank: norm.rank,
    contextDigest: String(contextDigest),
    refs: cleanRefs,
    resolves: cleanResolves,
    detail: detail === undefined ? null : detail,
    metadata: metadata === undefined ? null : metadata,
  })
}

function validateDomainPack(pack) {
  if (!pack || typeof pack !== 'object') {
    throw located('KERNEL_ASSURANCE_PACK_INVALID', { path: '/pack', reason: 'Assurance pack must be an object.' })
  }
  if (!pack.id || typeof pack.id !== 'string') {
    throw located('KERNEL_ASSURANCE_PACK_INVALID', { path: '/pack/id', reason: 'Assurance pack requires a string id.' })
  }
  if (pack.partitioner !== undefined && pack.partitioner !== null && typeof pack.partitioner?.partition !== 'function') {
    throw located('KERNEL_ASSURANCE_PACK_INVALID', { path: '/pack/partitioner', reason: 'Assurance pack partitioner must expose partition().' })
  }
  if (pack.gateEvaluator !== undefined && pack.gateEvaluator !== null && typeof pack.gateEvaluator?.evaluate !== 'function') {
    throw located('KERNEL_ASSURANCE_PACK_INVALID', { path: '/pack/gateEvaluator', reason: 'Assurance pack gateEvaluator must expose evaluate().' })
  }
  if (pack.isVerificationCall !== undefined && pack.isVerificationCall !== null && typeof pack.isVerificationCall !== 'function') {
    throw located('KERNEL_ASSURANCE_PACK_INVALID', { path: '/pack/isVerificationCall', reason: 'Assurance pack isVerificationCall must be a function.' })
  }
  return Object.freeze({
    id: pack.id,
    version: String(pack.version ?? '1.0.0'),
    digest: String(pack.digest ?? digest({ id: pack.id, version: pack.version ?? '1.0.0' })),
    partitioner: pack.partitioner ?? null,
    gateEvaluator: pack.gateEvaluator ?? null,
    isVerificationCall: pack.isVerificationCall ?? null,
    metadata: pack.metadata ? structuredClone(pack.metadata) : {},
  })
}

export class AssuranceKernel {
  #pack = null
  #ledger
  #softBlocks = new Map()
  #permits = new Map()
  #onMutate = null
  #secret = randomBytes(16).toString('hex')
  #permitSeq = 0
  #defaultMaxSoftBlocks

  constructor({ pack = null, ledger = null, softBlockState = null, maxSoftBlocks = DEFAULT_MAX_SOFT_BLOCKS, onMutate = null } = {}) {
    this.#ledger = ledger instanceof AppendOnlyEvidenceLedger
      ? ledger
      : AppendOnlyEvidenceLedger.restore(ledger)
    this.#defaultMaxSoftBlocks = Number.isInteger(maxSoftBlocks) && maxSoftBlocks >= 0
      ? maxSoftBlocks
      : DEFAULT_MAX_SOFT_BLOCKS
    this.#onMutate = typeof onMutate === 'function' ? onMutate : null
    if (pack) this.registerPack(pack)
    if (softBlockState && typeof softBlockState === 'object') {
      for (const [k, v] of Object.entries(softBlockState)) {
        if (Number.isInteger(v) && v >= 0) this.#softBlocks.set(k, v)
      }
    }
  }

  #persist() {
    if (this.#onMutate) {
      this.#onMutate(this.snapshot())
    }
  }

  registerPack(pack) {
    this.#pack = validateDomainPack(pack)
    return this.#pack
  }

  get pack() {
    return this.#pack
  }

  get ledger() {
    return this.#ledger
  }

  hasPack() {
    return this.#pack !== null
  }

  isVerificationCall(call) {
    if (this.#pack?.isVerificationCall) return Boolean(this.#pack.isVerificationCall(call))
    return null
  }

  /**
   * Run the registered EvidencePartitionerV2, verify all cited receipt refs exist
   * in the observed receipts set, and append normalized facts to the append-only ledger.
   */
  partitionEvidence({
    context,
    snapshot = null,
    receipts = [],
    requirements = [],
    policy = {},
  } = {}) {
    if (!context || !context.contextDigest) {
      throw located('KERNEL_ASSURANCE_CONTEXT_REQUIRED', { path: '/context', reason: 'partitionEvidence requires a valid AssuranceContext.' })
    }
    const receiptArray = Array.isArray(receipts) ? receipts : []
    const knownCallIds = new Set(
      receiptArray
        .map(r => r?.callId)
        .filter(Boolean),
    )
    let rawPartition = null
    let emittedFacts = []
    if (this.#pack?.partitioner) {
      const out = this.#pack.partitioner.partition({
        context,
        snapshot,
        receipts: receiptArray,
        requirements: Array.isArray(requirements) ? requirements : [],
        policy,
      })
      rawPartition = out?.partition ?? out ?? null
      emittedFacts = Array.isArray(out?.facts) ? out.facts : []
    }
    const appendedFacts = []
    let mutated = false
    const prevLedgerSnapshot = this.#ledger.snapshot()
    try {
      for (const rawFact of emittedFacts) {
        const refs = Array.isArray(rawFact.refs) ? rawFact.refs : []
        if (knownCallIds.size > 0 && rawFact.validateRefs !== false) {
          for (const ref of refs) {
            if (typeof ref === 'string' && ref.startsWith('call:') && !knownCallIds.has(ref.slice(5))) {
              throw located('KERNEL_EVIDENCE_UNKNOWN_RECEIPT_REF', {
                path: '/facts/refs',
                item: ref,
                reason: `Partitioner emitted fact referencing unknown receipt ${ref}.`,
              })
            }
          }
        }
        const { validateRefs: _v, ...factPayload } = rawFact
        if (factPayload.factId && this.#ledger.hasFact(factPayload.factId)) {
          const existing = this.#ledger.findFact(factPayload.factId)
          const existingContent = canonicalFactContentDigest(existing)
          const incomingContent = canonicalFactContentDigest({
            ...factPayload,
            contextDigest: context.contextDigest,
          })
          if (existingContent === incomingContent) {
            // Replay-idempotent reuse across external roleHandoff suspension/resume or cold restart,
            // while NEVER concealing conflicting fact content or returning stale ledger roots.
            appendedFacts.push(existing)
            continue
          }
        }
        appendedFacts.push(this.#ledger.append({
          ...factPayload,
          context,
        }))
        mutated = true
      }
      if (mutated) this.#persist()
    } catch (err) {
      // Transactional rollback: live ledger MUST NEVER diverge from persisted state on error/write failure.
      this.#ledger = AppendOnlyEvidenceLedger.restore(prevLedgerSnapshot)
      throw err
    }
    const evidenceRoot = this.#ledger.evidenceRoot()
    return Object.freeze({
      packId: this.#pack?.id ?? null,
      contextDigest: context.contextDigest,
      partition: rawPartition,
      partitionDigest: digest(rawPartition ?? {}),
      appendedFacts,
      evidenceRoot,
      unresolvedFailures: this.#ledger.unresolvedFailures(context),
    })
  }

  /**
   * Persistent soft-block counter keyed by (unitId, branchId, proposalHash, policyDigest)
   * so crashes, retries, or repeated evaluations cannot reset soft-block caps.
   */
  softBlockKeyFor({ context, proposalHash = 'none' }) {
    return digest({
      unitId: context?.unitId ?? 'root',
      branchId: context?.branchId ?? 'main',
      proposalHash: String(proposalHash ?? 'none'),
      policyDigest: context?.policyDigest ?? this.#pack?.digest ?? 'default-policy',
    })
  }

  softBlocksUsedFor(key) {
    return this.#softBlocks.get(key) ?? 0
  }

  /**
   * Evaluate Kernel Hard Invariants + registered GateEvaluatorV2 findings.
   */
  evaluateGates({
    context,
    partition = null,
    proposal = null,
    proposalHash = null,
    review = null,
    remaining = 1,
    priorWorkReturns = 0,
    executedTools = [],
    availableTools = [],
    userTaskContractText = '',
    changedFileCount = null,
    provenanceValid = true,
    immutableContractValid = true,
    treeUnchanged = true,
    autoRestored = false,
    maxSoftBlocks = this.#defaultMaxSoftBlocks,
    softBlockKey = null,
    recordSoftBlock = true,
  } = {}) {
    if (!context || !context.contextDigest) {
      throw located('KERNEL_ASSURANCE_CONTEXT_REQUIRED', { path: '/context', reason: 'evaluateGates requires a valid AssuranceContext.' })
    }
    const findings = []
    // 1. Kernel Hard Invariants (non-overridable by domain packs or workflow scripts)
    if (provenanceValid === false) {
      findings.push({
        code: 'KERNEL_PROVENANCE_FAILED',
        severity: 'HARD',
        source: 'kernel',
        reason: 'Workspace or artifact provenance verification failed.',
      })
    }
    if (immutableContractValid === false) {
      findings.push({
        code: 'KERNEL_IMMUTABLE_CONTRACT_VIOLATED',
        severity: 'HARD',
        source: 'kernel',
        reason: 'Layer-1 immutable contract integrity check failed.',
      })
    }
    if (treeUnchanged === false && autoRestored !== true) {
      findings.push({
        code: 'KERNEL_SNAPSHOT_MUTATED',
        severity: 'HARD',
        source: 'kernel',
        reason: 'Observed workspace snapshot mutated during review without restoration.',
      })
    }

    // 2. Domain Pack GateEvaluatorV2 findings
    const key = softBlockKey ?? this.softBlockKeyFor({ context, proposalHash: proposalHash ?? digest(proposal ?? {}) })
    const softBlocksUsedBefore = this.#softBlocks.get(key) ?? 0
    let packMetrics = {}
    if (this.#pack?.gateEvaluator) {
      const packOut = this.#pack.gateEvaluator.evaluate({
        context,
        partition,
        unresolvedLedgerFailures: this.#ledger.unresolvedFailures(context),
        proposal,
        review,
        remaining,
        priorWorkReturns,
        softBlocksUsed: softBlocksUsedBefore,
        maxSoftBlocks,
        executedTools: Array.isArray(executedTools) ? executedTools : [],
        availableTools: Array.isArray(availableTools) ? availableTools : [],
        userTaskContractText: String(userTaskContractText ?? ''),
        changedFileCount,
      })
      const rawFindings = Array.isArray(packOut?.findings) ? packOut.findings : []
      for (const f of rawFindings) {
        const sev = VALID_SEVERITIES.has(f?.severity) ? f.severity : 'SOFT'
        findings.push({
          code: String(f?.code ?? 'DOMAIN_GATE_FINDING'),
          severity: sev,
          source: this.#pack.id,
          reason: String(f?.reason ?? f?.code ?? 'Domain gate finding.'),
          ...(f?.metadata !== undefined ? { metadata: structuredClone(f.metadata) } : {}),
        })
      }
      if (packOut?.metrics && typeof packOut.metrics === 'object') {
        packMetrics = structuredClone(packOut.metrics)
      }
    }

    const effectiveHard = findings.filter(f => f.severity === 'HARD')
    const rawSoft = findings.filter(f => f.severity === 'SOFT')
    let effectiveSoft = []
    let downgradedSoft = []
    let softBlocksUsed = softBlocksUsedBefore

    if (effectiveHard.length > 0) {
      effectiveSoft = rawSoft
    } else if (rawSoft.length > 0) {
      if (softBlocksUsedBefore < maxSoftBlocks) {
        effectiveSoft = rawSoft
        if (recordSoftBlock) {
          const hadPrev = this.#softBlocks.has(key)
          const prevVal = this.#softBlocks.get(key)
          softBlocksUsed = softBlocksUsedBefore + 1
          this.#softBlocks.set(key, softBlocksUsed)
          try {
            this.#persist()
          } catch (err) {
            if (hadPrev) this.#softBlocks.set(key, prevVal)
            else this.#softBlocks.delete(key)
            throw err
          }
        }
      } else {
        downgradedSoft = rawSoft
      }
    }

    const blockingFinding = effectiveHard[0] ?? effectiveSoft[0] ?? null
    const allowed = blockingFinding === null
    const hardBlock = effectiveHard.length > 0
    const evidenceRoot = this.#ledger.evidenceRoot()
    const gateReceiptHash = digest({
      contextDigest: context.contextDigest,
      packId: this.#pack?.id ?? null,
      allowed,
      hardBlock,
      effectiveHard: effectiveHard.map(f => f.code),
      effectiveSoft: effectiveSoft.map(f => f.code),
      downgradedSoft: downgradedSoft.map(f => f.code),
      softBlocksUsed,
      evidenceRoot,
    })

    const evidenceExhausted = downgradedSoft.length > 0
    const unmetSoftGateCodes = Object.freeze(downgradedSoft.map(f => f.code))
    const maxTerminalConfidence = evidenceExhausted ? 'LIMITED' : 'VERIFIED'

    return Object.freeze({
      allowed,
      canCommit: allowed && review?.verdict !== 'RETURN',
      hardBlock,
      evidenceExhausted,
      maxTerminalConfidence,
      unmetSoftGateCodes,
      blockingFinding: blockingFinding ? Object.freeze({ ...blockingFinding }) : null,
      findings: Object.freeze(findings.map(f => Object.freeze({ ...f }))),
      effectiveHard: Object.freeze(effectiveHard.map(f => Object.freeze({ ...f }))),
      effectiveSoft: Object.freeze(effectiveSoft.map(f => Object.freeze({ ...f }))),
      downgradedSoft: Object.freeze(downgradedSoft.map(f => Object.freeze({ ...f }))),
      softBlockKey: key,
      softBlocksUsed,
      maxSoftBlocks,
      metrics: Object.freeze(packMetrics),
      evidenceRoot,
      gateReceiptHash,
    })
  }

  /**
   * Unified Commit Authorization Authority shared by native checkResult() and
   * Workflow SDK v2 betweenUnits scripts. Issues an unforgeable single-use CommitPermit.
   */
  authorizeCommit({
    context,
    proposalHash,
    selectedDeliveryProposalHash = null,
    prospectiveExportTreeDigest = null,
    inspectionHash,
    evidenceRoot = null,
    gateReceiptHash = null,
    reviewReceiptHash = null,
    expectedGraphRevision,
    ownerGeneration = null,
    outcome,
    gateAssessment = null,
    provenanceValid = true,
  } = {}) {
    if (!context || !context.contextDigest) {
      throw located('KERNEL_COMMIT_UNAUTHORIZED', { path: '/context', reason: 'authorizeCommit requires an AssuranceContext.' })
    }
    if (!proposalHash || typeof proposalHash !== 'string') {
      throw located('KERNEL_COMMIT_UNAUTHORIZED', { path: '/proposalHash', reason: 'authorizeCommit requires proposalHash.' })
    }
    if (!inspectionHash || typeof inspectionHash !== 'string') {
      throw located('KERNEL_COMMIT_UNAUTHORIZED', { path: '/inspectionHash', reason: 'authorizeCommit requires inspectionHash.' })
    }
    if (!Number.isInteger(expectedGraphRevision) || expectedGraphRevision < 0) {
      throw located('KERNEL_COMMIT_UNAUTHORIZED', { path: '/expectedGraphRevision', reason: 'authorizeCommit requires a non-negative integer expectedGraphRevision.' })
    }
    const normalizedOutcome = String(outcome ?? 'PASS')
    const isPositiveOutcome = ['PASS', 'COMPLETE'].includes(normalizedOutcome)
    if (provenanceValid === false && isPositiveOutcome) {
      throw located('KERNEL_COMMIT_PROVENANCE_FAILED', { path: '/provenanceValid', reason: 'Cannot issue CommitPermit for PASS/COMPLETE when provenanceValid is false.' })
    }
    if (gateAssessment && isPositiveOutcome) {
      if (gateAssessment.allowed !== true || (gateAssessment.effectiveHard?.length ?? 0) > 0) {
        throw located('KERNEL_COMMIT_GATE_BLOCKED', {
          path: '/gateAssessment',
          item: gateAssessment.blockingFinding?.code ?? 'GATE_BLOCKED',
          reason: gateAssessment.blockingFinding?.reason ?? 'Cannot issue CommitPermit while assurance gates are blocked.',
        })
      }
      gateReceiptHash = gateReceiptHash ?? gateAssessment.gateReceiptHash
    } else if (gateAssessment && !gateReceiptHash) {
      gateReceiptHash = gateAssessment.gateReceiptHash
    }
    if (!gateReceiptHash || typeof gateReceiptHash !== 'string') {
      throw located('KERNEL_COMMIT_UNAUTHORIZED', { path: '/gateReceiptHash', reason: 'authorizeCommit requires gateReceiptHash (from evaluateGates).' })
    }
    const currentRoot = this.#ledger.evidenceRoot()
    if (evidenceRoot && evidenceRoot !== currentRoot) {
      throw located('KERNEL_COMMIT_EVIDENCE_STALE', {
        path: '/evidenceRoot',
        reason: 'Evidence ledger root changed since evaluation; re-evaluate gates before commit.',
      })
    }
    const prevPermitSeq = this.#permitSeq
    const issuedSeq = ++this.#permitSeq
    const permitId = `permit_${issuedSeq}_${digest({
      secret: this.#secret,
      issuedSeq,
      contextDigest: context.contextDigest,
      proposalHash,
      selectedDeliveryProposalHash: selectedDeliveryProposalHash ?? null,
      prospectiveExportTreeDigest: prospectiveExportTreeDigest ?? null,
      inspectionHash,
      gateReceiptHash,
      expectedGraphRevision,
    }).slice(0, 24)}`

    const permitEvidenceExhausted = Boolean(gateAssessment?.evidenceExhausted || (gateAssessment?.downgradedSoft?.length ?? 0) > 0)
    const permitUnmetSoftGateCodes = Object.freeze(
      Array.isArray(gateAssessment?.unmetSoftGateCodes)
        ? [...gateAssessment.unmetSoftGateCodes]
        : (gateAssessment?.downgradedSoft ?? []).map(f => f.code).filter(Boolean),
    )
    const permit = Object.freeze({
      permitId,
      issuedSeq,
      contextDigest: context.contextDigest,
      unitId: context.unitId,
      attemptId: context.attemptId,
      branchId: context.branchId,
      snapshotDigest: context.snapshotDigest,
      proposalHash,
      selectedDeliveryProposalHash: selectedDeliveryProposalHash ? String(selectedDeliveryProposalHash) : null,
      prospectiveExportTreeDigest: prospectiveExportTreeDigest ? String(prospectiveExportTreeDigest) : null,
      inspectionHash,
      evidenceRoot: currentRoot,
      gateReceiptHash,
      reviewReceiptHash: reviewReceiptHash ? String(reviewReceiptHash) : null,
      expectedGraphRevision,
      ownerGeneration: ownerGeneration ?? null,
      outcome: String(outcome ?? 'PASS'),
      evidenceExhausted: permitEvidenceExhausted,
      maxTerminalConfidence: permitEvidenceExhausted ? 'LIMITED' : 'VERIFIED',
      unmetSoftGateCodes: permitUnmetSoftGateCodes,
    })
    this.#permits.set(permitId, { permit, consumed: false })
    try {
      this.#persist()
    } catch (err) {
      this.#permits.delete(permitId)
      this.#permitSeq = prevPermitSeq
      throw err
    }
    return permit
  }

  /**
   * Verify (and optionally atomically consume) an issued CommitPermit against live graph state.
   */
  verifyCommitPermit(permitOrId, {
    expectedGraphRevision = null,
    ownerGeneration = null,
    proposalHash = null,
    selectedDeliveryProposalHash = null,
    prospectiveExportTreeDigest = null,
    snapshotDigest = null,
    consume = false,
  } = {}) {
    const permitId = typeof permitOrId === 'string' ? permitOrId : permitOrId?.permitId
    if (!permitId || !this.#permits.has(permitId)) {
      throw located('KERNEL_COMMIT_PERMIT_INVALID', {
        path: '/commitPermit',
        item: permitId ?? null,
        reason: 'CommitPermit was not issued by this AssuranceKernel (forged or missing permit).',
      })
    }
    const record = this.#permits.get(permitId)
    if (record.consumed) {
      throw located('KERNEL_COMMIT_PERMIT_REPLAYED', {
        path: '/commitPermit',
        item: permitId,
        reason: 'CommitPermit has already been consumed.',
      })
    }
    const { permit } = record
    if (expectedGraphRevision !== null && permit.expectedGraphRevision !== expectedGraphRevision) {
      throw located('KERNEL_COMMIT_PERMIT_STALE', {
        path: '/expectedGraphRevision',
        reason: `CommitPermit revision ${permit.expectedGraphRevision} does not match live revision ${expectedGraphRevision}.`,
      })
    }
    if (ownerGeneration !== null && permit.ownerGeneration !== null && permit.ownerGeneration !== ownerGeneration) {
      throw located('KERNEL_COMMIT_PERMIT_STALE', {
        path: '/ownerGeneration',
        reason: `CommitPermit ownerGeneration ${permit.ownerGeneration} does not match live ownerGeneration ${ownerGeneration}.`,
      })
    }
    if (proposalHash !== null && permit.proposalHash !== proposalHash) {
      throw located('KERNEL_COMMIT_PERMIT_STALE', {
        path: '/proposalHash',
        reason: 'CommitPermit proposalHash does not match current pending proposal.',
      })
    }
    if ((permit.selectedDeliveryProposalHash ?? null) !== (selectedDeliveryProposalHash ?? null)) {
      throw located('KERNEL_COMMIT_PERMIT_STALE', {
        path: '/selectedDeliveryProposalHash',
        reason: 'CommitPermit selectedDeliveryProposalHash does not match selected delivery proposal.',
      })
    }
    if (permit.prospectiveExportTreeDigest !== null
        && (prospectiveExportTreeDigest ?? null) !== permit.prospectiveExportTreeDigest) {
      throw located('KERNEL_COMMIT_PERMIT_STALE', {
        path: '/prospectiveExportTreeDigest',
        reason: 'CommitPermit prospectiveExportTreeDigest does not match live staged export tree.',
      })
    }
    if (snapshotDigest !== null && permit.snapshotDigest !== snapshotDigest) {
      throw located('KERNEL_COMMIT_PERMIT_STALE', {
        path: '/snapshotDigest',
        reason: 'CommitPermit snapshotDigest does not match current workspace snapshot.',
      })
    }
    if (consume) {
      record.consumed = true
      try {
        this.#persist()
      } catch (err) {
        record.consumed = false
        throw err
      }
    }
    return permit
  }

  snapshot() {
    return {
      packId: this.#pack?.id ?? null,
      ledger: this.#ledger.snapshot(),
      softBlockState: Object.fromEntries(this.#softBlocks.entries()),
      permitSeq: this.#permitSeq,
    }
  }

  static restore(saved, { pack = null, maxSoftBlocks = DEFAULT_MAX_SOFT_BLOCKS, onMutate = null } = {}) {
    const kernel = new AssuranceKernel({
      pack,
      ledger: saved?.ledger ?? null,
      softBlockState: saved?.softBlockState ?? null,
      maxSoftBlocks,
      onMutate,
    })
    if (Number.isInteger(saved?.permitSeq) && saved.permitSeq > 0) {
      kernel.#permitSeq = saved.permitSeq
    }
    return kernel
  }
}
