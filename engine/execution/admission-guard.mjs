// SPDX-License-Identifier: GPL-3.0-only
// Domain-agnostic Tool-Admission Pinpoint Diagnostic & Persistent Loop Guard.
// Prevents infinite Zod/schema admission retry spirals across any tool surface
// without leaking domain semantics into UnitFlowCore.

import { digest } from 'unitflow-core/graph'

export const DEFAULT_ADMISSION_GUARD_OPTIONS = Object.freeze({
  maxConsecutiveSame: 3,
  maxRejectsInWindow: 5,
  windowSize: 8,
})

function normalizePointerSegment(rawPath) {
  const path = String(rawPath ?? '')
  // Strip batch index `/tool_calls/<n>/function/arguments` so reordering sibling calls
  // or changing callId cannot bypass identical-error loop detection.
  return path.replace(/^\/tool_calls\/\d+\/function\/arguments/, '') || '/'
}

/**
 * Format a compact, single-line human-readable diagnostic header pointing at the
 * exact rejected call index, tool name, JSON Pointer field, and rule/message.
 */
export function formatAdmissionPinpoint(calls = [], error = null, issues = []) {
  const list = Array.isArray(issues) ? issues : []
  if (!list.length) {
    const code = error?.code ?? 'ADMISSION_REJECTED'
    const reason = String(error?.details?.reason ?? error?.message ?? code).split('\n')[0].slice(0, 180)
    return `NOT_EXECUTED — ${code}: ${reason}`
  }
  const parts = []
  for (const issue of list.slice(0, 4)) {
    const p = String(issue?.path ?? '')
    const m = p.match(/^\/tool_calls\/(\d+)(?:\/function\/arguments(\/.*)?)?/)
    const idx = m ? Number(m[1]) : null
    const call = idx !== null && Number.isInteger(idx) ? calls[idx] : null
    const toolName = call?.function?.name ?? issue?.item ?? error?.details?.item ?? 'tool'
    const fieldPtr = (m && m[2]) ? m[2] : (p && !p.startsWith('/tool_calls/') ? p : '/')
    const msg = String(issue?.reason ?? issue?.message ?? 'invalid argument').replace(/\s+/g, ' ').trim().slice(0, 140)
    const hint = issue?.repairHint ? ` (${String(issue.repairHint).slice(0, 80)})` : ''
    const prefix = idx !== null ? `call[${idx}] ${toolName}` : toolName
    parts.push(`${prefix} ${fieldPtr}: ${msg}${hint}`)
  }
  if (list.length > 4) parts.push(`(+${list.length - 4} more issue(s))`)
  return `NOT_EXECUTED — ${parts.join('; ')}`
}

/**
 * Deterministic admission rejection fingerprint independent of callId,
 * request ordinal, and sibling call ordering.
 */
export function computeAdmissionFingerprint({
  phase = 'tool-admission',
  toolId = 'unknown',
  code = 'ADMISSION_REJECTED',
  issues = [],
  schemaDigest = null,
} = {}) {
  const normalizedIssues = (Array.isArray(issues) ? issues : [])
    .map(issue => ({
      pointer: normalizePointerSegment(issue?.path),
      rule: String(issue?.rule ?? issue?.code ?? code),
    }))
    .sort((a, b) => (a.pointer + ':' + a.rule).localeCompare(b.pointer + ':' + b.rule))
  return digest({
    phase: String(phase),
    toolId: String(toolId),
    code: String(code),
    issues: normalizedIssues,
    schemaDigest: schemaDigest ? String(schemaDigest) : null,
  })
}

export class AdmissionLoopGuard {
  constructor(options = {}) {
    const cfg = { ...DEFAULT_ADMISSION_GUARD_OPTIONS, ...(options ?? {}) }
    this.maxConsecutiveSame = Number.isInteger(cfg.maxConsecutiveSame) && cfg.maxConsecutiveSame >= 1
      ? cfg.maxConsecutiveSame
      : DEFAULT_ADMISSION_GUARD_OPTIONS.maxConsecutiveSame
    this.maxRejectsInWindow = Number.isInteger(cfg.maxRejectsInWindow) && cfg.maxRejectsInWindow >= 1
      ? cfg.maxRejectsInWindow
      : DEFAULT_ADMISSION_GUARD_OPTIONS.maxRejectsInWindow
    this.windowSize = Number.isInteger(cfg.windowSize) && cfg.windowSize >= 1
      ? cfg.windowSize
      : DEFAULT_ADMISSION_GUARD_OPTIONS.windowSize
    this.lastFingerprint = null
    this.consecutiveSame = 0
    this.recentOutcomes = [] // array of { ok: boolean, fingerprint: string | null, ordinal: number }
    this.lastProgressOrdinal = 0
    this.totalRejects = 0
  }

  static restore(saved, options = {}) {
    const guard = new AdmissionLoopGuard(options)
    if (saved && typeof saved === 'object') {
      guard.lastFingerprint = typeof saved.lastFingerprint === 'string' ? saved.lastFingerprint : null
      guard.consecutiveSame = Number.isInteger(saved.consecutiveSame) ? saved.consecutiveSame : 0
      guard.recentOutcomes = Array.isArray(saved.recentOutcomes) ? structuredClone(saved.recentOutcomes).slice(-guard.windowSize) : []
      guard.lastProgressOrdinal = Number.isInteger(saved.lastProgressOrdinal) ? saved.lastProgressOrdinal : 0
      guard.totalRejects = Number.isInteger(saved.totalRejects) ? saved.totalRejects : 0
    }
    return guard
  }

  snapshot() {
    return {
      lastFingerprint: this.lastFingerprint,
      consecutiveSame: this.consecutiveSame,
      recentOutcomes: structuredClone(this.recentOutcomes),
      lastProgressOrdinal: this.lastProgressOrdinal,
      totalRejects: this.totalRejects,
    }
  }

  recordProgress(ordinal = 0) {
    this.lastFingerprint = null
    this.consecutiveSame = 0
    this.lastProgressOrdinal = Number.isInteger(ordinal) ? ordinal : this.lastProgressOrdinal
    this.recentOutcomes.push({ ok: true, fingerprint: null, ordinal: this.lastProgressOrdinal })
    if (this.recentOutcomes.length > this.windowSize) {
      this.recentOutcomes = this.recentOutcomes.slice(-this.windowSize)
    }
  }

  recordRejection({ phase = 'tool-admission', toolId = 'unknown', code = 'ADMISSION_REJECTED', issues = [], schemaDigest = null, ordinal = 0 } = {}) {
    const fingerprint = computeAdmissionFingerprint({ phase, toolId, code, issues, schemaDigest })
    if (fingerprint === this.lastFingerprint) {
      this.consecutiveSame += 1
    } else {
      this.lastFingerprint = fingerprint
      this.consecutiveSame = 1
    }
    this.totalRejects += 1
    this.recentOutcomes.push({ ok: false, fingerprint, ordinal: Number.isInteger(ordinal) ? ordinal : 0 })
    if (this.recentOutcomes.length > this.windowSize) {
      this.recentOutcomes = this.recentOutcomes.slice(-this.windowSize)
    }
    const windowRejects = this.recentOutcomes.filter(r => !r.ok).length
    const stalled = this.consecutiveSame >= this.maxConsecutiveSame || windowRejects >= this.maxRejectsInWindow
    const escalationHint = this.consecutiveSame === 2
      ? 'Repeated identical argument rejection (#2): fix the exact field pointer listed above using a minimal valid argument object before retrying.'
      : ''
    return {
      stalled,
      code: stalled ? 'ADMISSION_STALLED' : null,
      fingerprint,
      consecutiveSame: this.consecutiveSame,
      windowRejects,
      windowSize: this.windowSize,
      escalationHint,
    }
  }
}
