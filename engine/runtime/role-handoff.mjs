// SPDX-License-Identifier: GPL-3.0-only
// Native 3-Seam External Role Handoff Primitives for UnitFlowCore.
// Enables capability-gated (`host.capabilities.roleHandoff === true`) suspension & resume
// across preplanning, revision/supervision/routing roles, and leaf execution WITHOUT
// holding the workflow lease across external agent waits and WITHOUT changing legacy
// dsh/opencode/pi host behavior when `roleHandoff` is absent/false.

import { flowError } from '../../graph/flow-error.mjs'

export const ROLE_HANDOFF_SUSPENDED = 'SUSPENDED_AWAITING_ROLE'

export function isRoleHandoffSuspended(error) {
  return Boolean(error && error.code === ROLE_HANDOFF_SUSPENDED)
}

export function roleHandoffSuspendedError(handoff = null) {
  return flowError(ROLE_HANDOFF_SUSPENDED, { handoff })
}

export function buildRoleHandoffPause(handoff = null, extra = {}) {
  return {
    paused: true,
    reason: ROLE_HANDOFF_SUSPENDED,
    handoff: handoff ?? null,
    ...extra,
  }
}

export function assertExternalDeliveryEnvelope(delivery, expectedInputHash = null) {
  if (
    !delivery
    || typeof delivery !== 'object'
    || typeof delivery.leaseId !== 'string'
    || !delivery.leaseId
    || !Number.isSafeInteger(delivery.generation)
    || delivery.generation < 1
    || typeof delivery.intentHash !== 'string'
    || !/^[a-f0-9]{64}$/.test(delivery.intentHash)
  ) {
    throw flowError('SUPERVISION_EXTERNAL_ROLE_PROOF_INVALID')
  }
  if (expectedInputHash && delivery.intentHash !== expectedInputHash) {
    throw flowError('SUPERVISION_EXTERNAL_ROLE_PROOF_INVALID')
  }
  return delivery
}
