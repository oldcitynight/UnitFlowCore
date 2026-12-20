// SPDX-License-Identifier: GPL-3.0-only
// Host-independent metering, usage validation, and reasoning policy freezing.
import { fail } from '../core.mjs'
import { digest } from 'unitflow-core/graph'

const REASONING_EFFORTS = ['off', 'low', 'high', 'max']

/** Host-neutral request parameter passthrough supplied by the resolved route or config. */
export function requestParameters(configOrDirect, route = null) {
  const direct = configOrDirect?.direct ?? configOrDirect ?? {}
  const extra = route?.requestParameters ?? direct.requestParameters
  return extra && typeof extra === 'object' && !Array.isArray(extra) ? structuredClone(extra) : {}
}

/**
 * Freeze one execution/role's effective reasoning setting, including its compactions.
 * A resumed operation reuses that receipt so already-recorded calls remain
 * byte-identical; a new operation resolves its effective route via host.llm.resolveRoute.
 */
export async function resolveReasoningPolicy({
  config,
  host,
  role,
  scope,
  hook,
  sourceSessionId = null,
  signal,
  previous,
} = {}) {
  const direct = config?.direct ?? {}
  const configured = direct.reasoningEffort ?? 'auto'
  const route = host?.llm?.resolveRoute
    ? await host.llm.resolveRoute({
        role,
        scope,
        hook,
        baseConfig: config,
        savedReceipt: previous ?? null,
        sourceSessionId,
        signal,
      })
    : null
  if (route?.reasoningPolicyDisabled
      || (!route?.supportsReasoningPolicy && direct.reasoningEffort === undefined && direct.thinking === undefined && !previous)) {
    return { config, route }
  }
  const protocolTag = route?.protocol ?? direct.protocol ?? null
  const policyHash = digest({ configured, thinking: direct.thinking?.type ?? null, protocol: protocolTag })
  let receipt = previous
  if (receipt) {
    if (receipt.version !== 1 || receipt.policyHash !== policyHash
        || !['enabled', 'disabled'].includes(receipt.effective?.thinking?.type)
        || (receipt.effective.reasoningEffort !== undefined && !REASONING_EFFORTS.includes(receipt.effective.reasoningEffort))) {
      fail('REASONING_POLICY_RECEIPT_CHANGED', {
        path: '/reasoningPolicy',
        reason: 'The resumed operation must retain its validated reasoning policy snapshot.',
      })
    }
  } else {
    let effort = direct.thinking?.type === 'disabled'
      ? 'off'
      : configured === 'auto'
        ? (route?.reasoningEffort == null || route?.reasoningEffort === 'auto' ? undefined : route.reasoningEffort)
        : configured
    if (effort === undefined && route?.defaultReasoningEffort != null) {
      effort = route.defaultReasoningEffort
    }
    if (effort !== undefined && !REASONING_EFFORTS.includes(effort)) {
      fail('INHERITED_REASONING_EFFORT_UNSUPPORTED', {
        path: '/direct/reasoningEffort',
        observed: effort,
        allowed: REASONING_EFFORTS,
        reason: 'The main conversation effort is not supported by the direct route; choose a supported value or an explicit override. No request was sent.',
      })
    }
    receipt = {
      version: 1,
      policyHash,
      configured,
      source: direct.thinking?.type === 'disabled' || configured !== 'auto'
        ? 'plugin-override'
        : route?.reasoningSource ?? (sourceSessionId ? 'main-conversation' : 'provider-default'),
      sourceSessionId: route?.sourceSessionId ?? sourceSessionId ?? null,
      effective: {
        thinking: { type: effort === 'off' ? 'disabled' : 'enabled' },
        ...(effort === undefined ? {} : { reasoningEffort: effort }),
      },
    }
  }
  const resolved = { ...direct, ...receipt.effective }
  if (receipt.effective.reasoningEffort === undefined) delete resolved.reasoningEffort
  return { config: { ...config, direct: resolved }, receipt: structuredClone(receipt), route }
}

export function checkUsage(usage) {
  if (usage == null) return null
  if (typeof usage !== 'object' || Array.isArray(usage)) fail('DIRECT_INVALID_USAGE')
  for (const key of ['prompt_tokens', 'completion_tokens', 'total_tokens', 'prompt_cache_hit_tokens', 'prompt_cache_miss_tokens']) {
    if (usage[key] !== undefined && (!Number.isSafeInteger(usage[key]) || usage[key] < 0)) fail('DIRECT_INVALID_USAGE')
  }
  const reasoning = usage.completion_tokens_details?.reasoning_tokens
  if (reasoning !== undefined && (!Number.isSafeInteger(reasoning) || reasoning < 0)) fail('DIRECT_INVALID_USAGE')
  return structuredClone(usage)
}

export async function measureInput(meterOrHost, payload, signal, maximum, options = {}) {
  const meter = meterOrHost?.llm?.metering ?? meterOrHost
  const measureFn = typeof meter?.measureInput === 'function'
    ? (p, s) => meter.measureInput(p, { ...options, signal: s })
    : typeof meter?.measure === 'function'
      ? (p, s) => meter.measure(p, s)
      : null
  if (!measureFn) {
    if (maximum !== undefined) fail('DIRECT_INPUT_METER_REQUIRED')
    return null
  }
  let abort
  try {
    const cancelled = signal ? new Promise((_, reject) => {
      abort = () => reject(signal.reason)
      signal.addEventListener('abort', abort, { once: true })
      if (signal.aborted) abort()
    }) : null
    const raw = cancelled
      ? await Promise.race([measureFn(payload, signal), cancelled])
      : await measureFn(payload, signal)
    signal?.throwIfAborted()
    if (raw === null || raw === undefined) {
      if (maximum !== undefined) fail('DIRECT_INPUT_METER_REQUIRED')
      return null
    }
    const result = typeof raw === 'number'
      ? { tokens: raw, method: 'exact', meterVersion: meter.version ?? meter.fingerprint?.() ?? null }
      : raw
    if (!result || !Number.isSafeInteger(result.tokens) || result.tokens < 0 || !['exact', 'estimate'].includes(result.method)) {
      fail('DIRECT_INPUT_MEASUREMENT_INVALID')
    }
    if (maximum !== undefined && (result.method !== 'exact' || result.tokens > maximum)) {
      fail(result.method === 'exact' ? 'DIRECT_INPUT_TOKEN_LIMIT' : 'DIRECT_EXACT_INPUT_MEASUREMENT_REQUIRED')
    }
    return {
      tokens: result.tokens,
      method: result.method,
      meterVersion: result.meterVersion ?? meter.version ?? meter.fingerprint?.() ?? null,
    }
  } finally {
    if (signal && abort) signal.removeEventListener('abort', abort)
  }
}
