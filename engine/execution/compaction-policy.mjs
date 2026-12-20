// SPDX-License-Identifier: MIT
// Copyright (c) 2026 DeepSeek. Adapted from DSH 0.2.1-rc.5 summarizer.ts.
// Keep instruction and framing byte-identical.
import presets from '../policies/context-templates.json' with { type: 'json' }

export const SUMMARY_OPEN_TAG = '<compacted-summary>'
export const SUMMARY_CLOSE_TAG = '</compacted-summary>'

/**
 * The summarization directive, delivered as the FINAL user message after the
 * replayed conversation rather than as a distinct summarizer system prompt.
 * Keeping the conversation's own system prompt, tools, and message prefix in
 * front of it makes the auxiliary call a genuine prefix of the last routed
 * request, so the provider's KV cache is reused instead of invalidated.
 */
export const COMPACTION_INSTRUCTION = presets.COMPACTION_INSTRUCTION

/** Framing that makes the replacement user message established context. */
export const CHECKPOINT_PREAMBLE =
  'This is an automatically generated checkpoint condensing an earlier span of the conversation to free up context. Treat the captured context as established background and build on it without restating it. Continue the task directly from the messages that follow, without acknowledging this checkpoint.'

export const NATIVE_CHECKPOINT_PROTOCOL = 'direct-dsh-native-checkpoint-v1'
export const NATIVE_REMINDER_PROTOCOL = 'direct-dsh-native-task-reminder-v1'
export const PROVENANCE_TAG = '<dynamic-context-provenance>'
export const SUMMARY_MAX_TOKENS = 65536

// Capacity admission is independent of enabling automatic compression.
// Unknown third-party models need an explicit window; never assume their size.
export function directContextWindow(config, route = null) {
  return config?.direct?.compaction?.contextWindow
    ?? config?.direct?.contextWindow
    ?? route?.contextWindow
    ?? null
}

export function nativeCompactSpec(contextWindow, reservedCompletionTokens) {
  const pressure = contextWindow - reservedCompletionTokens - 65536
  const thresholdTokens = Math.floor(Math.min(contextWindow * 0.8, pressure))
  const retainTokens = Math.floor((contextWindow - reservedCompletionTokens) * 0.16)
  if (!Number.isSafeInteger(contextWindow) || !Number.isSafeInteger(reservedCompletionTokens)
      || reservedCompletionTokens < 0 || retainTokens < 0 || retainTokens >= thresholdTokens) {
    throw new Error('DIRECT_NATIVE_COMPACTION_INVALID_CAPACITY')
  }
  return Object.freeze({
    contextWindow,
    reservedCompletionTokens,
    thresholdTokens,
    retainTokens,
    maxTokens: SUMMARY_MAX_TOKENS,
    attempts: 2,
  })
}
