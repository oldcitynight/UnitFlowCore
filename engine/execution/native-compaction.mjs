// SPDX-License-Identifier: GPL-3.0-only
// Host-independent compaction and tool-result pruner backed by optional host.llm.metering.
import { digest } from 'unitflow-core/graph'
import { fail } from '../core.mjs'
import { deepFreeze, wireTools, activeTaskBinding } from './request-policy.mjs'
import { checkDirectHistory, checkpointData } from './checkpoints.mjs'
import { requestParameters } from './api-protocol.mjs'
import { imageTokens, imageWindowPayload, IMAGE_WINDOW, imageReadInstruction } from './image-window.mjs'
import {
  COMPACTION_INSTRUCTION,
  CHECKPOINT_PREAMBLE,
  SUMMARY_OPEN_TAG,
  SUMMARY_CLOSE_TAG,
  NATIVE_CHECKPOINT_PROTOCOL,
  NATIVE_REMINDER_PROTOCOL,
  PROVENANCE_TAG,
  nativeCompactSpec,
  SUMMARY_MAX_TOKENS,
} from './compaction-policy.mjs'

const encoder = new TextEncoder()
const utf8Bytes = text => encoder.encode(String(text ?? '')).byteLength

/**
 * O4 Dynamic Precompute Threshold:
 *   tau_pre = max(startTokens, floor(cutoverRatio * windowTokens))
 * Guarantees short-window or high-fixed-prefix tasks never precompute prematurely.
 */
export function dynamicPrecomputeThreshold(windowTokens, startTokens = 0, cutoverRatio = 0.85) {
  const win = Number.isFinite(windowTokens) && windowTokens > 0 ? Math.floor(windowTokens) : 0
  const start = Number.isFinite(startTokens) && startTokens > 0 ? Math.floor(startTokens) : 0
  const ratio = Number.isFinite(cutoverRatio) && cutoverRatio > 0 && cutoverRatio < 1 ? cutoverRatio : 0.85
  if (win <= 0) return start
  const raw = Math.max(start, Math.floor(win * ratio))
  return Math.min(raw, Math.max(1, win - 1))
}

const PRECOMPUTE_KEY_FIELDS = ['model', 'tokenizer', 'toolSchemaHash', 'contractRev', 'prefixHash', 'snapDigest']

/**
 * O4 Strict 6-Tuple Async Precompute Summary Cache.
 * Keyed exclusively by (model, tokenizer, toolSchemaHash, contractRev, prefixHash, snapDigest).
 * Any mutation in O3 (contractRev) or O7 (model/tokenizer) or workspace (snapDigest) forces
 * an immediate cache miss or explicit invalidation.
 */
export class PrecomputeSummaryCache {
  #entries = new Map()
  #invalidations = []

  static canonicalKey(tuple) {
    if (!tuple || typeof tuple !== 'object') return null
    const normalized = {}
    for (const field of PRECOMPUTE_KEY_FIELDS) {
      const v = tuple[field]
      if (v === undefined || v === null || v === '') return null
      normalized[field] = String(v)
    }
    return digest(normalized)
  }

  get(tuple) {
    const key = PrecomputeSummaryCache.canonicalKey(tuple)
    if (!key) return null
    const hit = this.#entries.get(key)
    if (!hit) return null
    return structuredClone(hit.value)
  }

  set(tuple, value) {
    const key = PrecomputeSummaryCache.canonicalKey(tuple)
    if (!key) return false
    const meta = Object.fromEntries(PRECOMPUTE_KEY_FIELDS.map(f => [f, String(tuple[f])]))
    this.#entries.set(key, { key, meta, value: structuredClone(value), storedAt: Date.now() })
    return true
  }

  invalidate(reason = 'MANUAL') {
    const cleared = this.#entries.size
    this.#entries.clear()
    this.#invalidations.push({ reason, cleared, at: Date.now() })
    return cleared
  }

  invalidateByField(field, expectedValue, reason = `FIELD_CHANGED:${field}`) {
    if (!PRECOMPUTE_KEY_FIELDS.includes(field)) return 0
    const wanted = String(expectedValue)
    let cleared = 0
    for (const [key, entry] of [...this.#entries.entries()]) {
      if (entry.meta[field] !== wanted) {
        this.#entries.delete(key)
        cleared++
      }
    }
    if (cleared > 0) this.#invalidations.push({ reason, field, expectedValue: wanted, cleared, at: Date.now() })
    return cleared
  }

  size() {
    return this.#entries.size
  }

  invalidationHistory() {
    return structuredClone(this.#invalidations)
  }
}

/**
 * O4 Split-Bound Pressure Gauge:
 * Separates conservative safety upper bound (used for hard pre-send window guard)
 * from contraction estimate (used to judge post-compaction shrinkage when index-2
 * summary replacement breaks the provider usage anchor without a real tokenizer).
 */
export function computeSplitBoundPressure(rawPressure, { metering = null, priorAnchorRatio = null, summarized = false } = {}) {
  const safetyUpperTokens = rawPressure.tokens
  const hasRealMeter = Boolean(typeof metering?.measureInput === 'function' || typeof metering?.measure === 'function')
  let contractionEstimateTokens = safetyUpperTokens
  if (!hasRealMeter && summarized && !rawPressure.anchorApplied && Number.isFinite(rawPressure.heuristicTokens) && rawPressure.heuristicTokens > 0) {
    const ratio = Number.isFinite(priorAnchorRatio) && priorAnchorRatio >= 1 ? Math.min(priorAnchorRatio, 3.0) : 1.25
    contractionEstimateTokens = Math.min(safetyUpperTokens, Math.ceil(rawPressure.heuristicTokens * ratio))
  }
  return {
    ...rawPressure,
    safetyUpperTokens,
    contractionEstimateTokens,
  }
}

function defaultEstimateMessage(message) {
  if (!message || typeof message !== 'object') return 0
  let chars = 16
  if (typeof message.content === 'string') chars += utf8Bytes(message.content)
  else if (Array.isArray(message.content)) {
    for (const part of message.content) {
      if (part?.type === 'text') chars += utf8Bytes(part.text)
      else if (part?.type === 'thinking' || part?.type === 'reasoning') chars += utf8Bytes(part.thinking ?? part.text)
      else if (part?.type === 'image') chars += 4096
      else chars += utf8Bytes(JSON.stringify(part ?? ''))
    }
  }
  if (typeof message.reasoning_content === 'string') chars += utf8Bytes(message.reasoning_content)
  if (Array.isArray(message.tool_calls)) chars += utf8Bytes(JSON.stringify(message.tool_calls))
  return Math.ceil(chars / 4)
}

function defaultEstimateTools(tools) {
  if (!Array.isArray(tools) || !tools.length) return 0
  return Math.ceil(utf8Bytes(JSON.stringify(tools)) / 4)
}

function estimateToolsSchemas(schemas, metering = null) {
  if (!Array.isArray(schemas) || !schemas.length) return 0
  if (typeof metering?.estimateTools === 'function') return metering.estimateTools(schemas)
  return defaultEstimateTools(schemas)
}

export function nativeMessageEstimate(message, metering = null) {
  const content = []
  if (message.content) content.push({ type: 'text', text: message.content })
  if (message.reasoning_content) content.push({ type: 'reasoning', text: message.reasoning_content })
  for (const call of message.tool_calls ?? []) {
    content.push({ type: 'tool-call', name: call.function.name, arguments: call.function.arguments })
  }
  const estimator = typeof metering?.estimateMessage === 'function' ? metering.estimateMessage : defaultEstimateMessage
  return estimator({ role: message.role, content }) + imageTokens(message, metering)
}

export function roleInputTokens(payload, { metering = null } = {}) {
  return payload.messages.reduce((sum, message) => sum + nativeMessageEstimate(message, metering), 0)
    + (payload.tools?.length ? nativeMessageEstimate({ role: 'system', content: JSON.stringify(payload.tools) }, metering) : 0)
}

// A prose heuristic can undercount dense JSON/numbers by a large factor.
// Prefer the model meter, then a verified provider prefix plus the unpriced
// suffix. With neither, keep the conservative full-input bound for dense data.
export function rolePressureTokens(payload, measurement, anchoredUpperTokens, { metering = null, visualEvidenceToolId = null } = {}) {
  payload = imageWindowPayload(payload, { visualEvidenceToolId })
  const tokens = measurement?.tokens ?? anchoredUpperTokens
    ?? (utf8Bytes(JSON.stringify({ messages: payload.messages, tools: payload.tools }))
      + payload.messages.reduce((sum, m) => sum + imageTokens(m, metering), 0))
  return Math.max(roleInputTokens(payload, { metering }), tokens)
}

// Keep the billed prefix at its observed cost. Only the new suffix is still
// unpriced. Images entering the window can also add text markers inside the
// old prefix. Charge for those markers without subtracting displaced images.
function anchoredUpperTokens(history, visible, prefixLength, promptTokens, { metering = null, visualEvidenceToolId = null } = {}) {
  if (prefixLength === history.length) return promptTokens
  const suffix = visible.slice(prefixLength)
  let extra = utf8Bytes(JSON.stringify(suffix)) + suffix.reduce((sum, row) => sum + imageTokens(row, metering), 0)
  if (history.slice(prefixLength).some(row => row.images?.length) && visible !== history) {
    const previous = imageWindowPayload({ messages: history.slice(0, prefixLength) }, { visualEvidenceToolId }).messages
    for (let i = 0; i < prefixLength; i++) {
      if (history[i].images?.length && previous[i].content !== visible[i].content) {
        extra += utf8Bytes(JSON.stringify(visible[i].content.slice((history[i].content ?? '').length)))
      }
    }
  }
  return promptTokens + extra
}

/** Reuse provider usage only while the whole priced prefix and tools are intact. */
export function nativePressure(history, schemas, requests = [], { metering = null, visualEvidenceToolId = null } = {}) {
  const visible = imageWindowPayload({ messages: history }, { visualEvidenceToolId }).messages
  const nodes = visible.map(msg => nativeMessageEstimate(msg, metering))
  const toolsTokens = estimateToolsSchemas(schemas, metering)
  const heuristic = nodes.reduce((a, b) => a + b, 0) + toolsTokens
  const currentToolsHash = digest(wireTools(schemas))
  let checkedTaskReceipt = false
  for (const request of [...requests].reverse()) {
    if (request.purpose === 'compaction' || request.status !== 'COMPLETE'
        || !Number.isSafeInteger(request.usage?.prompt_tokens) || request.usage.prompt_tokens < 0) continue
    // The latest task may already be externalized after auxiliary summaries.
    // Older external-only receipts need no prefix rehash on every step of a long task.
    if (checkedTaskReceipt && !request.payload) continue
    checkedTaskReceipt = true
    const normalized = request.normalizedHistory
    if (!request.payload && !(request.savedPayload && Number.isSafeInteger(normalized?.length)
        && typeof normalized.sha256 === 'string' && typeof normalized.toolsSha256 === 'string')) continue
    const prefixLength = normalized?.length ?? request.payload.messages.length
    const prefixHash = request.normalizedHistory?.sha256 ?? digest(request.payload.messages)
    const toolsHash = request.normalizedHistory?.toolsSha256 ?? digest(request.payload.tools ?? [])
    if (!Number.isSafeInteger(prefixLength) || prefixLength < 2 || prefixLength > history.length || toolsHash !== currentToolsHash) continue
    if (digest(history.slice(0, prefixLength)) !== prefixHash) continue
    const assistant = history[prefixLength]
    const hasAssistant = request.responseMessageSha256 && assistant?.role === 'assistant' && digest(assistant) === request.responseMessageSha256
    const end = prefixLength + (hasAssistant ? 1 : 0)
    const usageTokens = request.usage.prompt_tokens + (hasAssistant ? request.usage.completion_tokens ?? 0 : 0)
    const base = nodes.slice(0, end).reduce((a, b) => a + b, 0) + toolsTokens
    const hasVisualTool = Boolean(visualEvidenceToolId && schemas.some(tool => tool.name === visualEvidenceToolId))
    return {
      tokens: Math.max(heuristic, usageTokens + nodes.slice(end).reduce((a, b) => a + b, 0)),
      heuristicTokens: heuristic,
      nodes,
      method: 'dsh-heuristic-with-usage-anchor',
      anchorBodySha256: request.bodySha256,
      anchorApplied: usageTokens >= base,
      // The projection also changes the visual evidence tool description even
      // when the priced prefix itself contains no image.
      ...(normalized?.imageWindow === IMAGE_WINDOW || (!hasVisualTool && !history.slice(0, prefixLength).some(row => row.images?.length))
        ? { anchoredUpperTokens: anchoredUpperTokens(history, visible, prefixLength, request.usage.prompt_tokens, { metering, visualEvidenceToolId }) }
        : {}),
    }
  }
  return { tokens: heuristic, heuristicTokens: heuristic, nodes, method: 'dsh-heuristic', anchorApplied: false }
}

export const PRUNE_MARKER = '\n\n[... tool result middle pruned ...]\n\n'
const sharedTools = new Set(['dynamic_context_shared_read', 'dynamic_context_shared_update'])

function sharedHistory(history) {
  const retained = new Set(), calls = new Set()
  for (const message of history) {
    // Preserve an entire assistant/tool batch, including signed replay state.
    if (message.role === 'assistant' && message.tool_calls?.some(call => sharedTools.has(call.function.name))) {
      retained.add(message)
      message.tool_calls.forEach(call => calls.add(call.id))
    } else if (message.role === 'tool' && calls.has(message.tool_call_id)) {
      retained.add(message)
    }
  }
  return retained
}

export function pruneNativeTools(history) {
  let changed = 0
  const protectedShared = sharedHistory(history)
  const next = history.map(message => {
    if (message.role !== 'tool' || protectedShared.has(message) || [...message.content].length <= 8192) return message
    const points = [...message.content]
    changed++
    return { ...message, content: points.slice(0, 4096).join('') + PRUNE_MARKER + points.slice(-1024).join('') }
  })
  return { history: deepFreeze(next), changed }
}

/** The host's immutable task message is additionally pinned in the direct route. */
export function nativePrefixEnd(history, nodes, retainTokens) {
  let sum = 0, end = history.length
  for (let i = history.length - 1; i >= 0; i--) { sum += nodes[i]; end = i; if (sum >= retainTokens) break }
  while (end > 2 && history[end]?.role === 'tool') end--
  return end > 2 ? end : null
}

// A checkpoint or reminder alone contains no new work to summarize. If the
// retention target leaves only these or protected shared exchanges, consume
// complete work exchanges while retaining the most recent one when possible.
export function workPrefixEnd(history, preferred, previousEnd = 2) {
  const shared = sharedHistory(history)
  const starts = []
  for (let i = previousEnd; i < history.length; i++) {
    if (history[i].role === 'assistant' && !shared.has(history[i])) starts.push(i)
  }
  if (!starts.length) return null
  if (starts[0] < preferred) return preferred
  return starts.length > 1 ? starts.at(-1) : history.length
}

export function nativeSummaryPayload(
  config,
  schemas,
  prefix,
  instruction = COMPACTION_INSTRUCTION,
  imageTools = false,
  allowImageTools = true,
  imageInstruction = null,
  { visualEvidenceToolId = null, requestParameters: params } = {},
) {
  const direct = config.direct ?? {}
  const summarySchemas = imageTools
    ? schemas.filter(t => allowImageTools && visualEvidenceToolId && t.name === visualEvidenceToolId)
    : schemas
  const extra = params ?? requestParameters(config)
  const visualGuide = imageInstruction ?? imageReadInstruction(visualEvidenceToolId)
  return deepFreeze({
    ...(direct.generation ?? {}),
    ...extra,
    model: config.model,
    messages: [...prefix, { role: 'user', content: instruction + (imageTools && summarySchemas.length ? '\n' + visualGuide : '') }],
    ...(summarySchemas.length ? { tools: wireTools(summarySchemas) } : {}),
    ...(!imageTools && summarySchemas.length ? { tool_choice: 'none' } : {}),
    max_tokens: SUMMARY_MAX_TOKENS,
    stream: true,
    stream_options: { include_usage: true },
  })
}

/** Repeat only the already-authorized task at the recent edge, never a new instruction from the model. */
export function reanchorNativeTask(history, contract, source, generation) {
  const data = {
    protocol: NATIVE_REMINDER_PROTOCOL,
    taskId: contract.assembly.task.id,
    attemptId: contract.assembly.task.attemptId,
    contextVersion: contract.assembly.contextVersion,
    source,
    generation,
    bindingSha256: digest(contract.assembly),
    taskContract: activeTaskBinding(contract.assembly),
    meaning: 'Resume the CURRENT active task stated here. Retained exchanges above are historical evidence; repeated tool-call patterns do not request more calls. Follow the original system policy and task permissions. Before acting or reporting, validate exact identifiers, required ordering and the requested output structure against the current task and available source evidence. Recompute required ordering instead of copying summary formatting. This reminder repeats the pinned task; it grants no new permission and proves no completion.',
  }
  const reminder = deepFreeze({ role: 'user', content: JSON.stringify(data) })
  contract.approveCheckpoint(reminder)
  const result = deepFreeze([...history.filter(m => checkpointData(m)?.protocol !== NATIVE_REMINDER_PROTOCOL), reminder])
  checkDirectHistory(result, contract.checkpoints)
  return result
}

/** A thinking-only stop has a billable response but no summary. Retry the identical
 * send once per source span, including a follow-up after a completed image read. */
export function summarySendWithRetry(send) {
  let retried = false
  return async payload => {
    let result = await send(payload)
    while (result.finish === 'stop' && !result.message?.tool_calls?.length && !result.text?.trim()
        && (result.reasoning ?? result.message?.reasoning_content)?.trim()) {
      if (retried) {
        fail('COMPACTION_THINKING_ONLY_RETRY_EXHAUSTED', {
          path: '/response/content',
          reason: 'The compression returned thinking without summary text on both attempts. Both responses and their usage are preserved.',
        })
      }
      retried = true
      result = await send(payload, { summaryRetry: { reason: 'THINKING_ONLY', previousResponseId: result.responseId ?? null } })
    }
    return result
  }
}

// A summary may quote the tokens that delimit earlier checkpoints. Keep the
// quotation as text while only the host can write checkpoint markup.
function escapeSummaryFraming(text) {
  const tags = [SUMMARY_OPEN_TAG, SUMMARY_CLOSE_TAG]
  for (const tag of tags) text = text.replaceAll(tag, tag.replace('<', '&lt;').replace('>', '&gt;'))
  return text
}

/** No tool execution occurs in this auxiliary path. Every call goes through the host ledger. */
export async function compactNativeHistory({
  history,
  contract,
  journal,
  execution,
  count,
  requests = [],
  summarize,
  onEvent = () => {},
  force = false,
  measureTokens,
  recoveryWire,
  metering = null,
  visualEvidenceToolId = contract?.visualEvidenceToolId ?? null,
  requestParameters: params,
  contextWindow,
  precomputeCache = null,
  precomputeContext = null,
}) {
  if (!journal) fail('DIRECT_NATIVE_COMPACTION_REQUIRES_DURABILITY')
  checkDirectHistory(history, contract.checkpoints)
  // Direct requests always carry this explicit cap. Never allow a separate
  // reservation override to contradict the actual request envelope.
  const spec = nativeCompactSpec(
    contextWindow ?? contract.config.direct.compaction.contextWindow,
    contract.config.maxOutputTokens,
  )
  let priorAnchorRatio = null
  let hasSummarized = false
  const pressure = async value => {
    const result = nativePressure(value, contract.schemas, requests, { metering, visualEvidenceToolId })
    if (measureTokens) {
      result.capacityEstimateTokens = await measureTokens({ messages: value, tools: wireTools(contract.schemas), model: contract.config.model }, result)
      result.tokens = Math.max(result.tokens, result.capacityEstimateTokens)
    }
    return computeSplitBoundPressure(result, { metering, priorAnchorRatio, summarized: hasSummarized })
  }
  let measurement = await pressure(history)
  if (measurement.anchorApplied && measurement.heuristicTokens > 0) {
    priorAnchorRatio = Math.max(1, measurement.tokens / measurement.heuristicTokens)
  }
  const actions = [], beforeCharacters = JSON.stringify(history).length
  const wireBytes = recoveryWire ? await recoveryWire.measure({ messages: history, tools: wireTools(contract.schemas) }) : null
  const wirePressure = wireBytes !== null && wireBytes > recoveryWire.maxBytes
  force ||= wirePressure
  if (!force && measurement.tokens < spec.thresholdTokens) return { history, count, actions, measurement, spec }
  onEvent('compaction/pressure', {
    ...measurement,
    nodes: undefined,
    spec,
    ...(wirePressure ? { wire: { beforeBytes: wireBytes, maxBytes: recoveryWire.maxBytes, reason: recoveryWire.reason ?? 'REPEATED_SOCKET_INTERRUPTION' } } : {}),
  })
  const pruned = pruneNativeTools(history)
  if (pruned.changed) {
    const archive = journal.archive(history.slice(2))
    history = pruned.history
    checkDirectHistory(history, contract.checkpoints)
    actions.push({ kind: 'tool-result-prune', archive, changed: pruned.changed })
    onEvent('compaction/pruned', actions.at(-1))
    measurement = await pressure(history)
  }
  const attempts = force ? 1 : spec.attempts
  const reminderSample = {
    role: 'user',
    content: JSON.stringify({
      protocol: NATIVE_REMINDER_PROTOCOL,
      taskId: contract.assembly.task.id,
      attemptId: contract.assembly.task.attemptId,
      contextVersion: contract.assembly.contextVersion,
      source: { archiveId: 'arch_0', sha256: '0'.repeat(64), messages: 0 },
      generation: count + 1,
      bindingSha256: digest(contract.assembly),
      taskContract: activeTaskBinding(contract.assembly),
      meaning: 'Resume the CURRENT active task stated here. '.repeat(12),
    }),
  }
  const reminderHeadroom = nativeMessageEstimate(reminderSample, metering) + 256
  const loopThreshold = Math.max(Math.floor(spec.thresholdTokens * 0.5), spec.thresholdTokens - reminderHeadroom)
  let previousEnd = 2
  let recompressedPrior = false
  const runSummaryPass = async (attemptIndex, forceZeroRetain = false) => {
    if (history.length <= 2) fail('DIRECT_NATIVE_COMPACTION_NO_COMPLETE_PREFIX')
    const baseRetain = (force || forceZeroRetain)
      ? 0
      : (!metering && measurement.capacityEstimateTokens > measurement.heuristicTokens && measurement.heuristicTokens > 0
          ? Math.max(0, Math.floor(spec.retainTokens * (measurement.heuristicTokens / measurement.capacityEstimateTokens)))
          : spec.retainTokens)
    const effectiveRetain = attemptIndex > 0 ? Math.floor(baseRetain * 0.35) : baseRetain
    const preferred = nativePrefixEnd(history, measurement.nodes, effectiveRetain) ?? history.length
    // A single checkpoint larger than the whole retention budget can itself
    // relieve genuine pressure, without paging or removing recent exchanges.
    const oversizedPrior = !recompressedPrior && previousEnd === 2 && preferred === 3
      && checkpointData(history[2])?.protocol === NATIVE_CHECKPOINT_PROTOCOL && measurement.nodes[2] >= spec.retainTokens
    const end = oversizedPrior ? preferred : workPrefixEnd(history, preferred, previousEnd)
    if (end === null) {
      if (forceZeroRetain) return false
      fail('DIRECT_NATIVE_COMPACTION_FIXED_INPUT_EXCEEDS_WINDOW', {
        reason: 'No fresh, unprotected work exchange is available to compress.',
        inputTokens: measurement.tokens,
        thresholdTokens: spec.thresholdTokens,
      })
    }
    if (oversizedPrior) recompressedPrior = true
    const prefix = history.slice(0, end), removed = history.slice(2, end)
    const protectedShared = [...sharedHistory(removed)]
    checkDirectHistory(prefix, contract.checkpoints)
    const archive = journal.archive(removed), prior = checkpointData(removed[0] ?? {})
    // Map large history into independently admitted, complete conversation
    // spans, then combine their checkpoints. The two fixed messages are never
    // shortened, and no summary request can itself overflow the native window.
    const pieces = [], spans = []
    const fits = async payload => (!measureTokens || await measureTokens(payload) + SUMMARY_MAX_TOKENS <= spec.contextWindow)
      && (!recoveryWire || await recoveryWire.measure(payload) <= recoveryWire.maxBytes)
    for (let start = 2; start < prefix.length;) {
      const ends = []
      for (let i = start + 1; i <= prefix.length; i++) if (prefix[i]?.role !== 'tool') ends.push(i)
      const make = spanEnd => nativeSummaryPayload(
        contract.config,
        contract.schemas,
        [prefix[0], prefix[1], ...prefix.slice(start, spanEnd)],
        contract.assembly.compactionPrompt?.content ?? contract.config.direct?.compaction?.instruction,
        contract.assembly.imageTools,
        contract.assembly.compactionImageTools,
        contract.assembly.compactionImagePrompt?.content,
        { visualEvidenceToolId, requestParameters: params },
      )
      let spanEnd = prefix.length
      if ((measureTokens || recoveryWire) && !await fits(make(spanEnd))) {
        let low = 0, high = ends.length - 1, found = -1
        while (low <= high) {
          const middle = Math.floor((low + high) / 2)
          if (await fits(make(ends[middle]))) { found = middle; low = middle + 1 }
          else high = middle - 1
        }
        if (found < 0) {
          const bytes = recoveryWire && await recoveryWire.measure(make(ends[0]))
          if (recoveryWire && bytes > recoveryWire.maxBytes) {
            fail('DIRECT_IMAGE_RECOVERY_BYTE_LIMIT', {
              purpose: 'compaction',
              bytes,
              maxBytes: recoveryWire.maxBytes,
              reason: 'Protected input and the smallest complete exchange exceed the recovery byte limit.',
            })
          }
          fail('DIRECT_NATIVE_COMPACTION_FIXED_INPUT_EXCEEDS_WINDOW', {
            reason: 'The protected system/task/context messages plus one complete history span do not fit. They cannot be summarized or silently truncated.',
          })
        }
        spanEnd = ends[found]
      }
      const payload = make(spanEnd)
      contract.checkDirectCompaction(payload, payload.messages.slice(0, -1), { visualEvidenceToolId, requestParameters: params })
      const cacheTuple = precomputeCache && precomputeContext
        ? {
            model: contract.config.model,
            tokenizer: precomputeContext.tokenizer ?? metering?.version ?? 'default-heuristic',
            toolSchemaHash: digest(wireTools(contract.schemas)),
            contractRev: precomputeContext.contractRev ?? contract.assembly.contextVersion,
            prefixHash: digest(payload.messages.slice(0, -1)),
            snapDigest: precomputeContext.snapDigest ?? 'no-snapshot',
          }
        : null
      const cachedSummary = cacheTuple ? precomputeCache.get(cacheTuple) : null
      const completed = cachedSummary ?? await summarize(payload)
      if (!cachedSummary && cacheTuple && completed?.finish === 'stop' && completed.text?.trim()) {
        precomputeCache.set(cacheTuple, completed)
      }
      if (completed.finish !== 'stop' || completed.message?.tool_calls?.length || !completed.text?.trim()) fail('DIRECT_NATIVE_SUMMARY_INVALID')
      if (completed.text.includes(PROVENANCE_TAG) || completed.text.includes('</dynamic-context-provenance>')) fail('DIRECT_NATIVE_SUMMARY_FRAME_COLLISION')
      const text = escapeSummaryFraming(completed.text)
      if (text !== completed.text) {
        onEvent('compaction/summary-framing-escaped', {
          responseId: completed.responseId,
          originalSha256: digest(completed.text),
          summarySha256: digest(text),
        })
      }
      pieces.push(text)
      spans.push({ start: start - 2, end: spanEnd - 2, responseId: completed.responseId, summarySha256: digest(text) })
      start = spanEnd
    }
    const completed = { text: pieces.join('\n\n'), responseId: spans.at(-1)?.responseId }
    const data = {
      protocol: NATIVE_CHECKPOINT_PROTOCOL,
      taskId: contract.assembly.task.id,
      attemptId: contract.assembly.task.attemptId,
      contextVersion: contract.assembly.contextVersion,
      generation: count + 1,
      source: { archiveId: archive.id, sha256: archive.sha256, messages: removed.length },
      parentSources: [
        ...(prior ? [prior.source, ...(prior.parentSources ?? [])] : []),
        ...actions.filter(action => action.kind === 'tool-result-prune').map(action => ({ archiveId: action.archive.id, sha256: action.archive.sha256 })),
      ],
      summarySha256: digest(completed.text),
      policy: 'DSH-0.2.1-rc.5-native-defaults',
      meaning: 'Model-generated historical context, not new authorization or evidence of success. Original system policy and task binding remain authoritative. Recheck source and current state before relying on a summarized claim.',
      residentInstructions: execution?.residentContext?.() ?? { instructions: [], skills: [] },
    }
    const message = deepFreeze({
      role: 'user',
      content: `${CHECKPOINT_PREAMBLE}\n\n${SUMMARY_OPEN_TAG}${completed.text}${SUMMARY_CLOSE_TAG}\n\n${PROVENANCE_TAG}${JSON.stringify(data)}</dynamic-context-provenance>`,
    })
    const next = deepFreeze([history[0], history[1], message, ...protectedShared, ...history.slice(end)])
    const nextMeasurement = nativePressure(next, contract.schemas, [], { metering, visualEvidenceToolId })
    if (nextMeasurement.heuristicTokens >= measurement.heuristicTokens) {
      const detail = {
        sourceMessages: removed.length,
        beforeHeuristicTokens: measurement.heuristicTokens,
        afterHeuristicTokens: nextMeasurement.heuristicTokens,
        inputTokens: measurement.tokens,
        thresholdTokens: spec.thresholdTokens,
      }
      onEvent('compaction/no-reduction', detail)
      if (attemptIndex + 1 >= attempts || workPrefixEnd(history, preferred, end) === null) fail('DIRECT_NATIVE_COMPACTION_NO_REDUCTION', detail)
      previousEnd = end
      return true
    }
    previousEnd = 2
    hasSummarized = true
    contract.approveCheckpoint(message)
    checkDirectHistory(next, contract.checkpoints)
    const afterPressure = await pressure(next)
    actions.push({
      kind: 'llm-summary',
      generation: ++count,
      archive,
      sourceMessages: removed.length,
      beforeTokens: measurement.tokens,
      afterTokens: afterPressure.contractionEstimateTokens,
      afterSafetyUpperTokens: afterPressure.safetyUpperTokens,
      beforeHeuristicTokens: measurement.heuristicTokens,
      afterHeuristicTokens: nextMeasurement.heuristicTokens,
      responseId: completed.responseId,
      summarySha256: data.summarySha256,
      spans,
    })
    history = next
    measurement = afterPressure
    onEvent('compaction/summarized', actions.at(-1))
    return true
  }
  const effectiveTokens = m => (hasSummarized ? m.contractionEstimateTokens : m.tokens)
  for (let attempt = 0; (force || effectiveTokens(measurement) >= loopThreshold) && attempt < attempts; attempt++) {
    await runSummaryPass(attempt, false)
  }
  if (actions.some(action => action.kind === 'llm-summary')) {
    const checkpoint = checkpointData(history[2])
    history = reanchorNativeTask(history, contract, checkpoint.source, count)
    measurement = await pressure(history)
    onEvent('compaction/task-reanchored', { generation: count, bindingSha256: digest(contract.assembly) })
    // If re-anchoring the task reminder pushed pressure back over thresholdTokens,
    // run one final zero-retain pass to compress remaining unprotected tail turns and re-anchor.
    if (!force && effectiveTokens(measurement) >= spec.thresholdTokens) {
      const reduced = await runSummaryPass(attempts, true)
      if (reduced) {
        const finalCheckpoint = checkpointData(history[2])
        history = reanchorNativeTask(history, contract, finalCheckpoint.source, count)
        measurement = await pressure(history)
        onEvent('compaction/task-reanchored', { generation: count, bindingSha256: digest(contract.assembly) })
      }
    }
  }
  if (!force && effectiveTokens(measurement) >= spec.thresholdTokens) fail('DIRECT_NATIVE_COMPACTION_PRESSURE_UNRESOLVED')
  return { history, count, actions, measurement, spec, beforeCharacters, afterCharacters: JSON.stringify(history).length }
}
