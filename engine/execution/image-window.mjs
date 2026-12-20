// SPDX-License-Identifier: GPL-3.0-only
// Pure, host-independent image-window & visual-evidence-batch logic.
// History keeps durable attachment references; encoded image bytes are
// materialized only at the host LLM transport boundary, never flattened into JSON prose.
import { fail } from '../core.mjs'

const encoder = new TextEncoder()
const defaultEstimateImage = () => 1024

export const IMAGE_BATCH_LIMIT = 5
export const IMAGE_WINDOW = 10

function resolveToolId(options) {
  if (typeof options === 'string') return options || null
  return options?.visualEvidenceToolId ?? null
}

export function imageReadInstruction(visualEvidenceToolId = null) {
  const toolId = resolveToolId(visualEvidenceToolId)
  const lead = toolId ? `${toolId} is a read-only visual evidence tool.` : 'The visual evidence tool is read-only.'
  return `${lead} Use file_path inside the current workspace. An image attachment allows visual inspection; a filename, hash, OCR result or text-only placeholder does not. Report an explicit capability error as a limitation, never as successful visual inspection.`
}

export const IMAGE_READ_INSTRUCTION = imageReadInstruction(null)

export function imageWindowGuide(visualEvidenceToolId = null) {
  const toolId = resolveToolId(visualEvidenceToolId)
  const callSpec = toolId ? `one ${toolId} call per file` : 'one visual evidence call per file'
  const retrySpec = toolId ? `call ${toolId} again with its file_path.` : 'call the visual evidence tool again with its file_path.'
  return `Choose images independently for the current task. Request at most ${IMAGE_BATCH_LIMIT} images in one model turn (${callSpec}). The image window holds the ${IMAGE_WINDOW} most recent image occurrences in this context. As new images enter a full window, the oldest leave it. Keep relevant observations in text. To inspect an older image again, ${retrySpec}`
}

export const IMAGE_WINDOW_GUIDE = imageWindowGuide(null)

export const imageBatchNotice = {
  error: 'READ_IMAGE_BATCH_LIMIT',
  executed: false,
  diagnostic: {
    path: '/tool_calls',
    reason: `NOT_EXECUTED: this turn already requested ${IMAGE_BATCH_LIMIT} images. In a later turn request still-needed files with fresh call IDs.`,
  },
}

export function excessImageCalls(calls, options = null) {
  const toolId = resolveToolId(options)
  if (!toolId || !Array.isArray(calls)) return new Set()
  return new Set(calls.filter(tool => tool?.function?.name === toolId).slice(IMAGE_BATCH_LIMIT).map(tool => tool.id))
}

export function describeImageTool(tool, options = null) {
  const toolId = resolveToolId(options)
  if (!toolId || tool?.name !== toolId) return tool
  const guide = imageWindowGuide(toolId)
  if (tool.description?.includes(guide)) return tool
  return { ...tool, description: [tool.description, guide].filter(Boolean).join('\n') }
}

/** Project only the outbound request. Keep the complete ordered references and tool receipts in history. */
export function imageWindowPayload(payload, options = null) {
  const toolId = resolveToolId(options)
  let excess = payload.messages.reduce((sum, message) => sum + (message.images?.length ?? 0), -IMAGE_WINDOW)
  const messages = excess <= 0 ? payload.messages : payload.messages.map(message => {
    if (excess <= 0 || !message.images?.length) return message
    const removed = Math.min(excess, message.images.length)
    excess -= removed
    const { images, ...rest } = message
    const remaining = images.slice(removed)
    const marker = '[Image window: ' + images.slice(0, removed).map(ref => ref.attachmentId).join(', ')
      + ` left the ${IMAGE_WINDOW}-image window. Re-read the original file_path to inspect it again.]`
    return {
      ...rest,
      content: [message.content, marker].filter(Boolean).join('\n'),
      ...(remaining.length ? { images: remaining } : {}),
    }
  })
  const guide = toolId ? imageWindowGuide(toolId) : null
  const tools = toolId && payload.tools?.some(entry => entry.function?.name === toolId && !entry.function.description?.includes(guide))
    ? payload.tools.map(entry => entry.function?.name === toolId ? { ...entry, function: describeImageTool(entry.function, toolId) } : entry)
    : payload.tools
  return messages === payload.messages && tools === payload.tools
    ? payload
    : { ...payload, messages, ...(tools ? { tools } : {}) }
}

export function unitAllowedTools(config, { visualEvidenceToolId = null, nativeLeafImageAvailable = false } = {}) {
  return nativeLeafImageAvailable && visualEvidenceToolId && !config.allowedTools.includes(visualEvidenceToolId)
    ? [...config.allowedTools, visualEvidenceToolId]
    : config.allowedTools
}

export function imageReference(ref) {
  if (!ref || !/^sha256:[a-f0-9]{64}$/.test(ref.attachmentId ?? '')
      || !['image/png', 'image/jpeg', 'image/webp', 'image/gif'].includes(ref.mediaType)
      || !['bytes', 'width', 'height'].every(key => Number.isSafeInteger(ref[key]) && ref[key] > 0)) {
    fail('DIRECT_IMAGE_REFERENCE_INVALID')
  }
  return structuredClone(ref)
}

export function splitImageContent(blocks) {
  if (!Array.isArray(blocks) || blocks.some(b => !['text', 'image'].includes(b.type))) {
    fail('REQUEST_NON_TEXT_CONTENT_UNSUPPORTED')
  }
  return {
    content: blocks
      .filter(b => b.type === 'text')
      .map(b => {
        if (typeof b.text !== 'string') fail('REQUEST_NON_TEXT_CONTENT_UNSUPPORTED')
        return b.text
      })
      .join(''),
    images: blocks.filter(b => b.type === 'image').map(b => imageReference(b.attachment)),
  }
}

function wireImage(block) {
  if (block?.type === 'image' && block.source?.type === 'base64' && block.source.data) return block
  const match = /^data:(image\/(?:png|jpeg|webp|gif));base64,(.+)$/.exec(block?.image_url?.url ?? '')
  return match ? { type: 'image', source: { type: 'base64', media_type: match[1], data: match[2] } } : undefined
}

function replayImages(wire) {
  const results = new Map()
  const userImages = []
  for (const row of wire?.messages ?? []) {
    if (!Array.isArray(row.content)) continue
    if (row.role === 'tool') {
      results.set(row.tool_call_id, row.content.map(wireImage).filter(Boolean))
    } else if (row.role === 'user') {
      for (const block of row.content) {
        if (block.type === 'tool_result') results.set(block.tool_use_id, (block.content ?? []).map(wireImage).filter(Boolean))
        else {
          const image = wireImage(block)
          if (image) userImages.push(image)
        }
      }
    }
  }
  return { results, userImages }
}

const failureKey = (message, ref) => JSON.stringify([message.tool_call_id, ref.attachmentId])

function withImageFailures(message, refs, rejected) {
  if (!rejected.length) return message
  const { images: _images, ...original } = message
  return {
    ...original,
    content: JSON.stringify(rejected.length === 1 ? rejected[0].value : { errors: rejected.map(row => row.value) }),
    isError: true,
    ...(refs.length ? { images: refs } : {}),
  }
}

/** Reconstruct already sealed wire images without opening live files or a provider route. */
export function replaySavedRequestImages(payload, wire, imageFailures) {
  const { results, userImages } = replayImages(wire)
  const images = new Map(), failures = new Map(imageFailures)
  let nextUserImage = 0
  const messages = payload.messages.map(message => {
    if (!message.images?.length) return message
    const toolResult = message.role === 'tool'
    const stored = toolResult ? results.get(message.tool_call_id) : userImages
    let index = toolResult ? 0 : nextUserImage
    const refs = [], rejected = []
    for (const ref of message.images.map(imageReference)) {
      const failure = toolResult && failures.get(failureKey(message, ref))
      if (failure) { rejected.push({ value: failure }); continue }
      const block = stored?.[index++]
      if (!block) fail('DIRECT_RECOVERY_HISTORY_DIVERGED', { reason: 'The saved request is missing a corresponding image block.' })
      images.set(ref.attachmentId, block)
      refs.push(ref)
    }
    if (!toolResult) nextUserImage = index
    return withImageFailures(message, refs, rejected)
  })
  return { payload: { ...payload, messages }, images }
}

export function imageBlocks(message, images) {
  return (message.images ?? []).map(raw => {
    const ref = imageReference(raw), block = images?.get(ref.attachmentId)
    if (!block) fail('DIRECT_IMAGE_NOT_MATERIALIZED')
    return structuredClone(block)
  })
}

export function roleImageResult(name, value, structuredToolErrors = false, options = null) {
  const toolId = resolveToolId(options)
  const isVisual = Boolean(toolId && name === toolId)
  const image = isVisual && !value.error && value.value?.image
  return {
    content: JSON.stringify(value),
    ...((isVisual || structuredToolErrors) && value.error ? { isError: true } : {}),
    ...(image ? { images: [imageReference(image)] } : {}),
  }
}

export function imageTokens(message, metering = null) {
  const estimate = typeof metering === 'function'
    ? metering
    : typeof metering?.estimateImage === 'function'
      ? metering.estimateImage
      : defaultEstimateImage
  return (message?.images ?? []).reduce((sum, ref) => sum + estimate(ref), 0)
}

export function imageWireByteBound(payload) {
  // Image bytes are encoded media, not text tokens. Native pixel pricing is
  // included separately by rolePressureTokens/nativeMessageEstimate.
  return encoder.encode(JSON.stringify(payload, function (key, value) {
    if (key === 'data' && this.type === 'base64' && this.media_type?.startsWith('image/')) return ''
    return key === 'url' && typeof value === 'string' && value.startsWith('data:image/')
      ? value.slice(0, value.indexOf(',') + 1)
      : value
  })).byteLength
}

export async function finishImageInspection(
  payload,
  first,
  call,
  execute,
  beforeTool,
  limitBatch = () => true,
  options = null,
) {
  const toolId = resolveToolId(options)
  let completed = first, current = payload
  while (completed.finish === 'tool_calls' && completed.message?.tool_calls?.length) {
    const results = []
    const excess = limitBatch() ? excessImageCalls(completed.message.tool_calls, toolId) : new Set()
    for (const tool of completed.message.tool_calls) {
      beforeTool?.()
      const result = excess.has(tool.id)
        ? { role: 'tool', tool_call_id: tool.id, isError: true, content: JSON.stringify(imageBatchNotice) }
        : toolId && tool.function.name === toolId
          ? await execute(tool, completed)
          : {
              role: 'tool',
              tool_call_id: tool.id,
              isError: true,
              content: JSON.stringify({
                error: 'COMPACTION_TOOL_FORBIDDEN',
                reason: 'Historical summarization may inspect image evidence only. Do not execute work or modify the task.',
                allowed: toolId ? [toolId] : [],
              }),
            }
      results.push(result)
    }
    current = { ...current, messages: [...current.messages, completed.message, ...results] }
    completed = await call(current)
  }
  return completed
}
