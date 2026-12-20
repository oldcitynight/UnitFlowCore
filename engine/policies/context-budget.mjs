// SPDX-License-Identifier: GPL-3.0-only
import { createHash } from 'node:crypto'
import { defaultWorkflowLimits } from 'unitflow-core/limits'

const encoder = new TextEncoder()

export const PRELOAD_BYTES = defaultWorkflowLimits.preloadBytes
export const DEFAULT_MATERIAL_BYTES = defaultWorkflowLimits.dynamicMaterialBytes
export const bytes = value => encoder.encode(String(value)).byteLength
const administrative = new Set(['protocol', 'revision', 'contextVersion', 'taskId', 'scopeId', 'inputHash', 'baselineHash',
  'contract', 'taskContract', 'userTaskContract', 'deliveryPresets', 'parentTopology', 'workspaceAuditSnapshot', 'auditTaintPartition', 'reviewCycle', 'task', 'instruction', 'roleInstruction', 'systemPrompt', 'userGuidance', 'originalUserGuidance',
  'originalUserTask', 'originalTask', 'runtimeSemantics', 'boundTools', 'hostAllowedTools', 'roleContracts', 'reportAccess', 'roleEvidenceAccess',
  'repairNavigation', 'sourceIndex'])
export const executionMaterial = new Set(['contexts', 'inheritedReports', 'unitBaseline', 'reworkRequest', 'interruptedWork', 'correction', 'verificationPlan', 'routeDeliveryPlan'])
export const materialLimit = config => config?.workflowLimits?.dynamicMaterialBytes ?? config?.dynamicContextMaxBytes ?? DEFAULT_MATERIAL_BYTES

function preview(value) {
  const first = Array.isArray(value) ? value[0] : value
  if (first == null) return ''
  const sample = typeof first === 'string' ? first : first.summary ?? first.objective ?? first.content ?? first.result?.summary ?? first.label ?? first.key
  return [...String(sample ?? Object.keys(first).slice(0, 6).join(', ')).slice(0, 200)].slice(0, 88).join('')
}

// The archived object includes exact serialized values. Ranges address those values without scanning other fields.
export function materialBundle(data, limit, fields) {
  if (!data || typeof data !== 'object' || Array.isArray(data)) return null
  const entries = Object.entries(data).filter(([key, value]) => value != null && (fields ? fields.has(key)
    : !administrative.has(key) && (typeof value === 'object' || typeof value === 'string')))
  if (!entries.length) return null
  const text = JSON.stringify(Object.fromEntries(entries)), size = bytes(text)
  if (size <= limit) return null
  let position = 1
  const cards = entries.map(([key, value]) => {
    const raw = JSON.stringify(value), start = position + JSON.stringify(key).length + 1
    position = start + raw.length + 1
    return { field: key, start, end: start + raw.length, ...(Array.isArray(value) ? { count: value.length } : {}), summary: preview(value) }
  })
  return { text, bytes: size, sha256: createHash('sha256').update(text).digest('hex'), cards }
}

export function materialView(data, bundle, reader, limit, withNavigation = false) {
  const projected = { ...data }
  for (const card of bundle.cards) delete projected[card.field]
  const access = { format: 'unit-context-material-v2', utf8Bytes: bundle.bytes, sha256: bundle.sha256,
    offsets: 'UTF-16', reader, fields: bundle.cards }
  if (bytes(JSON.stringify(access)) > limit) access.fields = bundle.cards.map(({ field, start, end }) => ({ field, start, end }))
  if (bytes(JSON.stringify(access)) > limit) { delete access.fields; access.summary = 'Top-level fields in one archived JSON object'; access.characters = bundle.text.length }
  if (withNavigation) {
    const navigation = {}
    const identify = rows => Array.isArray(rows) ? rows.map(row => {
      if (!row || typeof row !== 'object') return null
      const id = row.id ?? row.requirementId ?? row.taskId, source = row.source ?? row._reportIndex?.source
      return id || source ? { ...(id ? { id } : {}), ...(source ? { source } : {}),
        ...(row.revision !== undefined ? { revision: row.revision } : {}), ...(row.required !== undefined ? { required: row.required } : {}) } : null
    }).filter(Boolean) : []
    for (const { field, summary, start, end } of bundle.cards) {
      const value = data[field]
      const entries = identify(Array.isArray(value) ? value : value?.requirements ?? value?.contexts ?? value?.tests)
      if (entries.length || summary) navigation[field] = { start, end, ...(summary ? { summary } : {}), ...(entries.length ? { entries } : {}) }
    }
    const fits = () => bytes(JSON.stringify({ materialSummary: access, materialNavigation: navigation })) <= limit
    if (!fits()) for (const item of Object.values(navigation)) delete item.entries
    if (Object.keys(navigation).length && fits()) projected.materialNavigation = navigation
  }
  return { ...projected, materialSummary: access }
}

export const localSourceSchema = Object.freeze({ name: 'dynamic_context_source_read',
  description: 'Page this attempt’s sealed input by archive_id and UTF-16 offset. Use the source ID supplied in materialSummary.',
  parameters: { type: 'object', additionalProperties: false, required: ['archive_id', 'message_index'],
    properties: { archive_id: { type: 'string' }, message_index: { type: 'integer', const: 0 }, field: { type: 'string', enum: ['content'] },
      offset: { type: 'integer', minimum: 0 }, length: { type: 'integer', minimum: 1 } } } })
const RECOVERABLE_ARCHIVE_READ_CODES = new Set(['DIRECT_ARCHIVE_READ_RANGE', 'DIRECT_ARCHIVE_NOT_OWNED'])

function archiveReadDiagnostic(journal, args, code) {
  const availableArchives = journal?.archives ? [...journal.archives.keys()] : []
  let messageCount = null
  let totalCharacters = null
  if (code === 'DIRECT_ARCHIVE_READ_RANGE' && typeof args?.archive_id === 'string' && journal?.archives?.has(args.archive_id)) {
    try {
      const archive = journal.loadArchive(args.archive_id)
      messageCount = Array.isArray(archive?.messages) ? archive.messages.length : null
      const idx = args?.message_index
      const field = args?.field ?? 'content'
      if (Number.isSafeInteger(idx) && idx >= 0 && messageCount !== null && idx < messageCount
          && ['content', 'tool_calls', 'reasoning_content'].includes(field)) {
        const msg = archive.messages[idx]
        const source = field === 'tool_calls' ? JSON.stringify(msg.tool_calls ?? []) : msg[field] ?? ''
        if (typeof source === 'string') totalCharacters = source.length
      }
    } catch {}
  }
  return {
    archive_id: args?.archive_id ?? null,
    message_index: args?.message_index ?? null,
    field: args?.field ?? 'content',
    offset: args?.offset ?? 0,
    length: args?.length ?? 4096,
    ...(messageCount !== null ? { messageCount, validMessageIndexRange: messageCount > 0 ? [0, messageCount - 1] : [] } : {}),
    ...(totalCharacters !== null ? { totalCharacters, validOffsetRange: [0, totalCharacters] } : {}),
    ...(code === 'DIRECT_ARCHIVE_NOT_OWNED' ? { availableArchives } : {}),
    hint: code === 'DIRECT_ARCHIVE_NOT_OWNED'
      ? 'Use an archive_id returned by dynamic_context_source_search or materialSummary in this attempt.'
      : 'Check message_index (must be within validMessageIndexRange) and offset (must be within validOffsetRange). Use dynamic_context_source_search to locate exact coordinates.',
  }
}

export function safeReadArchiveSource(journal, args) {
  try {
    return journal.readSource(args)
  } catch (err) {
    if (RECOVERABLE_ARCHIVE_READ_CODES.has(err?.code)) {
      return { error: err.code, isError: true, meta: archiveReadDiagnostic(journal, args, err.code) }
    }
    throw err
  }
}

export function safeSearchArchiveSources(journal, args) {
  try {
    return journal.searchSources(args)
  } catch (err) {
    if (err?.code === 'EVIDENCE_SEARCH_ARGUMENT') {
      return { error: err.code, isError: true, meta: err.detail ?? { message: err.message } }
    }
    throw err
  }
}

export function readLocalSource(journal, assembly, args) {
  if (args.archive_id !== assembly.materialSummary?.reader.arguments.archive_id || args.message_index !== 0 || (args.field ?? 'content') !== 'content')
    return { isError: true, content: [{ type: 'text', text: 'SOURCE_OUTSIDE_CURRENT_ATTEMPT' }] }
  const value = safeReadArchiveSource(journal, args)
  if (value?.isError && typeof value.error === 'string') {
    return { isError: true, error: value.error, meta: value.meta, content: [{ type: 'text', text: JSON.stringify(value) }] }
  }
  return { isError: false, value, content: [{ type: 'text', text: JSON.stringify(value) }] }
}

function sourceKey(owner, sha) {
  if (!/^[a-f0-9]{64}$/.test(sha) || !/^controller$|^planner-[a-f0-9-]+$/.test(owner)) throw new Error('MATERIAL_SOURCE_INVALID')
  return `context-material/${owner}/${sha}.json`
}
function blobsFor(runner) {
  const blobs = runner?.host?.storage?.blobs ?? runner?.storage?.blobs ?? runner?.blobs
  if (!blobs) throw new Error('MATERIAL_BLOB_STORE_REQUIRED')
  return blobs
}
export function boundedSnapshot(runner, owner, data, tool, fields, limit = materialLimit(runner?.config)) {
  const bundle = materialBundle(data, limit, fields)
  if (!bundle) return data
  const blobs = blobsFor(runner)
  const key = sourceKey(owner, bundle.sha256)
  if (!blobs.exists(key)) {
    try { blobs.writeBytes(key, encoder.encode(bundle.text), { exclusive: true }) }
    catch (err) { if (err?.code !== 'EEXIST') throw err }
  }
  const reader = { tool, arguments: { source: bundle.sha256, offset: 0, length: 1024 } }
  return materialView(data, bundle, reader, limit)
}
export function readSnapshot(runner, owner, { source, offset = 0, length = 4096 }) {
  const blobs = blobsFor(runner)
  const key = sourceKey(owner, source)
  if (!blobs.exists(key)) throw new Error('MATERIAL_SOURCE_OUTSIDE_ROLE')
  const text = blobs.readText(key)
  if (createHash('sha256').update(text).digest('hex') !== source) throw new Error('MATERIAL_SOURCE_CHANGED')
  if (!Number.isSafeInteger(offset) || offset < 0 || offset > text.length || !Number.isSafeInteger(length) || length < 1)
    throw new Error('MATERIAL_PAGE_RANGE')
  const end = Math.min(offset + length, text.length)
  return { sha256: source, offset, end, text: text.slice(offset, end), nextOffset: end < text.length ? end : null }
}
