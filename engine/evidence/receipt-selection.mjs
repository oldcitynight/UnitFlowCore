// SPDX-License-Identifier: GPL-3.0-only
import { z } from 'zod'
import { digest } from 'unitflow-core/graph'
import { parseModelJSON, located, diagnostic } from 'unitflow-core/validation'
import { bytes as utf8Bytes } from '../policies/context-budget.mjs'
export const RECEIPT_TOOL = 'dynamic_context_select_receipt'
const isSplitSurrogate = (text, n) => n > 0 && n < text.length && /[\uD800-\uDBFF]/.test(text[n - 1]) && /[\uDC00-\uDFFF]/.test(text[n])
export function safeExcerpt(text, start = 0, maxLength = 220) {
  if (typeof text !== 'string' || !text.length) return { start: 0, end: 0, text: '' }
  let from = Math.max(0, Math.min(start, text.length - 1))
  if (isSplitSurrogate(text, from)) from = Math.max(0, from - 1)
  let to = Math.min(text.length, from + Math.max(1, maxLength))
  if (isSplitSurrogate(text, to)) to = to > from + 1 ? to - 1 : Math.min(text.length, to + 1)
  if (to <= from && from > 0) {
    from = Math.max(0, from - 1)
    if (isSplitSurrogate(text, from)) from = Math.max(0, from - 1)
    to = Math.min(text.length, from + 2)
    if (isSplitSurrogate(text, to)) to = Math.min(text.length, to + 1)
  }
  return { start: from, end: to, text: text.slice(from, to) }
}
export function buildReceiptNavigation(facts, previousSubmission = null, feedback = null, { maxBytes = 2600, maxExcerpt = 200 } = {}) {
  if (!facts || !Array.isArray(facts.tools)) return { receipts: [], omitted: 0 }
  const catalog = receiptCatalog(facts)
  if (!catalog.length) return { receipts: [], omitted: 0 }
  const mentionedCallIds = new Set()
  const keywords = []
  try {
    const parsed = typeof previousSubmission === 'string' ? parseModelJSON(previousSubmission).value : previousSubmission
    if (typeof parsed?.failedCallId === 'string') mentionedCallIds.add(parsed.failedCallId)
    for (const row of parsed?.executionReport?.tests ?? []) {
      if (typeof row?.callId === 'string') mentionedCallIds.add(row.callId)
      if (typeof row?.id === 'string' && row.id.length >= 3) keywords.push(row.id)
    }
  } catch {}
  const feedbackStr = typeof feedback === 'string' ? feedback : feedback ? JSON.stringify(feedback) : ''
  for (const row of catalog) {
    if (feedbackStr && row.callId && feedbackStr.includes(row.callId)) mentionedCallIds.add(row.callId)
  }
  const scored = catalog.map((row, index) => {
    let priority = 0
    if (mentionedCallIds.has(row.callId)) priority += 100
    if (row.outcome === 'RETURNED') priority += 10
    if (/(?:bash|shell|exec|diff|status|test)/i.test(row.name ?? '')) priority += 5
    return { row, index, priority }
  })
  scored.sort((a, b) => b.priority - a.priority || b.index - a.index)
  const receipts = []
  let usedBytes = 2
  for (const { row } of scored) {
    let start = 0
    if (row.text.length > maxExcerpt) {
      for (const kw of keywords) {
        const hit = row.text.indexOf(kw)
        if (hit >= 0) { start = Math.max(0, hit - 32); break }
      }
    }
    const entry = {
      id: row.id,
      callId: row.callId,
      name: row.name,
      outcome: row.outcome,
      sourceSha256: row.sourceSha256,
      characters: row.text.length,
      ...(row.text.length ? { excerpt: safeExcerpt(row.text, start, maxExcerpt) } : {}),
    }
    const entryBytes = utf8Bytes(JSON.stringify(entry)) + 1
    if (receipts.length && usedBytes + entryBytes > maxBytes) continue
    if (!receipts.length && entryBytes > maxBytes && entry.excerpt) {
      entry.excerpt = safeExcerpt(row.text, start, Math.max(32, Math.floor(maxExcerpt / 3)))
    }
    receipts.push(entry)
    usedBytes += utf8Bytes(JSON.stringify(entry)) + 1
  }
  return { receipts, omitted: catalog.length - receipts.length }
}
export const receiptText = content => typeof content === 'string' ? content : Array.isArray(content)
  ? content.map(row => typeof row?.text === 'string' ? row.text : JSON.stringify(row)).join('\n') : JSON.stringify(content)
export function receiptCatalog(facts) {
  return facts.tools.filter(row => row.outcome !== 'NOT_RUN').map(row => {
    const text = receiptText(row.content), sourceSha256 = digest(text)
    return { ...row, text, sourceSha256, id: 'receipt_' + digest({ scope: row.receiptScope ?? facts.trace?.sha256,
      callId: row.callId, sourceSha256, name: row.name }) }
  })
}
const listSchema = z.object({ query: z.string().optional(), offset: z.number().int().nonnegative().default(0) }).strict()
const selectSchema = z.object({ id: z.string(), sourceSha256: z.string(), start: z.number().int().nonnegative(), end: z.number().int().positive() }).strict()
const schema = z.union([listSchema, selectSchema])
export const receiptTool = { type: 'function', function: { name: RECEIPT_TOOL,
  description: 'Find immutable receipts supplied to this report repair, then select an exact UTF-16 span. List template {"query":"test","offset":0}. Selection template {"id":"receipt_actual","sourceSha256":"actual hash","start":0,"end":20}. List returns 20 indexed previews and nextOffset; search includes full text. Selection returns evidence to set on executionReport.tests[i].evidence with the report rewrite tool. The host resolves callId and quote; do not retype them. No work execution, foreign attempts, filesystem reads or approval.',
  parameters: z.toJSONSchema(schema, { target: 'draft-7' }) } }
export function bindReceipt(binding, facts, at = '/evidence') {
  const rows = receiptCatalog(facts).filter(row => row.id === binding.id)
  if (rows.length !== 1 || rows[0].sourceSha256 !== binding.sourceSha256) throw located('RECEIPT_BINDING_SOURCE', {
    path: at + '/id', reason: 'Select a unique source in this attempt chain with its exact hash. Cross-task, ambiguous or changed sources are not accepted.' })
  const row = rows[0], { start, end } = binding
  const splits = n => n > 0 && n < row.text.length && /[\uD800-\uDBFF]/.test(row.text[n - 1]) && /[\uDC00-\uDFFF]/.test(row.text[n])
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start < 0 || end <= start || end > row.text.length || splits(start) || splits(end))
    throw located('RECEIPT_BINDING_RANGE', { path: at, reason: 'Use a nonempty UTF-16 range inside the source, without splitting surrogate pairs.', characters: row.text.length })
  return { callId: row.callId, quote: row.text.slice(start, end), sourceSha256: row.sourceSha256, start, end, receiptScope: row.receiptScope }
}
export function createReceiptSelector(facts) {
  facts = structuredClone(facts)
  return { tools: [receiptTool], execute(raw) {
    try {
      const args = schema.parse(parseModelJSON(raw).value)
      if ('id' in args) return { evidence: args, resolved: bindReceipt(args, facts), qualification: 'Exact recorded observation, not semantic approval or proof that omitted output is irrelevant.' }
      const rows = receiptCatalog(facts).filter(row => !args.query || [row.callId, row.name, row.text].some(value => value.includes(args.query)))
      return { total: rows.length, nextOffset: args.offset + 20 < rows.length ? args.offset + 20 : null,
        receipts: rows.slice(args.offset, args.offset + 20).map(row => ({ id: row.id, callId: row.callId, name: row.name, sourceSha256: row.sourceSha256,
          characters: row.text.length, preview: row.text.slice(0, 400), matchStart: args.query ? row.text.indexOf(args.query) : 0 })) }
    } catch (error) { return { error: error.code ?? 'RECEIPT_SELECTION_INVALID', diagnostic: diagnostic(error, { stage: RECEIPT_TOOL }) } }
  } }
}
