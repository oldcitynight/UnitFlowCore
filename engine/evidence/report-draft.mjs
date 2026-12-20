// SPDX-License-Identifier: GPL-3.0-only
// A role-local editable declaration, never an execution or graph capability.
import { z } from 'zod'
import { parseModelJSON, diagnostic, located, validationBoundary, feedbackText } from 'unitflow-core/validation'
import { digest } from 'unitflow-core/graph'
import { dispositionSchema, executionReportSchema } from '../supervision-state.mjs'
import { parseExecutionDisposition } from './report-evidence.mjs'
import { bytes as utf8Bytes } from '../policies/context-budget.mjs'

export const REPORT_READ = 'dynamic_context_read_report'
export const REPORT_EDIT = 'dynamic_context_rewrite_report'
export const REPORT_SUBMIT = 'dynamic_context_submit_report'
export const REPORT_GENERATE = 'dynamic_context_generate_report'
const revision = z.number().int().nonnegative()
const editSchema = z.discriminatedUnion('op', [
  z.object({ op: z.literal('set'), path: z.string().min(1), value: z.unknown() }).strict(),
  z.object({ op: z.literal('remove'), path: z.string().min(1) }).strict(),
  z.object({ op: z.literal('replace_text'), oldText: z.string().min(1), newText: z.string() }).strict(),
])
const rewriteSchema = z.object({ expectedRevision: revision, edits: z.array(editSchema).min(1) }).strict()
const readSchema = z.union([
  z.object({ path: z.string() }).strict(),
  z.object({ start: revision, end: revision }).strict(),
])
const submitSchema = z.object({ expectedRevision: revision }).strict()
const generateSchema = z.object({ report: z.record(z.string(), z.unknown()) }).strict()
const tool = (name, description, schema, example) => ({ type: 'function', function: { name,
  description: description + '\nStandard template (replace example values):\n' + JSON.stringify(example, null, 2),
  parameters: z.toJSONSchema(schema, { target: 'draft-7' }) } })
export const reportTools = [
  tool(REPORT_READ, 'Read the current report draft only. path is a JSON Pointer (empty reads the full object); start/end read exact UTF-16 text, end exclusive. Returns revision. No filesystem access.', readSchema, { path: '/executionReport/tests/0' }),
  tool(REPORT_EDIT, 'Atomically rewrite selected report fields. expectedRevision starts at 0. set replaces/adds an object field or existing array item; /- appends an array item. remove deletes a field/item. replace_text replaces exactly one matching span, including in malformed JSON. Zero or multiple matches return an error without changing anything. Preserve all unrelated fields. This edits only this draft, not execution evidence or either graph.', rewriteSchema,
    { expectedRevision: 0, edits: [{ op: 'set', path: '/executionReport/tests/0/quote', value: 'exact recorded output' }] }),
  tool(REPORT_SUBMIT, 'Submit the current draft and end report repair without reprinting it. Shape validation runs here; original host evidence checks and independent acceptance still run afterwards. This is not acceptance or permission to execute work.', submitSchema, { expectedRevision: 1 }),
]
export const REPORT_DRAFT_INSTRUCTION = `previousSubmission 已装入当前报告草稿，初始 revision 为 0。把它作为本轮交付的底稿。先把本轮逐项反馈定位到必须更正的最小字段，核对这些字段所需的实际证据。保留其他字段的原值、引文、措辞和数组顺序。例如只退回证据编号时，只改编号；只有引文本身也被退回或与更正后的证据确实矛盾时，才改引文。已经满足的反馈直接沿用当前值。
当反馈逐条给出 path 时，将 edits 逐一对应到这些路径。能够从证据额外推导出的可选字段，保留原来的有无和值。例如一条反馈改第一项、另一条改第二项时，每项分别只动被指出的属性。工具若随后退回新的必填路径，再补该处。
用 dynamic_context_read_report 按需读取当前草稿。用 dynamic_context_rewrite_report(expectedRevision, edits) 在最小 JSON Pointer 上 set 或 remove；同一反馈涉及多处时可一起更正。只有 JSON 语法妨碍按路径编辑时才用 replace_text 精确替换一处原文。有歧义或 revision 已变就重读该处。完成后单独调用 dynamic_context_submit_report，传入当前 revision；若程序再退回具体路径，接着改这些路径。仅当前申报可编辑，证据、轨迹和图均只读。草稿工具不可用时按相同原则提交完整 JSON。申报的结构校验之后仍由独立流程验收。`
export const FORMATTED_REPORT_INSTRUCTION = `Use dynamic_context_generate_report alone to submit this role's structured output: {"report": <the exact JSON object required by this role's template>}. It validates the declaration immediately. On rejection the draft is retained with a revision and exact rejection paths. Read or rewrite only those paths using dynamic_context_read_report/dynamic_context_rewrite_report, then call dynamic_context_submit_report alone with expectedRevision. Do not regenerate the entire report merely to fix one field. Successful submission ends this role without reprinting JSON. These tools only edit this declaration; they never grant work, graph mutation or acceptance authority. The legacy final-JSON path remains supported for compatibility.`
export function standardReportTemplate(instruction) {
  const fenced = [...instruction.matchAll(/```(?:json)?\n[\s\S]*?```/g)].map(row => row[0])
  const inline = instruction.split('\n').filter(line => line.includes('模板') && line.includes('{'))
  return [...fenced, ...inline].join('\n\n') || instruction
}
const reasons = {
  REPORT_POINTER_INVALID: 'Use a JSON Pointer with / separators and ~0/~1 escapes; prototype properties are not editable.',
  REPORT_POINTER_PARENT_MISSING: 'The selected parent is not an object or array; read the draft and choose an existing parent.',
  REPORT_POINTER_MISSING: 'This selected field does not exist in the current draft.',
  REPORT_ARRAY_INDEX_INVALID: 'Use an existing zero-based array index, or /- only when appending with set.',
  REPORT_ALREADY_SUBMITTED: 'This draft has already been submitted; further edits are not accepted.',
  REPORT_READ_RANGE_INVALID: 'Read offsets must satisfy 0 <= start < end <= the current text length.',
  REPORT_STALE_REVISION: 'expectedRevision does not match the current report draft revision.',
  REPORT_SET_VALUE_REQUIRED: 'A set edit must contain value, including when the intended value is null.',
  REPORT_TEXT_NOT_FOUND: 'oldText does not occur verbatim in the current draft; read the target span first.',
  REPORT_TEXT_AMBIGUOUS: 'oldText occurs more than once; include enough neighboring text to select one span.',
  REPORT_TOOL_UNKNOWN: 'Only the report read, rewrite and submit tools are supported in this draft.',
}
const problem = (code, details = {}) => { throw located(code, { reason: reasons[code] ?? code, ...details }) }
const isThenable = value => value !== null && (typeof value === 'object' || typeof value === 'function') && typeof value.then === 'function'

function parts(pointer) {
  if (pointer === '') return []
  if (!pointer.startsWith('/') || /~(?![01])/u.test(pointer)) problem('REPORT_POINTER_INVALID', { path: pointer })
  const keys = pointer.slice(1).split('/').map(key => key.replaceAll('~1', '/').replaceAll('~0', '~'))
  if (keys.some(key => ['__proto__', 'constructor', 'prototype'].includes(key))) problem('REPORT_POINTER_INVALID', { path: pointer })
  return keys
}
function keyOf(owner, key, append = false) {
  if (!owner || typeof owner !== 'object') problem('REPORT_POINTER_PARENT_MISSING')
  if (!Array.isArray(owner)) return key
  if (append && key === '-') return owner.length
  if (!/^(0|[1-9]\d*)$/.test(key) || !Number.isSafeInteger(Number(key)) || Number(key) >= owner.length) problem('REPORT_ARRAY_INDEX_INVALID')
  return Number(key)
}
function locate(value, keys) {
  for (const key of keys) {
    const actual = keyOf(value, key)
    if (!Object.hasOwn(value, actual)) problem('REPORT_POINTER_MISSING', { segment: key })
    value = value[actual]
  }
  return value
}
const escapePtr = key => String(key).replaceAll('~', '~0').replaceAll('/', '~1')
const formatPtr = keys => keys.length ? '/' + keys.map(escapePtr).join('/') : ''
function nearestParentInfo(root, keys) {
  let cur = root
  const matched = []
  for (const key of keys) {
    if (!cur || typeof cur !== 'object') {
      return { nearestValidParent: formatPtr(matched), parentType: cur === null ? 'null' : typeof cur }
    }
    if (Array.isArray(cur)) {
      if (!/^(0|[1-9]\d*)$/.test(key) || !Number.isSafeInteger(Number(key)) || Number(key) >= cur.length) {
        return {
          nearestValidParent: formatPtr(matched),
          parentType: 'array',
          arrayLength: cur.length,
          availableIndices: cur.length ? `0..${cur.length - 1}` : 'empty (use /- with set to append)',
        }
      }
      cur = cur[Number(key)]
      matched.push(key)
    } else {
      if (!Object.hasOwn(cur, key)) {
        return {
          nearestValidParent: formatPtr(matched),
          parentType: 'object',
          availableKeys: Object.keys(cur).slice(0, 32),
        }
      }
      cur = cur[key]
      matched.push(key)
    }
  }
  return {
    nearestValidParent: formatPtr(matched),
    parentType: Array.isArray(cur) ? 'array' : cur === null ? 'null' : typeof cur,
    ...(Array.isArray(cur) ? { arrayLength: cur.length } : cur && typeof cur === 'object' ? { availableKeys: Object.keys(cur).slice(0, 32) } : {}),
  }
}
export function draftNavigation(previousSubmission, feedback = null, { maxBytes = 1400 } = {}) {
  let parsed
  try { parsed = parseExecutionDisposition(previousSubmission).value } catch {
    return { revision: 0, parseError: true, targets: [], hint: 'Draft JSON is malformed; use replace_text to repair syntax before path edits.' }
  }
  const targets = [], seen = new Set()
  const addTarget = (path, value, allowedEdits) => {
    if (seen.has(path)) return
    seen.add(path)
    const entry = {
      path,
      ...(Array.isArray(value)
        ? { type: 'array', count: value.length }
        : value && typeof value === 'object'
          ? { existingFields: Object.keys(value).slice(0, 24) }
          : { exists: value !== undefined }),
      allowedEdits,
    }
    targets.push(entry)
  }
  const feedbackPaths = []
  const collectFeedbackPaths = obj => {
    if (!obj) return
    if (typeof obj === 'string') {
      try { collectFeedbackPaths(JSON.parse(obj)); return } catch {}
      for (const m of obj.matchAll(/(?:\/submission)?(\/(?:executionReport(?:\/[A-Za-z0-9_~.-]+)*|outcome|summary|artifacts(?:\/[A-Za-z0-9_~.-]+)*|failedCallId))/g)) {
        feedbackPaths.push(m[1])
      }
      return
    }
    if (Array.isArray(obj)) { obj.forEach(collectFeedbackPaths); return }
    if (typeof obj === 'object') {
      if (typeof obj.path === 'string' && obj.path.startsWith('/')) {
        feedbackPaths.push(obj.path.replace(/^\/submission(?=\/|$)/, '') || '/')
      }
      if (Array.isArray(obj.issues)) obj.issues.forEach(collectFeedbackPaths)
      if (obj.diagnostic) collectFeedbackPaths(obj.diagnostic)
    }
  }
  collectFeedbackPaths(feedback)
  for (const rawPath of feedbackPaths) {
    if (rawPath === '/' || rawPath === '') continue
    let segs
    try { segs = parts(rawPath) } catch { continue }
    try {
      const val = locate(parsed, segs)
      const testRow = /^\/executionReport\/tests\/\d+$/.test(rawPath) && val && typeof val === 'object'
      const conflictFields = testRow ? ['callId', 'quote'].filter(k => Object.hasOwn(val, k)) : []
      const allowedEdits = testRow
        ? (conflictFields.length
          ? [`set ${rawPath}/evidence`, ...conflictFields.map(k => `remove ${rawPath}/${k}`)]
          : [`set ${rawPath}/evidence`, `set ${rawPath}/status`, `set ${rawPath}/observed`])
        : Array.isArray(val) ? [`set ${rawPath}/-`, `set ${rawPath}/<i>`, `remove ${rawPath}/<i>`]
        : [`set ${rawPath}`, `remove ${rawPath}`]
      addTarget(rawPath, val, allowedEdits)
    } catch {
      const parent = nearestParentInfo(parsed, segs)
      addTarget(rawPath, undefined, [`set ${rawPath} (nearest parent: ${parent.nearestValidParent || '/'})`])
    }
  }
  const er = parsed?.executionReport
  if (er && typeof er === 'object') {
    if (Array.isArray(er.tests)) {
      for (const [i, row] of er.tests.entries()) {
        const p = `/executionReport/tests/${i}`
        const conflicts = ['callId', 'quote'].filter(k => row && typeof row === 'object' && Object.hasOwn(row, k))
        addTarget(p, row, [
          `testId=${row?.id ?? i}`,
          `set ${p}/evidence`,
          ...(conflicts.length ? conflicts.map(k => `remove ${p}/${k}`) : []),
        ])
      }
    }
    if (Array.isArray(er.verification)) {
      addTarget('/executionReport/verification', er.verification, [
        `covered=[${er.verification.map(v => v?.requirementId).filter(Boolean).join(',')}]`,
        'set /executionReport/verification/-',
      ])
    } else {
      addTarget('/executionReport/verification', undefined, ['set /executionReport/verification'])
    }
    if (Array.isArray(er.directories)) {
      addTarget('/executionReport/directories', er.directories, ['set /executionReport/directories/-'])
    }
  }
  const trimmed = []
  let size = 32
  for (const t of targets) {
    const b = utf8Bytes(JSON.stringify(t)) + 1
    if (trimmed.length && size + b > maxBytes) break
    trimmed.push(t); size += b
  }
  return { revision: 0, targets: trimmed }
}
export function createReportDraft(previousSubmission, { requireReport = true, generate = false, template, validateResult, replayReceipts = [], batchDiagnostics } = {}) {
  const useBatch = batchDiagnostics ?? !(
    Array.isArray(replayReceipts)
    && replayReceipts.some(r => r?.result?.error && r.result.diagnostic?.issues?.every(i => i.code === undefined && i.nearestValidParent === undefined))
  )
  let text = previousSubmission, currentRevision = 0, submitted
  const history = []
  const receipts = []
  const parse = source => {
    try { return parseExecutionDisposition(source).value } catch (error) { error.code = 'REPORT_JSON_INVALID'; error.diagnostic.code = error.code; throw error }
  }
  const validateFresh = value => {
    if (validateResult) return validateResult(value)
    const result = dispositionSchema.parse(value)
    if (requireReport) validationBoundary({ path: '/executionReport' }, () => executionReportSchema.parse(result.executionReport))
    return result
  }
  const validate = (value, currentReplay) => {
    const validation = { inputHash: digest(value) }
    if (currentReplay?.validation) {
      if (currentReplay.validation.inputHash !== validation.inputHash) problem('REPORT_RECEIPT_CHANGED')
      const saved = structuredClone(currentReplay.validation)
      if (saved.rejected) {
        const err = Object.assign(new Error('REPORT_RECORDED_REJECTION'), { recordedRejection: true, validation: saved })
        throw err
      }
      return { value: structuredClone(saved.value), validation: saved }
    }
    try {
      const outcome = validateFresh(value)
      if (isThenable(outcome)) {
        return outcome.then(
          resolved => {
            validation.value = structuredClone(resolved)
            return { value: resolved, validation }
          },
          error => {
            validation.rejected = true
            error.validation = validation
            throw error
          },
        )
      }
      validation.value = structuredClone(outcome)
      return { value: outcome, validation }
    } catch (error) {
      validation.rejected = true
      error.validation = validation
      throw error
    }
  }
  const formatError = (name, error, changed, currentReplay) => {
    if (error?.recordedRejection) return structuredClone(currentReplay.result)
    return { error: error?.code ?? 'REPORT_TOOL_INVALID_ARGUMENTS', diagnostic: diagnostic(error, { stage: name }), revision: currentRevision,
      ...(error?.issues ? { fields: error.issues.map(issue => ({ path: issue.path, message: issue.message })) }
        : { message: error?.message, ...error?.details }), unchanged: !changed, draftRetained: true }
  }
  const recordReceipt = (name, raw, result, currentReplay, validation) => {
    if (generate) {
      const receipt = { name, rawArguments: raw, argumentsHash: digest(raw), result, draftHash: digest(text), revision: currentRevision, ...(validation ? { validation } : {}) }
      if (currentReplay && digest(receipt) !== digest(currentReplay)) problem('REPORT_RECEIPT_CHANGED')
      receipts.push(receipt)
    }
    return result
  }
  const completeSubmission = (name, raw, changed, currentReplay, validated) => {
    const onSuccess = ({ value, validation }) => {
      submitted = value
      const result = { revision: currentRevision, submitted: true, resultHash: digest(value), acceptance: 'PENDING_ORIGINAL_CHECKS' }
      return recordReceipt(name, raw, result, currentReplay, validation)
    }
    const onError = error => {
      const result = formatError(name, error, changed, currentReplay)
      return recordReceipt(name, raw, result, currentReplay, error?.validation)
    }
    if (isThenable(validated)) return validated.then(onSuccess, onError)
    return onSuccess(validated)
  }
  const execute = (name, raw) => {
    const currentReplay = generate ? replayReceipts[receipts.length] : undefined
    if (currentReplay && (currentReplay.name !== name || currentReplay.argumentsHash !== digest(raw))) problem('REPORT_RECEIPT_CHANGED')
    let changed = false
    try {
      if (submitted !== undefined) problem('REPORT_ALREADY_SUBMITTED')
      const parsedArguments = parseModelJSON(raw)
      const args = parsedArguments.value
      if (name === REPORT_GENERATE && generate) {
        const input = generateSchema.parse(args)
        text = JSON.stringify(input.report); currentRevision++; changed = true
        history.push({ revision: currentRevision, generated: true, sha256: digest(text) })
        const validated = validate(parse(text), currentReplay)
        return completeSubmission(name, raw, changed, currentReplay, validated)
      }
      if (name === REPORT_READ) {
        const input = readSchema.parse(args)
        if ('path' in input) {
          const parsedDraft = parse(text), keys = parts(input.path)
          try {
            const result = { revision: currentRevision, path: input.path, value: locate(parsedDraft, keys) }
            return recordReceipt(name, raw, result, currentReplay)
          } catch (error) {
            if (useBatch) {
              const hint = nearestParentInfo(parsedDraft, keys)
              error.details = { ...error.details, currentRevision, selectedReportPath: input.path, ...hint }
              const base = diagnostic(error)
              error.diagnostic = {
                ...base,
                issues: base.issues.map(issue => ({ ...issue, code: error.code, selectedReportPath: input.path, currentRevision, ...hint })),
              }
              error.message = feedbackText(error)
            }
            throw error
          }
        }
        const result = input.end <= input.start || input.end > text.length
          ? problem('REPORT_READ_RANGE_INVALID', { path: '/end', start: input.start, end: input.end, characters: text.length })
          : { revision: currentRevision, ...input, characters: text.length, text: text.slice(input.start, input.end) }
        return recordReceipt(name, raw, result, currentReplay)
      }
      if (name === REPORT_EDIT) {
        const input = rewriteSchema.parse(args)
        if (input.expectedRevision !== currentRevision) problem('REPORT_STALE_REVISION', { path: '/expectedRevision', expectedRevision: currentRevision, observed: input.expectedRevision })
        let next = text
        const failures = []
        const failedMeta = []
        const dependsOnPrior = (edit, editKeys) => {
          for (const prior of failedMeta) {
            if (prior.op === 'replace_text') return prior.index
            if (!editKeys || !prior.keys) continue
            const sharedLen = Math.min(prior.keys.length, editKeys.length)
            let common = 0
            while (common < sharedLen && prior.keys[common] === editKeys[common]) common++
            if (common === prior.keys.length) return prior.index
            if (prior.op === 'remove' && common >= Math.max(0, prior.keys.length - 1)) return prior.index
            if (prior.op === 'set' && prior.keys.at(-1) === '-' && common >= Math.max(0, prior.keys.length - 1)) return prior.index
          }
          return null
        }
        for (const [index, edit] of input.edits.entries()) {
          let parsedBefore = null, editKeys = null
          try {
            if (edit.op === 'set' && !Object.hasOwn(edit, 'value')) problem('REPORT_SET_VALUE_REQUIRED')
            if (edit.op === 'replace_text') {
              const start = next.indexOf(edit.oldText)
              if (start < 0) problem('REPORT_TEXT_NOT_FOUND')
              const second = next.indexOf(edit.oldText, start + 1)
              if (second >= 0) problem('REPORT_TEXT_AMBIGUOUS', { path: '/edits/' + index + '/oldText', offsets: [start, second] })
              next = next.slice(0, start) + edit.newText + next.slice(start + edit.oldText.length)
            } else {
              parsedBefore = parse(next)
              editKeys = parts(edit.path)
              const owner = locate(parsedBefore, editKeys.slice(0, -1))
              const key = keyOf(owner, editKeys.at(-1), edit.op === 'set')
              if (edit.op === 'set') owner[key] = structuredClone(edit.value)
              else {
                if (!Object.hasOwn(owner, key)) problem('REPORT_POINTER_MISSING')
                if (Array.isArray(owner)) owner.splice(key, 1); else delete owner[key]
              }
              next = JSON.stringify(parsedBefore)
            }
          } catch (error) {
            if (!useBatch) {
              error.details = { ...error.details, editIndex: index, ...(edit.path ? { selectedReportPath: edit.path } : {}) }
              error.diagnostic = { ...diagnostic(error), issues: diagnostic(error).issues.map(issue => ({ ...issue,
                path: '/edits/' + index + (edit.path ? '/path' : '/oldText'), ...(edit.path ? { selectedReportPath: edit.path } : {}), editIndex: index })) }
              throw error
            }
            const parentHint = parsedBefore && editKeys ? nearestParentInfo(parsedBefore, editKeys) : {}
            const dep = dependsOnPrior(edit, editKeys)
            const base = diagnostic(error)
            const mapped = base.issues.map(issue => ({
              ...issue,
              code: error.code ?? base.code,
              path: '/edits/' + index + (edit.path ? '/path' : '/oldText'),
              ...(edit.path ? { selectedReportPath: edit.path } : {}),
              editIndex: index,
              currentRevision,
              ...parentHint,
              ...(dep !== null ? { dependsOnFailedEdit: dep } : {}),
            }))
            failures.push({ error, issues: mapped, parentHint })
            failedMeta.push({ index, op: edit.op, keys: editKeys })
          }
        }
        if (failures.length) {
          const first = failures[0]
          const allIssues = failures.flatMap(item => item.issues)
          const err = first.error
          err.details = {
            ...err.details,
            editIndex: allIssues[0].editIndex,
            currentRevision,
            ...(allIssues[0].selectedReportPath ? { selectedReportPath: allIssues[0].selectedReportPath } : {}),
            ...first.parentHint,
          }
          err.diagnostic = {
            ...diagnostic(err),
            code: err.code ?? diagnostic(err).code,
            issues: allIssues,
            repair: 'Fix all listed edits against the current draft revision and resubmit the batch. The draft is unchanged.',
          }
          err.message = feedbackText(err)
          throw err
        }
        text = next; currentRevision++
        history.push({ revision: currentRevision, edits: input.edits, sha256: digest(text) })
        const result = { revision: currentRevision, sha256: digest(text), changed: input.edits.map(edit => edit.path ?? 'selected text'), submitted: false }
        return recordReceipt(name, raw, result, currentReplay)
      }
      if (name === REPORT_SUBMIT) {
        const input = submitSchema.parse(args)
        if (input.expectedRevision !== currentRevision) problem('REPORT_STALE_REVISION', { path: '/expectedRevision', expectedRevision: currentRevision, observed: input.expectedRevision })
        const validated = validate(parse(text), currentReplay)
        return completeSubmission(name, raw, changed, currentReplay, validated)
      }
      problem('REPORT_TOOL_UNKNOWN')
    } catch (error) {
      const result = formatError(name, error, changed, currentReplay)
      return recordReceipt(name, raw, result, currentReplay, error?.validation)
    }
  }
  const tools = generate ? [tool(REPORT_GENERATE, 'Generate and submit the structured output required by this role. Wrap its exact schema/template in report. Program checks run inside this call; rejection retains the draft for local rewrite. Must be called alone. Never use another role\'s template.', generateSchema, { report: {} }), ...reportTools] : reportTools
  if (generate && template) {
    tools[0].function.description += '\nHost-owned output format for this role; put the selected object inside report. Keep this format even when a Skill replaces work instructions:\n' + template
  }
  return { tools, execute, reopen: () => { submitted = undefined }, result: () => submitted, declaredDirectories: () => { try { return parse(text).executionReport?.directories?.map(row => row.path).filter(value => typeof value === 'string') ?? [] } catch { return [] } },
    snapshot: () => ({ protocol: 'report-draft-v1', baseHash: digest(previousSubmission), revision: currentRevision,
      sha256: digest(text), edits: history, ...(generate ? { receipts } : {}), ...(submitted === undefined ? {} : { submittedHash: digest(submitted) }) }) }
}
