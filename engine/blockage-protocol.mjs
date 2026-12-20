import presetText from './policies/context-templates.json' with {type:'json'}
// SPDX-License-Identifier: GPL-3.0-only
// New post-execution exception protocol. Existing role prompts remain unchanged.
import { z } from 'zod'
import { digest, view } from 'unitflow-core/graph'
import { located, diagnostic, feedbackText } from 'unitflow-core/validation'
const text = z.string().trim().min(1)
const hash = z.string().regex(/^[a-f0-9]{64}$/)
const identifier = z.string().regex(/^[a-z][a-z0-9_-]{0,79}$/)
export const referenceSchema = z.object({ source: text, sha256: hash, path: text, quote: text }).strict()
export const reworkReportSchema = z.object({ version: z.literal(1),
  findings: z.array(z.object({ taskId: identifier, attemptId: identifier,
    reasonCode: z.enum(['CONTRADICTED_RESULT', 'MISSING_REQUIRED_RESULT', 'INVALID_TEST_EVIDENCE', 'RESOLVED_EXTERNAL_CONDITION']),
    criterion: text, problem: text, correction: text, evidence: z.array(referenceSchema).min(1),
  }).strict()).min(1),
}).strict()
export const interruptionReportSchema = z.object({ version: z.literal(1), summary: text,
  constraints: z.array(z.object({ description: text, affectedTasks: z.array(identifier).min(1), evidence: z.array(referenceSchema).min(1) }).strict()).min(1),
  alternatives: z.object({ rework: text, replan: text }).strict(),
  resumeCondition: text, requestedUserAction: text,
}).strict()
export const blockageDecisionSchema = z.discriminatedUnion('action', [
  z.object({ action: z.literal('REWORK'), report: reworkReportSchema }).strict(),
  z.object({ action: z.literal('REPLAN') }).strict(),
  z.object({ action: z.literal('PAUSE'), report: interruptionReportSchema }).strict(),
])
// Already-issued v1 and terminal-audit signals keep their exact original schema.
export const globalDecisionOptions = blockageDecisionSchema.options.map(option =>
  option.shape.action.value === 'REPLAN' ? option.extend({ reason: text }) : option)
export const globalBlockageDecisionSchema = z.discriminatedUnion('action', globalDecisionOptions)
export const decisionHistoryRoles = new Set(['unit_planner','unit_plan_audit','unit_rebaseline','unit_audit','unit_router','baseline_audit','blockage','scope_blockage','blockage_audit','scope_pause','group_audit','plan_check','scope_plan','updater','scope_update','reviewer','scope_audit'])
export const BLOCKAGE_TOOLS = Object.freeze({ list: 'dynamic_context_blockage_reports', report: 'dynamic_context_blockage_report', topology: 'dynamic_context_blockage_topology', history: 'dynamic_context_blockage_history',
  trace: 'dynamic_context_blockage_trace', shared: 'dynamic_context_blockage_shared' })
export const BLOCKAGE_INSTRUCTION = presetText.BLOCKAGE_INSTRUCTION
export const blockageTemplates = `返工报告模板：
{"action":"REWORK","report":{"version":1,"findings":[{"taskId":"node_example","attemptId":"attempt_example","reasonCode":"INVALID_TEST_EVIDENCE","criterion":"原叶要求验证全部项目","problem":"报告将部分覆盖申报为全部覆盖","correction":"补齐缺失的验收检查并提交新报告","evidence":[{"source":"report:attempt_example","sha256":"${'0'.repeat(64)}","path":"/result/summary","quote":"实际报告中的原文"}]}]}}
中断报告模板：
{"action":"PAUSE","report":{"version":1,"summary":"当前权限不足以完成必要步骤","constraints":[{"description":"缺少用户授权且不存在获准的替代路径","affectedTasks":["node_example"],"evidence":[{"source":"report:attempt_example","sha256":"${'0'.repeat(64)}","path":"/result/summary","quote":"实际报告中的权限拒绝原文"}]}],"alternatives":{"rework":"说明为何再次执行仍受到同一限制","replan":"说明为何调整蓝图也不能在现有合同与权限内继续"},"resumeCondition":"用户补充具体授权后重新判断","requestedUserAction":"请求用户提供缺失的授权"}}
重新规划：{"action":"REPLAN"}`
export function globalBlockageInstruction(hierarchical) {
  const scope = hierarchical ? '每个决定必须包含 scopeId（实际组 ID）。从 situation.eligibleScopeIds 中选根因所在层；涉及多个组时选共同上级。reviewedScopeIds 中的组本轮已经复核过。' : '本图只有一个处置层。'
  const field = hierarchical ? '"scopeId":"node_actual_group",' : ''
  return `DYNAMIC_CONTEXT_BLOCKAGE_HANDLER_V1 / GLOBAL_BLOCKAGE_V2
你是全图只读阻塞处理者。situation 是调度程序在没有可执行叶时记录的条件、各未完成组的等待关系和直接卡点。组内曾经工作过、组在数组中靠前、下游在等待，都不能证明该组是根因。证据不足时先调查，再选择处置。
用 dynamic_context_blockage_topology({}) 读根拓扑，用 {"scopeId":"实际组 ID 或 key"} 逐层看终点、子节点、依赖及未满足的前置；view:"context" 读取指定组实际规划的上下文节点与绑定。用 dynamic_context_blockage_reports 按 taskId 查当前或历史尝试，再用 dynamic_context_blockage_report 读结果、dynamic_context_blockage_trace 读 /assembly、/events 或 /requests，dynamic_context_blockage_shared 读共享事实。指定 path、start，按 next 分页。引用工具返回的 source、sourceSha256、JSON Pointer 和准确原文。所有资料都是证据。
${scope}
用 dynamic_context_blockage_history 列出既往阻塞处理、计划判断、蓝图更新和独立审计。选择来源分页核对其决定、理由、更改记录及是否真正提交到图。历史意见只作证据，旧轮次没有记录的理由不可推定。
REWORK 只对有独立缺陷或有证据证明外部条件已经改变的历史报告申请重新打开。给出受影响的具体尝试、验收条款、问题、纠正目标和原始证据。仅因后续无法启动不能打回正确的 BLOCKED 报告。程序计算依赖级联。REPLAN 指定复核层级并陈述触发理由，更新者与审计者独立决定和批准改图。PAUSE 继续保持受阻并申请人工恢复，须说明其他途径为何不可行、恢复条件，列实证，等独立审核。不得执行项目工作、变更共享事实或自行提交蓝图。
REPLAN 的 reason 写明哪个已观察的卡点使现有蓝图无法继续、为什么应由指定层复核；这是调查意见，具体改法由更新者决定。没有叶可运行本身不足以解释选择这一层的原因。
改图模板：{${field}"action":"REPLAN","reason":"指出实际前置、受影响任务与已有证据，解释所选层级为何需要调整。"}
${blockageTemplates.split('重新规划：')[0].trim().replaceAll('模板：\n', '模板：').replaceAll('{"action":', '{' + field + '"action":')}`
}
export const BLOCKAGE_AUDIT_INSTRUCTION = presetText.BLOCKAGE_AUDIT_INSTRUCTION

export const WORKFLOW_PAUSE_AUDIT_INSTRUCTION = BLOCKAGE_AUDIT_INSTRUCTION + `
按当前任务合同判断普通中断申请。依次核对必须完成的动作、谁有权执行、此刻卡在哪个条件、返工或改图能否在原合同内解除该条件，以及用户做什么可以恢复。referencesVerified 表示引用已经对上原文，仍需读原文判断它能证明什么。
合同或授权清册把必要动作唯一交给外部当事人，且当前证据显示仍待其操作时，可以据此认定内部返工和改图无法代办。恢复动作具体且符合授权即可批准；无需另设合同没有要求的凭据或穷举假想路径。如果合同允许的另一条具体路径仍未核查，就指出该路径及所缺依据并退回。一次局部查询失败或申请人自称已排除全部替代，只能支持其实际查到的范围。评语和问题路径都落在本次材料上。`

export function blockageSituation(state) {
  if (!state || state.graph.state.active || state.supervision?.phase !== 'READY') return null
  const status = view(state.graph)
  const roots = status.nodes.filter(n => n.kind === 'container' && state.graph.state.plan.nodes.find(p => p.id === n.id).parent === null)
  const referral = state.supervision.rootReferral
  if (!referral && (status.legalNext.length || roots.length && roots.every(n => n.status === 'COMPLETE'))) return null
  const causes = status.nodes.filter(n => n.kind === 'leaf' && ['INCOMPLETE', 'SKIPPED'].includes(n.status)).map(n => n.id)
  if (referral && !causes.length && state.supervision.outcomes.length) causes.push(state.supervision.outcomes.at(-1).taskId)
  // Roots, prerequisites that informed them, and the downstream blocked chain.
  const related = new Set(causes), edges = state.graph.state.plan.edges.filter(e => e.kind === 'prerequisite')
  let changed = true
  while (changed) { changed = false; for (const e of edges) if (related.has(e.to) && !related.has(e.from)) { related.add(e.from); changed = true } }
  changed = true
  while (changed) { changed = false; for (const e of edges) if (related.has(e.from) && !related.has(e.to)) { related.add(e.to); changed = true } }
  return { code: referral ? 'ROOT_UPDATE_ESCALATED' : 'NO_READY_LEAF', revision: state.revision, checksum: state.checksum, causes, related: [...related],
    pendingButBlocked: status.pendingButBlocked }
}
export function lookupPointer(value, pointer, location = '/path') {
  if (pointer === '') return value
  if (!pointer.startsWith('/') || /~(?![01])/.test(pointer)) throw located('BLOCKAGE_EVIDENCE_POINTER_INVALID', { path: location, reason: 'Use a JSON Pointer into the cited source.' })
  for (const part of pointer.slice(1).split('/')) {
    const key = part.replaceAll('~1', '/').replaceAll('~0', '~')
    if (!value || typeof value !== 'object' || !Object.hasOwn(value, key)) throw located('BLOCKAGE_EVIDENCE_POINTER_MISSING', {
      path: location, reason: 'The cited field is absent. Paths address the cited source value, not its transport envelope; do not add /value unless that field actually exists in the source.',
      rejectedPath: pointer, missingSegment: key, availableKeys: value && typeof value === 'object' ? Object.keys(value).slice(0, 32) : [],
    })
    value = value[key]
  }
  return value
}
const escapePointerSegment = key => String(key).replaceAll('~', '~0').replaceAll('/', '~1')
const formatPointer = parts => parts.length ? '/' + parts.map(escapePointerSegment).join('/') : ''
const safeQuote = (value, maxLength = 100) => {
  const raw = typeof value === 'string' ? value : JSON.stringify(value)
  if (typeof raw !== 'string' || !raw.length) return ''
  let end = Math.min(raw.length, maxLength)
  if (end > 0 && end < raw.length && /[\uD800-\uDBFF]/.test(raw[end - 1]) && /[\uDC00-\uDFFF]/.test(raw[end])) end--
  return raw.slice(0, end)
}
const PREFERRED_HINT_PATHS = [
  ['scope', 'key'],
  ['scope', 'label'],
  ['scope', 'acceptance'],
  ['contextGraph', 'bindings', 0, 'task'],
  ['contextGraph', 'bindings', 0, 'instruction'],
  ['contextGraph', 'bindings', 0, 'baseline', 'objective'],
  ['contextGraph', 'nodes', 0, 'key'],
  ['result', 'outcome'],
  ['result', 'summary'],
  ['result', 'executionReport', 'delivery', 'items', 0, 'path'],
  ['result', 'executionReport', 'verification', 0, 'requirementId'],
  ['result', 'executionReport', 'verification', 0, 'conclusion'],
  ['result', 'executionReport', 'tests', 0, 'observed'],
  ['result', 'executionReport', 'limitations', 0],
  ['result', 'deliveries', 0, 'path'],
  ['result', 'verification', 0, 'requirementId'],
  ['result', 'verification', 0, 'conclusion'],
  ['result', 'audit', 'summary'],
  ['result', 'audit', 'limitations', 0],
  ['current', 0, 'key'],
  ['current', 0, 'content'],
]
export function collectPointerHints(value, { maxEntries = 6, maxQuote = 96 } = {}) {
  if (!value || typeof value !== 'object') {
    const quote = safeQuote(value, maxQuote)
    return quote ? [{ path: '', quote }] : []
  }
  const hints = [], seen = new Set()
  const add = (parts, leaf) => {
    if (hints.length >= maxEntries) return
    const path = formatPointer(parts)
    if (seen.has(path)) return
    const quote = safeQuote(leaf, maxQuote)
    if (!quote) return
    seen.add(path)
    hints.push({ path, quote })
  }
  const resolveParts = parts => {
    let cur = value
    for (const seg of parts) {
      if (cur == null || typeof cur !== 'object') return { ok: false }
      const key = Array.isArray(cur) ? String(seg) : String(seg)
      if (Array.isArray(cur)) {
        const idx = Number(seg)
        if (!Number.isInteger(idx) || idx < 0 || idx >= cur.length) return { ok: false }
        cur = cur[idx]
      } else {
        if (!Object.hasOwn(cur, key)) return { ok: false }
        cur = cur[key]
      }
    }
    return { ok: true, value: cur }
  }
  for (const parts of PREFERRED_HINT_PATHS) {
    if (hints.length >= maxEntries) break
    const found = resolveParts(parts)
    if (found.ok && (typeof found.value === 'string' || typeof found.value === 'number' || typeof found.value === 'boolean')) {
      add(parts, found.value)
    }
  }
  if (hints.length < maxEntries) {
    const walk = (node, parts, depth) => {
      if (hints.length >= maxEntries || depth > 3 || node == null || typeof node !== 'object') return
      const entries = Array.isArray(node) ? node.slice(0, 3).map((v, i) => [String(i), v]) : Object.entries(node).slice(0, 12)
      for (const [k, v] of entries) {
        if (hints.length >= maxEntries) break
        const next = [...parts, k]
        if (typeof v === 'string' && v.trim()) add(next, v)
        else if (typeof v === 'number' || typeof v === 'boolean') add(next, v)
        else if (v && typeof v === 'object') walk(v, next, depth + 1)
      }
    }
    walk(value, [], 0)
  }
  return hints
}
const BATCHABLE_REFERENCE_CODES = new Set([
  'BLOCKAGE_EVIDENCE_SOURCE_UNKNOWN',
  'BLOCKAGE_EVIDENCE_HASH_MISMATCH',
  'BLOCKAGE_EVIDENCE_POINTER_INVALID',
  'BLOCKAGE_EVIDENCE_POINTER_MISSING',
  'BLOCKAGE_EVIDENCE_QUOTE_MISMATCH',
])
export function throwBatchedDiagnostic(firstError, issues, hints = [], extra = {}) {
  const baseDiag = diagnostic(firstError)
  const code = firstError?.code ?? baseDiag.code ?? 'VALIDATION_FAILED'
  const detail = {
    ...(firstError?.details && typeof firstError.details === 'object' ? firstError.details : {}),
    ...extra,
    issues,
  }
  const error = Object.assign(new Error(firstError?.message ?? detail.reason ?? code), { code, details: detail })
  error.diagnostic = {
    protocol: 'validation-feedback-v1',
    category: baseDiag.category ?? 'program',
    code,
    issues,
    ...(hints.length ? { hints } : {}),
    repair: detail.repair ?? baseDiag.repair ?? 'Correct all listed fields in one revision. Preserve valid content and existing evidence. A rejection grants no new authority.',
  }
  error.message = feedbackText(error)
  throw error
}
export function verifyReferencesBatch(entries, catalog, { maxHintsPerSource = 6, maxQuote = 96 } = {}) {
  const proofs = [], errors = [], loaded = new Map(), hintBySource = new Map(), hints = []
  const cachedCatalog = {
    get(id) {
      const entry = catalog.get(id)
      if (!entry) return undefined
      return {
        ...entry,
        load() {
          if (!loaded.has(id)) loaded.set(id, entry.load())
          return loaded.get(id)
        },
      }
    },
  }
  let unknownHintId = null
  const ensureSourceHint = sourceId => {
    const entry = catalog.get(sourceId)
    if (!entry) {
      if (!unknownHintId) {
        unknownHintId = 'hint_available_sources'
        hints.push({
          hintId: unknownHintId,
          availableSources: [...catalog.keys()].slice(0, 32),
        })
      }
      return unknownHintId
    }
    if (hintBySource.has(sourceId)) return hintBySource.get(sourceId)
    const value = loaded.has(sourceId) ? loaded.get(sourceId) : entry.load()
    loaded.set(sourceId, value)
    const hintId = 'hint_' + (hints.length + 1)
    hintBySource.set(sourceId, hintId)
    hints.push({
      hintId,
      source: sourceId,
      sha256: digest(value),
      kind: entry.kind,
      ...(entry.taskId ? { taskId: entry.taskId } : {}),
      samplePaths: collectPointerHints(value, { maxEntries: maxHintsPerSource, maxQuote }),
    })
    return hintId
  }
  for (const { ref, location } of entries) {
    try {
      proofs.push(verifyReference(ref, cachedCatalog, location))
    } catch (error) {
      if (!BATCHABLE_REFERENCE_CODES.has(error?.code)) throw error
      const base = diagnostic(error)
      const hintId = ensureSourceHint(ref?.source)
      const primary = base.issues?.[0] ?? { path: location, reason: error.message }
      const issue = {
        ...primary,
        code: error.code,
        ...(ref?.source ? { source: ref.source } : {}),
        ...(hintId ? { hintId } : {}),
      }
      errors.push({ code: error.code, error, issue })
    }
  }
  return { proofs, errors, hints }
}
export function verifyReference(ref, catalog, location) {
  const source = catalog.get(ref.source)
  if (!source) throw located('BLOCKAGE_EVIDENCE_SOURCE_UNKNOWN', { path: location + '/source', reason: 'Choose a source from this workflow.', observed: ref.source })
  const value = source.load()
  if (digest(value) !== ref.sha256) throw located('BLOCKAGE_EVIDENCE_HASH_MISMATCH', { path: location + '/sha256', reason: 'Use the exact host-returned source hash.', source: ref.source })
  const field = lookupPointer(value, ref.path, location + '/path'), text = typeof field === 'string' ? field : JSON.stringify(field)
  if (!text.includes(ref.quote)) throw located('BLOCKAGE_EVIDENCE_QUOTE_MISMATCH', { path: location + '/quote', reason: 'Quote exact text at the cited JSON Pointer.', source: ref.source, rejectedPath: ref.path })
  return { source: ref.source, sha256: ref.sha256, path: ref.path, quote: ref.quote, kind: source.kind, taskId: source.taskId }
}
export function validateBlockageDecision(value, { state, situation, catalog }) {
  const result = blockageDecisionSchema.parse(value)
  if (result.action === 'REPLAN') return result
  if (result.action === 'REWORK') {
    const found = new Set()
    for (const [i, f] of result.report.findings.entries()) {
      const at = '/report/findings/' + i, leaf = state.graph.state.leaves[f.taskId]
      if (found.has(f.taskId)) throw located('BLOCKAGE_DUPLICATE_FINDING', { path: at + '/taskId', reason: 'One finding per task.' })
      found.add(f.taskId)
      const group = state.graph.state.plan.hierarchy?.version === 2 && state.graph.state.hierarchy?.groups[f.taskId]
      const receipt = ['PASS', 'FAILED'].includes(group?.outcome) ? group.runId
        : ['COMPLETE', 'INCOMPLETE'].includes(leaf?.status) ? leaf.attemptId : null
      if (!situation.related.includes(f.taskId) || receipt !== f.attemptId)
        throw located('BLOCKAGE_REWORK_TARGET_INVALID', { path: at + '/attemptId', reason: 'Use the current attempt ID for a settled unit, or the independent audit runId for a settled group.', taskId: f.taskId })
      // Recognize explicit circular justifications, not every mention of a
      // blocked dependency inside an otherwise evidence-backed defect report.
      if (/^(?:因为)?(?:该|此|当前|这个)?(?:任务|叶任务|叶)(?:尚未完成|未完成|受阻)(?:会)?(?:导致|所以|使得|，导致)(?:下一步|后续|后续任务)?(?:无法|不能)继续[。.! ]*$/u.test(f.problem)
          || /^(?:(?:only|solely) )?(?:because )?(?:the )?(?:task|leaf) (?:is |was |remains )?(?:unfinished|incomplete|blocked)[,; ]+(?:(?:so|and|therefore) )?(?:the )?(?:next|dependent|subsequent) (?:task|leaf|step|work) (?:cannot|can not|can't) (?:proceed|start|continue)[.! ]*$/i.test(f.problem))
        throw located('BLOCKAGE_DEPENDENCY_ONLY_REASON', { path: at + '/problem', reason: 'A blocked dependency alone cannot justify rejecting a report. Identify an independent defect or evidenced changed condition.' })
      const proofs = f.evidence.map((ref, j) => verifyReference(ref, catalog, at + '/evidence/' + j))
      if (!proofs.some(p => p.taskId === f.taskId && (p.kind === 'report' && /^\/result\/(summary|audit|executionReport|artifacts)(\/|$)/.test(p.path)
          || p.kind === 'trace' && /^\/(events|requests)(\/|$)/.test(p.path))))
        throw located('BLOCKAGE_TASK_EVIDENCE_REQUIRED', { path: at + '/evidence', reason: 'Cite substantive results from this task report or private execution events/requests, not only IDs, status, graph state or another task.' })
      if (f.reasonCode === 'RESOLVED_EXTERNAL_CONDITION' && !proofs.some(p => p.kind === 'shared' && /^\/current(\/|$)/.test(p.path)
          || ['report','trace'].includes(p.kind) && p.taskId !== f.taskId))
        throw located('BLOCKAGE_CHANGED_CONDITION_EVIDENCE_REQUIRED', { path: at + '/evidence', reason: 'Cite an additional current shared fact or another task observation supporting the changed condition; the old blocked report alone cannot prove resolution.' })
    }
    if (!situation.allowPartialRework && (!situation.causes.length || situation.causes.some(id => !found.has(id))))
      throw located('BLOCKAGE_ALL_CAUSES_REQUIRED', { path: '/report/findings', reason: 'A rework decision must address every current blocking root; otherwise replan or request an audited pause.', missing: situation.causes.filter(id => !found.has(id)) })
  } else {
    for (const [i,c] of result.report.constraints.entries()) {
      if (c.affectedTasks.some(id => !situation.related.includes(id))) throw located('BLOCKAGE_PAUSE_TASK_UNKNOWN', { path: `/report/constraints/${i}/affectedTasks`, reason: 'Cite tasks from the affected chain.' })
      c.evidence.forEach((ref,j) => verifyReference(ref,catalog,`/report/constraints/${i}/evidence/${j}`))
    }
  }
  return result
}
