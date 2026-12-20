// SPDX-License-Identifier: GPL-3.0-only
import { digest } from 'unitflow-core/graph'
import { criteriaNotice, currentCriteria, scopedCurrentFacts, visibleSharedContextHistory } from '../acceptance-protocol.mjs'
import { bytes, materialLimit } from '../policies/context-budget.mjs'
import {
  GUIDANCE_RECORD,
  GUIDANCE_MESSAGE_PROTOCOL,
  GUIDANCE_AUTHORITY,
  guidanceData,
} from '../execution/checkpoints.mjs'

export { GUIDANCE_RECORD, GUIDANCE_MESSAGE_PROTOCOL, GUIDANCE_AUTHORITY, guidanceData }

const resolveSessionId = target => (typeof target === 'string' ? target : target?.session?.id ?? target?.id ?? null)

function extractMessageText(row) {
  if (!row || typeof row !== 'object') return ''
  if (typeof row.text === 'string') return row.text
  if (typeof row.content === 'string') return row.content
  if (Array.isArray(row.content)) {
    return row.content.filter(block => block?.type === 'text').map(block => block.text ?? '').join('\n')
  }
  return ''
}

export function extractUserTaskContract(runner, ownerOrSessionId, commandId = null) {
  const host = runner?.host
  const ownerSessionId = resolveSessionId(
    ownerOrSessionId ?? runner?.controller ?? runner?.current?.sourceAgent ?? runner?.sessionId,
  )
  const rawUsers = ownerSessionId && host?.session?.userMessages
    ? (host.session.userMessages(ownerSessionId) ?? [])
    : []
  const taskMessages = rawUsers
    .map(entry => {
      const msg = entry?.raw ?? entry
      if (msg && typeof msg === 'object' && Array.isArray(msg.content)) return msg
      return { id: entry?.id ?? null, role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: extractMessageText(msg) }] }
    })
    .filter(row => row.role === 'user' && (row.source === undefined || row.source?.kind === 'user'))
  for (const row of guidanceRecords(runner, ownerSessionId)) {
    if (!taskMessages.some(message => message.id === row.message.id)) taskMessages.push(row.message)
  }
  const commandArgs = commandId && ownerSessionId && typeof host?.session?.commandArgs === 'function'
    ? host.session.commandArgs(ownerSessionId, commandId)
    : null
  const trimmedArgs = typeof commandArgs === 'string' ? commandArgs.trim() : ''
  if (trimmedArgs && !taskMessages.some(row => extractMessageText(row).trim() === trimmedArgs)) {
    taskMessages.push({ id: commandId, role: 'user', source: { kind: 'user', via: 'commandArgs' }, content: [{ type: 'text', text: trimmedArgs }] })
  }
  const rawSources = taskMessages
    .map((row, index) => {
      const text = extractMessageText(row).trim()
      if (!text) return null
      return {
        id: row.id ?? `user_${index}`,
        sourceKind: row.source?.kind ?? 'user',
        ...(row.source?.via ? { via: row.source.via } : {}),
        sha256: digest(text),
        text,
      }
    })
    .filter(Boolean)
  if (!rawSources.length) return null
  const text = rawSources.map(row => row.text).join('\n\n')
  // Avoid duplicating the full prompt text inside sources[] when there is only a single source;
  // multi-message guidance retains per-source text for attribution.
  const sources = rawSources.length === 1
    ? [{
        id: rawSources[0].id,
        sourceKind: rawSources[0].sourceKind,
        ...(rawSources[0].via ? { via: rawSources[0].via } : {}),
        sha256: rawSources[0].sha256,
      }]
    : rawSources
  return {
    protocol: 'user-task-contract-v1',
    text,
    sha256: digest(text),
    sources,
  }
}

function rawRecordsFrom(sessionOrRunner, explicitSessionId) {
  if (!sessionOrRunner) return { rows: [], sessionId: explicitSessionId ?? null }
  if (Array.isArray(sessionOrRunner)) {
    return { rows: sessionOrRunner, sessionId: explicitSessionId ?? null }
  }
  const sessionPort = sessionOrRunner.host?.session ?? (typeof sessionOrRunner.session?.listRecords === 'function' ? sessionOrRunner.session : null)
  if (sessionPort && typeof sessionPort.listRecords === 'function') {
    const sid = resolveSessionId(
      explicitSessionId
      ?? sessionOrRunner.controller
      ?? sessionOrRunner.current?.sourceAgent
      ?? sessionOrRunner.sessionId,
    )
    if (!sid) return { rows: [], sessionId: null }
    return { rows: sessionPort.listRecords(sid, GUIDANCE_RECORD) ?? [], sessionId: sid }
  }
  const sessionObj = typeof sessionOrRunner.snapshotEvents === 'function'
    ? sessionOrRunner
    : typeof sessionOrRunner.session?.snapshotEvents === 'function'
      ? sessionOrRunner.session
      : null
  if (sessionObj) {
    const sid = explicitSessionId ?? sessionObj.id ?? null
    return { rows: sessionObj.snapshotEvents() ?? [], sessionId: sid }
  }
  if (Array.isArray(sessionOrRunner.events)) {
    return { rows: sessionOrRunner.events, sessionId: explicitSessionId ?? sessionOrRunner.id ?? null }
  }
  return { rows: [], sessionId: explicitSessionId ?? null }
}

export function guidanceRecords(sessionOrRunner, sessionId) {
  const { rows, sessionId: expectedSessionId } = rawRecordsFrom(sessionOrRunner, sessionId)
  const values = new Map()
  for (const entry of rows) {
    if (!entry || typeof entry !== 'object') continue
    if (entry.type !== undefined && (entry.type !== GUIDANCE_RECORD || entry.ignorable === false)) continue
    const data = entry.data !== undefined ? entry.data : entry
    if (
      data?.version === 1
      && (!expectedSessionId || data.sessionId === expectedSessionId)
      && data.message?.source?.kind === 'user'
      && data.messageHash === digest(data.message)
    ) {
      values.set(data.id, data)
    }
  }
  return [...values.values()]
}

export function guidanceInputVariants(sessionOrRunner, input, sessionId) {
  const registered = new Map(guidanceRecords(sessionOrRunner, sessionId).map(row => [row.message.id, row.messageHash]))
  const variants = []
  let current = [...input]
  // Only exact native user messages already durably registered for this owner
  // may rebase an old input fence. Other input, permissions and cwd stay pinned.
  for (let index = current.length - 1; index >= 0; index--) {
    const message = current[index]
    if (message.role === 'user' && registered.get(message.id) === digest(message)) {
      current = [...current.slice(0, index), ...current.slice(index + 1)]
      variants.push(current)
    }
  }
  return variants
}

export function applicableGuidance(runner, role, input = {}, readFact) {
  const owner = runner?.controller ?? runner?.current?.sourceAgent
  const sessionId = resolveSessionId(owner ?? runner?.sessionId)
  const records = runner?.host?.session?.listRecords
    ? guidanceRecords(runner, sessionId)
    : guidanceRecords(owner?.session ?? owner)
  if (!records.length) return []
  const state = runner.graph?.read?.()
  const plan = state?.graph?.state?.plan
  const taskId = input.task?.id ?? input.taskId ?? state?.graph?.state?.active?.nodeId
  const scopeId = input.scopeId ?? state?.supervision?.hierarchy?.scopeId
  const globalInvestigation = role === 'scope_blockage' && input.protocol === 'global-blockage-v2'
  const within = (id, target) => {
    for (let node = plan?.nodes.find(row => row.id === id); node; node = plan.nodes.find(row => row.id === node.parent)) {
      if (node.id === target) return true
    }
    return false
  }
  const relevantJob = job => job.status !== 'CANCELLED' && job.role === role
    && (!job.taskId || job.taskId === taskId)
    && (!job.scopeId || job.scopeId === scopeId || within(taskId, job.scopeId) || within(scopeId, job.scopeId)
      || (globalInvestigation && within(job.scopeId, scopeId)))
  const routed = records.filter(row => row.route?.action === 'dispatch'
    && ['ROUTED', 'RUNNING', 'APPLIED', 'WAITING'].includes(row.phase)
    && (!row.jobs?.length || row.jobs.some(job => job.status !== 'CANCELLED')))
  const dispatches = routed.filter(row =>
    row.message.id === currentCriteria(state)?.sourceMessageId
    || row.analysis.level === 'workflow'
    || (row.jobs ?? row.route.jobs).some(relevantJob)
    || row.analysis.targets.some(target => target === taskId || target === scopeId || within(taskId, target) || within(scopeId, target)),
  ).map(row => ({
    id: row.id,
    messageId: row.message.id,
    original: structuredClone(row.message.content),
    intent: row.analysis.intent,
    level: row.analysis.level,
    targets: row.analysis.targets,
    roleInstructions: (row.jobs ?? row.route.jobs).filter(relevantJob).map(job => ({
      taskId: job.taskId,
      scopeId: job.scopeId,
      instruction: job.instruction,
    })),
    ...criteriaNotice(state, row.message.id),
    authority: 'USER_GUIDANCE',
    permissionsUnchanged: true,
  }))
  if (!['executor', 'result_work'].includes(role) || !taskId || !state?.contexts || !records.some(row => row.route?.action === 'update_fact')) {
    return dispatches
  }
  const activeAttemptId = state?.graph?.state?.active?.attemptId ?? null
  const isCleanSlateRetryActive = Boolean(
    activeAttemptId
    && state?.supervision?.correction
    && (
      state.supervision.correction.mode === 'clean-slate-retry'
      || runner?.config?.v3Dynamics?.reworkStrategy === 'clean-slate-select'
      || Boolean(runner?.v3CandidateStore?.getCleanSlateCandidate?.(taskId, activeAttemptId))
    ),
  )
  const visOpts = isCleanSlateRetryActive ? { excludeInitialAttemptId: activeAttemptId } : {}
  const visible = scopedCurrentFacts(state, [taskId], visOpts)
  const visibleHistory = visibleSharedContextHistory(state, visOpts)
  const activeFacts = new Map(visible.map(row => [row.id, row]))
  const notifications = records.flatMap(row => {
    if (row.route?.action !== 'update_fact' || row.phase !== 'APPLIED') return []
    const change = visibleHistory.find(entry =>
      entry.authority === 'user-guidance' && entry.guidanceId === row.id && entry.messageHash === row.messageHash)
    const fact = change && activeFacts.get(change.id)
    if (!fact || change.revision !== fact.revision) return []
    return [{ row, fact }]
  })
  const inline = bytes(JSON.stringify(notifications.map(({ fact }) => fact.content))) <= materialLimit(runner.config ?? {})
  return [
    ...dispatches,
    ...notifications.map(({ row, fact }) => {
      const read = readFact?.(fact, inline)
      return {
        id: row.id,
        messageId: row.message.id,
        authority: 'USER_GUIDANCE',
        permissionsUnchanged: true,
        factUpdate: { id: fact.id, key: fact.key, revision: fact.revision, sha256: fact.contentSha256, ...(read ? { read } : {}) },
        ...(inline ? { content: fact.content } : {}),
        instruction: 'A user-authorized bound fact changed after the attempt began. Use this revision before further work or acceptance.',
      }
    }),
  ]
}

export function withUserGuidance(runner, role, messages) {
  let input
  try { input = JSON.parse(messages[1].content) } catch { return messages }
  const guidance = applicableGuidance(runner, role, input)
  if (!guidance.length || digest(input.userGuidance ?? []) === digest(guidance)) return messages
  if (runner.roleDirectory && !runner.roleDirectory.resolve(role).information.includes('event')) return messages
  return [
    { ...messages[0], content: messages[0].content.includes(GUIDANCE_AUTHORITY) ? messages[0].content : messages[0].content + '\n\n' + GUIDANCE_AUTHORITY },
    { ...messages[1], content: JSON.stringify({ ...input, userGuidance: guidance }) },
    ...messages.slice(2),
  ]
}
