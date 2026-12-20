// SPDX-License-Identifier: GPL-3.0-only
import { digest } from 'unitflow-core/graph'
import { resolveGuidanceSuspension } from '../suspension.mjs'
import { toolErrorBlock } from '../policies/tool-error-policy.mjs'
import { rootEntryId, runRootEntry } from '../workflow/root-entry.mjs'
import { runPreplanning, recoverPlannerReceipt } from './preplanning-core.mjs'
import { beginHierarchyBlockage, publishHierarchyReport } from './hierarchy-runtime.mjs'
import { blockageStatus } from './blockage-runtime.mjs'
import { UserGuidanceCoordinator } from './user-guidance.mjs'
import { readRoleRecord, warmRevisionRecovery } from './revision-runtime.mjs'
import { ROLE_HANDOFF_SUSPENDED, isRoleHandoffSuspended } from './role-handoff.mjs'

export const LIFECYCLE_RECORD = 'plugin:dsh-dynamic-context/lifecycle-v1'

export const EXECUTION_OPTIONS = Object.freeze([
  { mode: 'auto_start', label: '规划完成后直接执行（推荐）', description: '双图提交后由程序串行执行；仍遵守原生 Plan 模式和操作权限。' },
  { mode: 'await_approval', label: '先展示规划，等我确认', description: '提交双图后停下，确认当前图版本后再开始执行。' },
])

export const MANAGED_GUIDANCE = `你是完整联动流程的交互控制器。根入口任务流负责形成和审批根合同。默认由独立预规划者探查基础条件并起草双图，审查通过后由程序建立根单元并接续调度。你负责澄清真实用户要求、展示规划和进度、说明阻断原因。
当前 lifecycle 是程序事实。afterPlanning:auto_start 表示提交后不再额外等待流程批准；await_approval 表示只在提交后请求确认当前图。原生 Plan 模式和每项操作权限独立生效，approvalPolicy:ask 不是规划后必须等待的依据。用户没有说过的“仅规划/等待批准”不得补写进任务或报告。
需要继续中断流程时调用 dynamic_context_workflow(action:continue)；WAITING_PLAN_APPROVAL 调用 action:approve 询问用户，不能自行宣布已获准。缺少首次策略时调用 action:start。NEEDS_ATTENTION 的原因、活动尝试或未决监督必须先核对。
决定本步是否还要提问时，先按时间读最新 lifecycle、rootOutcome、最终报告和此后用户实际发来的消息。COMPLETE 表示根单元已经过审计。按 PASS 或 FAILED 直接向用户交付实际结果、关键验证与限制，然后结束本轮。最初要求“先问我”而后续记录已经按所选方案验收时，该选择已经处理。可按记录说明采用了什么，无须逐字复述用户当时的答复。最终报告的可选后续工作、首条消息当时尚未决定的选项，都不单独构成当前待办。FAILED 也应如实收尾。
规划期间的实际用户答复见 lifecycle.plannerReceipt.clarifications；规划尚未提交时见 lifecycle.planningClarifications。按具体问题核对 selected 或 custom；若有 materialSummary，用给出的读取入口核对需要的部分。PLANNING_INCOMPLETE 时，已经回答的选择仍然有效。根据本次退回原因继续修订规划或如实交代卡点，只有另一个真正缺失的选择才需要问用户。答复一项偏好不会批准整张图或证明已经交付。没有交接后的新请求且根已审结时，本次回复直接结束，保留最终报告注明的验证边界。
若最新 phase 为 WAITING_PLAN_APPROVAL 且已提交当前图，本步直接调用 dynamic_context_workflow({"action":"approve"})，由它向用户确认当前版本。只有版本信息确实不明时才查询状态。`

const fail = code => {
  const error = new Error(code)
  error.code = code
  throw error
}

const yieldToLoop = () => new Promise(resolve => setImmediate(resolve))

const holdsNativeStep = row =>
  Boolean(row?.toolErrorBlock)
  || (row?.phase === 'PAUSED' && row.pauseKind === 'normal')
  || Boolean(row?.executionStarted && row.activity?.stage === 'EXECUTING' && ['NEEDS_ATTENTION', 'PAUSED', 'RECOVERY_REQUIRED'].includes(row.phase))

function normalizeActivity(activity) {
  return activity?.kind === 'boundary' && activity.step === undefined ? { ...activity, step: 0 } : activity
}

function sessionIdOf(target) {
  if (typeof target === 'string') return target
  return target?.session?.id ?? target?.id ?? null
}

function normalizeUserMessageBody(msg) {
  if (!msg) return null
  if (Array.isArray(msg.content)) return JSON.stringify(msg.content)
  if (Array.isArray(msg.raw?.content)) return JSON.stringify(msg.raw.content)
  if (typeof msg.text === 'string') return JSON.stringify([{ type: 'text', text: msg.text }])
  if (typeof msg.content === 'string') return JSON.stringify([{ type: 'text', text: msg.content }])
  return null
}

function normalizeAskChoice(raw) {
  if (typeof raw === 'string') return raw
  if (raw && typeof raw === 'object') {
    if (typeof raw.mode === 'string') return raw.mode
    if (Array.isArray(raw.selected) && typeof raw.selected[0] === 'string') return raw.selected[0]
    if (typeof raw.selected === 'string') return raw.selected
  }
  return null
}

/**
 * Host-independent workflow lifecycle orchestrator.
 * Process-local scheduling is intentional: persisted intent never starts work on reload.
 */
export class UnitFlowOrchestrator {
  #engine = null
  #engineForSession = null
  #defaultHost = null

  constructor(options = {}) {
    if (options && typeof options === 'object' && typeof options.graph?.read === 'function' && options.host) {
      this.interaction = null
      this.#engine = options
      this.#defaultHost = options.host
    } else if (options && typeof options === 'object' && ('entries' in options || 'exact' in options || 'template' in options)) {
      this.interaction = options
      this.#defaultHost = options.host ?? options.template?.host ?? null
    } else {
      this.interaction = options.interaction ?? null
      this.#engine = options.engine ?? null
      this.#engineForSession = options.engineForSession ?? null
      this.#defaultHost = options.host ?? options.engine?.host ?? options.interaction?.host ?? null
    }
    this.queued = new Set()
    this.continuations = new Set()
    this.running = new Map()
    this.viewResumes = new Map()
    this.eventResumes = new Map()
    this.controllerToolErrors = new Map()
    this.nativeToolBlocks = new Map()
    this.guidance = new UserGuidanceCoordinator(this)
  }

  #key(target) {
    return sessionIdOf(target) ?? target
  }

  #runner(target) {
    if (this.#engine) return this.#engine
    if (typeof this.#engineForSession === 'function') return this.#engineForSession(target)
    return this.interaction?.entries?.get?.(target)?.runner ?? null
  }

  get host() {
    return this.#defaultHost
  }

  runnerFor(target) {
    return this.#runner(target)
  }

  hostFor(target) {
    return this.#host(target)
  }

  #host(target) {
    return this.#runner(target)?.host ?? this.#defaultHost
  }

  #now(target) {
    return this.#host(target)?.env?.clock?.now?.() ?? Date.now()
  }

  #assertController(target) {
    if (typeof this.interaction?.exact === 'function') {
      this.interaction.exact(target)
      return
    }
    const host = this.#host(target)
    const sessionId = sessionIdOf(target)
    if (!sessionId || !host?.session?.isController?.(sessionId)) {
      fail('DYNAMIC_CONTEXT_ROOT_CONTROLLER_REQUIRED')
    }
  }

  #isController(target) {
    if (typeof this.interaction?.isController === 'function') return this.interaction.isController(target)
    const sessionId = sessionIdOf(target)
    return Boolean(sessionId && this.#host(target)?.session?.isController?.(sessionId))
  }

  #isFullMode(target) {
    if (typeof this.interaction?.mode === 'function') return this.interaction.mode(target) === 'full'
    return true
  }

  #isPlanOnly(target) {
    const sessionId = sessionIdOf(target)
    const hostPlan = this.#host(target)?.session?.isPlanOnly?.(sessionId)
    if (hostPlan !== undefined) return Boolean(hostPlan)
    return Boolean(this.interaction?.planOnly?.(target))
  }

  async #ask(target, question, options, signal, meta) {
    if (typeof this.interaction?.ask === 'function') {
      return this.interaction.ask(target, question, options, signal, meta)
    }
    const host = this.#host(target)
    const sessionId = sessionIdOf(target)
    if (typeof host?.session?.askUser !== 'function') return null
    const raw = await host.session.askUser(sessionId, { ...meta, question, options }, signal)
    return normalizeAskChoice(raw)
  }

  record(target) {
    const host = this.#host(target)
    const sessionId = sessionIdOf(target)
    if (!host || !sessionId) return undefined
    const records = host.session.listRecords(sessionId, LIFECYCLE_RECORD) ?? []
    return records.findLast(row => row?.data?.sessionId === sessionId)?.data
  }

  contractChecksum(target) {
    const host = this.#host(target)
    const sessionId = sessionIdOf(target)
    const messages = host?.session?.userMessages?.(sessionId) ?? []
    const bodies = messages.map(normalizeUserMessageBody).filter(Boolean)
    const commandId = this.interaction?.record?.(target)?.evidence?.commandId ?? this.record(target)?.commandId
    if (commandId && typeof host?.session?.commandArgs === 'function') {
      const args = host.session.commandArgs(sessionId, commandId)
      if (typeof args === 'string' && args.trim()) {
        bodies.push(JSON.stringify([{ type: 'text', text: args.trim() }]))
      }
    }
    return digest([...new Set(bodies)])
  }

  status(target) {
    const key = this.#key(target)
    const record = this.record(target)
    if (!record) return { phase: 'NOT_ADOPTED', scheduled: false, running: false }
    const scheduled = this.queued.has(key)
    const running = this.running.has(key)
    return {
      ...record,
      guidance: this.guidance.summary(target),
      scheduled,
      running,
      restartRequiresContinue: !scheduled && !running && [
        'PREPLANNING_QUEUED',
        'PREPLANNING',
        'PLAN_COMMITTED',
        'EXECUTING',
        'PAUSE_REQUESTED',
        'BLOCKAGE_HANDLING',
        'GUIDANCE_INTAKE',
        'GUIDANCE_ROUTING',
        'GUIDANCE_HANDOVER',
        'PROGRESS_REPORT',
      ].includes(record.phase),
    }
  }

  executionView(target, readGraph = runner => runner.graphSnapshot()) {
    const key = this.#key(target)
    const row = this.status(target)
    const runner = this.#runner(target)
    if (!runner || row.phase === 'NOT_ADOPTED') return null
    const control = this.running.get(key)
    let state = row.running || row.scheduled
      ? 'running'
      : row.restartRequiresContinue
        ? 'interrupted'
        : row.phase === 'PAUSED'
          ? (row.pauseKind === 'normal' ? 'paused' : 'interrupted')
          : row.phase === 'COMPLETE'
            ? 'complete'
            : row.phase.startsWith('WAITING_')
              ? 'waiting'
              : row.phase === 'NEEDS_ATTENTION'
                ? 'interrupted'
                : 'idle'
    if (control?.pauseRequested) state = 'pausing'
    if (row.phase === 'RECOVERY_REQUIRED' || row.toolErrorBlock) state = 'blocked'
    let blockCanResume = false
    const blockReason = row.toolErrorBlock?.rules?.map(rule => `${rule.toolId}: ${rule.reason}`).join('；')
    let reason = blockReason ? blockReason.slice(0, 512) : row.reason ? String(row.reason).slice(0, 512) : null
    try {
      const { graphPresence, state: graphState } = readGraph(runner)
      if (runner.workflowReleaseBlock) {
        state = 'blocked'
        reason = runner.workflowReleaseBlock.code
      } else if (graphPresence.recoveryRequired) {
        state = 'blocked'
        reason = 'GRAPH_RECOVERY_REQUIRED'
      } else if (row.toolErrorBlock) {
        blockCanResume = this.canAcknowledge(target, runner, row.toolErrorBlock, runner.checkpointStatus?.(graphState))
      }
    } catch {
      state = 'blocked'
      reason = 'GRAPH_STATE_UNAVAILABLE'
      blockCanResume = false
    }
    let activity = normalizeActivity(runner.activity ?? row.activity ?? null)
    const childActivity = this.interaction?.childActivity?.(target, control)
    if (childActivity) activity = normalizeActivity(childActivity)
    return {
      workflowId: runner.workflowId,
      state,
      phase: row.phase,
      reason,
      pauseKind: state === 'interrupted' ? 'unexpected' : row.pauseKind ?? (state === 'paused' ? 'unexpected' : null),
      canPause: state === 'running',
      canResume: blockCanResume || ['paused', 'interrupted', 'idle'].includes(state),
      activity,
    }
  }

  pauseRequested(target) {
    return Boolean(this.running.get(this.#key(target))?.pauseRequested)
  }

  guidancePending(target) {
    return this.guidance.actionable(target)
  }

  canAcknowledge(target, runner, block, checkpoint) {
    const sessionId = sessionIdOf(target)
    if (!block.runId) return Boolean(checkpoint?.recoverable && (!block.id || checkpoint.toolErrorBlock?.id === block.id))
    if (block.role === 'controller') return block.runId === sessionId
    if (block.role === 'preplanning') return block.runId === this.record(target)?.plannerSessionId
    const record = readRoleRecord(runner, block.runId)
    return record?.phase === 'PAUSED' && record.toolErrorBlock?.id === block.id
  }

  shouldHoldStep(target) {
    const key = this.#key(target)
    return Boolean(this.nativeToolBlocks.has(key) || holdsNativeStep(this.record(target)))
  }

  onControllerPreStep(target) {
    const key = this.#key(target)
    const runner = this.#runner(target)
    if (!runner) return { hold: false }
    if (this.nativeToolBlocks.has(key) || this.record(target)?.toolErrorBlock) return { hold: true, reason: 'TOOL_ERROR_BLOCKED' }
    this.controllerToolErrors.set(key, runner.toolErrorPolicy.snapshot())
    if (!this.queued.has(key) || this.viewResumes.has(key)) {
      if (this.#isController(target) && holdsNativeStep(this.record(target))) return { hold: true, reason: 'LIFECYCLE_HELD' }
    }
    return { hold: false, shouldDrive: this.queued.has(key) && !this.viewResumes.has(key) }
  }

  onControllerToolResult(target, { name, callId, result }) {
    const key = this.#key(target)
    const sessionId = sessionIdOf(target)
    const policy = this.controllerToolErrors.get(key)
    if (!policy || this.nativeToolBlocks.has(key) || this.record(target)?.toolErrorBlock || !this.#isFullMode(target)) return null
    const block = toolErrorBlock(policy, result, { role: 'controller', toolId: name, callId, runId: sessionId })
    if (!block) return null
    this.queued.delete(key)
    const host = this.#host(target)
    const settle = (async () => {
      if (typeof target?.whenIdle === 'function') await target.whenIdle()
      await this.save(target, {
        phase: 'BLOCKED_TOOL_ERROR',
        reason: 'DIRECT_TOOL_ERROR_BLOCKED',
        pauseKind: null,
        toolErrorBlock: block,
        toolErrorResumeChecksum: null,
      })
      this.nativeToolBlocks.delete(key)
    })()
    this.nativeToolBlocks.set(key, settle)
    host?.session?.cancelActive?.(sessionId, 'DIRECT_TOOL_ERROR_BLOCKED')
    return settle
  }

  onPlanModeExit(target) {
    const key = this.#key(target)
    if (this.#isController(target) && this.record(target)?.phase === 'WAITING_NATIVE_PLAN') {
      this.queued.add(key)
      return true
    }
    return false
  }

  onUserMessage(target, message) {
    if (message?.source?.kind !== 'user') return false
    const key = this.#key(target)
    const control = this.running.get(key)
    if (this.#isController(target) && this.guidance.enqueue(target, message) && !control) {
      // A real new user message may request a handover. Merely reloading a
      // persisted queue still never starts a workflow automatically.
      this.queued.add(key)
      this.continuations.add(key)
      return true
    }
    return false
  }

  async fromView(target, action, signal) {
    const key = this.#key(target)
    const view = this.executionView(target)
    if (!view || !(action === 'pause' ? view.canPause : view.canResume)) fail('DYNAMIC_CONTEXT_CONTROL_NOT_AVAILABLE')
    if (this.interaction?.template?.config?.interaction?.orchestration === false) {
      await this.nativeToolBlocks.get(key)
      const block = this.record(target)?.toolErrorBlock
      if (action !== 'resume' || !block || block.role !== 'controller' || block.runId !== sessionIdOf(target)) {
        fail('DYNAMIC_CONTEXT_CONTROL_NOT_AVAILABLE')
      }
      await this.save(target, {
        phase: 'MANUAL_READY',
        reason: null,
        toolErrorBlock: null,
        toolErrorAcknowledgement: { source: 'human-view', block, at: new Date(this.#now(target)).toISOString() },
      })
      return
    }
    if (action === 'pause') return await this.control(target, 'pause', signal)
    if (this.viewResumes.has(key)) fail('DYNAMIC_CONTEXT_WORKFLOW_BUSY')
    const reservation = Symbol()
    this.viewResumes.set(key, reservation)
    try {
      await this.control(target, 'continue', signal, { humanResume: true })
    } catch (error) {
      this.viewResumes.delete(key)
      throw error
    }
    const host = this.#host(target)
    void this.resumeInMaintenance(target, reservation).catch(error => {
      host?.env?.logger?.warn?.(`Workflow continuation failed: ${error.code ?? error.message}`)
    })
  }

  resumeWorkflowEvent(target, waitingReason = 'WORKFLOW_AWAITING_EVENT', invocation) {
    const key = this.#key(target)
    const previous = this.eventResumes.get(key) ?? Promise.resolve()
    const next = previous.catch(() => {}).then(() => this.resumeEventWhenIdle(target, waitingReason, invocation))
    this.eventResumes.set(key, next)
    return next
  }

  async resumeEventWhenIdle(target, waitingReason, invocation) {
    if (typeof target?.whenIdle === 'function') await target.whenIdle()
    const key = this.#key(target)
    const lifecycle = this.record(target)
    const runner = this.#runner(target)
    const previousInputWait = ['USER_GUIDANCE_WAIT', 'WORKFLOW_AWAITING_EVENT'].includes(lifecycle?.reason)
      && invocation
      && runner?.workflow?.journal.get(invocation)?.hook === 'onUserInput'
    if (
      (lifecycle?.reason !== waitingReason && !previousInputWait)
      || (!previousInputWait && invocation && lifecycle.waitingInvocation && lifecycle.waitingInvocation !== invocation)
      || this.viewResumes.has(key)
    ) {
      return
    }
    const reservation = Symbol()
    this.viewResumes.set(key, reservation)
    try {
      await this.control(target, 'continue', new AbortController().signal)
      await this.resumeInMaintenance(target, reservation)
    } finally {
      if (this.viewResumes.get(key) === reservation) this.viewResumes.delete(key)
    }
  }

  async resumeInMaintenance(target, reservation) {
    const key = this.#key(target)
    try {
      if (!this.queued.has(key)) return
      if (typeof target?.whenIdle === 'function') await target.whenIdle()
      if (this.viewResumes.get(key) !== reservation || !this.queued.has(key)) return
      const host = this.#host(target)
      const sessionId = sessionIdOf(target)
      if (typeof host?.session?.scheduleMaintenance === 'function') {
        await host.session.scheduleMaintenance(sessionId, signal => this.drive(target, signal))
      } else {
        await this.drive(target, new AbortController().signal)
      }
    } catch (error) {
      if (this.viewResumes.get(key) !== reservation || !this.queued.delete(key)) throw error
      this.continuations.delete(key)
      await this.save(target, { phase: 'NEEDS_ATTENTION', pauseKind: 'unexpected', reason: error.code ?? error.message })
    } finally {
      if (this.viewResumes.get(key) === reservation) this.viewResumes.delete(key)
    }
  }

  async save(target, patch) {
    this.#assertController(target)
    const runner = this.#runner(target)
    const host = this.#host(target)
    const sessionId = sessionIdOf(target)
    const row = {
      ...this.record(target),
      version: 1,
      sessionId,
      workflowId: runner?.workflowId,
      activity: this.executionView(target)?.activity ?? null,
      ...patch,
      at: new Date(this.#now(target)).toISOString(),
    }
    if (row.reason !== 'WORKFLOW_AWAITING_EVENT') row.waitingInvocation = null
    row.activity = normalizeActivity(row.activity)
    host.session.appendRecord(sessionId, LIFECYCLE_RECORD, row)
    if (!(await host.session.flush(sessionId))) fail('DYNAMIC_CONTEXT_LIFECYCLE_NOT_DURABLE')
    if (row.phase === 'PAUSED' && row.waitingInvocation) {
      const pending = runner?.workflow?.journal.get(row.waitingInvocation)
      const ready = pending?.status === 'superseded' || (pending?.status === 'waiting' && pending.wake?.step === pending.waitStep)
      const input = !ready && runner?.workflow?.journal.findReadyWaitingInput()
      const wake = ready ? pending.id : input?.id
      if (wake) {
        this.resumeWorkflowEvent(target, row.reason, wake).catch(error =>
          host.env.logger.warn(error.code ?? error.message),
        )
      }
    }
    return row
  }

  async configure(target, signal) {
    const previous = this.record(target)
    if (previous?.afterPlanning) return previous
    const choice = await this.#ask(target, '规划完成后如何继续？', EXECUTION_OPTIONS, signal, {
      id: 'dynamic-context-execution',
      header: '规划后的执行',
    })
    if (!choice) return null
    const runner = this.#runner(target)
    const graph = runner.graph.read()
    const row = await this.save(target, {
      phase: graph ? 'PLAN_COMMITTED' : 'PREPLANNING_QUEUED',
      afterPlanning: choice,
      ...(!graph && runner.unitWorkflowVersion === 2 && !previous?.plannerSessionId ? { rootEntryId: rootEntryId(runner) } : {}),
      executionEvidence: { source: 'human-question', questionId: 'dynamic-context-execution', selected: choice },
      taskContractChecksum: this.contractChecksum(target),
      ...(graph ? { committed: { revision: graph.revision, checksum: graph.checksum } } : {}),
    })
    this.queued.add(this.#key(target))
    return row
  }

  async control(target, action, signal, { humanResume = false } = {}) {
    this.#assertController(target)
    if (!this.#isFullMode(target)) fail('DYNAMIC_CONTEXT_FULL_MODE_REQUIRED')
    const key = this.#key(target)
    const runner = this.#runner(target)
    await this.nativeToolBlocks.get(key)
    if (action === 'status') return this.status(target)
    if (action === 'pause') {
      if (this.record(target)?.toolErrorBlock) return this.status(target)
      this.queued.delete(key)
      const control = this.running.get(key)
      if (control) {
        control.pauseRequested = true
        runner.pauseRequested = true
      }
      await this.save(target, { phase: control ? 'PAUSE_REQUESTED' : 'PAUSED', reason: 'USER_PAUSE', pauseKind: 'normal' })
      return this.status(target)
    }
    if (this.running.has(key)) fail('DYNAMIC_CONTEXT_WORKFLOW_BUSY')
    runner.admitWorkflowRelease()
    let { graphPresence, state: graph } = runner.graphSnapshot()
    if (graphPresence.recoveryRequired) return { phase: 'RECOVERY_REQUIRED', nextTool: 'dynamic_context_recover_graphs' }
    const checkpoint = runner.checkpointStatus?.(graph)
    const currentToolErrorBlock = this.record(target)?.toolErrorBlock ?? checkpoint?.toolErrorBlock
    if (currentToolErrorBlock) {
      const canResume = this.canAcknowledge(target, runner, currentToolErrorBlock, checkpoint)
      if (!humanResume || !canResume) {
        this.queued.delete(key)
        await this.save(target, { phase: 'BLOCKED_TOOL_ERROR', reason: 'DIRECT_TOOL_ERROR_BLOCKED', toolErrorBlock: currentToolErrorBlock })
        return {
          ...this.status(target),
          requiresHumanResume: true,
          ...(!canResume ? { requiresHostRecovery: true } : {}),
          instruction: 'A registered tool-error rule blocked this task. Explain the recorded reason and wait for the user to click Continue; do not retry start/continue or dispatch leaves.',
        }
      }
      await this.save(target, {
        toolErrorBlock: null,
        toolErrorResumeChecksum: currentToolErrorBlock.runId ? null : checkpoint?.checksum,
        toolErrorAcknowledgement: { source: 'human-view', block: currentToolErrorBlock, at: new Date(this.#now(target)).toISOString() },
      })
      graph = undefined
    }
    if (!this.record(target)?.afterPlanning) {
      if (!(await this.configure(target, signal))) return { phase: 'NEEDS_EXECUTION_CHOICE' }
      graph = undefined
    }
    if (graph === undefined) graph = runner.graph.read()
    const row = this.record(target)
    if (
      action === 'continue'
      && (row.reason === 'BLOCKAGE_REVIEWED_WAIT' || row.interruption || graph?.supervision?.hierarchy?.stage === 'WAITING_USER')
      && (blockageStatus(runner)?.phase === 'WAITING_USER' || graph?.supervision?.hierarchy?.stage === 'WAITING_USER')
      && !humanResume
    ) {
      const choice = await this.#ask(target, '当前已根据中断报告暂停。是否重新判断阻塞并继续？', [
        { mode: 'resume', label: '重新判断并继续', description: '重新检查当前条件，不直接重放旧工具。' },
        { mode: 'wait', label: '继续等待', description: '保留当前状态，等条件满足后手动恢复。' },
      ], signal, { id: 'dynamic-context-blockage-resume', header: '阻塞恢复' })
      if (choice !== 'resume') return this.status(target)
    }
    if (action === 'approve') {
      if (!graph) fail('DYNAMIC_CONTEXT_PLAN_NOT_COMMITTED')
      const identity = { revision: graph.revision, checksum: graph.checksum }
      const contractChecksum = this.contractChecksum(target)
      const choice = await this.#ask(target, `是否执行当前规划（第 ${graph.revision} 版，校验 ${graph.checksum.slice(0, 12)}）？`, [
        { mode: 'approve', label: '确认并开始执行', description: '只批准当前图和当前任务约束；保留原生 Plan 和权限限制。' },
        { mode: 'wait', label: '继续等待', description: '保留规划，不启动执行。' },
      ], signal, { id: 'dynamic-context-plan-approval', header: '规划确认' })
      if (choice !== 'approve') {
        this.queued.delete(key)
        return this.status(target)
      }
      const current = runner.graph.read()
      if (current?.checksum !== identity.checksum || this.contractChecksum(target) !== contractChecksum) {
        fail('DYNAMIC_CONTEXT_PLAN_CHANGED_DURING_APPROVAL')
      }
      await this.save(target, {
        approved: { ...identity, taskContractChecksum: contractChecksum, source: 'human-question', questionId: 'dynamic-context-plan-approval' },
        phase: 'PLAN_COMMITTED',
      })
    } else if (row.phase === 'WAITING_PLAN_APPROVAL') {
      return { ...this.status(target), nextTool: 'dynamic_context_workflow', arguments: { action: 'approve' } }
    }
    signal?.throwIfAborted()
    if (action === 'continue') this.continuations.add(key)
    this.queued.add(key)
    return { ...this.status(target), instruction: 'The program will continue at the next safe step boundary. Do not dispatch leaves yourself.' }
  }

  async drive(target, signal = new AbortController().signal, position) {
    const key = this.#key(target)
    if (this.running.has(key) || !this.queued.delete(key)) return
    this.#assertController(target)
    const runner = this.#runner(target)
    if (!runner || !this.record(target)?.afterPlanning) return
    const host = runner.host
    const sessionId = sessionIdOf(target)
    const control = { abort: new AbortController(), reason: null, pauseRequested: false }
    const combined = AbortSignal.any([signal, control.abort.signal])
    control.signal = combined
    this.running.set(key, control)
    let continuing = this.continuations.delete(key)
    let handover = false
    const boundary = () => {
      if (control.pauseRequested) fail('WORKFLOW_PAUSE_REQUESTED')
      if (this.guidancePending(target)) fail('WORKFLOW_GUIDANCE_REQUESTED')
    }
    const guidanceBoundary = () => {
      if (this.guidancePending(target)) fail('WORKFLOW_GUIDANCE_REQUESTED')
    }
    const paused = async (reason = 'USER_PAUSE', waitingInvocation = null) => {
      if (this.guidancePending(target) && !control.pauseRequested) fail('WORKFLOW_GUIDANCE_REQUESTED')
      return this.save(target, { phase: 'PAUSED', reason, pauseKind: 'normal', waitingInvocation })
    }
    runner.workflowControl = {
      recoverModel: continuing,
      ackToolError: this.record(target)?.toolErrorAcknowledgement?.block,
      beforeRequest: boundary,
      beforeTool: guidanceBoundary,
      beforeCommit: guidanceBoundary,
      guidancePending: () => this.guidancePending(target),
      roleComplete: (role, runId, input, value) => this.guidance.observeRole(target, runner, role, runId, input, value),
    }
    try {
      runner.admitWorkflowRelease()
      if (continuing) await yieldToLoop()
      if (this.record(target)?.toolErrorBlock) return this.status(target)
      if (runner.graphPresence().recoveryRequired) return await this.save(target, { phase: 'RECOVERY_REQUIRED' })
      let graph = runner.graph.read()
      if (
        runner.unitWorkflowVersion === 2
        && ((this.interaction && this.interaction.record?.(target)?.unitWorkflowVersion !== 2)
          || (graph && graph.graph.state.plan.hierarchy?.version !== 2))
      ) {
        return await this.save(target, { phase: 'NEEDS_ATTENTION', reason: 'LEGACY_WORKFLOW_UNSUPPORTED' })
      }
      await runner.refreshUnitLimit?.()
      const checkpoint = runner.checkpointStatus?.(graph)
      const pendingGuidance = this.guidance.pending(target)
      if (pendingGuidance.length) {
        const guidanceWait = await this.guidance.handle(target, runner, combined)
        if (guidanceWait) {
          await this.guidance.runIndependentJobs(target, runner)
          return await this.save(target, {
            phase: 'PAUSED',
            reason: guidanceWait.reason ?? 'USER_GUIDANCE_WAIT',
            waitingInvocation: guidanceWait.invocation ?? null,
            pauseKind: 'normal',
          })
        }
        while (this.guidance.firstJob(target)?.job.role === 'progress_reporter') {
          if (!(await this.guidance.activate(target, runner))?.done) break
        }
        const handled = this.guidance.records(target).filter(row => pendingGuidance.some(prior => prior.id === row.id))
        if (handled.length && handled.every(row => !row.receivedWhileRunning && (row.route?.action === 'reply'
            || row.route?.jobs.every(job => job.role === 'progress_reporter')))) {
          const previous = handled[0].priorLifecycle
          return await this.save(target, { ...previous, reason: previous.reason ?? 'USER_GUIDANCE_INFORMATION_ONLY' })
        }
        boundary()
        continuing = true
        graph = runner.graph.read()
      }
      if (checkpoint?.toolErrorBlock && this.record(target)?.toolErrorResumeChecksum !== checkpoint.checksum) {
        return await this.save(target, { phase: 'BLOCKED_TOOL_ERROR', reason: 'DIRECT_TOOL_ERROR_BLOCKED', toolErrorBlock: checkpoint.toolErrorBlock })
      }
      const initial = this.record(target)
      if (!graph || (initial.rootEntryId && !initial.rootEntryReceipt)) {
        const managed = runner.unitWorkflowVersion === 2 && (initial.rootEntryId || !initial.plannerSessionId)
        const enter = managed ? runRootEntry : runPreplanning
        const result = await enter({ orchestrator: this, agent: target, runner, signal: combined, position })
        boundary()
        if (result.paused) return await paused(result.reason, result.invocation)
        const clarifications = result.clarifications ?? result.receipt?.clarifications
        const answered = clarifications ? { planningClarifications: clarifications } : {}
        if (control.pauseRequested) return await this.save(target, { phase: 'PAUSED', reason: 'USER_PAUSE', pauseKind: 'normal', ...answered })
        if (!result.committed) return await this.save(target, { phase: 'PLANNING_INCOMPLETE', reason: result.reason, ...answered })
        graph = runner.graph.read()
        await this.save(target, {
          phase: 'PLAN_COMMITTED',
          committed: { revision: graph.revision, checksum: graph.checksum },
          ...(result.rootEntryReceipt ? { rootEntryReceipt: result.rootEntryReceipt } : {}),
          plannerReceipt: result.receipt ?? null,
          ...(this.record(target)?.planningClarifications ? { planningClarifications: null } : {}),
        })
        if (result.receipt) this.guidance.observeRole(target, runner, 'preplanning', result.receipt.sessionId, {}, result.receipt)
        graph = runner.graph.read()
      }
      combined.throwIfAborted()
      let row = this.record(target)
      if (row.plannerSessionId && !row.plannerReceipt) {
        let receipt
        if (continuing && row.rootEntryId) {
          const saved = await runRootEntry({ orchestrator: this, agent: target, runner, signal: combined, position })
          if (saved.receipt?.sessionId === row.plannerSessionId) receipt = { ...saved.receipt, recovered: true }
        } else if (continuing) {
          receipt = await recoverPlannerReceipt(runner, row.plannerSessionId, target, combined)
        }
        if (!receipt) return await this.save(target, { phase: 'NEEDS_ATTENTION', reason: 'PLANNER_HANDOFF_NOT_CONFIRMED' })
        row = await this.save(target, {
          plannerReceipt: receipt,
          phase: 'PLAN_COMMITTED',
          ...(row.planningClarifications ? { planningClarifications: null } : {}),
        })
      }
      if (runner.unitWorkflowVersion === 2 && row.afterPlanning === 'await_approval' && !row.executionStarted) {
        const root = graph.graph.state.plan.nodes.find(node => !node.parent)
        if (graph.supervision.phase === 'HIERARCHY') {
          const progress = await runner.continueSupervision({ expectedRevision: graph.revision, checkpointChecksum: graph.checksum, sourceAgent: target, signal: combined })
          if (progress.paused) return await paused(progress.reason, progress.invocation)
        } else if (root.kind === 'leaf' && !graph.supervision.routedUnit) {
          const progress = await runner.runNext({ expectedRevision: graph.revision, routeOnly: true, sourceAgent: target, signal: combined })
          if (progress.paused) return await paused(progress.reason, progress.invocation)
        }
        graph = runner.graph.read()
      }
      const contractChecksum = this.contractChecksum(target)
      if (
        row.afterPlanning === 'await_approval'
        && (!row.approved || (!row.executionStarted && (row.approved.checksum !== graph.checksum || row.approved.taskContractChecksum !== contractChecksum)))
      ) {
        return await this.save(target, { phase: 'WAITING_PLAN_APPROVAL', reason: 'USER_SELECTED_WAIT' })
      }
      if (this.#isPlanOnly(target)) return await this.save(target, { phase: 'WAITING_NATIVE_PLAN', reason: 'NATIVE_PLAN_ACTIVE' })
      await warmRevisionRecovery(runner, combined)

      for (;;) {
        combined.throwIfAborted()
        this.#assertController(target)
        boundary()
        if (control.pauseRequested) return await this.save(target, { phase: 'PAUSED', reason: 'USER_PAUSE', pauseKind: 'normal' })
        if (this.#isPlanOnly(target)) return await this.save(target, { phase: 'WAITING_NATIVE_PLAN' })
        const loopState = runner.graph.read()
        if (loopState?.graph.state.suspended && loopState.supervision.phase === 'READY') {
          const lease = await host.storage.acquireLease?.('workflow', { purpose: 'guidance-suspension' }) ?? null
          try {
            const restored = resolveGuidanceSuspension(runner)
            if (restored?.mode === 'resume') continuing = true
          } finally {
            await lease?.release?.()
          }
        }
        const guided = await this.guidance.activate(target, runner)
        if (guided?.done) {
          if (guided.restoreLifecycle) return await this.save(target, guided.restoreLifecycle)
          continue
        }
        const snapshot = runner.graphSnapshot()
        const status = runner.status(snapshot)
        if (status.graphPresence.recoveryRequired || (status.revisionRecovery?.length && !runner.workflowControl.recoverModel)) {
          return await this.save(target, { phase: 'RECOVERY_REQUIRED', reason: 'GRAPH_OR_REVISION_RECOVERY' })
        }
        if (!status.busy && status.supervision?.hierarchy?.stage === 'WAITING_USER') {
          if (!continuing) {
            return await this.save(target, {
              phase: 'PAUSED',
              reason: 'SCOPE_REVIEWED_WAIT',
              pauseKind: 'normal',
              interruption: status.supervision.hierarchy.decision.report,
            })
          }
          const { state } = snapshot
          beginHierarchyBlockage(runner, { expectedRevision: state.revision, baseChecksum: state.checksum, resume: true })
          continuing = false
          continue
        }
        if (!status.busy && status.supervision?.needsContinuation) {
          const before = snapshot.state.supervision
          const priorBoundary = runner.workflow?.detachedBoundary(snapshot.state)
          const continuationResult = await runner.continueSupervision({
            expectedRevision: status.revision,
            checkpointChecksum: status.supervision.checkpointChecksum,
            sourceAgent: target,
            signal: combined,
          })
          if (continuationResult?.paused) return await paused(continuationResult.reason, continuationResult.invocation)
          if (status.taskGraph?.hierarchyPolicy) continuing = false
          const after = runner.graph.read().supervision
          const rejection = ctrl => {
            try {
              const detail = JSON.parse(ctrl.feedback.slice(ctrl.feedback.indexOf('{')))
              return { code: detail.code, category: detail.category, item: detail.item, issues: detail.issues }
            } catch {
              return null
            }
          }
          const beforeRej = before.phase === 'REPAIR_RESULT' ? rejection(before) : null
          const afterRej = after.phase === 'REPAIR_RESULT' ? rejection(after) : null
          const repeatedImmutableBinding = Boolean(
            beforeRej && afterRej
            && beforeRej.code === 'SUPERVISION_REQUIRED_ARTIFACT_MISSING'
            && afterRej.code === 'SUPERVISION_REQUIRED_ARTIFACT_MISSING'
            && beforeRej.item === afterRej.item,
          )
          const repeatedRejection = before.phase === 'REPAIR_RESULT' && after.phase === 'REPAIR_RESULT'
            && beforeRej && afterRej && (digest(beforeRej) === digest(afterRej) || repeatedImmutableBinding)
          if (repeatedRejection || (!priorBoundary && digest({ ...before, roleRunId: null }) === digest({ ...after, roleRunId: null }))) {
            return await this.save(target, { phase: 'NEEDS_ATTENTION', reason: 'SUPERVISION_NO_PROGRESS', pauseKind: 'unexpected' })
          }
          continue
        }
        if (!status.busy && continuing && status.taskGraph?.active && (status.continuation?.resumablePhase || status.continuation?.recoverable)) {
          continuing = false
          runner.activity = { stage: 'EXECUTING', kind: 'boundary', sessionId: null, tool: null, at: new Date(this.#now(target)).toISOString() }
          host.ui.recordActivity(runner.activity)
          await this.save(target, { phase: 'EXECUTING', reason: null, pauseKind: null, executionStarted: true })
          const result = await runner.resumeActive({
            expectedRevision: status.revision,
            checkpointChecksum: status.continuation.checksum,
            recover: true,
            sourceAgent: target,
            signal: combined,
            acknowledgeToolError: this.record(target)?.toolErrorResumeChecksum,
          })
          if (result.paused) return await paused(result.reason, result.invocation)
          continue
        }
        if (status.busy || status.taskGraph?.active || (status.supervision && status.supervision.phase !== 'READY')) {
          return await this.save(target, {
            phase: 'NEEDS_ATTENTION',
            reason: 'ACTIVE_ATTEMPT_OR_SUPERVISION',
            checkpoint: status.continuation ?? null,
          })
        }
        const next = guided?.ready && ['executor', 'unit_router'].includes(guided.job.role)
          ? status.taskGraph?.legalNext.find(entry => entry.id === guided.job.taskId)
          : status.taskGraph?.legalNext[0]
        const rootReferral = snapshot.state?.supervision?.rootReferral
        if (!next || rootReferral) {
          if (status.taskGraph?.hierarchyPolicy?.version === 2 && status.taskGraph.rootOutcome === 'FAILED'
              && (status.supervision?.finalReport || runner.config.unitFinalReport === false)) {
            publishHierarchyReport(runner)
            return await this.save(target, { phase: 'COMPLETE', reason: 'ROOT_AUDITED_FAILED', rootOutcome: 'FAILED' })
          }
          if (status.taskGraph?.hierarchyPolicy?.version !== 2 && ['BLOCK', 'FAILED'].includes(status.taskGraph?.rootOutcome)) {
            return await this.save(target, { phase: 'NEEDS_ATTENTION', reason: 'ROOT_' + status.taskGraph.rootOutcome })
          }
          const complete = !rootReferral && (
            status.taskGraph?.hierarchyPolicy
              ? Boolean(status.taskGraph.goalReached && (status.supervision?.finalReport || (status.taskGraph.hierarchyPolicy.version === 2 && runner.config.unitFinalReport === false)))
              : status.taskGraph?.nodes?.filter(node => node.kind === 'container').every(node => node.status === 'COMPLETE')
          )
          if (complete && this.guidance.firstJob(target)) {
            return await this.save(target, {
              phase: 'PAUSED',
              reason: 'GUIDANCE_ROLE_NOT_READY',
              pauseKind: 'normal',
              guidanceWait: { job: guided?.job, reason: guided?.reason ?? 'The requested role did not run before completion.' },
            })
          }
          if (complete && status.taskGraph?.hierarchyPolicy) publishHierarchyReport(runner)
          if (!complete && runner.config.supervision && runner.config.revision && runner.config.transport === 'direct') {
            const base = runner.graph.read()
            await this.save(target, { phase: 'BLOCKAGE_HANDLING', reason: rootReferral ? 'ROOT_UPDATE_ESCALATED' : 'NO_READY_LEAF', pauseKind: null })
            const result = await runner.handleBlockage({
              expectedRevision: base.revision,
              baseChecksum: base.checksum,
              sourceAgent: target,
              signal: combined,
              resume: continuing,
            })
            continuing = false
            if (result.paused) return await paused(result.reason, result.invocation)
            if (result.status === 'WAITING_USER') {
              return await this.save(target, {
                phase: 'PAUSED',
                reason: status.taskGraph?.hierarchyPolicy?.version === 2 ? 'SCOPE_REVIEWED_WAIT' : 'BLOCKAGE_REVIEWED_WAIT',
                pauseKind: 'normal',
                interruption: result.report,
              })
            }
            if (['REWORKED', 'REPLANNED', 'RESULT_COMMITTED', 'TASK_REPORTED'].includes(result.status)) continue
          }
          return await this.save(target, {
            phase: complete ? 'COMPLETE' : 'NEEDS_ATTENTION',
            ...(complete && status.taskGraph?.hierarchyPolicy?.version === 2 ? { rootOutcome: 'PASS' } : {}),
            reason: complete
              ? (status.taskGraph?.hierarchyPolicy
                  ? (runner.config.unitFinalReport === false ? 'ROOT_AUDITED_PASS' : 'ROOT_ACCEPTED_AND_REPORTED')
                  : 'GRAPH_COMPLETE_GOAL_UNVERIFIED')
              : 'NO_READY_LEAF',
          })
        }
        await this.save(target, {
          phase: 'EXECUTING',
          reason: null,
          pauseKind: null,
          ...(row.interruption ? { interruption: null } : {}),
          executionStarted: true,
          dispatch: { revision: status.revision, choice: next.choice, leafId: next.id, rule: 'first-current-legal-choice' },
        })
        runner.activity = { stage: 'EXECUTING', kind: 'boundary', sessionId: null, step: 0, tool: null, at: new Date(this.#now(target)).toISOString() }
        host.ui.recordActivity(runner.activity)
        if (status.taskGraph?.hierarchyPolicy) continuing = false
        const result = await runner.runNext({ expectedRevision: status.revision, choice: next.choice, sourceAgent: target, signal: combined })
        if (result.paused) return await paused(result.reason, result.invocation)
        if (!(await host.session.flush(sessionId))) fail('DYNAMIC_CONTEXT_EXECUTION_RECEIPT_NOT_DURABLE')
      }
    } catch (error) {
      if (isRoleHandoffSuspended(error)) {
        await this.save(target, {
          phase: 'PAUSED',
          reason: ROLE_HANDOFF_SUSPENDED,
          pauseKind: 'normal',
          waitingInvocation: null,
        })
        return
      }
      if (error.code === 'DIRECT_TOOL_ERROR_BLOCKED') {
        await this.save(target, {
          phase: 'BLOCKED_TOOL_ERROR',
          reason: error.code,
          pauseKind: null,
          toolErrorBlock: error.details,
          toolErrorResumeChecksum: null,
        })
        return
      }
      if (error.code === 'WORKFLOW_GUIDANCE_REQUESTED' && !combined.aborted && !control.pauseRequested) {
        handover = true
        await this.save(target, { phase: 'GUIDANCE_HANDOVER', reason: 'USER_GUIDANCE', pauseKind: null })
      } else {
        const plannedPause = ['WORKFLOW_NO_PROGRESS', 'WORKFLOW_PLAN_REVIEW_REQUIRED'].includes(error.code)
        const normal = plannedPause || error.code === 'WORKFLOW_PAUSE_REQUESTED' || (control.pauseRequested && error.code === 'WORKFLOW_GUIDANCE_REQUESTED')
        await this.save(target, {
          phase: normal || combined.aborted ? 'PAUSED' : 'NEEDS_ATTENTION',
          pauseKind: normal ? 'normal' : 'unexpected',
          reason: plannedPause ? error.code : normal ? 'USER_PAUSE' : control.reason ?? error.code ?? error.message ?? 'WORKFLOW_FAILED',
        })
      }
      if (signal.aborted) throw error
    } finally {
      this.running.delete(key)
      runner.workflowControl = null
    }
    if (handover) {
      this.queued.add(key)
      this.continuations.add(key)
      return this.drive(target, signal, position)
    }
  }

  cancel(target) {
    const key = this.#key(target)
    this.viewResumes.delete(key)
    this.queued.delete(key)
    this.continuations.delete(key)
    this.running.get(key)?.abort.abort(new Error('DYNAMIC_CONTEXT_OWNER_DISPOSED'))
  }
}

export { UnitFlowOrchestrator as WorkflowOrchestrator }
