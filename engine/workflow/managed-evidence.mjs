// SPDX-License-Identifier: GPL-3.0-only
import { digest } from 'unitflow-core/graph'
import { flowError } from 'unitflow-core/registry'
import { readRoleRecord } from '../runtime/revision-runtime.mjs'

export function managedTools(runner, invocation, taskId) {
  if (!invocation) return []
  const db = runner.workflow.journal
  const row = db.get(invocation)
  if (
    row?.hook !== 'runUnit' ||
    row.scope !== taskId ||
    row.status !== 'done' ||
    invocation !== digest([runner.workflowId, row.hook, taskId, row.key])
  )
    throw flowError('FLOW_EVIDENCE_SCOPE')
  const tools = []
  for (const [key, binding] of Object.entries(row.roleRuns ?? {})) {
    const step = db.step(invocation, key)
    const record = readRoleRecord(runner, binding.runId)
    if (
      step?.phase !== 'done' ||
      record?.phase !== 'COMPLETE' ||
      record.role !== binding.role ||
      record.resultHash !== digest(step.value) ||
      digest(record) !== binding.hash ||
      JSON.parse(record.payload.messages[1].content).scopeId !== taskId
    )
      throw flowError('FLOW_ROLE_RECEIPT_CHANGED')
    for (const call of Object.values(record.workflowTools ?? {}))
      tools.push({ ...call, receiptScope: digest([invocation, binding.runId, call.ordinal]) })
  }
  return tools
}
