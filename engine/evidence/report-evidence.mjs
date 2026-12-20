// SPDX-License-Identifier: GPL-3.0-only
import presetText from '../policies/context-templates.json' with { type: 'json' }
import { inspectDelivery } from './delivery-evidence.mjs'
import { bindReceipt, receiptCatalog, safeExcerpt } from './receipt-selection.mjs'
import { throwBatchedDiagnostic } from '../blockage-protocol.mjs'
import { acceptanceEnabled, acceptancePlan, requireCoverage } from '../acceptance-protocol.mjs'
import { parseModelJSON, located, validationBoundary, diagnostic } from 'unitflow-core/validation'
import { digest } from 'unitflow-core/graph'
import { executionReportSchema } from '../supervision-state.mjs'
import { snapshotDirectoryEvidence, directoryDifference } from './directory-digest.mjs'

export const REPORT_PROTOCOL = 'report-scoped-v1'
export const EXECUTION_REPORT_INSTRUCTION = presetText.EXECUTION_REPORT_INSTRUCTION
export const LEGACY_DISPOSITION_INSTRUCTION = presetText.LEGACY_DISPOSITION_INSTRUCTION

/** Preserve the original trace; only remove one unambiguous JSON presentation envelope. */
export function parseExecutionDisposition(text) {
  const normalizeNestedFields = (obj, envelope) => {
    if (!obj || typeof obj !== 'object' || Array.isArray(obj) || !obj.executionReport || typeof obj.executionReport !== 'object' || Array.isArray(obj.executionReport)) {
      return { value: obj, envelope }
    }
    const moved = []
    let next = obj
    let nextReport = obj.executionReport
    for (const key of ['limitations', 'verification', 'delivery']) {
      if (Object.hasOwn(next, key) && !Object.hasOwn(nextReport, key)) {
        if (next === obj) {
          next = { ...obj }
          nextReport = { ...obj.executionReport }
          next.executionReport = nextReport
        }
        nextReport[key] = next[key]
        delete next[key]
        moved.push(key)
      }
    }
    if (!moved.length) return { value: obj, envelope }
    return {
      value: next,
      envelope: {
        ...envelope,
        originalSha256: envelope?.originalSha256 ?? digest(text),
        structuralNormalization: `nested-executionReport-fields:${moved.join(',')}`,
        qualification: 'Lossless field-placement normalization only; no value was inferred, corrected, dropped or authorized. Original bytes remain in the trace.',
      },
    }
  }
  const finish = (value, envelope) => {
    let base = value
    let env = envelope
    if (base?.disposition && typeof base.disposition === 'object' && !Array.isArray(base.disposition)
        && Object.keys(base).every(key => ['disposition', 'executionReport'].includes(key))
        && Object.keys(base.disposition).every(key => ['outcome', 'summary', 'artifacts', 'failedCallId', 'executionReport'].includes(key))
        && !(Object.hasOwn(base, 'executionReport') && Object.hasOwn(base.disposition, 'executionReport'))) {
      base = { ...base.disposition, ...(Object.hasOwn(base, 'executionReport') ? { executionReport: base.executionReport } : {}) }
      env = { ...env, originalSha256: digest(text), structuralNormalization: 'unwrapped-disposition-object',
        qualification: 'Lossless shape normalization only; no value was inferred, corrected, dropped or authorized. Original bytes remain in the trace.' }
    }
    const normalized = normalizeNestedFields(base, env)
    return { value: normalized.value, ...(normalized.envelope ? { envelope: normalized.envelope } : {}) }
  }
  const parsed = parseModelJSON(text, { envelope: true })
  if (!parsed.repairs.length) return finish(parsed.value)
  const fenced = parsed.repairs.some(row => row.kind === 'single_json_envelope')
  return finish(parsed.value, { normalization: fenced ? 'single-json-code-fence' : 'unambiguous-json-syntax', originalSha256: digest(text),
    jsonSha256: digest(parsed.normalized), ...parsed.presentation, repairs: parsed.repairs, originalPresentation: text,
    qualification: 'Syntax-only normalization; no value inferred. Original presentation retained as evidence, never authority.' })
}
const reportFailure = (code, detail) => { throw located(code, detail) }

export const resultReviewInstruction = presetText.resultReviewInstruction
export const planReviewInstruction = presetText.planReviewInstruction

const receiptText = content => typeof content === 'string' ? content : Array.isArray(content)
  ? content.map(block => typeof block?.text === 'string' ? block.text : JSON.stringify(block)).join('\n') : JSON.stringify(content)
const unique = values => new Set(values).size === values.length

function normPosix(value) {
  return String(value ?? '').replaceAll('\\', '/').replace(/\/+$/, '') || '/'
}
function insidePosix(root, target) {
  const a = normPosix(root), b = normPosix(target)
  return b === a || b.startsWith(a === '/' ? '/' : a + '/')
}
function relLabel(rootRef, targetRef) {
  const a = normPosix(rootRef), b = normPosix(targetRef)
  if (b === a) return '.'
  const prefix = a === '/' ? '/' : a + '/'
  return b.startsWith(prefix) ? b.slice(prefix.length) : targetRef
}

export async function inspectExecutionReport(runner, result, facts, signal, validatedState, options = {}) {
  const report = validationBoundary({ path: '/executionReport' }, () => executionReportSchema.parse(result.executionReport))
  if (['PASS', 'COMPLETE'].includes(result.outcome) && !report.results.length) {
    reportFailure('SUPERVISION_RESULT_COVERAGE_REQUIRED', { path: '/executionReport/results', reason: 'COMPLETE requires at least one concrete result tied to a leaf criterion.' })
  }
  if (!unique(report.tests.map(test => test.id))) {
    reportFailure('SUPERVISION_DUPLICATE_TEST_ID', { path: '/executionReport/tests', reason: 'Test IDs must be unique.', duplicates: report.tests.map(t => t.id).filter((id, i, ids) => ids.indexOf(id) !== i) })
  }
  const host = runner?.host ?? runner
  const workspace = host?.workspace
  const evidencePort = host?.storage?.evidence
  if (!workspace || !evidencePort) reportFailure('SUPERVISION_HOST_PORTS_REQUIRED', { path: '/executionReport', reason: 'Host workspace and storage.evidence ports are required.' })
  const rootRef = workspace.resolvePublicPath('.')
  const resolvePublic = (rel, at) => validationBoundary({ path: at, item: rel }, () => workspace.resolvePublicPath(rel))
  const allRefs = [...result.artifacts], directoryChecks = []
  const refFields = result.artifacts.map((_ref, index) => `/artifacts/${index}`)
  const directoryPaths = report.directories.map((row, index) => resolvePublic(row.path, `/executionReport/directories/${index}/path`))
  if (!unique(directoryPaths)) {
    reportFailure('SUPERVISION_DUPLICATE_DIRECTORY', { path: '/executionReport/directories', reason: 'The same resolved directory was declared more than once.',
      duplicates: directoryPaths.filter((p, i) => directoryPaths.indexOf(p) !== i).map(p => relLabel(rootRef, p)) })
  }
  for (const [index, row] of report.directories.entries()) {
    const field = '/executionReport/directories/' + index
    signal?.throwIfAborted()
    let snapshot
    try { snapshot = await snapshotDirectoryEvidence(host, row.path, signal) }
    catch (error) {
      if (signal?.aborted) throw error
      const detail = diagnostic(error)
      error.diagnostic = { ...detail, issues: detail.issues.map(issue => ({ ...issue, path: field + '/path' })) }
      throw error
    }
    if (row.hashScheme) {
      if (snapshot.sha256 !== row.sha256) {
        reportFailure('SUPERVISION_DIRECTORY_HASH_MISMATCH', { path: field + '/sha256', item: row.path,
          reason: 'The current directory does not match the submitted host snapshot. Membership, contents or permission bits changed.',
          expected: row.sha256, observed: snapshot.sha256, ...directoryDifference(host, snapshot, row.sha256),
          repair: 'Inspect the listed differences against the intended deliverable. Restore the intended content or obtain a new snapshot only after verifying the change; do not replace the hash just to bypass a rejection.' })
      }
      allRefs.push(...snapshot.files.map(file => ({ kind: 'artifact', ref: file.path, sha256: file.sha256 })))
      refFields.push(...snapshot.files.map(() => field))
      directoryChecks.push({ path: resolvePublic(snapshot.path, field + '/path'), hashScheme: snapshot.hashScheme, sha256: snapshot.sha256,
        files: snapshot.files.length, subdirectories: snapshot.subdirectories.length, completeMembershipVerified: true })
      continue
    }
    const root = resolvePublic(snapshot.path, field + '/path')
    const paths = snapshot.files.map(file => resolvePublic(file.path, field + '/path'))
    const subdirectories = snapshot.subdirectories.map(dir => resolvePublic(dir, field + '/path'))
    const declared = row.files.map((file, i) => resolvePublic(file.path, `${field}/files/${i}/path`))
    const declaredDirectories = row.subdirectories.map((file, i) => resolvePublic(file, `${field}/subdirectories/${i}`))
    if (!unique(declared) || declared.some(file => !insidePosix(root, file))
      || !unique(declaredDirectories) || JSON.stringify([...declaredDirectories].sort()) !== JSON.stringify([...subdirectories].sort())
      || JSON.stringify([...declared].sort()) !== JSON.stringify([...paths].sort())) {
      reportFailure('SUPERVISION_DIRECTORY_MANIFEST_MISMATCH', { path: field, item: row.path, reason: 'Each row must enumerate its full recursive subtree; separate child rows do not supply parent membership.',
        missingFiles: paths.filter(p => !declared.includes(p)).map(p => relLabel(rootRef, p)),
        extraFiles: declared.filter(p => !paths.includes(p)).map(p => relLabel(rootRef, p)),
        missingDirectories: subdirectories.filter(p => !declaredDirectories.includes(p)).map(p => relLabel(rootRef, p)),
        extraDirectories: declaredDirectories.filter(p => !subdirectories.includes(p)).map(p => relLabel(rootRef, p)),
        duplicateFiles: declared.filter((p, i) => declared.indexOf(p) !== i).map(p => relLabel(rootRef, p)),
        duplicateDirectories: declaredDirectories.filter((p, i) => declaredDirectories.indexOf(p) !== i).map(p => relLabel(rootRef, p)),
        repair: 'Populate this row from existing descendant declarations, preserving their hashes; or restructure non-overlapping roots without dropping delivered files. Do not rerun work or invent evidence.' })
    }
    allRefs.push(...row.files.map(file => ({ kind: 'artifact', ref: file.path, sha256: file.sha256 })))
    refFields.push(...row.files.map((_file, i) => field + '/files/' + i))
    directoryChecks.push({ path: root, paths: [...declared].sort(), subdirectories: [...declaredDirectories].sort(), completeMembershipVerified: true })
  }
  const references = new Map(), referenceFields = new Map(), rawRefByResolved = new Map()
  for (const [index, ref] of allRefs.entries()) {
    const resolved = resolvePublic(ref.ref, refFields[index] + (refFields[index].startsWith('/artifacts/') ? '/ref' : '/path'))
    const prior = references.get(resolved)
    if (prior && prior.sha256 !== ref.sha256) {
      reportFailure('SUPERVISION_CONFLICTING_ARTIFACT_HASH', { path: refFields[index] + '/sha256', item: ref.ref, reason: 'Two declarations assign different SHA-256 values to the same file.',
        previousPath: referenceFields.get(resolved) + '/sha256', declaredHashes: [prior.sha256, ref.sha256] })
    }
    references.set(resolved, { ...ref, ref: resolved })
    rawRefByResolved.set(resolved, ref)
    referenceFields.set(resolved, refFields[index])
  }
  const metadata = [...references.entries()].map(([resolved, ref]) => {
    try {
      const originalRef = rawRefByResolved.get(resolved)
      const verified = evidencePort.verify('workspace', originalRef, signal, runner?.graph?.artifactOptions)
      const byteCount = verified?.bytes ?? workspace.statFile(originalRef.ref).size
      return {
        source: { kind: 'artifact', ref: verified?.path ?? verified?.ref ?? resolved, sha256: verified?.sha256 ?? ref.sha256 },
        bytes: byteCount,
        verified: true,
        method: 'host SHA-256 of current bytes',
      }
    } catch (error) {
      if (signal?.aborted) throw error
      const detail = diagnostic(error)
      const field = referenceFields.get(resolved)
      error.diagnostic = { ...detail, issues: detail.issues.map(issue => ({ ...issue, item: resolved,
        path: field + (issue.path || (field.startsWith('/artifacts/') ? '/ref' : '/path')) })) }
      throw error
    }
  })
  const validPaths = new Set([...references.keys(), ...directoryPaths]), testIds = new Set(report.tests.map(test => test.id))
  const batchedErrors = []
  const recordBatched = error => {
    const base = diagnostic(error)
    const primary = base.issues?.[0] ?? { path: error.details?.path ?? '', reason: error.message }
    batchedErrors.push({ error, issue: { ...primary, code: error.code ?? base.code } })
  }
  for (const [index, row] of report.results.entries()) {
    const unknownArtifacts = row.artifactRefs.filter(ref => {
      try { return !validPaths.has(workspace.resolvePublicPath(ref)) } catch { return true }
    })
    const unknownTests = row.testIds.filter(id => !testIds.has(id))
    if (unknownArtifacts.length || unknownTests.length) {
      recordBatched(located('SUPERVISION_UNKNOWN_RESULT_EVIDENCE', {
        path: `/executionReport/results/${index}`, field: `executionReport.results[${index}]`, reason: 'Result references must point to declared artifact paths and test IDs.',
        unknownArtifacts, unknownTests, declaredArtifactPaths: [...validPaths], declaredTestIds: [...testIds],
        repair: 'Correct only these references. Describe input-only sources in result/workHistory; do not invent their hashes. Preserve valid report fields and do not rerun work.' }))
    }
  }
  const shellToolIds = host?.tools?.catalog?.()?.shellToolIds
  const receipts = []
  for (const [index, test] of report.tests.entries()) {
    try {
      if (test.status === 'NOT_RUN') {
        if (test.callId !== undefined || test.quote !== undefined || test.evidence !== undefined) {
          reportFailure('SUPERVISION_NOT_RUN_HAS_RECEIPT', { path: `/executionReport/tests/${index}`, item: test.id, reason: 'NOT_RUN must omit callId and quote; it cannot claim an execution receipt.' })
        }
        receipts.push({ testId: test.id, status: 'NOT_RUN' })
        continue
      }
      const binding = test.evidence ? bindReceipt(test.evidence, facts, `/executionReport/tests/${index}/evidence`) : null
      if (binding) {
        const conflictingFields = []
        const removePaths = []
        if (test.callId !== undefined && test.callId !== binding.callId) {
          conflictingFields.push('callId')
          removePaths.push(`/executionReport/tests/${index}/callId`)
        }
        if (test.quote !== undefined && test.quote !== binding.quote) {
          conflictingFields.push('quote')
          removePaths.push(`/executionReport/tests/${index}/quote`)
        }
        if (conflictingFields.length) {
          reportFailure('RECEIPT_BINDING_CONFLICT', {
            path: `/executionReport/tests/${index}`,
            reason: 'Remove manually copied callId/quote when using an evidence binding, or keep them exactly consistent.',
            conflictingFields,
            removePaths,
            boundCallId: binding.callId,
            repair: 'In dynamic_context_rewrite_report, remove the listed removePaths in the same batch as setting evidence, or set them to match the bound receipt exactly.',
          })
        }
        test.callId = binding.callId; test.quote = binding.quote
      }
      const rawMatches = facts.tools.filter(call => call.callId === test.callId && (!binding || call.receiptScope === binding.receiptScope))
      // Astra Stage-0 Pass-10 P9-NEW-P0-05B: exclude non-terminal `NOT_RUN` (tool/deferred) markers
      // when a terminal execution receipt exists for the same callId so deferred -> result binds cleanly!
      const terminalMatches = rawMatches.filter(call => call.outcome !== 'NOT_RUN')
      const matches = terminalMatches.length > 0 ? terminalMatches : rawMatches
      if (matches.length > 1) {
        const candidateReceiptIds = receiptCatalog(facts)
          .filter(row => row.callId === test.callId)
          .slice(0, 8)
          .map(row => ({ id: row.id, sourceSha256: row.sourceSha256, name: row.name, characters: row.text.length }))
        reportFailure('RECEIPT_BINDING_AMBIGUOUS', {
          path: `/executionReport/tests/${index}/callId`,
          reason: 'This callId occurs in multiple execution segments. Select the source by immutable receipt ID.',
          candidateReceiptIds,
        })
      }
      const call = matches[0]
      if (!call || call.outcome === 'NOT_RUN' || !test.quote) {
        reportFailure('SUPERVISION_TEST_RECEIPT_REQUIRED', { path: `/executionReport/tests/${index}`, reason: 'The test must cite an existing executed tool receipt and an exact output quote.', testId: test.id, callId: test.callId,
          availableCallIds: facts.tools.filter(row => row.outcome !== 'NOT_RUN').map(row => row.callId), repair: 'Use an existing actual receipt, or mark an unrun check NOT_RUN without callId/quote.' })
      }
      if (test.status === 'PASS' && call.outcome === 'FAILED') {
        reportFailure('SUPERVISION_TEST_RECEIPT_FAILED', { path: `/executionReport/tests/${index}`, reason: 'A failed tool call cannot attest a passing test.' })
      }
      const content = receiptText(call.content), start = content.indexOf(test.quote)
      if (start < 0) {
        let excerptStart = 0
        const needles = [test.id, ...String(test.quote ?? '').split(/[^A-Za-z0-9_.-]+/).filter(tok => tok.length >= 4)].filter(Boolean)
        for (const needle of needles) {
          const hit = content.indexOf(needle)
          if (hit >= 0) {
            const lineStart = content.lastIndexOf('\n', hit)
            excerptStart = lineStart >= 0 ? lineStart + 1 : Math.max(0, hit - 40)
            break
          }
        }
        const availableExcerpt = content.length ? safeExcerpt(content, excerptStart, 400) : { start: 0, end: 0, text: '' }
        const tailExcerpt = content.length > 400 && availableExcerpt.end < content.length
          ? safeExcerpt(content, Math.max(0, content.length - 400), 400)
          : undefined
        reportFailure('SUPERVISION_TEST_QUOTE_NOT_FOUND', { path: `/executionReport/tests/${index}/quote`, reason: 'The declared quote is not a verbatim substring of the cited recorded output.', testId: test.id, callId: test.callId, quote: test.quote,
          availableExcerpt,
          ...(tailExcerpt ? { tailExcerpt } : {}),
          repair: 'Copy an exact verbatim substring from availableExcerpt.text or tailExcerpt.text (or the full recorded output of this callId); omit host metadata and do not paraphrase or synthesize output.' })
      }
      const includeCommand = Array.isArray(shellToolIds)
        ? shellToolIds.includes(call.name)
        : typeof call.arguments?.command === 'string'
      receipts.push({ testId: test.id, callId: call.callId, tool: call.name,
        ...(includeCommand ? { command: call.arguments?.command } : {}), outcome: call.outcome,
        keyOutput: test.quote, sourceSha256: digest(content), start: binding?.start ?? start, end: binding?.end ?? start + test.quote.length,
        qualification: 'Exact excerpt from a recorded receipt, not proof that omitted output has no counterexample.' })
    } catch (error) {
      if (signal?.aborted || !error?.code) throw error
      recordBatched(error)
    }
  }
  const state = validatedState ?? runner?.graph?.read?.(), enabled = acceptanceEnabled(state)
  const routeDeliveryPlan = options?.routeDeliveryPlan ?? null
  const verifiedCitationIndices = new Set()
  const citationReceipts = []
  if (enabled && Array.isArray(report.verification)) {
    for (const [vIndex, row] of report.verification.entries()) {
      if (!Array.isArray(row.sourceCitations) || !row.sourceCitations.length) continue
      let rowOk = true
      for (const [cIndex, citation] of row.sourceCitations.entries()) {
        const cPath = `/executionReport/verification/${vIndex}/sourceCitations/${cIndex}`
        try {
          const binding = citation.evidence ? bindReceipt(citation.evidence, facts, `${cPath}/evidence`) : null
          const callId = binding ? binding.callId : citation.callId
          const quote = binding ? binding.quote : citation.quote
          if (binding && ((citation.callId !== undefined && citation.callId !== binding.callId)
              || (citation.quote !== undefined && citation.quote !== binding.quote))) {
            reportFailure('RECEIPT_BINDING_CONFLICT', {
              path: cPath,
              reason: 'Remove manually copied callId/quote when using an evidence binding, or keep them exactly consistent.',
              boundCallId: binding.callId,
            })
          }
          const rawMatches = facts.tools.filter(call => call.callId === callId && (!binding || call.receiptScope === binding.receiptScope))
          const terminalMatches = rawMatches.filter(call => call.outcome !== 'NOT_RUN')
          const matches = terminalMatches.length > 0 ? terminalMatches : rawMatches
          if (matches.length > 1) {
            reportFailure('RECEIPT_BINDING_AMBIGUOUS', {
              path: `${cPath}/callId`,
              reason: 'This callId occurs in multiple execution segments. Select the source by immutable receipt ID.',
            })
          }
          const call = matches[0]
          if (!call || call.outcome === 'NOT_RUN' || !quote) {
            reportFailure('SUPERVISION_CITATION_RECEIPT_REQUIRED', {
              path: cPath,
              reason: 'Each sourceCitation must cite an existing executed read/tool receipt and a verbatim quote.',
              requirementId: row.requirementId,
              callId,
            })
          }
          if (call.outcome === 'FAILED') {
            reportFailure('SUPERVISION_CITATION_RECEIPT_FAILED', {
              path: cPath,
              reason: 'A failed tool call cannot serve as a verified factual sourceCitation.',
              requirementId: row.requirementId,
              callId,
            })
          }
          const content = receiptText(call.content), start = content.indexOf(quote)
          if (start < 0) {
            reportFailure('SUPERVISION_CITATION_QUOTE_NOT_FOUND', {
              path: `${cPath}/quote`,
              reason: 'The declared sourceCitation quote is not a verbatim substring of the cited recorded output.',
              requirementId: row.requirementId,
              callId,
              quote,
              availableExcerpt: content.length ? safeExcerpt(content, 0, 400) : { start: 0, end: 0, text: '' },
            })
          }
          citationReceipts.push({
            requirementId: row.requirementId,
            callId: call.callId,
            tool: call.name,
            outcome: call.outcome,
            quote,
            sourceSha256: digest(content),
            start: binding?.start ?? start,
            end: binding?.end ?? start + quote.length,
            qualification: 'Exact excerpt from a recorded read/tool receipt supporting a factual explanation or static inspection.',
          })
        } catch (error) {
          rowOk = false
          if (signal?.aborted || !error?.code) throw error
          recordBatched(error)
        }
      }
      if (rowOk) verifiedCitationIndices.add(vIndex)
    }
  }
  let verification = null
  if (enabled) {
    try {
      verification = requireCoverage(report.verification ?? [], acceptancePlan(state), report.tests, '/executionReport/verification', {
        goalDeliveryMap: routeDeliveryPlan?.goalDeliveryMap ?? null,
        verifiedCitationIndices,
      })
    } catch (error) {
      if (signal?.aborted || !error?.code) throw error
      recordBatched(error)
    }
  }
  if (enabled && ['PASS', 'COMPLETE'].includes(result.outcome)) {
    let terminal = state.graph.state.plan.nodes.find(node => node.parent === null)
    while (terminal?.kind === 'container') terminal = state.graph.state.plan.nodes.find(node => node.id === terminal.terminal)
    const targetTaskId = options?.taskId ?? state.supervision.pending?.report.taskId
    if (terminal?.id && terminal.id === targetTaskId) {
      if (verification) {
        const missing = acceptancePlan(state).requirements.filter(row => !verification.covered.includes(row.id))
        if (missing.length) {
          recordBatched(located('ACCEPTANCE_FINAL_COVERAGE_REQUIRED', {
            path: '/executionReport/verification',
            reason: 'The terminal delivery report must address every original requirement, distinguishing evidence and limitations.',
            missing: missing.map(row => row.id),
            repair: 'Use dynamic_context_rewrite_report with op="set", path="/executionReport/verification/-" to append one verification entry for each missing requirementId, then call dynamic_context_submit_report.',
          }))
        }
      }
      if (acceptancePlan(state).deliveryRequired && !report.delivery) {
        recordBatched(located('ACCEPTANCE_DELIVERY_REQUIRED', { path: '/executionReport', reason: 'The initial contract requires a structured delivery inventory on the terminal leaf.' }))
      }
    }
  }
  if (batchedErrors.length === 1) throw batchedErrors[0].error
  if (batchedErrors.length > 1) {
    throwBatchedDiagnostic(batchedErrors[0].error, batchedErrors.map(item => item.issue))
  }
  const deliveries = enabled ? await inspectDelivery(runner, report, signal) : null
  const unverifiedConsumerDeliveries = deliveries
    ?.filter(item => item.consumer && item.consumer.inputBytesMatched !== true)
    .map(item => ({ id: item.id, reason: item.consumer.unverifiedReason ?? item.unverifiedReason ?? 'CONSUMER_INPUT_UNVERIFIED' }))
  return { submission: { ...result, executionReport: report, artifacts: metadata.map(item => item.source) },
    programValidation: {
      ...(enabled ? { verification, deliveries, ...(unverifiedConsumerDeliveries?.length ? { unverifiedConsumerDeliveries } : {}) } : {}),
      ...(routeDeliveryPlan ? { routeDeliveryPlan } : {}),
      verifiedArtifacts: metadata,
      directories: directoryChecks,
      testQuotesBoundToReceipts: true,
      method: 'Host-only directory membership and SHA-256 validation; repeated immediately before commit. Model performs semantic acceptance only.',
    },
    acceptanceEvidence: {
      tests: receipts,
      ...(citationReceipts.length ? { sourceCitations: citationReceipts } : {}),
    } }
}

/** Historical accepted results, never raw tools, failed assemblies or model reasoning. */
export function executionReportHistory(state) {
  return state.supervision.outcomes.map(entry => ({ task: state.graph.state.plan.nodes.find(node => node.id === entry.taskId).key,
    attemptId: entry.attemptId, contextVersion: entry.contextVersion, revision: entry.revision,
    outcome: entry.result.outcome, summary: entry.result.summary,
    results: entry.result.executionReport?.results ?? [], directories: entry.result.executionReport?.directories ?? [],
    limitations: entry.result.executionReport?.limitations ?? [],
    reportSha256: digest(entry.result), source: entry.evidence, reportValid: !state.invalidatedReports?.includes(entry.taskId)
      && !state.graph.events.some(event => event.type === 'REOPENED' && event.data.attempts.some(row => row.attemptId === entry.attemptId && row.nodeId === entry.taskId)),
    ...(state.graph.events.some(event => event.type === 'REOPENED' && event.data.attempts.some(row => row.attemptId === entry.attemptId && row.nodeId === entry.taskId))
      ? { rework: 'REVOKED_FOR_NEW_ATTEMPT', qualificationOfRevocation: 'Original disposition and review remain historical facts. This report no longer supplies current completion evidence.' } : {}),
    qualification: 'Historical accepted disposition and reported results, not current file verification or global goal acceptance.' }))
}
