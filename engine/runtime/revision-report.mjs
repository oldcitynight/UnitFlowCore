// SPDX-License-Identifier: GPL-3.0-only
import presetText from '../policies/context-templates.json' with { type: 'json' }
import { located, validationBoundary } from 'unitflow-core/validation'
import { z } from 'zod'
import { canonical, copy, digest } from 'unitflow-core/graph'

const nonempty = z.string().trim().min(1)
const fail = (code, detail = {}) => { throw located(code, detail) }

export const modificationReportSchema = z.object({
  summary: nonempty,
  changes: z.array(z.object({
    path: nonempty,
    why: nonempty,
    evidence: z.array(z.object({ factId: nonempty, pointer: z.string(), quote: nonempty }).strict()).min(1),
  }).strict()),
}).strict()

export const UPDATE_REPORT_INSTRUCTION = presetText.UPDATE_REPORT_INSTRUCTION
export const REVIEW_REPORT_INSTRUCTION = presetText.REVIEW_REPORT_INSTRUCTION
export const EVIDENCE_POINTER_INSTRUCTION = presetText.EVIDENCE_POINTER_INSTRUCTION

const escape = value => String(value).replaceAll('~', '~0').replaceAll('/', '~1')

export function revisionEvidenceCatalog(facts) {
  return facts.map(fact => {
    let value
    try { value = JSON.parse(fact.text) } catch { return { factId: fact.id, fields: [{ pointer: '', preview: fact.text.slice(0, 240) }] } }
    const fields = []
    const walk = (node, pointer) => {
      if (node && typeof node === 'object') {
        for (const [key, child] of Object.entries(node)) walk(child, pointer + '/' + escape(key))
      } else {
        fields.push({ pointer, preview: (typeof node === 'string' ? node : canonical(node)).slice(0, 240) })
      }
    }
    walk(value, '')
    return { factId: fact.id, pointerRoot: 'The parsed content of this fact.text, NOT the outer {id,text} wrapper.', fields }
  })
}

const edgeKey = edge => [
  edge.kind,
  edge.from,
  edge.to,
  ...(edge.outcome === undefined ? [] : [JSON.stringify(edge.outcome)]),
  ...(edge.case === undefined ? [] : [JSON.stringify(edge.case)]),
].map(escape).join('/')

function expandedContext(snapshot, proposal) {
  if (!proposal.contextGraph) return null
  return {
    ...proposal.contextGraph,
    nodes: proposal.contextGraph.nodes.map(node =>
      node.retain ? copy(snapshot.contextGraph.nodes.find(old => old.key === node.key)) : node),
  }
}

export function revisionChanges(snapshot, proposal) {
  const changes = []
  const push = (path, before, after) => {
    if (canonical(before ?? null) !== canonical(after ?? null)) changes.push({ path, before: before ?? null, after: after ?? null })
  }
  const collection = (prefix, before, after, key, fields) => {
    const old = new Map(before.map(row => [key(row), row]))
    const next = new Map(after.map(row => [key(row), row]))
    for (const id of [...new Set([...old.keys(), ...next.keys()])].sort()) {
      if (!fields || !old.has(id) || !next.has(id)) push(prefix + '/' + id, old.get(id), next.get(id))
      else for (const field of fields) push(prefix + '/' + id + '/' + field, old.get(id)[field], next.get(id)[field])
    }
  }
  push('/taskGraph/title', snapshot.taskGraph.title, proposal.taskGraph.title)
  const beforeOrder = snapshot.taskGraph.nodes.map(node => node.key)
  const afterOrder = proposal.taskGraph.nodes.map(node => node.key)
  if (canonical(beforeOrder.filter(key => afterOrder.includes(key))) !== canonical(afterOrder.filter(key => beforeOrder.includes(key)))) {
    push('/taskGraph/nodeOrder', beforeOrder, afterOrder)
  }
  collection('/taskGraph/nodes', snapshot.taskGraph.nodes, proposal.taskGraph.nodes, row => escape(row.key))
  for (const change of changes.filter(row => row.path.startsWith('/taskGraph/nodes/'))) {
    change.beforeIndex = change.before ? beforeOrder.indexOf(change.before.key) : null
    change.afterIndex = change.after ? afterOrder.indexOf(change.after.key) : null
  }
  collection('/taskGraph/edges', snapshot.taskGraph.edges, proposal.taskGraph.edges, edgeKey)
  if (snapshot.linked) {
    const next = expandedContext(snapshot, proposal)
    collection('/contextGraph/nodes', snapshot.contextGraph.nodes, next.nodes, row => escape(row.key))
    collection(
      '/contextGraph/bindings',
      snapshot.contextGraph.bindings,
      next.bindings,
      row => escape(row.task),
      ['instruction', 'contexts', 'inheritReports', 'tools', 'completion'],
    )
    for (const task of proposal.invalidateReports.filter(task => !(snapshot.invalidatedReports ?? []).includes(task))) {
      push('/invalidateReports/' + escape(task), false, true)
    }
  }
  return changes
}

function sourceValue(fact, pointer) {
  if (pointer === '') return fact.text
  const invalid = detail => fail('REVISION_REPORT_EVIDENCE_POINTER_INVALID', {
    factId: fact.id,
    pointer,
    root: 'JSON.parse(fact.text), not the outer fact wrapper',
    ...detail,
  })
  if (!pointer.startsWith('/')) invalid({ reason: 'Nonempty pointer must start with /' })
  let value
  try { value = JSON.parse(fact.text) } catch { invalid({ reason: 'This fact is plain text; use empty pointer and an exact quote.' }) }
  for (const part of pointer.slice(1).split('/')) {
    if (/~(?![01])/u.test(part)) invalid({ reason: 'Use ~0 and ~1 for pointer escaping.' })
    const key = part.replaceAll('~1', '/').replaceAll('~0', '~')
    if (!value || typeof value !== 'object' || !Object.hasOwn(value, key)) {
      invalid({
        missingSegment: key,
        availableChildren: value && typeof value === 'object' ? Object.keys(value) : [],
        repair: 'Use the field names in evidenceCatalog and correct this pointer locally.',
      })
    }
    value = value[key]
  }
  return typeof value === 'string' ? value : canonical(value)
}

export function validateModificationReport(snapshot, proposal, facts) {
  const report = validationBoundary({ path: '/modificationReport' }, () => modificationReportSchema.parse(proposal.modificationReport))
  const changes = proposal.disposition === 'REVISE' ? revisionChanges(snapshot, proposal) : []
  const paths = report.changes.map(row => row.path)
  if (new Set(paths).size !== paths.length || canonical([...paths].sort()) !== canonical(changes.map(row => row.path).sort())) {
    fail('REVISION_REPORT_CHANGE_COVERAGE', {
      path: '/modificationReport/changes',
      reason: 'Every actual change must have exactly one explanation and evidence entry.',
      missing: changes.filter(row => !paths.includes(row.path)).map(row => row.path),
      extra: paths.filter(p => !changes.some(row => row.path === p)),
      duplicate: paths.filter((p, index) => paths.indexOf(p) !== index),
      repair: 'Correct only the modification report coverage; do not invent or silently drop graph changes.',
    })
  }
  const evidence = []
  for (const row of report.changes) {
    for (const ref of row.evidence) {
      const fact = facts.find(item => item.id === ref.factId)
      if (!fact || !proposal.evidenceIds.includes(ref.factId)) {
        fail('REVISION_REPORT_UNKNOWN_EVIDENCE', {
          path: '/modificationReport/changes/' + report.changes.indexOf(row) + '/evidence',
          changePath: row.path,
          factId: ref.factId,
          reason: 'Evidence must name an existing fact included in evidenceIds.',
          allowed: facts.map(f => f.id),
        })
      }
      const point = '/modificationReport/changes/' + report.changes.indexOf(row) + '/evidence/' + row.evidence.indexOf(ref)
      const source = validationBoundary({ path: point + '/pointer' }, () => sourceValue(fact, ref.pointer))
      const start = source.indexOf(ref.quote)
      if (start < 0) {
        fail('REVISION_REPORT_EVIDENCE_QUOTE_MISMATCH', {
          path: point + '/quote',
          reason: 'The quote is not a verbatim substring of the identified source field.',
          changePath: row.path,
          factId: ref.factId,
          pointer: ref.pointer,
          quote: ref.quote,
          sourcePreview: source.slice(0, 240),
          repair: 'Copy a verbatim substring from this source field; retain other valid changes.',
        })
      }
      evidence.push({ changePath: row.path, ...ref, sourceValue: source, sourceSha256: digest(source), start, end: start + ref.quote.length })
    }
  }
  return { report, changes, evidence }
}

function closure(graph, task) {
  const binding = graph.bindings.find(row => row.task === task)
  if (!binding) return null
  const nodes = new Map()
  const visit = key => {
    if (nodes.has(key)) return
    const node = graph.nodes.find(row => row.key === key)
    if (!node) fail('REVISION_REVIEW_UNKNOWN_CONTEXT')
    nodes.set(key, node)
    node.parents.forEach(visit)
  }
  binding.contexts.forEach(visit)
  return { binding, contexts: [...nodes.values()].sort((a, b) => a.key.localeCompare(b.key)) }
}

export function scopedReviewInput({ contract, snapshot, proposal, validated, programValidation }) {
  const affectedContexts = []
  if (snapshot.linked) {
    const next = expandedContext(snapshot, proposal)
    for (const task of new Set([...snapshot.contextGraph.bindings, ...next.bindings].map(row => row.task))) {
      const before = closure(snapshot.contextGraph, task)
      const after = closure(next, task)
      if (canonical(before) !== canonical(after)) affectedContexts.push({ task, before, after })
    }
  }
  const affectedTasks = new Set(affectedContexts.map(row => row.task))
  for (const change of validated.changes) {
    for (const value of [change.before, change.after]) {
      if (value?.kind === 'leaf') affectedTasks.add(value.key)
      if (change.path.startsWith('/taskGraph/edges/') && value) {
        affectedTasks.add(value.from)
        affectedTasks.add(value.to)
      }
    }
  }
  const result = {
    contract,
    ...(snapshot.supervisionReview?.runtimeSemantics ? { runtimeSemantics: copy(snapshot.supervisionReview.runtimeSemantics) } : {}),
    modificationReport: validated.report,
    changes: validated.changes,
    evidence: validated.evidence,
    affectedContexts,
    programValidation: {
      ...programValidation,
      ...(programValidation.proposedContextUse ? { proposedContextUse: programValidation.proposedContextUse.filter(row => affectedContexts.some(item => item.task === row.task)) } : {}),
      reportChangeCoverage: 'EXACT',
      reportEvidenceQuotes: 'VERIFIED',
      affectedTaskStates: Object.fromEntries([...affectedTasks].filter(task => snapshot.taskStates?.[task]).map(task => [task, copy(snapshot.taskStates[task])])),
      acceptedDispositions: (snapshot.executionReports ?? []).filter(report => affectedTasks.has(report.task)).map(({ task, outcome, reportValid }) => ({ task, outcome, reportValid })),
      baseRevision: snapshot.revision,
      baseChecksum: snapshot.checksum,
      proposalHash: digest(proposal),
      requirementCoverage: proposal.coverage,
      retirements: proposal.retirements,
      scope: 'Changed content and its affected context closure; no executor logs or updater deliberation.',
    },
  }
  return deduplicateReviewContexts(result)
}

/** Identical large context bodies used by diff and closures are represented once.
 * This is lossless input representation, not summarization or evidence selection. */
function deduplicateReviewContexts(input) {
  const result = copy(input)
  const entries = []
  const occurrences = new Map()
  const add = (object, field) => {
    const node = object[field]
    if (!node || typeof node.content !== 'string' || node.content.length < 4096) return
    const sha256 = digest(node)
    entries.push({ object, field, node, sha256 })
    occurrences.set(sha256, (occurrences.get(sha256) ?? 0) + 1)
  }
  for (const change of result.changes.filter(row => row.path.startsWith('/contextGraph/nodes/'))) {
    add(change, 'before')
    add(change, 'after')
  }
  for (const row of result.affectedContexts) {
    for (const phase of ['before', 'after']) {
      const nodes = row[phase]?.contexts
      if (nodes) for (let i = 0; i < nodes.length; i++) add(nodes, i)
    }
  }
  const catalog = new Map()
  for (const { object, field, node, sha256 } of entries) {
    if (occurrences.get(sha256) > 1) {
      const id = 'context-' + sha256
      catalog.set(id, { id, sha256, node })
      object[field] = { key: node.key, contextRef: id, sha256 }
    }
  }
  if (catalog.size) {
    result.contextCatalog = [...catalog.values()]
    result.programValidation.contextRepresentation = 'Exact large-node deduplication; resolve contextRef using this input contextCatalog. No original node content removed or summarized.'
  }
  return result
}
