// SPDX-License-Identifier: GPL-3.0-only
import { copy } from 'unitflow-core/graph'
import { describe } from 'unitflow-core/rules'
import { expandedUnit, directUnit, graphPresentation, branchLayout } from './view-model-browser.mjs'

export { expandedUnit, directUnit, graphPresentation, branchLayout }

// Each wire describes the signed tests on its own source. A repeated source
// with different tests can have mixed evidence within the target's alternatives.
function sourceTests(expr, key, outcome, negated = false) {
  if (expr.node) return expr.node === key ? [expr.in.includes(outcome) !== negated] : []
  if (expr.not) return sourceTests(expr.not, key, outcome, !negated)
  return (expr.all ?? expr.any).flatMap(term => sourceTests(term, key, outcome, negated))
}

export function formatGraphView(display, plan, pending = null) {
  const parents = new Map(plan.nodes.map(node => [node.id, node.parent]))
  const blocked = new Set(display.pendingButBlocked.filter(node => node.unmetPrerequisites.length).map(node => node.id))
  const choices = rows => pending ? [] : rows.map(({ id, choice }) => ({ id, choice }))
  const labels = Object.fromEntries(plan.nodes.map(n => [n.key, n.label]))
  const byId = new Map(plan.nodes.map(node => [node.id, node]))
  const states = new Map(display.nodes.map(node => [node.id, node.ruleState]))
  const reference = (from, to) => {
    const outcome = states.get(from)
    if (!['PASS', 'FAILED', 'BLOCK'].includes(outcome)) return 'PENDING'
    const tests = (byId.get(to).rules ?? []).flatMap(row => sourceTests(row.when, byId.get(from).key, outcome))
    return tests.every(Boolean) ? 'MATCH' : tests.some(Boolean) ? 'MIXED' : 'MISS'
  }
  const terminals = new Set(plan.nodes.map(node => node.terminal).filter(Boolean))
  const policy = plan.hierarchy?.version === 2 ? { version: 2, maxDepth: plan.hierarchy.maxGroupDepth } : plan.hierarchy
  return {
    revision: display.revision,
    title: display.graph.title,
    ...(plan.hierarchy ? {
      hierarchy: {
        ...copy(policy),
        focusScopeId: display.focusScopeId ?? display.hierarchy.pending?.scopeId
          ?? parents.get(display.active?.nodeId ?? display.legalNext[0]?.id) ?? plan.nodes.find(node => node.parent === null).id,
        pending: copy(display.hierarchy.pending),
        complete: display.goalReached,
      },
    } : {}),
    nodes: display.nodes.map(({ id, label, kind, status, disposition, branchState, selectedBranch, terminal, acceptance, gate, ruleState, rules }) => ({
      ...(ruleState ? { ruleState, ruleText: rules.map(row => row.id + ' · ' + describe(row.when, labels)) } : {}),
      id,
      label,
      ...(plan.hierarchy?.version === 2 ? { kind: 'unit', mode: kind === 'container' ? 'planned' : 'direct' } : { kind }),
      status,
      parent: parents.get(id),
      ...(disposition === undefined ? {} : { disposition }),
      ...(terminal ? { terminal, acceptance, gate } : {}),
      ...(terminals.has(id) ? { isTerminal: true } : {}),
      ...(blocked.has(id) && !display.legalNext.some(node => node.id === id) ? { blocked: true } : {}),
      ...(branchState ? { branchState } : {}),
      ...(selectedBranch ? { selectedBranch } : {}),
    })),
    edges: plan.edges.map(({ from, to, kind, outcome, case: selectedCase }) => ({
      from,
      to,
      kind,
      ...(kind === 'rule' ? { reference: reference(from, to) } : {}),
      ...(outcome === undefined ? {} : { outcome }),
      ...(selectedCase === undefined ? {} : { case: selectedCase }),
    })),
    active: display.active ? { nodeId: display.active.nodeId, recoveryRequired: display.active.recoveryRequired } : null,
    pending,
    legalNext: choices(display.legalNext),
    skipChoices: choices(display.skipChoices),
  }
}
