// SPDX-License-Identifier: GPL-3.0-only
export function profileDeclaration(ids) {
  const names = [...new Set(ids)].sort()
  return (
    'export type Role = ' +
    (names.map(id => JSON.stringify(id)).join(' | ') || 'never') +
    '\n' +
    'export type Workflow = import("unitflow-core/workflow-sdk", { with: { "resolution-mode": "import" } }).Workflow<Role>\n'
  )
}
