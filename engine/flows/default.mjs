// SPDX-License-Identifier: GPL-3.0-only
// Each function is resumed with the same binding, including when a planned unit
// waits for its terminal child. Built-in roles use the same registration IDs as extensions.
export const version = 'unit-workflow-1'
export async function runUnit(unit) {
  const route = await unit.route()
  if (route === 'planned') return await unit.children()
  return await unit.execute()
}
export async function betweenUnits(layer, event) {
  if (event.kind === 'proposal') await layer.reviewResult()
  else await layer.reviewGate()
}
export async function onBlockage(scope) {
  await scope.reviewBlockage()
}
export async function onUserInput(scope, message) {
  await scope.dispatchUser(message)
}
