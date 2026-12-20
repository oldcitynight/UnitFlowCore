// SPDX-License-Identifier: GPL-3.0-only
export function flowError(code, detail) {
  return Object.assign(new Error(code + (detail ? ' — ' + detail : '')), { code })
}
