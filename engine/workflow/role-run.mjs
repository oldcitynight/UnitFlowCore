// SPDX-License-Identifier: GPL-3.0-only
import { digest } from 'unitflow-core/graph'
export function roleRunId(role, uuid) {
  const hash = digest(role)
  const component = role.length > hash.length ? 'hash_' + hash : role
  return 'revision_' + component + '_' + uuid
}
