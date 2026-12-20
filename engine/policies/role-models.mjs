// SPDX-License-Identifier: GPL-3.0-only
import { z } from 'zod'
import { digest } from 'unitflow-core/graph'
import { located } from 'unitflow-core/validation'
import { bundledRoles } from '../workflow/roles.mjs'
import { registration } from './role-policy.mjs'
import { policyPriority } from './policy-selectors.mjs'

export const ROLE_MODELS_SERVICE = 'dynamicContextRoleModels'

function deepFreeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.values(value).forEach(deepFreeze)
    Object.freeze(value)
  }
  return value
}

const DEFAULT_CONNECTION_FIELDS = Object.freeze([
  'endpoint', 'auth', 'apiKeyEnv', 'api', 'protocol',
  'thinking', 'reasoningEffort', 'responseModelAliases', 'generation',
])

const name = z.string().trim().min(1).max(256)
const genericDirectSchema = z.object({
  endpoint: z.string().refine(value => {
    try {
      const url = new URL(value)
      return ['http:', 'https:'].includes(url.protocol) && !url.username && !url.password && !url.search && !url.hash
    } catch { return false }
  }, 'Explicit HTTP endpoint without credentials, query or fragment required').optional(),
  apiKeyEnv: z.string().regex(/^[A-Z][A-Z0-9_]*$/).optional(),
}).passthrough()

const backendSchema = z.object({
  provider: name.optional(),
  model: name,
  direct: genericDirectSchema.optional(),
}).strict()

const referenceSchema = z.union([name, backendSchema])
const declaration = registration.extend({ backend: referenceSchema, priority: policyPriority.default(0) })
const keyOf = row => JSON.stringify([row.pluginId, row.registrationId])

function checkNativeProvider(backend) {
  if (backend?.direct && !backend.provider) throw located('ROLE_NATIVE_PROVIDER_REQUIRED', { path: '/backend/provider',
    reason: 'Select the host provider ID that owns this native API connection. The direct endpoint is used by Direct roles.' })
}
function checkDirectProvider(backend, originalProvider) {
  if (backend?.provider && backend.provider !== originalProvider && !backend.direct) throw located('ROLE_MODEL_ENDPOINT_REQUIRED', {
    path: '/backend/direct/endpoint', item: backend.provider, reason: 'A different Direct provider needs its own API connection and credential reference.' })
}
const assignable = (role, directory) => {
  directory.resolve(role)
  if (role === 'compaction') throw located('ROLE_MODEL_INHERITED', { path: '/role', item: role,
    reason: 'Compaction uses the model and API backend of the role whose context is being compressed.' })
}

function parseBackend(raw, validateBackend) {
  const parsed = backendSchema.parse(raw)
  if (typeof validateBackend === 'function') {
    const validated = validateBackend(parsed)
    return validated !== undefined ? validated : parsed
  }
  return parsed
}

export class RoleModelRegistry {
  #backends
  #host
  #validateBackend
  #defaults = new Map()
  #plugins = new Map()
  constructor(backends = {}, defaults = {}, { provider, transport, directory = bundledRoles, validateBackend, host } = {}) {
    this.directory = directory
    this.#validateBackend = validateBackend ?? host?.llm?.validateBackend ?? null
    const parsedBackends = Object.entries(z.record(name, z.unknown()).parse(backends)).map(([k, v]) => [k, parseBackend(v, this.#validateBackend)])
    this.#backends = new Map(parsedBackends)
    this.#host = { provider, transport }
    for (const [role, value] of Object.entries(defaults)) {
      assignable(role, this.directory)
      const ref = typeof value === 'string' ? name.parse(value) : parseBackend(value, this.#validateBackend)
      this.#defaults.set(role, this.#choice(role, ref, { kind: 'config' }))
    }
  }
  #choice(role, ref, source) {
    const value = typeof ref === 'string' ? this.#backends.get(ref) : ref
    if (!value) throw located('ROLE_MODEL_BACKEND_UNKNOWN', { path: '/backend', item: ref, allowed: [...this.#backends.keys()] })
    if (role === 'controller' || role === 'preplanning' || this.#host.transport === 'native-guarded') checkNativeProvider(value)
    else if (this.#host.transport === 'direct') checkDirectProvider(value, this.#host.provider)
    return deepFreeze({ backend: structuredClone(value), ...(typeof ref === 'string' ? { backendId: ref } : {}), source })
  }
  register(input) {
    const row = declaration.parse(input)
    assignable(row.role, this.directory)
    const validatedRef = typeof row.backend === 'string' ? row.backend : parseBackend(row.backend, this.#validateBackend)
    const normalizedRow = { ...row, backend: validatedRef }
    const key = keyOf(normalizedRow)
    if (this.#plugins.has(key)) throw located('ROLE_REGISTRATION_DUPLICATE', { path: '/registrationId', item: normalizedRow.registrationId })
    const { pluginId, registrationId, priority } = normalizedRow
    const entry = { row: normalizedRow, choice: this.#choice(normalizedRow.role, validatedRef, { kind: 'plugin', pluginId, registrationId, priority }) }
    this.#plugins.set(key, entry)
    return () => { if (this.#plugins.get(key) === entry) this.#plugins.delete(key) }
  }
  resolveBackend(role, backendId) {
    assignable(role, this.directory)
    if (typeof backendId !== 'string' || !backendId.trim()) return null
    const id = backendId.trim()
    if (!this.#backends.has(id)) return null
    return this.#choice(role, id, { kind: 'profile-alias', backendId: id })
  }
  resolve(role, scope = {}) {
    assignable(role, this.directory)
    let winner
    for (const [key, entry] of this.#plugins) {
      const { row } = entry
      if (row.role !== role || !Object.entries(row.scope).every(([field, value]) => scope[field] === value)) continue
      if (!winner || row.priority > winner.row.priority || row.priority === winner.row.priority && key > keyOf(winner.row)) winner = entry
    }
    return winner?.choice ?? this.#defaults.get(role) ?? null
  }
  list() {
    return structuredClone({ backends: Object.fromEntries(this.#backends), roles: Object.fromEntries(this.#defaults),
      registrations: [...this.#plugins.entries()].sort(([a], [b]) => a < b ? -1 : 1).map(([, entry]) => entry.row),
      inherited: { compaction: 'triggering-role' } })
  }
  credentialEnvironment() {
    return [...this.#backends.values(), ...[...this.#defaults.values()].map(row => row.backend),
      ...[...this.#plugins.values()].map(row => row.choice.backend)].map(row => row.direct?.apiKeyEnv).filter(Boolean)
  }
}
export const RoleModelPolicy = RoleModelRegistry

const connectionOf = (direct, fields = DEFAULT_CONNECTION_FIELDS) =>
  direct && typeof direct === 'object'
    ? Object.fromEntries(fields.filter(key => Object.hasOwn(direct, key)).map(key => [key, direct[key]]))
    : undefined

/** Store only route fields and credential references. A checkpoint binds an
 * effective route independently of later configuration or registration changes. */
export function bindRoleModel(runner, role, scope, base, saved, { backendAlias = null } = {}) {
  if (saved === null) return { config: base } // A pre-routing checkpoint retains its original backend.
  const alias = typeof backendAlias === 'string' && backendAlias.trim() ? backendAlias.trim() : null
  if (saved === undefined && !alias) {
    saved = runner?.roleDirectory?.frozen?.(role)?.modelRoute
  }
  let route
  if (saved !== undefined) {
    const { checksum, ...body } = saved
    if (body.version !== 1 || body.role !== role || checksum !== digest(body)) throw located('ROLE_MODEL_RECEIPT_CHANGED', { path: '/modelRoute', item: role })
    route = body
  } else {
    const choice = (alias ? runner?.roleModels?.resolveBackend?.(role, alias) : null)
      ?? runner?.roleModels?.resolve(role, alias ? { ...scope, reviewProfile: alias } : scope)
    const selected = choice?.backend, provider = selected?.provider ?? base.provider, model = selected?.model ?? base.model
    let direct
    if (base.transport === 'direct') {
      checkDirectProvider(selected, base.provider)
      direct = selected?.direct ?? connectionOf(base.direct)
      if (!selected?.direct && direct && model !== base.model) direct = { ...direct, responseModelAliases: [] }
    } else checkNativeProvider(selected)
    route = { version: 1, role, provider, model, ...(direct ? { direct } : {}), source: choice?.source ?? { kind: 'inherited' },
      ...(choice?.backendId ? { backendId: choice.backendId } : {}) }
  }
  if (saved && base.transport === 'direct') checkDirectProvider(route, base.provider)
  const receipt = deepFreeze({ ...route, checksum: digest(route) })
  const config = { ...base, provider: route.provider, model: route.model }
  if (route.direct) {
    config.direct = { ...base.direct }
    for (const field of DEFAULT_CONNECTION_FIELDS) delete config.direct[field]
    Object.assign(config.direct, route.direct)
  }
  return { receipt, config }
}

export function roleReasoningSource(base, effective, sourceAgent) {
  if (base.provider === effective.provider && base.model === effective.model && base.direct?.endpoint === effective.direct?.endpoint)
    return sourceAgent
}

export function nativeRoleModel(base, selection) {
  if (!selection) return base
  checkNativeProvider(selection.backend)
  const provider = selection.backend.provider ?? base.provider, model = selection.backend.model
  if (provider === base.provider && model === base.model) return base
  const { reasoningEffort, ...options } = base
  return { ...options, provider, model }
}

export function nativeRouteFields({ provider, model, reasoningEffort }) {
  return { provider, model, ...(reasoningEffort === undefined ? {} : { reasoningEffort }) }
}

export function applyNativeRoute(options, route) {
  const { reasoningEffort, ...current } = options
  return { ...current, ...route }
}

/** Basic host compactors record the same auxiliary options object they stream.
 * Overriding the route here also records the backend actually used in its receipt. */
export function followNativeCompaction(options, route) {
  if (options.purpose === 'compaction' && route?.provider && route?.model) {
    options.provider = route.provider
    options.model = route.model
  }
}
