// SPDX-License-Identifier: GPL-3.0-only
import { z } from 'zod'
import { digest } from 'unitflow-core/graph'
import { located } from 'unitflow-core/validation'
import { bundledRoles, RoleDirectory, roleSettings } from '../workflow/roles.mjs'
import { RolePromptRegistry, RoleToolRegistry } from './role-policy.mjs'
import { ToolErrorPolicy } from './tool-error-policy.mjs'
import { policyPriority } from './policy-selectors.mjs'
import { RoleModelRegistry } from './role-models.mjs'

export const TOOL_POLICIES_SERVICE = 'dynamicContextToolPolicies'

const targetSchema = z.discriminatedUnion('target', [
  z.object({ target: z.literal('roleTools'), role: z.string(), scope: z.record(z.string(), z.string()).optional() }).strict(),
  z.object({ target: z.literal('toolErrors'), role: z.string().optional() }).strict(),
])
const registration = z.object({ pluginId: z.string(), registrationId: z.string(), priority: policyPriority.default(0),
  when: z.record(z.string(), z.unknown()).optional() }).strict()
const errorRegistration = registration.extend({ errorCode: z.string().optional(), errorType: z.string().optional(), reason: z.string().optional() })

function lookupHostTool(hostTools, toolId, agent) {
  if (typeof toolId !== 'string') return null
  if (typeof hostTools?.get === 'function') return hostTools.get(toolId, agent)
  if (typeof hostTools?.catalog === 'function') {
    const list = hostTools.catalog(agent ? { agent } : undefined)?.nativeTools ?? []
    return list.find(item => item?.name === toolId) ?? null
  }
  return null
}

/** Plugin-to-plugin negotiation. Only the host can supply a tool identity. The
 * destination returned by getStrategy owns the list choice and target ID. */
export function toolPolicyInterface(hostTools, { tools, errors }) {
  return Object.freeze({
    forTool(toolId, { agent } = {}) {
      const definition = lookupHostTool(hostTools, toolId, agent)
      if (!definition || definition.name !== toolId)
        throw located('DSH_TOOL_ID_NOT_REGISTERED', { path: '/toolId', item: toolId, reason: 'Use the exact tool ID visible in this host registry scope.' })
      return Object.freeze({ toolId, getStrategy(destination) {
        const { target, role, scope } = targetSchema.parse(destination)
        if (role !== undefined) tools.strategy(role)
        const mode = target === 'roleTools' ? tools.strategy(role) : errors.mode
        return Object.freeze({ toolId, target, role, mode, register(input) {
          if (lookupHostTool(hostTools, toolId, agent) !== definition)
            throw located('DSH_TOOL_REGISTRATION_CHANGED', { path: '/toolId', item: toolId, reason: 'Resolve the current host registration and query its destination again.' })
          if (target === 'roleTools') {
            const { when, ...entry } = registration.parse(input)
            return tools.register({ ...entry, role, scope, mode, tools: [when ? { toolId, when } : toolId] })
          }
          const { registrationId: ruleId, ...entry } = errorRegistration.parse(input)
          return errors.register({ ...entry, ruleId, role, toolId, list: mode })
        } })
      } })
    },
  })
}

const configEntry = z.record(z.string(), z.unknown())
export const inlineRolePolicySchema = z.object({
  version: z.literal(1), ...roleSettings,
  modelBackends: z.record(z.string(), configEntry),
  roleModels: z.record(z.string(), z.union([z.string(), configEntry])),
  roleStrategies: z.record(z.string(), z.enum(['whitelist', 'blacklist'])),
  skills: z.array(configEntry),
  roleTools: z.array(configEntry),
  toolErrors: z.object({ mode: z.enum(['blacklist', 'whitelist']), includeDefaults: z.boolean(),
    rules: z.array(z.union([z.string().min(1), configEntry])) }).partial().strict(),
}).partial().strict()
const configSchema = inlineRolePolicySchema.extend({ version: z.literal(1) })
const owner = 'dsh-dynamic-context/config'

function stripSkillFrontmatter(text) {
  return String(text).replace(/^\uFEFF/, '').replace(/^---\r?\n[\s\S]*?\r?\n---(?:\r?\n|$)/, '')
}

function normalizePosix(input) {
  const raw = String(input ?? '').replaceAll('\\', '/')
  const drive = /^[A-Za-z]:/.exec(raw)?.[0] ?? ''
  const rest = drive ? raw.slice(2) : raw
  const isAbs = rest.startsWith('/')
  const parts = []
  for (const seg of rest.split('/')) {
    if (!seg || seg === '.') continue
    if (seg === '..') {
      if (parts.length && parts.at(-1) !== '..') parts.pop()
      else if (!isAbs) parts.push('..')
    } else {
      parts.push(seg)
    }
  }
  const joined = parts.join('/')
  return drive + (isAbs ? '/' + joined : joined || '.')
}

function isAbsolutePosix(value) {
  const s = String(value ?? '').replaceAll('\\', '/')
  return s.startsWith('/') || /^[A-Za-z]:\//.test(s) || /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(s)
}

function resolveLogicalPath(base, target, resolvePath) {
  if (typeof resolvePath === 'function') return resolvePath(base, target)
  if (target === undefined) return normalizePosix(base ?? '.')
  const t = String(target ?? '')
  if (!t) return normalizePosix(base ?? '.')
  if (isAbsolutePosix(t)) return /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(t) ? t : normalizePosix(t)
  if (!base || base === '.') return normalizePosix(t)
  const b = String(base).replaceAll('\\', '/').replace(/\/+$/, '')
  return normalizePosix(b + '/' + t.replaceAll('\\', '/'))
}

function dirnamePosix(input) {
  const norm = normalizePosix(input)
  if (norm === '/' || norm === '.') return norm
  const idx = norm.lastIndexOf('/')
  if (idx < 0) return '.'
  if (idx === 0) return '/'
  return norm.slice(0, idx)
}

const resolvedRolePolicies = new WeakMap()

function freezeDeep(value, seen = new WeakSet()) {
  if (!value || typeof value !== 'object' || seen.has(value)) return value
  seen.add(value)
  if (!Object.isFrozen(value)) Object.freeze(value)
  for (const child of Object.values(value)) freezeDeep(child, seen)
  return value
}

export function getResolvedRolePolicy(config) {
  if (!config || typeof config !== 'object') return undefined
  return resolvedRolePolicies.get(config)
}

export function bindResolvedRolePolicy(config, resolved) {
  if (!config || typeof config !== 'object' || !resolved || typeof resolved !== 'object') return undefined
  const frozen = freezeDeep(resolved)
  resolvedRolePolicies.set(config, frozen)
  return frozen
}

// Map entries override the same ID. An explicitly supplied list replaces the corresponding file list.
// Resolved policy snapshots are cached once per config object in resolvedRolePolicies so repeated
// calls to resolveRolePolicy / hostExecutionConfig / createRolePolicies reuse the single-read snapshot.
export function resolveRolePolicy(config = {}, options = {}) {
  const isObj = Boolean(config && typeof config === 'object')
  if (isObj) {
    const cached = resolvedRolePolicies.get(config)
    if (cached) return cached
  }
  const supplied = options?.resolvedPolicy ?? (isObj ? config.resolvedPolicy : undefined)
  if (supplied && typeof supplied === 'object') {
    const frozen = freezeDeep(supplied)
    if (isObj) resolvedRolePolicies.set(config, frozen)
    return frozen
  }
  const { rolePolicyFile, rolePolicy, projectRoot } = isObj ? config : {}
  const host = options?.host ?? (isObj ? config.host : undefined)
  const readFile = options?.readFile ?? (isObj ? config.readFile : undefined) ?? host?.env?.readPolicyFile
  const resolvePath = options?.resolvePath ?? (isObj ? config.resolvePath : undefined)
  let base = { version: 1 }
  if (rolePolicyFile) {
    if (typeof readFile !== 'function') {
      throw located('ROLE_POLICY_FILE_READER_REQUIRED', { path: '/rolePolicyFile',
        reason: 'Host must supply env.readPolicyFile or a readFile callback to load a rolePolicyFile.' })
    }
    const file = resolveLogicalPath(projectRoot ?? '.', rolePolicyFile, resolvePath)
    const raw = readFile(file, { rolePolicyFile, projectRoot })
    if (raw && typeof raw.then === 'function') {
      throw located('ROLE_POLICY_FILE_READER_SYNC_REQUIRED', { path: '/rolePolicyFile',
        reason: 'Host env.readPolicyFile must return policy JSON synchronously.' })
    }
    base = configSchema.parse(typeof raw === 'string' ? JSON.parse(raw) : raw)
  }
  const overlay = inlineRolePolicySchema.parse(rolePolicy ?? {})
  const resolved = freezeDeep(configSchema.parse({
    skills: [], roleTools: [], ...base, ...overlay,
    types: { ...base.types, ...overlay.types }, roles: { ...base.roles, ...overlay.roles }, activation: { ...base.activation, ...overlay.activation },
    modelBackends: { ...base.modelBackends, ...overlay.modelBackends },
    roleModels: { ...base.roleModels, ...overlay.roleModels },
    roleStrategies: { ...base.roleStrategies, ...overlay.roleStrategies },
    toolErrors: { rules: [], ...base.toolErrors, ...overlay.toolErrors },
  }))
  if (isObj) resolvedRolePolicies.set(config, resolved)
  return resolved
}

const hostPolicies = new WeakMap()
const hostRoles = new Set(bundledRoles.list().map(role => role.id))
function executionPolicy(policy) {
  // Extension roles are selected and model-bound by the flow. Their tool
  // grants and error policies are still enforced for each actual call.
  const forHost = entries => Object.fromEntries(Object.entries(entries).filter(([role]) => hostRoles.has(role)))
  const roleModels = forHost(policy.roleModels)
  const backends = new Set(Object.values(roleModels).filter(ref => typeof ref === 'string').map(ref => ref.trim()))
  const applies = entry => !entry.role || hostRoles.has(entry.role)
  return { ...policy, roleModels,
    modelBackends: Object.fromEntries(Object.entries(policy.modelBackends).filter(([id]) => backends.has(id.trim()))),
    roleStrategies: forHost(policy.roleStrategies), skills: policy.skills.filter(applies),
    roleTools: policy.roleTools.filter(applies), toolErrors: { ...policy.toolErrors, rules: policy.toolErrors.rules.filter(applies) } }
}

// Capture the effective host policy once per installed, immutable configuration.
// Flow selection and per-invocation role definitions have their own saved receipts.
export function hostExecutionConfig(config, previousFormat = false, options = {}) {
  const cached = hostPolicies.get(config)
  if (cached) return previousFormat ? cached.previous : cached.current
  const {
    workflowFlows,
    rolePolicy,
    rolePolicyFile,
    host: inlineHost,
    readFile: inlineReadFile,
    resolvePath: inlineResolvePath,
    resolvedPolicy: inlineResolvedPolicy,
    ...hostConfig
  } = config
  const host = options?.host ?? inlineHost
  const readFile = options?.readFile ?? inlineReadFile ?? host?.env?.readPolicyFile
  const resolvePath = options?.resolvePath ?? inlineResolvePath
  const resolvedPolicy = options?.resolvedPolicy ?? inlineResolvedPolicy
  const { types, roles, activation, ...policy } = resolveRolePolicy(config, {
    host,
    readFile,
    resolvePath,
    resolvedPolicy,
  })
  const normalizedPolicy = policy.skills.length
    ? (() => {
        const root = resolveLogicalPath(config.projectRoot ?? '.', undefined, resolvePath)
        const dir = rolePolicyFile ? dirnamePosix(resolveLogicalPath(root, rolePolicyFile, resolvePath)) : root
        return {
          ...policy,
          skills: policy.skills.map(skill => ({
            ...skill,
            file: resolveLogicalPath(dir, z.string().trim().min(1).parse(skill.file), resolvePath),
          })),
        }
      })()
    : policy
  const snapshot = {
    current: { ...hostConfig, rolePolicy: executionPolicy(normalizedPolicy) },
    previous: { ...hostConfig, rolePolicy: normalizedPolicy },
  }
  if (Object.isFrozen(config)) hostPolicies.set(config, snapshot)
  return previousFormat ? snapshot.previous : snapshot.current
}

function readSkillSync(entry, skillPath, baseDir, options) {
  if (typeof entry.text === 'string') return stripSkillFrontmatter(entry.text)
  const location = resolveLogicalPath(baseDir, z.string().trim().min(1).parse(skillPath), options.resolvePath)
  const reader = options.readSkillFile ?? options.readFile ?? options.host?.env?.readPolicyFile
  if (typeof reader !== 'function') {
    throw located('ROLE_SKILL_FILE_READER_REQUIRED', { path: '/skills', item: skillPath,
      reason: 'Host must supply readSkillFile, readFile, or env.readPolicyFile to load skill files.' })
  }
  const raw = reader(location, { skillId: entry.skillId, relPath: skillPath, baseDir })
  if (raw && typeof raw.then === 'function') {
    throw located('ROLE_SKILL_ASYNC_READER_REQUIRES_PRELOAD', { path: '/skills', item: skillPath,
      reason: 'Use createRolePoliciesAsync or pre-load skill text when the host skill reader is asynchronous.' })
  }
  return stripSkillFrontmatter(raw)
}

function assembleRegistries(options, config, directory) {
  const { provider, transport, workflowLimits, host, validateBackend, defaultToolErrorRules, nativeRoleDefaults, validateArgs, normalizeWorkspaceRoot } = options
  const catalog = host?.tools?.catalog?.() ?? {}
  const models = new RoleModelRegistry(config.modelBackends, config.roleModels, {
    provider, transport, directory, host,
    validateBackend: validateBackend ?? host?.llm?.validateBackend,
  })
  const prompts = new RolePromptRegistry(workflowLimits?.preloadBytes, directory)
  const tools = new RoleToolRegistry(config.roleStrategies, directory, {
    host,
    nativeRoleDefaults: nativeRoleDefaults ?? catalog.nativeRoleDefaults,
    validateArgs: validateArgs ?? catalog.validateArgs,
    normalizeWorkspaceRoot,
  })
  const errors = new ToolErrorPolicy({
    ...config.toolErrors,
    defaultRules: defaultToolErrorRules ?? catalog.defaultToolErrorRules ?? [],
  }, directory)
  for (const entry of config.roleTools) tools.register({ registrationId: 'tools_' + digest(entry), ...entry, pluginId: owner })
  for (const rule of config.toolErrors.rules) {
    const entry = typeof rule === 'string' ? { toolId: rule } : rule
    errors.register({ ruleId: 'error_' + digest(entry), list: errors.mode, ...entry, pluginId: owner })
  }
  return { prompts, tools, errors, models, directory }
}

function defaultRoleDirectory(options, config) {
  const nativeRoleDefaults = options.nativeRoleDefaults ?? options.host?.tools?.catalog?.()?.nativeRoleDefaults
  return new RoleDirectory(config, options.workflowLimits?.preloadBytes, nativeRoleDefaults ? { nativeRoleDefaults } : {})
}

// Resolve a host-selected policy before publishing any registry. Its Skill
// files are relative to that policy, independent of the model's workspace.
export function createRolePolicies(
  options = {},
  config = options?.resolvedPolicy ?? resolveRolePolicy(options),
  directory = defaultRoleDirectory(options, config),
) {
  const resolved = config && typeof config === 'object' ? freezeDeep(config) : resolveRolePolicy(options)
  if (options && typeof options === 'object' && !resolvedRolePolicies.has(options)) {
    resolvedRolePolicies.set(options, resolved)
  }
  const { rolePolicyFile, projectRoot, resolvePath } = options
  const root = resolveLogicalPath(projectRoot ?? '.', undefined, resolvePath)
  const baseDir = rolePolicyFile ? dirnamePosix(resolveLogicalPath(root, rolePolicyFile, resolvePath)) : root
  const registries = assembleRegistries(options, resolved, directory)
  for (const { file: skill, ...entry } of resolved.skills) {
    const text = readSkillSync(entry, skill, baseDir, options)
    const { text: _inline, ...meta } = entry
    registries.prompts.register({ mode: 'replace', registrationId: 'skill_' + digest([meta, skill]), ...meta, pluginId: owner, text })
  }
  return registries
}

export async function createRolePoliciesAsync(
  options = {},
  config = options?.resolvedPolicy ?? resolveRolePolicy(options),
  directory = defaultRoleDirectory(options, config),
) {
  const resolved = config && typeof config === 'object' ? freezeDeep(config) : resolveRolePolicy(options)
  if (options && typeof options === 'object' && !resolvedRolePolicies.has(options)) {
    resolvedRolePolicies.set(options, resolved)
  }
  const { rolePolicyFile, projectRoot, host, resolvePath } = options
  const root = resolveLogicalPath(projectRoot ?? '.', undefined, resolvePath)
  const baseDir = rolePolicyFile ? dirnamePosix(resolveLogicalPath(root, rolePolicyFile, resolvePath)) : root
  const registries = assembleRegistries(options, resolved, directory)
  for (const { file: skill, ...entry } of resolved.skills) {
    let raw
    if (typeof entry.text === 'string') raw = entry.text
    else if (typeof options.readSkillFile === 'function') raw = await options.readSkillFile(entry.skillId ?? skill, skill, { baseDir })
    else if (typeof host?.workspace?.readSkillFile === 'function') raw = await host.workspace.readSkillFile(entry.skillId ?? skill, skill)
    else if (typeof options.readFile === 'function' || typeof host?.env?.readPolicyFile === 'function') {
      const reader = options.readFile ?? host.env.readPolicyFile
      raw = await reader(resolveLogicalPath(baseDir, z.string().trim().min(1).parse(skill), resolvePath), { skillId: entry.skillId, relPath: skill, baseDir })
    } else {
      throw located('ROLE_SKILL_FILE_READER_REQUIRED', { path: '/skills', item: skill,
        reason: 'Host must supply workspace.readSkillFile, readFile, or env.readPolicyFile to load skill files.' })
    }
    const { text: _inline, ...meta } = entry
    registries.prompts.register({ mode: 'replace', registrationId: 'skill_' + digest([meta, skill]), ...meta, pluginId: owner, text: stripSkillFrontmatter(raw) })
  }
  return registries
}
