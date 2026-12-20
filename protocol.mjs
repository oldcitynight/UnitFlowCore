// SPDX-License-Identifier: GPL-3.0-only
import { flowError } from './graph/flow-error.mjs'

/**
 * Stable Host Protocol v1 — UnitFlowCore <-> Host Adapter contract.
 *
 * Design invariants:
 * - Only irreducible, domain-free host primitives cross this boundary (5 ports:
 *   storage, llm, tools, workspace, session + env + optional ui).
 * - Zero domain callbacks (no host.controls); all workflow, supervision,
 *   revision, hierarchy, blockage, guidance, role, rule, compaction, and
 *   recovery semantics live strictly inside UnitFlowCore.
 * - Minor version upgrades (1.x) are strictly additive and capability-gated so
 *   updating UnitFlowCore never breaks existing 1.0 adapters, and adding new
 *   hosts/platforms never requires adapter-specific branches inside Core.
 */
export const HOST_PROTOCOL = Object.freeze({ major: 1, minor: 0 })
export const hostProtocol = HOST_PROTOCOL

const REQUIRED_PORTS = Object.freeze({
  storage: ['openLedger', 'openJournal'],
  'storage.blobs': ['exists', 'stat', 'list', 'readBytes', 'readText', 'writeBytes', 'usageBytes', 'refFor'],
  'storage.evidence': ['verify', 'current', 'same', 'readText'],
  llm: ['resolveRoute', 'complete'],
  tools: ['catalog', 'createExecutionScope'],
  workspace: ['resolvePublicPath', 'statFile', 'readTextPage', 'listDirectory', 'snapshotDirectory', 'inspectZip'],
  session: ['history', 'userMessages', 'appendRecord', 'listRecords', 'flush', 'authority', 'authorityHash', 'isController'],
  env: ['installedRelease'],
})

const encoder = new TextEncoder()
const defaultEstimateText = text => Math.ceil(encoder.encode(String(text ?? '')).byteLength / 4)

function defaultEstimateMessage(message) {
  if (!message || typeof message !== 'object') return 0
  let chars = 16
  if (typeof message.content === 'string') chars += encoder.encode(message.content).byteLength
  else if (Array.isArray(message.content)) {
    for (const part of message.content) {
      if (part?.type === 'text') chars += encoder.encode(String(part.text ?? '')).byteLength
      else if (part?.type === 'thinking') chars += encoder.encode(String(part.thinking ?? '')).byteLength
      else if (part?.type === 'image') chars += 4096
      else chars += encoder.encode(JSON.stringify(part ?? '')).byteLength
    }
  }
  if (typeof message.reasoning_content === 'string') chars += encoder.encode(message.reasoning_content).byteLength
  if (Array.isArray(message.tool_calls)) chars += encoder.encode(JSON.stringify(message.tool_calls)).byteLength
  return Math.ceil(chars / 4)
}

function defaultEstimateTools(tools) {
  if (!Array.isArray(tools) || !tools.length) return 0
  return defaultEstimateText(JSON.stringify(tools))
}

function defaultSleep(ms, signal) {
  signal?.throwIfAborted()
  return new Promise((resolve, reject) => {
    const onAbort = () => { clearTimeout(timer); reject(signal.reason) }
    const timer = setTimeout(() => { signal?.removeEventListener('abort', onAbort); resolve() }, ms)
    signal?.addEventListener('abort', onAbort, { once: true })
  })
}

const noop = () => {}

function getPath(obj, dotted) {
  let cursor = obj
  for (const part of dotted.split('.')) cursor = cursor?.[part]
  return cursor
}

export function negotiateCapabilities(host) {
  const declared = host?.capabilities ?? {}
  const streamOutputDesc = host?.ui && typeof host.ui === 'object'
    ? getPropertyDescriptor(host.ui, 'streamOutput')
    : null
  const hasStreamOutput = Boolean(streamOutputDesc?.get) || Boolean(host?.ui?.streamOutput)
  const hasRoleHandoffPort = Boolean(
    host?.roleHandoff
    && typeof host.roleHandoff.offer === 'function'
    && typeof host.roleHandoff.inspect === 'function'
    && typeof host.roleHandoff.reconcile === 'function'
    && typeof host.roleHandoff.revoke === 'function',
  )
  const baseCaps = {
    durableLease: Boolean((declared.durableLease ?? true) && typeof host?.storage?.acquireLease === 'function'),
    backupAtBoundary: Boolean((declared.backupAtBoundary ?? true) && typeof host?.storage?.backupAtBoundary === 'function'),
    processIsolation: ['full', 'partial', 'none'].includes(declared.processIsolation)
      ? declared.processIsolation : 'none',
    nativeCompaction: Boolean(declared.nativeCompaction),
    visualEvidence: Boolean(declared.visualEvidence),
    nativePreplanner: Boolean((declared.nativePreplanner ?? true) && typeof host?.tools?.runPreplanner === 'function'),
    childSessionRecovery: Boolean((declared.childSessionRecovery ?? true) && typeof host?.session?.recoverChildSession === 'function'),
    userQuestions: Boolean((declared.userQuestions ?? true) && typeof host?.session?.askUser === 'function'),
    liveUnitLimit: Boolean((declared.liveUnitLimit ?? true) && typeof host?.env?.readLiveUnitLimit === 'function'),
    streamingOutput: Boolean((declared.streamingOutput ?? true) && hasStreamOutput),
  }
  if (declared.roleHandoff !== undefined || host?.roleHandoff !== undefined) {
    baseCaps.roleHandoff = Boolean((declared.roleHandoff ?? true) && hasRoleHandoffPort)
  }
  return Object.freeze(baseCaps)
}

function getPropertyDescriptor(target, key) {
  let cursor = target
  while (cursor && cursor !== Object.prototype) {
    const desc = Object.getOwnPropertyDescriptor(cursor, key)
    if (desc) return desc
    cursor = Object.getPrototypeOf(cursor)
  }
  return undefined
}

/**
 * Validate and normalize a Host Protocol v1 adapter once before opening storage
 * or invoking model/tool effects. Safe defaults are attached for optional ports
 * so adapters only implement the capabilities their host actually supports.
 */
function bindPort(port, overrides = {}, omit = []) {
  const omitSet = new Set(omit)
  const out = {}
  if (port && typeof port === 'object') {
    const keys = new Set(Object.getOwnPropertyNames(port))
    let proto = Object.getPrototypeOf(port)
    while (proto && proto !== Object.prototype) {
      for (const key of Object.getOwnPropertyNames(proto)) {
        if (key !== 'constructor') keys.add(key)
      }
      proto = Object.getPrototypeOf(proto)
    }
    for (const key of keys) {
      if (omitSet.has(key) || Object.hasOwn(overrides, key)) continue
      const desc = getPropertyDescriptor(port, key)
      if (!desc) continue
      if (typeof desc.get === 'function') {
        Object.defineProperty(out, key, {
          get: () => desc.get.call(port),
          enumerable: true,
          configurable: false,
        })
      } else if (typeof desc.set === 'function') {
        continue
      } else if (desc.enumerable || typeof desc.value === 'function') {
        const value = desc.value
        out[key] = typeof value === 'function' ? value.bind(port) : value
      }
    }
  }
  for (const key of Object.keys(overrides)) {
    const desc = Object.getOwnPropertyDescriptor(overrides, key)
    if (desc && typeof desc.get === 'function') {
      Object.defineProperty(out, key, {
        get: () => desc.get.call(overrides),
        enumerable: true,
        configurable: false,
      })
    } else {
      out[key] = overrides[key]
    }
  }
  return Object.freeze(out)
}

export function bindHost(host) {
  if (!host || typeof host !== 'object') throw flowError('UNITFLOW_HOST_REQUIRED')
  if (host.protocol?.major !== HOST_PROTOCOL.major
      || !Number.isSafeInteger(host.protocol.minor)
      || host.protocol.minor < 0) {
    throw flowError('UNITFLOW_HOST_PROTOCOL_MISMATCH',
      `expected major=${HOST_PROTOCOL.major}, got ${JSON.stringify(host.protocol ?? null)}`)
  }
  if (typeof host.id !== 'string' || !host.id.trim()) throw flowError('UNITFLOW_HOST_ID_REQUIRED')

  for (const [portPath, methods] of Object.entries(REQUIRED_PORTS)) {
    const target = getPath(host, portPath)
    if (!target || typeof target !== 'object') throw flowError('UNITFLOW_HOST_CAPABILITY_REQUIRED', portPath)
    for (const name of methods) {
      if (typeof target[name] !== 'function') {
        throw flowError('UNITFLOW_HOST_CAPABILITY_REQUIRED', `${portPath}.${name}`)
      }
    }
  }

  const capabilities = negotiateCapabilities(host)
  const rawBlobs = host.storage.blobs
  const blobs = bindPort(rawBlobs, {
    readJson: typeof rawBlobs.readJson === 'function'
      ? rawBlobs.readJson.bind(rawBlobs)
      : key => JSON.parse(rawBlobs.readText(key)),
    writeJson: typeof rawBlobs.writeJson === 'function'
      ? rawBlobs.writeJson.bind(rawBlobs)
      : (key, value, opts) => rawBlobs.writeBytes(key, encoder.encode(JSON.stringify(value) + '\n'), opts),
    keyFromRef: typeof rawBlobs.keyFromRef === 'function'
      ? rawBlobs.keyFromRef.bind(rawBlobs)
      : ref => ref,
  })

  const rawMetering = host.llm.metering
  const metering = bindPort(rawMetering, {
    measureInput: typeof rawMetering?.measureInput === 'function'
      ? rawMetering.measureInput.bind(rawMetering)
      : null,
    estimateMessage: typeof rawMetering?.estimateMessage === 'function'
      ? rawMetering.estimateMessage.bind(rawMetering)
      : defaultEstimateMessage,
    estimateTools: typeof rawMetering?.estimateTools === 'function'
      ? rawMetering.estimateTools.bind(rawMetering)
      : defaultEstimateTools,
    estimateImage: typeof rawMetering?.estimateImage === 'function'
      ? rawMetering.estimateImage.bind(rawMetering)
      : () => 1024,
    fingerprint: typeof rawMetering?.fingerprint === 'function'
      ? rawMetering.fingerprint.bind(rawMetering)
      : () => null,
  })

  const uiOverrides = {
    notify: typeof host.ui?.notify === 'function' ? host.ui.notify.bind(host.ui) : noop,
    publishText: typeof host.ui?.publishText === 'function' ? host.ui.publishText.bind(host.ui) : async () => {},
    recordActivity: typeof host.ui?.recordActivity === 'function' ? host.ui.recordActivity.bind(host.ui) : noop,
  }
  if (!capabilities.streamingOutput) {
    uiOverrides.streamOutput = null
  } else {
    const streamOutputDesc = host.ui && typeof host.ui === 'object' ? getPropertyDescriptor(host.ui, 'streamOutput') : null
    if (streamOutputDesc?.get) {
      Object.defineProperty(uiOverrides, 'streamOutput', {
        get: () => streamOutputDesc.get.call(host.ui) ?? null,
        enumerable: true,
        configurable: true,
      })
    } else {
      uiOverrides.streamOutput = host.ui?.streamOutput ?? null
    }
  }
  const performanceDesc = host.ui && typeof host.ui === 'object' ? getPropertyDescriptor(host.ui, 'performance') : null
  if (performanceDesc?.get) {
    Object.defineProperty(uiOverrides, 'performance', {
      get: () => performanceDesc.get.call(host.ui) ?? null,
      enumerable: true,
      configurable: true,
    })
  } else {
    uiOverrides.performance = host.ui?.performance ?? null
  }
  const ui = bindPort(host.ui, uiOverrides)

  const storageOmit = [
    ...(!capabilities.durableLease ? ['acquireLease'] : []),
    ...(!capabilities.backupAtBoundary ? ['backupAtBoundary'] : []),
  ]
  const toolsOmit = !capabilities.nativePreplanner ? ['runPreplanner'] : []
  const rawToolsCatalog = host.tools.catalog.bind(host.tools)
  const toolsOverrides = !capabilities.visualEvidence
    ? {
        catalog(...args) {
          const cat = rawToolsCatalog(...args)
          if (!cat || typeof cat !== 'object') {
            return { visualEvidenceToolId: null, nativeLeafImageAvailable: false }
          }
          return { ...cat, visualEvidenceToolId: null, nativeLeafImageAvailable: false }
        },
      }
    : {}
  const workspaceOmit = !capabilities.visualEvidence ? ['readAuditImage'] : []
  const sessionOmit = [
    ...(!capabilities.childSessionRecovery ? ['recoverChildSession'] : []),
    ...(!capabilities.userQuestions ? ['askUser'] : []),
  ]
  const envOmit = !capabilities.liveUnitLimit ? ['readLiveUnitLimit'] : []

  const env = bindPort(host.env, {
    clock: Object.freeze({
      now: typeof host.env.clock?.now === 'function' ? host.env.clock.now.bind(host.env.clock) : () => Date.now(),
      sleep: typeof host.env.clock?.sleep === 'function' ? host.env.clock.sleep.bind(host.env.clock) : defaultSleep,
    }),
    logger: Object.freeze({
      info: typeof host.env.logger?.info === 'function' ? host.env.logger.info.bind(host.env.logger) : noop,
      warn: typeof host.env.logger?.warn === 'function' ? host.env.logger.warn.bind(host.env.logger) : noop,
      error: typeof host.env.logger?.error === 'function' ? host.env.logger.error.bind(host.env.logger) : noop,
    }),
  }, envOmit)

  return Object.freeze({
    id: host.id,
    version: host.version ?? null,
    platform: host.platform ?? null,
    protocol: Object.freeze({ major: host.protocol.major, minor: host.protocol.minor }),
    capabilities,
    storage: bindPort(host.storage, { blobs, evidence: bindPort(host.storage.evidence) }, storageOmit),
    llm: bindPort(host.llm, { metering }),
    tools: bindPort(host.tools, toolsOverrides, toolsOmit),
    workspace: bindPort(host.workspace, {}, workspaceOmit),
    session: bindPort(host.session, {}, sessionOmit),
    ui,
    env,
    ...(capabilities.roleHandoff ? { roleHandoff: bindPort(host.roleHandoff) } : {}),
    ...(host.assurance && typeof host.assurance === 'object' ? { assurance: bindPort(host.assurance) } : { assurance: null }),
  })
}
