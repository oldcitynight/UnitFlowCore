// SPDX-License-Identifier: GPL-3.0-only
import { createHash, randomUUID } from 'node:crypto'
import { digest } from 'unitflow-core/graph'
import { located } from 'unitflow-core/validation'
import { fail } from '../core.mjs'

const encoder = new TextEncoder()
const prefix = '@evidence/'
const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/
const denied = () => { throw located('AUDIT_EVIDENCE_NOT_ISSUED', { path: '/file_path', reason: 'Use a file reference returned by an evidence tool in this audit.' }) }
const relativeName = name => typeof name === 'string' && !name.startsWith('/') && !/^[A-Za-z]:/.test(name) && !/[\\\x00-\x1f]/.test(name)
  && name.split('/').every(part => part && part !== '.' && part !== '..')

function joinKey(...parts) {
  return parts
    .filter(part => typeof part === 'string' && part.length > 0)
    .map(part => part.replaceAll('\\', '/').replace(/^\/+|\/+$/g, ''))
    .filter(Boolean)
    .join('/')
}

function resolveBlobs(hostOrBlobs) {
  return hostOrBlobs?.storage?.blobs ?? hostOrBlobs?.blobs ?? hostOrBlobs
}

function saveSigned(blobs, key, value) {
  const stored = JSON.parse(JSON.stringify(value))
  const body = { value: stored, checksum: digest(stored) }
  blobs.writeBytes(key, encoder.encode(JSON.stringify(body)), { replace: true })
}

function readSigned(blobs, key) {
  if (!blobs.exists(key)) return null
  const { value, checksum } = JSON.parse(blobs.readText(key))
  if (digest(value) !== checksum) fail('BLOCKAGE_JOURNAL_CHANGED')
  return value
}

// v1 producers returned paths in a dedicated, role-private output directory.
// The persisted logical layout is preserved across BlobStore backends.
export const AUDIT_FRAME_PREFIX = '@audit/'
export const auditFrameDirectory = scopePrefix => joinKey(scopePrefix, 'audit-frame-sheets')
export const isAuditReference = value => typeof value === 'string' && (value.startsWith(prefix) || value.startsWith(AUDIT_FRAME_PREFIX))

export function auditEvidence(hostOrBlobs, scopePrefix, resolveInput, observe) {
  const blobs = resolveBlobs(hostOrBlobs)
  const evidencePort = hostOrBlobs?.storage?.evidence ?? null
  const outputPrefix = joinKey(scopePrefix, 'audit-artifacts')
  const receiptsPrefix = joinKey(scopePrefix, 'audit-references')
  const framesPrefix = auditFrameDirectory(scopePrefix)

  const keyInside = (rootPrefix, name) => {
    if (!relativeName(name)) denied()
    return joinKey(rootPrefix, name)
  }

  const hashBlob = key => {
    if (typeof observe === 'function') {
      return observe(() => blobs.refFor(key), key).identity.fileSha256
    }
    const bytes = blobs.readBytes(key)
    return createHash('sha256').update(bytes).digest('hex')
  }

  return {
    host: {
      resolveInput,
      outputDirectory: blobs ? blobs.refFor(outputPrefix) : outputPrefix,
      outputPrefix,
      directory: blobs ? blobs.refFor(framesPrefix) : framesPrefix,
      framePrefix: framesPrefix,
      prefix: AUDIT_FRAME_PREFIX,
      publish(folder, names) {
        if (!blobs || !relativeName(folder) || !Array.isArray(names) || !names.length || !names.every(relativeName)) denied()
        const hashes = Object.fromEntries([...new Set(names)].map(name => {
          const artifactKey = keyInside(outputPrefix, joinKey(folder, name))
          return [name, hashBlob(artifactKey)]
        }))
        const id = randomUUID()
        saveSigned(blobs, joinKey(receiptsPrefix, id + '.json'), { id, folder, hashes })
        return prefix + id + '/'
      },
    },
    resolve(reference) {
      if (typeof reference !== 'string') return undefined
      if (reference.startsWith(AUDIT_FRAME_PREFIX)) {
        const [entry, name, ...rest] = reference.slice(AUDIT_FRAME_PREFIX.length).split('/')
        if (!/^[a-f0-9-]{36}$/.test(entry) || !relativeName(name) || rest.length) {
          throw located('AUDIT_FRAME_PATH_DENIED', { path: '/file_path', reason: 'Use the original reference returned by this audit.' })
        }
        const key = keyInside(framesPrefix, reference.slice(AUDIT_FRAME_PREFIX.length))
        return { key, ref: blobs?.refFor(key) ?? key, file: () => blobs?.refFor(key) ?? key }
      }
      if (!reference.startsWith(prefix)) return undefined
      const [id, ...parts] = reference.slice(prefix.length).split('/'), name = parts.join('/')
      if (!blobs || !uuid.test(id) || !relativeName(name)) denied()
      const receiptKey = joinKey(receiptsPrefix, id + '.json')
      if (!blobs.exists(receiptKey)) denied()
      const record = readSigned(blobs, receiptKey)
      if (record?.id !== id || !relativeName(record.folder) || !record.hashes || typeof record.hashes !== 'object' || !Object.hasOwn(record.hashes, name)
        || !/^[a-f0-9]{64}$/.test(record.hashes[name])) denied()
      const artifactKey = keyInside(outputPrefix, joinKey(record.folder, name))
      const ref = blobs.refFor(artifactKey)
      if (evidencePort) {
        evidencePort.verify('ledger', { kind: 'artifact', ref, sha256: record.hashes[name] })
      }
      return { key: artifactKey, ref, file: () => ref, sha256: record.hashes[name] }
    },
  }
}
