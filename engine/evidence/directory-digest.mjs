// SPDX-License-Identifier: GPL-3.0-only
// Host-owned directory identity. No model-generated exclusions or filesystem effects.
import { canonical, digest } from 'unitflow-core/graph'
import { located } from 'unitflow-core/validation'
import { DIRECTORY_HASH_SCHEME } from '../evidence-format.mjs'

export { DIRECTORY_HASH_SCHEME }

const encoder = new TextEncoder()

export const DIRECTORY_SNAPSHOT_TOOL = 'dynamic_context_directory_snapshot'
export const DIRECTORY_SNAPSHOT_DESCRIPTION = `Compute a host SHA-256 snapshot of an authorized deliverable directory. The path is project-relative. Read-only for project files. The digest covers sorted relative paths, regular-file bytes, directory membership including empty directories, and permission bits; timestamps are excluded. No exclusions are permitted. Symlinks, hard links, special files and protected entries are rejected, not skipped. Copy directory.path/hashScheme/sha256 from the returned receipt into executionReport.directories; omit files/subdirectories for that row. This proves byte identity only, not test success or acceptance. After verifying an intentional deliverable change, obtain a new snapshot. Standard arguments: {"path":"deliverable"}. Response template (angle-bracket values are placeholders, never evidence): {"directory":{"path":"deliverable","hashScheme":"${DIRECTORY_HASH_SCHEME}","sha256":"<host-returned 64 lowercase hex characters>"},"snapshotId":"<receipt ID>","counts":{"files":1,"directories":0},"qualification":"HOST_DIRECTORY_IDENTITY_NOT_SEMANTIC_ACCEPTANCE"}. directories counts descendants, excluding the root. Copy only directory into the report. Known path/content rejections return error and diagnostic.issues with exact paths; correct the requested scope or report and do not invent a successful snapshot.`
export const isDirectoryRequestError = error => /^(?:DIRECTORY_(?:PATH_REQUIRED|OUTSIDE_WORKSPACE|PRIVATE_ENTRY_DENIED|NONREGULAR_ENTRY|HARDLINK_DENIED|CHANGED_DURING_SNAPSHOT)|PATH_OUTSIDE_OWN_PROJECT|PROJECT_SYMLINK_REJECTED|PROJECT_PATH_TYPE_OR_IDENTITY|ARTIFACT_BYTE_LIMIT|ARTIFACT_GREW_DURING_READ|ARTIFACT_CHANGED_OR_HASH_MISMATCH|MODEL_CONTENT_IS_NOT_TRANSACTION_ARTIFACT|ENOENT|EACCES)$/.test(error?.code ?? '')
export const DIRECTORY_SNAPSHOT_SCHEMA = { type: 'object', properties: { path: { type: 'string', minLength: 1 } }, required: ['path'], additionalProperties: false }
export const directorySnapshotWireTool = { type: 'function', function: { name: DIRECTORY_SNAPSHOT_TOOL, description: DIRECTORY_SNAPSHOT_DESCRIPTION, parameters: DIRECTORY_SNAPSHOT_SCHEMA } }

function compareUtf8(a, b) {
  const ba = encoder.encode(a), bb = encoder.encode(b)
  const limit = Math.min(ba.length, bb.length)
  for (let i = 0; i < limit; i++) {
    if (ba[i] !== bb[i]) return ba[i] - bb[i]
  }
  return ba.length - bb.length
}
const compareEntry = (a, b) => compareUtf8(a.path, b.path)
export const directoryDigest = entries => digest({ hashScheme: DIRECTORY_HASH_SCHEME, entries: [...entries].sort(compareEntry) })

const reject = (code, file, reason, extra = {}) => { throw located(code, { path: '/path', item: file, reason, ...extra }) }

function normalizeRel(value) {
  const cleaned = String(value ?? '').replaceAll('\\', '/').replace(/^\/+|\/+$/g, '')
  return cleaned === '' || cleaned === '.' ? '.' : cleaned
}

function joinRel(root, child) {
  const cleanChild = String(child ?? '').replaceAll('\\', '/').replace(/^\/+|\/+$/g, '')
  if (!cleanChild || cleanChild === '.') return root
  return root === '.' ? cleanChild : `${root}/${cleanChild}`
}

function normalizeSnapshot(requested, raw) {
  if (!raw || typeof raw !== 'object' || !Array.isArray(raw.entries)) {
    reject('DIRECTORY_SNAPSHOT_INVALID', requested, 'Host workspace.snapshotDirectory must return { path, entries }.')
  }
  const relRoot = normalizeRel(raw.path ?? requested)
  const entries = raw.entries.map(entry => {
    const kind = entry.kind ?? 'file'
    const normPath = String(entry.path ?? '').replaceAll('\\', '/').replace(/^\/+|\/+$/g, '')
    return {
      path: normPath,
      kind,
      ...(entry.mode !== undefined ? { mode: entry.mode } : {}),
      ...(entry.sha256 !== undefined ? { sha256: entry.sha256 } : {}),
    }
  }).sort(compareEntry)
  const files = Array.isArray(raw.files)
    ? raw.files.map(file => ({ path: normalizeRel(file.path), sha256: file.sha256 })).sort(compareEntry)
    : entries.filter(entry => entry.kind === 'file').map(entry => ({ path: joinRel(relRoot, entry.path), sha256: entry.sha256 })).sort(compareEntry)
  const subdirectories = Array.isArray(raw.subdirectories)
    ? raw.subdirectories.map(dir => normalizeRel(dir)).sort(compareUtf8)
    : entries.filter(entry => entry.kind === 'directory' && entry.path !== '').map(entry => joinRel(relRoot, entry.path)).sort(compareUtf8)
  const sha256 = raw.hashScheme === DIRECTORY_HASH_SCHEME && typeof raw.sha256 === 'string'
    ? raw.sha256
    : directoryDigest(entries)
  return { path: relRoot, hashScheme: DIRECTORY_HASH_SCHEME, sha256, entries, files, subdirectories }
}

function resolveHost(hostOrRunner) {
  return hostOrRunner?.workspace ? hostOrRunner : hostOrRunner?.host
}

export async function snapshotDirectoryEvidence(hostOrRunner, relPath, signal) {
  if (typeof relPath !== 'string' || !relPath.trim()) reject('DIRECTORY_PATH_REQUIRED', relPath, 'Provide one nonempty project-relative directory path.')
  signal?.throwIfAborted()
  const host = resolveHost(hostOrRunner)
  if (!host?.workspace?.snapshotDirectory) reject('DIRECTORY_HOST_UNAVAILABLE', relPath, 'Host workspace.snapshotDirectory is required.')
  const raw = await host.workspace.snapshotDirectory(relPath, signal)
  signal?.throwIfAborted()
  return normalizeSnapshot(relPath, raw)
}

export const snapshotDirectory = snapshotDirectoryEvidence

export const snapshotId = (relative, hash) => digest({ path: relative, hashScheme: DIRECTORY_HASH_SCHEME, sha256: hash })
const receiptKey = (relative, hash) => `directory-snapshots/${snapshotId(relative, hash)}.json`

export async function issueDirectorySnapshot(hostOrRunner, requested, signal) {
  const host = resolveHost(hostOrRunner)
  const snapshot = await snapshotDirectoryEvidence(host, requested, signal)
  const { path: relative, hashScheme, sha256, entries } = snapshot
  const body = { path: relative, hashScheme, sha256, entries }, record = { ...body, checksum: digest(body) }
  const blobs = host?.storage?.blobs
  if (blobs) {
    const key = receiptKey(relative, sha256)
    if (blobs.exists(key)) {
      if (canonical(JSON.parse(blobs.readText(key))) !== canonical(record)) {
        reject('DIRECTORY_SNAPSHOT_RECEIPT_CHANGED', relative, 'The saved directory receipt differs from its immutable content.')
      }
    } else {
      try { blobs.writeBytes(key, encoder.encode(JSON.stringify(record)), { exclusive: true }) }
      catch (err) {
        if (err?.code !== 'EEXIST') throw err
        if (canonical(JSON.parse(blobs.readText(key))) !== canonical(record)) {
          reject('DIRECTORY_SNAPSHOT_RECEIPT_CHANGED', relative, 'The saved directory receipt differs from its immutable content.')
        }
      }
    }
  }
  return { directory: { path: relative, hashScheme, sha256 }, snapshotId: snapshotId(relative, sha256),
    counts: { files: snapshot.files.length, directories: snapshot.subdirectories.length },
    qualification: 'HOST_DIRECTORY_IDENTITY_NOT_SEMANTIC_ACCEPTANCE' }
}

export function directoryDifference(hostOrRunner, current, expectedHash) {
  const blobs = resolveHost(hostOrRunner)?.storage?.blobs
  if (!blobs) return { baselineAvailable: false }
  const key = receiptKey(current.path, expectedHash)
  if (!blobs.exists(key)) return { baselineAvailable: false }
  const { checksum, ...before } = JSON.parse(blobs.readText(key))
  if (digest(before) !== checksum || before.hashScheme !== DIRECTORY_HASH_SCHEME || before.path !== current.path
      || before.sha256 !== expectedHash || directoryDigest(before.entries) !== expectedHash) {
    reject('DIRECTORY_SNAPSHOT_RECEIPT_CHANGED', current.path, 'The original directory receipt failed its integrity check.')
  }
  const old = new Map(before.entries.map(row => [row.path, row])), now = new Map(current.entries.map(row => [row.path, row]))
  return { baselineAvailable: true, added: [...now.keys()].filter(key => !old.has(key)), removed: [...old.keys()].filter(key => !now.has(key)),
    changed: [...now.keys()].filter(key => old.has(key) && canonical(old.get(key)) !== canonical(now.get(key))).map(key => ({ path: key,
      fields: ['kind', 'mode', 'sha256'].filter(field => old.get(key)[field] !== now.get(key)[field]) })) }
}
