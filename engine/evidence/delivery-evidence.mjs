// SPDX-License-Identifier: GPL-3.0-only
import { createHash } from 'node:crypto'
import { inflateRawSync, crc32 } from 'node:zlib'
import { located, validationBoundary } from 'unitflow-core/validation'
import { snapshotDirectoryEvidence } from './directory-digest.mjs'

const sha = data => createHash('sha256').update(data).digest('hex')
const reject = (at, reason, extra = {}) => { throw located('DELIVERY_EVIDENCE_INVALID', { path: at, reason, ...extra }) }

function normPosix(value) {
  return String(value ?? '').replaceAll('\\', '/').replace(/\/+$/, '') || '/'
}
function insidePosix(root, target) {
  const a = normPosix(root), b = normPosix(target)
  return b === a || b.startsWith(a === '/' ? '/' : a + '/')
}
function member(name, at) {
  if (!name || name.includes('\\') || name.includes('\0') || name.startsWith('/') || /^[a-z]:/i.test(name)
      || name.split('/').some(part => part === '..' || part === '.')) reject(at, 'Use a normalized relative member path without traversal, absolute paths or backslashes.')
  return name
}

// Inspect ZIP32 directly; no extraction, subprocess, model hash calculation or
// traversal is possible. Unsupported encryption/ZIP64/methods fail explicitly.
export function zipInventory(inputBytes, signal, { maxExpandedBytes = Infinity } = {}) {
  const bytes = Buffer.isBuffer(inputBytes)
    ? inputBytes
    : Buffer.from(inputBytes.buffer, inputBytes.byteOffset, inputBytes.byteLength)
  const bad = reason => reject('/executionReport/delivery', reason)
  let end = -1
  for (let i = bytes.length - 22; i >= Math.max(0, bytes.length - 65557); i--) {
    if (bytes.readUInt32LE(i) === 0x06054b50 && i + 22 + bytes.readUInt16LE(i + 20) === bytes.length) { end = i; break }
  }
  if (end < 0) bad('ZIP end record is missing or truncated.')
  const count = bytes.readUInt16LE(end + 10), size = bytes.readUInt32LE(end + 12), start = bytes.readUInt32LE(end + 16)
  if (bytes.readUInt16LE(end + 4) || bytes.readUInt16LE(end + 6) || bytes.readUInt16LE(end + 8) !== count
      || count === 65535 || size === 0xffffffff || start === 0xffffffff) bad('Only single-disk ZIP32 is supported; provide an independently hashed extracted delivery for other formats.')
  if (start + size !== end) bad('ZIP central directory boundaries do not match.')
  const entries = [], names = new Set(); let cursor = start, expandedTotal = 0
  for (let i = 0; i < count; i++) {
    signal?.throwIfAborted()
    if (cursor + 46 > end || bytes.readUInt32LE(cursor) !== 0x02014b50) bad('ZIP central entry is truncated.')
    const flags = bytes.readUInt16LE(cursor + 8), method = bytes.readUInt16LE(cursor + 10), crc = bytes.readUInt32LE(cursor + 16)
    const compressed = bytes.readUInt32LE(cursor + 20), expanded = bytes.readUInt32LE(cursor + 24), length = bytes.readUInt16LE(cursor + 28)
    expandedTotal += expanded
    if (expandedTotal > maxExpandedBytes) bad('ZIP expanded content exceeds this inspection byte limit; inspect a smaller delivery.')
    const extra = bytes.readUInt16LE(cursor + 30), comment = bytes.readUInt16LE(cursor + 32), local = bytes.readUInt32LE(cursor + 42)
    if (cursor + 46 + length + extra + comment > end) bad('ZIP member name is truncated.')
    const nameBytes = bytes.subarray(cursor + 46, cursor + 46 + length)
    if (!(flags & 2048) && nameBytes.some(byte => byte > 127)) bad('Non-ASCII ZIP member names require UTF-8 encoding.')
    let name; try { name = new TextDecoder('utf-8', { fatal: true }).decode(nameBytes) } catch { bad('ZIP member name is invalid UTF-8.') }
    member(name, '/executionReport/delivery/items')
    const mode = bytes.readUInt32LE(cursor + 38) >>> 16
    if (names.has(name) || flags & 1 || ![0, 8].includes(method) || (mode & 0xf000) === 0xa000
        || bytes.readUInt16LE(cursor + 34) || [compressed, expanded, local].includes(0xffffffff)) bad('Duplicate, encrypted, linked, split, ZIP64 or unsupported ZIP entry.')
    names.add(name)
    if (local + 30 > start || bytes.readUInt32LE(local) !== 0x04034b50) bad('ZIP local header is missing.')
    const localName = bytes.readUInt16LE(local + 26), localExtra = bytes.readUInt16LE(local + 28)
    const dataStart = local + 30 + localName + localExtra
    if (bytes.readUInt16LE(local + 6) !== flags || bytes.readUInt16LE(local + 8) !== method
        || !bytes.subarray(local + 30, local + 30 + localName).equals(nameBytes) || dataStart + compressed > start) bad('ZIP local and central entry identities disagree.')
    let content
    try { content = method === 0 ? bytes.subarray(dataStart, dataStart + compressed)
      : inflateRawSync(bytes.subarray(dataStart, dataStart + compressed), { maxOutputLength: Math.max(1, expanded) }) }
    catch { bad('ZIP member decompression failed.') }
    if (content.length !== expanded || crc32(content) !== crc) bad('ZIP member size or CRC mismatch.')
    entries.push({ path: name, kind: name.endsWith('/') ? 'directory' : 'file', sha256: sha(content) })
    cursor += 46 + length + extra + comment
  }
  if (cursor !== end) bad('ZIP central directory contains unaccounted entries.')
  return entries
}

function normRel(value) {
  return String(value ?? '').replaceAll('\\', '/').replace(/^\/+|\/+$/g, '')
}
function joinRel(base, child) {
  const cleanBase = normRel(base)
  const cleanChild = normRel(child)
  if (!cleanBase || cleanBase === '.') return cleanChild
  return `${cleanBase}/${cleanChild}`
}
const ARCHIVE_EXT_RE = /\.(?:zip|tar|tgz|tbz2|txz|gz|bz2|xz|7z|rar|jar|war|ear|whl|nupkg|apk|ipa)$/i
const SHA256_HEX_RE = /^[a-f0-9]{64}$/
const isZipPath = value => String(value ?? '').toLowerCase().endsWith('.zip')
const isArchivePath = value => ARCHIVE_EXT_RE.test(String(value ?? ''))

export async function inspectDelivery(runner, report, signal) {
  if (!report.delivery) return null
  const host = runner?.host ?? runner
  const workspace = host?.workspace
  const evidencePort = host?.storage?.evidence
  if (!workspace) reject('/executionReport/delivery', 'Host workspace port is required to verify deliveries.')
  const resolvePublic = (relative, at) => validationBoundary({ path: at }, () => workspace.resolvePublicPath(relative))
  const projectRootRef = resolvePublic('.', '/executionReport/delivery')
  const ids = new Set(), checks = []
  for (const [i, item] of report.delivery.items.entries()) {
    signal?.throwIfAborted()
    const at = `/executionReport/delivery/items/${i}`
    if (ids.has(item.id)) reject(at + '/id', 'Delivery IDs must be unique.')
    ids.add(item.id)
    const root = resolvePublic(item.path, at + '/path')
    let directorySnapshot = null
    let identity
    if (item.kind === 'file') {
      const stat = validationBoundary({ path: at + '/path' }, () => workspace.statFile(item.path))
      identity = stat.sha256
      if (identity !== item.sha256) {
        reject(at + '/sha256', 'The delivered bytes differ from the declared snapshot. Update the report and obtain a new acceptance; do not replace historical hashes.', { expected: item.sha256, observed: identity })
      }
      if (evidencePort) {
        validationBoundary({ path: at + '/path' }, () =>
          evidencePort.verify('workspace', { kind: 'artifact', ref: item.path, sha256: item.sha256 }, signal, runner?.graph?.artifactOptions))
      }
    } else {
      directorySnapshot = await snapshotDirectoryEvidence(host, item.path, signal)
      identity = directorySnapshot.sha256
      if (identity !== item.sha256) {
        reject(at + '/sha256', 'The delivered bytes differ from the declared snapshot. Update the report and obtain a new acceptance; do not replace historical hashes.', { expected: item.sha256, observed: identity })
      }
    }
    const names = [...new Set([...item.entrypoints, ...item.requiredFiles])]
    let inventory = null
    let archiveInspection = null
    let archiveUnverifiedReason = null
    const treatAsArchive = item.kind === 'file' && isArchivePath(item.path)
    if (item.kind === 'file' && typeof workspace.inspectZip === 'function' && (treatAsArchive || names.length > 0 || Boolean(item.consumerCheck))) {
      try {
        const rawZip = await workspace.inspectZip(item.path, signal)
        const isObjectResult = Boolean(rawZip && typeof rawZip === 'object' && !Array.isArray(rawZip))
        const hasExplicitTopSha = isObjectResult && Object.hasOwn(rawZip, 'sha256') && rawZip.sha256 !== undefined
        const hasExplicitIdentitySha = !hasExplicitTopSha && isObjectResult && Boolean(rawZip.identity && typeof rawZip.identity === 'object' && Object.hasOwn(rawZip.identity, 'sha256') && rawZip.identity.sha256 !== undefined)
        const hasArchiveSha = hasExplicitTopSha || hasExplicitIdentitySha
        const rawArchiveSha = hasExplicitTopSha ? rawZip.sha256 : (hasExplicitIdentitySha ? rawZip.identity.sha256 : undefined)
        if (hasArchiveSha && (typeof rawArchiveSha !== 'string' || !SHA256_HEX_RE.test(rawArchiveSha) || rawArchiveSha !== identity)) {
          throw located('DELIVERY_ARTIFACT_CHANGED_DURING_INSPECTION', {
            path: at + '/sha256',
            reason: 'The delivered artifact bytes changed between initial verification and archive inspection.',
            expected: identity,
            observed: typeof rawArchiveSha === 'string' ? rawArchiveSha : String(rawArchiveSha),
          })
        }
        const archiveSha = hasArchiveSha ? rawArchiveSha : null
        if (isObjectResult && rawZip.isZip === false) {
          if (isZipPath(item.path)) {
            reject(at + '/path', 'File with .zip extension is not a valid ZIP archive.')
          }
          inventory = null
          if (treatAsArchive) {
            archiveInspection = 'UNSUPPORTED'
            archiveUnverifiedReason = 'NOT_A_ZIP'
          }
        } else {
          const list = Array.isArray(rawZip) ? rawZip : rawZip?.entries
          if (Array.isArray(list)) {
            if (archiveSha === identity) {
              inventory = list
              archiveInspection = 'VERIFIED'
            } else {
              // Host omitted a single-read whole-archive SHA-256 digest alongside entries:
              // NEVER mark VERIFIED or consumer.inputBytesMatched = true without digest proof!
              inventory = null
              archiveInspection = 'UNVERIFIED_DIGEST'
              archiveUnverifiedReason = 'ZIP_ARCHIVE_DIGEST_REQUIRED'
            }
          } else if (treatAsArchive) {
            archiveInspection = 'UNSUPPORTED'
            archiveUnverifiedReason = 'ARCHIVE_MEMBERS_UNAVAILABLE'
          }
        }
      } catch (error) {
        if (signal?.aborted) throw error
        if (error?.code === 'DELIVERY_ARTIFACT_CHANGED_DURING_INSPECTION') throw error
        if (error?.code === 'DELIVERY_EVIDENCE_INVALID') throw error
        if (error?.code === 'WORKSPACE_CHANGED_DURING_READ') throw error
        if (isZipPath(item.path) && error?.code !== 'ZIP_NOT_SUPPORTED' && error?.code !== 'NOT_A_ZIP') throw error
        inventory = null
        if (treatAsArchive) {
          archiveInspection = 'UNSUPPORTED'
          archiveUnverifiedReason = error?.code ?? 'ZIP_NOT_SUPPORTED'
        }
      }
    } else if (treatAsArchive) {
      archiveInspection = 'UNSUPPORTED'
      archiveUnverifiedReason = 'ZIP_NOT_SUPPORTED'
    }
    const dirFileMap = directorySnapshot
      ? new Map(directorySnapshot.entries.filter(row => row.kind === 'file').map(row => [row.path, row.sha256]))
      : null
    const members = names.map(name => {
      member(name, at + '/requiredFiles')
      if (inventory) {
        const entry = inventory.find(row => row.path === name && row.kind === 'file')
        if (!entry) reject(at + '/requiredFiles', 'A declared entrypoint or dependency is missing from the actual archive.', { member: name })
        return entry
      }
      if (archiveInspection === 'UNVERIFIED_DIGEST') {
        reject(at + '/requiredFiles', 'Archive member verification requires a single-read whole-archive SHA-256 digest from the host.')
      }
      if (item.kind !== 'directory') reject(at + '/requiredFiles', 'Member paths require a directory or a supported ZIP archive; declare a plain file itself as the entrypoint using userSteps.')
      if (dirFileMap?.has(name)) return { path: name, sha256: dirFileMap.get(name) }
      const memberRel = joinRel(item.path, name)
      const resolvedMember = resolvePublic(memberRel, at + '/requiredFiles')
      if (!insidePosix(root, resolvedMember)) reject(at + '/requiredFiles', 'A dependency resolves outside the delivered directory.', { member: name })
      const memberStat = validationBoundary({ path: at + '/requiredFiles' }, () => workspace.statFile(memberRel))
      return { path: name, sha256: memberStat.sha256 }
    })
    for (const id of item.testIds) if (!report.tests.some(test => test.id === id)) reject(at + '/testIds', 'Reference tests in this report.', { testId: id })
    let consumer = null
    if (item.consumerCheck) {
      const declared = item.consumerCheck, test = report.tests.find(test => test.id === declared.testId)
      if (!test || !item.testIds.includes(test.id) || test.status !== 'PASS') reject(at + '/consumerCheck/testId', 'A consumer check must reference a PASS test listed for this delivery.')
      const consumerRoot = resolvePublic(declared.root, at + '/consumerCheck/root')
      if (insidePosix(root, consumerRoot) || insidePosix(consumerRoot, root) || normPosix(consumerRoot) === normPosix(projectRootRef)) {
        reject(at + '/consumerCheck/root', 'Use a separate consumer directory, not the source delivery or project root.')
      }
      const consumerSnapshot = await snapshotDirectoryEvidence(host, declared.root, signal)
      const consumerFiles = new Map(consumerSnapshot.entries.filter(row => row.kind === 'file').map(row => [row.path, row.sha256]))
      if (item.kind === 'directory') {
        const expectedEntries = directorySnapshot.entries.filter(row => row.kind === 'file')
        if (!expectedEntries.length) {
          consumer = {
            root: consumerRoot,
            testId: test.id,
            inputBytesMatched: false,
            unverifiedReason: 'DELIVERY_DIRECTORY_EMPTY',
            isolation: declared.isolation,
            qualification: 'Delivered directory contains no regular files; consumer byte identity could not be verified.',
          }
        } else {
          for (const entry of expectedEntries) {
            if (consumerFiles.get(entry.path) !== entry.sha256) {
              reject(at + '/consumerCheck/root', 'Consumer input does not match delivered member bytes.', { member: entry.path })
            }
          }
          consumer = {
            root: consumerRoot,
            testId: test.id,
            inputBytesMatched: true,
            isolation: declared.isolation,
            qualification: 'Input identity checked. The reviewer must verify that the recorded command actually used this directory and did not depend on undeclared developer resources.',
          }
        }
      } else if (inventory !== null) {
        const archiveFiles = inventory.filter(row => row.kind === 'file')
        if (!archiveFiles.length) {
          consumer = {
            root: consumerRoot,
            testId: test.id,
            inputBytesMatched: false,
            archiveInspection: 'EMPTY',
            unverifiedReason: 'ARCHIVE_HAS_NO_FILE_MEMBERS',
            isolation: declared.isolation,
            qualification: 'Archive contains no regular file members; consumer input bytes were NOT verified.',
          }
        } else {
          for (const entry of archiveFiles) {
            if (consumerFiles.get(entry.path) !== entry.sha256) {
              reject(at + '/consumerCheck/root', 'Consumer input does not match delivered member bytes.', { member: entry.path })
            }
          }
          consumer = {
            root: consumerRoot,
            testId: test.id,
            inputBytesMatched: true,
            archiveInspection: 'VERIFIED',
            isolation: declared.isolation,
            qualification: 'Input identity checked. The reviewer must verify that the recorded command actually used this directory and did not depend on undeclared developer resources.',
          }
        }
      } else if (archiveInspection === 'UNVERIFIED_DIGEST') {
        consumer = {
          root: consumerRoot,
          testId: test.id,
          inputBytesMatched: false,
          archiveInspection: 'UNVERIFIED_DIGEST',
          unverifiedReason: archiveUnverifiedReason ?? 'ZIP_ARCHIVE_DIGEST_REQUIRED',
          isolation: declared.isolation,
          qualification: 'Host archive inspection omitted a single-read whole-archive SHA-256 digest; consumer input bytes were NOT verified against archive members.',
        }
      } else if (archiveInspection === 'UNSUPPORTED') {
        consumer = {
          root: consumerRoot,
          testId: test.id,
          inputBytesMatched: false,
          archiveInspection: 'UNSUPPORTED',
          unverifiedReason: archiveUnverifiedReason ?? 'ZIP_NOT_SUPPORTED',
          isolation: declared.isolation,
          qualification: 'Archive inspection is unsupported by this host; consumer input bytes were NOT verified against archive members. Provide an independently hashed extracted delivery or a host supporting archive inspection.',
        }
      } else {
        // Regular non-archive single file: compare actual SHA-256 against matching file bytes in consumerRoot.
        const relItem = normRel(item.path)
        const baseName = relItem.split('/').at(-1)
        const candidates = relItem === baseName ? [baseName] : [relItem, baseName]
        const matchedPath = candidates.find(candidate => consumerFiles.has(candidate) && consumerFiles.get(candidate) === identity)
        const presentPath = candidates.find(candidate => consumerFiles.has(candidate))
        if (matchedPath) {
          consumer = {
            root: consumerRoot,
            testId: test.id,
            inputBytesMatched: true,
            matchedFile: matchedPath,
            isolation: declared.isolation,
            qualification: 'Input identity checked against delivered single file SHA-256. The reviewer must verify that the recorded command actually used this directory and did not depend on undeclared developer resources.',
          }
        } else {
          consumer = {
            root: consumerRoot,
            testId: test.id,
            inputBytesMatched: false,
            unverifiedReason: presentPath ? 'CONSUMER_FILE_BYTES_MISMATCH' : 'CONSUMER_FILE_MISSING',
            expectedFile: baseName,
            isolation: declared.isolation,
            qualification: presentPath
              ? 'Consumer directory contains a file with the expected name, but its SHA-256 bytes do NOT match the delivered file.'
              : 'Delivered single file was NOT found in the consumer directory; consumer input bytes did NOT match.',
          }
        }
      }
    }
    checks.push({
      ...item,
      path: root,
      sha256: identity,
      members,
      archive: inventory,
      ...(archiveInspection ? { archiveInspection, ...(archiveUnverifiedReason ? { unverifiedReason: archiveUnverifiedReason } : {}) } : {}),
      consumer,
      qualification: archiveInspection === 'UNSUPPORTED'
        ? 'Declared file identity checked, but archive member inspection is unsupported by this host; archive contents and consumer bytes remain unverified.'
        : archiveInspection === 'UNVERIFIED_DIGEST'
          ? 'Declared file identity checked, but host archive inspection omitted a single-read whole-archive SHA-256 digest; archive contents and consumer bytes remain unverified.'
          : 'Declared delivery identity and members checked; semantic completeness and dependency discovery remain review obligations.',
    })
  }
  return checks
}
