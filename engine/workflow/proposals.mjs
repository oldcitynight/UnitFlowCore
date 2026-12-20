// SPDX-License-Identifier: GPL-3.0-only
import { createHash } from 'node:crypto'
import { flowError } from 'unitflow-core/registry'

const encoder = new TextEncoder()
const proposalKey = id => `flow-proposals/${id}.json`

function blobsOf(runnerOrHost) {
  const blobs = runnerOrHost?.host?.storage?.blobs ?? runnerOrHost?.storage?.blobs
  if (!blobs) throw flowError('UNITFLOW_HOST_CAPABILITY_REQUIRED', 'storage.blobs')
  return blobs
}

export function readProposal(runner, id) {
  const blobs = blobsOf(runner)
  const key = proposalKey(id)
  if (!blobs.exists(key)) return undefined
  return typeof blobs.readJson === 'function' ? blobs.readJson(key) : JSON.parse(blobs.readText(key))
}

export function proposalDocument(runner, id, body) {
  const blobs = blobsOf(runner)
  const key = proposalKey(id)
  const raw = JSON.stringify(body)
  const bytes = encoder.encode(raw)
  const sha256 = createHash('sha256').update(bytes).digest('hex')
  if (blobs.exists(key)) {
    if (blobs.readText(key) !== raw) throw flowError('FLOW_REPLAY_DIVERGED')
    return { kind: 'artifact', ref: blobs.refFor(key), sha256 }
  }
  try {
    const receipt = blobs.writeBytes(key, bytes, { exclusive: true })
    return {
      kind: 'artifact',
      ref: receipt?.ref ?? blobs.refFor(key),
      sha256: receipt?.sha256 ?? sha256,
    }
  } catch (error) {
    if (error?.code === 'EEXIST' || blobs.exists(key)) {
      if (blobs.readText(key) !== raw) throw flowError('FLOW_REPLAY_DIVERGED')
      return { kind: 'artifact', ref: blobs.refFor(key), sha256 }
    }
    throw error
  }
}
