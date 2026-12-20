// SPDX-License-Identifier: GPL-3.0-only
import { GraphError, validateDocument, copy, canonical } from './core.mjs'
const reject = (code, message = code) => { throw new GraphError(code, message) }
function checkRevision(expectedRevision, previous) {
  if (!Number.isSafeInteger(expectedRevision) || expectedRevision < 0) reject('INVALID_REVISION')
  if ((previous?.revision ?? 0) !== expectedRevision) reject('CAS_CONFLICT')
}
function checkNext(previous, next) {
  validateDocument(next)
  if (next.revision !== (previous?.revision ?? 0) + 1 || next.events.length !== (previous?.events.length ?? 0) + 1)
    reject('ONE_EVENT_PER_CAS_REQUIRED')
  if (previous && canonical(next.events.slice(0, -1)) !== canonical(previous.events)) reject('HISTORY_IMMUTABLE')
}
export class MemoryGraphStore {
  constructor(document = null) { if (document) validateDocument(document); this.document = document ? copy(document) : null }
  read() { return this.document ? copy(this.document) : null }
  compareAndSwap(expectedRevision, update) {
    const previous = this.read()
    checkRevision(expectedRevision, previous)
    const next = update(previous ? copy(previous) : null)
    checkNext(previous, next)
    this.document = copy(next)
    return this.read()
  }
}

