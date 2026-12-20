# UnitFlowCore (`unitflow-core`)

Host-independent, platform-independent single workflow kernel unifying recursive task graphs, dynamic context assembly, supervision, hierarchy routing, dual-graph revision, blockage diagnosis, user guidance, prerequisite rule editing/audit, role & tool-error policies, evidence/delivery verification, durable execution loops, continuation journals, compaction, and crash recovery.

## Architecture

- **Single Kernel**: All workflow business logic lives inside `unitflow-core` with zero host SDK imports (`@deepseek-ai/*`, OpenCode, etc.), zero raw SQLite queries, zero OS-specific syscalls (`flock`, `bwrap`), and zero host-native tool IDs.
- **Stable Host Protocol v1 (`unitflow-core/protocol`)**: Hosts integrate via thin adapters implementing 5 orthogonal primitive ports (`storage`, `llm`, `tools`, `workspace`, `session` + `env` + optional `ui`) with additive `1.x` capability negotiation. See [PROTOCOL.md](./PROTOCOL.md).
- **Reference Host (`unitflow-core/testing/reference-host`)**: Ships `MemoryFlowJournalStore`, `MemoryBlobStore`, `MemoryLedgerStore`, and `createReferenceHost()` for zero-dependency, in-memory contract and workflow testing.

## Public Entrypoints

- `unitflow-core` — unified facade (`UnitFlowCore`, `UnitFlowEngine`, `UnitFlowOrchestrator`, `WorkflowRuntime`, `createFlowRegistry`, `RoleDirectory`, `DirectJournal`, `runDurableLoop`, `recoverDirectCheckpoint`, `bindHost`, `HOST_PROTOCOL`, `formatGraphView`, `createReferenceHost`, etc.)
- `unitflow-core/protocol` — `HOST_PROTOCOL`, `bindHost`, `negotiateCapabilities` (+ `protocol.d.ts`)
- `unitflow-core/graph`, `unitflow-core/hierarchy`, `unitflow-core/rules`, `unitflow-core/validation`, `unitflow-core/limits`, `unitflow-core/compatibility`, `unitflow-core/registry`
- `unitflow-core/workflow-sdk`, `unitflow-core/roles`
- `unitflow-core/testing/reference-host`

## Testing

```bash
npm test
```

Runs the standalone Core & Host Protocol v1 test suite completely in memory with zero external host dependencies.
