# Decision record: bounded controller runtime and managed classifier lifecycle

**UI runtime.** Commit `a09f7d6` moved production UI serving into Axum. Vite builds the static bundle; the runtime image serves it without a Node process. The CI Rust job inspects the final image stage and entrypoint; collector UI tests cover the listener/auth/API boundary.

**Decision / constraints.** Collector enforces a 2 MiB request limit, 10,000-flow
batch cap, request timeouts, authenticated ingest, and separate public/internal/UI
listeners. Periodic rollup, compaction, retention, and dataset maintenance are
explicit intervals in `collector/src/lib.rs`. Classifier-manager uses verified
release directories, atomic current-link switching, readiness probing, and
rollback; status is atomically written under `/run/netqmon`.

**Options / rationale.** In-process classification would remove IPC lifecycle
failure modes but couple rule packages to the controller. A managed external
classifier isolates updates and permits rollback, at the cost of socket
readiness/timeout/degraded states. Bounded work and memory maintenance follow
the memory changes in `0f24aaf` and `bebdc5d`.

**Invariants / impact.** Never activate a manifest whose signature, size, hash,
IPC version, or minimum NetQMon version fails; an upgraded process that does not
become ready is rolled back. Runtime status transitions must reflect ready,
degraded, and unexpected exit. Limits protect resident memory and request
latency but can reject large/slow batches.

**Validation.** Run `cargo test -p netqmon-collector` and
`cargo test -p netqmon-classifier-manager`. Manager tests include
`installs_and_switches_atomically`, `upgrade_and_rollback_flow`, and
`rejects_tampering`; collector integration tests cover bounded ingest/listener
behavior. Evidence: `collector/src/lib.rs`, `classifier-manager/src/{lib,main}.rs`,
commits `a09f7d6`, `0f24aaf`, `d651a08`.

**Unknowns.** Production supervisor behavior and deployment-specific filesystem
permissions are outside these crates.
