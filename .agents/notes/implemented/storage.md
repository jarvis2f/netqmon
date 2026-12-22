# Decision record: journal-backed local storage with Parquet tiers

**Decision / constraints.** The local backend uses a single-writer journal as the
replay authority, then seals Parquet parts and maintains hot/cold projections,
while SQLite remains the control-plane store. Current `crates/storage/Cargo.toml`
has `parquet`, `arrow-array`, `rusqlite`, and `zstd`; it has no `duckdb` dependency.
The previous commit message (`562e835`) says “DuckDB”, but that historical label
does not describe the current dependency graph.

**Options / rationale.** Keeping traffic in SQLite would simplify queries but was
replaced in `562e835` by journal + columnar tiers. The current implementation
avoids a runtime DuckDB dependency and reads Parquet through the Rust Parquet API,
reducing deployment surface while requiring project-owned projection/query code.
Cold overlays and bounded checkpoints were chosen to cap resident memory
(`bebdc5d`, `0f24aaf`); this increases recovery/manifest complexity.

**Invariants / impact.** The seal is authoritative for replay; incomplete journal
tails may be repaired, but damage outside a repairable tail fails recovery.
Dedup checkpoints cannot advance beyond the committed journal boundary. Fact
buckets are positive/aligned; session revisions are greatest-wins; queries are
half-open and deterministic. Retention is budgeted/batched and tombstone
rotation is part of the current retention behavior. Changes affect durability,
restart recovery, memory, and query parity.

For late attribution, [stage corrections](../../../crates/storage/src/cold/contrib.rs) within a single journal event so subsequent flows see the latest revision. Publish one contribution generation per corrected event during ingest and replay. Budget matching index rows and affected partitions together. Sparse changes use existing delta parts and supersession markers. The [shared-part and failed-publication tests](../../../crates/storage/src/engine/tests/cold_contrib.rs) cover duplicate retries and recovery.

**Validation.** Run `cargo test -p netqmon-storage`. Named evidence includes
`seal_writes_parquet_readable_back_with_same_totals` (manifest tests), journal
recovery tests in `src/ingest/tests.rs`, `rust_parquet_vs_in_memory_oracle_parity`
and `rust_parquet_1m_5m_1h_1d_routing` (oracle integration), and retention tests
updated by `d85d088`.

**Unknowns.** Deployment performance and compatibility with data produced by
older binaries are not established by source alone. Evidence: `src/{ingest,
journal,seal,manifest,store}.rs`, `src/engine/`, `Cargo.toml`, commits above.
