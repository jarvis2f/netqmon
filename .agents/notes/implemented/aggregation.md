# Decision record: correction-based late aggregation

**Decision / constraints.** Aggregation addresses include bucket start/width and
the full gateway/device/domain/remote-IP/application/category/organization/
protocol/scope/direction tuple. Counters are checked before conversion to `u64`.
Late attribution is represented by immutable, versioned correction records rather
than rewriting historical input.

**Options / rationale.** Rebuilding all historical buckets after late DPI would
be expensive and risks double counting. Signed correction legs preserve the
original contribution and move only the addressed counters; correction IDs make
replay idempotent. `LateEvidencePolicy` permits apply-as-correction or explicit
reject-with-reason behavior.

**Invariants / impact.** Every correction has an ID, target counter, delta,
version, and observation time. Duplicate IDs are no-ops; paired moves preserve
totals; invalid buckets and overflow fail. The approach makes attribution
auditable but requires query/recovery code to apply legs in stable order.

**Validation.** Run `cargo test -p netqmon-storage aggregate::` (or the full
package suite). Tests in `src/aggregate/tests.rs` cover duplicate/counter and
late-evidence cases; oracle tests `rust_parquet_vs_in_memory_oracle_parity` and
the correction-recovery checks in `tests/oracle/equivalence_harness.rs` validate
rebuild behavior.

**Unknowns.** Cross-version interpretation of persisted correction records is
not specified beyond the current source. Evidence: `src/aggregate.rs`,
`src/fact.rs`, `src/engine/`, commits `562e835`, `c6b6c85`.
