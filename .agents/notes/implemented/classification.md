# Decision record: layered, evidence-preserving classification

**Decision / constraints.** Collector layers DNS/domain, favicon, GeoIP, device,
DPI, and bounded payload-signature evidence, then merges attribution by
dimension. `FlowAttribution::merge` prefers known/higher-confidence application,
organization, and protocol values; generic protocol data cannot replace a known
application. Evidence JSON is unioned, and confidence follows application,
otherwise protocol, otherwise organization.

**Options / rationale.** Replacing an attribution wholesale would lose independent
DNS/DPI evidence and make late results order-dependent. Dimension-level merge
preserves evidence and supports late corrections; it is more complex and requires
explicit tie policy (`merge_prefer_incoming`). The classifier remains an external
protocol-1 Unix-socket service so rule data can update independently.

**Invariants / impact.** Classifier frames are bounded (current 4 MiB, legacy
1 MiB); handshake versions/capabilities and readiness/errors are explicit.
Signature evidence is bounded and carries hit counts. A change to DTO defaults or
merge precedence changes reports and persisted attribution.

**Validation.** Run `cargo test -p netqmon-storage` for `FlowAttribution` merge
tests and `cargo test -p netqmon-classifier-client`. Collector classification
tests exercise `classify_batch`, domain resolution, and late evidence; manager
tests `verifies_signed_manifest_and_binary` and `rejects_invalid_manifest_scenarios`
cover update trust boundaries. Evidence: `collector/src/{batch_classify,
classifier,classification_cache,recognition_diagnostics}.rs`,
`storage/src/lib.rs`, `classifier-client/src/lib.rs`, `classifier-manager/src/lib.rs`,
commits `67f3d30`, `d02a90f`, `817df98`, `3b9512f`.

**Unknowns.** The actual private rule corpus and classifier daemon implementation
are not in this repository, so rule quality/coverage cannot be inferred.
