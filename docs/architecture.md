# System map

| Owner | Inputs and outputs | Read next |
|---|---|---|
| bpf and agent | TC ingress/egress → maps and ring events → user-space flow deltas, observations and bounded sample batches. Agent sends reports and consumes policy commands. | [Dataplane](subsystems/dataplane.md) |
| network quality | Linux-only Agent passive quality observation and configurable active probes → bounded quality protobuf stream and config sync; Collector single-writer `quality.sqlite3`, local API/UI. Local-only; independent of traffic and policy. | [Design](design/network-quality-v1.2.2.md), [operations/API](network-quality.md) |
| protocol | Protobuf messages, codecs, validation and policy types shared by agent, storage and collector | [Protocol instructions](../crates/protocol/AGENTS.md) |
| collector | Gateway enrollment/auth, ingestion, realtime state, policy control, API, static UI and SSE | [Controller data path](subsystems/data.md) |
| classifier-client / classifier-manager | Unix socket DTOs and transport / managed classifier lifecycle and artifact validation. Collector and manager both depend on client. | [Client](../crates/classifier-client/AGENTS.md), [manager](../crates/classifier-manager/AGENTS.md) |
| geo | Geographic/ASN provider called by collector | [Crate](../crates/geo) |
| storage and migrations | Traffic facts, sessions, deduplication and query projections. Collector depends on storage. SQL migrations also affect existing installations. | [Data path](subsystems/data.md), [storage constraints](../crates/storage/AGENTS.md) |
| apps/controller-ui | React/Vite browser bundle queries authenticated collector UI endpoints. Rust owns the production listener. | [UI instructions](../apps/controller-ui/AGENTS.md) |
| packaging/openwrt, deploy, scripts/release | UCI/procd, LuCI, cross-target binaries, container assembly and manifests | [OpenWrt constraints](../packaging/openwrt/AGENTS.md), [platform tiers](platform-support-matrix.md) |

Cargo workspace membership and the patched libbpf dependency are authoritative in the [root manifest](../Cargo.toml). Cargo dependencies alone cannot represent BPF layout, classifier socket, database migrations, HTTP/UI, or packaging dependencies. Review both sides of each affected boundary.

## State and recovery

The kernel maintains per-flow observations. Polling and idle expiry produce flow deltas and lifecycle events. FIN or RST observed on an accounted direction ends that direction without waiting for idle expiry; the suppressed egress duplicate is not a lifecycle source. Upload retries can repeat a report. Collector ingest must establish identity and deduplication before accumulating traffic. Realtime state and persisted queries have different lifetimes. Test reopening durable state independently of live snapshots.

Control travels in the opposite direction. Collector policy intent reaches the gateway, where target capabilities and live interface identity constrain execution. Kernel objects and journaled ownership must agree before replacement or cleanup. Reconcile after interface loss and restart. A successful controller request alone cannot establish that enforcement succeeded.

Network quality is a separate local observation path. The Agent samples passive TCP/DNS/interface evidence in isolated TC stages and, only for explicitly confirmed targets, probes the network; reports travel over independent protobuf routes to the Collector's single-writer `quality.sqlite3` (with independent read-only query readers), which is separate from the traffic and control-plane stores. Quality commit-then-ACK, stream sequence admission and pressure fallback are documented in the [network quality design](design/network-quality-v1.2.2.md); desired/effective config sync never overrides local locks or consent. Quality failures degrade quality only — traffic telemetry and policy enforcement remain independent.

Separate gateway telemetry credentials, controller user sessions and classifier artifact trust. Keep privileged network namespace tests on isolated Linux. Respect sampling, retries, map limits, query pagination and retention budgets at each boundary. See the [invariant register](core-guidelines/invariants.md) for acceptance cases.

## Enforcement transaction

The agent receiver handles snapshots and revocation. The executor recovers the shaping journal against committed state before applying a new policy. It records previous and desired shaping before changing nftables and TC state, attempts rollback on failure, and persists the successful snapshot. Check error paths for rollback or cleanup failures as well as the original apply error. Repeat an identical snapshot and then revoke one overlapping owner. The executable specifications include successful_apply_persists_and_repeated_snapshot_is_idempotent, live_tc_failure_rolls_back_nft_and_partially_applied_qdisc and directional_shape_owners_survive_each_others_revoke. See the [executor](../crates/agent/src/policy/executor.rs) and [flow verdict implementation](../crates/agent/src/policy/flow_verdict.rs).
