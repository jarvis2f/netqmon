# Network quality observations

## Context

NetQMon needed a local network quality view (DNS, TCP handshake, interface
health, optional active probes and Pro-gated deep detail, retransmission and
congestion) without altering traffic accounting, policy enforcement or existing
wire/storage contracts.

Architecture and operational details:
[network-quality-v1.2.2.md](../../../docs/design/network-quality-v1.2.2.md),
[network-quality.md](../../../docs/network-quality.md).

## Key decisions

1. **Independent ingest and storage**: dedicated `POST /v1/ingest/quality`
   (protobuf v2, random 128-bit `quality_stream_id`, atomic commit-then-ACK) and
   single-writer `quality.sqlite3` (256 MiB global cap, identical for Local and
   ClickHouse) instead of reusing traffic routes or control-plane tables.
2. **Independent quality lifetime**: quality uses `quality_flow_id` instead of
   traffic `policy_flow_id`; normalized tuples are display dimensions only, and
   ambiguous/missing attribution stays explicitly `unattributed`.
3. **Explicit consent and local precedence**: basic passive observation is
   default-on on supported Linux agents; active probes and Pro depth are opt-in
   and require explicit target confirmation (`enabled && confirmed`). Per-gateway
   desired/effective/ACK config sync never overrides local locks or hard limits.
4. **Bounded degradation**: adaptive sampling with explicit coverage/drop
   reasons, tiered 192/232/248/256 MiB storage pressure controls (preserving a
   252 MiB health/config reserve), and isolated BPF fallback so quality failures
   never impact traffic or policy.
5. **Local-only privacy and Pro boundary**: no cloud upload or payload
   retention; Pro depth requires an active local Pro license and short-lived
   per-stream grants, and degrades to basic when unavailable.

## Key source paths

- Agent: `bpf/include/netqmon_quality.h`, `crates/agent/src/quality/*`,
  `crates/agent/src/quality_passive/*`
- Protocol & storage: `crates/protocol/proto/netqmon/v1/quality.proto`,
  `migrations/quality/001.sql`, `crates/storage/src/quality/*`
- Collector & UI: `crates/collector/src/quality/*`,
  `apps/controller-ui/components/dashboard/quality/*`
