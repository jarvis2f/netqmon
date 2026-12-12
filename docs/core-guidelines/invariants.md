# Invariant register

IDs are permanent. Narrow a rule by documenting its scope and evidence. Commands below are regression entry points. Inspect the assertions for the changed case.

| ID and scope | Reason and concrete acceptance case | Verification |
|---|---|---|
| NQM-001 accounting | Moving bytes and packets to a newly identified application preserves the sum across dimensions. Count forwarded ingress/egress observations once. | Storage oracle_equivalence and Linux tests/integration/bpf_context.py |
| NQM-002 retry and ordering | A repeated batch cannot add its deltas twice. A stale session revision cannot displace a newer snapshot. Preserve durable dedup state across restart. | cargo test --locked -p netqmon-storage and collector ingest tests |
| NQM-003 flow lifetime | A reused tuple can identify a new lifetime. Carry first-seen identity across active, idle and end events; expire using the configured protocol timeout. | Linux tests/integration/flow_lifecycle.sh with built agent |
| NQM-004 policy | Overlapping owners may revoke independently. Failed installation or recovery must preserve a surviving owner's enforcement. | Feature and ignored flow verdict tests in CI rust job |
| NQM-005 TC ownership | Preserve foreign filters and qdisc options on failed install, restart and shutdown. Exercise a pre-existing filter and an incompatible root. | CI client_total_opt_in.sh foreign-filter and foreign-qdisc cases |
| NQM-006 ABI | Kernel keys and values and Rust readers must agree on offsets, widths, padding and byte order. Exercise IPv4 and IPv6 keys on both hooks. | tests/integration/bpf_context.py and map_poller.sh |
| NQM-007 platform | A successful host compile does not establish verifier or JIT compatibility. Preserve call-free MIPS32 stages and netlink fallback on older kernels. | BPF context variants, OpenWrt cross build and authorized platform evidence |
| NQM-008 crash recovery | Publishing a checkpoint cannot cause acknowledged journal rows to be lost or replayed twice. Exercise truncated tail and reopen before pruning old files. | cargo test --locked -p netqmon-storage plus historical compatibility fixture for a format change |
| NQM-009 public contracts | Preserve field numbers, optional/default behavior, identity and zstd decoding. Exercise old producer/new reader and absent optional fields before shipping wire or API changes. | cargo test --locked -p netqmon-protocol and collector protocol_roundtrip; UI E2E for JSON consumers |
| NQM-010 bounded work | Sampling and retry buffers must stay bounded on a disconnected router. Retention and scans must stay within the configured budget. Measure drops as well as throughput. | tests/integration/flow_sample.sh, agent transport tests, comparative Linux benchmark |
| NQM-011 session detail durability | A traffic-bearing flow session must be durable in the cold session archive before its hot record is removed. Ended and stale-open sessions share one readiness rule; archiving never fabricates an end. Archive failure keeps the session hot and reports it; only the explicit hard ceiling may drop detail, and rollup bytes stay accounted. Session, contribution and rollup counters must agree for the same window and attribution. | cargo test --locked -p netqmon-storage --lib session_rollup_parity (archive, recall, restart, retention, degraded ceiling) |
