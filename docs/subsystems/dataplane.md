# Dataplane subsystem

## Scope

The dataplane is the Linux TC/eBPF path used by `netqmon-agent` for flow telemetry, DNS/discovery/sample events, optional policy verdicts, opt-in client-total QoS, and optional passive network-quality observation. OpenWrt supplies the native procd/UCI packaging and TC dependencies.

## Attachment and lifecycle

`crates/agent/src/linux/tc.rs` has two backends: TCX links (newer kernels) and netlink TC hooks (fallback). `auto` probes TCX first; explicit modes constrain selection. Netlink uses a stable handle/priority and `replace(false)`, and both implementations roll back ingress when egress fails. Drop/detach removes both hooks. Reconciliation reattaches observation hooks after interface changes (commit [`a09273f`](https://github.com/jarvis2f/netqmon/commit/a09273fae1b510edbb94766565a6b6a1ec75f6ce), implemented in `crates/agent/src/linux.rs`). Multi-interface tests cover attach, clean detach, restart, and reattach (`tests/integration/test_multi_interface_extended.sh`).

The doctor path loads the complete program and probes map types, TCX/netlink attachment, and resource limits; a minimal attach is not sufficient (`docs/platform-support-matrix.md`). The Linux run loop owns SIGINT/SIGTERM shutdown, periodic interface reconciliation, telemetry queue shutdown, QoS runtime shutdown, and final hook detachment (`crates/agent/src/linux.rs`). Transport is a separate queued worker with bounded bytes, retry delays, and dropped-batch counters (`crates/agent/src/transport.rs`); dataplane attach rollback does not imply telemetry delivery or controller acknowledgement.

## BPF compatibility

The flow program uses verifier-safe subprogram boundaries when kernel BTF is absent. This addresses the BTF-less context-verification failure reported in [issue #1](https://github.com/jarvis2f/netqmon/issues/1). MIPS32 JIT compatibility is handled at build time: `NETQMON_BPF_NO_SUBPROGRAMS` replaces BPF-to-BPF calls with tail-call stages and a per-CPU packet context. Missing continuation returns `TC_ACT_SHOT`, preserving enforcement. Commit [`5b27165`](https://github.com/jarvis2f/netqmon/commit/5b27165a57665ae99f679725187ebfdf20cf1327) (which references issues #1, #4, and #6) and `tests/integration/bpf_context.py` document/regress this; MIPS remains Experimental, so QEMU/static checks do not replace router testing.

Map option sizing deliberately ends at the final ABI field to exclude 32-bit tail padding (commit [`5e2fbb1`](https://github.com/jarvis2f/netqmon/commit/5e2fbb169db4c358041f054401f688434f62f5bb), which says it fixes [issue #4](https://github.com/jarvis2f/netqmon/issues/4); see platform matrix).

## QoS path

QoS client priority is compiled and packaged separately and disabled by default. `bpf/include/netqmon_qos_priority.h` validates assignment generation, expiry, flags, classids, and delivery IFB before applying upload/download priority, block verdicts, counters, and mirred-loop markers. Rust policy modules own qdisc/class/filter lifecycle. IFB compatibility tests verify marked traffic reaches the client class while preserving a pre-existing `mq` tree and child options (`tests/integration/ifb_egress_compat.sh`; commit `f5a7531`).

The read-only path probe is intentionally constrained to isolated test netns, explicit netlink, test interface names, `/tmp` output, and no pre-existing bridge egress filters (`crates/agent/src/linux/qos_path_probe.rs`). It is evidence tooling, not a capability advertisement.

## Network quality path

Network quality uses isolated TC stages and dedicated maps in the existing
flow program (`bpf/include/netqmon_quality.h`, `quality_dispatch` in
`bpf/flow.bpf.c`) so it does not replace hooks, change policy verdicts or reuse
traffic flow lifetime identity. `quality_prepare` captures a bounded packet
metadata record; the quality stages observe TCP handshake/flags (including SYN
retries and resets) and DNS transaction/question hash/rcode evidence, storing
records in a bounded ring buffer and bounded quality maps. No payload is
retained and traffic flow map layout/lifecycle remains unchanged.

The Linux Agent loads passive quality with the normal dataplane when
`enabled` is not false. If BPF load with quality maps/program fails, it logs
`Retrying BPF load without passive quality` and loads the normal dataplane
without quality instead of leaving a partial dataplane; reader/tick failure
disables only passive quality, clears its control map and marks passive
availability false. Passive availability is advertised only after the quality
dataplane loads. Config sync advertises basic probe capabilities (`tcp`, `dns`,
`https`, `netlink`; per-family `icmp_v4`/`icmp_v6` only when that ICMP probe
socket can be opened; `passive_tcp`, `passive_dns` only while passive quality
is available); when passive quality is unavailable, effective passive and
deep quality flags are off and the ACK reports `passive_unavailable`. The
reader resolves identities through existing topology/conntrack and adapts
sampling down under CPU/memory pressure, ring loss or backlog (`event_drop`
coverage/reports), while active probes remain in user space (separate from TC)
and are off unless configured and confirmed. Interface health uses bounded
read-only netlink route/link/qdisc sampling on the configured interval,
reporting link counter/rate deltas (bytes, packets, drops, errors) and
per-qdisc `backlog_bytes`/`qlen` gauges with non-regressing
`qdisc_drops`/`requeues`/`overlimits` deltas keyed by link generation and queue
key; resets start a new generation and omit interval deltas, series do not add
queue counters into link totals, and failures emit `netlink_unavailable`
coverage without modifying qdiscs. See
[network-quality.md](../network-quality.md) for platform capability and
operational limits.

## OpenWrt contract

`packaging/openwrt/netqmon/Makefile` selects architecture-specific static binaries and declares `kmod-sched-core`, `kmod-sched-bpf`, `kmod-sched`, `kmod-ifb`, `ip-full`, `tc-full`, nftables JSON, ELF, and zlib. The procd script maps UCI into environment variables and only selects the priority executable when versions/package metadata match. The support matrix records Linux >=5.8 for ringbuf, Linux >=6.6 for TCX (otherwise netlink), and MIPS ABI tiers.

## Invariants and verification

- No partial ingress/egress attachment survives an error.
- Hook cleanup is safe on shutdown and interface recreation.
- BPF map/program ABI and classid ranges are validated before use.
- QoS remains opt-in and stale/malformed assignments do not shape or block traffic.
- Existing qdisc topology is not reconstructed or destroyed.
- Quality passive stages retain no payloads, do not alter verdicts/accounting and fall back to the normal dataplane when unsupported; active probes are user-space opt-in only.

Primary checks: `cargo test -p netqmon-agent`; `tests/integration/bpf_context.py`; `tests/integration/linux_gateway_topology.sh`; `tests/integration/test_multi_interface_extended.sh`; `tests/integration/ifb_egress_compat.sh`; `tests/integration/openwrt_luci_packaging.sh`; `tests/release/test_openwrt_*.py`.

## Shared WAN and LAN bridges

The Agent filters flow telemetry involving a WAN or ignored subnet when neither endpoint belongs to a LAN, routed LAN, tunnel, or the router itself. Multicast and IPv4 broadcast addresses cannot become clients. Traffic from a known client to a multicast or broadcast destination is attributed to that client. WAN and ignored addresses are excluded from DNS and device observations. DHCP Discover packets are skipped because they can arrive before a client address is known. DHCP requests and replies with a usable address still contribute device metadata. Filtered flow bytes and packets still count toward the local interface counter sanity check.

Live IPv6 prefixes on an identified WAN device, including an OpenWrt WAN device without a default route, are treated as WAN. An IPv6 link-local next hop on a separate WAN interface is matched by its exact address. Other link-local unicast remains visible when it cannot be attributed to a WAN or ignored network.

## Collector scope reconciliation

The Collector independently reclassifies a reported Internet flow when either endpoint is IPv4 multicast (`224.0.0.0/4`), limited broadcast (`255.255.255.255`), IPv4 link-local (`169.254.0.0/16`), IPv6 multicast (`ff00::/8`), or IPv6 link-local (`fe80::/10`) as `Internal` before persistence. This covers older Agents that lack the check, including outgoing multicast uploads, incoming multicast or link-local sources, and a client holding a link-local address while talking to a public server. One special endpoint is enough; the flow is not Internet. Bytes, packets, both original endpoints and all Agent evidence are preserved; nothing is dropped. LAN subnet broadcast remains internal through Agent topology instead. High-upload insights count only Internet scope and do not filter application, so unknown-application egress still contributes.

Rows persisted before this change keep their old scope; there is no history backfill or reclassification of existing sessions.

If the upstream subnet is absent from the Agent's WAN topology, add it to the Agent's TOML configuration:

```toml
[[topology.networks]]
subnet = "192.168.216.0/24"
role = "ignore"
```

The longest matching prefix determines the role. A configured role takes precedence when two entries cover the same prefix. Use the network address for a subnet, or use `/32` for a single IPv4 host and `/128` for a single IPv6 host. The Agent rejects `ignore` CIDRs with host bits set.

Pass the file to `netqmon-agent run --config /etc/netqmon/topology.toml`. For the packaged OpenWrt service, edit the supplied conffile at that path, set `option config_file '/etc/netqmon/topology.toml'` in the `config agent 'main'` section of `/etc/config/netqmon` and restart the service. The service logs a missing or unreadable file and starts with UCI settings. Add custom paths to `/etc/sysupgrade.conf` if they need to survive sysupgrade. Check the override with `netqmon-agent doctor --config /etc/netqmon/topology.toml` and look for **Ignored Networks**. If the capture interface is set in UCI, pass the same interface to `doctor`.
