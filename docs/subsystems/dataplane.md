# Dataplane subsystem

## Scope

The dataplane is the Linux TC/eBPF path used by `netqmon-agent` for flow telemetry, DNS/discovery/sample events, optional policy verdicts, and opt-in client-total QoS. OpenWrt supplies the native procd/UCI packaging and TC dependencies.

## Attachment and lifecycle

`crates/agent/src/linux/tc.rs` has two backends: TCX links (newer kernels) and netlink TC hooks (fallback). `auto` probes TCX first; explicit modes constrain selection. Netlink uses a stable handle/priority and `replace(false)`, and both implementations roll back ingress when egress fails. Drop/detach removes both hooks. Reconciliation reattaches observation hooks after interface changes (commit [`a09273f`](https://github.com/jarvis2f/netqmon/commit/a09273fae1b510edbb94766565a6b6a1ec75f6ce), implemented in `crates/agent/src/linux.rs`). Multi-interface tests cover attach, clean detach, restart, and reattach (`tests/integration/test_multi_interface_extended.sh`).

The doctor path loads the complete program and probes map types, TCX/netlink attachment, and resource limits; a minimal attach is not sufficient (`docs/platform-support-matrix.md`). The Linux run loop owns SIGINT/SIGTERM shutdown, periodic interface reconciliation, telemetry queue shutdown, QoS runtime shutdown, and final hook detachment (`crates/agent/src/linux.rs`). Transport is a separate queued worker with bounded bytes, retry delays, and dropped-batch counters (`crates/agent/src/transport.rs`); dataplane attach rollback does not imply telemetry delivery or controller acknowledgement.

## BPF compatibility

The flow program uses verifier-safe subprogram boundaries when kernel BTF is absent. This addresses the BTF-less context-verification failure reported in [issue #1](https://github.com/jarvis2f/netqmon/issues/1). MIPS32 JIT compatibility is handled at build time: `NETQMON_BPF_NO_SUBPROGRAMS` replaces BPF-to-BPF calls with tail-call stages and a per-CPU packet context. Missing continuation returns `TC_ACT_SHOT`, preserving enforcement. Commit [`5b27165`](https://github.com/jarvis2f/netqmon/commit/5b27165a57665ae99f679725187ebfdf20cf1327) (which references issues #1, #4, and #6) and `tests/integration/bpf_context.py` document/regress this; MIPS remains Experimental, so QEMU/static checks do not replace router testing.

Map option sizing deliberately ends at the final ABI field to exclude 32-bit tail padding (commit [`5e2fbb1`](https://github.com/jarvis2f/netqmon/commit/5e2fbb169db4c358041f054401f688434f62f5bb), which says it fixes [issue #4](https://github.com/jarvis2f/netqmon/issues/4); see platform matrix).

## QoS path

QoS client priority is compiled and packaged separately and disabled by default. `bpf/include/netqmon_qos_priority.h` validates assignment generation, expiry, flags, classids, and delivery IFB before applying upload/download priority, block verdicts, counters, and mirred-loop markers. Rust policy modules own qdisc/class/filter lifecycle. IFB compatibility tests verify marked traffic reaches the client class while preserving a pre-existing `mq` tree and child options (`tests/integration/ifb_egress_compat.sh`; commit `f5a7531`).

The read-only path probe is intentionally constrained to isolated test netns, explicit netlink, test interface names, `/tmp` output, and no pre-existing bridge egress filters (`crates/agent/src/linux/qos_path_probe.rs`). It is evidence tooling, not a capability advertisement.

## OpenWrt contract

`packaging/openwrt/netqmon/Makefile` selects architecture-specific static binaries and declares `kmod-sched-core`, `kmod-sched-bpf`, `kmod-sched`, `kmod-ifb`, `ip-full`, `tc-full`, nftables JSON, ELF, and zlib. The procd script maps UCI into environment variables and only selects the priority executable when versions/package metadata match. The support matrix records Linux >=5.8 for ringbuf, Linux >=6.6 for TCX (otherwise netlink), and MIPS ABI tiers.

## Invariants and verification

- No partial ingress/egress attachment survives an error.
- Hook cleanup is safe on shutdown and interface recreation.
- BPF map/program ABI and classid ranges are validated before use.
- QoS remains opt-in and stale/malformed assignments do not shape or block traffic.
- Existing qdisc topology is not reconstructed or destroyed.

Primary checks: `cargo test -p netqmon-agent`; `tests/integration/bpf_context.py`; `tests/integration/test_multi_interface_extended.sh`; `tests/integration/ifb_egress_compat.sh`; `tests/integration/openwrt_luci_packaging.sh`; `tests/release/test_openwrt_*.py`.

## Shared WAN and LAN bridges

The Agent filters flow telemetry involving a WAN or ignored subnet when neither endpoint belongs to a LAN, routed LAN, tunnel, or the router itself. It also filters unattributed multicast and limited IPv4 broadcast flows. WAN and ignored addresses are excluded from DNS and device observations. Unclassified unicast remains visible for troubleshooting. Filtered flow bytes and packets still count toward the local interface counter sanity check.

If the upstream subnet is absent from the Agent's WAN topology, add it to the Agent's TOML configuration:

```toml
[[topology.networks]]
subnet = "192.168.216.0/24"
role = "ignore"
```

Pass the file to `netqmon-agent run --config /etc/netqmon/topology.toml`. For the packaged OpenWrt service, set `option config_file '/etc/netqmon/topology.toml'` in the `config agent 'main'` section of `/etc/config/netqmon` and restart the service. Check the override with `netqmon-agent doctor --config /etc/netqmon/topology.toml` and look for **Ignored Networks**. If the capture interface is set in UCI, pass the same interface to `doctor`.
