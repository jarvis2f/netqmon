# NetQmon Agent CLI & Configuration Reference

For unprivileged Incus/LXC containers, see [BPF token delegation](bpf-token-containers.md). For traffic policy architecture, backends, and recovery workflows, see the [Traffic Policies & QoS Guide](traffic-policies.md).

`netqmon-agent` is a lightweight network telemetry daemon designed for OpenWrt routers and Linux gateways. Leveraging the kernel **TC eBPF** subsystem, it captures flow metrics, DNS query events, connection lifecycles, and bounded packet samples without modifying or intercepting user payloads, streaming batches reliably to the NetQmon Controller.

---

## 1. Command-Line Syntax & Global Options

```bash
netqmon-agent [OPTIONS] [COMMAND]
```

### Global Options

| Option | Short | Description | Example |
| :--- | :---: | :--- | :--- |
| `--config <PATH>` | *(none)* | Path to the TOML configuration file. Falls back to `NETQMON_CONFIG` if unset. | `--config /etc/netqmon/agent.toml` |
| `--interface <NAME>` | `-i` | Capture network interface name. **Can be specified multiple times** to attach to multiple interfaces (defaults to `br-lan`). | `-i br-lan -i eth1` |
| `--help` | `-h` | Print help information. | `-h` |
| `--version` | `-V` | Print current agent version. | `-V` |

---

## 2. Subcommands Reference

### 2.1 `run` (Default)

Loads the eBPF programs into the kernel TC ingress/egress hooks on configured interfaces and runs the telemetry collector daemon. Executing `netqmon-agent` without arguments is equivalent to `netqmon-agent run`.

```bash
# Standard execution
netqmon-agent run

# Running with interface overrides
netqmon-agent run -i br-lan -i eth1
```

On OpenWrt, the agent is supervised as a native `procd` service:
```bash
/etc/init.d/netqmon start
/etc/init.d/netqmon restart
/etc/init.d/netqmon status
```

---

### 2.2 `doctor` (Environment & Capability Probe)

Probes kernel version, architecture, eBPF subsystem availability, TC filter attach modes, resource limits, and network interfaces, outputting a structured diagnosis report. Recommended for verifying new router installations.

```bash
netqmon-agent doctor
```

**Checks Performed:**
* **Kernel & Architecture**: Linux kernel version and CPU architecture validation.
* **eBPF Capabilities**: Verification of the `bpf()` system call and BPF filesystem mount (`/sys/fs/bpf`).
* **TC Filter Attach**: Tests attachment modes on network devices (TCX or Netlink TC fallback).
* **Resource Limits**: Checks `RLIMIT_MEMLOCK` memory lock limits required for BPF map allocations.
* **Network & Conntrack**: Validates device operational status, IP addressing, and connection tracking tables.
* **Network quality**: Reports quality probe capabilities, local effective quality targets and runtime status:
  * `quality methods=icmp,tcp,dns,https icmp_v4_permission=... icmp_v6_permission=... queue_max_bytes=...`
  * `quality runtime ...` from `/var/run/netqmon-quality.status` when fresh, otherwise `quality queue_drops=unknown (offline)`
  * `quality local enabled=... active=...` plus one `quality target=...` line per effective target. Local effective targets exclude unconfirmed, disabled or locally disallowed targets. See [Network quality operations](network-quality.md).

---

The report also includes policy enforcement eligibility. Client aggregate shaping
is only reported as supported when the Agent verifies its LAN/WAN path, link
capacity, qdisc ownership, packet-mark availability, and disabled flow offload.
The isolated shaping feature probe needs an `ip` implementation and kernel
that support veth devices; on OpenWrt check `ip-full` and `kmod-veth` if veth
creation fails. The running Agent must be restarted after installing missing
probe dependencies, because the probe result is cached for that process.
When an existing egress root cannot be safely owned, the Agent can instead
redirect egress through its own IFB shaping queue without replacing that root.
This requires IFB, matchall and mirred support (`kmod-ifb` and `tc-full` on
OpenWrt). Existing egress classifiers or unverified TCX programs are treated
as conflicts. IFB resources are journaled so interrupted changes can be
recovered; the Agent removes only resources whose ownership it can verify.

### 2.3 `policies` (Local Policy Status and Recovery)

Inspect the policy revision and local enforcement capability, or manage the
emergency disable marker without a Collector connection:

```bash
netqmon-agent policies status
netqmon-agent policies status --json
netqmon-agent policies unlock
netqmon-agent policies resume
```

`unlock` disables future remote snapshots and removes only verified NetQmon
rules and qdiscs. `resume` removes the local disable marker and reapplies the
last valid policy snapshot. Snapshots containing application rules are restored
by the running Agent on its next reconciliation tick, when its eBPF writer is
available. `status --json` includes aggregate-limit capability,
its reason, and the saved shaping interfaces and client-class count.

Egress capacity is detected automatically from the negotiated physical link
speed, including multi-gigabit links. For a bridge with a default gateway, the
Agent uses the gateway neighbour and bridge forwarding table to locate the
physical port; it does not use a bridge or virtual member's synthetic speed.
Single lower links (such as VLAN parents) are followed to the physical device.
A bridge without a default gateway is detected only when it has one unambiguous
physical attachment. Multiple unresolved paths require an explicit capacity.

If automatic detection is unavailable, configure the egress capacity explicitly
(at least 64000 bits per second, within the JSON safe integer range):

```toml
[policy_interface_capacity_bps]
eth1 = 100000000
eth2 = 100000000
```

The environment equivalent is
`NETQMON_POLICY_INTERFACE_CAPACITY_BPS='{"eth1":100000000,"eth2":100000000}'`.
When both an explicit capacity and a measured link speed are available, the
smaller value is used. `policies status --json` reports capacity, its source and
the physical link interfaces. Link capacity is distinct from the application's
configured policy limit and is not an Internet bandwidth measurement.

The client-total backend is available only in Agent builds compiled with
`--features qos-client-priority` and remains disabled by default. To opt in,
install the matching optional `netqmon-agent-priority` OpenWrt package and enable
the setting in LuCI or UCI. The service uses the ordinary Agent if the optional
binary is missing or its version differs. The page updater upgrades both when
the optional backend is installed; other update methods must keep them matched. For a
custom build, set `policy_client_total_enabled = true` in TOML or set
`NETQMON_POLICY_CLIENT_TOTAL_ENABLED=1`. The backend checks LAN ports, queue ownership,
capacity, hardware offload and filter order. A failed preflight retains the
legacy backend when no priority resources remain; an incomplete transaction or
uncertain ownership can prevent startup. Internet-only client limits are not
supported in the same snapshot, and enabling this backend does not migrate
existing legacy rules, saved state or incomplete transactions. Bidirectional
application-flow correlation still needs validation on the target network;
incomplete alias coverage is reported as partial. Check the Agent log and
capability status. Traffic
switched outside the Agent's hooks cannot be controlled by this backend.

For partial application shaping, temporarily set `log_level = "debug"`. The
`application shape coverage incomplete` Agent log distinguishes missing
direction, class, unverified tuples and incomplete alias coverage.

Application blocks apply to identified flows by default. New connections may
pass some data before identification, avoiding blocks on unrelated applications
sharing the destination IP and port. To block reconnects before identification,
explicitly enable `policy_application_endpoint_cache_enabled` in LuCI or TOML,
or set `NETQMON_POLICY_APPLICATION_ENDPOINT_CACHE_ENABLED=1`; this can also
block other applications using the same destination IP and port.

One-arm policy enforcement is enabled by default, assuming both directions of
every enabled address family traverse the Agent. Configure and verify this
routing externally; the Agent cannot independently verify the upstream return
path. Set `policy_one_arm_return_path_verified = false` in TOML to explicitly
disable one-arm shaping when that routing is unavailable. This setting has no
environment-variable override. One-arm shaping also requires disabled ICMP
redirects and flow offload. The Agent does
not configure NAT or upstream routes. A shared physical HTB root contains
separate upload/download branches, client budgets and application subclasses.
Application budgets aggregate connections per client, policy and direction;
IPv4 and IPv6 share the same budget. Unknown applications use the default class
and remain subject to any client budget. OpenWrt requires `tc-full`, HTB,
fw classifiers and fq_codel support.

For Router application shaping, include both LAN and WAN in `interfaces` so
the Agent can mark the exact egress tuples in both directions. The capability
check rejects application shaping when a shaping interface is not observed.

For client aggregate shaping, multiple routed WAN interfaces can share one
upload queue when the Agent verifies that all of them lead to the same Ethernet
interface. This includes VLAN lower links and OpenWrt PPPoE sessions whose
active `ubus` interface status and kernel PPPoE session agree on the underlying
device. The Agent marks traffic for each routed WAN and shapes it once on the
common queue. The common queue must not also be part of the managed LAN, and
its capacity and qdisc ownership must be verifiable. `policies status --json`
reports it as `wan_shaping_interface`. Application upload limits use the
verified LAN ingress flow tuple before encapsulation; the application mark is
preserved through forwarding into the common WAN queue. Download application
limits use the managed LAN egress. A locally redirected proxy flow can bypass
the WAN queue and is reported as partial when detected. Distinct physical WAN queues still require a
shared aggregation mechanism and remain unsupported for aggregate shaping.

### 2.4 `diagnostics` (Runtime Diagnostics & Control)

Connects to the running agent via its local Unix domain socket (default `/var/run/netqmon-agent.sock`) to inspect performance counters or adjust runtime collection.

```bash
# Print a human-readable summary of runtime diagnostics
netqmon-agent diagnostics

# Output in JSON format (ideal for script automation or custom monitoring)
netqmon-agent diagnostics --json
```

**Management Actions:**

| Action | Description | Example |
| :--- | :--- | :--- |
| `enable` | Dynamically enables runtime diagnostics collection and persists it in the configuration. | `netqmon-agent diagnostics enable` |
| `disable` | Dynamically disables runtime diagnostics collection to minimize overhead. | `netqmon-agent diagnostics disable` |
| `reset` | Resets cumulative telemetry counters (dropped flows, retry queue depth, error counters). | `netqmon-agent diagnostics reset` |

---

## 3. Configuration File Reference (`agent.toml`)

To load `/etc/netqmon/agent.toml`, pass `--config /etc/netqmon/agent.toml` or set `NETQMON_CONFIG` to that path.

```toml
# Network capture interfaces (single string or array)
interface = "br-lan"
interfaces = ["br-lan"]

# Controller endpoint and security token
controller_url = "http://192.168.1.100:8090"
token = "your-enrollment-or-agent-token"

# Optional policy stream override. Otherwise it is derived from controller_url.
# Plain ws:// is enabled by default for loopback or RFC 1918/ULA IP addresses only.
# policy_ws_url = "wss://controller.example.net:8090/v1/agent/policies/stream"
allow_insecure_policy_ws = true

# Polling and batching intervals
poll_interval_ms = 1000       # Polling interval for reading BPF flow tables (milliseconds)
batch_interval_ms = 1000      # Interval for uploading telemetry batches to Controller (milliseconds)
max_flows = 65536             # Maximum tracked concurrent flows in BPF map

# Buffering and retry
telemetry_retry_buffer_bytes = 8388608      # Maximum memory for retry buffer (bytes, default 8MB)
telemetry_timeout_ms = 30000                # Total time for one upload before the batch is retried
                                            # Keep this above the Collector's slowest batch ingest;
                                            # retries back off 1s, 2s, 4s, ... up to 30s
                                            # Batches carry at most 5,000 flows; a batch the
                                            # Collector rejects with a 4xx is dropped and counted in
                                            # the dropped metrics instead of blocking the queue

# Idle connection timeouts
tcp_idle_timeout_seconds = 120              # TCP connection idle timeout before emitting close event
udp_idle_timeout_seconds = 30               # UDP flow idle timeout before emitting close event

# Packet payload sampling (for protocol and application recognition)
sample_enabled = true                       # Enable packet payload sampling
sample_max_packets_per_direction = 4        # Maximum sampled packets per flow direction
sample_max_bytes_per_packet = 1024          # Maximum byte depth sampled per packet
sample_max_bytes_per_flow = 4096            # Maximum aggregate sampled bytes per flow

# Logging level: error | warn | info | debug | trace
log_level = "info"

# Runtime diagnostics socket
diagnostics_enabled = false

[bpf]
backend = "auto"              # TC attachment backend: "auto", "tcx", or "netlink"
tc_priority = 49152           # Classic TC filter priority
tc_handle = 1313946881        # Classic TC filter handle (0x4e514d01)
tcx_order = "last"            # TCX link ordering: "first" or "last" (default: "last")

# Local network quality defaults and hard limits. Remote Controller settings
# only override fields not locked locally; see docs/network-quality.md.
[network_quality]
enabled = true                     # false disables the quality worker and passive BPF stages
passive_enabled = true             # basic passive observation default-on
active_enabled = false             # active probes off until confirmed targets exist
deep_enabled = false               # Pro deep detail; requires an active Pro license
retransmission_enabled = false     # requires deep detail, Pro and offload disabled
congestion_enabled = false         # requires active target and an active Pro license
remote_config_enabled = true       # false rejects controller desired values
allow_external_targets = true      # false restricts probes to allowed/private targets
dns_tcp_fallback = false           # retry truncated DNS probe responses over TCP
max_concurrent_probes = 4          # 1..=4
max_targets = 8                    # 1..=8
max_probe_streams = 16             # 1..=32; also caps accepted target count with max_targets
queue_max_bytes = 1048576          # 4096..=1048576, 1 MiB default
timeout_ms = 2000                  # 200..=10000 default probe timeout
handshake_timeout_seconds = 10     # 3..=30 passive TCP handshake completion deadline, default 10
interface_interval_seconds = 5     # 5..=60 netlink interface sampling interval
# source_address = "192.168.1.2"   # optional local probe source IP
# allowed_wans = ["wan1"]          # optional egress device names; target path must match
# allowed_methods = ["icmp", "tcp", "dns", "https"]
# allowlist = ["203.0.113.10"]     # strict allowlist when set; applies to presets too
# denylist = []
# locked_fields = ["active_enabled", "upload_bps"]
upload_bps = 0
download_bps = 0

[[network_quality.targets]]
id = "probe-https"
label = "Example HTTPS"
host = "example.com"
family = "ipv4"
method = "https"                   # icmp | tcp | dns | https
port = 443
path = ""                          # optional egress device
interval_seconds = 30              # >=2 for icmp, >=10 otherwise, <=86400
timeout_ms = 2000                  # 200..=10000
enabled = false                    # only enabled && confirmed targets run when active_enabled
confirmed = false                  # explicit consent; modifying UI target resets this
```

TOML/UCI target entries may group methods with `methods = ["icmp", "tcp"]` (and optional `<method>_interval_seconds` fields). Each method becomes a distinct target id (`<id>-<method>` for a group). If `confirmed` is omitted for a local target, it defaults to `enabled`; set an explicit `confirmed = false` when you want to keep a target disabled. `upstream-gateway.invalid` (ICMP) and `system-dns.invalid` (DNS port 53) are dynamic presets, not real DNS names; confirm them in the Controller. The Agent allows a discovered private gateway and a private or loopback resolver by default. Explicit allowlists and denylists still apply. In LuCI, use **Advanced → Network quality** for switches, **Probe rules** for local restrictions and **Quality limits** for capacity, sampling and timeouts.

---

## 4. Environment Variables Reference

Every configuration option can be overridden via environment variables:

| Environment Variable | Config Equivalent | Example |
| :--- | :--- | :--- |
| `NETQMON_INTERFACE` | `interface` | `br-lan` |
| `NETQMON_INTERFACES` | `interfaces` | `br-lan,eth1` |
| `NETQMON_CONTROLLER_URL`| `controller_url` | `http://192.168.1.100:8090` |
| `NETQMON_TOKEN` | `token` | `secret-token` |
| `NETQMON_POLICY_WS_URL` | `policy_ws_url` | `wss://controller.example.net:8090/v1/agent/policies/stream` |
| `NETQMON_ALLOW_INSECURE_POLICY_WS` | `allow_insecure_policy_ws` | `true` (only loopback or RFC 1918/ULA IP hosts may use `ws://`) |
| `NETQMON_POLICY_INTERFACE_CAPACITY_BPS` | `policy_interface_capacity_bps` | `'{"br-lan":1000000000,"phy0-ap0":300000000}'` (JSON object mapping interface names to link capacity in bit/s, `64000`–`9007199254740991`) |
| `NETQMON_POLICY_CLIENT_TOTAL_ENABLED` | `policy_client_total_enabled` | `false` (set `1`/`true` with `netqmon-agent-priority` to enable the opt-in client-total Priority backend) |
| `NETQMON_POLICY_APPLICATION_ENDPOINT_CACHE_ENABLED` | `policy_application_endpoint_cache_enabled` | `false` (opt-in endpoint cache to block reconnects before re-identification; may affect other apps on the same IP:port) |
| `NETQMON_POLICY_STATE_PATH` | `policy_state_path` | `/etc/netqmon/policy-state.json` |
| `NETQMON_POLICY_DISABLED_PATH` | `policy_disabled_path` | `/etc/netqmon/policies-disabled` (emergency unlock marker path) |
| `NETQMON_POLL_INTERVAL_MS` | `poll_interval_ms` | `1000` |
| `NETQMON_BATCH_INTERVAL_MS`| `batch_interval_ms` | `1000` |
| `NETQMON_TELEMETRY_TIMEOUT_MS` | `telemetry_timeout_ms` | `30000` |
| `NETQMON_MAX_FLOWS` | `max_flows` | `65536` |
| `NETQMON_SAMPLE_ENABLED` | `sample_enabled` | `true` |
| `NETQMON_PUBLIC_ADDRESS_URL` | *(env; OpenWrt UCI `public_address_enabled` / `public_address_url`)* | Comma- or whitespace-separated echo endpoints tried in order, defaulting to `https://api.ipify.org, https://ifconfig.me/ip, https://icanhazip.com, https://checkip.amazonaws.com`. Discovery runs hourly, bypasses system proxies and follows no redirects; plain `http://` is only accepted for loopback or private hosts. The gateway WAN address is geolocated for the map; empty disables discovery (or set `public_address_enabled='0'` in OpenWrt UCI/LuCI) |
| `NETQMON_LOG_LEVEL` | `log_level` | `info` |
| `NETQMON_SOCKET_PATH` | *(Diagnostics socket)* | `/var/run/netqmon-agent.sock` |

### Network quality environment variables

Every option under `[network_quality]` can also be set through `NETQMON_QUALITY_<UPPERCASE_NAME>` (the OpenWrt procd/LuCI mapping is `quality_<name>`). Boolean values accept `true`/`false` or `1`/`0`; JSON arrays are used for lists and `NETQMON_QUALITY_TARGETS` is a JSON array of target objects (the same shape as the TOML/UCI targets, including optional `methods` grouping). `NETQMON_QUALITY_SOURCE_ADDRESS` takes an IP address.

| Environment Variable | Range / default | Notes |
| :--- | :--- | :--- |
| `NETQMON_QUALITY_ENABLED` | bool; default on | `false` skips spawning the quality worker and minimizes/disables passive quality maps; traffic/policy remain. |
| `NETQMON_QUALITY_PASSIVE_ENABLED` | bool; default on | Basic passive observation; effective value is masked by `enabled`. |
| `NETQMON_QUALITY_ACTIVE_ENABLED` | bool; default off | Active probes; only `enabled && confirmed` targets run. Basic tier (no Pro required). |
| `NETQMON_QUALITY_DEEP_ENABLED` | bool; default off | Pro deep detail; requires passive observation and an active Pro license. |
| `NETQMON_QUALITY_RETRANSMISSION_ENABLED` | bool; default off | Pro; requires deep detail, an active Pro license and software/hardware flow offload confirmed disabled. |
| `NETQMON_QUALITY_CONGESTION_ENABLED` | bool; default off | Pro; requires `active_enabled`, an enabled confirmed target and an active Pro license. |
| `NETQMON_QUALITY_REMOTE_CONFIG_ENABLED` | bool; default on | `false` rejects Controller desired settings and reports `local_disabled`. |
| `NETQMON_QUALITY_ALLOW_EXTERNAL_TARGETS` | bool; default on | `false` blocks public probe targets (custom private targets still require local permission). |
| `NETQMON_QUALITY_DNS_TCP_FALLBACK` | bool; default off | Retry truncated DNS probe responses over TCP. |
| `NETQMON_QUALITY_UPLOAD_BPS`, `NETQMON_QUALITY_DOWNLOAD_BPS` | u64; default 0 | Link capacity used for utilization percentages. |
| `NETQMON_QUALITY_MAX_CONCURRENT_PROBES` | 1–4; default 4 | Concurrent active probes. |
| `NETQMON_QUALITY_MAX_TARGETS` | 1–8; default 8 | Maximum targets. |
| `NETQMON_QUALITY_MAX_PROBE_STREAMS` | 1–32; default 16 | Maximum probe streams; target count is also capped by `min(max_targets, max_probe_streams)`. |
| `NETQMON_QUALITY_QUEUE_MAX_BYTES` | 4096–1048576; default 1048576 | Quality report queue; entries older than 30 minutes or over limit are dropped/counted. |
| `NETQMON_QUALITY_TIMEOUT_MS` | 200–10000; default 2000 | Default target timeout; effective per-target timeouts are clamped to this cap. |
| `NETQMON_QUALITY_HANDSHAKE_TIMEOUT_SECONDS` | 3–30; default 10 | Local passive TCP handshake completion deadline in seconds; out-of-range values are rejected at configuration load. Local only, not a Controller desired field. |
| `NETQMON_QUALITY_INTERFACE_INTERVAL_SECONDS` | 5–60; default 5 | Read-only netlink interface/qdisc sampling interval; emits link counter/rate deltas and per-qdisc backlog/qlen gauges plus drop/requeue/overlimit deltas. |
| `NETQMON_QUALITY_SOURCE_ADDRESS` | IP address | Local source IP for active probes. |
| `NETQMON_QUALITY_TARGETS` | JSON array | Local targets; <=8 total; enabled targets must be confirmed and satisfy method/WAN/address policy. |
| `NETQMON_QUALITY_ALLOWED_WANS` | JSON array; <=8 names | Allowed egress device names; when set, target `path` must be non-empty and one of them. |
| `NETQMON_QUALITY_ALLOWED_METHODS` | JSON array | Subset of `icmp`, `tcp`, `dns`, `https`; disallowed methods are forced disabled. |
| `NETQMON_QUALITY_ALLOWLIST` | JSON array of IPs | When set, strict allowlist of resolved probe addresses (including private/loopback addresses). |
| `NETQMON_QUALITY_DENYLIST` | JSON array of IPs | Always denied resolved probe addresses. |
| `NETQMON_QUALITY_LOCKED_FIELDS` | JSON array | Subset of `enabled`, `passive_enabled`, `active_enabled`, `deep_enabled`, `retransmission_enabled`, `congestion_enabled`, `upload_bps`, `download_bps`, `targets` that Controller desired settings cannot override. |

Active probes send real traffic and are explicit opt-in: see [Active probing: consent and privacy](network-quality.md#active-probing-consent-and-privacy). Local limits/locks win over Controller settings; see [Configuration and precedence](network-quality.md#configuration-and-precedence).

Config sync advertises basic probe capabilities (`tcp`, `dns`, `https`, `netlink`; `icmp_v4`/`icmp_v6` only when that ICMP probe socket can be opened; `passive_tcp`/`passive_dns` only while passive quality is available) and reports effective settings and ACK state. If passive quality is unavailable, effective `passive_enabled`, `deep_enabled` and `retransmission_enabled` are masked off with ACK reason `passive_unavailable`; retransmission also stays off when offloading is not confirmed disabled. Any gateway credential change ends the current quality session, generates a new random stream ID and reruns config sync.

---

## 5. OpenWrt UCI Integration

On OpenWrt, the agent integrates natively with the UCI configuration system (`/etc/config/netqmon`):

`allow_insecure_policy_ws` defaults to `1`. Plain `ws://` is accepted only for loopback or RFC 1918/ULA IP addresses, and the policy stream is unencrypted. Prefer WSS on untrusted networks; set the option to `0` to disable plain WebSocket policy connections.

```bash
# View active UCI configuration
uci show netqmon

# Set Controller URL and commit changes
uci set netqmon.main.controller_url="http://192.168.1.100:8090"
uci commit netqmon

# Restart agent service
/etc/init.d/netqmon restart
```

### Traffic policy UCI options

`/etc/config/netqmon` and the LuCI **Advanced → Policy** tab expose the policy options mapped by `/etc/init.d/netqmon` and `rpcd`:

- `policy_ws_url` / `allow_insecure_policy_ws`: Policy WebSocket override and plain `ws://` intranet opt-in.
- `policy_interface_capacity_bps`: JSON object string mapping interface names to explicit link capacities in bit/s (e.g. `'{"br-lan":1000000000,"phy0-ap0":300000000}'`), required for multi-port `br-lan` bridges and Wi-Fi VAPs whose speed cannot be auto-detected. Left unset/empty in the Agent environment when blank.
- `policy_client_total_enabled`: Set to `'1'` with the matching `netqmon-agent-priority` package installed to run the Priority backend. When switching from Legacy to Priority, `/etc/init.d/netqmon` archives stale empty `/etc/netqmon/policy-state.json` files to `policy-state.json.legacy-migrated` while preserving active legacy rules or shaping journals.
- `policy_application_endpoint_cache_enabled`: Opt-in (`'1'`) to cache blocked application destination IP:port endpoints.

In LuCI **Status**, operators can inspect the active policy backend (`Legacy` vs `Priority`), `netqmon-agent-priority` installation and version-match state, and trigger `policies unlock` (**Emergency Unlock**) or `policies resume` (**Resume Policies**). `/etc/init.d/netqmon` does not attach a `firewall` reload trigger and uses `procd` parameter diffing on `reload` so routine firewall reloads do not restart the Agent or flush hot flow maps.

### Network quality UCI options

The procd service and LuCI Advanced page map `main.quality_<name>` options in `/etc/config/netqmon` to `NETQMON_QUALITY_<NAME>` environment variables for the Agent (for example `quality_enabled`, `quality_remote_config_enabled`, `quality_passive_enabled`, `quality_active_enabled`, `quality_deep_enabled`, `quality_retransmission_enabled`, `quality_congestion_enabled`, `quality_allow_external_targets`, `quality_dns_tcp_fallback`, `quality_upload_bps`, `quality_download_bps`, `quality_max_concurrent_probes`, `quality_max_targets`, `quality_max_probe_streams`, `quality_queue_max_bytes`, `quality_timeout_ms`, `quality_handshake_timeout_seconds`, `quality_interface_interval_seconds`, `quality_source_address`, `quality_targets`, `quality_allowed_wans`, `quality_allowed_methods`, `quality_allowlist`, `quality_denylist`, `quality_locked_fields`). Leaving an option unset uses Controller settings or the Agent default; the LuCI form shows "Follow Controller (default)" for Controller-managed switches and "Default (Enabled)" / "Default (Disabled)" for local-only switches. In particular, `quality_handshake_timeout_seconds` accepts 3–30 seconds, defaults to 10 seconds when absent, and only options present in UCI are exported to the Agent environment.

- `quality_remote_config_enabled='0'` prevents Controller desired quality settings from changing local values; the Agent reports `local_disabled`.
- `quality_targets` is a JSON array of targets; a locally enabled target authorizes network requests to it. Active probes still require explicit per-target `confirmed` state and `quality_active_enabled='1'` to run.
- Presets in the Controller UI, including `upstream-gateway.invalid` and `system-dns.invalid`, require explicit confirmation and local address policy (see [Network quality operations](network-quality.md#active-probing-consent-and-privacy)). On OpenWrt, `ip-full`/`tc-full` and kernel permissions determine whether ICMP/TCP/DNS/HTTPS probes and egress binding can run; `netqmon-agent doctor` reports ICMP permissions and effective quality targets.
- Local runtime diagnostics are in `/var/run/netqmon-quality.status` (mode `0600`, refreshed every 15 seconds) with cumulative `queue_drops` and effective target lines; the Collector exposes committed current-stream health as `dropped_windows`/`last_report_ms` (reason `queue_drop`).
