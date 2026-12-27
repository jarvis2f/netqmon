# Traffic Policies & QoS Guide

NetQmon's traffic policy engine pairs declarative rules on the Controller with kernel-level enforcement on Linux and OpenWrt gateways. This guide covers the architecture, supported policy types, Legacy vs Priority dataplane backends, prerequisites, troubleshooting, and emergency recovery.

---

## 1. Architecture & Dataplane Backends

### 1.1 Control Plane (Collector)

The Collector persists policies, gateway deployment state, audit events, and policy traffic metrics in an independent SQLite database (`NETQMON_COLLECTOR_POLICY_DB_PATH`, default `/data/netqmon-policies.db`). See [Controller Configuration](controller-configuration.md#210-traffic-policies) for bounds and ports.

Connected agents maintain an authenticated WebSocket stream to `/v1/agent/policies/stream` on port `8090`. Every policy change advances a gateway revision and is tracked across four deployment stages:

1. **Desired** — Saved and validated in the Collector policy database.
2. **Delivered** — Pushed over the gateway's active WebSocket session.
3. **Acknowledged** — Received and parsed by the Agent.
4. **Applied** — Enforced on the gateway's nftables, TC eBPF, and HTB/`fq_codel` queues (or reported as `partial` / `degraded` / `unsupported` with a reason code).

### 1.2 Dataplane Backends (Legacy vs Priority)

The Agent supports two mutually exclusive policy enforcement backends:

| Aspect | Legacy Backend (Default) | Priority Backend (Opt-in) |
| :--- | :--- | :--- |
| **Binary / Package** | Base `netqmon-agent` | Optional `netqmon-agent-priority` (built with `--features qos-client-priority`) |
| **Activation** | Enabled by default | Explicit opt-in: `policy_client_total_enabled = true` / UCI `policy_client_total_enabled='1'` / `NETQMON_POLICY_CLIENT_TOTAL_ENABLED=1` |
| **Client Internet block** | `nftables` (`inet netqmon_policy`) | Supported via Priority runtime |
| **Client Internet limit (`scope: "internet"`)** | `nftables` fwmark + TC HTB + `fq_codel` (optional IFB redirect) | Not supported in the same snapshot |
| **Client total limit (`scope: "agent"`)** | Unsupported | Supported (per-client total upload/download HTB hierarchy across LAN ports and IFB) |
| **Application/category block & allow** | TC eBPF `flow_verdict_map` (plus optional endpoint cache) | TC eBPF `flow_verdict_map` (plus optional endpoint cache) |
| **Application/category limit** | TC eBPF mark + HTB + `fq_codel` subclasses | TC eBPF classid + HTB + `fq_codel` subclasses under client budgets |
| **TC attach mode** | `auto` (TCX or Netlink) | Netlink TC required (`attach_backend != tcx`) |
| **State files** | `/etc/netqmon/policy-state.json` (+ `.shaping-journal.json`) | `/etc/netqmon/policy-state.priority-state.json` (+ `.priority-journal.json`) |

Both backends use **HTB + `fq_codel`** (with optional **IFB** redirection) for shaping; CAKE qdiscs are not used.

---

## 2. Policy Types, Actions & Schedules

Policies are authored in the Controller UI using either the visual form editor or the YAML editor (both validate against `schema_version: 1` via `POST /internal/policies/validate`).

### 2.1 Selectors

- **Clients (`selectors.clients`)**: Canonical 6-octet colon-separated **MAC addresses** (up to `32` MACs per policy). The Controller UI lets you search discovered devices by IP, hostname, or display name and resolves them to their MAC addresses. At least one client MAC selector is required for every client and application policy; global gateway-wide rate limits without client selectors are not supported.
- **Applications (`selectors.applications`)**: Up to `32` known application IDs from Collector metadata.
- **Categories (`selectors.categories`)**: Up to `16` known category IDs.
- **Minimum Confidence (`selectors.min_application_confidence`)**: Float in `0.80`–`1.00` (default `0.85`). Application rules fail open while a flow is `unknown` or below the threshold.

### 2.2 Network Scope & Direction

- `network.direction`: Must be `"both"` (upload and download rate caps inside `action` may be set independently).
- `network.scope`:
  - `"internet"`: Default scope for client Internet blocking/limiting and all application/category policies. Router-local and verified internal LAN/routed-LAN/tunnel destinations are preserved.
  - `"agent"`: Whole-client aggregate rate limits (`action.type: "limit"` with client selectors only, no application/category selectors). Requires the opt-in Priority backend.

### 2.3 Actions & Precedence

- **`block`**: Drops matching traffic. Client blocks apply to Internet traffic via `nftables`; application/category blocks drop identified flows via TC eBPF (`flow_verdict_map`).
- **`allow`**: Explicit application/category allow rule that overrides lower-precedence application blocks (does not bypass client-level blocks or limits).
- **`limit`**: Independent `download_bps` and/or `upload_bps` caps in bits per second (`64000` to `1000000000` bps, i.e., `64 kbps`–`1 Gbps`). At least one direction must be specified.
- **Priority (`priority`)**: Integer `0`–`1000`; **lower numbers take precedence**. Ties break by selector specificity and then policy ID.

### 2.4 Timezone-Aware Schedules

Optional `schedule` blocks bind a valid IANA timezone (for example `Asia/Shanghai` or `UTC`) and one or more weekday/time windows (`mon`–`sun`, `HH:MM` start/end). Schedules are compiled into bounded intervals and evaluated locally on the Agent so transitions continue even if the Controller is temporarily unreachable.

### 2.5 Validation & Verdict Preview

- **Validation**: Edits in the form or YAML editor are checked in real time for schema, selector validity, rate bounds, and overlapping limit conflicts.
- **Verdict Preview**: Evaluates the gateway's **currently saved enabled application policies** against a sample client MAC, application ID, category ID, confidence score, and timestamp so you can inspect winning verdicts and active limits against live gateway capabilities.

---

## 3. Prerequisites & Setup

### 3.1 Topology & Flow Offloading

Policy enforcement requires a verified **Router** or **One-arm Router** topology with:

- IPv4 forwarding and a default WAN route (plus IPv6 forwarding and LAN prefixes when an IPv6 default route is present; otherwise enforcement runs in IPv4-only `degraded` mode).
- **Software and hardware flow offloading disabled** (`flow_offloading='0'` and `flow_offloading_hw='0'` in OpenWrt firewall config, and no active `nftables` `flowtable`). Offloaded flows bypass `nftables` and TC hooks, so the Agent refuses policy enforcement when offload is enabled or unverified.
- For **Router application shaping**, include both LAN and WAN interfaces in `interfaces` (UCI `list interfaces`) so the Agent can observe and mark egress tuples in both directions.
- For **One-arm Router shaping**, disable ICMP redirects and ensure symmetric upstream return routing (set `policy_one_arm_return_path_verified = false` in TOML to explicitly disable one-arm shaping when symmetric return routing is unavailable).

### 3.2 Runtime Dependencies

- **OpenWrt**: Base package `netqmon-agent` depends on `kmod-sched-core`, `kmod-sched-bpf`, `kmod-sched`, `kmod-veth`, `kmod-ifb`, `ip-full`, `tc-full`, `nftables-json`, `libelf`, and `zlib`. The optional Priority package `netqmon-agent-priority` additionally depends on `ethtool` and must match the exact `netqmon-agent` version.
- **Linux / Docker**: Requires `ip` and `tc` (`iproute2`), `nft` (`nftables`), `ethtool`, and kernel support for HTB, `fq_codel`, `cls_fw`, `cls_matchall`, `act_mirred`, `ifb`, `veth`, `clsact`, and TC BPF. The official `deploy/docker/Dockerfile.agent` image bundles these tools along with both `/netqmon-agent` and `/netqmon-agent-priority`. See [Platform Support Matrix](platform-support-matrix.md) for the full dependency matrix.

### 3.3 Interface Capacity (`policy_interface_capacity_bps`)

HTB shaping needs a verified upper link capacity per shaped interface. The Agent automatically reads physical link speeds (including 2.5G/10G NICs) and follows single lower links (such as VLANs) or single-gateway bridge forwarding ports.

Automatic detection cannot determine a single physical speed for **multi-port `br-lan` bridges** (without a unique gateway port) or **Wi-Fi VAPs** (such as `phy0-ap0` or `wlan0`). Configure explicit capacities in bits per second (`64000`–`9007199254740991`):

- **OpenWrt LuCI**: **Services → NetQMon → Advanced → Policy → Interface capacity overrides (JSON)**.
- **OpenWrt UCI**:

```sh
uci set netqmon.main.policy_interface_capacity_bps='{"br-lan":1000000000,"phy0-ap0":300000000}'
uci commit netqmon
/etc/init.d/netqmon reload
```

- **Environment variable** (Linux / Docker):

```sh
export NETQMON_POLICY_INTERFACE_CAPACITY_BPS='{"br-lan":1000000000,"phy0-ap0":300000000}'
```

- **TOML (`agent.toml`)**:

```toml
[policy_interface_capacity_bps]
br-lan = 1000000000
phy0-ap0 = 300000000
```

When both a measured link speed and an explicit override are present, the smaller value is used.

### 3.4 Enabling & Switching to the Priority Backend

1. Install the version-matched `netqmon-agent-priority` package on OpenWrt (or run `--entrypoint /netqmon-agent-priority` in Docker).
2. Configure `policy_interface_capacity_bps` for any bridge ports or Wi-Fi VAPs whose speed cannot be auto-detected (the Priority backend inspects every egress port under `br-lan`).
3. Enable `policy_client_total_enabled` in LuCI (**Advanced → Policy → Client total limit backend**) or UCI:

```sh
uci set netqmon.main.policy_client_total_enabled='1'
uci commit netqmon
/etc/init.d/netqmon restart
```

**Switching from Legacy to Priority**: The Priority runtime refuses to start if Legacy policy state (`/etc/netqmon/policy-state.json`), a Legacy shaping journal (`/etc/netqmon/policy-state.shaping-journal.json`), or Legacy `inet netqmon_policy` nftables rules remain on the router, and falls back to the Legacy backend during safe preflight. On OpenWrt, `/etc/init.d/netqmon` inspects `policy-state.json` when starting Priority:

- If `policy-state.json` is stale and empty (no active shaping, no blocked clients, no enabled policies, no shaping journal, and no `inet netqmon_policy` nftables table), `init.d/netqmon` safely archives it to `/etc/netqmon/policy-state.json.legacy-migrated` so Priority starts cleanly.
- If active Legacy rules, shaping, or a shaping journal still exist, `init.d/netqmon` preserves them and logs an actionable warning rather than destroying active enforcement. Disable or delete Legacy policies first (or run `netqmon-agent policies unlock` and remove `/etc/netqmon/policy-state.json`) before restarting into Priority.

### 3.5 Optional Endpoint Cache & OpenWrt Firewall Reloads

- **Application endpoint cache**: By default, application blocks drop only identified flows so new connections to a shared IP:port are not falsely blocked. Enable `policy_application_endpoint_cache_enabled` (LuCI, UCI, TOML, or `NETQMON_POLICY_APPLICATION_ENDPOINT_CACHE_ENABLED=1`) only if you want to block reconnects before re-identification and accept the risk of affecting unrelated applications on the same IP:port.
- **OpenWrt firewall reloads**: `/etc/init.d/netqmon` does **not** attach a `procd` reload trigger to `firewall` and uses `procd` parameter-diffing on `reload`, avoiding unnecessary Agent restarts that wipe hot eBPF flow maps and interrupt QoS queues during routine `fw4 reload` events. If an external full ruleset flush (`fw4 restart` or `nft flush ruleset`) clears `inet netqmon_policy`, run `netqmon-agent policies resume` or `/etc/init.d/netqmon restart` (or click **Republish** in the Controller UI).

---

## 4. Monitoring & Troubleshooting

### 4.1 Inspection Commands & LuCI Status

On the router CLI:

```sh
netqmon-agent doctor
netqmon-agent policies status
netqmon-agent policies status --json
```

In OpenWrt LuCI (**Services → NetQMon → Status**), inspect:

- **Policy backend**: Active backend (`Legacy` or `Priority`), including explicit fallback notes if `netqmon-agent-priority` is missing or version-mismatched.
- **Priority package**: Installation state and version match against the base `netqmon-agent` binary.
- **Policy enforcement**: Whether local emergency unlock (`/etc/netqmon/policies-disabled`) is active.
- **Run Doctor**: Executes `doctor` using the active selected binary (`netqmon-agent-priority` when enabled and version-matched, otherwise `netqmon-agent`) with your configured UCI interface capacities.

### 4.2 Common Reason Codes

| Reason Code / Symptom | Cause | Resolution |
| :--- | :--- | :--- |
| `unsupported_offload` / `offload_unknown` | Software/hardware flow offloading or an nftables `flowtable` is enabled or unverified. | Disable software and hardware flow offloading in OpenWrt Firewall settings and restart the firewall. |
| `unsupported_interface_speed` / `priority_capacity_unknown` | Multi-port bridge (`br-lan`) or Wi-Fi VAP (`phy0-ap0`) has no measurable physical link speed. | Set `policy_interface_capacity_bps` in UCI, LuCI, TOML, or `NETQMON_POLICY_INTERFACE_CAPACITY_BPS`. |
| `priority_conflict` | Legacy `policy-state.json`, shaping journal, or `inet netqmon_policy` table still exists when starting Priority. | Disable/remove Legacy policies (or run `netqmon-agent policies unlock` and clear `/etc/netqmon/policy-state.json`) and restart `netqmon`. |
| `ifb_ownership_conflict` / `priority_tc_conflict` | Foreign root qdisc or TC filters already exist on a managed interface (for example SQM/CAKE). | Remove conflicting TC filters/qdiscs on the managed interface or ensure IFB redirect prerequisites (`kmod-ifb`, `tc-full`) are installed. |
| `nft_unavailable` | `nft` binary is missing or failed to execute. | Install `nftables-json` (OpenWrt) or `nftables` (Linux/Docker). |
| Partial application shaping | Missing observed WAN/LAN direction, alias gap, or locally redirected proxy flow. | Ensure both LAN and WAN are listed in `interfaces`, temporarily set `log_level = "debug"`, and inspect `application shape coverage incomplete` logs. |

---

## 5. Emergency Recovery (`unlock` & `resume`)

If a policy misconfiguration disrupts connectivity on the gateway, you can disable and clear NetQmon enforcement locally without reaching the Controller.

### 5.1 CLI Recovery

```sh
# Immediately create /etc/netqmon/policies-disabled and tear down owned nftables rules and qdiscs
netqmon-agent policies unlock

# Verify emergency_disabled is true
netqmon-agent policies status --json

# After fixing policies in the Controller, remove the marker and restore enforcement
netqmon-agent policies resume
```

### 5.2 LuCI Recovery

Open **Services → NetQMon → Status**:

- Click **Emergency Unlock** (confirm the prompt) to run `policies unlock` via `rpcd`.
- Click **Resume Policies** to run `policies resume` via `rpcd`.

### 5.3 Recovery Behavior Notes

- `unlock` writes `/etc/netqmon/policies-disabled` and removes only verified NetQmon-owned nftables rules and TC qdiscs; foreign firewall rules and qdiscs are preserved.
- While `/etc/netqmon/policies-disabled` exists, the running Agent clears TC eBPF application verdicts, bypasses Priority HTB client assignments, and refuses to apply incoming remote snapshots.
- `resume` removes `/etc/netqmon/policies-disabled` and reapplies the last valid Legacy `policy-state.json` snapshot (snapshots with application rules are restored by the running Agent on its next reconciliation tick). On a Priority-only gateway with no Legacy `policy-state.json`, remove `/etc/netqmon/policies-disabled` (or run `netqmon-agent policies resume` once a snapshot exists) and click **Republish** in the Controller UI (or restart the Agent) to reapply Priority rules cleanly.

See [Agent CLI Reference](agent-cli-reference.md) for all policy CLI options and environment variables.
