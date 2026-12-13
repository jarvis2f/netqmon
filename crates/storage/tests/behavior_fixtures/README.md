# Traffic behavior fixture data dictionary

Sanitized synthetic inputs and an independent oracle for offline traffic
behavior replay. Nothing in this directory is captured traffic: remote peers
come only from the three RFC 5737 `/24` documentation prefixes and RFC 3849
`2001:db8::/32`, and every identifier is a small synthetic integer. Do not add
real addresses, device models, vendors, customer names or observed counts.

`behavior_oracle.rs` in the parent directory is the entry point that validates
this set. Later replay tasks import the module with a plain `mod
behavior_fixtures;` and call the exported helpers.

## Layers

| Module | Purpose |
|---|---|
| `mod.rs` | Shared constants, ledger and label types, deterministic generator primitives, canonical JSONL digests. |
| `dictionary.rs` | Synthetic gateway and application identifiers, including the unknown application. |
| `scenarios.rs` | The fixture generators: window, identity, retention and labeled rule cases. |
| `oracle.rs` | Independent ledger, feature, coverage and rule reduction over raw slices. |

The fixture writer only assigns session identifiers; it never filters by scope,
direction or application. The oracle is the only component that reduces slices
into ledger cells, features and verdicts. Production reader and rule code is
never imported, so the oracle stays independent evidence.

## Identifiers

| Name | Value | Meaning |
|---|---|---|
| Primary gateway | `GatewayId(1)` | Synthetic gateway text `fixture-gw-1` in the session identifier. |
| Secondary gateway | `GatewayId(2)` | Proves same device and same client address stay separated. |
| Devices | `DeviceId(7)`, `42`, `43`, `50`, `101` | Arbitrary synthetic devices. |
| Unidentified device | `DeviceId(0)` | `DeviceId::UNIDENTIFIED`; traffic still accrues to totals. |
| Known applications | `ApplicationId(41..=45)` | Synthetic labels such as `synthetic-bulk-upload`. |
| Unknown application | `ApplicationId(0)` | Resolved as `is_unknown = true`. |

## Time and window contract

- All timestamps are UTC epoch milliseconds; every bucket is a whole minute
  (`60_000 ms`). Windows are half open: `[from_ms, to_ms)`.
- The generator anchor is `2023-10-01T00:00:00Z` (`1_696_118_400_000`). Noon is
  the "normal" anchor; the cross-midnight fixtures end on the following UTC
  midnight.
- Reconciliation windows are `5/10/30` minutes. Labeled rule cases use one
  complete ten-minute Internet window. A row is charged to the window that
  contains its `window_minute_ms`; a row outside every window is counted in
  `out_of_window` instead.
- Event minutes are used directly. Byte totals are never interpolated across
  minutes and never scaled by active minutes.

## Ledger cell

One cell is `(window, gateway_id, device_id, minute_ms, scope)` with both byte
columns. `upload_bytes` and `download_bytes` are summed across every
`Direction` variant; `Direction::Unspecified` rows carry their bytes in
`upload_bytes`. Two rows may share a directed session and minute; both are
authoritative additive slices and both are charged.

## Feature summary

Features are reduced per group key: device `(gateway_id, device_id, scope)`
and port `(gateway_id, device_id, canonical client_ip, protocol, client_port,
scope)`. Zero-byte slices are not accounted traffic and are ignored.

| Field | Definition |
|---|---|
| `upload_bytes`, `download_bytes` | Sum of the matching column over accounted slices. |
| `active_upload_minutes`, `active_download_minutes` | Number of whole minutes whose direction total is at least `65_536` bytes (`64 KiB/min`). |
| `distinct_remote_ips` | Distinct canonical remote addresses with accounted bytes. IPv4-mapped IPv6 folds into IPv4. |
| `distinct_remote_ports` | Distinct remote ports over accounted slices. |
| `unique_sessions` | Distinct full directed session identifiers. One bidirectional connection is at most two directed sessions. |
| `bidirectional_peers` | Distinct remote addresses with both upload and download bytes in the group, across directions. |
| `top10_peer_upload_bytes` | Sum of the ten largest per-address upload totals; ties break by `CanonicalIp::cmp` (IPv4 before IPv6, numeric octets). |
| `unknown_bytes` | Sum of `upload_bytes + download_bytes` over slices with `is_unknown = true`. |

## Fixed-point rules (`rule_version = "tb-v1"`)

All comparisons use `u128` products of integer byte counts and integer
percentages. No `f64` participates in a verdict, and a zero denominator never
satisfies a ratio.

| Rule | Group and window | Conditions |
|---|---|---|
| `multi_peer_upload` | port group, `Internet`, `600_000 ms` | `distinct_remote_ips >= 500`; `upload_bytes >= 67_108_864`; `upload * 100 >= total * 70`; `top10 * 100 <= upload * 50`; `active_upload_minutes >= 5` |
| `sustained_upload` | device group, `Internet`, `600_000 ms` | `upload_bytes >= 75_000_000`; `active_upload_minutes >= 8`; `upload * 100 >= total * 80` |
| `sustained_download` | device group, `Internet`, `600_000 ms` | `download_bytes >= 75_000_000`; `active_download_minutes >= 8`; `download * 100 >= total * 80` |

`total` is `upload_bytes + download_bytes`. Rules are evaluated only for a
complete Internet ten-minute group of the matching granularity and identified
device; incomplete evidence or ineligible groups emit an empty rules map.
Threshold fixtures use inclusive `>=`/`<=` limits plus one-unit-below cases.

## Fixture manifest

| Scenario | Shape |
|---|---|
| `window_boundaries` | 5/10/30 minute windows over minutes before, at and past the half-open bounds, plus a session that started before the window. |
| `cross_midnight` | The same windows ending on UTC midnight; the last whole minute is included, midnight itself is not. |
| `identity_edges` | IPv4, IPv6 and IPv4-mapped clients; gateway isolation; port reuse across lifetimes; `client_port = 0`; `DeviceId::UNIDENTIFIED`; a paired Upload/Download connection; Internal, Tunnel, Unknown and Unspecified scopes. |
| `revision_and_retention` | Hot/cold attribution overlap for one session and minute; copy-on-write replacement of an unknown row; retention clipping; dropped contributions and overlapping detail loss. |
| `positive_multi_peer_known_app` | 520 peers, 104 MB upload; port group hits multi-peer, device group also hits sustained upload. |
| `positive_multi_peer_unknown_app` | 540 unattributed peers; unknown bytes equal all accounted bytes. |
| `positive_sustained_upload_backup` | Three peers, 90 MB upload; sustained upload only. |
| `positive_sustained_download_update` | Three peers, 90 MB download; sustained download only. |
| `negative_high_fanout_browsing` | 600 peers with tiny bytes; no rule hits. |
| `negative_bidirectional_call` | Balanced 50/50 traffic; no rule hits. |
| `negative_gaming_quic` | 40 peers, upload share far below the gate; no rule hits. |
| `negative_concentrated_upload` | 600 peers, top ten hold 60% of upload; multi-peer misses, sustained upload still hits. |
| `negative_internal_scope` | The multi-peer shape on the Internal scope; no rule hits. |
| `threshold_multi_peer_*` | Exact gate, then 499 peers, one byte below 64 MiB, top ten one unit above half, four active minutes, and upload share one unit below 70%. |
| `threshold_sustained_upload_*` / `threshold_sustained_download_*` | Exact gate, then one byte below 75 MB, seven active minutes, and direction share one unit below 80%. |

Labeled groups carry the feature totals and all three rule verdicts; the oracle
must reproduce both exactly. Scenarios marked with complete labels also declare
the complete observable group set, so an unexpected extra group fails the check.

## Dataset digests

`dataset_digest` is SHA-256 over `scenario name + "\n"` followed by the
canonical newline-terminated JSONL of the scenario inputs, in dataset order.
Per-scenario digests cover the JSONL lines only. Pinned values live in `mod.rs`
and must be recomputed together with any fixture change; the test prints the
observed values on mismatch.

| Scenario | SHA-256 |
|---|---|
| `window_boundaries` | `c78b4d96592dc48978db773726a823fd89d659e619e5c97aa5fcf4f5f7d1eb0d` |
| `cross_midnight` | `78e85bc5be52cad99e109b0d283a9985d9877b9256b632cff33d0d1bb30e64d1` |
| `identity_edges` | `3f577daf0e9cfb828ca1389c7a3f8044da9dc5f3b2f17cf597b69821aff2bfe6` |
| `revision_and_retention` | `6943022f328a5cfdcc62bc4f741eacd2878a68e387422f3f0b28643a504d3667` |
| `positive_multi_peer_known_app` | `fde32565631a769f491914174517e3f4e9ae91d31710ee279ece65fb5369be41` |
| `positive_multi_peer_unknown_app` | `6f65cefd85c25d7cddfa80f2828c9a0cd9703e118bff174999e29fa36dcca84f` |
| `positive_sustained_upload_backup` | `560ee4ee387387649ef38470b6691d1ba7fe592b2e3b51e9d564d07b8049dbb5` |
| `positive_sustained_download_update` | `7c790ea4fcb004782931023b8662ecb3d722d2a2d6180fc78dd3bef4f1da306b` |
| `negative_high_fanout_browsing` | `5bd4cdd79772c1e5431766fd2085a5cd26662647a6dbcc5bc6bbfcca9453912f` |
| `negative_bidirectional_call` | `213b7496fecce8fa19f7b208f2e1ce65d669519a02cd4f1dce66329bf8715e62` |
| `negative_gaming_quic` | `4732330a1773ae9adb95ec6e26cbd61926675f52c8b868bf75a9ed93f19eee08` |
| `negative_concentrated_upload` | `b6738e5044604084264b103ad21c64f8a9eff183688145628c1d2e3a511a8fb2` |
| `negative_internal_scope` | `bd98b936f1c0370044571919bf6eea535213aed4cffd096a17f181c8e6016f1e` |
| `threshold_multi_peer_exact` | `c02d19508b848c2163616a44f07d779c51a2fa759a9fa4e6f162cf6f145d58d5` |
| `threshold_multi_peer_exact_edges` | `08fcc59a84386e9aee9b28aedaddf180622575d52ad7acdc82e352d25cb8bad1` |
| `threshold_multi_peer_minute_bytes_below` | `b8a2e9691dc85baa4d37ba36fac4044652369a6d63afd47de9ed64456a6e7312` |
| `threshold_multi_peer_peers_below` | `d033179d479a7371ea0ed3324d3067fbcfc16eeb98e08d47748a2bb6d4038ca8` |
| `threshold_multi_peer_bytes_below` | `3848d28d9b84d5312ae690e54fa857a317187397075975cada4858a43bad5239` |
| `threshold_multi_peer_top10_above` | `05eadda9fa39cb383a8bd4e8a89ee230bf2ee614e6ad69c75819a46349808ae0` |
| `threshold_multi_peer_active_minutes_below` | `7123d480df44d016a185473603cc6df291ea3d3634fff08bde0e6dd721bf27cd` |
| `threshold_multi_peer_share_below` | `b6037e1241a1f174bd736ba66e454979c5b2743728acd508086067a5341b177f` |
| `threshold_sustained_upload_exact` | `6ab22ec17a8453877f3e6ccf6d2a65f2986f2925ffc0954904855118c6ef134c` |
| `threshold_sustained_upload_bytes_below` | `45fc23f03b6313092df5cce4dbc16e2afe1477029808fecc5f52d518e3746b6f` |
| `threshold_sustained_upload_minutes_below` | `a29aee8a2e641bbdf38ca689aefe2be6dabf581e43e935613f8fef156eb6098d` |
| `threshold_sustained_upload_minute_bytes_below` | `98c08a6c867a37aeaf43c1034fc3be68257176a881f75d26e662d1a4928dca05` |
| `threshold_sustained_upload_share_below` | `b51893413832299976eeb7f5996dc033d9a2c3eeabcd2fbd22bde7c313276351` |
| `threshold_sustained_download_exact` | `4cade0a3b22f5717a333079ec1ef413ee9adfe766cc89222f0047d43d1a97b1c` |
| `threshold_sustained_download_bytes_below` | `728fa4fde787d52ff69c60bef092f3166bdba6179ab67965bbb73046e49b28ce` |
| `threshold_sustained_download_minutes_below` | `e807c5d32e208e72e4838636ca90685ea3d15af6d6fe55d277acea4b889ead03` |
| `threshold_sustained_download_share_below` | `324a2b26126bf7f0a274588c6decd82c743a352a115851f40723b2d980486e5d` |

Dataset digest:
`5ff85a39bb83a73946f7ac9ff4dde6b76f9de254c59195993b636c152ee208ca`.

## Reuse contract

- `behavior_fixtures::dataset()` returns the ordered scenario list, already
  carrying inputs, expected ledger cells, labels and coverage metadata.
- `oracle::reconcile_ledger`, `oracle::feature_summary`,
  `oracle::rule_verdicts`, `oracle::expected_coverage` and
  `oracle::expected_records` are the reusable checks.
- Keep runtime statistics out of the deterministic JSONL; only `FeatureInput`
  slices and the derived records are stable output.
- `make check-docs` validates repository links and make targets for this file.
