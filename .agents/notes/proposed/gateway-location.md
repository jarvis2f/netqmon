# Gateway public address and map placement

## Background

The destinations map drew every flow arc from a hard-coded Hangzhou coordinate
because the controller had no gateway location source. The gateway block in the
client topology also showed only "Public network".

## Constraints

- Gateways are frequently behind NAT, so interface addresses are private.
- The collector may run on the LAN or on a remote host; its observation of the
  agent's TCP peer is not reliable across LAN deployment or reverse proxies.
- The agent already has outbound HTTPS for favicon probes; an echo lookup is
  acceptable and can be disabled.
- The controller UI must never invent a location when none is known.
- SQLite is the control-plane authority; ClickHouse is the alternative backend.

## Options considered

1. Collector geolocates the observed ingest peer address. Requires connection
   info plumbing, breaks behind a proxy, and returns LAN addresses in the
   common same-LAN deployment.
2. Agent asks an external echo service for its WAN address. Works behind NAT,
   costs one small periodic request, and fails safely when egress is blocked.
3. Operator-configured coordinates. Deterministic but not automatic.

Option 2 was chosen. Multiple endpoints fail over in order and
`NETQMON_PUBLIC_ADDRESS_URL` overrides or disables them.

## Decision

- The agent reports `AgentHealth.public_address` (proto field 29, empty when
  discovery is off or pending).
- The collector records the address in `gateway_public_addresses` only when it
  differs from the latest row, so `updated_at` marks each change.
- The overview status API resolves `public_address` plus GeoIP
  `latitude`/`longitude` from that table. The UI hides the origin and labels the
  location unavailable when the table has no row.
- The client topology shows the address in the public-network node.

## Compatibility

Both stores add an additive table (SQLite control-plane migration 2, ClickHouse
migration 9). Older controllers ignore the extra table; older agents send no
address, and the controller records nothing. The raw address is not exposed in
realtime snapshots, only through authenticated overview responses.

## Verification

- `cargo test -p netqmon-agent public_ip`
- `cargo test -p netqmon-storage gateway_public_address_history_records_only_changes`
- `cargo test -p netqmon-collector gateway_public_address_is_recorded_once_and_exposed_in_status`
- `cargo test -p netqmon-protocol`
- Playwright `destinations-map` and `clients-topology` specs
