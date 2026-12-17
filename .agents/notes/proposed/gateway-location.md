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
- Both sides normalize through `normalize_public_address`: private, reserved,
  documentation, CGNAT, benchmarking, Teredo, NAT64 and overlong values are
  rejected, IPv6 is canonicalized and IPv4-mapped/6to4 addresses reduce to the
  embedded IPv4 address.
- The collector records the address in `gateway_public_addresses` only when it
  differs from the latest row. `seq` is a per-gateway change counter that orders
  rows independently of the wall clock, so a clock step cannot hide the newest
  value. SQLite keeps the latest 256 changes for a year; ClickHouse expires
  rows after a year.
- The overview status API resolves `public_address` plus GeoIP
  `latitude`/`longitude` from that table and returns
  `public_address_updated_at`. An observation older than 24 hours is treated as
  unknown so a changed WAN behind blocked discovery cannot keep drawing arcs
  from a stale location.
- `latitude`/`longitude` are range-checked before they leave the collector.
- The client topology shows the address in the public-network node.

## Privacy

Echo services learn the gateway WAN address by design. Discovery is hourly,
bypasses system proxies, rejects redirects, and only accepts plain HTTP for
loopback or private hosts. `NETQMON_PUBLIC_ADDRESS_URL` overrides the endpoint
list and an empty value disables discovery.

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
