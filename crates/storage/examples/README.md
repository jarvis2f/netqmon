# Operator analysis tools (not shipped)

These `examples` are read-only forensic tools used to investigate attribution
and storage-consistency reports against an offline copy of a controller's
traffic directory. They are not part of the product surface and take every path
as an argument.

- `nqm_forensic` – 24h rollups per client across dimensions (scope, direction,
  L4, application, protocol, domain, destination), with optional scope/direction
  filters.
- `nqm_sessions` – session-level scan (ports, durations, up/down ratio, fan-out,
  concurrency) for one client.
- `nqm_row` – every session row touching one remote IP.
- `nqm_contrib` – contribution-archive rows for one device/direction plus a
  session-archive lookup for the referenced session IDs.
- `nqm_assoc` – times the client-association scan with production query limits.
- `nqm_fanout` – offline replay of a behavioural P2P-upload fingerprint across
  all clients.
- `nqm_contrib` (see above) and the `session_rollup_parity` ignored benchmark
  measure maintenance cost and cold-archive growth for stale open sessions.
- `../geo/examples/asn_dump.rs` – ASN/ISP distribution of a destination list.

Rules:

- Never commit controller snapshots, PCAPs, MAC/IP addresses, hostnames or any
  other capture derived from a live network.
- Use synthetic fixtures (TEST-NET addresses, documentation domains) in tests.
- Run against a copy; the engines take writer locks.
