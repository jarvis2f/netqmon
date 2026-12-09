# Implemented: TC attachment lifecycle

- Context: kernels differ in TCX support; interfaces can disappear/reappear.
- Decision: support TCX plus netlink fallback, attach both directions, use stable netlink handle/priority, rollback partial attach, and reconcile after interface changes.
- Rejected: replacing existing filters or treating one attached direction as success; this risks dataplane collisions and partial telemetry/policy.
- Impact/invariants: no partial hooks, deterministic cleanup, existing filters preserved.
- Ownership limit: `tc.rs` rolls back an attach attempt and drops its own links/hooks; the higher-level Linux loop owns periodic interface reconciliation and shutdown ordering.
- Verification: `crates/agent/src/linux/tc.rs`, `crates/agent/src/linux.rs`, `tests/integration/test_multi_interface_extended.sh`, commits [`a09273f`](https://github.com/jarvis2f/netqmon/commit/a09273fae1b510edbb94766565a6b6a1ec75f6ce) and [`5b27165`](https://github.com/jarvis2f/netqmon/commit/5b27165a57665ae99f679725187ebfdf20cf1327).
