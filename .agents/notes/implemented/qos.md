# Implemented: opt-in QoS dataplane

- Context: client-total policy needs per-client upload/download classes and IFB handling without damaging router qdisc trees.
- Decision: ship QoS as a separate optional executable/package; use generation/expiry/classid validation, map-driven assignments, IFB mirred markers, and additive qdisc/filter operations.
- Rejected: enabling QoS in the default agent or rebuilding root qdiscs; either changes baseline behavior or destroys operator topology.
- Impact/invariants: stale/invalid assignments are inert; existing qdisc trees/options survive; mismatch between base and priority packages disables the optional backend.
- Verification: `bpf/include/netqmon_qos_priority.h`, `crates/agent/src/policy/`, `tests/integration/ifb_egress_compat.sh`, `packaging/openwrt/netqmon/Makefile`, `packaging/openwrt/files/etc/init.d/netqmon`, commit `f5a7531`.
