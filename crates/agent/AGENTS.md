# Agent dataplane guidance

- TC attachment supports `auto`, `tcx`, and `netlink`; both ingress and egress must be attached or startup/reconciliation must fail/clean up rather than leave a partial dataplane.
- Interface recreation requires policy and observation hooks to be reconciled; preserve the dedicated handles/priorities and non-replacement behavior.
- QoS client priority is an opt-in feature/package. Treat maps, generation/expiry, classid validation, IFB redirect markers, and block decisions as safety boundaries.
- Run focused integration tests for attachment, interface recreation, IFB/qdisc compatibility, and BPF context after non-trivial dataplane changes. Hardware throughput and MIPS JIT behavior still require target-router validation.
