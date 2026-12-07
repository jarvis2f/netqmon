# BPF subsystem guidance

- Keep ingress/egress programs verifier-safe on kernels without vmlinux BTF; ordinary memory arguments are preferred over global `__sk_buff` subprogram arguments.
- Preserve the MIPS32 `NETQMON_BPF_NO_SUBPROGRAMS` path: older MIPS JITs cannot compile BPF-to-BPF calls. Tail-call stages and the per-CPU context map are the compatibility mechanism.
- Any change to packet stages, map layouts, classids, or return actions must update the corresponding integration checks (`tests/integration/bpf_context.py`, flow/QoS tests) and retain the fail-closed behavior of missing continuations.
- Do not assume TCX is present; attachment selection and cleanup are owned by `crates/agent/src/linux/tc.rs`.
