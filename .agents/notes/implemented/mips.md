# Implemented: MIPS32 BPF compatibility

- Context: some MIPS32 JITs reject BPF-to-BPF calls; OpenWrt kernels may lack usable vmlinux BTF; 32-bit libbpf bindings expose tail padding.
- Decision: compile a no-subprogram tail-call pipeline with per-CPU context, preserve fail-closed continuation behavior, and size map options to the final ABI field.
- Alternatives: dropping sample stages would change feature coverage. The recorded implementation keeps the stages. Historical evaluation of interpreter performance is unknown.
- Impact/invariants: MIPS32r2 soft-float remains Experimental; static/QEMU checks do not prove target-router JIT throughput.
- Verification: commit `5b27165` (issues #1/#4/#6), commit `5e2fbb1`, `tests/integration/bpf_context.py`, `docs/platform-support-matrix.md`.
