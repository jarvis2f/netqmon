# Facilities acceptance report

Test base d85d088, facilities revision 441d66f, 2026-12-07. Used a detached sibling worktree for the three mutations. Each mutation was restored individually. No business-code change from the exercises is in the branch. The [JSON transcript](exercises.json) records selections, commands, exit codes and results. Plan records deliberately exit nonzero.

| Exercise and context loaded | Selection and injected failure | Restored result |
|---|---|---|
| Documentation. Root instructions → doc-sync → system map | Change the architecture link from subsystems/data.md to subsystems/absent.md. Run changed with HEAD as base. No Cargo package selected; the docs command fails. | Restore the link. The docs profile passes. |
| Protocol. Protocol instructions → NQM-009 and NQM-010 → pre-push | Relax the zstd decoded limit comparison by one byte in codec.rs. The plan selects protocol, agent, storage, collector, UI and OpenWrt. Run the selected protocol package test. Both the oversized telemetry and sample-wire regressions fail, 14 pass, exit 101. | Restore the comparison. All 16 protocol tests pass on Darwin arm64, rustc 1.98.0. Other matrix legs were not executed for the synthetic mutation. |
| OpenWrt. Packaging instructions → release and hardware skills → platform matrix | Change only the base package PKG_VERSION to 0.0.0. The changed profile selects release manifest tests and both service/packaging checks. Version-contract mismatch makes the overall result FAIL despite passing packaging tests. | Replace the mutation with a comment-only package diff to keep the same selection. The complete selected profile passes, including all 24 release tests. Remove the comment. |

## Hardware and kernel evidence

The hardware profile returned BLOCKED on macOS, with no device access. Three additional subprocess tests use a fake executable, release file output and interface. They cover doctor exit 7, early clean exit of the run process and survival followed by graceful shutdown. This exercises failure propagation without claiming kernel enforcement or real firmware compatibility.

On the dedicated Debian VM, run the existing test from repository root in a private mount namespace:

```sh
unshare -m --propagation private python3 tests/integration/bpf_context.py
```

**FAIL** on kernel 6.1.0-49-amd64, bpftool 7.1.0 / libbpf 1.1, with Debian clang 14.0.6. Repeating with clang-19 on the same kernel also failed. The default netqmon_egress object exceeded the verifier limit (1,000,001 processed instructions, limit 1,000,000). The suite stopped at loadall before the later variants. The BPF C source, headers and integration test match the main base. The exercise did not change their assertions. Investigate verifier state growth against the CI kernel/compiler before making a compatibility claim. This finding does not establish behavior on MIPS hardware.

## Local and Debian gate results

On Darwin arm64 the branch-wide changed profile selected the full local scope. It reported BLOCKED for workspace Clippy and workspace Rust tests requiring a Linux agent build. All twelve other selected commands passed, including the 24 release tests, both OpenWrt packaging scripts, lint, TypeScript, translations, production UI build and 65 Chromium E2E cases (2.2 minutes). Locked pnpm install used Node 22.23.3 and pnpm 9.10.0. After adding the hardware regression tests, all nine facilities tests passed on both Darwin and the isolated Debian test checkout. Debian also passed the docs and version contracts.

## Review and remaining evidence

An independent agent reviewed the selector, contracts, hardware script, tests and templates. It ran the six initial selector tests and docs gate, and noted the merge base must be available in shallow checkouts. The gate reports missing-base errors as BLOCKED. Subsequent hardening checks duplicate version assignments, validates documented Make targets and exercises hardware subprocess outcomes.

Full Linux CI, service-backed ClickHouse, cross builds, live upgrades and device cleanup each need their own environment evidence. Keep an install/upgrade fixture per supported storage generation as coverage expands, and use the existing locked benchmark runner for future performance comparisons. CI status follows the PR head; the local exercise transcript is pinned to its tested revision.
