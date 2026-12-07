---
name: nqm-bpf-development
description: Change packet parsing, TC attachment or shared map layouts.
---

## Before starting

Disposable Linux kernel, clang/LLVM, bpftool, libelf and a built agent. Read [the relevant project reference](../../../bpf/AGENTS.md). Run commands from the repository root.

## Procedure

Run `cargo build --locked -p netqmon-agent`, then `sudo python3 tests/integration/bpf_context.py` on the disposable VM. For attach changes run `sudo bash tests/integration/tc_hook.sh target/debug/netqmon-agent`. Inspect kernel and Rust representations together, including MIPS and missing-stage handling.

## Acceptance

Accounted packets and verdicts match across tested variants; record compiler, arch and kernel.

## Failure handling and limits

Keep verifier log and failing variant. Do not weaken the negative control or attach to a production interface.
