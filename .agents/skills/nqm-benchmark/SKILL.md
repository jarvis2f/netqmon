---
name: nqm-benchmark
description: Measure regression in memory, throughput or attribution.
---

## Before starting

Reserved Debian host, matching binaries, workload and budgets. Read [the relevant project reference](../../../scripts/benchmark/README.md). Run commands from the repository root.

## Procedure

Run `python3 scripts/benchmark/test_collect_metrics.py`. Follow the documented linux_baseline.sh command with a private output directory per run. Run base and candidate three times sequentially each with identical input hash, mode, CPU and memory limits. Compare medians, RSS, write bytes and accuracy.

## Acceptance

Report raw run locations, revisions, host load, median and variability.

## Failure handling and limits

Retain invalid runs with the reason and repeat under matching limits. Do not mix macOS measurements with the Linux baseline.
