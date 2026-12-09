---
name: nqm-regression-replay
description: Turn an observed flow or recognition regression into a reproducible replay.
---

## Before starting

Sanitized sample, stable input IDs and expected measurement. Read [the relevant project reference](../../../scripts/benchmark/README.md). Run commands from the repository root.

## Procedure

Inspect `tests/fixtures/classification/protocols` for positive and truncated examples. Use `python3 scripts/benchmark/synthetic_dataset.py --help` to choose reproducible inputs; pin seed and time. Run `cargo test --locked -p netqmon-storage --test oracle_equivalence` for accounting or replay against the separate test collector per benchmark instructions for attribution. Repeat on base and candidate.

## Acceptance

Preserve input hash, expected/observed keys and totals, commands and the original failing revision.

## Failure handling and limits

Reduce the failing input while preserving the failure. Do not commit private packets or substitute random labels.
