---
name: nqm-storage-change
description: Change durable formats, projections, checkpoints or retention.
---

## Before starting

Disposable data directory and the previous reader/writer contract. Read [the relevant project reference](../../../crates/storage/AGENTS.md). Run commands from the repository root.

## Procedure

Run `cargo test --locked -p netqmon-storage --test compatibility --test oracle_equivalence`. Exercise reopen, truncated tail and replayed batch in the affected backend. Compare totals and session identities before and after recovery. Run `cargo test --locked -p netqmon-storage` and the collector consumer checks.

## Acceptance

Record old-data fixture provenance, equivalent query results and any downgrade limits.

## Failure handling and limits

Preserve the failing data copy. Do not repair the only fixture or change oracle values to match the implementation.
