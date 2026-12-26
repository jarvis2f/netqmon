---
name: nqm-doc-sync
description: Synchronize documentation with source or build entry points.
---

## Before starting

A changed claim and its authoritative source. Read [the relevant project reference](../../../docs/architecture.md). Run commands from the repository root.

## Procedure

Compare the claim to `cargo metadata --locked --no-deps --format-version 1`, the applicable manifest, or actual CLI help. For a Make example run `make -n <target>` with the documented target. Follow local Markdown links with `make check-docs`. Check corresponding translations and scoped agent instructions.

## Acceptance

Every changed command resolves and each behavioral claim cites an owner, test or historical revision.

## Failure handling and limits

Label unknown platform behavior unverified. Do not edit generated Next instructions or duplicate architecture in a second guide. Do not commit per-run benchmark numbers, stage validation ledgers or temporary readiness status into `docs/`; record those in PR descriptions or CI artifacts instead.
