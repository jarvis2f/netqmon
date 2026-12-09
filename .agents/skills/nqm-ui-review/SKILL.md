---
name: nqm-ui-review
description: Review browser interactions and API changes.
---

## Before starting

Node 22, locked pnpm installation, Chromium and isolated UI/collector ports. Read [the relevant project reference](../../../apps/controller-ui/AGENTS.md). Run commands from the repository root.

## Procedure

Run `pnpm lint`, `pnpm typecheck`, `pnpm --filter @netqmon/controller-ui check:i18n`, and `pnpm e2e`. Exercise the changed route at desktop/mobile widths, anonymous/authenticated and loading/error/empty states as applicable. Check the collector response used by the view.

## Acceptance

Record route, viewport, action, assertion and actual result. Keep a trace or screenshot for unexpected behavior.

## Failure handling and limits

Use unique Playwright ports and inspect the failure trace. Do not update snapshots or expected translations simply to obtain a pass.
