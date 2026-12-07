---
name: nqm-pre-push
description: Choose validation before pushing a topic branch.
---

## Before starting

Known PR base available in Git and complete working tree. Read [the relevant project reference](../../../docs/testing.md). Run commands from the repository root.

## Procedure

Run `python3 scripts/checks/gate.py changed --plan --base main` (substitute the actual base). Inspect transitive packages and runtime consumers. Run `BASE=main make check-changed` with that same base. Add the indicated matrix or targeted regression checks to the PR.

## Acceptance

Capture the JSON, command logs, base and head. Separate local results from pending CI/hardware results.

## Failure handling and limits

Resolve command failures and rerun. Do not interpret plan-only output or a blocked environment as a pass.
