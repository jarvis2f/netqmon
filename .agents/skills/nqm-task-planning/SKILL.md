---
name: nqm-task-planning
description: Scope a change before editing shared contracts.
---

## Before starting

A base ref and a reproducible goal. Read [the relevant project reference](../../../docs/architecture.md). Run commands from the repository root.

## Procedure

Run `git diff --stat main...HEAD` and `cargo metadata --locked --no-deps --format-version 1`. Map the producer, consumer, data owner and failure path. Identify the nearest instructions and numbered rules. Write an acceptance case for each changed boundary.

## Acceptance

A reviewer can reproduce the problem and tell which observable result would close it.

## Failure handling and limits

If behavior and docs conflict, cite the source and add a testable question. Avoid guessing the historical rationale.
