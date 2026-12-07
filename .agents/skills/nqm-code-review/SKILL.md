---
name: nqm-code-review
description: Review a diff for correctness, security and recovery.
---

## Before starting

An implementation diff and its test report. Read [the relevant project reference](../../../docs/core-guidelines/invariants.md). Run commands from the repository root.

## Procedure

Run `git diff --check main...HEAD` and inspect `git diff main...HEAD`. Include unstaged edits with `git diff HEAD` when reviewing ongoing work. Trace untrusted inputs, cleanup after partial failure, previous wire/disk data and resource ownership. Match assertions to the changed behavior.

## Acceptance

List findings with path, trigger, consequence and required test, or record inspected paths and residual risk.

## Failure handling and limits

Reproduce findings on a disposable fixture. Do not approve from a green summary alone.
