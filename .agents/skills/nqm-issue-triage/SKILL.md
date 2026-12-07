---
name: nqm-issue-triage
description: Triage compatibility, correctness or resource reports.
---

## Before starting

A redacted issue, component, versions and platform details. Read [the relevant project reference](../../../docs/platform-support-matrix.md). Run commands from the repository root.

## Procedure

Check `git log --oneline -- <affected-path>` after substituting the owner path. Match kernel, architecture, package variant and release channel. Run the smallest CI fixture reproducing the symptom; for release selection use `python3 -m unittest discover -s tests/release -v`. Record expected and observed behavior and first known bad revision if established.

## Acceptance

A sanitized reproducer or a specific missing observation is attached to the issue analysis.

## Failure handling and limits

Mark unsupported environments and failed reproduction explicitly. Do not request enrollment tokens or perform remote router probes.
