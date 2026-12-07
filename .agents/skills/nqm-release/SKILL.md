---
name: nqm-release
description: Check release and upgrade compatibility before publication.
---

## Before starting

Candidate version and previous supported release artifacts. Read [the relevant project reference](../../../docs/platform-support-matrix.md). For maintainer version or compatibility decisions, load the applicable instructions through the [local context entry](../../../docs/development.md). If the required policy is unavailable, record the release decision as BLOCKED. Run commands from the repository root.

## Procedure

Run `python3 scripts/checks/contracts.py versions`, `python3 -m unittest discover -s tests/release -v` and `bash tests/integration/openwrt_priority_service.sh`. Inspect release workflow target tiers, tag ordering, paired package versions, and mixed-version behavior. Record schema and rollback constraints.

## Acceptance

Produce a version and artifact matrix with actual checks, pending SDK/device verification and upgrade/downgrade limits.

## Failure handling and limits

Block the affected target on mismatch. Publication, tagging and device installation require separate authorization.
