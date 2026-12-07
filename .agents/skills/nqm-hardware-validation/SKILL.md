---
name: nqm-hardware-validation
description: Verify a change on an authorized OpenWrt lab device.
---

## Before starting

Explicit target authorization, idle isolated interface, rollback access and enrolled lab config. Read [the relevant project reference](../../../docs/platform-support-matrix.md). Run commands from the repository root.

## Procedure

Run `bash tests/integration/openwrt_luci_packaging.sh` on the development machine first. Record device, kernel, package version and TC state. On the approved device set NQM_INTERFACE and NQM_HARDWARE_APPROVED=1, then run `sh scripts/test/validate-hardware.sh` with the installed executable as optional argument. Use make check-hardware only where Python 3.11+ and the checkout are present. Compare TC state and service health after exit.

## Acceptance

Doctor succeeds, smoke process survives the observation interval, shuts down and previous resources remain intact.

## Failure handling and limits

Report missing hardware as BLOCKED. Stop on changed foreign filters, keep diagnostics and obtain approval before remediation. Never default to a production router.
