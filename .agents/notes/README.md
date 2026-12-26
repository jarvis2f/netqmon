# Engineering decisions

Search implemented notes by subsystem before changing a cross-component contract. Start in proposed/ with the template below when alternatives affect durability, compatibility, ownership or operations. Review evidence in the PR. Move to implemented/ with the landing source or commit, rejected/ with the recorded reason, or archived/ with a link to the superseding decision. Keep the filename stable when moving it. Add a replacement link in references. A bug reproduction belongs in tests or its issue.

## Template

- Background and observable problem
- Constraints and affected components
- Options considered and evidence for each
- Decision and implementation reference
- Reasons for declining alternatives (write “historical rationale unknown” when undocumented)
- Compatibility, recovery and invariants
- Verification commands, environment and outstanding evidence
- Source paths, commits, issues or PRs

## Current records

| Area | Records |
|---|---|
| Gateway | [TC attach](implemented/attach.md), [MIPS32](implemented/mips.md), [QoS ownership](implemented/qos.md) |
| Traffic and attribution | [Local storage](implemented/storage.md), [aggregation](implemented/aggregation.md), [classification](implemented/classification.md) |
| Controller | [Runtime and process boundaries](implemented/runtime.md), [recognition reporting](implemented/reporting.md) |
| Proposed | [Network quality](proposed/network-quality.md) |
