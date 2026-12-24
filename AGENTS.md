# Working on NetQMon

NetQMon measures gateway traffic and applies scoped network policies. The Linux agent owns capture and enforcement. The collector authenticates reports, enriches observations and serves the controller. Keep collection, classification, persistence and presentation boundaries visible in reviews.

At task start, read the optional maintainer instructions identified by the local Git setting `netqmon.agentInstructions` (see [development](docs/development.md)). Keep machine-specific instructions, paths and credentials outside tracked files and public reports.

1. Start at [architecture](docs/architecture.md). Read the nearest AGENTS.md for each changed module and its consumers. Consult the [invariant register](docs/core-guidelines/invariants.md) for changes to counters, lifetimes, ABI, ownership, resource limits, wire or disk formats.
2. Match the task to a [project skill](.agents/skills/README.md). Read only its entry and referenced material relevant to the diff. Check [decision notes](.agents/notes/README.md) before changing an existing contract.
3. Develop in a linked worktree on a short-lived topic branch named `feat/*`, `fix/*` or `chore/*`. Keep main linear through reviewed squash PRs. Agree on the observable result and failure case, implement the smallest coherent change, then follow the [development and review protocol](docs/development.md).
4. Preserve cumulative traffic totals, stable identities and retry semantics. Only remove kernel resources owned by the agent. Preserve supported reader/writer contracts. Document format breaks, migration coverage and downgrade limits. Test the negative path before changing any expected result.
5. Run the [applicable checks](docs/testing.md). Report actual commands, environment, failures and unverified platforms. Treat skipped and blocked checks as outstanding. Keep per-run measurements, failure logs and temporary readiness status in PR descriptions or CI summaries, not in durable `docs/`.
6. Use disposable Linux environments for privileged tests. Obtain explicit approval for real devices, destructive migration, production credentials or deployment, release publication and major architecture decisions. Keep secrets and customer captures out of fixtures and PRs.
