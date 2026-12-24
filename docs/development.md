# From issue to reviewed change

Record the observed problem, reproducer, expected outcome and affected installations. Trace the data owner and consumers using [architecture](architecture.md), local instructions and relevant decision notes. Write measurable acceptance criteria including at least one failing case for a regression. Use a proposal note when the approach changes a lasting contract.

## Start a task

The primary checkout is for coordination. Use a separate linked worktree for all development, including documentation and release preparation. Topic branches must be named `feat/*`, `fix/*` or `chore/*` (lowercase `[a-z0-9._-]`, checked by `make check-branch` and the Git hooks). For an independent task, refresh the remote base and create one topic branch:

```sh
git fetch origin main
git worktree add --no-track -b fix/flow-window ../netqmon-flow-window origin/main
cd ../netqmon-flow-window
make check-worktree
```

With the project hooks installed, `git config --local netqmon.requireWorktree true` also runs the worktree check before commits in that clone. Substitute the task name and agreed base. Keep main as the single integration line. Submit a focused PR and use squash merge after review and passing checks. A merge requires maintainer authorization. Avoid direct pushes to main, history rewrites on main and long-lived integration branches. After merge, verify the PR and clean working tree before removing the task worktree and branches. Preserve unmerged work.

## Maintainer-local context

Read the file named by `git config --local --get netqmon.agentInstructions` when set. This clone-local setting is shared by its linked worktrees. Keep the file outside the checkout. Use it for applicable release requirements and environment selection. If configured but unreadable, report the missing context before dependent work. Keep private inputs, paths, hostnames and raw diagnostics out of commits, issues, PRs and prompts to agents without access. Public CI and ordinary contributors can run repository checks without a local overlay.

## Parallel agents

A coordinator records the base, acceptance cases, write ownership and integration order. Give read-only investigation or review workers the relevant diff and a specific question. Give each implementation worker its own branch and linked worktree based on the agreed revision. Keep shared schemas, migrations, lockfiles and public contracts under one owner. Have workers report their commit, files, commands, actual outcomes and blockers. Integrate reviewed worker commits into the task worktree, rerun checks on the combined diff and submit one PR.

Assign one owner per overlapping migration, fixture or generated artifact. Keep Cargo target, Vite dist, node_modules, collector data, journals, sockets, temporary fixture paths and credentials private to that checkout. Use distinct PLAYWRIGHT_PORT and NETQMON_E2E_COLLECTOR_PORT. Reserve a Linux VM or namespace for tests with fixed interface names or listener ports. Serialize benchmark runs using the runner's host lock.

Implement and test through the affected entry points. Run the changed gate against the PR base. Ask a separate reviewer to trace failure handling, compatibility and test selection from the diff. Record findings and retest after corrections. If independent review is unavailable, label self-review and keep independent review outstanding. Update the authoritative docs and decision note when behavior changes.

Open a focused PR with the repository template and actual evidence. Include the head/base, environment, commands and excluded matrix legs. Inspect CI on the submitted head, fix failures and rerun affected checks. Revert code/config through review; check on-disk and package downgrade compatibility before suggesting a binary rollback.
