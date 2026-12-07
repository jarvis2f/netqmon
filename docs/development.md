# From issue to reviewed change

Record the observed problem, reproducer, expected outcome and affected installations. Trace the data owner and consumers using [architecture](architecture.md), local instructions and relevant decision notes. Write measurable acceptance criteria including at least one failing case for a regression. Use a proposal note when the approach changes a lasting contract.

Create a sibling worktree from the agreed base, e.g. `git worktree add -b fix/flow-window ../netqmon-flow-window main`. Assign one owner per overlapping migration, fixture or generated artifact. Keep Cargo target, Vite dist, node_modules, collector data, journals, sockets, temporary fixture paths and credentials private to that checkout. Use distinct PLAYWRIGHT_PORT and NETQMON_E2E_COLLECTOR_PORT. Reserve a Linux VM or namespace for tests with fixed interface names or listener ports. Serialize benchmark runs using the runner's host lock.

Implement and test through the affected entry points. Run the changed gate against the PR base. Ask a separate reviewer to trace failure handling, compatibility and test selection from the diff. Record findings and retest after corrections. If independent review is unavailable, label self-review and keep independent review outstanding. Update the authoritative docs and decision note when behavior changes.

Open a focused PR with the repository template and actual evidence. Include the head/base, environment, commands and excluded matrix legs. Inspect CI on the submitted head, fix failures and rerun affected checks. Revert code/config through review; check on-disk and package downgrade compatibility before suggesting a binary rollback.
