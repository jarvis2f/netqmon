# Selecting and reporting checks

From the repo root use Python 3.11+, Git and the Cargo toolchain. For UI install the locked pnpm dependencies with Node 22 and install Playwright Chromium. Linux agent builds need the clang/libelf/zlib dependencies in CI; classifier integration needs the pinned nDPI build. Keep router and production credentials out of local checks.

| Entry | What it runs |
|---|---|
| make check-docs | First-party Markdown file targets, documented Make targets, skill identity and Claude imports |
| make check-quick | Documentation, package version contract, Rust formatting and facilities regression tests |
| BASE=main make check-changed | Diff from merge base including untracked files, workspace reverse dependencies and non-Cargo consumers, then selected checks |
| make check-full | Local workspace Clippy/tests, release/packaging checks and frontend checks including E2E |
| make check-hardware | Explicitly approved OpenWrt smoke check on the target; see [hardware skill](../.agents/skills/nqm-hardware-validation/SKILL.md) |

Use `python3 scripts/checks/gate.py changed --plan --base main` to inspect selections. Standard output is JSON. Redirect stderr separately for command logs. A plan records SKIPPED, missing prerequisites can yield BLOCKED, a failing command yields FAIL, and only successful execution yields PASS and exit zero. A local PASS applies to its selected commands. The full privileged Linux suite, ClickHouse service and packaging matrix have separate evidence in [CI](../.github/workflows/ci.yml) and the [OpenWrt workflow](../.github/workflows/openwrt.yml).

For durable formats exercise compatibility and oracle suites plus failed-write/reopen cases. For API changes exercise Rust handlers and browser consumers. For eBPF and scheduling use CI verifier, netns lifecycle, foreign owner and rollback tests. For throughput/footprint use the [benchmark protocol](../scripts/benchmark/README.md). The [Performance workflow](../.github/workflows/performance.yml) runs the controller replay benchmark on perf-relevant pull requests, main pushes, a weekly schedule and manual dispatch, publishing a Markdown comparison against the previous `benchmark-results` branch entry in the run Summary and an artifact. Record unknown kernel/device combinations explicitly. Any change outside the selector's known boundaries expands to full local checks; extend the mapping and its regression tests when introducing a new consumer.
