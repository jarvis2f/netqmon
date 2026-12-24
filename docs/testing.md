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

## Network quality checks

Network quality changes select the collector, protocol/storage, agent/OpenWrt and UI scopes through `scripts/checks/gate.py`; storage quality paths also add the `quality.sqlite3` backup/checkpoint evidence requirement. `make check-changed` expands to affected packages, and `make check-full` runs the synthetic SQLite pressure benchmark. Focused commands:

```sh
# Documentation and metadata
make check-docs
python3 scripts/checks/contracts.py docs
cargo metadata --locked --no-deps --format-version 1

# Deterministic synthetic golden fixtures and independent oracle
python3 -m unittest tests/checks/test_quality_golden.py
python3 tests/checks/quality_oracle.py --verify

# Protocol wire/settings boundaries
cargo test --locked -p netqmon-protocol --test quality

# Quality storage reader, backup and replay/retention integration tests
cargo test --locked -p netqmon-storage --test quality

# Synthetic SQLite pressure/backup harness and ELF baseline script tests
cargo run --locked --manifest-path scripts/benchmark/quality_sqlite/Cargo.toml
python3 -m unittest tests/checks/test_quality_elf.py

# Integration-tool self-tests and local synthetic soak (default 24h; CI runs --smoke)
python3 -m unittest discover -s tests/integration -p 'test_quality_*.py'
python3 tests/integration/quality_soak.py --smoke

# Collector upgrade/rollback/re-upgrade lifecycle (v1.2.1 and current binaries)
python3 tests/integration/quality_upgrade.py --self-test
sudo unshare --net --mount --mount-proc sh -ec '
  exec python3 tests/integration/quality_upgrade.py \
    --old-collector /path/to/v1.2.1/netqmon-collector \
    --candidate-collector target/debug/netqmon-collector
'

# Concurrent telemetry/traffic-dashboard comparison against a v1.2.1 baseline
# Collector with concurrent quality ingest/polling on the current build (loopback
# and synthetic fixtures only; default 3 alternating paired rounds of 45s per
# role; --smoke is 1 round of 35s and still crosses the 30s maintenance
# interval; --self-test is binary-free). Binary paths can also be set with
# NETQMON_OLD_COLLECTOR_BIN and NETQMON_CANDIDATE_COLLECTOR_BIN; the report
# defaults to target/quality-concurrent/report.json.
python3 tests/integration/quality_concurrent.py --self-test
sudo unshare --net --mount --mount-proc sh -ec '
  exec python3 tests/integration/quality_concurrent.py \
    --old-collector /path/to/v1.2.1/netqmon-collector \
    --candidate-collector target/debug/netqmon-collector
'

# Focused detail-list fanout/pagination tests and ignored 24h 32-client stress
cargo test --locked -p netqmon-storage --test quality_fanout
mkdir -p target/quality-fanout-tmp && TMPDIR=$PWD/target/quality-fanout-tmp \
  cargo test --locked --release -p netqmon-storage --test quality_fanout -- --ignored --nocapture

# Isolated Linux real Agent + Collector (root in a disposable netns/mount namespace)
sudo unshare --net --mount --mount-proc sh -ec '
  exec python3 tests/integration/quality_agent_e2e.py \
    --agent target/debug/netqmon-agent \
    --collector target/debug/netqmon-collector
'
# Opt-in ClickHouse traffic mode: set NETQMON_TEST_CLICKHOUSE_URL to a
# disposable http:// loopback IPv4 endpoint and NETQMON_TEST_CLICKHOUSE_DATABASE
# to an existing admin database; add --storage-backend clickhouse. It creates a
# fresh one-time database, never runs destructive ClickHouse statements, and
# keeps quality in its independent quality.sqlite3.

# Pair baseline/current Linux Agent resource comparison (local backend;
# default 15 minutes x 3 rounds per scenario; --smoke is 20 s x 1 round).
# Add --scenarios candidate_active_only for active-only.
python3 tests/integration/quality_resources.py --self-test
sudo unshare --net --mount --mount-proc sh -ec '
  exec python3 tests/integration/quality_resources.py \
    --baseline-agent /path/to/v1.2.1/netqmon-agent \
    --candidate-agent target/debug/netqmon-agent \
    --collector target/debug/netqmon-collector --smoke
'

# Ignored three-gateway 90-day QualityStore load check (local synthetic data)
cargo test --locked -p netqmon-storage --test quality_load -- --ignored --nocapture

# Browser E2E (includes tests/e2e/network-quality.spec.ts against the mock collector)
pnpm e2e
```

### Scope and limits

- **Synthetic storage & oracle suites**: `scripts/benchmark/quality_sqlite` and `crates/storage/tests/quality.rs` verify the 192/232/248 MiB pressure sequence, `PASSIVE`/`RESTART`/`TRUNCATE` checkpoints, concurrent read-only snapshots and online backup refusal/reopen paths. `crates/storage/tests/quality_fanout.rs` covers rollup boundaries and pagination consistency; `quality_load.rs` is an ignored 3-gateway 90-day synthetic load check (`target/quality-load`).
- **Soak, upgrade & concurrency harnesses**: `quality_soak.py` runs a temporary Collector with a synthetic Agent (`--smoke` in CI; default 24 h). `quality_upgrade.py` exercises `v1.2.1 → current → v1.2.1 → current` rollback and replay idempotency. `quality_concurrent.py` compares a `v1.2.1` baseline Collector against the current build under paired telemetry/dashboard load plus concurrent quality ingest and polling (`target/quality-concurrent/report.json`).
- **Isolated Linux Agent E2E & resource comparison**: `quality_agent_e2e.py` runs real Agent + Collector binaries inside an isolated Linux network/mount namespace over veth links (supporting both local and opt-in ClickHouse traffic storage). `quality_resources.py` compares `v1.2.1` and current Agent builds across disabled/passive/active modes for CPU, RSS/PSS, BPF memlock and UDP loss.
- **Browser E2E**: `pnpm e2e` verifies API shapes and UI states against a mock collector, not a live Agent/Collector pair.

All harnesses above use synthetic workloads or isolated Linux namespaces; physical router dataplane behavior, target-kernel compatibility and full production load require separate lab evidence. See [network-quality-v1.2.2.md](design/network-quality-v1.2.2.md#7-verification).
