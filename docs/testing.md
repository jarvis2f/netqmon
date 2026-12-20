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

The synthetic SQLite harness asserts the pressure sequence (192/232/248 MiB),
pinned-reader `RESTART` busy behavior, `PASSIVE`/`TRUNCATE` checkpoints, backup
API reopen and totals; `crates/storage/tests/quality.rs` covers independent
read-only readers, held read snapshots, online backup snapshots and
invalid-source/schema/overwrite refusal. These are local synthetic evidence,
not a production hard-limit proof. The golden oracle and agent passive tests
include handshake, timing/loss/DNS/NAT/IPv6/tuple-reuse/policy-blocked/
probe-timeout/exclusion cases on synthetic events. `quality_soak.py` runs a
real temporary Collector with a synthetic Agent (`--smoke` is a short run in
CI; its default profile is 24 hours). An earlier Linux 24-hour run ended with
HTTP 503 from the final clients API before database integrity checks ran and
does not count as passed. A Linux 2 CPU / 1 GiB / zero-swap 24-hour
synthetic-Agent soak passed: 17,281/17,281 batches, 1,149,121 observations,
zero queue drops, an 1,800-second outage backlog of 360 batches / 23,760
observations drained on recovery, restart/config/idempotent-conflict/retention
checks passed, 50 clients returned, `quick_check` was `ok`, and peak DB+WAL+SHM
was 81,748,520 bytes. It did not include real-Agent 24-hour TTL, and the full
day was not rerun after later source changes.
`crates/storage/tests/quality_fanout.rs` covers half-open rollup boundaries,
source-key deduplication/filter consistency across pages and an ignored
24-hour 32-client fanout stress check. In one macOS arm64 release run with
mixed legacy and sparse statistics JSON and an unaligned full-day window, all
three pages matched expected keys and totals; the slowest page was 84.916 ms
before and 6.406 ms with the segmented detail-list query (one run, not p95),
with the 2-second SQLite progress budget unchanged.
`crates/storage/tests/quality_load.rs` is an ignored three-gateway 90-day
synthetic load check with 300/500 ms hot/cold p95 budgets and a report under
`target/quality-load`. These tools do not establish full performance
acceptance.

`quality_agent_e2e.py` runs the built Agent and Collector in an isolated Linux
network/mount namespace with real veth links, synthetic credentials, active
TCP/DNS/ICMP targets and forwarded TCP/DNS traffic, then restarts the Agent and
Collector and replays a captured real quality batch. Passing runs cover both
local traffic storage and opt-in ClickHouse traffic storage against a real
ClickHouse server (including preserving ClickHouse traffic and keeping quality
tables out of ClickHouse); the test exercises the free basic tier. Its
static/self-tests in `test_quality_agent_e2e.py` cover ClickHouse opt-in
validation, SQL refusal, secret redaction and environment isolation.

`quality_upgrade.py` drives real v1.2.1 and current-build Collector binaries
through v1.2.1 → current → v1.2.1 → current on a temporary local store with
loopback sockets and synthetic credentials/identity. Passing evidence covers
v1.2.1 creating and opening no quality files, default active probing staying
off, durable config/batch/high-water/receipt state surviving rollback and
re-upgrade, idempotent replay and a 409 conflict for a changed same-sequence
payload.

`quality_concurrent.py` compares a v1.2.1 baseline Collector with the current
build under identical fixed telemetry ingest and traffic-dashboard query load
while the current build also ingests passive quality observations and polls
`/internal/quality/{overview,series,clients}` across the 30-second maintenance
interval. The default profile is three alternating paired rounds of 45 seconds
per role (`--smoke` is one 35-second paired round); it uses loopback sockets, a
temporary directory and synthetic credentials, and writes
`target/quality-concurrent/report.json` by default. It checks independently
expected upload/download byte and packet totals exactly against client-accepted
telemetry and both traffic API points/breakdown, plus pooled request p95/p99
and per-process peak RSS gates. A release-build Linux 2 CPU / 1 GiB /
zero-swap run of v1.2.1 against the current build (`--duration 180s`, three
alternating rounds, concurrent quality refresh, writes, config sync and
maintenance) passed every current-build round, including exact byte and packet
totals, but the unmodified v1.2.1 baseline returned brief archive-lock HTTP
500s, so the comparison as a whole did not pass. Measured latency, RSS, round
counts and limits are under
[Collector baseline](design/network-quality-v1.2.2.md#resource-budgets-agent-and-collector).

`quality_resources.py` compares a v1.2.1 baseline Agent, a quality-disabled
current build, a default-passive current build, an active-enabled current build
and an opt-in active-only scenario under a fixed bidirectional UDP workload,
recording PPS, single-core CPU%, RSS/PSS, BPF map memlock from fdinfo and
application-level UDP loss; it uses the local backend and includes
`--self-test`. The default 15 minutes × 3 rounds measurement met the paired
Agent RSS+BPF and CPU gates on the documented isolated Linux workload with no
UDP loss, and static ELF growth across five OpenWrt architectures passed with
maximum growth 991,968 bytes; measured medians and scope limits are in the
[design document](design/network-quality-v1.2.2.md#resource-budgets-agent-and-collector).
This is not a physical-device, peak-throughput or full-load measurement.
Standalone development-build `linux_baseline.sh` results and the concurrent
`quality_concurrent.py` comparison are under
[Collector baseline](design/network-quality-v1.2.2.md#resource-budgets-agent-and-collector).
The baseline-only runs did not concurrently refresh quality pages; the
concurrent comparison passed every current-build round but not overall because
the unmodified v1.2.1 baseline saw archive-lock HTTP 500s, and telemetry ACK
latency under concurrent quality load remains outstanding. The active-probe
tests pass in a loopback-only network namespace. The 24-hour synthetic-Agent
soak passed on the Linux 2 CPU / 1 GiB / zero-swap profile described above, but
it did not cover real-Agent 24-hour TTL and was not rerun after later source
changes. Device/router validation covers lifecycle only; router dataplane
behavior, multi-platform capability, slow/blocked store tests, backup/restore
failure paths, full ClickHouse parity/failure modes and full load validation
remain outstanding. Packaged-archive unpack and ELF byte-for-byte comparison
across three architectures and both Agent packages exists as separate
packaging evidence; it has not been rerun for this source tree, and no release
has been published. The UI E2E suite exercises API shapes
and browser states against a mock collector; it is not a live Collector/Agent
integration test. See
[network-quality-v1.2.2.md](design/network-quality-v1.2.2.md#8-verification-plan-and-current-evidence).
