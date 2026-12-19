## Controller replay performance — `88fb6a6a5e7d`

- Run: 2026-12-19T05:12:26.497975+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/50446965651))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000006566`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `1d8483c09db3` (2026-12-18T13:31:40.392300+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/50304749853))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 2312.0 | 2054.3 | -11.1% (worse) |
| Replay elapsed (s) | 86.5 | 97.4 | +12.5% (worse) |
| ACK p95 (ms) | 291.3 | 301.5 | +3.5% (worse) |
| Ingest CPU (% of one core) | 101.55 | 83.28 | -18.0% (better) |
| Ingest CPU (core-seconds) | 88.23 | 81.21 | -8.0% (better) |
| Idle CPU (% of one core) | 7.52 | 7.01 | -6.8% (better) |
| Ingest query p95, worst endpoint (ms) | 276.3 | 250.8 | -9.2% (better) |
| Ingest query max, worst endpoint (ms) | 2559.5 | 2985.5 | +16.6% (worse) |
| Idle query p95, worst endpoint (ms) | 34.1 | 96.9 | +184.2%, 2.84× (worse) |
| Memory peak (MiB) | 1309.3 | 1219.7 | -6.8% (better) |
| Ingest memory sampled max current (MiB) | 1307.3 | 1219.7 | -6.7% (better) |
| Ingest memory sampled max anon (MiB) | 1084.7 | 1012.9 | -6.6% (better) |
| Idle memory last current (MiB) | 722.4 | 739.0 | +2.3% (worse) |
| Storage total (MiB) | 113.7 | 111.6 | -1.8% (better) |
| Storage DB (MiB) | 71.4 | 71.4 | 0.0% (flat) |
| Storage traffic archive (MiB) | 42.3 | 40.2 | -5.0% (better) |
| Maintenance max pause (ms) | 2562.0 | 3149.0 | +22.9% (worse) |
| Slow telemetry batches (count) | 2 | 2 | 0.0% (flat) |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 56.7 | 92.7 | +63.4%, 1.63× (worse) | 118.8 | 182.6 | +53.7%, 1.54× (worse) |
| `/internal/clients?limit=50` | 55.8 | 88.1 | +57.9%, 1.58× (worse) | 69.6 | 120.9 | +73.6%, 1.74× (worse) |
| `/internal/flows?limit=20` | 33.2 | 74.6 | +124.6%, 2.25× (worse) | 2559.5 | 482.1 | -81.2%, 0.19× (better) |
| `/internal/insights` | 276.3 | 250.8 | -9.2% (better) | 319.6 | 309.7 | -3.1% (better) |
| `/internal/overview?summary=true` | 29.7 | 66.5 | +124.0%, 2.24× (worse) | 48.6 | 2985.5 | +6045.6%, 61.46× (worse) |
| `/internal/traffic` | 30.5 | 69.2 | +127.0%, 2.27× (worse) | 82.7 | 96.3 | +16.4% (worse) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 20.9 | 27.1 | +29.9% (worse) |
| `/internal/clients?limit=50` | 34.1 | 32.6 | -4.5% (better) |
| `/internal/flows?limit=20` | 22.3 | 13.9 | -37.7% (better) |
| `/internal/insights` | 2.9 | 96.9 | +3208.5%, 33.09× (worse) |
| `/internal/overview?summary=true` | 4.3 | 4.0 | -5.2% (better) |
| `/internal/traffic` | 6.5 | 6.6 | +2.5% (worse) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 45/19/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

