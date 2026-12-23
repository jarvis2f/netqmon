## Controller replay performance — `5ba6a8c4c4cc`

- Run: 2026-12-23T13:36:41.387448+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/51345214435))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000007130`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `7d4716863b65` (2026-12-23T13:24:24.608764+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/51342672462))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 4164.5 | 2605.1 | -37.4% (worse) |
| Replay elapsed (s) | 48.0 | 76.8 | +59.9%, 1.60× (worse) |
| ACK p95 (ms) | 241.0 | 240.0 | -0.4% (better) |
| Ingest CPU (% of one core) | 101.24 | 88.76 | -12.3% (better) |
| Ingest CPU (core-seconds) | 48.92 | 68.18 | +39.4% (worse) |
| Idle CPU (% of one core) | 8.19 | 5.63 | -31.3% (better) |
| Ingest query p95, worst endpoint (ms) | 279.3 | 217.2 | -22.2% (better) |
| Ingest query max, worst endpoint (ms) | 302.6 | 2658.2 | +778.4%, 8.78× (worse) |
| Idle query p95, worst endpoint (ms) | 62.4 | 42.6 | -31.8% (better) |
| Memory peak (MiB) | 1622.5 | 1451.1 | -10.6% (better) |
| Ingest memory sampled max current (MiB) | 1202.7 | 1449.1 | +20.5% (worse) |
| Ingest memory sampled max anon (MiB) | 983.2 | 1201.9 | +22.2% (worse) |
| Idle memory last current (MiB) | 856.5 | 763.1 | -10.9% (better) |
| Storage total (MiB) | 109.9 | 111.6 | +1.6% (worse) |
| Storage DB (MiB) | 71.5 | 71.5 | -0.1% (better) |
| Storage traffic archive (MiB) | 38.4 | 40.1 | +4.6% (worse) |
| Maintenance max pause (ms) | 3853.0 | 2754.0 | -28.5% (better) |
| Slow telemetry batches (count) | 0 | 2 | — |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 52.1 | 58.9 | +13.2% (worse) | 88.7 | 139.0 | +56.7%, 1.57× (worse) |
| `/internal/clients?limit=50` | 59.8 | 66.7 | +11.5% (worse) | 81.5 | 110.6 | +35.8% (worse) |
| `/internal/flows?limit=20` | 33.0 | 53.4 | +62.1%, 1.62× (worse) | 62.8 | 123.6 | +96.8%, 1.97× (worse) |
| `/internal/insights` | 279.3 | 217.2 | -22.2% (better) | 302.6 | 268.5 | -11.3% (better) |
| `/internal/overview?summary=true` | 23.5 | 45.4 | +93.0%, 1.93× (worse) | 50.9 | 2658.2 | +5122.5%, 52.22× (worse) |
| `/internal/traffic` | 47.1 | 45.4 | -3.6% (better) | 67.6 | 280.3 | +314.4%, 4.14× (worse) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 25.1 | 18.0 | -28.4% (better) |
| `/internal/clients?limit=50` | 25.2 | 25.6 | +1.8% (worse) |
| `/internal/flows?limit=20` | 12.7 | 17.6 | +39.1% (worse) |
| `/internal/insights` | 62.4 | 42.6 | -31.8% (better) |
| `/internal/overview?summary=true` | 3.3 | 3.7 | +10.5% (worse) |
| `/internal/traffic` | 4.8 | 5.2 | +6.8% (worse) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 45/17/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

