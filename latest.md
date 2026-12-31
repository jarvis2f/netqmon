## Controller replay performance — `8ab9d88abf2a`

- Run: 2026-12-31T03:45:39.286675+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/52895889927))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000008159`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `e7a9c4be66ea` (2026-12-28T10:39:21.706998+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/52277391881))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 2459.1 | 2488.1 | +1.2% (better) |
| Replay elapsed (s) | 81.3 | 80.4 | -1.2% (better) |
| ACK p95 (ms) | 246.0 | 284.0 | +15.4% (worse) |
| Ingest CPU (% of one core) | 86.62 | 101.56 | +17.2% (worse) |
| Ingest CPU (core-seconds) | 70.51 | 81.93 | +16.2% (worse) |
| Idle CPU (% of one core) | 6.48 | 7.72 | +19.1% (worse) |
| Ingest query p95, worst endpoint (ms) | 225.8 | 276.9 | +22.6% (worse) |
| Ingest query max, worst endpoint (ms) | 2016.2 | 2522.7 | +25.1% (worse) |
| Idle query p95, worst endpoint (ms) | 68.5 | 81.1 | +18.4% (worse) |
| Memory peak (MiB) | 1381.5 | 1371.3 | -0.7% (better) |
| Ingest memory sampled max current (MiB) | 1381.4 | 1369.3 | -0.9% (better) |
| Ingest memory sampled max anon (MiB) | 1144.7 | 1141.7 | -0.3% (better) |
| Idle memory last current (MiB) | 775.5 | 765.4 | -1.3% (better) |
| Storage total (MiB) | 111.6 | 111.5 | -0.0% (flat) |
| Storage DB (MiB) | 71.4 | 71.4 | +0.0% (flat) |
| Storage traffic archive (MiB) | 40.2 | 40.1 | -0.1% (better) |
| Maintenance max pause (ms) | 2013.0 | 2518.0 | +25.1% (worse) |
| Slow telemetry batches (count) | 1 | 2 | +100.0%, 2.00× (worse) |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 60.9 | 45.5 | -25.3% (better) | 89.1 | 93.3 | +4.8% (worse) |
| `/internal/clients?limit=50` | 68.9 | 55.7 | -19.2% (better) | 160.1 | 87.4 | -45.4% (better) |
| `/internal/flows?limit=20` | 53.9 | 39.8 | -26.1% (better) | 133.8 | 78.9 | -41.0% (better) |
| `/internal/insights` | 225.8 | 276.9 | +22.6% (worse) | 260.8 | 313.4 | +20.2% (worse) |
| `/internal/overview?summary=true` | 52.7 | 28.8 | -45.3% (better) | 2016.2 | 2522.7 | +25.1% (worse) |
| `/internal/traffic` | 52.1 | 52.2 | +0.3% (worse) | 77.6 | 97.5 | +25.5% (worse) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 20.2 | 18.6 | -7.9% (better) |
| `/internal/clients?limit=50` | 27.5 | 34.6 | +25.8% (worse) |
| `/internal/flows?limit=20` | 21.2 | 27.7 | +30.8% (worse) |
| `/internal/insights` | 68.5 | 81.1 | +18.4% (worse) |
| `/internal/overview?summary=true` | 3.7 | 4.6 | +25.1% (worse) |
| `/internal/traffic` | 5.8 | 6.9 | +18.9% (worse) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 45/17/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

