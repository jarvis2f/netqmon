## Controller replay performance — `cb41442e46e8`

- Run: 2026-12-21T09:56:01.624616+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/50774505579))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000006882`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `cb41442e46e8` (2026-12-21T03:45:05.387378+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/50723089856))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 2018.1 | 2065.2 | +2.3% (better) |
| Replay elapsed (s) | 99.1 | 96.8 | -2.3% (better) |
| ACK p95 (ms) | 290.6 | 288.4 | -0.8% (better) |
| Ingest CPU (% of one core) | 70.81 | 83.00 | +17.2% (worse) |
| Ingest CPU (core-seconds) | 70.14 | 80.56 | +14.9% (worse) |
| Idle CPU (% of one core) | 7.08 | 7.91 | +11.7% (worse) |
| Ingest query p95, worst endpoint (ms) | 244.9 | 250.2 | +2.1% (worse) |
| Ingest query max, worst endpoint (ms) | 2144.7 | 2864.3 | +33.5% (worse) |
| Idle query p95, worst endpoint (ms) | 94.0 | 41.2 | -56.2%, 0.44× (better) |
| Memory peak (MiB) | 1191.7 | 1257.9 | +5.6% (worse) |
| Ingest memory sampled max current (MiB) | 1176.2 | 1255.9 | +6.8% (worse) |
| Ingest memory sampled max anon (MiB) | 973.0 | 1040.3 | +6.9% (worse) |
| Idle memory last current (MiB) | 733.5 | 758.3 | +3.4% (worse) |
| Storage total (MiB) | 111.0 | 111.5 | +0.5% (worse) |
| Storage DB (MiB) | 70.8 | 71.4 | +0.8% (worse) |
| Storage traffic archive (MiB) | 40.1 | 40.1 | -0.0% (flat) |
| Maintenance max pause (ms) | 2166.0 | 2838.0 | +31.0% (worse) |
| Slow telemetry batches (count) | 2 | 2 | 0.0% (flat) |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 81.1 | 82.4 | +1.5% (worse) | 261.3 | 131.3 | -49.8% (better) |
| `/internal/clients?limit=50` | 102.0 | 84.7 | -17.0% (better) | 2144.7 | 393.4 | -81.7%, 0.18× (better) |
| `/internal/flows?limit=20` | 112.7 | 65.1 | -42.2% (better) | 403.1 | 2864.3 | +610.5%, 7.11× (worse) |
| `/internal/insights` | 244.9 | 250.2 | +2.1% (worse) | 592.9 | 378.6 | -36.1% (better) |
| `/internal/overview?summary=true` | 122.0 | 65.7 | -46.1% (better) | 397.4 | 324.1 | -18.5% (better) |
| `/internal/traffic` | 70.5 | 67.8 | -3.9% (better) | 151.3 | 169.3 | +11.9% (worse) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 28.5 | 26.6 | -6.6% (better) |
| `/internal/clients?limit=50` | 28.1 | 41.2 | +46.3% (worse) |
| `/internal/flows?limit=20` | 23.8 | 31.9 | +34.0% (worse) |
| `/internal/insights` | 94.0 | 27.6 | -70.7%, 0.29× (better) |
| `/internal/overview?summary=true` | 3.5 | 4.1 | +15.2% (worse) |
| `/internal/traffic` | 5.9 | 6.6 | +11.4% (worse) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 45/17/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

