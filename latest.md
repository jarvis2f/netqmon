## Controller replay performance — `7253aca1c502`

- Run: 2026-12-21T13:28:45.856287+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/50810937356))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000006894`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `cb41442e46e8` (2026-12-21T09:56:01.624616+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/50774505579))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 2065.2 | 2037.0 | -1.4% (worse) |
| Replay elapsed (s) | 96.8 | 98.2 | +1.4% (worse) |
| ACK p95 (ms) | 288.4 | 289.3 | +0.3% (worse) |
| Ingest CPU (% of one core) | 83.00 | 73.60 | -11.3% (better) |
| Ingest CPU (core-seconds) | 80.56 | 72.46 | -10.1% (better) |
| Idle CPU (% of one core) | 7.91 | 6.69 | -15.4% (better) |
| Ingest query p95, worst endpoint (ms) | 250.2 | 242.3 | -3.2% (better) |
| Ingest query max, worst endpoint (ms) | 2864.3 | 1962.8 | -31.5% (better) |
| Idle query p95, worst endpoint (ms) | 41.2 | 29.4 | -28.5% (better) |
| Memory peak (MiB) | 1257.9 | 1202.4 | -4.4% (better) |
| Ingest memory sampled max current (MiB) | 1255.9 | 1200.5 | -4.4% (better) |
| Ingest memory sampled max anon (MiB) | 1040.3 | 1002.8 | -3.6% (better) |
| Idle memory last current (MiB) | 758.3 | 724.4 | -4.5% (better) |
| Storage total (MiB) | 111.5 | 110.2 | -1.2% (better) |
| Storage DB (MiB) | 71.4 | 70.0 | -1.9% (better) |
| Storage traffic archive (MiB) | 40.1 | 40.1 | +0.0% (flat) |
| Maintenance max pause (ms) | 2838.0 | 1965.0 | -30.8% (better) |
| Slow telemetry batches (count) | 2 | 2 | 0.0% (flat) |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 82.4 | 75.1 | -8.9% (better) | 131.3 | 196.7 | +49.8% (worse) |
| `/internal/clients?limit=50` | 84.7 | 119.3 | +41.0% (worse) | 393.4 | 431.6 | +9.7% (worse) |
| `/internal/flows?limit=20` | 65.1 | 84.6 | +29.9% (worse) | 2864.3 | 479.4 | -83.3%, 0.17× (better) |
| `/internal/insights` | 250.2 | 242.3 | -3.2% (better) | 378.6 | 382.9 | +1.1% (worse) |
| `/internal/overview?summary=true` | 65.7 | 144.7 | +120.2%, 2.20× (worse) | 324.1 | 410.6 | +26.7% (worse) |
| `/internal/traffic` | 67.8 | 70.2 | +3.6% (worse) | 169.3 | 1962.8 | +1059.4%, 11.59× (worse) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 26.6 | 29.4 | +10.4% (worse) |
| `/internal/clients?limit=50` | 41.2 | 29.4 | -28.5% (better) |
| `/internal/flows?limit=20` | 31.9 | 17.8 | -44.2% (better) |
| `/internal/insights` | 27.6 | 19.6 | -29.0% (better) |
| `/internal/overview?summary=true` | 4.1 | 3.8 | -6.1% (better) |
| `/internal/traffic` | 6.6 | 6.0 | -9.1% (better) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 45/17/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

