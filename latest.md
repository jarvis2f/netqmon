## Controller replay performance — `26ab8bd46bfd`

- Run: 2026-12-21T13:48:20.705818+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/50814326605))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000006909`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `7253aca1c502` (2026-12-21T13:28:45.856287+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/50810937356))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 2037.0 | 4167.4 | +104.6%, 2.05× (better) |
| Replay elapsed (s) | 98.2 | 48.0 | -51.1%, 0.49× (better) |
| ACK p95 (ms) | 289.3 | 227.2 | -21.5% (better) |
| Ingest CPU (% of one core) | 73.60 | 101.18 | +37.5% (worse) |
| Ingest CPU (core-seconds) | 72.46 | 48.68 | -32.8% (better) |
| Idle CPU (% of one core) | 6.69 | 9.11 | +36.2% (worse) |
| Ingest query p95, worst endpoint (ms) | 242.3 | 269.8 | +11.4% (worse) |
| Ingest query max, worst endpoint (ms) | 1962.8 | 303.6 | -84.5%, 0.15× (better) |
| Idle query p95, worst endpoint (ms) | 29.4 | 136.1 | +362.1%, 4.62× (worse) |
| Memory peak (MiB) | 1202.4 | 1646.4 | +36.9% (worse) |
| Ingest memory sampled max current (MiB) | 1200.5 | 1187.8 | -1.1% (better) |
| Ingest memory sampled max anon (MiB) | 1002.8 | 953.0 | -5.0% (better) |
| Idle memory last current (MiB) | 724.4 | 848.7 | +17.2% (worse) |
| Storage total (MiB) | 110.2 | 109.8 | -0.4% (better) |
| Storage DB (MiB) | 70.0 | 71.4 | +1.9% (worse) |
| Storage traffic archive (MiB) | 40.1 | 38.4 | -4.4% (better) |
| Maintenance max pause (ms) | 1965.0 | 4145.0 | +110.9%, 2.11× (worse) |
| Slow telemetry batches (count) | 2 | 0 | -100.0%, 0.00× (better) |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 75.1 | 62.8 | -16.4% (better) | 196.7 | 121.3 | -38.3% (better) |
| `/internal/clients?limit=50` | 119.3 | 54.1 | -54.7%, 0.45× (better) | 431.6 | 95.6 | -77.9%, 0.22× (better) |
| `/internal/flows?limit=20` | 84.6 | 32.5 | -61.6%, 0.38× (better) | 479.4 | 57.8 | -87.9%, 0.12× (better) |
| `/internal/insights` | 242.3 | 269.8 | +11.4% (worse) | 382.9 | 303.6 | -20.7% (better) |
| `/internal/overview?summary=true` | 144.7 | 20.1 | -86.1%, 0.14× (better) | 410.6 | 40.4 | -90.2%, 0.10× (better) |
| `/internal/traffic` | 70.2 | 46.2 | -34.2% (better) | 1962.8 | 88.2 | -95.5%, 0.04× (better) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 29.4 | 26.5 | -9.6% (better) |
| `/internal/clients?limit=50` | 29.4 | 24.8 | -15.7% (better) |
| `/internal/flows?limit=20` | 17.8 | 19.9 | +11.8% (worse) |
| `/internal/insights` | 19.6 | 136.1 | +595.1%, 6.95× (worse) |
| `/internal/overview?summary=true` | 3.8 | 3.5 | -9.9% (better) |
| `/internal/traffic` | 6.0 | 5.0 | -15.4% (better) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 43/9/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

