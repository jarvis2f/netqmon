## Controller replay performance — `fa1d8b9c2229`

- Run: 2026-12-19T14:41:07.933238+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/50499729330))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000006583`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `88fb6a6a5e7d` (2026-12-19T05:20:56.149650+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/50446982483))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 2244.3 | 2493.3 | +11.1% (better) |
| Replay elapsed (s) | 89.1 | 80.2 | -10.0% (better) |
| ACK p95 (ms) | 257.9 | 276.9 | +7.4% (worse) |
| Ingest CPU (% of one core) | 77.14 | 101.67 | +31.8% (worse) |
| Ingest CPU (core-seconds) | 68.98 | 81.55 | +18.2% (worse) |
| Idle CPU (% of one core) | 6.34 | 7.39 | +16.6% (worse) |
| Ingest query p95, worst endpoint (ms) | 234.8 | 278.1 | +18.4% (worse) |
| Ingest query max, worst endpoint (ms) | 2012.6 | 3282.8 | +63.1%, 1.63× (worse) |
| Idle query p95, worst endpoint (ms) | 83.8 | 180.9 | +115.8%, 2.16× (worse) |
| Memory peak (MiB) | 1280.0 | 1368.5 | +6.9% (worse) |
| Ingest memory sampled max current (MiB) | 1278.0 | 1366.5 | +6.9% (worse) |
| Ingest memory sampled max anon (MiB) | 1068.8 | 1150.4 | +7.6% (worse) |
| Idle memory last current (MiB) | 729.4 | 747.4 | +2.5% (worse) |
| Storage total (MiB) | 111.6 | 111.7 | +0.0% (flat) |
| Storage DB (MiB) | 71.5 | 71.5 | +0.1% (worse) |
| Storage traffic archive (MiB) | 40.2 | 40.1 | -0.1% (better) |
| Maintenance max pause (ms) | 2039.0 | 3268.0 | +60.3%, 1.60× (worse) |
| Slow telemetry batches (count) | 2 | 2 | 0.0% (flat) |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 74.1 | 36.9 | -50.2%, 0.50× (better) | 244.1 | 63.9 | -73.8%, 0.26× (better) |
| `/internal/clients?limit=50` | 114.0 | 45.9 | -59.8%, 0.40× (better) | 2012.6 | 65.6 | -96.7%, 0.03× (better) |
| `/internal/flows?limit=20` | 73.9 | 22.8 | -69.1%, 0.31× (better) | 224.7 | 3282.8 | +1360.8%, 14.61× (worse) |
| `/internal/insights` | 234.8 | 278.1 | +18.4% (worse) | 443.4 | 299.7 | -32.4% (better) |
| `/internal/overview?summary=true` | 75.0 | 30.7 | -59.1%, 0.41× (better) | 210.2 | 59.9 | -71.5%, 0.28× (better) |
| `/internal/traffic` | 62.3 | 17.1 | -72.6%, 0.27× (better) | 199.7 | 32.3 | -83.8%, 0.16× (better) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 23.8 | 18.0 | -24.4% (better) |
| `/internal/clients?limit=50` | 27.9 | 32.8 | +17.6% (worse) |
| `/internal/flows?limit=20` | 13.5 | 23.1 | +71.2%, 1.71× (worse) |
| `/internal/insights` | 83.8 | 180.9 | +115.8%, 2.16× (worse) |
| `/internal/overview?summary=true` | 3.7 | 4.2 | +12.4% (worse) |
| `/internal/traffic` | 6.0 | 6.8 | +13.9% (worse) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 45/17/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

