## Controller replay performance — `cb41442e46e8`

- Run: 2026-12-21T03:45:05.387378+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/50723089856))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000006833`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `ea5034e773cc` (2026-12-21T02:46:01.433905+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/50716260131))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 4030.6 | 2018.1 | -49.9% (worse) |
| Replay elapsed (s) | 49.6 | 99.1 | +99.7%, 2.00× (worse) |
| ACK p95 (ms) | 236.6 | 290.6 | +22.8% (worse) |
| Ingest CPU (% of one core) | 100.18 | 70.81 | -29.3% (better) |
| Ingest CPU (core-seconds) | 49.80 | 70.14 | +40.8% (worse) |
| Idle CPU (% of one core) | 9.00 | 7.08 | -21.3% (better) |
| Ingest query p95, worst endpoint (ms) | 271.8 | 244.9 | -9.9% (better) |
| Ingest query max, worst endpoint (ms) | 310.9 | 2144.7 | +589.8%, 6.90× (worse) |
| Idle query p95, worst endpoint (ms) | 135.3 | 94.0 | -30.5% (better) |
| Memory peak (MiB) | 1620.8 | 1191.7 | -26.5% (better) |
| Ingest memory sampled max current (MiB) | 1177.2 | 1176.2 | -0.1% (better) |
| Ingest memory sampled max anon (MiB) | 943.6 | 973.0 | +3.1% (worse) |
| Idle memory last current (MiB) | 863.6 | 733.5 | -15.1% (better) |
| Storage total (MiB) | 109.9 | 111.0 | +1.0% (worse) |
| Storage DB (MiB) | 71.5 | 70.8 | -1.0% (better) |
| Storage traffic archive (MiB) | 38.4 | 40.1 | +4.6% (worse) |
| Maintenance max pause (ms) | 4015.0 | 2166.0 | -46.1% (better) |
| Slow telemetry batches (count) | 0 | 2 | — |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 57.0 | 81.1 | +42.4% (worse) | 87.2 | 261.3 | +199.5%, 2.99× (worse) |
| `/internal/clients?limit=50` | 58.9 | 102.0 | +73.1%, 1.73× (worse) | 89.2 | 2144.7 | +2305.5%, 24.05× (worse) |
| `/internal/flows?limit=20` | 32.3 | 112.7 | +249.3%, 3.49× (worse) | 48.2 | 403.1 | +736.7%, 8.37× (worse) |
| `/internal/insights` | 271.8 | 244.9 | -9.9% (better) | 310.9 | 592.9 | +90.7%, 1.91× (worse) |
| `/internal/overview?summary=true` | 22.0 | 122.0 | +454.3%, 5.54× (worse) | 42.2 | 397.4 | +842.5%, 9.42× (worse) |
| `/internal/traffic` | 39.4 | 70.5 | +79.1%, 1.79× (worse) | 52.4 | 151.3 | +188.8%, 2.89× (worse) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 10.8 | 28.5 | +163.6%, 2.64× (worse) |
| `/internal/clients?limit=50` | 25.4 | 28.1 | +10.8% (worse) |
| `/internal/flows?limit=20` | 20.3 | 23.8 | +17.4% (worse) |
| `/internal/insights` | 135.3 | 94.0 | -30.5% (better) |
| `/internal/overview?summary=true` | 3.4 | 3.5 | +3.5% (worse) |
| `/internal/traffic` | 5.3 | 5.9 | +12.0% (worse) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 45/17/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

