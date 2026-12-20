## Controller replay performance — `fa1036f5e43c`

- Run: 2026-12-20T17:10:42.693316+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/50654670860))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000006744`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `0eb22b4a256e` (2026-12-20T14:34:44.506336+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/50637976039))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 1958.2 | 2107.8 | +7.6% (better) |
| Replay elapsed (s) | 102.1 | 94.9 | -7.1% (better) |
| ACK p95 (ms) | 316.6 | 284.0 | -10.3% (better) |
| Ingest CPU (% of one core) | 76.40 | 82.61 | +8.1% (worse) |
| Ingest CPU (core-seconds) | 78.00 | 78.68 | +0.9% (worse) |
| Idle CPU (% of one core) | 8.03 | 6.44 | -19.8% (better) |
| Ingest query p95, worst endpoint (ms) | 266.2 | 243.3 | -8.6% (better) |
| Ingest query max, worst endpoint (ms) | 2162.8 | 2697.7 | +24.7% (worse) |
| Idle query p95, worst endpoint (ms) | 80.0 | 32.0 | -60.0%, 0.40× (better) |
| Memory peak (MiB) | 1255.4 | 1253.9 | -0.1% (better) |
| Ingest memory sampled max current (MiB) | 1255.2 | 1251.9 | -0.3% (better) |
| Ingest memory sampled max anon (MiB) | 1041.9 | 1027.2 | -1.4% (better) |
| Idle memory last current (MiB) | 736.7 | 746.8 | +1.4% (worse) |
| Storage total (MiB) | 111.6 | 110.8 | -0.7% (better) |
| Storage DB (MiB) | 71.4 | 70.7 | -1.1% (better) |
| Storage traffic archive (MiB) | 40.1 | 40.2 | +0.0% (flat) |
| Maintenance max pause (ms) | 2115.0 | 2742.0 | +29.6% (worse) |
| Slow telemetry batches (count) | 2 | 2 | 0.0% (flat) |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 89.9 | 77.9 | -13.4% (better) | 582.1 | 105.1 | -81.9%, 0.18× (better) |
| `/internal/clients?limit=50` | 137.2 | 80.2 | -41.5% (better) | 572.3 | 131.0 | -77.1%, 0.23× (better) |
| `/internal/flows?limit=20` | 101.9 | 63.4 | -37.8% (better) | 2162.8 | 296.4 | -86.3%, 0.14× (better) |
| `/internal/insights` | 266.2 | 243.3 | -8.6% (better) | 406.6 | 309.1 | -24.0% (better) |
| `/internal/overview?summary=true` | 131.2 | 62.9 | -52.1%, 0.48× (better) | 360.1 | 2697.7 | +649.2%, 7.49× (worse) |
| `/internal/traffic` | 72.2 | 64.8 | -10.3% (better) | 362.3 | 80.9 | -77.7%, 0.22× (better) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 31.2 | 25.5 | -18.2% (better) |
| `/internal/clients?limit=50` | 33.4 | 32.0 | -4.1% (better) |
| `/internal/flows?limit=20` | 21.7 | 11.2 | -48.5% (better) |
| `/internal/insights` | 80.0 | 10.0 | -87.5%, 0.12× (better) |
| `/internal/overview?summary=true` | 4.4 | 3.5 | -20.5% (better) |
| `/internal/traffic` | 6.9 | 5.8 | -16.8% (better) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 45/19/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

