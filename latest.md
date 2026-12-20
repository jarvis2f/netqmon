## Controller replay performance — `8908c2b3d180`

- Run: 2026-12-20T17:21:28.264531+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/50655843998))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000006756`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `fa1036f5e43c` (2026-12-20T17:10:42.693316+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/50654670860))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 2107.8 | 2095.4 | -0.6% (worse) |
| Replay elapsed (s) | 94.9 | 95.4 | +0.6% (worse) |
| ACK p95 (ms) | 284.0 | 277.5 | -2.3% (better) |
| Ingest CPU (% of one core) | 82.61 | 72.78 | -11.9% (better) |
| Ingest CPU (core-seconds) | 78.68 | 69.46 | -11.7% (better) |
| Idle CPU (% of one core) | 6.44 | 6.48 | +0.6% (worse) |
| Ingest query p95, worst endpoint (ms) | 243.3 | 244.2 | +0.4% (worse) |
| Ingest query max, worst endpoint (ms) | 2697.7 | 1881.2 | -30.3% (better) |
| Idle query p95, worst endpoint (ms) | 32.0 | 83.6 | +160.8%, 2.61× (worse) |
| Memory peak (MiB) | 1253.9 | 1266.8 | +1.0% (worse) |
| Ingest memory sampled max current (MiB) | 1251.9 | 1263.3 | +0.9% (worse) |
| Ingest memory sampled max anon (MiB) | 1027.2 | 1049.9 | +2.2% (worse) |
| Idle memory last current (MiB) | 746.8 | 743.8 | -0.4% (better) |
| Storage total (MiB) | 110.8 | 109.5 | -1.2% (better) |
| Storage DB (MiB) | 70.7 | 69.3 | -1.9% (better) |
| Storage traffic archive (MiB) | 40.2 | 40.2 | +0.1% (worse) |
| Maintenance max pause (ms) | 2742.0 | 1944.0 | -29.1% (better) |
| Slow telemetry batches (count) | 2 | 1 | -50.0%, 0.50× (better) |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 77.9 | 76.0 | -2.4% (better) | 105.1 | 288.3 | +174.3%, 2.74× (worse) |
| `/internal/clients?limit=50` | 80.2 | 108.3 | +35.1% (worse) | 131.0 | 270.0 | +106.1%, 2.06× (worse) |
| `/internal/flows?limit=20` | 63.4 | 83.9 | +32.3% (worse) | 296.4 | 1881.2 | +534.6%, 6.35× (worse) |
| `/internal/insights` | 243.3 | 244.2 | +0.4% (worse) | 309.1 | 418.8 | +35.5% (worse) |
| `/internal/overview?summary=true` | 62.9 | 83.0 | +31.9% (worse) | 2697.7 | 496.7 | -81.6%, 0.18× (better) |
| `/internal/traffic` | 64.8 | 75.7 | +16.9% (worse) | 80.9 | 473.6 | +485.6%, 5.86× (worse) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 25.5 | 26.1 | +2.5% (worse) |
| `/internal/clients?limit=50` | 32.0 | 29.3 | -8.6% (better) |
| `/internal/flows?limit=20` | 11.2 | 14.0 | +25.6% (worse) |
| `/internal/insights` | 10.0 | 83.6 | +738.5%, 8.39× (worse) |
| `/internal/overview?summary=true` | 3.5 | 3.1 | -11.4% (better) |
| `/internal/traffic` | 5.8 | 6.0 | +3.7% (worse) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 45/19/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

