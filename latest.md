## Controller replay performance — `0046ab0753a3`

- Run: 2026-12-23T13:17:44.862278+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/51341251967))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000007105`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `358e8c0f60b9` (2026-12-23T07:15:40.009130+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/51273681921))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 2914.9 | 2054.2 | -29.5% (worse) |
| Replay elapsed (s) | 68.6 | 97.4 | +41.9% (worse) |
| ACK p95 (ms) | 261.9 | 296.2 | +13.1% (worse) |
| Ingest CPU (% of one core) | 79.28 | 84.13 | +6.1% (worse) |
| Ingest CPU (core-seconds) | 54.49 | 82.00 | +50.5%, 1.50× (worse) |
| Idle CPU (% of one core) | 4.62 | 7.14 | +54.5%, 1.55× (worse) |
| Ingest query p95, worst endpoint (ms) | 277.7 | 250.3 | -9.9% (better) |
| Ingest query max, worst endpoint (ms) | 3435.7 | 2796.6 | -18.6% (better) |
| Idle query p95, worst endpoint (ms) | 25.1 | 85.5 | +241.3%, 3.41× (worse) |
| Memory peak (MiB) | 1529.8 | 1243.7 | -18.7% (better) |
| Ingest memory sampled max current (MiB) | 1529.8 | 1241.4 | -18.9% (better) |
| Ingest memory sampled max anon (MiB) | 1278.8 | 1041.5 | -18.6% (better) |
| Idle memory last current (MiB) | 822.1 | 743.6 | -9.6% (better) |
| Storage total (MiB) | 110.1 | 110.8 | +0.6% (worse) |
| Storage DB (MiB) | 70.7 | 70.7 | -0.1% (better) |
| Storage traffic archive (MiB) | 39.4 | 40.2 | +1.9% (worse) |
| Maintenance max pause (ms) | 3493.0 | 2799.0 | -19.9% (better) |
| Slow telemetry batches (count) | 2 | 2 | 0.0% (flat) |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 112.7 | 81.0 | -28.1% (better) | 181.1 | 112.8 | -37.7% (better) |
| `/internal/clients?limit=50` | 85.9 | 88.5 | +3.0% (worse) | 290.5 | 280.4 | -3.5% (better) |
| `/internal/flows?limit=20` | 118.2 | 65.0 | -45.0% (better) | 230.4 | 149.9 | -35.0% (better) |
| `/internal/insights` | 277.7 | 250.3 | -9.9% (better) | 315.2 | 314.3 | -0.3% (better) |
| `/internal/overview?summary=true` | 52.0 | 67.1 | +28.9% (worse) | 3435.7 | 196.9 | -94.3%, 0.06× (better) |
| `/internal/traffic` | 59.9 | 71.7 | +19.7% (worse) | 186.3 | 2796.6 | +1401.0%, 15.01× (worse) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 10.1 | 26.9 | +167.1%, 2.67× (worse) |
| `/internal/clients?limit=50` | 25.1 | 32.2 | +28.4% (worse) |
| `/internal/flows?limit=20` | 10.3 | 14.8 | +43.5% (worse) |
| `/internal/insights` | 8.7 | 85.5 | +887.5%, 9.88× (worse) |
| `/internal/overview?summary=true` | 2.9 | 3.8 | +30.9% (worse) |
| `/internal/traffic` | 4.1 | 6.0 | +45.7% (worse) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 45/17/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

