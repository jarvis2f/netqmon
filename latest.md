## Controller replay performance — `358e8c0f60b9`

- Run: 2026-12-23T07:15:40.009130+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/51273681921))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000007072`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `2f6104db8059` (2026-12-22T04:44:10.310294+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/50974285927))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 2548.1 | 2914.9 | +14.4% (better) |
| Replay elapsed (s) | 78.5 | 68.6 | -12.6% (better) |
| ACK p95 (ms) | 292.8 | 261.9 | -10.6% (better) |
| Ingest CPU (% of one core) | 101.57 | 79.28 | -21.9% (better) |
| Ingest CPU (core-seconds) | 79.68 | 54.49 | -31.6% (better) |
| Idle CPU (% of one core) | 7.62 | 4.62 | -39.4% (better) |
| Ingest query p95, worst endpoint (ms) | 288.7 | 277.7 | -3.8% (better) |
| Ingest query max, worst endpoint (ms) | 2696.1 | 3435.7 | +27.4% (worse) |
| Idle query p95, worst endpoint (ms) | 196.3 | 25.1 | -87.2%, 0.13× (better) |
| Memory peak (MiB) | 1430.6 | 1529.8 | +6.9% (worse) |
| Ingest memory sampled max current (MiB) | 1430.4 | 1529.8 | +6.9% (worse) |
| Ingest memory sampled max anon (MiB) | 1202.9 | 1278.8 | +6.3% (worse) |
| Idle memory last current (MiB) | 771.6 | 822.1 | +6.5% (worse) |
| Storage total (MiB) | 111.6 | 110.1 | -1.3% (better) |
| Storage DB (MiB) | 71.4 | 70.7 | -1.0% (better) |
| Storage traffic archive (MiB) | 40.2 | 39.4 | -1.9% (better) |
| Maintenance max pause (ms) | 2680.0 | 3493.0 | +30.3% (worse) |
| Slow telemetry batches (count) | 2 | 2 | 0.0% (flat) |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 52.7 | 112.7 | +113.9%, 2.14× (worse) | 75.7 | 181.1 | +139.2%, 2.39× (worse) |
| `/internal/clients?limit=50` | 69.7 | 85.9 | +23.3% (worse) | 2696.1 | 290.5 | -89.2%, 0.11× (better) |
| `/internal/flows?limit=20` | 53.3 | 118.2 | +121.8%, 2.22× (worse) | 79.2 | 230.4 | +191.0%, 2.91× (worse) |
| `/internal/insights` | 288.7 | 277.7 | -3.8% (better) | 316.4 | 315.2 | -0.4% (better) |
| `/internal/overview?summary=true` | 28.0 | 52.0 | +85.9%, 1.86× (worse) | 43.5 | 3435.7 | +7807.2%, 79.07× (worse) |
| `/internal/traffic` | 52.5 | 59.9 | +14.1% (worse) | 93.3 | 186.3 | +99.7%, 2.00× (worse) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 17.3 | 10.1 | -41.6% (better) |
| `/internal/clients?limit=50` | 33.2 | 25.1 | -24.5% (better) |
| `/internal/flows?limit=20` | 24.6 | 10.3 | -58.1%, 0.42× (better) |
| `/internal/insights` | 196.3 | 8.7 | -95.6%, 0.04× (better) |
| `/internal/overview?summary=true` | 4.5 | 2.9 | -36.6% (better) |
| `/internal/traffic` | 6.7 | 4.1 | -38.4% (better) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 45/15/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

