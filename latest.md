## Controller replay performance — `5eedaa131a66`

- Run: 2026-12-24T14:50:54.661894+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/51607870088))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000007478`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `3af505bb2659` (2026-12-24T10:07:54.355227+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/51561915541))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 2498.7 | 3012.2 | +20.6% (better) |
| Replay elapsed (s) | 80.0 | 66.4 | -17.0% (better) |
| ACK p95 (ms) | 290.8 | 233.2 | -19.8% (better) |
| Ingest CPU (% of one core) | 101.05 | 85.00 | -15.9% (better) |
| Ingest CPU (core-seconds) | 81.09 | 56.40 | -30.5% (better) |
| Idle CPU (% of one core) | 6.76 | 5.13 | -24.1% (better) |
| Ingest query p95, worst endpoint (ms) | 283.2 | 243.6 | -14.0% (better) |
| Ingest query max, worst endpoint (ms) | 2649.8 | 2460.6 | -7.1% (better) |
| Idle query p95, worst endpoint (ms) | 75.3 | 48.5 | -35.6% (better) |
| Memory peak (MiB) | 1382.3 | 1533.4 | +10.9% (worse) |
| Ingest memory sampled max current (MiB) | 1380.3 | 1531.4 | +10.9% (worse) |
| Ingest memory sampled max anon (MiB) | 1164.7 | 1289.6 | +10.7% (worse) |
| Idle memory last current (MiB) | 763.7 | 834.5 | +9.3% (worse) |
| Storage total (MiB) | 110.8 | 110.6 | -0.2% (better) |
| Storage DB (MiB) | 70.7 | 71.4 | +1.1% (worse) |
| Storage traffic archive (MiB) | 40.2 | 39.2 | -2.5% (better) |
| Maintenance max pause (ms) | 2639.0 | 2452.0 | -7.1% (better) |
| Slow telemetry batches (count) | 2 | 2 | 0.0% (flat) |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 50.6 | 89.1 | +76.2%, 1.76× (worse) | 152.6 | 223.8 | +46.7% (worse) |
| `/internal/clients?limit=50` | 63.4 | 91.0 | +43.6% (worse) | 115.1 | 173.3 | +50.6%, 1.51× (worse) |
| `/internal/flows?limit=20` | 43.4 | 69.2 | +59.7%, 1.60× (worse) | 68.4 | 148.8 | +117.5%, 2.18× (worse) |
| `/internal/insights` | 283.2 | 243.6 | -14.0% (better) | 317.3 | 307.6 | -3.0% (better) |
| `/internal/overview?summary=true` | 30.4 | 51.4 | +68.9%, 1.69× (worse) | 46.7 | 2460.6 | +5169.0%, 52.69× (worse) |
| `/internal/traffic` | 52.5 | 44.7 | -14.9% (better) | 2649.8 | 102.6 | -96.1%, 0.04× (better) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 18.3 | 10.6 | -42.4% (better) |
| `/internal/clients?limit=50` | 33.5 | 23.3 | -30.4% (better) |
| `/internal/flows?limit=20` | 9.4 | 21.6 | +128.9%, 2.29× (worse) |
| `/internal/insights` | 75.3 | 48.5 | -35.6% (better) |
| `/internal/overview?summary=true` | 4.0 | 3.4 | -12.9% (better) |
| `/internal/traffic` | 6.3 | 5.1 | -18.4% (better) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 45/13/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

