## Controller replay performance — `3af505bb2659`

- Run: 2026-12-24T10:07:54.355227+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/51561915541))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000007415`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `00d17065d6c0` (2026-12-24T09:53:53.928906+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/51559635102))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 2626.3 | 2498.7 | -4.9% (worse) |
| Replay elapsed (s) | 76.2 | 80.0 | +5.1% (worse) |
| ACK p95 (ms) | 225.2 | 290.8 | +29.1% (worse) |
| Ingest CPU (% of one core) | 80.98 | 101.05 | +24.8% (worse) |
| Ingest CPU (core-seconds) | 61.71 | 81.09 | +31.4% (worse) |
| Idle CPU (% of one core) | 5.75 | 6.76 | +17.6% (worse) |
| Ingest query p95, worst endpoint (ms) | 226.3 | 283.2 | +25.1% (worse) |
| Ingest query max, worst endpoint (ms) | 2472.3 | 2649.8 | +7.2% (worse) |
| Idle query p95, worst endpoint (ms) | 59.9 | 75.3 | +25.6% (worse) |
| Memory peak (MiB) | 1441.1 | 1382.3 | -4.1% (better) |
| Ingest memory sampled max current (MiB) | 1441.0 | 1380.3 | -4.2% (better) |
| Ingest memory sampled max anon (MiB) | 1200.0 | 1164.7 | -2.9% (better) |
| Idle memory last current (MiB) | 783.3 | 763.7 | -2.5% (better) |
| Storage total (MiB) | 111.7 | 110.8 | -0.8% (better) |
| Storage DB (MiB) | 71.5 | 70.7 | -1.2% (better) |
| Storage traffic archive (MiB) | 40.1 | 40.2 | +0.1% (worse) |
| Maintenance max pause (ms) | 2366.0 | 2639.0 | +11.5% (worse) |
| Slow telemetry batches (count) | 2 | 2 | 0.0% (flat) |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 80.8 | 50.6 | -37.4% (better) | 136.7 | 152.6 | +11.6% (worse) |
| `/internal/clients?limit=50` | 71.3 | 63.4 | -11.1% (better) | 232.1 | 115.1 | -50.4%, 0.50× (better) |
| `/internal/flows?limit=20` | 67.8 | 43.4 | -36.1% (better) | 103.7 | 68.4 | -34.0% (better) |
| `/internal/insights` | 226.3 | 283.2 | +25.1% (worse) | 2472.3 | 317.3 | -87.2%, 0.13× (better) |
| `/internal/overview?summary=true` | 59.4 | 30.4 | -48.8% (better) | 222.8 | 46.7 | -79.0%, 0.21× (better) |
| `/internal/traffic` | 50.0 | 52.5 | +4.9% (worse) | 255.1 | 2649.8 | +938.9%, 10.39× (worse) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 17.0 | 18.3 | +8.1% (worse) |
| `/internal/clients?limit=50` | 23.7 | 33.5 | +41.7% (worse) |
| `/internal/flows?limit=20` | 22.7 | 9.4 | -58.5%, 0.41× (better) |
| `/internal/insights` | 59.9 | 75.3 | +25.6% (worse) |
| `/internal/overview?summary=true` | 4.2 | 4.0 | -5.0% (better) |
| `/internal/traffic` | 5.7 | 6.3 | +10.1% (worse) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 45/21/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

