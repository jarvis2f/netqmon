## Controller replay performance — `a1d76a1c6021`

- Run: 2026-12-22T04:32:26.604941+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/50972521918))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000006993`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `a43a706ae9eb` (2026-12-22T03:47:00.047775+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/50965752120))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 2264.6 | 2483.5 | +9.7% (better) |
| Replay elapsed (s) | 88.3 | 80.5 | -8.8% (better) |
| ACK p95 (ms) | 302.2 | 291.4 | -3.6% (better) |
| Ingest CPU (% of one core) | 101.66 | 101.23 | -0.4% (better) |
| Ingest CPU (core-seconds) | 90.00 | 81.66 | -9.3% (better) |
| Idle CPU (% of one core) | 8.56 | 7.88 | -7.9% (better) |
| Ingest query p95, worst endpoint (ms) | 302.4 | 288.9 | -4.4% (better) |
| Ingest query max, worst endpoint (ms) | 2840.5 | 2730.3 | -3.9% (better) |
| Idle query p95, worst endpoint (ms) | 36.6 | 199.7 | +445.1%, 5.45× (worse) |
| Memory peak (MiB) | 1312.6 | 1432.2 | +9.1% (worse) |
| Ingest memory sampled max current (MiB) | 1310.1 | 1432.2 | +9.3% (worse) |
| Ingest memory sampled max anon (MiB) | 1097.4 | 1169.5 | +6.6% (worse) |
| Idle memory last current (MiB) | 752.9 | 752.8 | -0.0% (flat) |
| Storage total (MiB) | 110.8 | 110.8 | -0.0% (flat) |
| Storage DB (MiB) | 70.7 | 70.6 | -0.0% (flat) |
| Storage traffic archive (MiB) | 40.1 | 40.1 | -0.0% (flat) |
| Maintenance max pause (ms) | 3025.0 | 2733.0 | -9.7% (better) |
| Slow telemetry batches (count) | 2 | 2 | 0.0% (flat) |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 59.4 | 59.4 | -0.1% (better) | 69.1 | 91.8 | +33.0% (worse) |
| `/internal/clients?limit=50` | 57.1 | 61.7 | +7.9% (worse) | 107.3 | 126.7 | +18.1% (worse) |
| `/internal/flows?limit=20` | 36.5 | 53.9 | +47.6% (worse) | 58.9 | 79.1 | +34.4% (worse) |
| `/internal/insights` | 302.4 | 288.9 | -4.4% (better) | 340.4 | 334.4 | -1.8% (better) |
| `/internal/overview?summary=true` | 33.0 | 34.6 | +4.7% (worse) | 2840.5 | 50.3 | -98.2%, 0.02× (better) |
| `/internal/traffic` | 30.9 | 46.0 | +48.8% (worse) | 47.0 | 2730.3 | +5714.0%, 58.14× (worse) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 24.3 | 20.4 | -16.0% (better) |
| `/internal/clients?limit=50` | 36.6 | 36.0 | -1.8% (better) |
| `/internal/flows?limit=20` | 30.6 | 21.9 | -28.6% (better) |
| `/internal/insights` | 10.1 | 199.7 | +1883.2%, 19.83× (worse) |
| `/internal/overview?summary=true` | 5.2 | 4.7 | -8.5% (better) |
| `/internal/traffic` | 8.0 | 7.1 | -12.0% (better) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 45/17/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

