## Controller replay performance — `2f6104db8059`

- Run: 2026-12-22T04:44:10.310294+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/50974285927))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000007004`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `a1d76a1c6021` (2026-12-22T04:32:26.604941+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/50972521918))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 2483.5 | 2548.1 | +2.6% (better) |
| Replay elapsed (s) | 80.5 | 78.5 | -2.5% (better) |
| ACK p95 (ms) | 291.4 | 292.8 | +0.5% (worse) |
| Ingest CPU (% of one core) | 101.23 | 101.57 | +0.3% (worse) |
| Ingest CPU (core-seconds) | 81.66 | 79.68 | -2.4% (better) |
| Idle CPU (% of one core) | 7.88 | 7.62 | -3.3% (better) |
| Ingest query p95, worst endpoint (ms) | 288.9 | 288.7 | -0.1% (better) |
| Ingest query max, worst endpoint (ms) | 2730.3 | 2696.1 | -1.3% (better) |
| Idle query p95, worst endpoint (ms) | 199.7 | 196.3 | -1.7% (better) |
| Memory peak (MiB) | 1432.2 | 1430.6 | -0.1% (better) |
| Ingest memory sampled max current (MiB) | 1432.2 | 1430.4 | -0.1% (better) |
| Ingest memory sampled max anon (MiB) | 1169.5 | 1202.9 | +2.9% (worse) |
| Idle memory last current (MiB) | 752.8 | 771.6 | +2.5% (worse) |
| Storage total (MiB) | 110.8 | 111.6 | +0.7% (worse) |
| Storage DB (MiB) | 70.6 | 71.4 | +1.1% (worse) |
| Storage traffic archive (MiB) | 40.1 | 40.2 | +0.1% (worse) |
| Maintenance max pause (ms) | 2733.0 | 2680.0 | -1.9% (better) |
| Slow telemetry batches (count) | 2 | 2 | 0.0% (flat) |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 59.4 | 52.7 | -11.3% (better) | 91.8 | 75.7 | -17.6% (better) |
| `/internal/clients?limit=50` | 61.7 | 69.7 | +13.0% (worse) | 126.7 | 2696.1 | +2027.2%, 21.27× (worse) |
| `/internal/flows?limit=20` | 53.9 | 53.3 | -1.1% (better) | 79.1 | 79.2 | +0.1% (worse) |
| `/internal/insights` | 288.9 | 288.7 | -0.1% (better) | 334.4 | 316.4 | -5.4% (better) |
| `/internal/overview?summary=true` | 34.6 | 28.0 | -19.0% (better) | 50.3 | 43.5 | -13.6% (better) |
| `/internal/traffic` | 46.0 | 52.5 | +14.1% (worse) | 2730.3 | 93.3 | -96.6%, 0.03× (better) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 20.4 | 17.3 | -15.3% (better) |
| `/internal/clients?limit=50` | 36.0 | 33.2 | -7.7% (better) |
| `/internal/flows?limit=20` | 21.9 | 24.6 | +12.6% (worse) |
| `/internal/insights` | 199.7 | 196.3 | -1.7% (better) |
| `/internal/overview?summary=true` | 4.7 | 4.5 | -4.0% (better) |
| `/internal/traffic` | 7.1 | 6.7 | -4.8% (better) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 45/19/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

