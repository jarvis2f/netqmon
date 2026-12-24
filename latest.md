## Controller replay performance — `32295a4b4e01`

- Run: 2026-12-24T04:22:38.341502+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/51508030988))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000007275`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `5d2f4694079f` (2026-12-24T04:17:04.195112+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/51507375592))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 2053.1 | 3003.3 | +46.3% (better) |
| Replay elapsed (s) | 97.4 | 66.6 | -31.6% (better) |
| ACK p95 (ms) | 300.3 | 222.3 | -26.0% (better) |
| Ingest CPU (% of one core) | 68.30 | 83.88 | +22.8% (worse) |
| Ingest CPU (core-seconds) | 66.56 | 55.83 | -16.1% (better) |
| Idle CPU (% of one core) | 6.50 | 4.55 | -30.0% (better) |
| Ingest query p95, worst endpoint (ms) | 246.5 | 239.0 | -3.1% (better) |
| Ingest query max, worst endpoint (ms) | 2030.8 | 2564.4 | +26.3% (worse) |
| Idle query p95, worst endpoint (ms) | 67.0 | 46.5 | -30.6% (better) |
| Memory peak (MiB) | 1229.7 | 1549.1 | +26.0% (worse) |
| Ingest memory sampled max current (MiB) | 1227.7 | 1546.4 | +26.0% (worse) |
| Ingest memory sampled max anon (MiB) | 1012.7 | 1277.9 | +26.2% (worse) |
| Idle memory last current (MiB) | 725.1 | 800.1 | +10.3% (worse) |
| Storage total (MiB) | 110.8 | 110.6 | -0.1% (better) |
| Storage DB (MiB) | 70.6 | 71.4 | +1.1% (worse) |
| Storage traffic archive (MiB) | 40.2 | 39.2 | -2.3% (better) |
| Maintenance max pause (ms) | 2011.0 | 2442.0 | +21.4% (worse) |
| Slow telemetry batches (count) | 2 | 2 | 0.0% (flat) |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 87.3 | 86.2 | -1.4% (better) | 253.3 | 299.6 | +18.2% (worse) |
| `/internal/clients?limit=50` | 106.8 | 72.1 | -32.5% (better) | 597.9 | 202.4 | -66.2%, 0.34× (better) |
| `/internal/flows?limit=20` | 98.3 | 63.3 | -35.6% (better) | 316.5 | 219.9 | -30.5% (better) |
| `/internal/insights` | 246.5 | 239.0 | -3.1% (better) | 713.2 | 2564.4 | +259.6%, 3.60× (worse) |
| `/internal/overview?summary=true` | 157.5 | 47.7 | -69.7%, 0.30× (better) | 488.0 | 67.2 | -86.2%, 0.14× (better) |
| `/internal/traffic` | 85.3 | 52.2 | -38.8% (better) | 2030.8 | 123.2 | -93.9%, 0.06× (better) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 27.5 | 10.3 | -62.7%, 0.37× (better) |
| `/internal/clients?limit=50` | 27.7 | 22.1 | -20.0% (better) |
| `/internal/flows?limit=20` | 12.6 | 13.3 | +6.1% (worse) |
| `/internal/insights` | 67.0 | 46.5 | -30.6% (better) |
| `/internal/overview?summary=true` | 4.2 | 3.1 | -26.0% (better) |
| `/internal/traffic` | 5.7 | 4.8 | -16.0% (better) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 45/15/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

