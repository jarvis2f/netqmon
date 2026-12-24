## Controller replay performance — `5d2f4694079f`

- Run: 2026-12-24T04:17:04.195112+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/51507375592))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000007254`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `df0bfc7b4d17` (2026-12-24T03:51:00.697272+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/51502845814))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 2271.2 | 2053.1 | -9.6% (worse) |
| Replay elapsed (s) | 88.1 | 97.4 | +10.6% (worse) |
| ACK p95 (ms) | 263.0 | 300.3 | +14.2% (worse) |
| Ingest CPU (% of one core) | 87.22 | 68.30 | -21.7% (better) |
| Ingest CPU (core-seconds) | 76.78 | 66.56 | -13.3% (better) |
| Idle CPU (% of one core) | 7.26 | 6.50 | -10.5% (better) |
| Ingest query p95, worst endpoint (ms) | 235.5 | 246.5 | +4.7% (worse) |
| Ingest query max, worst endpoint (ms) | 2098.4 | 2030.8 | -3.2% (better) |
| Idle query p95, worst endpoint (ms) | 30.1 | 67.0 | +122.5%, 2.23× (worse) |
| Memory peak (MiB) | 1298.4 | 1229.7 | -5.3% (better) |
| Ingest memory sampled max current (MiB) | 1296.4 | 1227.7 | -5.3% (better) |
| Ingest memory sampled max anon (MiB) | 1083.0 | 1012.7 | -6.5% (better) |
| Idle memory last current (MiB) | 743.7 | 725.1 | -2.5% (better) |
| Storage total (MiB) | 110.8 | 110.8 | -0.0% (flat) |
| Storage DB (MiB) | 70.7 | 70.6 | -0.1% (better) |
| Storage traffic archive (MiB) | 40.2 | 40.2 | -0.0% (flat) |
| Maintenance max pause (ms) | 2283.0 | 2011.0 | -11.9% (better) |
| Slow telemetry batches (count) | 2 | 2 | 0.0% (flat) |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 69.9 | 87.3 | +25.0% (worse) | 144.2 | 253.3 | +75.7%, 1.76× (worse) |
| `/internal/clients?limit=50` | 73.6 | 106.8 | +45.2% (worse) | 177.0 | 597.9 | +237.9%, 3.38× (worse) |
| `/internal/flows?limit=20` | 57.7 | 98.3 | +70.4%, 1.70× (worse) | 154.7 | 316.5 | +104.6%, 2.05× (worse) |
| `/internal/insights` | 235.5 | 246.5 | +4.7% (worse) | 280.9 | 713.2 | +153.9%, 2.54× (worse) |
| `/internal/overview?summary=true` | 58.0 | 157.5 | +171.6%, 2.72× (worse) | 2098.4 | 488.0 | -76.7%, 0.23× (better) |
| `/internal/traffic` | 52.5 | 85.3 | +62.4%, 1.62× (worse) | 123.3 | 2030.8 | +1547.0%, 16.47× (worse) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 25.9 | 27.5 | +6.0% (worse) |
| `/internal/clients?limit=50` | 30.1 | 27.7 | -8.0% (better) |
| `/internal/flows?limit=20` | 26.8 | 12.6 | -53.2%, 0.47× (better) |
| `/internal/insights` | 22.0 | 67.0 | +204.9%, 3.05× (worse) |
| `/internal/overview?summary=true` | 4.2 | 4.2 | -0.2% (better) |
| `/internal/traffic` | 6.2 | 5.7 | -8.0% (better) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 45/17/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

