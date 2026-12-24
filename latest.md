## Controller replay performance — `df0bfc7b4d17`

- Run: 2026-12-24T03:51:00.697272+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/51502845814))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000007234`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `e601de3f8e6e` (2026-12-24T03:45:29.657098+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/51502805539))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 2460.1 | 2271.2 | -7.7% (worse) |
| Replay elapsed (s) | 81.3 | 88.1 | +8.3% (worse) |
| ACK p95 (ms) | 286.1 | 263.0 | -8.0% (better) |
| Ingest CPU (% of one core) | 100.90 | 87.22 | -13.6% (better) |
| Ingest CPU (core-seconds) | 82.18 | 76.78 | -6.6% (better) |
| Idle CPU (% of one core) | 7.58 | 7.26 | -4.2% (better) |
| Ingest query p95, worst endpoint (ms) | 260.3 | 235.5 | -9.5% (better) |
| Ingest query max, worst endpoint (ms) | 2518.5 | 2098.4 | -16.7% (better) |
| Idle query p95, worst endpoint (ms) | 79.4 | 30.1 | -62.1%, 0.38× (better) |
| Memory peak (MiB) | 1359.0 | 1298.4 | -4.5% (better) |
| Ingest memory sampled max current (MiB) | 1357.0 | 1296.4 | -4.5% (better) |
| Ingest memory sampled max anon (MiB) | 1131.9 | 1083.0 | -4.3% (better) |
| Idle memory last current (MiB) | 736.4 | 743.7 | +1.0% (worse) |
| Storage total (MiB) | 111.0 | 110.8 | -0.1% (better) |
| Storage DB (MiB) | 70.8 | 70.7 | -0.2% (better) |
| Storage traffic archive (MiB) | 40.2 | 40.2 | +0.0% (flat) |
| Maintenance max pause (ms) | 2518.0 | 2283.0 | -9.3% (better) |
| Slow telemetry batches (count) | 2 | 2 | 0.0% (flat) |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 40.6 | 69.9 | +71.9%, 1.72× (worse) | 89.8 | 144.2 | +60.7%, 1.61× (worse) |
| `/internal/clients?limit=50` | 63.6 | 73.6 | +15.6% (worse) | 76.1 | 177.0 | +132.5%, 2.32× (worse) |
| `/internal/flows?limit=20` | 38.0 | 57.7 | +51.9%, 1.52× (worse) | 95.0 | 154.7 | +62.9%, 1.63× (worse) |
| `/internal/insights` | 260.3 | 235.5 | -9.5% (better) | 288.8 | 280.9 | -2.7% (better) |
| `/internal/overview?summary=true` | 33.0 | 58.0 | +75.8%, 1.76× (worse) | 56.2 | 2098.4 | +3630.5%, 37.30× (worse) |
| `/internal/traffic` | 35.2 | 52.5 | +49.4% (worse) | 2518.5 | 123.3 | -95.1%, 0.05× (better) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 19.1 | 25.9 | +35.8% (worse) |
| `/internal/clients?limit=50` | 33.4 | 30.1 | -9.9% (better) |
| `/internal/flows?limit=20` | 25.6 | 26.8 | +4.8% (worse) |
| `/internal/insights` | 79.4 | 22.0 | -72.3%, 0.28× (better) |
| `/internal/overview?summary=true` | 4.3 | 4.2 | -3.3% (better) |
| `/internal/traffic` | 6.8 | 6.2 | -9.9% (better) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 45/19/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

