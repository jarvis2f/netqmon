## Controller replay performance — `00d17065d6c0`

- Run: 2026-12-24T09:53:53.928906+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/51559635102))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000007396`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `2309ee0ebd79` (2026-12-24T09:06:23.316027+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/51551577852))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 2256.5 | 2626.3 | +16.4% (better) |
| Replay elapsed (s) | 88.6 | 76.2 | -14.1% (better) |
| ACK p95 (ms) | 258.6 | 225.2 | -12.9% (better) |
| Ingest CPU (% of one core) | 80.36 | 80.98 | +0.8% (worse) |
| Ingest CPU (core-seconds) | 71.24 | 61.71 | -13.4% (better) |
| Idle CPU (% of one core) | 6.14 | 5.75 | -6.4% (better) |
| Ingest query p95, worst endpoint (ms) | 226.7 | 226.3 | -0.1% (better) |
| Ingest query max, worst endpoint (ms) | 2187.9 | 2472.3 | +13.0% (worse) |
| Idle query p95, worst endpoint (ms) | 67.7 | 59.9 | -11.5% (better) |
| Memory peak (MiB) | 1318.2 | 1441.1 | +9.3% (worse) |
| Ingest memory sampled max current (MiB) | 1315.1 | 1441.0 | +9.6% (worse) |
| Ingest memory sampled max anon (MiB) | 1077.4 | 1200.0 | +11.4% (worse) |
| Idle memory last current (MiB) | 749.1 | 783.3 | +4.6% (worse) |
| Storage total (MiB) | 110.8 | 111.7 | +0.8% (worse) |
| Storage DB (MiB) | 70.6 | 71.5 | +1.3% (worse) |
| Storage traffic archive (MiB) | 40.1 | 40.1 | -0.0% (flat) |
| Maintenance max pause (ms) | 2072.0 | 2366.0 | +14.2% (worse) |
| Slow telemetry batches (count) | 2 | 2 | 0.0% (flat) |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 75.0 | 80.8 | +7.8% (worse) | 250.8 | 136.7 | -45.5% (better) |
| `/internal/clients?limit=50` | 90.4 | 71.3 | -21.1% (better) | 242.2 | 232.1 | -4.2% (better) |
| `/internal/flows?limit=20` | 68.0 | 67.8 | -0.3% (better) | 239.4 | 103.7 | -56.7%, 0.43× (better) |
| `/internal/insights` | 226.7 | 226.3 | -0.1% (better) | 2187.9 | 2472.3 | +13.0% (worse) |
| `/internal/overview?summary=true` | 66.0 | 59.4 | -10.0% (better) | 230.7 | 222.8 | -3.4% (better) |
| `/internal/traffic` | 60.4 | 50.0 | -17.2% (better) | 81.1 | 255.1 | +214.7%, 3.15× (worse) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 25.8 | 17.0 | -34.2% (better) |
| `/internal/clients?limit=50` | 28.7 | 23.7 | -17.6% (better) |
| `/internal/flows?limit=20` | 8.2 | 22.7 | +177.6%, 2.78× (worse) |
| `/internal/insights` | 67.7 | 59.9 | -11.5% (better) |
| `/internal/overview?summary=true` | 3.4 | 4.2 | +23.4% (worse) |
| `/internal/traffic` | 5.8 | 5.7 | -2.2% (better) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 45/17/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

