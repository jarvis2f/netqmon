## Controller replay performance — `e7a9c4be66ea`

- Run: 2026-12-25T08:49:41.278386+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/51757799191))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000007538`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `5eedaa131a66` (2026-12-24T14:50:54.661894+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/51607870088))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 3012.2 | 2324.2 | -22.8% (worse) |
| Replay elapsed (s) | 66.4 | 86.1 | +29.6% (worse) |
| ACK p95 (ms) | 233.2 | 258.8 | +11.0% (worse) |
| Ingest CPU (% of one core) | 85.00 | 79.28 | -6.7% (better) |
| Ingest CPU (core-seconds) | 56.40 | 68.19 | +20.9% (worse) |
| Idle CPU (% of one core) | 5.13 | 6.63 | +29.2% (worse) |
| Ingest query p95, worst endpoint (ms) | 243.6 | 242.8 | -0.3% (better) |
| Ingest query max, worst endpoint (ms) | 2460.6 | 2843.5 | +15.6% (worse) |
| Idle query p95, worst endpoint (ms) | 48.5 | 73.0 | +50.5%, 1.50× (worse) |
| Memory peak (MiB) | 1533.4 | 1308.8 | -14.6% (better) |
| Ingest memory sampled max current (MiB) | 1531.4 | 1306.8 | -14.7% (better) |
| Ingest memory sampled max anon (MiB) | 1289.6 | 1081.7 | -16.1% (better) |
| Idle memory last current (MiB) | 834.5 | 753.5 | -9.7% (better) |
| Storage total (MiB) | 110.6 | 111.5 | +0.9% (worse) |
| Storage DB (MiB) | 71.4 | 71.4 | 0.0% (flat) |
| Storage traffic archive (MiB) | 39.2 | 40.1 | +2.4% (worse) |
| Maintenance max pause (ms) | 2452.0 | 3049.0 | +24.3% (worse) |
| Slow telemetry batches (count) | 2 | 2 | 0.0% (flat) |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 89.1 | 73.0 | -18.0% (better) | 223.8 | 104.0 | -53.5%, 0.46× (better) |
| `/internal/clients?limit=50` | 91.0 | 82.5 | -9.4% (better) | 173.3 | 270.6 | +56.2%, 1.56× (worse) |
| `/internal/flows?limit=20` | 69.2 | 68.2 | -1.5% (better) | 148.8 | 88.5 | -40.6% (better) |
| `/internal/insights` | 243.6 | 242.8 | -0.3% (better) | 307.6 | 285.6 | -7.2% (better) |
| `/internal/overview?summary=true` | 51.4 | 65.8 | +28.1% (worse) | 2460.6 | 2843.5 | +15.6% (worse) |
| `/internal/traffic` | 44.7 | 53.0 | +18.8% (worse) | 102.6 | 72.5 | -29.4% (better) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 10.6 | 20.3 | +92.4%, 1.92× (worse) |
| `/internal/clients?limit=50` | 23.3 | 27.2 | +16.4% (worse) |
| `/internal/flows?limit=20` | 21.6 | 25.8 | +19.6% (worse) |
| `/internal/insights` | 48.5 | 73.0 | +50.5%, 1.50× (worse) |
| `/internal/overview?summary=true` | 3.4 | 3.9 | +14.2% (worse) |
| `/internal/traffic` | 5.1 | 5.2 | +1.6% (worse) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 45/17/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

