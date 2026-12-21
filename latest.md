## Controller replay performance — `ea5034e773cc`

- Run: 2026-12-21T02:46:01.433905+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/50716260131))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000006815`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `8908c2b3d180` (2026-12-20T17:21:28.264531+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/50655843998))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 2095.4 | 4030.6 | +92.4%, 1.92× (better) |
| Replay elapsed (s) | 95.4 | 49.6 | -48.0% (better) |
| ACK p95 (ms) | 277.5 | 236.6 | -14.7% (better) |
| Ingest CPU (% of one core) | 72.78 | 100.18 | +37.6% (worse) |
| Ingest CPU (core-seconds) | 69.46 | 49.80 | -28.3% (better) |
| Idle CPU (% of one core) | 6.48 | 9.00 | +38.9% (worse) |
| Ingest query p95, worst endpoint (ms) | 244.2 | 271.8 | +11.3% (worse) |
| Ingest query max, worst endpoint (ms) | 1881.2 | 310.9 | -83.5%, 0.17× (better) |
| Idle query p95, worst endpoint (ms) | 83.6 | 135.3 | +61.8%, 1.62× (worse) |
| Memory peak (MiB) | 1266.8 | 1620.8 | +27.9% (worse) |
| Ingest memory sampled max current (MiB) | 1263.3 | 1177.2 | -6.8% (better) |
| Ingest memory sampled max anon (MiB) | 1049.9 | 943.6 | -10.1% (better) |
| Idle memory last current (MiB) | 743.8 | 863.6 | +16.1% (worse) |
| Storage total (MiB) | 109.5 | 109.9 | +0.4% (worse) |
| Storage DB (MiB) | 69.3 | 71.5 | +3.2% (worse) |
| Storage traffic archive (MiB) | 40.2 | 38.4 | -4.5% (better) |
| Maintenance max pause (ms) | 1944.0 | 4015.0 | +106.5%, 2.07× (worse) |
| Slow telemetry batches (count) | 1 | 0 | -100.0%, 0.00× (better) |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 76.0 | 57.0 | -25.1% (better) | 288.3 | 87.2 | -69.7%, 0.30× (better) |
| `/internal/clients?limit=50` | 108.3 | 58.9 | -45.6% (better) | 270.0 | 89.2 | -67.0%, 0.33× (better) |
| `/internal/flows?limit=20` | 83.9 | 32.3 | -61.6%, 0.38× (better) | 1881.2 | 48.2 | -97.4%, 0.03× (better) |
| `/internal/insights` | 244.2 | 271.8 | +11.3% (worse) | 418.8 | 310.9 | -25.8% (better) |
| `/internal/overview?summary=true` | 83.0 | 22.0 | -73.5%, 0.27× (better) | 496.7 | 42.2 | -91.5%, 0.08× (better) |
| `/internal/traffic` | 75.7 | 39.4 | -48.0% (better) | 473.6 | 52.4 | -88.9%, 0.11× (better) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 26.1 | 10.8 | -58.7%, 0.41× (better) |
| `/internal/clients?limit=50` | 29.3 | 25.4 | -13.3% (better) |
| `/internal/flows?limit=20` | 14.0 | 20.3 | +44.7% (worse) |
| `/internal/insights` | 83.6 | 135.3 | +61.8%, 1.62× (worse) |
| `/internal/overview?summary=true` | 3.1 | 3.4 | +9.9% (worse) |
| `/internal/traffic` | 6.0 | 5.3 | -11.6% (better) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 43/9/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

