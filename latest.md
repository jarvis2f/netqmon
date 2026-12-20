## Controller replay performance — `b5b8440cdadb`

- Run: 2026-12-20T14:15:14.376934+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/50635891179))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000006694`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `d9c28d79eed5` (2026-12-20T09:49:08.989003+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/50609246033))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 3154.6 | 2472.6 | -21.6% (worse) |
| Replay elapsed (s) | 63.4 | 80.9 | +27.6% (worse) |
| ACK p95 (ms) | 242.6 | 239.9 | -1.1% (better) |
| Ingest CPU (% of one core) | 82.20 | 90.57 | +10.2% (worse) |
| Ingest CPU (core-seconds) | 52.08 | 73.38 | +40.9% (worse) |
| Idle CPU (% of one core) | 4.29 | 6.10 | +42.2% (worse) |
| Ingest query p95, worst endpoint (ms) | 254.6 | 221.4 | -13.0% (better) |
| Ingest query max, worst endpoint (ms) | 2651.7 | 2246.7 | -15.3% (better) |
| Idle query p95, worst endpoint (ms) | 44.8 | 70.5 | +57.6%, 1.58× (worse) |
| Memory peak (MiB) | 1593.1 | 1384.6 | -13.1% (better) |
| Ingest memory sampled max current (MiB) | 1591.1 | 1382.6 | -13.1% (better) |
| Ingest memory sampled max anon (MiB) | 1335.3 | 1136.2 | -14.9% (better) |
| Idle memory last current (MiB) | 869.6 | 772.6 | -11.1% (better) |
| Storage total (MiB) | 109.7 | 110.8 | +1.0% (worse) |
| Storage DB (MiB) | 71.0 | 70.6 | -0.6% (better) |
| Storage traffic archive (MiB) | 38.6 | 40.2 | +4.0% (worse) |
| Maintenance max pause (ms) | 2636.0 | 2248.0 | -14.7% (better) |
| Slow telemetry batches (count) | 2 | 2 | 0.0% (flat) |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 113.5 | 55.9 | -50.8%, 0.49× (better) | 259.3 | 112.0 | -56.8%, 0.43× (better) |
| `/internal/clients?limit=50` | 69.0 | 62.3 | -9.7% (better) | 505.1 | 291.3 | -42.3% (better) |
| `/internal/flows?limit=20` | 84.0 | 44.7 | -46.8% (better) | 230.0 | 67.4 | -70.7%, 0.29× (better) |
| `/internal/insights` | 254.6 | 221.4 | -13.0% (better) | 292.3 | 255.1 | -12.7% (better) |
| `/internal/overview?summary=true` | 49.6 | 46.0 | -7.1% (better) | 2651.7 | 217.4 | -91.8%, 0.08× (better) |
| `/internal/traffic` | 60.9 | 47.3 | -22.3% (better) | 219.1 | 2246.7 | +925.5%, 10.26× (worse) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 6.7 | 22.1 | +231.5%, 3.32× (worse) |
| `/internal/clients?limit=50` | 21.4 | 29.3 | +36.5% (worse) |
| `/internal/flows?limit=20` | 13.0 | 12.3 | -5.6% (better) |
| `/internal/insights` | 44.8 | 70.5 | +57.6%, 1.58× (worse) |
| `/internal/overview?summary=true` | 3.0 | 3.9 | +31.1% (worse) |
| `/internal/traffic` | 4.6 | 5.8 | +25.9% (worse) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 45/19/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

