## Controller replay performance — `1d8483c09db3`

- Run: 2026-12-18T13:31:40.392300+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/50304749853))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000006553`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `3f29388bb8cd` (2026-12-18T11:46:11.490394+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/50287808642))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 2179.2 | 2312.0 | +6.1% (better) |
| Replay elapsed (s) | 91.8 | 86.5 | -5.7% (better) |
| ACK p95 (ms) | 301.0 | 291.3 | -3.2% (better) |
| Ingest CPU (% of one core) | 101.61 | 101.55 | -0.1% (better) |
| Ingest CPU (core-seconds) | 93.41 | 88.23 | -5.5% (better) |
| Idle CPU (% of one core) | 8.42 | 7.52 | -10.7% (better) |
| Ingest query p95, worst endpoint (ms) | 286.4 | 276.3 | -3.5% (better) |
| Ingest query max, worst endpoint (ms) | 2527.2 | 2559.5 | +1.3% (worse) |
| Idle query p95, worst endpoint (ms) | 115.5 | 34.1 | -70.5%, 0.30× (better) |
| Memory peak (MiB) | 1284.4 | 1309.3 | +1.9% (worse) |
| Ingest memory sampled max current (MiB) | 1282.4 | 1307.3 | +1.9% (worse) |
| Ingest memory sampled max anon (MiB) | 1061.6 | 1084.7 | +2.2% (worse) |
| Idle memory last current (MiB) | 740.0 | 722.4 | -2.4% (better) |
| Storage total (MiB) | 113.7 | 113.7 | -0.0% (flat) |
| Storage DB (MiB) | 71.4 | 71.4 | -0.0% (flat) |
| Storage traffic archive (MiB) | 42.3 | 42.3 | -0.1% (better) |
| Maintenance max pause (ms) | 2825.0 | 2562.0 | -9.3% (better) |
| Slow telemetry batches (count) | 2 | 2 | 0.0% (flat) |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 57.7 | 56.7 | -1.6% (better) | 97.7 | 118.8 | +21.6% (worse) |
| `/internal/clients?limit=50` | 61.0 | 55.8 | -8.5% (better) | 184.3 | 69.6 | -62.2%, 0.38× (better) |
| `/internal/flows?limit=20` | 38.4 | 33.2 | -13.5% (better) | 57.0 | 2559.5 | +4386.4%, 44.86× (worse) |
| `/internal/insights` | 286.4 | 276.3 | -3.5% (better) | 449.9 | 319.6 | -29.0% (better) |
| `/internal/overview?summary=true` | 38.5 | 29.7 | -23.0% (better) | 2527.2 | 48.6 | -98.1%, 0.02× (better) |
| `/internal/traffic` | 31.2 | 30.5 | -2.4% (better) | 61.8 | 82.7 | +33.9% (worse) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 23.8 | 20.9 | -12.3% (better) |
| `/internal/clients?limit=50` | 37.3 | 34.1 | -8.7% (better) |
| `/internal/flows?limit=20` | 30.6 | 22.3 | -27.0% (better) |
| `/internal/insights` | 115.5 | 2.9 | -97.5%, 0.03× (better) |
| `/internal/overview?summary=true` | 5.0 | 4.3 | -15.1% (better) |
| `/internal/traffic` | 7.1 | 6.5 | -9.2% (better) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 45/17/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

