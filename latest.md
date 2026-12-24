## Controller replay performance — `c56945614d0f`

- Run: 2026-12-24T04:33:24.065709+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/51509756913))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000007286`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `32295a4b4e01` (2026-12-24T04:22:38.341502+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/51508030988))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 3003.3 | 2250.8 | -25.1% (worse) |
| Replay elapsed (s) | 66.6 | 88.9 | +33.4% (worse) |
| ACK p95 (ms) | 222.3 | 257.9 | +16.0% (worse) |
| Ingest CPU (% of one core) | 83.88 | 78.45 | -6.5% (better) |
| Ingest CPU (core-seconds) | 55.83 | 69.68 | +24.8% (worse) |
| Idle CPU (% of one core) | 4.55 | 6.51 | +43.1% (worse) |
| Ingest query p95, worst endpoint (ms) | 239.0 | 221.1 | -7.5% (better) |
| Ingest query max, worst endpoint (ms) | 2564.4 | 1981.7 | -22.7% (better) |
| Idle query p95, worst endpoint (ms) | 46.5 | 80.7 | +73.5%, 1.73× (worse) |
| Memory peak (MiB) | 1549.1 | 1273.5 | -17.8% (better) |
| Ingest memory sampled max current (MiB) | 1546.4 | 1273.3 | -17.7% (better) |
| Ingest memory sampled max anon (MiB) | 1277.9 | 1054.4 | -17.5% (better) |
| Idle memory last current (MiB) | 800.1 | 748.7 | -6.4% (better) |
| Storage total (MiB) | 110.6 | 110.0 | -0.5% (better) |
| Storage DB (MiB) | 71.4 | 69.9 | -2.1% (better) |
| Storage traffic archive (MiB) | 39.2 | 40.1 | +2.3% (worse) |
| Maintenance max pause (ms) | 2442.0 | 1978.0 | -19.0% (better) |
| Slow telemetry batches (count) | 2 | 1 | -50.0%, 0.50× (better) |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 86.2 | 72.9 | -15.4% (better) | 299.6 | 173.8 | -42.0% (better) |
| `/internal/clients?limit=50` | 72.1 | 87.4 | +21.2% (worse) | 202.4 | 1981.7 | +879.2%, 9.79× (worse) |
| `/internal/flows?limit=20` | 63.3 | 68.8 | +8.6% (worse) | 219.9 | 144.4 | -34.3% (better) |
| `/internal/insights` | 239.0 | 221.1 | -7.5% (better) | 2564.4 | 317.8 | -87.6%, 0.12× (better) |
| `/internal/overview?summary=true` | 47.7 | 70.8 | +48.3% (worse) | 67.2 | 338.4 | +403.4%, 5.03× (worse) |
| `/internal/traffic` | 52.2 | 57.2 | +9.7% (worse) | 123.2 | 285.3 | +131.6%, 2.32× (worse) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 10.3 | 25.2 | +145.2%, 2.45× (worse) |
| `/internal/clients?limit=50` | 22.1 | 27.1 | +22.6% (worse) |
| `/internal/flows?limit=20` | 13.3 | 18.0 | +35.1% (worse) |
| `/internal/insights` | 46.5 | 80.7 | +73.5%, 1.73× (worse) |
| `/internal/overview?summary=true` | 3.1 | 3.9 | +26.4% (worse) |
| `/internal/traffic` | 4.8 | 5.5 | +15.8% (worse) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 45/17/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

