## Controller replay performance — `2309ee0ebd79`

- Run: 2026-12-24T09:06:23.316027+00:00 ([workflow run](https://github.com/jarvis2f/netqmon/actions/runs/51551577852))
- Runner: Linux x86_64, 4 vCPU, `GitHub Actions 1000007348`
- Config: sessions=200000, devices=200, flow_batch=128, concurrency=2, idle=120s, memory_limit=2048MiB(enforced=True, method=systemd-run-user-scope+cpu), cpu_quota=200%, hot_session_max=268435456B, classifier=mock-classifierd
- Previous: `c56945614d0f` (2026-12-24T04:33:24.065709+00:00) ([run](https://github.com/jarvis2f/netqmon/actions/runs/51509756913))

| Metric | Previous | Current | Change |
|---|---:|---:|---:|
| Throughput (sessions/s) | 2250.8 | 2256.5 | +0.3% (better) |
| Replay elapsed (s) | 88.9 | 88.6 | -0.3% (better) |
| ACK p95 (ms) | 257.9 | 258.6 | +0.3% (worse) |
| Ingest CPU (% of one core) | 78.45 | 80.36 | +2.4% (worse) |
| Ingest CPU (core-seconds) | 69.68 | 71.24 | +2.2% (worse) |
| Idle CPU (% of one core) | 6.51 | 6.14 | -5.7% (better) |
| Ingest query p95, worst endpoint (ms) | 221.1 | 226.7 | +2.5% (worse) |
| Ingest query max, worst endpoint (ms) | 1981.7 | 2187.9 | +10.4% (worse) |
| Idle query p95, worst endpoint (ms) | 80.7 | 67.7 | -16.1% (better) |
| Memory peak (MiB) | 1273.5 | 1318.2 | +3.5% (worse) |
| Ingest memory sampled max current (MiB) | 1273.3 | 1315.1 | +3.3% (worse) |
| Ingest memory sampled max anon (MiB) | 1054.4 | 1077.4 | +2.2% (worse) |
| Idle memory last current (MiB) | 748.7 | 749.1 | +0.1% (worse) |
| Storage total (MiB) | 110.0 | 110.8 | +0.7% (worse) |
| Storage DB (MiB) | 69.9 | 70.6 | +1.0% (worse) |
| Storage traffic archive (MiB) | 40.1 | 40.1 | +0.0% (flat) |
| Maintenance max pause (ms) | 1978.0 | 2072.0 | +4.8% (worse) |
| Slow telemetry batches (count) | 1 | 2 | +100.0%, 2.00× (worse) |
| Replay errors + rejected rows | 0 | 0 | 0.0% (flat) |
| Query errors | 0 | 0 | 0.0% (flat) |

### Ingest query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 | Prev max (ms) | Cur max (ms) | Δ max |
|---|---:|---:|---:|---:|---:|---:|
| `/internal/applications?limit=50` | 72.9 | 75.0 | +2.9% (worse) | 173.8 | 250.8 | +44.3% (worse) |
| `/internal/clients?limit=50` | 87.4 | 90.4 | +3.4% (worse) | 1981.7 | 242.2 | -87.8%, 0.12× (better) |
| `/internal/flows?limit=20` | 68.8 | 68.0 | -1.1% (better) | 144.4 | 239.4 | +65.8%, 1.66× (worse) |
| `/internal/insights` | 221.1 | 226.7 | +2.5% (worse) | 317.8 | 2187.9 | +588.5%, 6.89× (worse) |
| `/internal/overview?summary=true` | 70.8 | 66.0 | -6.7% (better) | 338.4 | 230.7 | -31.8% (better) |
| `/internal/traffic` | 57.2 | 60.4 | +5.6% (worse) | 285.3 | 81.1 | -71.6%, 0.28× (better) |

### Idle query latency

| Endpoint | Prev p95 (ms) | Cur p95 (ms) | Δ p95 |
|---|---:|---:|---:|
| `/internal/applications?limit=50` | 25.2 | 25.8 | +2.5% (worse) |
| `/internal/clients?limit=50` | 27.1 | 28.7 | +5.9% (worse) |
| `/internal/flows?limit=20` | 18.0 | 8.2 | -54.5%, 0.45× (better) |
| `/internal/insights` | 80.7 | 67.7 | -16.1% (better) |
| `/internal/overview?summary=true` | 3.9 | 3.4 | -13.1% (better) |
| `/internal/traffic` | 5.5 | 5.8 | +6.2% (worse) |

- Worst ingest p95 endpoint: `/internal/insights`
- Archive files (sessions/contrib/traffic): 45/19/22
- Memory events: max=0, high=0, oom_kill=0
- Published history: [jarvis2f/netqmon@benchmark-results](https://github.com/jarvis2f/netqmon/blob/benchmark-results/latest.md)

