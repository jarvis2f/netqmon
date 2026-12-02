use axum::body::{Body, to_bytes};
use axum::http::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
#[cfg(feature = "storage-v2")]
use futures_util::StreamExt;
use netqmon_protocol::policy::FlowVerdict;
use netqmon_protocol::v1::probe_result::Outcome as ProbeOutcome;
#[cfg(feature = "storage-v2")]
use netqmon_protocol::v1::{
    AgentHealth, CounterSanityStatus, DeviceDiscoveryObservation, DnsRecordType, NatType,
    OffloadStatus, PathType, TopologySummary,
};
use netqmon_protocol::v1::{
    Direction, DnsObservation, EnrollRequest, EnrollResponse, FaviconProbeResult, FlowDelta,
    FlowLifecycle, FlowScope, ProbeResult, TelemetryBatch,
};
use netqmon_protocol::{PROTOCOL_VERSION, encode_telemetry_batch};
use prost::Message;
use tempfile::tempdir;
use tower::ServiceExt;

use super::*;

const ENROLLMENT_TOKEN: &str = "test-enrollment-token";
const UI_TEST_SESSION_SECRET: &str = "netqmon-collector-test-secret-32";

#[test]
fn rollup_maintenance_retries_only_transient_sqlite_lock_errors() {
    let busy = StorageError::Sqlite(rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
        None,
    ));
    let locked = StorageError::Sqlite(rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_LOCKED),
        None,
    ));
    let io = StorageError::Sqlite(rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_IOERR),
        None,
    ));

    assert!(super::should_retry_maintenance_after_error(false, &busy));
    assert!(super::should_retry_maintenance_after_error(false, &locked));
    assert!(!super::should_retry_maintenance_after_error(false, &io));
    assert!(super::should_retry_maintenance_after_error(true, &io));
}

#[allow(unsafe_code)]
fn sqlite_memory_used_bytes() -> u64 {
    // sqlite3_memory_used takes no pointers and only reads SQLite's global byte counter.
    unsafe { rusqlite::ffi::sqlite3_memory_used() }.max(0) as u64
}

#[cfg(feature = "rust-heap-meter")]
#[allow(unsafe_code)]
mod rust_heap_meter {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
    static PEAK_BYTES: AtomicUsize = AtomicUsize::new(0);

    struct TrackingAllocator;

    fn record_allocation(size: usize) {
        if size == 0 {
            return;
        }
        let live = LIVE_BYTES.fetch_add(size, Ordering::Relaxed) + size;
        PEAK_BYTES.fetch_max(live, Ordering::Relaxed);
    }

    fn record_deallocation(size: usize) {
        if size != 0 {
            LIVE_BYTES.fetch_sub(size, Ordering::Relaxed);
        }
    }

    // SAFETY: Each method delegates allocation to `System` and updates only
    // atomic accounting. The original pointer and layout are passed unchanged.
    unsafe impl GlobalAlloc for TrackingAllocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let pointer = unsafe { System.alloc(layout) };
            if !pointer.is_null() {
                record_allocation(layout.size());
            }
            pointer
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            let pointer = unsafe { System.alloc_zeroed(layout) };
            if !pointer.is_null() {
                record_allocation(layout.size());
            }
            pointer
        }

        unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
            unsafe { System.dealloc(pointer, layout) };
            record_deallocation(layout.size());
        }

        unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            let resized = unsafe { System.realloc(pointer, layout, new_size) };
            if !resized.is_null() {
                if new_size >= layout.size() {
                    record_allocation(new_size - layout.size());
                } else {
                    record_deallocation(layout.size() - new_size);
                }
            }
            resized
        }
    }

    #[global_allocator]
    static ALLOCATOR: TrackingAllocator = TrackingAllocator;

    pub(crate) fn begin() -> usize {
        let current = LIVE_BYTES.load(Ordering::Relaxed);
        PEAK_BYTES.store(current, Ordering::Relaxed);
        current
    }

    pub(crate) fn current() -> usize {
        LIVE_BYTES.load(Ordering::Relaxed)
    }

    pub(crate) fn peak_growth_since(baseline: usize) -> usize {
        PEAK_BYTES.load(Ordering::Relaxed).saturating_sub(baseline)
    }
}

mod backend_switch;
mod clickhouse_compat;
#[cfg(feature = "storage-v2")]
mod client_pagination;
mod concurrency;
#[cfg(feature = "storage-v2")]
mod geo_bounded;
#[cfg(feature = "storage-v2")]
mod store_write;
mod ui_listener_e2e;

// Original expiration behavior, used as a differential oracle.
fn legacy_dns_observe(cache: &mut DnsDomainCache, batch: &TelemetryBatch) {
    for observation in &batch.dns_observations {
        if observation.domain.is_empty() || observation.answer_ip.is_empty() {
            continue;
        }
        let key = DnsDomainKey {
            gateway_id: Arc::from(batch.gateway_id.as_str()),
            client_ip: observation.client_ip.clone(),
            answer_ip: observation.answer_ip.clone(),
        };
        let observed_at = observation.observed_at_unix_ms;
        match cache.entries.get_mut(&key) {
            Some(value) if value.observed_at <= observed_at => {
                value.domain.clone_from(&observation.domain);
                value.observed_at = observed_at;
            }
            Some(_) => {}
            None => {
                cache.entries.insert(
                    key,
                    DnsDomainValue {
                        domain: observation.domain.clone(),
                        observed_at,
                    },
                );
            }
        }
    }
    let oldest = batch.sent_at.saturating_sub(cache.ttl_ms);
    cache.entries.retain(|_, value| value.observed_at >= oldest);
}

#[test]
fn dns_cache_expiration_matches_full_scan_with_out_of_order_batches() {
    let mut optimized = DnsDomainCache {
        ttl_ms: 100,
        ..Default::default()
    };
    let mut original = DnsDomainCache {
        ttl_ms: 100,
        ..Default::default()
    };
    let mut seed = 7123_u64;
    for step in 0..3000_u64 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let sent_at = (step / 3).saturating_sub((seed >> 20) % 50);
        let observation = DnsObservation {
            client_ip: vec![192, 0, 2, (seed % 5) as u8],
            answer_ip: if seed % 41 == 0 {
                vec![]
            } else {
                vec![198, 51, 100, (seed >> 8) as u8]
            },
            domain: if seed % 43 == 0 {
                String::new()
            } else {
                format!("{}.example", seed % 100)
            },
            observed_at_unix_ms: sent_at.saturating_sub((seed >> 16) % 130) + (seed >> 24) % 10,
            ..Default::default()
        };
        let batch = TelemetryBatch {
            gateway_id: format!("gw-{}", seed % 3),
            sent_at,
            dns_observations: vec![observation],
            ..Default::default()
        };
        optimized.observe(&batch);
        legacy_dns_observe(&mut original, &batch);
        assert_eq!(optimized.entries, original.entries, "step {step}");
        assert!(optimized.entries.values().all(|value| {
            optimized
                .oldest_observed_at
                .is_some_and(|oldest| oldest <= value.observed_at)
        }));
    }
    let flush = TelemetryBatch {
        sent_at: 10_000,
        ..Default::default()
    };
    optimized.observe(&flush);
    assert!(optimized.entries.is_empty());
    assert!(optimized.oldest_observed_at.is_none());
}

#[test]
fn dns_cache_refresh_of_oldest_preserves_inclusive_ttl_boundary() {
    let mut cache = DnsDomainCache {
        ttl_ms: 100,
        ..Default::default()
    };
    let batch = |sent_at, observed_at| TelemetryBatch {
        gateway_id: "gw".into(),
        sent_at,
        dns_observations: vec![DnsObservation {
            client_ip: vec![1],
            answer_ip: vec![2],
            domain: "example.org".into(),
            observed_at_unix_ms: observed_at,
            ..Default::default()
        }],
        ..Default::default()
    };
    cache.observe(&batch(100, 100));
    cache.observe(&batch(200, 200));
    cache.observe(&TelemetryBatch {
        sent_at: 250,
        ..Default::default()
    });
    assert_eq!(cache.oldest_observed_at, Some(200));
    cache.observe(&TelemetryBatch {
        sent_at: 300,
        ..Default::default()
    });
    assert_eq!(cache.resolve("gw", &[1], &[2], 300), Some("example.org"));
    cache.observe(&TelemetryBatch {
        sent_at: 301,
        ..Default::default()
    });
    assert!(cache.entries.is_empty());
    assert_eq!(cache.oldest_observed_at, None);
}

#[test]
fn dns_cache_capacity_bounds_entries_and_expires_fallback_window() {
    let mut cache = DnsDomainCache {
        ttl_ms: 100,
        max_entries: 1,
        ..Default::default()
    };
    let observation = |client, answer, sent_at| TelemetryBatch {
        gateway_id: "gw".into(),
        sent_at,
        dns_observations: vec![DnsObservation {
            client_ip: vec![client],
            answer_ip: vec![answer],
            domain: format!("{answer}.example"),
            observed_at_unix_ms: sent_at,
            ..Default::default()
        }],
        ..Default::default()
    };
    cache.observe(&observation(1, 2, 1_000));
    cache.observe(&observation(3, 4, 1_010));
    assert_eq!(cache.entries.len(), 1);
    assert!(cache.has_live_evicted_history());
    cache.observe(&TelemetryBatch {
        sent_at: 1_101,
        ..Default::default()
    });
    assert!(!cache.has_live_evicted_history());
}

#[test]
#[ignore = "manual DNS cache scan benchmark"]
fn dns_cache_idle_scan_benchmark() {
    use std::time::Instant;
    let count: u32 = std::env::var("NETQMON_BENCH_ROWS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(100_000);
    let mut optimized = DnsDomainCache {
        max_entries: usize::try_from(count).unwrap().saturating_add(1),
        ..Default::default()
    };
    let mut original = DnsDomainCache::default();
    let batch = TelemetryBatch {
        gateway_id: "benchmark".into(),
        sent_at: 1_000,
        dns_observations: (0..count)
            .map(|n| DnsObservation {
                client_ip: vec![192, 0, 2, 1],
                answer_ip: n.to_be_bytes().to_vec(),
                domain: format!("host-{n}.example"),
                observed_at_unix_ms: 1_000,
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    };
    #[cfg(feature = "rust-heap-meter")]
    let cache_heap_before = rust_heap_meter::begin();
    optimized.observe(&batch);
    #[cfg(feature = "rust-heap-meter")]
    let cache_heap_bytes = rust_heap_meter::current().saturating_sub(cache_heap_before);
    legacy_dns_observe(&mut original, &batch);
    #[cfg(not(feature = "rust-heap-meter"))]
    let cache_heap_bytes: Option<usize> = None;
    #[cfg(feature = "rust-heap-meter")]
    let cache_heap_bytes = Some(cache_heap_bytes);
    let idle = TelemetryBatch {
        sent_at: 2_000,
        ..Default::default()
    };
    let mut times = [Vec::new(), Vec::new()];
    for iteration in 0..200 {
        for pass in 0..2 {
            let current = (iteration + pass) % 2;
            let start = Instant::now();
            if current == 0 {
                legacy_dns_observe(&mut original, &idle);
            } else {
                optimized.observe(&idle);
            }
            times[current].push(start.elapsed().as_nanos());
        }
    }
    assert_eq!(original.entries, optimized.entries);
    for (name, values) in ["before", "after"].into_iter().zip(&mut times) {
        values.sort_unstable();
        eprintln!(
            "dns_cache_rows={count} cache_heap_bytes={cache_heap_bytes:?} {name} p50_ns={} p95_ns={} p99_ns={}",
            values[100], values[190], values[198]
        );
    }
    // Also measure an actual expiration sweep. Clone outside the timed region
    // and alternate order; half the entries survive the cutoff.
    for (key, value) in &mut original.entries {
        if key.answer_ip[3] % 2 == 0 {
            value.observed_at = 2_000;
        }
    }
    let expiration = TelemetryBatch {
        sent_at: original.ttl_ms + 1_500,
        ..Default::default()
    };
    let mut sweeps = [Vec::new(), Vec::new()];
    for iteration in 0..10 {
        let mut before = DnsDomainCache {
            entries: original.entries.clone(),
            ..Default::default()
        };
        let mut after = DnsDomainCache {
            entries: original.entries.clone(),
            oldest_observed_at: Some(1_000),
            ..Default::default()
        };
        for pass in 0..2 {
            let current = (iteration + pass) % 2;
            let start = Instant::now();
            if current == 0 {
                legacy_dns_observe(&mut before, &expiration);
            } else {
                after.observe(&expiration);
            }
            sweeps[current].push(start.elapsed().as_micros());
        }
        assert_eq!(before.entries, after.entries);
    }
    for (name, values) in ["before", "after"].into_iter().zip(&mut sweeps) {
        values.sort_unstable();
        eprintln!(
            "dns_cache_expiration_rows={count} {name} p50_us={} max_us={}",
            values[5], values[9]
        );
    }
}

fn seed_dns_history(connection: &rusqlite::Connection, batch: &TelemetryBatch) {
    let transaction = connection.unchecked_transaction().unwrap();
    {
        let mut insert = transaction
            .prepare(
                "INSERT INTO dns_observations(gateway_id, client_ip, domain, answer_ip,
                 record_type, ttl, observed_at, expires_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .unwrap();
        for dns in &batch.dns_observations {
            insert
                .execute(rusqlite::params![
                    batch.gateway_id,
                    dns.client_ip,
                    dns.domain,
                    dns.answer_ip,
                    dns.record_type,
                    dns.ttl_seconds,
                    i64::try_from(dns.observed_at_unix_ms).unwrap(),
                    i64::try_from(dns.observed_at_unix_ms).unwrap()
                        + i64::from(dns.ttl_seconds) * 1_000,
                ])
                .unwrap();
        }
    }
    transaction.commit().unwrap();
}

#[test]
#[ignore = "manual file-backed DNS cache fallback benchmark"]
fn file_dns_history_fallback_benchmark() {
    use std::time::Instant;
    let count: u32 = std::env::var("NETQMON_BENCH_ROWS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(1_000);
    assert!((1..=MAX_FLOWS_PER_BATCH as u32).contains(&count));
    let directory = tempfile::tempdir().unwrap();
    let mut sqlite =
        SqliteStorage::open_control_plane(directory.path().join("dns-fallback.db")).unwrap();
    sqlite
        .save_gateway(
            "dns-fallback-benchmark",
            "benchmark",
            "test",
            &[42; 32],
            1_700_000_000_000,
        )
        .unwrap();
    let base = 1_700_000_000_000_u64;
    let dns_batch = TelemetryBatch {
        gateway_id: "dns-fallback-benchmark".to_owned(),
        boot_id: "dns-fallback-benchmark".to_owned(),
        sequence: 1,
        sent_at: base + 1_000,
        dns_observations: (0..count)
            .map(|id| DnsObservation {
                client_ip: (0x0a00_0001_u32 + id).to_be_bytes().to_vec(),
                answer_ip: (0xc633_6400_u32 + id).to_be_bytes().to_vec(),
                domain: format!("host-{id}.example"),
                observed_at_unix_ms: base,
                ttl_seconds: 1,
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    };
    seed_dns_history(sqlite.connection(), &dns_batch);
    sqlite
        .connection()
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
        .unwrap();
    let mut evicted_cache = DnsDomainCache {
        max_entries: 1,
        ..Default::default()
    };
    evicted_cache.observe(&dns_batch);
    assert!(evicted_cache.has_live_evicted_history());
    let cached_domain_cache = DnsDomainCache {
        max_entries: count as usize + 1,
        ..Default::default()
    };
    let mut cached_domain_cache = cached_domain_cache;
    cached_domain_cache.observe(&dns_batch);

    let flow_batch = TelemetryBatch {
        gateway_id: dns_batch.gateway_id.clone(),
        sent_at: base + 20_000,
        flows: (0..count)
            .map(|id| FlowDelta {
                client_ip: (0x0a00_0001_u32 + id).to_be_bytes().to_vec(),
                remote_ip: (0xc633_6400_u32 + id).to_be_bytes().to_vec(),
                protocol: 17,
                remote_port: 443,
                last_seen_unix_ms: base + 20_000,
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    };
    let analyses = vec![
        Some(dpi::SampleAnalysis {
            dpi: Some(dpi::engine::DpiResult {
                protocol: "quic".to_owned(),
                source: "benchmark".to_owned(),
                confidence: 1.0,
                metadata: std::collections::BTreeMap::new(),
            }),
            signatures: Vec::new(),
        });
        count as usize
    ];
    let storage = Storage::sqlite(sqlite);
    let no_domains = vec![None; count as usize];
    let mut cached_times = Vec::new();
    let mut fallback_times = Vec::new();
    for iteration in 0..5 {
        for pass in 0..2 {
            let cached_first = (iteration + pass) % 2 == 0;
            let started = Instant::now();
            let domains = resolve_batch_domains(&storage, &flow_batch).unwrap();
            assert!(domains.iter().all(Option::is_none));
            if cached_first {
                let cached = flow_batch
                    .flows
                    .iter()
                    .map(|flow| {
                        cached_domain_cache
                            .resolve(
                                &flow_batch.gateway_id,
                                &flow.client_ip,
                                &flow.remote_ip,
                                flow.last_seen_unix_ms,
                            )
                            .map(str::to_owned)
                    })
                    .collect::<Vec<_>>();
                assert!(cached.iter().all(Option::is_some));
                cached_times.push(started.elapsed().as_micros());
            } else {
                let fallback = resolve_evicted_dns_domains(
                    &storage,
                    &evicted_cache,
                    &flow_batch,
                    &analyses,
                    &no_domains,
                )
                .unwrap();
                for (index, flow) in flow_batch.flows.iter().enumerate() {
                    let actual = evicted_cache
                        .resolve(
                            &flow_batch.gateway_id,
                            &flow.client_ip,
                            &flow.remote_ip,
                            flow.last_seen_unix_ms,
                        )
                        .map(str::to_owned)
                        .or_else(|| fallback[index].clone());
                    assert_eq!(actual, Some(format!("host-{index}.example")));
                }
                fallback_times.push(started.elapsed().as_micros());
            }
        }
    }
    cached_times.sort_unstable();
    fallback_times.sort_unstable();
    eprintln!(
        "dns_fallback_file rows={count} db_bytes={} wal_bytes={} cache_path_p50_us={} fallback_path_p50_us={} cache_entries={} fallback_entries={}",
        std::fs::metadata(directory.path().join("dns-fallback.db"))
            .unwrap()
            .len(),
        std::fs::metadata(directory.path().join("dns-fallback.db-wal"))
            .map(|metadata| metadata.len())
            .unwrap_or(0),
        cached_times[2],
        fallback_times[2],
        cached_domain_cache.entries.len(),
        evicted_cache.entries.len()
    );
}

#[test]
#[ignore = "manual file-backed DNS cache capacity and memory benchmark"]
fn file_dns_cache_capacity_memory_benchmark() {
    let rows: u64 = std::env::var("NETQMON_BENCH_ROWS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(1_000_000);
    let batch_size = 10_000_u64;
    assert!(rows > 0 && rows <= 10_000_000);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("dns-capacity.db");
    let mut sqlite = SqliteStorage::open_control_plane(&path).unwrap();
    sqlite
        .save_gateway(
            "dns-capacity-benchmark",
            "benchmark",
            "test",
            &[42; 32],
            1_700_000_000_000,
        )
        .unwrap();
    let sqlite_before = sqlite_memory_used_bytes();
    #[cfg(feature = "rust-heap-meter")]
    let heap_before = rust_heap_meter::begin();
    let mut cache = DnsDomainCache::default();
    for sequence in 0..rows.div_ceil(batch_size) {
        let first = sequence * batch_size;
        let count = (rows - first).min(batch_size);
        let sent_at = 1_700_000_000_000_u64 + sequence * 1_000;
        let batch = TelemetryBatch {
            gateway_id: "dns-capacity-benchmark".to_owned(),
            boot_id: "dns-capacity-benchmark".to_owned(),
            sequence: sequence + 1,
            sent_at,
            dns_observations: (first..first + count)
                .map(|id| DnsObservation {
                    client_ip: (0x0a00_0001_u32 + (id % 65_536) as u32)
                        .to_be_bytes()
                        .to_vec(),
                    answer_ip: (0xc633_6400_u32 + id as u32).to_be_bytes().to_vec(),
                    domain: format!("host-{id}.example"),
                    observed_at_unix_ms: sent_at,
                    ttl_seconds: 3_600,
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        cache.observe(&batch);
        seed_dns_history(sqlite.connection(), &batch);
    }
    assert_eq!(
        cache.entries.len(),
        usize::try_from(rows)
            .unwrap()
            .min(DNS_DOMAIN_CACHE_MAX_ENTRIES)
    );
    assert_eq!(
        cache.has_live_evicted_history(),
        rows > DNS_DOMAIN_CACHE_MAX_ENTRIES as u64
    );
    let persisted: i64 = sqlite
        .connection()
        .query_row("SELECT COUNT(*) FROM dns_observations", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(persisted, rows as i64);
    sqlite
        .connection()
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
        .unwrap();
    let sqlite_after = sqlite_memory_used_bytes();
    #[cfg(feature = "rust-heap-meter")]
    let heap_live = rust_heap_meter::current().saturating_sub(heap_before);
    #[cfg(not(feature = "rust-heap-meter"))]
    let heap_live: Option<usize> = None;
    #[cfg(feature = "rust-heap-meter")]
    let heap_live = Some(heap_live);
    #[cfg(feature = "rust-heap-meter")]
    let heap_peak = Some(rust_heap_meter::peak_growth_since(heap_before));
    #[cfg(not(feature = "rust-heap-meter"))]
    let heap_peak: Option<usize> = None;
    eprintln!(
        "dns_cache_capacity_file rows={rows} batches={} cache_entries={} evicted_history={} db_bytes={} wal_bytes={} cache_heap_live_bytes={heap_live:?} heap_peak_growth_bytes={heap_peak:?} sqlite_allocator_before={sqlite_before} sqlite_allocator_after={sqlite_after}",
        rows.div_ceil(batch_size),
        cache.entries.len(),
        cache.has_live_evicted_history(),
        std::fs::metadata(&path).unwrap().len(),
        std::fs::metadata(format!("{}-wal", path.display()))
            .map(|metadata| metadata.len())
            .unwrap_or(0)
    );
}

#[test]
fn dns_history_is_scoped_by_client_and_answer_ip() {
    let batch = TelemetryBatch {
        gateway_id: "gw-test".to_owned(),
        sent_at: 20_000,
        dns_observations: vec![DnsObservation {
            client_ip: vec![192, 168, 2, 88],
            answer_ip: vec![101, 70, 9, 104],
            domain: "api-play.amemv.com".to_owned(),
            observed_at_unix_ms: 1_000,
            ttl_seconds: 10,
            ..Default::default()
        }],
        ..Default::default()
    };
    let mut cache = DnsDomainCache::default();
    cache.observe(&batch);
    assert_eq!(
        cache.resolve("gw-test", &[192, 168, 2, 88], &[101, 70, 9, 104], 20_000),
        Some("api-play.amemv.com")
    );
    assert_eq!(
        cache.resolve("gw-test", &[192, 168, 2, 89], &[101, 70, 9, 104], 20_000),
        None
    );
}

#[test]
fn expired_dns_history_classifies_quic_without_sni() {
    let state = test_state_with_repository_rules();
    let inner = state.lock();
    let mut dns_domains = DnsDomainCache::default();
    dns_domains.observe(&TelemetryBatch {
        gateway_id: "gw-test".to_owned(),
        sent_at: 1_000,
        dns_observations: vec![DnsObservation {
            client_ip: vec![192, 168, 2, 88],
            answer_ip: vec![198, 51, 100, 1],
            domain: "www.youtube.com".to_owned(),
            observed_at_unix_ms: 1_000,
            ttl_seconds: 10,
            ..Default::default()
        }],
        ..Default::default()
    });
    let batch = TelemetryBatch {
        gateway_id: "gw-test".to_owned(),
        sent_at: 20_000,
        flows: vec![FlowDelta {
            client_ip: vec![192, 168, 2, 88],
            remote_ip: vec![198, 51, 100, 1],
            protocol: 17,
            remote_port: 443,
            last_seen_unix_ms: 20_000,
            ..Default::default()
        }],
        ..Default::default()
    };
    let dpi = dpi::engine::DpiResult {
        protocol: "quic".into(),
        source: "ndpi".into(),
        confidence: 1.0,
        metadata: std::collections::BTreeMap::new(),
    };
    let result = classify_batch(
        &inner.storage,
        &inner.classifier,
        inner.geo_provider.as_ref(),
        &mut ServiceBindingCache::default(),
        &dns_domains,
        &mut FaviconEndpointCache::default(),
        &batch,
        &[Some(dpi::SampleAnalysis {
            dpi: Some(dpi),
            signatures: Vec::new(),
        })],
        false,
    )
    .unwrap();
    assert_eq!(result[0].application_id, "youtube");
}

#[test]
fn evicted_dns_cache_history_is_recovered_from_file_database() {
    let directory = tempfile::tempdir().unwrap();
    let state = CollectorState::with_storage(
        ENROLLMENT_TOKEN,
        SqliteStorage::open_control_plane(directory.path().join("dns-history-fallback.db"))
            .unwrap(),
        repository_rule_engine(),
    )
    .unwrap();
    let enrollment = state
        .enroll(&EnrollRequest {
            enrollment_token: ENROLLMENT_TOKEN.to_owned(),
            agent_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            boot_id: "dns-history-fallback".to_owned(),
            gateway_name: "dns-history-fallback".to_owned(),
        })
        .unwrap();
    let base = 1_700_000_000_000_u64;
    let mut dns_domains = DnsDomainCache {
        max_entries: 1,
        ..Default::default()
    };
    for (sequence, client_ip, answer_ip, domain) in [
        (
            1,
            vec![192, 0, 2, 88],
            vec![198, 51, 100, 1],
            "www.youtube.com",
        ),
        (
            2,
            vec![192, 0, 2, 89],
            vec![198, 51, 100, 2],
            "other.example",
        ),
    ] {
        let batch = TelemetryBatch {
            gateway_id: enrollment.gateway_id.clone(),
            boot_id: "dns-history-fallback".to_owned(),
            sequence,
            sent_at: base + sequence * 1_000,
            dns_observations: vec![DnsObservation {
                client_ip,
                answer_ip,
                domain: domain.to_owned(),
                observed_at_unix_ms: base,
                ttl_seconds: 1,
                ..Default::default()
            }],
            ..Default::default()
        };
        dns_domains.observe(&batch);
        seed_dns_history(state.lock().storage.connection(), &batch);
    }
    assert_eq!(dns_domains.entries.len(), 1);
    assert!(dns_domains.has_live_evicted_history());

    let batch = TelemetryBatch {
        gateway_id: enrollment.gateway_id,
        sent_at: base + 20_000,
        flows: vec![FlowDelta {
            client_mac: vec![2, 0, 0, 0, 0, 1],
            client_ip: vec![192, 0, 2, 88],
            remote_ip: vec![198, 51, 100, 1],
            ip_version: 4,
            protocol: 17,
            remote_port: 443,
            client_port: 50_000,
            direction: Direction::Upload as i32,
            first_seen_unix_ms: base + 20_000,
            last_seen_unix_ms: base + 20_000,
            lifecycle: FlowLifecycle::Ended as i32,
            ..Default::default()
        }],
        ..Default::default()
    };
    dns_domains.observe(&batch);
    let query_reader = state
        .query_storage
        .as_ref()
        .unwrap()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .query_reader()
        .unwrap()
        .unwrap();
    let domains = resolve_batch_domains(&query_reader, &batch).unwrap();
    assert_eq!(domains, vec![None]);
    let analyses = vec![Some(dpi::SampleAnalysis {
        dpi: Some(dpi::engine::DpiResult {
            protocol: "quic".to_owned(),
            source: "ndpi".to_owned(),
            confidence: 1.0,
            metadata: std::collections::BTreeMap::new(),
        }),
        signatures: Vec::new(),
    })];
    let recovered =
        resolve_evicted_dns_domains(&query_reader, &dns_domains, &batch, &analyses, &domains)
            .unwrap();
    assert_eq!(recovered, vec![Some("www.youtube.com".to_owned())]);
    let inner = state.lock();
    let attribution = classify_resolved_batch(
        &inner.classifier,
        inner.geo_provider.as_ref(),
        &mut ServiceBindingCache::default(),
        &dns_domains,
        &mut FaviconEndpointCache::default(),
        &batch,
        &analyses,
        false,
        &domains,
        &recovered,
        None,
    )
    .unwrap();
    assert_eq!(attribution[0].application_id, "youtube");
}

#[test]
fn batch_dns_history_overrides_an_older_persisted_observation_after_eviction() {
    let directory = tempfile::tempdir().unwrap();
    let mut sqlite =
        SqliteStorage::open_control_plane(directory.path().join("dns-batch-history.db")).unwrap();
    let gateway_id = "dns-batch-history";
    sqlite
        .save_gateway(gateway_id, "router", "test", &[17; 32], 1_700_000_000_000)
        .unwrap();
    let base = 1_700_000_000_000_u64;
    let old_dns_batch = TelemetryBatch {
        gateway_id: gateway_id.to_owned(),
        boot_id: "dns-batch-history".to_owned(),
        sequence: 1,
        sent_at: base + 1_000,
        dns_observations: vec![DnsObservation {
            client_ip: vec![192, 0, 2, 88],
            answer_ip: vec![198, 51, 100, 88],
            domain: "old.example".to_owned(),
            observed_at_unix_ms: base,
            ttl_seconds: 1,
            ..Default::default()
        }],
        ..Default::default()
    };
    seed_dns_history(sqlite.connection(), &old_dns_batch);

    let mut dns_domains = DnsDomainCache {
        max_entries: 1,
        ..Default::default()
    };
    dns_domains.observe(&TelemetryBatch {
        gateway_id: gateway_id.to_owned(),
        sent_at: base + 5_000,
        dns_observations: vec![
            DnsObservation {
                client_ip: vec![192, 0, 2, 90],
                answer_ip: vec![198, 51, 100, 90],
                domain: "unrelated-a.example".to_owned(),
                observed_at_unix_ms: base + 4_000,
                ttl_seconds: 60,
                ..Default::default()
            },
            DnsObservation {
                client_ip: vec![192, 0, 2, 91],
                answer_ip: vec![198, 51, 100, 91],
                domain: "unrelated-b.example".to_owned(),
                observed_at_unix_ms: base + 4_000,
                ttl_seconds: 60,
                ..Default::default()
            },
        ],
        ..Default::default()
    });
    assert!(dns_domains.has_live_evicted_history());

    let batch = TelemetryBatch {
        gateway_id: gateway_id.to_owned(),
        sent_at: base + 20_000,
        flows: vec![FlowDelta {
            client_ip: vec![192, 0, 2, 88],
            remote_ip: vec![198, 51, 100, 88],
            protocol: 17,
            remote_port: 443,
            last_seen_unix_ms: base + 20_000,
            ..Default::default()
        }],
        dns_observations: vec![DnsObservation {
            client_ip: vec![192, 0, 2, 88],
            answer_ip: vec![198, 51, 100, 88],
            domain: "new.example".to_owned(),
            observed_at_unix_ms: base + 15_000,
            ttl_seconds: 60,
            ..Default::default()
        }],
        ..Default::default()
    };
    let analyses = vec![Some(dpi::SampleAnalysis {
        dpi: Some(dpi::engine::DpiResult {
            protocol: "quic".to_owned(),
            source: "test".to_owned(),
            confidence: 1.0,
            metadata: std::collections::BTreeMap::new(),
        }),
        signatures: Vec::new(),
    })];
    let storage = Storage::sqlite(sqlite);
    let recovered =
        resolve_evicted_dns_domains(&storage, &dns_domains, &batch, &analyses, &[None]).unwrap();
    assert_eq!(recovered, vec![Some("new.example".to_owned())]);
}

#[test]
fn ambiguous_high_confidence_application_signatures_fall_back_to_default() {
    use crate::dpi::SignatureApplicationMatch;

    let signatures = vec![
        SignatureApplicationMatch {
            application_id: "netqmon_qos_test".to_owned(),
            confidence: 0.99,
            signature_hits: 1,
        },
        SignatureApplicationMatch {
            application_id: "netqmon_qos_ambiguous".to_owned(),
            confidence: 0.99,
            signature_hits: 1,
        },
    ];
    assert_eq!(
        ambiguous_signature_application_ids(&signatures),
        ["netqmon_qos_ambiguous", "netqmon_qos_test"]
    );

    let same_application = vec![
        SignatureApplicationMatch {
            application_id: "netqmon_qos_test".to_owned(),
            confidence: 0.99,
            signature_hits: 1,
        },
        SignatureApplicationMatch {
            application_id: "netqmon_qos_test".to_owned(),
            confidence: 0.95,
            signature_hits: 1,
        },
    ];
    assert!(ambiguous_signature_application_ids(&same_application).is_empty());

    let low_confidence_collision = vec![
        SignatureApplicationMatch {
            application_id: "netqmon_qos_test".to_owned(),
            confidence: 0.99,
            signature_hits: 1,
        },
        SignatureApplicationMatch {
            application_id: "weak_candidate".to_owned(),
            confidence: 0.79,
            signature_hits: 1,
        },
    ];
    assert!(ambiguous_signature_application_ids(&low_confidence_collision).is_empty());
}

#[test]
fn lifecycle_without_new_evidence_keeps_a_flow_verdict_but_end_revokes_it() {
    let service = policy::PolicyService::open_in_memory().unwrap();
    let hub = PolicyHub::new();
    let bundle = hub.refresh_gateway(&service, "gw-test", false).unwrap();
    let epoch = bundle.frame.snapshot_identity().unwrap().1.to_owned();
    let session = hub.register("gw-test").unwrap();
    let now = policy::push::now_ms();
    let flow_id = "00000000000000000000000000000001";
    hub.queue_flow_command(PolicyWireFrame::FlowCommand {
        wire_version: POLICY_WIRE_VERSION,
        gateway_id: "gw-test".to_owned(),
        boot_id: "boot-test".to_owned(),
        controller_epoch: epoch,
        config_revision: 0,
        command_id: uuid::Uuid::new_v4().to_string(),
        policy_flow_id: flow_id.to_owned(),
        operation: FlowCommandOperation::Upsert,
        verdict: Some(FlowVerdict::Block),
        policy_ids: vec!["00000000-0000-4000-8000-000000000001".to_owned()],
        issued_at_ms: now,
        expires_at_ms: now + 120_000,
    })
    .unwrap();
    assert!(
        hub.take_flow_command(&session, 0, Some("boot-test"))
            .is_some()
    );
    let mut batch = TelemetryBatch {
        gateway_id: "gw-test".to_owned(),
        boot_id: "boot-test".to_owned(),
        flows: vec![FlowDelta {
            policy_flow_id: flow_id.to_owned(),
            lifecycle: FlowLifecycle::Idle as i32,
            scope: FlowScope::Internet as i32,
            client_mac: vec![2, 0, 0, 0, 1, 35],
            protocol: 6,
            ..Default::default()
        }],
        ..Default::default()
    };
    for lifecycle in [FlowLifecycle::Active, FlowLifecycle::Idle] {
        batch.flows[0].lifecycle = lifecycle as i32;
        queue_policy_flow_decisions(&hub, &batch, &[FlowAttribution::default()]);
        assert!(
            hub.take_flow_command(&session, 0, Some("boot-test"))
                .is_none()
        );
    }
    batch.flows[0].lifecycle = FlowLifecycle::Ended as i32;
    queue_policy_flow_decisions(&hub, &batch, &[FlowAttribution::default()]);
    assert!(matches!(
        hub.take_flow_command(&session, 0, Some("boot-test")),
        Some(PolicyWireFrame::FlowCommand {
            operation: FlowCommandOperation::Revoke,
            ..
        })
    ));
}

#[cfg(feature = "storage-v2")]
#[test]
fn late_dpi_recovers_exact_client_context_and_queues_block() {
    let state = test_state_with_repository_rules();
    let gateway = "gw-late";
    let mac = vec![2, 0, 0, 0, 1, 35];
    let spec = serde_json::from_value(serde_json::json!({
        "schema_version": 1, "gateway_id": gateway, "name": "Block YouTube", "description": "", "enabled": true, "priority": 500,
        "selectors": {"clients": ["02:00:00:00:01:23"], "applications": ["youtube"], "categories": [], "min_application_confidence": 0.85},
        "network": {"scope": "internet", "direction": "both"},
        "action": {"type": "block", "download_bps": null, "upload_bps": null}, "schedule": null
    })).unwrap();
    state.policy_service.create(&spec, "admin", 0).unwrap();
    let bundle = state
        .policy_hub
        .refresh_gateway(&state.policy_service, gateway, false)
        .unwrap();
    let session = state.policy_hub.register(gateway).unwrap();
    state.policy_hub.record_flow_capabilities(
        &session,
        bundle.frame.snapshot_identity().unwrap().2,
        &netqmon_protocol::policy::PolicyCapabilities {
            application_block: netqmon_protocol::policy::PolicyCapability::Degraded,
            ..netqmon_protocol::policy::PolicyCapabilities::unsupported()
        },
    );
    let flow = FlowDelta {
        ip_version: 4,
        protocol: 6,
        client_ip: vec![192, 0, 2, 1],
        client_port: 50_000,
        remote_ip: vec![198, 51, 100, 1],
        remote_port: 443,
        client_mac: mac,
        scope: FlowScope::Internet as i32,
        lifecycle: FlowLifecycle::Active as i32,
        direction: Direction::Upload as i32,
        packets: 3,
        upload_bytes: 500,
        first_seen_unix_ms: 1_000,
        last_seen_unix_ms: 1_100,
        policy_flow_id: "00000000000000000000000000000001".into(),
        ..Default::default()
    };
    let batch = TelemetryBatch {
        gateway_id: gateway.into(),
        boot_id: "boot-late".into(),
        flows: vec![flow.clone()],
        ..Default::default()
    };
    state
        .lock()
        .policy_flow_contexts
        .observe(&batch, std::time::Instant::now());
    let mut sample = dpi::CachedResult::for_test(
        gateway.into(),
        batch.boot_id.clone(),
        netqmon_protocol::v1::FlowSampleKey {
            ip_version: 4,
            protocol: 6,
            client_ip: flow.client_ip.clone(),
            client_port: flow.client_port,
            remote_ip: flow.remote_ip.clone(),
            remote_port: flow.remote_port,
            first_seen_unix_ms: 1_000,
        },
        1_100,
        Some(dpi::engine::DpiResult {
            protocol: "tls".into(),
            confidence: 1.0,
            source: "ndpi".into(),
            metadata: std::collections::BTreeMap::from([(
                "hostname".into(),
                "www.youtube.com".into(),
            )]),
        }),
    );
    sample.policy_flow_ids.push(flow.policy_flow_id.clone());
    let decisions = apply_sample_result(&mut state.lock(), &sample).unwrap();
    assert_eq!(decisions.len(), 1);
    assert_eq!(decisions[0].1.application_id, "youtube");
    queue_policy_flow_decisions(
        &state.policy_hub,
        &decisions[0].0,
        std::slice::from_ref(&decisions[0].1),
    );
    assert!(
        matches!(state.policy_hub.take_flow_command(&session, 1, Some("boot-late")), Some(PolicyWireFrame::FlowCommand {
        operation: FlowCommandOperation::Upsert, verdict: Some(FlowVerdict::Block), policy_flow_id, ..
    }) if policy_flow_id == flow.policy_flow_id)
    );
    sample.boot = "another-boot".into();
    assert!(
        apply_sample_result(&mut state.lock(), &sample)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn policy_revision_re_evaluates_active_flow_with_allow_and_keeps_matching_limit() {
    use netqmon_protocol::policy::{PolicyCapabilities, PolicyCapability};

    let service = policy::PolicyService::open_in_memory().unwrap();
    let gateway = "gw-flow-revision";
    let mac = "02:00:00:00:01:23";
    let block = serde_json::from_value(serde_json::json!({
        "schema_version": 1,
        "gateway_id": gateway,
        "name": "Block target app",
        "description": "",
        "enabled": true,
        "priority": 20,
        "selectors": {"clients": [mac], "applications": ["netqmon_qos_test"],
            "categories": [], "min_application_confidence": 0.95},
        "network": {"scope": "internet", "direction": "both"},
        "action": {"type": "block", "download_bps": null, "upload_bps": null},
        "schedule": null
    }))
    .unwrap();
    let block = service.create(&block, "test", 0).unwrap();
    let limit = serde_json::from_value(serde_json::json!({
        "schema_version": 1,
        "gateway_id": gateway,
        "name": "Limit target app",
        "description": "",
        "enabled": true,
        "priority": 50,
        "selectors": {"clients": [mac], "applications": ["netqmon_qos_test"],
            "categories": [], "min_application_confidence": 0.95},
        "network": {"scope": "internet", "direction": "both"},
        "action": {"type": "limit", "download_bps": 4_000_000, "upload_bps": 2_000_000},
        "schedule": null
    }))
    .unwrap();
    let limit_mutation = service.create(&limit, "test", block.revision).unwrap();
    let limit_revision = limit_mutation.revision;
    let limit = limit_mutation.policy.unwrap();

    let hub = PolicyHub::new();
    let bundle = hub.refresh_gateway(&service, gateway, false).unwrap();
    let revision = bundle.frame.snapshot_identity().unwrap().2;
    let session = hub.register(gateway).unwrap();
    let capabilities = PolicyCapabilities {
        application_block: PolicyCapability::Supported,
        application_limit: PolicyCapability::Supported,
        ..PolicyCapabilities::unsupported()
    };
    hub.record_flow_capabilities(&session, revision, &capabilities);

    let flow_id = "000000000000000000000000000000af";
    let flow = FlowDelta {
        ip_version: 4,
        protocol: 6,
        client_ip: vec![192, 0, 2, 1],
        client_port: 50_000,
        remote_ip: vec![198, 51, 100, 1],
        remote_port: 443,
        client_mac: vec![2, 0, 0, 0, 1, 35],
        scope: FlowScope::Internet as i32,
        lifecycle: FlowLifecycle::Active as i32,
        direction: Direction::Upload as i32,
        packets: 3,
        upload_bytes: 500,
        first_seen_unix_ms: 1_000,
        last_seen_unix_ms: 1_100,
        policy_flow_id: flow_id.to_owned(),
        ..Default::default()
    };
    let batch = TelemetryBatch {
        gateway_id: gateway.to_owned(),
        boot_id: "boot-flow-revision".to_owned(),
        flows: vec![flow],
        ..Default::default()
    };
    queue_policy_flow_decisions(
        &hub,
        &batch,
        &[strong_self_host_attribution("netqmon_qos_test")],
    );
    assert!(matches!(
        hub.take_flow_command(&session, revision, Some("boot-flow-revision")),
        Some(PolicyWireFrame::FlowCommand {
            policy_flow_id,
            verdict: Some(FlowVerdict::Block),
            ..
        }) if policy_flow_id == flow_id
    ));

    let allow = serde_json::from_value(serde_json::json!({
        "schema_version": 1,
        "gateway_id": gateway,
        "name": "Allow target app",
        "description": "",
        "enabled": true,
        "priority": 10,
        "selectors": {"clients": [mac], "applications": ["netqmon_qos_test"],
            "categories": [], "min_application_confidence": 0.95},
        "network": {"scope": "internet", "direction": "both"},
        "action": {"type": "allow", "download_bps": null, "upload_bps": null},
        "schedule": null
    }))
    .unwrap();
    let allow = service
        .create(&allow, "test", limit_revision)
        .unwrap()
        .policy
        .unwrap();
    let bundle = hub.refresh_gateway(&service, gateway, false).unwrap();
    let next_revision = bundle.frame.snapshot_identity().unwrap().2;
    hub.record_flow_capabilities(&session, next_revision, &capabilities);
    let re_evaluated = hub
        .take_flow_command(&session, next_revision, Some("boot-flow-revision"))
        .unwrap();
    assert!(matches!(
        re_evaluated,
        PolicyWireFrame::FlowCommand {
            operation: FlowCommandOperation::Upsert,
            policy_flow_id,
            verdict: Some(FlowVerdict::Shape),
            ref policy_ids,
            config_revision,
            ..
        } if policy_flow_id == flow_id && policy_ids == &[limit.id.clone()] && config_revision == next_revision
    ));

    let PolicyWireFrame::PolicySnapshot { policies, .. } = &bundle.frame else {
        unreachable!();
    };
    let preview = policy::evaluate_preview(
        &policy::PolicyPreviewRequest {
            gateway_id: gateway.to_owned(),
            client_mac: mac.to_owned(),
            application_id: "netqmon_qos_test".to_owned(),
            category_id: "streaming".to_owned(),
            application_confidence: 0.99,
            scope: "internet".to_owned(),
            at_ms: policy::push::now_ms(),
        },
        policies,
        true,
        true,
    );
    assert_eq!(preview.selected_block_verdict, "allow");
    assert!(
        preview
            .matched_policies
            .iter()
            .any(|row| row.policy_id == allow.id && row.selected)
    );
    assert!(
        preview
            .active_limits
            .iter()
            .any(|row| row.policy_id == limit.id && row.status == "supported")
    );
}

fn strong_self_host_attribution(application_id: &str) -> FlowAttribution {
    FlowAttribution {
        organization_id: "self_host_org".to_owned(),
        application_id: application_id.to_owned(),
        category_id: "streaming".to_owned(),
        application_confidence: 0.99,
        confidence: 0.99,
        reason: format!("domain_exact:{application_id}.home.arpa"),
        evidence_json: format!(
            r#"[{{"type":"self_host_application","value":"{application_id}","source":"rule","weight":0.99}}]"#
        ),
        ..FlowAttribution::default()
    }
}

#[test]
fn initial_allow_and_limit_evaluation_sends_shape_for_the_active_limit() {
    use netqmon_protocol::policy::{PolicyCapabilities, PolicyCapability};

    let service = policy::PolicyService::open_in_memory().unwrap();
    let gateway = "gw-allow-limit-initial";
    let mac = "02:00:00:00:01:23";
    let create = |name: &str, priority: u16, action: serde_json::Value| {
        serde_json::from_value(serde_json::json!({
            "schema_version":1,"gateway_id":gateway,"name":name,"description":"",
            "enabled":true,"priority":priority,
            "selectors":{"clients":[mac],"applications":["netqmon_qos_test"],
                "categories":[],"min_application_confidence":0.95},
            "network":{"scope":"internet","direction":"both"},
            "action":action,"schedule":null
        }))
        .unwrap()
    };
    let block = service
        .create(
            &create(
                "Block app",
                20,
                serde_json::json!({
            "type":"block","download_bps":null,"upload_bps":null}),
            ),
            "test",
            0,
        )
        .unwrap()
        .policy
        .unwrap();
    let limit = service
        .create(
            &create(
                "Limit app",
                50,
                serde_json::json!({
            "type":"limit","download_bps":4_000_000,"upload_bps":2_000_000}),
            ),
            "test",
            1,
        )
        .unwrap()
        .policy
        .unwrap();
    let allow = service
        .create(
            &create(
                "Allow app",
                10,
                serde_json::json!({
            "type":"allow","download_bps":null,"upload_bps":null}),
            ),
            "test",
            2,
        )
        .unwrap()
        .policy
        .unwrap();

    let hub = PolicyHub::new();
    let bundle = hub.refresh_gateway(&service, gateway, false).unwrap();
    let revision = bundle.frame.snapshot_identity().unwrap().2;
    let session = hub.register(gateway).unwrap();
    hub.record_flow_capabilities(
        &session,
        revision,
        &PolicyCapabilities {
            application_block: PolicyCapability::Supported,
            application_limit: PolicyCapability::Supported,
            ..PolicyCapabilities::unsupported()
        },
    );
    let flow = FlowDelta {
        ip_version: 4,
        protocol: 6,
        client_ip: vec![192, 0, 2, 2],
        client_port: 48_016,
        remote_ip: vec![203, 0, 113, 9],
        remote_port: 7_000,
        client_mac: vec![2, 0, 0, 0, 1, 35],
        scope: FlowScope::Internet as i32,
        lifecycle: FlowLifecycle::Active as i32,
        direction: Direction::Download as i32,
        packets: 3,
        download_bytes: 1_024,
        first_seen_unix_ms: 1_000,
        last_seen_unix_ms: 1_100,
        policy_flow_id: "000000000000000000000000000000af".to_owned(),
        ..Default::default()
    };
    let batch = TelemetryBatch {
        gateway_id: gateway.to_owned(),
        boot_id: "boot-allow-limit-initial".to_owned(),
        flows: vec![flow.clone()],
        ..Default::default()
    };

    queue_policy_flow_decisions(
        &hub,
        &batch,
        &[strong_self_host_attribution("netqmon_qos_test")],
    );

    assert!(matches!(
        hub.take_flow_command(&session, revision, Some("boot-allow-limit-initial")),
        Some(PolicyWireFrame::FlowCommand {
            operation:FlowCommandOperation::Upsert,
            policy_flow_id,
            verdict:Some(FlowVerdict::Shape),
            ref policy_ids,
            ..
        }) if policy_flow_id == flow.policy_flow_id && policy_ids == &[limit.id.clone()]
    ));
    let PolicyWireFrame::PolicySnapshot { policies, .. } = &bundle.frame else {
        unreachable!();
    };
    let preview = policy::evaluate_preview(
        &policy::PolicyPreviewRequest {
            gateway_id: gateway.to_owned(),
            client_mac: mac.to_owned(),
            application_id: "netqmon_qos_test".to_owned(),
            category_id: "streaming".to_owned(),
            application_confidence: 0.99,
            scope: "internet".to_owned(),
            at_ms: policy::push::now_ms(),
        },
        policies,
        true,
        true,
    );
    assert_eq!(preview.selected_block_verdict, "allow");
    assert!(
        preview
            .matched_policies
            .iter()
            .any(|row| row.policy_id == allow.id && row.selected)
    );
    assert!(
        preview
            .matched_policies
            .iter()
            .any(|row| row.policy_id == block.id)
    );
    assert!(
        preview
            .active_limits
            .iter()
            .any(|row| row.policy_id == limit.id && row.status == "supported")
    );
}

#[test]
fn service_binding_reuses_full_endpoint_but_never_reverse_proxy_socket() {
    let mut cache = ServiceBindingCache {
        entries: HashMap::new(),
        generation: None,
        ttl_ms: 60_000,
        max_entries: 16,
    };
    let endpoint = ServiceBindingKey {
        ip: "192.0.2.31".parse().unwrap(),
        protocol: 6,
        port: 8096,
    };
    let mut strong = strong_self_host_attribution("jellyfin");
    cache.apply(endpoint.clone(), None, 1_000, &mut strong);
    let mut unknown = FlowAttribution::default();
    cache.apply(endpoint, None, 2_000, &mut unknown);
    assert_eq!(unknown.application_id, "jellyfin");
    assert!(attribution_has_evidence(&unknown, "service_binding"));

    let proxy = ServiceBindingKey {
        ip: "192.0.2.20".parse().unwrap(),
        protocol: 6,
        port: 443,
    };
    let mut proxy_strong = strong_self_host_attribution("jellyfin");
    cache.apply(proxy.clone(), None, 3_000, &mut proxy_strong);
    let mut proxy_unknown = FlowAttribution::default();
    cache.apply(proxy, None, 4_000, &mut proxy_unknown);
    assert_eq!(proxy_unknown.application_id, "unknown");
}

fn service_binding_rule_context(rule_generation: u64) -> RuleContext {
    RuleContext {
        instance_id: "inst".into(),
        rule_generation,
        entitlement_epoch: 0,
        rule_version: "v1".into(),
        rule_revision: "r1".into(),
        edition: "community".into(),
    }
}

#[test]
fn service_binding_cache_invalidates_on_rule_generation_change() {
    let mut cache = ServiceBindingCache::default();
    let ctx1 = service_binding_rule_context(1);
    let ctx2 = service_binding_rule_context(2);
    cache.observe_generation(Some(&ctx1));
    let endpoint = ServiceBindingKey {
        ip: "192.0.2.31".parse().unwrap(),
        protocol: 6,
        port: 8096,
    };
    cache.apply(
        endpoint,
        None,
        1_000,
        &mut strong_self_host_attribution("jellyfin"),
    );
    assert!(!cache.entries.is_empty());

    cache.observe_generation(Some(&ctx2));
    assert!(cache.entries.is_empty());
}

#[test]
fn service_binding_cache_keeps_entries_within_same_generation() {
    let mut cache = ServiceBindingCache::default();
    let ctx = service_binding_rule_context(1);
    cache.observe_generation(Some(&ctx));
    let endpoint = ServiceBindingKey {
        ip: "192.0.2.31".parse().unwrap(),
        protocol: 6,
        port: 8096,
    };
    cache.apply(
        endpoint.clone(),
        None,
        1_000,
        &mut strong_self_host_attribution("jellyfin"),
    );

    cache.observe_generation(Some(&ctx));
    assert!(cache.entries.contains_key(&endpoint));
}

fn seed_favicon_endpoint_cache(cache: &mut FaviconEndpointCache) -> ServiceBindingKey {
    let endpoint = ServiceBindingKey {
        ip: "192.168.2.31".parse().unwrap(),
        protocol: 6,
        port: 8096,
    };
    cache.identities.insert(
        endpoint.clone(),
        FaviconEndpointIdentity {
            application_id: "selfhost_jellyfin".to_owned(),
            organization_id: "jellyfin".to_owned(),
            traffic_class: "video".to_owned(),
            evidence_json: "[]".to_owned(),
            expires_at: 2_000,
        },
    );
    cache
        .outstanding
        .insert("7-1".to_owned(), (endpoint.clone(), 1_000));
    cache.last_requested.insert(endpoint.clone(), 1_000);
    endpoint
}

#[test]
fn favicon_endpoint_cache_invalidates_on_rule_generation_change() {
    let mut cache = FaviconEndpointCache::default();
    let ctx1 = service_binding_rule_context(1);
    let ctx2 = service_binding_rule_context(2);
    cache.observe_generation(Some(&ctx1));
    let endpoint = seed_favicon_endpoint_cache(&mut cache);
    assert!(cache.identities.contains_key(&endpoint));

    cache.observe_generation(Some(&ctx2));
    assert!(cache.identities.is_empty());
    assert!(cache.outstanding.is_empty());
    assert!(cache.last_requested.is_empty());
}

#[test]
fn favicon_endpoint_cache_keeps_entries_within_same_generation() {
    let mut cache = FaviconEndpointCache::default();
    let ctx = service_binding_rule_context(1);
    cache.observe_generation(Some(&ctx));
    let endpoint = seed_favicon_endpoint_cache(&mut cache);

    cache.observe_generation(Some(&ctx));
    assert!(cache.identities.contains_key(&endpoint));
    assert!(cache.outstanding.contains_key("7-1"));
    assert!(cache.last_requested.contains_key(&endpoint));
}

#[test]
fn collector_schedules_and_accepts_favicon_probe_identity() {
    let mut cache = FaviconEndpointCache::default();
    let flow = FlowDelta {
        protocol: 6,
        remote_ip: vec![192, 168, 2, 31],
        remote_port: 8096,
        ..Default::default()
    };
    let batch = TelemetryBatch {
        sequence: 7,
        flows: vec![flow],
        ..Default::default()
    };
    let requests = cache.schedule(&batch, &[FlowAttribution::default()], 1_000);
    assert_eq!(requests.len(), 1);
    let digest = "2d01a6171b7ef8ffb8d1f6f9c24a9b9dc8c0186c6fbd653760ff7a34b626f8e8";
    let sha256 = digest
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();
    cache.observe_results(
        &repository_rule_engine(),
        &TelemetryBatch {
            sent_at: 2_000,
            probe_results: vec![ProbeResult {
                request_id: requests[0].request_id.clone(),
                observed_at_unix_ms: 2_000,
                outcome: Some(ProbeOutcome::Favicon(FaviconProbeResult {
                    target_ip: vec![192, 168, 2, 31],
                    port: 8096,
                    sha256: vec![sha256],
                })),
                status: "ok".to_owned(),
            }],
            ..Default::default()
        },
    );
    let identity = cache
        .identity(
            &ServiceBindingKey {
                ip: "192.168.2.31".parse().unwrap(),
                protocol: 6,
                port: 8096,
            },
            2_000,
        )
        .unwrap();
    assert_eq!(identity.application_id, "selfhost_jellyfin");
}

fn test_state() -> CollectorState {
    CollectorState::new(ENROLLMENT_TOKEN)
}

#[test]
fn configured_wal_checkpoint_uses_independent_connection_and_preserves_data() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("collector-wal-checkpoint.db");
    let sqlite = SqliteStorage::open_control_plane(&path).unwrap();
    sqlite
        .connection()
        .execute_batch(
            "PRAGMA wal_autocheckpoint=0;
             CREATE TABLE checkpoint_fixture(payload BLOB NOT NULL);
             WITH RECURSIVE n(i) AS (
                 VALUES(1) UNION ALL SELECT i + 1 FROM n WHERE i < 1024
             )
             INSERT INTO checkpoint_fixture(payload)
             SELECT randomblob(4096) FROM n;",
        )
        .unwrap();
    let mut wal_path = path.as_os_str().to_os_string();
    wal_path.push("-wal");
    assert!(std::fs::metadata(&wal_path).unwrap().len() >= 32 * 1024);

    let state =
        CollectorState::with_storage(ENROLLMENT_TOKEN, sqlite, repository_rule_engine()).unwrap();
    state.checkpoint_sqlite_wal_if_larger_than(32 * 1024);
    drop(state);
    assert_eq!(
        std::fs::metadata(&wal_path)
            .map(|metadata| metadata.len())
            .unwrap_or(0),
        0
    );

    let reopened = SqliteStorage::open_control_plane(&path).unwrap();
    let count: i64 = reopened
        .connection()
        .query_row("SELECT COUNT(*) FROM checkpoint_fixture", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(count, 1024);
}

fn repository_rule_engine() -> crate::classifier::ClassifierHandle {
    crate::classifier::ClassifierHandle::test_default()
}

fn test_state_with_repository_rules() -> CollectorState {
    CollectorState::with_storage(
        ENROLLMENT_TOKEN,
        SqliteStorage::open_control_plane_in_memory().unwrap(),
        repository_rule_engine(),
    )
    .unwrap()
}

#[cfg(feature = "storage-v2")]
fn unavailable_classifier_state() -> CollectorState {
    CollectorState::with_storage(
        ENROLLMENT_TOKEN,
        SqliteStorage::open_control_plane_in_memory().unwrap(),
        crate::classifier::ClassifierHandle::connect(PathBuf::from(
            "/missing/netqmon-classifierd.sock",
        ))
        .unwrap(),
    )
    .unwrap()
}

fn enrollment_request(token: &str) -> Request<Body> {
    let request = EnrollRequest {
        enrollment_token: token.to_owned(),
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        boot_id: "boot-1".to_owned(),
        gateway_name: "test-gateway".to_owned(),
    };
    Request::builder()
        .method("POST")
        .uri("/v1/ingest/enroll")
        .header(CONTENT_TYPE, "application/x-protobuf")
        .body(Body::from(request.encode_to_vec()))
        .unwrap()
}

async fn enroll_agent(router: &Router) -> EnrollResponse {
    let response = router
        .clone()
        .oneshot(enrollment_request(ENROLLMENT_TOKEN))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 4096).await.unwrap();
    EnrollResponse::decode(body).unwrap()
}

#[cfg(feature = "storage-v2")]
fn query_state() -> CollectorState {
    let state = test_state_with_repository_rules();
    let enrollment = state
        .enroll(&EnrollRequest {
            enrollment_token: ENROLLMENT_TOKEN.to_owned(),
            agent_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            boot_id: "boot-query".to_owned(),
            gateway_name: "query-router".to_owned(),
        })
        .unwrap();
    let timestamp = 1_700_000_000_000;
    let batch = TelemetryBatch {
        gateway_id: enrollment.gateway_id,
        boot_id: "boot-query".to_owned(),
        sequence: 1,
        sent_at: timestamp,
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        device_observations: vec![netqmon_protocol::v1::DeviceObservation {
            mac: vec![2, 0, 0, 0, 0, 1],
            ip: vec![192, 0, 2, 10],
            hostname: "laptop".to_owned(),
            last_seen_unix_ms: timestamp,
            dhcp: None,
        }],
        flows: vec![FlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: vec![192, 0, 2, 10],
            client_port: 50_000,
            remote_ip: vec![198, 51, 100, 1],
            remote_port: 443,
            direction: Direction::Upload as i32,
            upload_bytes: 100,
            download_bytes: 50,
            packets: 3,
            first_seen_unix_ms: timestamp,
            last_seen_unix_ms: timestamp,
            lifecycle: FlowLifecycle::Ended as i32,
            client_mac: vec![2, 0, 0, 0, 0, 1],
            scope: FlowScope::Internet as i32,
            path_type: PathType::Forwarded as i32,
            nat: NatType::Snat as i32,
            source_segment: "192.0.2.0/24".to_owned(),
            destination_segment: "internet".to_owned(),
            ..FlowDelta::default()
        }],
        health: Some(AgentHealth {
            observed_at_unix_ms: timestamp,
            uptime_seconds: 3_600,
            dropped_batches: 2,
            dns_dropped_events: 1,
            tracked_flows: 1,
            kernel_version: "6.6.73".to_owned(),
            openwrt_version: "24.10.0".to_owned(),
            hardware_flow_offload: OffloadStatus::Enabled as i32,
            capture_interface: "br-lan".to_owned(),
            interface_counter_sanity: CounterSanityStatus::Ok as i32,
            ..AgentHealth::default()
        }),
        ..TelemetryBatch::default()
    };
    assert_eq!(
        state.accept_batch(&batch).unwrap(),
        BatchDisposition::Accepted
    );
    state
        .lock()
        .realtime
        .publish_pending(tokio::time::Instant::now());
    state
}

fn sample_batch(gateway_id: &str, sequence: u64) -> TelemetryBatch {
    TelemetryBatch {
        gateway_id: gateway_id.to_owned(),
        boot_id: "boot-1".to_owned(),
        sequence,
        sent_at: 1_700_000_000_000 + sequence,
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        flows: vec![FlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: vec![192, 0, 2, 10],
            client_port: 50_000,
            remote_ip: vec![198, 51, 100, 1],
            remote_port: 443,
            direction: Direction::Upload.into(),
            scope: FlowScope::Internet.into(),
            first_seen_unix_ms: 1_700_000_000_000,
            last_seen_unix_ms: 1_700_000_000_000 + sequence,
            upload_bytes: 100,
            download_bytes: 50,
            ..FlowDelta::default()
        }],
        ..TelemetryBatch::default()
    }
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn discovery_only_device_accumulates_evidence_and_field_confidence() {
    let state = test_state_with_repository_rules();
    let enrollment = state
        .enroll(&EnrollRequest {
            enrollment_token: ENROLLMENT_TOKEN.to_owned(),
            agent_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            boot_id: "discovery-boot".to_owned(),
            gateway_name: "router".to_owned(),
        })
        .unwrap();
    for sequence in 1..=2 {
        let observed_at = 1_700_000_000_000 + sequence;
        let batch = TelemetryBatch {
            gateway_id: enrollment.gateway_id.clone(),
            boot_id: "discovery-boot".to_owned(),
            sequence,
            sent_at: observed_at,
            agent_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            device_discovery_observations: vec![DeviceDiscoveryObservation {
                mac: vec![0, 1, 2, 3, 4, 5],
                ip: vec![192, 0, 2, 50],
                protocol: "mdns".to_owned(),
                service: "_ipp._tcp.local".to_owned(),
                instance: "Office Printer._ipp._tcp.local".to_owned(),
                hostname: "printer.local".to_owned(),
                port: 631,
                attributes: [("md".to_owned(), "LaserJet".to_owned())].into(),
                observed_at_unix_ms: observed_at,
            }],
            ..TelemetryBatch::default()
        };
        assert_eq!(
            state.accept_batch(&batch).unwrap(),
            BatchDisposition::Accepted
        );
    }

    let response = internal_router(state)
        .oneshot(
            Request::builder()
                .uri("/internal/clients?limit=10")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 65536).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(json["data"][0]["last_traffic_seen"].is_null());
    let identity = &json["data"][0]["identity"];
    assert_eq!(identity["device_type"], "printer");
    assert!(identity["device_type_confidence"].as_f64().unwrap() > 0.9);
    assert!(
        identity["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["hit_count"] == 2)
    );
}

fn telemetry_request(batch: &TelemetryBatch, token: &str) -> Request<Body> {
    let encoded = encode_telemetry_batch(batch, 1).unwrap();
    let mut builder = Request::builder()
        .method("POST")
        .uri("/v1/ingest/telemetry")
        .header(CONTENT_TYPE, "application/x-protobuf")
        .header(AUTHORIZATION, format!("Bearer {token}"));
    if let Some(encoding) = encoded.encoding.http_value() {
        builder = builder.header(CONTENT_ENCODING, encoding);
    }
    builder.body(Body::from(encoded.body)).unwrap()
}

#[tokio::test]
async fn public_and_internal_health_routes_are_available() {
    let state = test_state();
    for uri in ["/health", "/v1/ingest/health"] {
        let response = public_router(state.clone())
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
    let response = internal_router(state)
        .oneshot(
            Request::builder()
                .uri("/internal/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn unavailable_classifier_defers_ingestion_and_strict_apis_return_503() {
    let state = unavailable_classifier_state();
    let enrollment = state
        .enroll(&EnrollRequest {
            enrollment_token: ENROLLMENT_TOKEN.to_owned(),
            agent_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            boot_id: "missing-classifier".to_owned(),
            gateway_name: "test-gateway".to_owned(),
        })
        .unwrap();
    let batch = TelemetryBatch {
        gateway_id: enrollment.gateway_id,
        boot_id: "missing-classifier".to_owned(),
        sequence: 1,
        sent_at: 1_700_000_000_000,
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        flows: vec![FlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: vec![192, 0, 2, 10],
            remote_ip: vec![203, 0, 113, 10],
            remote_port: 443,
            last_seen_unix_ms: 1_700_000_000_000,
            ..Default::default()
        }],
        ..Default::default()
    };

    assert!(matches!(
        state.accept_batch(&batch),
        Err(TelemetryIngestError::ClassifierUnavailable(_))
    ));
    assert_eq!(state.lock().accepted_batches, 0);

    let health = public_router(state.clone())
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    let router = internal_router(state);
    let strict = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/settings/rules/reload")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(strict.status(), StatusCode::SERVICE_UNAVAILABLE);

    let diagnostics = router
        .oneshot(
            Request::builder()
                .uri("/internal/settings/diagnostics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let json = parse_json(diagnostics).await;
    assert_eq!(
        json["data"]["classification"]["availability"],
        "unavailable"
    );
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn late_start_classifier_recovers_and_switches_to_ready() {
    let temp = tempfile::tempdir().unwrap();
    let socket_path = temp.path().join("classifier.sock");

    // 1. Collector connects to socket before classifier exists
    let classifier = crate::classifier::ClassifierHandle::connect(socket_path.clone()).unwrap();
    let state = CollectorState::with_storage(
        ENROLLMENT_TOKEN,
        SqliteStorage::open_control_plane_in_memory().unwrap(),
        classifier.clone(),
    )
    .unwrap();
    // 2. Health fails and diagnostics shows unavailable
    assert!(classifier.health().is_err());
    let router = internal_router(state);
    let diagnostics = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/internal/settings/diagnostics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let json = parse_json(diagnostics).await;
    assert_eq!(
        json["data"]["classification"]["availability"],
        "unavailable"
    );

    // 3. Late start: Classifier UnixListener binds socket
    let listener = std::os::unix::net::UnixListener::bind(&socket_path).unwrap();
    let server_handle = std::thread::spawn(move || {
        while let Ok((stream, _)) = listener.accept() {
            let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut line = String::new();
            while let Ok(n) = std::io::BufRead::read_line(&mut reader, &mut line) {
                if n == 0 {
                    break;
                }
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                let req_id = req
                    .get("request_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("test")
                    .to_owned();
                let resp = match req.get("type").and_then(|v| v.as_str()) {
                    Some("handshake") => {
                        let handshake: netqmon_classifier_client::Handshake =
                            serde_json::from_value(req["handshake"].clone()).unwrap();
                        netqmon_classifier_client::ServerResponse::Handshake {
                            request_id: req_id,
                            handshake: netqmon_classifier_client::Handshake {
                                min_protocol_version: 2,
                                max_protocol_version: 2,
                                capabilities: handshake.capabilities,
                                max_frame_bytes: 4 * 1024 * 1024,
                            },
                            accepted: true,
                            error: None,
                        }
                    }
                    Some("rule_stats") => netqmon_classifier_client::ServerResponse::RuleStats {
                        request_id: req_id,
                        stats: netqmon_classifier_client::RuleStats {
                            rule_version: "inline-test".to_owned(),
                            ..Default::default()
                        },
                    },
                    Some("version") => netqmon_classifier_client::ServerResponse::Version {
                        request_id: req_id,
                        rule_context: None,
                        version: netqmon_classifier_client::ClassifierVersion {
                            version: "inline-test".to_owned(),
                            build: None,
                        },
                    },
                    _ => netqmon_classifier_client::ServerResponse::Health {
                        request_id: req_id,
                        health: netqmon_classifier_client::ClassifierHealth {
                            ready: true,
                            detail: None,
                        },
                    },
                };
                use std::io::Write as _;
                writeln!(writer, "{}", serde_json::to_string(&resp).unwrap()).unwrap();
                writer.flush().unwrap();
                line.clear();
            }
        }
    });

    // Wait until probe backoff passes (initial delay is 1s)
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

    // 4. Probing classifier now succeeds and transitions to ready
    assert!(classifier.health().is_ok());

    let diagnostics = router
        .oneshot(
            Request::builder()
                .uri("/internal/settings/diagnostics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let json = parse_json(diagnostics).await;
    assert_eq!(json["data"]["classification"]["availability"], "ready");

    drop(server_handle);
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn realtime_sse_sends_initial_snapshot_after_every_reconnect() {
    let router = internal_router(query_state());
    for _ in 0..2 {
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/internal/realtime/stream")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap(),
            "text/event-stream"
        );
        let mut stream = response.into_body().into_data_stream();
        let first = stream.next().await.unwrap().unwrap();
        let text = String::from_utf8_lossy(&first);
        assert!(text.contains("event: snapshot"));
        assert!(text.contains("\"generated_at\""));
        assert!(text.contains("\"active_flows\""));
        assert!(text.contains("\"history\""));
    }
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn overview_summary_uses_counts_and_sse_reconnects_restore_history() {
    let state = query_state();
    spawn_realtime_publisher(&state);
    let router = internal_router(state.clone());
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/internal/overview?summary=true")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let value = parse_json(response).await;
    assert!(value["data"]["realtime"].get("active_flows").is_none());
    assert_eq!(
        value["data"]["realtime"]["active_client_count"],
        state.realtime_snapshot().clients.len()
    );
    for _ in 0..2 {
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/internal/realtime/stream?summary=true")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let mut stream = response.into_body().into_data_stream();
        let first = stream.next().await.unwrap().unwrap();
        let text = String::from_utf8_lossy(&first);
        let data = text
            .lines()
            .find_map(|line| line.strip_prefix("data: "))
            .unwrap();
        let snapshot: serde_json::Value = serde_json::from_str(data).unwrap();
        assert!(snapshot.get("active_flows").is_none());
        assert_eq!(snapshot["history_complete"], true);
        assert_eq!(
            snapshot["history"].as_array().unwrap().len(),
            state.realtime_snapshot().history.len()
        );
        state.lock().realtime.update(
            &sample_batch("test-gateway", 99),
            &[],
            1700000100000,
            1700000100000,
        );
        let next = stream.next().await.unwrap().unwrap();
        let text = String::from_utf8_lossy(&next);
        // Updates may first announce gateway/device events. Find the snapshot.
        let mut text = text.into_owned();
        while !text.contains("event: snapshot") {
            text = String::from_utf8_lossy(&stream.next().await.unwrap().unwrap()).into_owned();
        }
        let data = text
            .lines()
            .find_map(|line| line.strip_prefix("data: "))
            .unwrap();
        let update: serde_json::Value = serde_json::from_str(data).unwrap();
        assert_eq!(update["history_complete"], false);
        assert_eq!(update["history"].as_array().unwrap().len(), 1);
    }
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn realtime_sse_status_only_omits_traffic_and_preserves_gateway_events() {
    let state = query_state();
    let router = internal_router(state.clone());
    let response = router
        .oneshot(
            Request::builder()
                .uri("/internal/realtime/stream?status_only=true")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let mut stream = response.into_body().into_data_stream();
    let first = stream.next().await.unwrap().unwrap();
    let text = String::from_utf8_lossy(&first);
    assert!(text.contains("event: snapshot"));
    let data = text
        .lines()
        .find_map(|line| line.strip_prefix("data: "))
        .unwrap();
    let snapshot: serde_json::Value = serde_json::from_str(data).unwrap();
    assert_eq!(snapshot.as_object().unwrap().len(), 2);
    assert!(snapshot.get("generated_at").is_some());
    assert!(snapshot.get("gateway_health").is_some());
    assert!(snapshot.get("active_flows").is_none());
    assert!(snapshot.get("history").is_none());
    assert!(snapshot.get("clients").is_none());

    state
        .lock()
        .realtime
        .gateway_status("test-gateway", "offline", 1234);
    let next = tokio::time::timeout(Duration::from_secs(1), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let text = String::from_utf8_lossy(&next);
    assert!(text.contains("event: gateway_status"));
    assert!(text.contains("\"status\":\"offline\""));
    assert!(text.contains("\"observed_at\":1234"));
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn internal_query_api_covers_all_core_resources_with_stable_schema() {
    let router = internal_router(query_state());
    for uri in [
        "/internal/overview?limit=10&offset=0",
        "/internal/traffic?from=1699999999000&to=1700000061000&limit=10&offset=0",
        "/internal/traffic?from=1699999999000&to=1700000061000&group_by=client&limit=10",
        "/internal/clients?limit=10&offset=0",
        "/internal/clients/1?limit=10&offset=0",
        "/internal/clients/1/traffic?from=1699999999000&to=1700000061000&limit=10",
        "/internal/clients/1/applications?from=1699999999000&to=1700000061000&limit=10",
        "/internal/clients/1/domains?from=1699999999000&to=1700000061000&limit=10",
        "/internal/clients/1/destinations?from=1699999999000&to=1700000061000&limit=10",
        "/internal/clients/1/flows?from=1699999999000&to=1700000061000&limit=10",
        "/internal/applications?limit=10&offset=0",
        "/internal/applications/unknown?limit=10&offset=0",
        "/internal/applications/unknown/traffic?from=1699999999000&to=1700000061000&limit=10",
        "/internal/applications/unknown/clients?from=1699999999000&to=1700000061000&limit=10",
        "/internal/applications/unknown/domains?from=1699999999000&to=1700000061000&limit=10",
        "/internal/applications/unknown/destinations?from=1699999999000&to=1700000061000&limit=10",
        "/internal/applications/unknown/flows?from=1699999999000&to=1700000061000&limit=10",
        "/internal/domains?limit=10&offset=0",
        "/internal/destinations?limit=10&offset=0",
        "/internal/insights?from=1699999980000&to=1700000061000&limit=10",
        "/internal/flows?limit=10",
    ] {
        let response = router
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{uri}");
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["schema_version"], 1, "{uri}");
        assert!(value.get("data").is_some(), "{uri}");
        assert!(value.get("pagination").is_some(), "{uri}");
    }
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn client_queries_expose_last_traffic_seen_separately_from_discovery() {
    let router = internal_router(query_state());

    let list = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/internal/clients?limit=10")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let list_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(list.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(
        list_json["data"][0]["last_traffic_seen"],
        serde_json::json!(1_700_000_000_000_i64)
    );

    let detail = router
        .oneshot(
            Request::builder()
                .uri("/internal/clients/1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let detail_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(detail.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(
        detail_json["data"]["client"]["last_traffic_seen"],
        serde_json::json!(1_700_000_000_000_i64)
    );
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn update_client_info_modifies_display_name_and_device_type() {
    let router = internal_router(query_state());

    // 1. Update client 1 name and device_type
    let update_req = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/internal/clients/1")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "name": "My Custom Laptop",
                        "device_type": "laptop"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(update_req.status(), StatusCode::OK);
    let update_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(update_req.into_body(), 64 * 1024).await.unwrap())
            .unwrap();
    assert_eq!(update_json["data"]["client"]["name"], "My Custom Laptop");
    assert_eq!(
        update_json["data"]["client"]["identity"]["device_type"],
        "laptop"
    );

    // 2. Verify GET /internal/clients/1 reflects the changes
    let get_req = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/internal/clients/1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_req.status(), StatusCode::OK);
    let get_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(get_req.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(get_json["data"]["client"]["name"], "My Custom Laptop");
    assert_eq!(
        get_json["data"]["client"]["identity"]["device_type"],
        "laptop"
    );

    // 3. Clear display_name with null or empty string, fallback to hostname
    let clear_name_req = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/internal/clients/1")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "name": ""
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(clear_name_req.status(), StatusCode::OK);
    let clear_json: serde_json::Value = serde_json::from_slice(
        &to_bytes(clear_name_req.into_body(), 64 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(clear_json["data"]["client"]["name"], "laptop");

    // 4. Non-existent client returns 404
    let not_found_req = router
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/internal/clients/999999")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "name": "Ghost"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(not_found_req.status(), StatusCode::NOT_FOUND);
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn client_device_type_override_is_used_by_queries_and_null_restores_auto() {
    let state = query_state();
    state
        .lock()
        .storage
        .connection()
        .execute(
            "UPDATE devices SET device_type='laptop', device_type_confidence=0.8 WHERE id=1",
            [],
        )
        .unwrap();
    let router = internal_router(state.clone());
    for (payload, expected_type, expected_override) in [
        (
            serde_json::json!({"device_type":"printer", "name":"Office"}),
            "printer",
            Some("printer"),
        ),
        (serde_json::json!({"name":null}), "printer", Some("printer")),
        (serde_json::json!({}), "printer", Some("printer")),
        (serde_json::json!({"device_type":null}), "desktop", None),
        (
            serde_json::json!({"device_type":"camera"}),
            "camera",
            Some("camera"),
        ),
        (serde_json::json!({"device_type":""}), "desktop", None),
    ] {
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/internal/clients/1")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let value: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await.unwrap())
                .unwrap();
        let client = &value["data"]["client"];
        assert_eq!(client["identity"]["device_type"], expected_type);
        assert_eq!(
            client["identity"]["device_type_override"],
            serde_json::json!(expected_override)
        );
        if payload.get("name").is_some_and(serde_json::Value::is_null) {
            assert_eq!(client["name"], "laptop");
        }

        // A later automatic result is retained underneath the manual selection.
        state
            .lock()
            .storage
            .connection()
            .execute("UPDATE devices SET device_type='desktop' WHERE id=1", [])
            .unwrap();
        for uri in ["/internal/clients/1", "/internal/clients?limit=10"] {
            let response = router
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{uri}");
            let value: serde_json::Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await.unwrap())
                    .unwrap();
            let client = if uri.contains('?') {
                &value["data"][0]
            } else {
                &value["data"]["client"]
            };
            assert_eq!(client["identity"]["device_type"], expected_type, "{uri}");
            assert_eq!(
                client["identity"]["device_type_override"],
                serde_json::json!(expected_override)
            );
        }
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/internal/flows?limit=10")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let value: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(
            value["data"][0]["client_identity"]["device_type"],
            expected_type
        );
    }
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn insights_report_new_devices_with_explainable_evidence() {
    let response = internal_router(query_state())
        .oneshot(
            Request::builder()
                .uri("/internal/insights?from=1699999980000&to=1700000061000&limit=10")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let value = parse_json(response).await;
    let item = &value["data"][0];
    assert_eq!(item["category"], "device");
    assert_eq!(item["code"], "device.new_device");
    assert!(item.get("title").is_none());
    assert!(item.get("reason").is_none());
    assert_eq!(item["source"], "device-discovery");
    assert_eq!(item["time"], 1_700_000_000_000_i64);
    assert_eq!(item["affected_client"]["name"], "laptop");
    assert_eq!(item["evidence"]["mac"], "02:00:00:00:00:01");
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn insights_expose_the_unknown_application_ratio_and_rule_basis() {
    let response = internal_router(query_state())
        .oneshot(
            Request::builder()
                .uri("/internal/insights?from=1699999980000&to=1700000061000&limit=10")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let value = parse_json(response).await;
    let item = value["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["code"] == "classification.unknown_ratio_high")
        .unwrap();
    assert_eq!(item["category"], "classification");
    assert!(item.get("title").is_none());
    assert!(item.get("reason").is_none());
    assert_eq!(item["source"], "classifier");
    assert_eq!(item["evidence"]["unknown_bytes"], 150);
    assert_eq!(item["evidence"]["total_bytes"], 150);
    assert_eq!(item["evidence"]["rule"], "application_id = unknown");
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn insights_infer_encrypted_dns_without_claiming_a_domain() {
    let state = query_state();
    let gateway_id = state.lock().gateway.as_ref().unwrap().gateway_id.clone();
    let timestamp = 1_700_000_001_000;
    let batch = TelemetryBatch {
        gateway_id,
        boot_id: "boot-query".to_owned(),
        sequence: 2,
        sent_at: timestamp,
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        flows: vec![FlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: vec![192, 0, 2, 10],
            client_port: 50_001,
            remote_ip: vec![1, 1, 1, 1],
            remote_port: 443,
            direction: 1,
            upload_bytes: 200,
            packets: 2,
            first_seen_unix_ms: timestamp,
            last_seen_unix_ms: timestamp,
            lifecycle: FlowLifecycle::Ended as i32,
            client_mac: vec![2, 0, 0, 0, 0, 1],
            ..FlowDelta::default()
        }],
        ..TelemetryBatch::default()
    };
    assert_eq!(
        state.accept_batch(&batch).unwrap(),
        BatchDisposition::Accepted
    );
    let response = internal_router(state)
        .oneshot(
            Request::builder()
                .uri("/internal/insights?from=1699999980000&to=1700000061000&limit=10")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let value = parse_json(response).await;
    let item = value["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["code"] == "dns.encrypted_dns_detected")
        .unwrap();
    assert_eq!(item["category"], "dns");
    assert!(item.get("title").is_none());
    assert!(item.get("reason").is_none());
    assert_eq!(item["source"], "flow-rules");
    assert_eq!(item["evidence"]["rule"], "known_doh_provider");
    assert_eq!(item["evidence"]["provider"], "Cloudflare");
    assert!(item["evidence"]["domain"].is_null());
    assert_eq!(
        item["evidence"]["domain_limit"],
        "Encrypted DNS contents are not visible"
    );
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn insights_correlate_private_tracker_and_bittorrent_peer_activity() {
    let state = query_state();
    let gateway_id = state.lock().gateway.as_ref().unwrap().gateway_id.clone();
    let timestamp = 1_700_000_002_000;
    let batch = TelemetryBatch {
        gateway_id,
        boot_id: "boot-query".to_owned(),
        sequence: 2,
        sent_at: timestamp,
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        dns_observations: vec![DnsObservation {
            client_ip: vec![192, 0, 2, 10],
            domain: "tracker.hdtime.org".to_owned(),
            answer_ip: vec![203, 0, 113, 10],
            record_type: DnsRecordType::A as i32,
            ttl_seconds: 60,
            observed_at_unix_ms: timestamp,
        }],
        flows: vec![
            FlowDelta {
                ip_version: 4,
                protocol: 6,
                client_ip: vec![192, 0, 2, 10],
                client_port: 50_010,
                remote_ip: vec![203, 0, 113, 10],
                remote_port: 443,
                direction: 1,
                upload_bytes: 100,
                download_bytes: 200,
                packets: 3,
                first_seen_unix_ms: timestamp,
                last_seen_unix_ms: timestamp,
                lifecycle: FlowLifecycle::Ended as i32,
                client_mac: vec![2, 0, 0, 0, 0, 1],
                ..FlowDelta::default()
            },
            FlowDelta {
                ip_version: 4,
                protocol: 6,
                client_ip: vec![192, 0, 2, 10],
                client_port: 50_011,
                remote_ip: vec![203, 0, 113, 11],
                remote_port: 51_413,
                direction: 1,
                upload_bytes: 300,
                download_bytes: 400,
                packets: 4,
                first_seen_unix_ms: timestamp,
                last_seen_unix_ms: timestamp,
                lifecycle: FlowLifecycle::Ended as i32,
                client_mac: vec![2, 0, 0, 0, 0, 1],
                ..FlowDelta::default()
            },
        ],
        ..TelemetryBatch::default()
    };
    state
        .sampling
        .seed_for_test(&batch, &batch.flows[1], "bittorrent");
    assert_eq!(
        state.accept_batch(&batch).unwrap(),
        BatchDisposition::Accepted
    );
    let response = internal_router(state)
        .oneshot(
            Request::builder()
                .uri("/internal/insights?from=1699999980000&to=1700000061000&limit=20")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let value = parse_json(response).await;
    let item = value["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["code"] == "protocol.p2p_tracker_correlation")
        .unwrap();
    assert_eq!(item["category"], "protocol");
    assert!(item.get("title").is_none());
    assert!(item.get("reason").is_none());
    assert_eq!(item["source"], "classifier-correlation");
    assert_eq!(item["affected_client"]["name"], "laptop");
    assert_eq!(item["evidence"]["tracker_role"], "tracker_service");
    assert_eq!(item["evidence"]["peer_protocol"], "bittorrent");
    assert_eq!(item["evidence"]["action"], "observation_only");
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn pt_correlation_within_30_minutes_succeeds() {
    let state = query_state();
    let gateway_id = state.lock().gateway.as_ref().unwrap().gateway_id.clone();
    let tracker_time = 1_700_000_002_000;
    let peer_time = tracker_time + 20 * 60 * 1000; // 20 minutes later
    let batch = TelemetryBatch {
        gateway_id,
        boot_id: "boot-query".to_owned(),
        sequence: 2,
        sent_at: peer_time,
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        dns_observations: vec![DnsObservation {
            client_ip: vec![192, 0, 2, 10],
            domain: "tracker.hdtime.org".to_owned(),
            answer_ip: vec![203, 0, 113, 10],
            record_type: DnsRecordType::A as i32,
            ttl_seconds: 60,
            observed_at_unix_ms: tracker_time,
        }],
        flows: vec![
            FlowDelta {
                ip_version: 4,
                protocol: 6,
                client_ip: vec![192, 0, 2, 10],
                client_port: 50_010,
                remote_ip: vec![203, 0, 113, 10],
                remote_port: 443,
                direction: 1,
                upload_bytes: 100,
                download_bytes: 200,
                packets: 3,
                first_seen_unix_ms: tracker_time,
                last_seen_unix_ms: tracker_time,
                lifecycle: FlowLifecycle::Ended as i32,
                client_mac: vec![2, 0, 0, 0, 0, 1],
                ..FlowDelta::default()
            },
            FlowDelta {
                ip_version: 4,
                protocol: 6,
                client_ip: vec![192, 0, 2, 10],
                client_port: 50_011,
                remote_ip: vec![203, 0, 113, 11],
                remote_port: 51_413,
                direction: 1,
                upload_bytes: 300,
                download_bytes: 400,
                packets: 4,
                first_seen_unix_ms: peer_time,
                last_seen_unix_ms: peer_time,
                lifecycle: FlowLifecycle::Ended as i32,
                client_mac: vec![2, 0, 0, 0, 0, 1],
                ..FlowDelta::default()
            },
        ],
        ..TelemetryBatch::default()
    };
    state
        .sampling
        .seed_for_test(&batch, &batch.flows[1], "bittorrent");
    assert_eq!(
        state.accept_batch(&batch).unwrap(),
        BatchDisposition::Accepted
    );
    let response = internal_router(state)
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/internal/insights?from=1699999980000&to={}&limit=20",
                    peer_time + 60000
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let value = parse_json(response).await;
    let item = value["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["code"] == "protocol.p2p_tracker_correlation");
    assert!(item.is_some());
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn pt_correlation_beyond_30_minutes_fails() {
    let state = query_state();
    let gateway_id = state.lock().gateway.as_ref().unwrap().gateway_id.clone();
    let tracker_time = 1_700_000_002_000;
    let peer_time = tracker_time + 120 * 60 * 1000; // 2 hours later
    let batch = TelemetryBatch {
        gateway_id,
        boot_id: "boot-query".to_owned(),
        sequence: 2,
        sent_at: peer_time,
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        dns_observations: vec![DnsObservation {
            client_ip: vec![192, 0, 2, 10],
            domain: "tracker.hdtime.org".to_owned(),
            answer_ip: vec![203, 0, 113, 10],
            record_type: DnsRecordType::A as i32,
            ttl_seconds: 60,
            observed_at_unix_ms: tracker_time,
        }],
        flows: vec![
            FlowDelta {
                ip_version: 4,
                protocol: 6,
                client_ip: vec![192, 0, 2, 10],
                client_port: 50_010,
                remote_ip: vec![203, 0, 113, 10],
                remote_port: 443,
                direction: 1,
                upload_bytes: 100,
                download_bytes: 200,
                packets: 3,
                first_seen_unix_ms: tracker_time,
                last_seen_unix_ms: tracker_time,
                lifecycle: FlowLifecycle::Ended as i32,
                client_mac: vec![2, 0, 0, 0, 0, 1],
                ..FlowDelta::default()
            },
            FlowDelta {
                ip_version: 4,
                protocol: 6,
                client_ip: vec![192, 0, 2, 10],
                client_port: 50_011,
                remote_ip: vec![203, 0, 113, 11],
                remote_port: 51_413,
                direction: 1,
                upload_bytes: 300,
                download_bytes: 400,
                packets: 4,
                first_seen_unix_ms: peer_time,
                last_seen_unix_ms: peer_time,
                lifecycle: FlowLifecycle::Ended as i32,
                client_mac: vec![2, 0, 0, 0, 0, 1],
                ..FlowDelta::default()
            },
        ],
        ..TelemetryBatch::default()
    };
    state
        .sampling
        .seed_for_test(&batch, &batch.flows[1], "bittorrent");
    assert_eq!(
        state.accept_batch(&batch).unwrap(),
        BatchDisposition::Accepted
    );
    let response = internal_router(state)
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/internal/insights?from=1699999980000&to={}&limit=20",
                    peer_time + 60000
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let value = parse_json(response).await;
    let item = value["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["code"] == "protocol.p2p_tracker_correlation");
    assert!(item.is_none());
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn l2tp_ipsec_correlation_reports_l2tp_and_ipsec_evidence() {
    let state = query_state();
    let gateway_id = state.lock().gateway.as_ref().unwrap().gateway_id.clone();
    let timestamp = 1_700_000_002_000;
    let batch = TelemetryBatch {
        gateway_id,
        boot_id: "boot-query".to_owned(),
        sequence: 2,
        sent_at: timestamp,
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        flows: vec![
            FlowDelta {
                ip_version: 4,
                protocol: 17,
                client_ip: vec![192, 0, 2, 10],
                client_port: 50_020,
                remote_ip: vec![203, 0, 113, 20],
                remote_port: 1701,
                direction: 1,
                upload_bytes: 100,
                download_bytes: 200,
                packets: 3,
                first_seen_unix_ms: timestamp,
                last_seen_unix_ms: timestamp,
                lifecycle: FlowLifecycle::Ended as i32,
                client_mac: vec![2, 0, 0, 0, 0, 1],
                ..FlowDelta::default()
            },
            FlowDelta {
                ip_version: 4,
                protocol: 50,
                client_ip: vec![192, 0, 2, 10],
                client_port: 0,
                remote_ip: vec![203, 0, 113, 20],
                remote_port: 0,
                direction: 1,
                upload_bytes: 300,
                download_bytes: 400,
                packets: 4,
                first_seen_unix_ms: timestamp + 1_000,
                last_seen_unix_ms: timestamp + 1_000,
                lifecycle: FlowLifecycle::Ended as i32,
                client_mac: vec![2, 0, 0, 0, 0, 1],
                ..FlowDelta::default()
            },
        ],
        ..TelemetryBatch::default()
    };
    assert_eq!(
        state.accept_batch(&batch).unwrap(),
        BatchDisposition::Accepted
    );
    let response = internal_router(state)
        .oneshot(
            Request::builder()
                .uri("/internal/insights?from=1699999980000&to=1700000061000&limit=20")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let value = parse_json(response).await;
    let item = value["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["code"] == "protocol.l2tp_ipsec_detected")
        .unwrap();
    assert_eq!(item["category"], "protocol");
    assert!(item.get("title").is_none());
    assert!(item.get("reason").is_none());
    assert_eq!(item["source"], "classifier-correlation");
    assert_eq!(item["evidence"]["remote_ip"], "203.0.113.20");
    assert_eq!(item["evidence"]["l2tp_flows"], 1);
    assert_eq!(item["evidence"]["esp_flows"], 1);
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn l2tp_ipsec_correlation_ignores_l2tp_without_ipsec_evidence() {
    let timestamp = 1_700_000_002_000;
    let l2tp_only = query_state();
    let gateway_id = l2tp_only
        .lock()
        .gateway
        .as_ref()
        .unwrap()
        .gateway_id
        .clone();
    let batch = TelemetryBatch {
        gateway_id,
        boot_id: "boot-query".to_owned(),
        sequence: 2,
        sent_at: timestamp,
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        flows: vec![FlowDelta {
            ip_version: 4,
            protocol: 17,
            client_ip: vec![192, 0, 2, 10],
            client_port: 50_020,
            remote_ip: vec![203, 0, 113, 21],
            remote_port: 1701,
            direction: 1,
            upload_bytes: 100,
            download_bytes: 200,
            packets: 3,
            first_seen_unix_ms: timestamp,
            last_seen_unix_ms: timestamp,
            lifecycle: FlowLifecycle::Ended as i32,
            client_mac: vec![2, 0, 0, 0, 0, 1],
            ..FlowDelta::default()
        }],
        ..TelemetryBatch::default()
    };
    assert_eq!(
        l2tp_only.accept_batch(&batch).unwrap(),
        BatchDisposition::Accepted
    );
    let response = internal_router(l2tp_only)
        .oneshot(
            Request::builder()
                .uri("/internal/insights?from=1699999980000&to=1700000061000&limit=20")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let value = parse_json(response).await;
    assert!(
        value["data"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["code"] != "protocol.l2tp_ipsec_detected")
    );
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn insights_explain_each_capture_quality_warning() {
    let response = internal_router(query_state())
        .oneshot(
            Request::builder()
                .uri("/internal/insights?from=1699999980000&to=1700000061000&limit=20")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let value = parse_json(response).await;
    let items = value["data"].as_array().unwrap();
    let codes = items
        .iter()
        .map(|item| item["code"].as_str().unwrap())
        .collect::<std::collections::HashSet<_>>();
    assert!(codes.contains("capture.hardware_flow_offload"));
    assert!(codes.contains("capture.dns_event_drops"));
    assert!(codes.contains("capture.telemetry_queue_drops"));
    assert!(codes.contains("capture.collector_lag"));
    let collector_lag = items
        .iter()
        .find(|item| item["code"] == "capture.collector_lag")
        .unwrap();
    assert_eq!(
        collector_lag["evidence"]["agent_batch_time"],
        1_700_000_000_000_u64
    );
    assert!(
        collector_lag["params"]["lag_ms"].as_u64().unwrap()
            >= crate::insights::collector_lag_threshold_ms()
    );
    for item in items {
        assert!(item.get("title").is_none());
        assert!(item.get("reason").is_none());
        assert!(item.get("time").is_some());
        assert!(item.get("source").is_some());
        assert!(item.get("category").is_some());
        assert!(item.get("code").is_some());
        assert!(item.get("params").is_some());
        assert!(item.get("evidence").is_some());
        if item["code"].as_str().unwrap().starts_with("capture.") {
            assert_eq!(item["category"], "capture");
        }
    }
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn topology_health_is_exposed_in_diagnostics_and_insights() {
    let state = query_state();
    let gateway_id = state.lock().storage.gateway().unwrap().unwrap().id;
    let batch = TelemetryBatch {
        gateway_id,
        boot_id: "boot-query".to_owned(),
        sequence: 2,
        sent_at: 1_700_000_001_000,
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        health: Some(AgentHealth {
            observed_at_unix_ms: 1_700_000_001_000,
            capture_interface: "br-lan".to_owned(),
            topology: Some(TopologySummary {
                topology_mode: "one-arm-router".to_owned(),
                agent_addresses: vec!["192.0.2.8".to_owned()],
                upstream_gateway: "192.0.2.1".to_owned(),
                ipv4_coverage: "full".to_owned(),
                ipv6_coverage: "partial".to_owned(),
                icmp_redirect: "enabled".to_owned(),
                software_flow_offload: OffloadStatus::Enabled as i32,
                hardware_flow_offload: OffloadStatus::Disabled as i32,
                confidence: 60,
                topology_warnings: vec!["Asymmetric routing suspected".to_owned()],
                ..TopologySummary::default()
            }),
            ..AgentHealth::default()
        }),
        ..TelemetryBatch::default()
    };
    assert_eq!(
        state.accept_batch(&batch).unwrap(),
        BatchDisposition::Accepted
    );
    state
        .lock()
        .realtime
        .publish_pending(tokio::time::Instant::now());
    let router = internal_router(state);
    let diagnostics = parse_json(
        router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/internal/settings/diagnostics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        diagnostics["data"]["topology"]["topology_mode"],
        "one-arm-router"
    );
    assert_eq!(
        diagnostics["data"]["topology"]["capture_interface"],
        "br-lan"
    );

    let status = parse_json(
        router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/internal/overview/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        status["data"]["topology"]["topology_mode"],
        "one-arm-router"
    );
    assert!(status["data"].get("recognition").is_none());

    let insights = parse_json(
        router
            .oneshot(
                Request::builder()
                    .uri("/internal/insights?from=1699999980000&to=1700000061000&limit=50")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let codes = insights["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["code"].as_str())
        .collect::<std::collections::HashSet<_>>();
    assert!(codes.contains("capture.icmp_redirect_enabled"));
    assert!(codes.contains("capture.ipv6_coverage"));
    assert!(codes.contains("capture.software_flow_offload"));
    assert!(codes.contains("capture.topology_confidence"));
    assert!(codes.contains("capture.asymmetric_routing"));
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn summary_page_cache_is_invalidated_after_accepted_file_ingest() {
    let directory = tempfile::tempdir().unwrap();
    let state = CollectorState::with_storage(
        ENROLLMENT_TOKEN,
        SqliteStorage::open_control_plane(directory.path().join("domain-cache-ingest.db")).unwrap(),
        repository_rule_engine(),
    )
    .unwrap();
    let enrollment = state
        .enroll(&EnrollRequest {
            enrollment_token: ENROLLMENT_TOKEN.to_owned(),
            agent_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            boot_id: "domain-cache-boot".to_owned(),
            gateway_name: "domain-cache-router".to_owned(),
        })
        .unwrap();
    let router = internal_router(state.clone());
    let request = || {
        Request::builder()
            .uri("/internal/domains?limit=50")
            .body(Body::empty())
            .unwrap()
    };
    let empty = parse_json(router.clone().oneshot(request()).await.unwrap()).await;
    assert_eq!(empty["pagination"]["total"], 0);
    for uri in [
        "/internal/organizations?limit=50",
        "/internal/protocols?limit=50",
    ] {
        let page = parse_json(
            router
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(page["pagination"]["total"], 0);
    }

    let timestamp = 1_700_000_000_000;
    assert_eq!(
        state
            .accept_batch(&TelemetryBatch {
                gateway_id: enrollment.gateway_id,
                boot_id: "domain-cache-boot".to_owned(),
                sequence: 1,
                sent_at: timestamp,
                agent_version: "0.1.0".to_owned(),
                protocol_version: PROTOCOL_VERSION,
                flows: vec![FlowDelta {
                    ip_version: 4,
                    protocol: 6,
                    client_ip: vec![192, 0, 2, 10],
                    client_port: 50_000,
                    remote_ip: vec![198, 51, 100, 20],
                    remote_port: 443,
                    direction: Direction::Upload as i32,
                    upload_bytes: 100,
                    download_bytes: 25,
                    packets: 2,
                    first_seen_unix_ms: timestamp,
                    last_seen_unix_ms: timestamp,
                    lifecycle: FlowLifecycle::Ended as i32,
                    scope: FlowScope::Internet as i32,
                    ..FlowDelta::default()
                }],
                ..TelemetryBatch::default()
            })
            .unwrap(),
        BatchDisposition::Accepted
    );
    let populated = parse_json(router.clone().oneshot(request()).await.unwrap()).await;
    assert_eq!(populated["pagination"]["total"], 1);
    assert_eq!(populated["data"].as_array().unwrap().len(), 1);
    for uri in [
        "/internal/organizations?limit=50",
        "/internal/protocols?limit=50",
    ] {
        let page = parse_json(
            router
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(page["pagination"]["total"], 1);
    }

    state
        .lock()
        .storage
        .save_retention_policy(
            &netqmon_storage::RetentionPolicy {
                minute_days: 1,
                hour_days: 2,
                day_days: 3,
                ..netqmon_storage::RetentionPolicy::default()
            },
            timestamp,
        )
        .unwrap();
    let retention_now = timestamp + 4 * 24 * 60 * 60 * 1_000;
    assert!(state.run_maintenance_at(true, retention_now).unwrap());
    let router = internal_router(state);
    let retained = parse_json(router.clone().oneshot(request()).await.unwrap()).await;
    assert_eq!(retained["pagination"]["total"], 0);
    assert_eq!(retained["data"], json!([]));
    for uri in [
        "/internal/organizations?limit=50",
        "/internal/protocols?limit=50",
    ] {
        let page = parse_json(
            router
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(page["pagination"]["total"], 0);
    }
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn late_dpi_domain_reclassification_invalidates_cached_summary_pages() {
    let state = query_state();
    let router = internal_router(state.clone());
    let request = || {
        Request::builder()
            .uri("/internal/domains?limit=50")
            .body(Body::empty())
            .unwrap()
    };
    let before = parse_json(router.clone().oneshot(request()).await.unwrap()).await;
    let previous_domain = before["data"][0]["domain"].as_str().unwrap();
    assert_ne!(previous_domain, "www.youtube.com");
    let generation = state.summary_pages.generation();
    let gateway_id: String = state
        .lock()
        .storage
        .connection()
        .query_row("SELECT id FROM gateways", [], |row| row.get(0))
        .unwrap();
    let sample = dpi::CachedResult::for_test(
        gateway_id,
        "boot-query".to_owned(),
        netqmon_protocol::v1::FlowSampleKey {
            ip_version: 4,
            protocol: 6,
            client_ip: vec![192, 0, 2, 10],
            client_port: 50_000,
            remote_ip: vec![198, 51, 100, 1],
            remote_port: 443,
            first_seen_unix_ms: 1_700_000_000_000,
        },
        1_700_000_000_000,
        Some(dpi::engine::DpiResult {
            protocol: "tls".to_owned(),
            confidence: 1.0,
            source: "ndpi".to_owned(),
            metadata: std::collections::BTreeMap::from([(
                "hostname".to_owned(),
                "www.youtube.com".to_owned(),
            )]),
        }),
    );
    let processing = state.processing.lock().unwrap();
    process_sample(&state.inner, &sample, &processing, &state.summary_pages).unwrap();
    drop(processing);
    assert_eq!(state.summary_pages.generation(), generation + 1);

    let after = parse_json(router.oneshot(request()).await.unwrap()).await;
    assert_eq!(after["pagination"]["total"], 1);
    assert_eq!(after["data"][0]["domain"], "www.youtube.com");
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn destinations_include_identity_traffic_clients_and_geo_placeholders() {
    let response = internal_router(query_state())
        .oneshot(
            Request::builder()
                .uri("/internal/destinations?limit=10")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let destination = &value["data"][0];
    assert_eq!(destination["remote_ip"], "198.51.100.1");
    assert_eq!(destination["client_count"], 1);
    assert_eq!(destination["flow_count"], 1);
    assert_eq!(destination["upload_bytes"], 100);
    assert_eq!(destination["download_bytes"], 50);
    assert!(destination.get("domain").is_some());
    assert!(destination.get("country_code").is_some());
    assert!(destination.get("asn").is_some());
    assert!(destination.get("organization").is_some());
}

#[cfg(feature = "storage-v2")]
#[derive(Debug)]
struct TestGeoProvider;

#[cfg(feature = "storage-v2")]
impl GeoProvider for TestGeoProvider {
    fn lookup(&self, ip: IpAddr) -> Result<Option<netqmon_geo::GeoRecord>, netqmon_geo::GeoError> {
        self.lookup_with_lang(ip, None)
    }

    fn lookup_with_lang(
        &self,
        ip: IpAddr,
        lang: Option<&str>,
    ) -> Result<Option<netqmon_geo::GeoRecord>, netqmon_geo::GeoError> {
        let country_name = if let Some(l) = lang {
            if l.starts_with("zh") {
                "美国"
            } else {
                "United States"
            }
        } else {
            "United States"
        };
        Ok(
            (ip == "198.51.100.1".parse::<IpAddr>().unwrap()).then(|| netqmon_geo::GeoRecord {
                country_code: Some("US".to_owned()),
                country_name: Some(country_name.to_owned()),
                region: Some("California".to_owned()),
                city: Some("Los Angeles".to_owned()),
                latitude: Some(34.0522),
                longitude: Some(-118.2437),
                asn: Some(64_496),
                organization: Some("Example Network".to_owned()),
            }),
        )
    }

    fn is_enabled(&self) -> bool {
        true
    }
}

#[cfg(feature = "storage-v2")]
#[derive(Debug)]
struct CountingAsnGeoProvider {
    asns: HashMap<IpAddr, u32>,
    failures: std::collections::HashSet<IpAddr>,
    calls: std::sync::Mutex<HashMap<IpAddr, usize>>,
}

#[cfg(feature = "storage-v2")]
impl CountingAsnGeoProvider {
    fn new(
        asns: impl IntoIterator<Item = (IpAddr, u32)>,
        failures: impl IntoIterator<Item = IpAddr>,
    ) -> Self {
        Self {
            asns: asns.into_iter().collect(),
            failures: failures.into_iter().collect(),
            calls: std::sync::Mutex::new(HashMap::new()),
        }
    }

    fn call_count(&self, ip: IpAddr) -> usize {
        self.calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&ip)
            .copied()
            .unwrap_or(0)
    }
}

#[cfg(feature = "storage-v2")]
impl GeoProvider for CountingAsnGeoProvider {
    fn lookup(&self, ip: IpAddr) -> Result<Option<netqmon_geo::GeoRecord>, netqmon_geo::GeoError> {
        *self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(ip)
            .or_default() += 1;
        if self.failures.contains(&ip) {
            return Err(netqmon_geo::GeoError::new("test lookup failure"));
        }
        Ok(self
            .asns
            .get(&ip)
            .copied()
            .map(|asn| netqmon_geo::GeoRecord {
                asn: Some(asn),
                ..Default::default()
            }))
    }

    fn is_enabled(&self) -> bool {
        true
    }
}

#[cfg(feature = "storage-v2")]
#[derive(Debug)]
struct AsnClassifierRequest {
    domain: Option<String>,
    remote_ip: Option<String>,
    remote_asn: Option<u32>,
    has_dpi: bool,
}

#[cfg(feature = "storage-v2")]
fn spawn_asn_classifier_server(
    socket_path: PathBuf,
    expected_requests: usize,
) -> std::thread::JoinHandle<Vec<AsnClassifierRequest>> {
    std::thread::spawn(move || {
        use std::io::{BufRead, BufReader, Write};

        let listener = std::os::unix::net::UnixListener::bind(socket_path).unwrap();
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        let mut observed = Vec::new();
        let mut classification_requests = 0;

        while classification_requests < expected_requests {
            let mut line = String::new();
            assert_ne!(reader.read_line(&mut line).unwrap(), 0);
            let request: netqmon_classifier_client::ClientRequest =
                serde_json::from_str(&line).unwrap();
            let response = match request {
                netqmon_classifier_client::ClientRequest::Handshake {
                    request_id,
                    handshake,
                } => netqmon_classifier_client::ServerResponse::Handshake {
                    request_id,
                    handshake: netqmon_classifier_client::Handshake {
                        min_protocol_version: 2,
                        max_protocol_version: 2,
                        capabilities: handshake.capabilities,
                        max_frame_bytes: 4 * 1024 * 1024,
                    },
                    accepted: true,
                    error: None,
                },
                netqmon_classifier_client::ClientRequest::Health { request_id } => {
                    netqmon_classifier_client::ServerResponse::Health {
                        request_id,
                        health: netqmon_classifier_client::ClassifierHealth {
                            ready: true,
                            detail: None,
                        },
                    }
                }
                netqmon_classifier_client::ClientRequest::ClassifyBatch {
                    request_id,
                    request,
                } => {
                    classification_requests += 1;
                    let entries = request
                        .entries
                        .into_iter()
                        .map(|entry| {
                            observed.push(AsnClassifierRequest {
                                domain: entry.domain.clone(),
                                remote_ip: entry.remote_ip.clone(),
                                remote_asn: entry.remote_asn,
                                has_dpi: entry.dpi_evidence.is_some(),
                            });
                            let asn = if entry.domain_only {
                                None
                            } else {
                                entry.remote_asn
                            };
                            let suffix = asn.unwrap_or_default();
                            netqmon_classifier_client::ClassificationResult {
                                entry_id: entry.entry_id,
                                organization: asn.map(|_| {
                                    netqmon_classifier_client::ClassifiedEntity {
                                        id: format!("asn-org-{suffix}"),
                                        confidence: 0.91,
                                    }
                                }),
                                application: asn.map(|_| {
                                    netqmon_classifier_client::ClassifiedEntity {
                                        id: format!("asn-app-{suffix}"),
                                        confidence: 0.92,
                                    }
                                }),
                                traffic_class: asn.map(|_| {
                                    netqmon_classifier_client::ClassifiedEntity {
                                        id: "test-asn".to_owned(),
                                        confidence: 0.9,
                                    }
                                }),
                                traffic_role: None,
                                protocol: if entry.domain_only {
                                    None
                                } else {
                                    entry.dpi_evidence.as_ref().map(|_| {
                                        netqmon_classifier_client::ClassifiedEntity {
                                            id: "late-dpi".to_owned(),
                                            confidence: 0.95,
                                        }
                                    })
                                },
                                evidence: asn
                                    .map(|value| {
                                        vec![netqmon_classifier_client::ClassificationEvidence {
                                            evidence_type: "remote_asn".to_owned(),
                                            value: value.to_string(),
                                            source: "test-geo".to_owned(),
                                            weight: 0.92,
                                        }]
                                    })
                                    .unwrap_or_default(),
                                device_evidence: Vec::new(),
                                error: None,
                            }
                        })
                        .collect();
                    netqmon_classifier_client::ServerResponse::ClassificationBatch {
                        request_id,
                        result: netqmon_classifier_client::ClassificationBatchResult {
                            entries,
                            rule_context: None,
                        },
                    }
                }
                other => panic!("unexpected classifier request: {other:?}"),
            };
            writeln!(writer, "{}", serde_json::to_string(&response).unwrap()).unwrap();
            writer.flush().unwrap();
        }
        observed
    })
}

#[cfg(feature = "storage-v2")]
fn asn_test_flow(remote_ip: Vec<u8>, client_port: u32, timestamp: u64) -> FlowDelta {
    FlowDelta {
        ip_version: u32::try_from(if remote_ip.len() == 4 { 4 } else { 6 }).unwrap(),
        protocol: 6,
        client_ip: if remote_ip.len() == 4 {
            vec![192, 0, 2, 1]
        } else {
            "2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets()
                .to_vec()
        },
        client_port,
        remote_ip,
        remote_port: 443,
        direction: Direction::Upload.into(),
        scope: FlowScope::Internet.into(),
        first_seen_unix_ms: timestamp,
        last_seen_unix_ms: timestamp,
        packets: 1,
        lifecycle: FlowLifecycle::Ended as i32,
        ..Default::default()
    }
}

#[cfg(feature = "storage-v2")]
fn recorded_attribution(state: &CollectorState, client_port: u16) -> (FlowAttribution, u64) {
    let v2 = state.v2_queries.as_ref().unwrap().lock().unwrap();
    let record = v2
        .backend
        .session_records()
        .unwrap()
        .find(|record| record.fact.key.client_port == client_port)
        .unwrap();
    (record.attribution.clone(), record.fact.upload_bytes)
}

#[cfg(feature = "storage-v2")]
#[test]
#[allow(clippy::too_many_lines)]
fn collector_forwards_batch_local_geo_asns_to_classifier_and_late_dpi() {
    let temp = tempfile::tempdir().unwrap();
    let socket_path = temp.path().join("asn-classifier.sock");
    let server = spawn_asn_classifier_server(socket_path.clone(), 5);
    let classifier = crate::classifier::ClassifierHandle::connect(socket_path).unwrap();
    let state = CollectorState::with_storage(
        ENROLLMENT_TOKEN,
        SqliteStorage::open_control_plane_in_memory().unwrap(),
        classifier,
    )
    .unwrap();
    let enrollment = state
        .enroll(&EnrollRequest {
            enrollment_token: ENROLLMENT_TOKEN.to_owned(),
            agent_version: "test".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            boot_id: "asn-test".to_owned(),
            gateway_name: "asn-test".to_owned(),
        })
        .unwrap();
    let v4: IpAddr = "203.0.113.10".parse().unwrap();
    let v6: IpAddr = "2001:db8::10".parse().unwrap();
    let missed: IpAddr = "198.51.100.10".parse().unwrap();
    let failed: IpAddr = "2001:db8::bad".parse().unwrap();
    let v4_bytes = vec![203, 0, 113, 10];
    let v6_bytes = "2001:db8::10"
        .parse::<std::net::Ipv6Addr>()
        .unwrap()
        .octets()
        .to_vec();
    let failed_bytes = "2001:db8::bad"
        .parse::<std::net::Ipv6Addr>()
        .unwrap()
        .octets()
        .to_vec();
    let primary_geo = Arc::new(CountingAsnGeoProvider::new(
        [(v4, 64_512), (v6, 64_513)],
        [failed],
    ));
    state.lock().geo_provider = primary_geo.clone();

    let timestamp = 1_700_000_000_000;
    let initial = TelemetryBatch {
        gateway_id: enrollment.gateway_id.clone(),
        boot_id: "asn-test".to_owned(),
        sequence: 1,
        sent_at: timestamp,
        agent_version: "test".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        dns_observations: vec![DnsObservation {
            client_ip: "2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets()
                .to_vec(),
            domain: "generic.cdn.test".to_owned(),
            answer_ip: v6_bytes.clone(),
            record_type: DnsRecordType::Aaaa as i32,
            ttl_seconds: 60,
            observed_at_unix_ms: timestamp,
        }],
        flows: vec![
            asn_test_flow(v4_bytes.clone(), 50_001, timestamp),
            asn_test_flow(v4_bytes.clone(), 50_002, timestamp),
            asn_test_flow(v6_bytes.clone(), 50_003, timestamp),
            asn_test_flow(vec![198, 51, 100, 10], 50_004, timestamp),
            asn_test_flow(vec![198, 51, 100, 10], 50_005, timestamp),
            asn_test_flow(failed_bytes.clone(), 50_006, timestamp),
            asn_test_flow(failed_bytes.clone(), 50_007, timestamp),
        ],
        ..Default::default()
    };
    assert_eq!(
        state.accept_batch(&initial).unwrap(),
        BatchDisposition::Accepted
    );
    assert_eq!(primary_geo.call_count(v4), 1);
    assert_eq!(primary_geo.call_count(v6), 1);
    assert_eq!(primary_geo.call_count(missed), 1);
    assert_eq!(primary_geo.call_count(failed), 1);

    let (attr, _) = recorded_attribution(&state, 50001);
    let (organization, application, evidence) = (
        attr.organization_id,
        attr.application_id,
        attr.evidence_json,
    );
    assert_eq!(organization, "asn-org-64512");
    assert_eq!(application, "asn-app-64512");
    assert!(evidence.contains("remote_asn"));
    assert!(evidence.contains("64512"));

    let second = TelemetryBatch {
        gateway_id: enrollment.gateway_id.clone(),
        boot_id: "asn-test".to_owned(),
        sequence: 2,
        sent_at: timestamp + 1,
        agent_version: "test".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        flows: vec![asn_test_flow(v4_bytes.clone(), 50_008, timestamp + 1)],
        ..Default::default()
    };
    state.accept_batch(&second).unwrap();
    assert_eq!(primary_geo.call_count(v4), 2, "ASN cache is batch-local");

    let replacement_geo = Arc::new(CountingAsnGeoProvider::new(
        [(v4, 64_514), (v6, 64_515)],
        [],
    ));
    state.lock().geo_provider = replacement_geo.clone();
    let replacement = TelemetryBatch {
        gateway_id: enrollment.gateway_id.clone(),
        boot_id: "asn-test".to_owned(),
        sequence: 3,
        sent_at: timestamp + 2,
        agent_version: "test".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        flows: vec![asn_test_flow(v4_bytes, 50_009, timestamp + 2)],
        ..Default::default()
    };
    state.accept_batch(&replacement).unwrap();
    assert_eq!(replacement_geo.call_count(v4), 1);
    let replacement_application = recorded_attribution(&state, 50009).0.application_id;
    assert_eq!(replacement_application, "asn-app-64514");

    let late = dpi::CachedResult::for_test(
        enrollment.gateway_id,
        "asn-test".to_owned(),
        netqmon_protocol::v1::FlowSampleKey {
            ip_version: 6,
            protocol: 6,
            client_ip: initial.flows[2].client_ip.clone(),
            client_port: 50_003,
            remote_ip: v6_bytes,
            remote_port: 443,
            first_seen_unix_ms: timestamp,
        },
        timestamp + 3,
        Some(dpi::engine::DpiResult {
            protocol: "tls".to_owned(),
            confidence: 0.9,
            metadata: std::collections::BTreeMap::from([(
                "hostname".to_owned(),
                "sni.example.test".to_owned(),
            )]),
            source: "ndpi".to_owned(),
        }),
    );
    apply_sample_result(&mut state.lock(), &late).unwrap();
    let (attr, _) = recorded_attribution(&state, 50003);
    let (protocol, late_evidence) = (attr.protocol_id, attr.evidence_json);
    assert_eq!(protocol, "late-dpi");
    assert!(late_evidence.contains("64515"));

    let requests = server.join().unwrap();
    assert!(requests.iter().any(|request| {
        request.remote_ip.as_deref() == Some("203.0.113.10") && request.remote_asn == Some(64_512)
    }));
    assert!(requests.iter().any(|request| {
        request.remote_ip.as_deref() == Some("2001:db8::10")
            && request.remote_asn == Some(64_515)
            && request.has_dpi
    }));
    assert!(requests.iter().any(|request| {
        request.domain.as_deref() == Some("sni.example.test")
            && request.remote_asn == Some(64_515)
            && request.has_dpi
    }));
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.remote_ip.as_deref() == Some("198.51.100.10"))
            .filter(|request| request.remote_asn.is_none())
            .count(),
        2
    );
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.remote_ip.as_deref() == Some("2001:db8::bad"))
            .filter(|request| request.remote_asn.is_none())
            .count(),
        2
    );
    assert!(requests.iter().any(|request| {
        request.remote_ip.as_deref() == Some("203.0.113.10") && request.remote_asn == Some(64_514)
    }));
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn destinations_are_enriched_by_the_configured_geo_provider() {
    let state = query_state();
    state.lock().geo_provider = Arc::new(TestGeoProvider);

    // Test default language
    let response = internal_router(state.clone())
        .oneshot(
            Request::builder()
                .uri("/internal/destinations?limit=10")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let destination = &value["data"][0];
    assert_eq!(destination["country_code"], "US");
    assert_eq!(destination["country_name"], "United States");
    assert_eq!(destination["region"], "California");
    assert_eq!(destination["city"], "Los Angeles");
    assert_eq!(destination["latitude"], 34.0522);
    assert_eq!(destination["longitude"], -118.2437);
    assert_eq!(destination["asn"], 64_496);
    assert_eq!(destination["organization"], "Example Network");

    // Test with ?lang=zh-CN
    let response_zh = internal_router(state)
        .oneshot(
            Request::builder()
                .uri("/internal/destinations?limit=10&lang=zh-CN")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response_zh.status(), StatusCode::OK);
    let body_zh = to_bytes(response_zh.into_body(), 16 * 1024).await.unwrap();
    let value_zh: serde_json::Value = serde_json::from_slice(&body_zh).unwrap();
    assert_eq!(value_zh["data"][0]["country_name"], "美国");
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn geo_summary_aggregates_country_and_asn_traffic() {
    let state = query_state();
    state.lock().geo_provider = Arc::new(TestGeoProvider);
    let response = internal_router(state.clone())
        .oneshot(
            Request::builder()
                .uri("/internal/geo")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["data"]["enabled"], true);
    assert_eq!(value["data"]["top_countries"][0]["country_code"], "US");
    assert_eq!(
        value["data"]["top_countries"][0]["country_name"],
        "United States"
    );
    assert_eq!(value["data"]["top_countries"][0]["bytes"], 150);
    assert_eq!(value["data"]["top_asns"][0]["asn"], 64_496);
    assert_eq!(value["data"]["country_distribution"][0]["bytes"], 150);

    // Test with ?lang=zh-CN
    let response_zh = internal_router(state)
        .oneshot(
            Request::builder()
                .uri("/internal/geo?lang=zh-CN")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response_zh.status(), StatusCode::OK);
    let body_zh = to_bytes(response_zh.into_body(), 16 * 1024).await.unwrap();
    let value_zh: serde_json::Value = serde_json::from_slice(&body_zh).unwrap();
    assert_eq!(value_zh["data"]["top_countries"][0]["country_name"], "美国");
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn overview_status_is_small_and_matches_overview() {
    for online in [false, true] {
        let state = query_state();
        let last_seen = if online {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as i64
        } else {
            1_700_000_000_000
        };
        state
            .lock()
            .storage
            .connection()
            .execute("UPDATE gateways SET last_seen = ?1", [last_seen])
            .unwrap();
        let router = internal_router(state);
        let mut responses = Vec::new();
        for path in ["/internal/overview/status", "/internal/overview"] {
            let response = router
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
            if path.ends_with("/status") {
                assert!(body.len() < 1024);
            }
            responses.push(serde_json::from_slice::<serde_json::Value>(&body).unwrap());
        }
        let status = &responses[0]["data"];
        let full = &responses[1]["data"];
        assert_eq!(status.as_object().unwrap().len(), 4);
        assert_eq!(status["controller_version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(
            status["gateway_status"],
            if online { "online" } else { "offline" }
        );
        assert_eq!(status["gateway_status"], full["gateway_status"]);
        assert_eq!(status["gateway"].as_object().unwrap().len(), 5);
        for field in [
            "id",
            "name",
            "last_seen",
            "offline_after_ms",
            "agent_version",
        ] {
            assert_eq!(status["gateway"][field], full["gateway"][field]);
        }
    }
}

#[tokio::test]
async fn overview_status_handles_unenrolled_gateway() {
    let response = internal_router(test_state_with_repository_rules())
        .oneshot(
            Request::builder()
                .uri("/internal/overview/status")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 1024).await.unwrap();
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        value["data"],
        serde_json::json!({
            "gateway_status": "unenrolled", "gateway": null,
            "controller_version": env!("CARGO_PKG_VERSION"),
            "topology": null,
        })
    );
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn overview_reports_stale_gateway_and_capture_health_honestly() {
    let state = query_state();
    state
        .lock()
        .storage
        .connection()
        .execute("UPDATE gateways SET last_seen = 1700000000000", [])
        .unwrap();
    let response = internal_router(state)
        .oneshot(
            Request::builder()
                .uri("/internal/overview")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["data"]["gateway_status"], "offline");
    assert_eq!(value["data"]["gateway"]["name"], "query-router");
    assert_eq!(value["data"]["gateway"]["openwrt_version"], "24.10.0");
    assert_eq!(value["data"]["gateway"]["kernel_version"], "6.6.73");
    assert_eq!(value["data"]["gateway"]["agent_version"], "0.1.0");
    assert_eq!(value["data"]["gateway"]["offloading_status"], "enabled");
    assert_eq!(value["data"]["gateway"]["interface_counter_sanity"], "ok");
    assert!(
        value["data"]["gateway"]["capture_warning"]
            .as_str()
            .unwrap()
            .contains("offline threshold")
    );
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn overview_reports_interface_counter_sanity_warning() {
    let state = query_state();
    let gateway_id = {
        let inner = state.lock();
        inner.gateway.as_ref().unwrap().gateway_id.clone()
    };
    {
        let mut inner = state.lock();
        inner.realtime.update(
            &TelemetryBatch {
                gateway_id,
                boot_id: "boot-query".to_owned(),
                sequence: 2,
                sent_at: 1_700_000_001_000,
                agent_version: "0.1.0".to_owned(),
                protocol_version: PROTOCOL_VERSION,
                health: Some(AgentHealth {
                    observed_at_unix_ms: 1_700_000_001_000,
                    capture_interface: "br-lan".to_owned(),
                    hardware_flow_offload: OffloadStatus::Disabled as i32,
                    interface_counter_sanity: CounterSanityStatus::Degraded as i32,
                    interface_delta_bytes: 524_288,
                    interface_delta_packets: 300,
                    flow_delta_bytes: 65_536,
                    flow_delta_packets: 30,
                    ..AgentHealth::default()
                }),
                ..TelemetryBatch::default()
            },
            &[],
            1_700_000_001_000,
            1_700_000_001_000,
        );
        inner.realtime.publish_pending(tokio::time::Instant::now());
    }
    let response = internal_router(state)
        .oneshot(
            Request::builder()
                .uri("/internal/overview")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        value["data"]["gateway"]["interface_counter_sanity"],
        "degraded"
    );
    assert!(
        value["data"]["gateway"]["capture_warning"]
            .as_str()
            .unwrap()
            .contains("interface counters exceeded")
    );
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn internal_query_api_validates_pagination_ranges_and_unknown_fields() {
    let router = internal_router(query_state());
    for (uri, code) in [
        ("/internal/clients?limit=0", "invalid_pagination"),
        ("/internal/domains?limit=201", "invalid_pagination"),
        ("/internal/clients?offset=1000001", "invalid_pagination"),
        ("/internal/flows?unexpected=true", "invalid_query"),
        ("/internal/flows?ip=not-an-ip", "invalid_ip"),
        ("/internal/flows?protocol=quic", "invalid_protocol"),
        ("/internal/flows?direction=sideways", "invalid_direction"),
        ("/internal/flows?cursor=broken", "invalid_cursor"),
        ("/internal/clients/-1?limit=10", "invalid_client_id"),
        (
            "/internal/applications/INVALID!?limit=10",
            "invalid_application_id",
        ),
        (
            "/internal/applications/unknown?category=INVALID!",
            "invalid_category_id",
        ),
        ("/internal/traffic?from=20&to=10", "invalid_time_range"),
        (
            "/internal/traffic?group_by=unsupported_group",
            "invalid_group_by",
        ),
        ("/internal/insights?unexpected=true", "invalid_query"),
        (
            "/internal/insights?from=0&to=2678400000",
            "invalid_time_range",
        ),
        ("/internal/insights?limit=201", "invalid_pagination"),
    ] {
        let response = router
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
        let body = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["schema_version"], 1, "{uri}");
        assert_eq!(value["error"]["code"], code, "{uri}");
        assert!(value.get("pagination").is_some(), "{uri}");
    }
}

#[tokio::test]
async fn request_timeout_returns_http_408() {
    let response = public_router(test_state())
        .oneshot(
            Request::builder()
                .uri("/test/slow")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
}

#[tokio::test]
async fn both_listeners_bind_and_internal_listener_is_loopback() {
    let config = CollectorConfig {
        public_addr: "127.0.0.1:0".parse().unwrap(),
        internal_addr: "127.0.0.1:0".parse().unwrap(),
        ui_listener: None,
        ui_dist_dir: PathBuf::from("/app/ui"),
        enrollment_token: ENROLLMENT_TOKEN.to_owned(),
        database_path: PathBuf::from(":memory:"),
        storage_backend: StorageBackendMode::V2,
        v2_data_dir: None,
        clickhouse_config: ClickHouseConfig::default(),
        classifier_socket: PathBuf::from("/tmp/classifierd.sock"),
        geo_directory: PathBuf::from(DEFAULT_GEO_DIRECTORY),
        mac_dataset_path: default_mac_dataset_path(&PathBuf::from(":memory:")),
        mac_dataset_source_url: DEFAULT_MAC_DATASET_SOURCE_URL.to_owned(),
        icon_cache_config: IconCacheConfig::default(),
        legacy_probe_dir: None,
    };
    let (public, internal) = match bind_listeners(&config).await {
        Ok(listeners) => listeners,
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => return,
        Err(error) => panic!("listener binding failed: {error}"),
    };
    assert_ne!(public.local_addr().unwrap().port(), 0);
    assert!(internal.local_addr().unwrap().ip().is_loopback());
    assert_ne!(internal.local_addr().unwrap().port(), 0);
}

fn test_ui_router(dir: &Path, state: CollectorState) -> Router {
    let internal = internal_router(state.clone());
    ui::listener::router(dir, state, Arc::from(UI_TEST_SESSION_SECRET), internal)
}

async fn setup_ui_cookie(app: &Router) -> String {
    let response = app
        .clone()
        .oneshot(
            Request::post("/api/auth/setup")
                .header("host", "netqmon.test")
                .header("origin", "http://netqmon.test")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"username":"admin","password":"test-password-123"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.headers()[axum::http::header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split_once(';')
        .unwrap()
        .0
        .to_owned()
}

#[tokio::test]
async fn ui_listener_serves_assets_and_spa_with_expected_cache_headers() {
    use axum::http::header::CACHE_CONTROL;
    use std::fs;

    let dir = tempdir().unwrap();
    fs::create_dir_all(dir.path().join("assets")).unwrap();
    fs::write(dir.path().join("index.html"), "<main>app</main>").unwrap();
    fs::write(dir.path().join("assets/x.js"), "console.log('x')").unwrap();
    let app = test_ui_router(dir.path(), test_state());

    for uri in [
        "/assets/x.js",
        "/clients/123",
        "/applications/protocol%3Atls",
    ] {
        let response = app
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{uri}");
        let cache = response
            .headers()
            .get(CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap();
        if uri == "/assets/x.js" {
            assert_eq!(cache, "public, max-age=31536000, immutable");
        } else {
            assert_eq!(cache, "no-cache");
            assert_eq!(
                to_bytes(response.into_body(), 1024).await.unwrap(),
                "<main>app</main>"
            );
        }
    }
}

#[tokio::test]
async fn ui_listener_rejects_api_and_internal_paths_as_json() {
    let dir = tempdir().unwrap();
    std::fs::write(dir.path().join("index.html"), "index").unwrap();
    let app = test_ui_router(dir.path(), test_state());
    for (uri, expected) in [
        ("/api/auth/unknown", "unknown API resource"),
        ("/internal/health", "not_found"),
        ("/internal/auth/status", "not_found"),
    ] {
        let response = app
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            response.headers().get(CONTENT_TYPE).unwrap(),
            "application/json"
        );
        let body = to_bytes(response.into_body(), 1024).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()["error"],
            expected
        );
    }
}

#[tokio::test]
async fn ui_realtime_and_releases_require_a_live_cookie() {
    let dir = tempdir().unwrap();
    let app = test_ui_router(dir.path(), test_state());
    for uri in ["/api/realtime", "/api/system/releases"] {
        let response = app
            .clone()
            .oneshot(Request::get(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            parse_json(response).await,
            serde_json::json!({"error": "unauthorized"})
        );
    }
}

#[tokio::test]
async fn ui_realtime_forwards_sse_query_headers_and_stream_lifetime() {
    use axum::extract::{RawQuery, State};
    use axum::http::header::{CACHE_CONTROL, COOKIE};
    use futures_util::StreamExt;

    let (sender, _) = tokio::sync::broadcast::channel::<()>(1);
    let internal = Router::new()
        .route(
            "/internal/realtime/stream",
            get(
                |State(sender): State<tokio::sync::broadcast::Sender<()>>,
                 RawQuery(query): RawQuery| async move {
                    let receiver = sender.subscribe();
                    Sse::new(stream::unfold(
                        (query, receiver),
                        |(query, mut receiver)| async move {
                            let data = if let Some(query) = query {
                                query
                            } else {
                                receiver.recv().await.ok()?;
                                "next".to_owned()
                            };
                            let event = Event::default().data(data);
                            Some((Ok::<_, Infallible>(event), (None, receiver)))
                        },
                    ))
                },
            ),
        )
        .with_state(sender.clone());
    let dir = tempdir().unwrap();
    let app = ui::listener::router(
        dir.path(),
        test_state(),
        Arc::from(UI_TEST_SESSION_SECRET),
        internal,
    );
    let cookie = setup_ui_cookie(&app).await;

    for (query, expected) in [
        (
            "status_only=true&summary=true&clients=true",
            "status_only=true&summary=true&clients=true",
        ),
        (
            "status_only=false&status_only=true&%73ummary=%74rue&summary=false&clients=True&extra=true",
            "summary=true",
        ),
    ] {
        let response = tokio::time::timeout(
            Duration::from_secs(1),
            app.clone().oneshot(
                Request::get(format!("/api/realtime?{query}"))
                    .header(COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            ),
        )
        .await
        .expect("the response must not wait for the SSE stream to end")
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[CONTENT_TYPE], "text/event-stream");
        assert_eq!(response.headers()[CACHE_CONTROL], "no-cache, no-transform");
        assert_eq!(response.headers()["x-accel-buffering"], "no");
        assert_eq!(sender.receiver_count(), 1);
        let mut stream = response.into_body().into_data_stream();
        assert_eq!(
            stream.next().await.unwrap().unwrap(),
            format!("data: {expected}\n\n")
        );
        assert!(stream.next().now_or_never().is_none());
        drop(stream);
        assert_eq!(sender.receiver_count(), 0);
    }
}

#[tokio::test]
#[cfg(feature = "storage-v2")]
async fn ui_api_overview_matches_the_internal_response() {
    use axum::http::header::{ACCEPT_LANGUAGE, CACHE_CONTROL, COOKIE};

    let dir = tempdir().unwrap();
    let state = CollectorState::open(ENROLLMENT_TOKEN, &dir.path().join("netqmon.db")).unwrap();
    let internal = internal_router(state.clone());
    let app = ui::listener::router(
        dir.path(),
        state,
        Arc::from(UI_TEST_SESSION_SECRET),
        internal.clone(),
    );
    let cookie = setup_ui_cookie(&app).await;
    let ui = app
        .oneshot(
            Request::get("/api/overview?summary=true")
                .header(COOKIE, &cookie)
                .header(ACCEPT_LANGUAGE, "zh-CN")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let direct = internal
        .oneshot(
            Request::get("/internal/overview?summary=true")
                .header(ACCEPT_LANGUAGE, "zh-CN")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ui.status(), StatusCode::OK);
    assert_eq!(ui.status(), direct.status());
    for name in [CONTENT_TYPE, CACHE_CONTROL] {
        assert_eq!(ui.headers().get(&name), direct.headers().get(&name));
    }
    assert_eq!(parse_json(ui).await, parse_json(direct).await);
}

#[tokio::test]
async fn ui_api_requires_a_live_cookie_and_validates_paths_and_methods() {
    use axum::http::header::COOKIE;
    use serde_json::json;

    let dir = tempdir().unwrap();
    let app = test_ui_router(dir.path(), test_state());
    let response = app
        .clone()
        .oneshot(
            Request::get("/api/overview")
                .header(AUTHORIZATION, "Bearer ignored")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(parse_json(response).await, json!({"error": "unauthorized"}));

    let cookie = setup_ui_cookie(&app).await;
    for (method, uri, status, error) in [
        (
            "GET",
            "/api/foo",
            StatusCode::NOT_FOUND,
            "unknown API resource",
        ),
        (
            "GET",
            "/api/clients/x%2Fy",
            StatusCode::NOT_FOUND,
            "unknown API resource",
        ),
        (
            "GET",
            "/api/applications/protocol:",
            StatusCode::NOT_FOUND,
            "unknown API resource",
        ),
        (
            "GET",
            "/api/clients/protocol:tls",
            StatusCode::NOT_FOUND,
            "unknown API resource",
        ),
        (
            "PATCH",
            "/api/clients/x",
            StatusCode::METHOD_NOT_ALLOWED,
            "method not allowed",
        ),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), status, "{method} {uri}");
        assert_eq!(parse_json(response).await, json!({"error": error}));
    }

    for uri in [
        "/api/applications/protocol:tls",
        "/api/applications/protocol%3Atls",
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::get(format!("{uri}?limit=0"))
                    .header(COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        // Only the internal query handler checks the page size.
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
    }
}

async fn ui_policy_spec(state: &CollectorState) -> serde_json::Value {
    let gateway = enroll_agent(&public_router(state.clone())).await;
    state
        .lock()
        .storage
        .sqlite_connection()
        .unwrap()
        .execute(
            "INSERT INTO devices(gateway_id, mac, display_name, hostname, first_seen, last_seen)
             VALUES (?1, X'AABBCCDDEEFF', 'Laptop', 'laptop', 0, 0)",
            [&gateway.gateway_id],
        )
        .unwrap();
    serde_json::json!({
        "schema_version": 1,
        "gateway_id": gateway.gateway_id,
        "name": "Test policy",
        "description": "",
        "enabled": false,
        "priority": 500,
        "selectors": {
            "clients": ["aa:bb:cc:dd:ee:ff"],
            "applications": [],
            "categories": [],
            "min_application_confidence": 0.85
        },
        "network": { "scope": "internet", "direction": "both" },
        "action": { "type": "block", "download_bps": null, "upload_bps": null },
        "schedule": null
    })
}

#[tokio::test]
async fn ui_api_policy_writes_check_origin_and_forward_preconditions() {
    use axum::http::header::{COOKIE, IF_MATCH};
    use serde_json::json;

    let dir = tempdir().unwrap();
    let state = test_state();
    let spec = ui_policy_spec(&state).await;
    let app = test_ui_router(dir.path(), state);
    let cookie = setup_ui_cookie(&app).await;
    let write = |method, uri: &str, origin: &str| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("host", "netqmon.test")
            .header("origin", origin)
            .header(COOKIE, &cookie)
            .header(AUTHORIZATION, "Bearer browser-supplied-token")
    };
    let response = app
        .clone()
        .oneshot(
            write("POST", "/api/policies", "http://other.test")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        parse_json(response).await,
        json!({"error": "invalid origin"})
    );

    let create = || write("POST", "/api/policies", "http://netqmon.test");
    let response = app
        .clone()
        .oneshot(create().body(Body::from(spec.to_string())).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PRECONDITION_REQUIRED);

    let response = app
        .clone()
        .oneshot(
            create()
                .header(IF_MATCH, r#""rev:0""#)
                .body(Body::from(spec.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let created = parse_json(response).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["data"]["policy"]["id"].as_str().unwrap();
    let path = format!("/api/policies/{id}");
    let response = app
        .clone()
        .oneshot(
            write("PUT", &path, "http://netqmon.test")
                .header(IF_MATCH, r#""rev:1""#)
                .header("x-expected-policy-version", "1")
                .body(Body::from(spec.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let response = app
        .oneshot(
            write("DELETE", &path, "http://netqmon.test")
                .header(IF_MATCH, r#""rev:1""#)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(
        to_bytes(response.into_body(), 1024)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn ui_auth_session_lifecycle() {
    use axum::http::header::{COOKIE, SET_COOKIE};
    use serde_json::json;

    let dir = tempdir().unwrap();
    let app = test_ui_router(dir.path(), test_state());
    let status = Request::get("/api/auth/status")
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(status).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        parse_json(response).await,
        json!({"schema_version": 1, "data": {"setup_required": true}})
    );

    let me = Request::get("/api/auth/me").body(Body::empty()).unwrap();
    let response = app.clone().oneshot(me).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(parse_json(response).await, json!({"error": "unauthorized"}));

    let mut user = None;
    let mut login_cookie = String::new();
    for (path, protocol) in [("setup", "http"), ("login", "https")] {
        let request = Request::post(format!("/api/auth/{path}"))
            .header("host", "netqmon.test")
            .header("origin", format!("{protocol}://netqmon.test"))
            .header("x-forwarded-proto", protocol)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"username":"admin","password":"test-password-123"}"#,
            ))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let set_cookie = response.headers()[SET_COOKIE].to_str().unwrap().to_owned();
        println!("{path} Set-Cookie: {set_cookie}");
        let (cookie, attributes) = set_cookie.split_once("; ").unwrap();
        let signed = cookie.strip_prefix("netqmon_session=").unwrap();
        let payload = ui::session::open(signed, UI_TEST_SESSION_SECRET, unix_time_ms()).unwrap();
        let expires = httpdate::fmt_http_date(
            std::time::UNIX_EPOCH + Duration::from_millis(payload.expires_at_ms),
        );
        assert_eq!(
            attributes,
            format!(
                "HttpOnly; SameSite=Lax; Path=/; Expires={expires}; Priority=High{}",
                if protocol == "https" { "; Secure" } else { "" }
            )
        );
        let expected_user = json!({"id": payload.user_id, "username": "admin"});
        assert_eq!(
            parse_json(response).await,
            json!({"schema_version": 1, "data": {"user": expected_user}})
        );
        if let Some(setup_user) = &user {
            assert_eq!(&expected_user, setup_user);
            login_cookie = cookie.to_owned();
        }
        user = Some(expected_user);
    }

    let authenticated_get = |uri| {
        Request::get(uri)
            .header(COOKIE, format!("other=ignored; {login_cookie}"))
            .body(Body::empty())
            .unwrap()
    };
    let response = app
        .clone()
        .oneshot(authenticated_get("/api/auth/me"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[axum::http::header::CACHE_CONTROL],
        "no-store"
    );
    assert_eq!(parse_json(response).await, json!({"user": user.unwrap()}));

    let logout = Request::post("/api/auth/logout")
        .header("host", "netqmon.test")
        .header("origin", "http://netqmon.test")
        .header(COOKIE, &login_cookie)
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(logout).await.unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let clear_cookie = response.headers()[SET_COOKIE].to_str().unwrap();
    assert_eq!(clear_cookie, ui::auth::CLEAR_SESSION_COOKIE);
    println!("logout Set-Cookie: {clear_cookie}");
    assert!(
        to_bytes(response.into_body(), 1024)
            .await
            .unwrap()
            .is_empty()
    );
    for uri in ["/api/auth/me", "/api/overview"] {
        let response = app.clone().oneshot(authenticated_get(uri)).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(parse_json(response).await, json!({"error": "unauthorized"}));
    }
}

#[tokio::test]
async fn ui_auth_rejects_cross_origin_before_reading_credentials() {
    let dir = tempdir().unwrap();
    let app = test_ui_router(dir.path(), test_state());
    for path in ["setup", "login", "logout"] {
        let request = Request::post(format!("/api/auth/{path}"))
            .header("host", "netqmon.test")
            .header("origin", "https://other.test")
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
        assert_eq!(
            parse_json(response).await,
            serde_json::json!({"error": "invalid origin"})
        );
    }
}

#[test]
fn ui_configuration_parses_defaults_disable_and_fail_closed() {
    use std::collections::HashMap;
    use std::ffi::OsString;

    fn config(pairs: &[(&str, &str)]) -> Result<CollectorConfig, ConfigError> {
        let mut values = HashMap::from([(
            "NETQMON_COLLECTOR_ENROLLMENT_TOKEN".to_owned(),
            OsString::from(ENROLLMENT_TOKEN),
        )]);
        for (key, value) in pairs {
            values.insert((*key).to_owned(), OsString::from(value));
        }
        CollectorConfig::from_env_with(|key| values.get(key).cloned())
    }

    let defaults = config(&[("NETQMON_SESSION_SECRET", UI_TEST_SESSION_SECRET)]).unwrap();
    let (addr, secret) = defaults.ui_listener.unwrap();
    assert_eq!(addr, "0.0.0.0:3000".parse().unwrap());
    assert_eq!(&*secret, UI_TEST_SESSION_SECRET);
    assert_eq!(defaults.ui_dist_dir, PathBuf::from("/app/ui"));

    for disabled in ["off", "disabled", "false", ""] {
        let parsed = config(&[("NETQMON_UI_ADDR", disabled)]).unwrap();
        assert!(parsed.ui_listener.is_none(), "{disabled:?}");
    }
    assert!(config(&[("NETQMON_UI_ADDR", "not-an-address")]).is_err());
    assert!(matches!(config(&[]), Err(error) if error.0.contains("NETQMON_SESSION_SECRET")));
    assert!(matches!(
        config(&[("NETQMON_SESSION_SECRET", "short")]),
        Err(error) if error.0.contains("at least 32 bytes")
    ));
}

#[test]
fn default_mac_dataset_path_uses_database_directory() {
    assert_eq!(
        default_mac_dataset_path(Path::new("/var/lib/netqmon/netqmon.db")),
        PathBuf::from("/var/lib/netqmon/mac-prefixes.json")
    );
    assert_eq!(
        default_mac_dataset_path(Path::new("netqmon.db")),
        PathBuf::from("mac-prefixes.json")
    );
}

#[test]
fn default_geo_directory_uses_database_directory() {
    let actual = default_geo_directory(Path::new("/var/lib/netqmon/netqmon.db"));
    if Path::new(DEFAULT_GEO_DIRECTORY).is_dir() || Path::new("/data").is_dir() {
        assert_eq!(actual, PathBuf::from(DEFAULT_GEO_DIRECTORY));
    } else {
        assert_eq!(actual, PathBuf::from("/var/lib/netqmon/geo"));
    }
}

#[tokio::test]
async fn enrollment_requires_token_and_allows_only_one_active_gateway() {
    let state = test_state();
    let router = public_router(state.clone());
    let missing = router
        .clone()
        .oneshot(enrollment_request(""))
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);

    let enrolled = enroll_agent(&router).await;
    assert!(!enrolled.gateway_id.is_empty());
    assert_eq!(enrolled.agent_token.len(), 64);

    let repeated = router
        .clone()
        .oneshot(enrollment_request(ENROLLMENT_TOKEN))
        .await
        .unwrap();
    assert_eq!(repeated.status(), StatusCode::CONFLICT);
    let message = to_bytes(repeated.into_body(), 1024).await.unwrap();
    assert!(String::from_utf8_lossy(&message).contains("already enrolled"));

    let repeated_invalid = router.oneshot(enrollment_request("wrong")).await.unwrap();
    assert_eq!(repeated_invalid.status(), StatusCode::UNAUTHORIZED);
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn stale_gateway_enrollment_rotates_token_and_preserves_history() {
    let state = test_state();
    let router = public_router(state.clone());
    let enrolled = enroll_agent(&router).await;
    let batch = sample_batch(&enrolled.gateway_id, 1);
    let response = router
        .clone()
        .oneshot(telemetry_request(&batch, &enrolled.agent_token))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    let stale_at = unix_time_ms().saturating_sub(GATEWAY_REPLACEMENT_STALE_AFTER_MS + 1);
    state
        .lock()
        .storage
        .connection()
        .execute(
            "UPDATE gateways SET last_seen = ?1",
            [i64::try_from(stale_at).unwrap()],
        )
        .unwrap();

    let replacement = enroll_agent(&router).await;
    assert_eq!(replacement.gateway_id, enrolled.gateway_id);
    assert_ne!(replacement.agent_token, enrolled.agent_token);

    let old_token_response = router
        .clone()
        .oneshot(telemetry_request(
            &sample_batch(&replacement.gateway_id, 2),
            &enrolled.agent_token,
        ))
        .await
        .unwrap();
    assert_eq!(old_token_response.status(), StatusCode::UNAUTHORIZED);

    let new_token_response = router
        .clone()
        .oneshot(telemetry_request(
            &sample_batch(&replacement.gateway_id, 2),
            &replacement.agent_token,
        ))
        .await
        .unwrap();
    assert_eq!(new_token_response.status(), StatusCode::NO_CONTENT);

    let history_count: i64 = state
        .lock()
        .storage
        .connection()
        .query_row("SELECT COUNT(*) FROM ingest_batches", [], |row| row.get(0))
        .unwrap();
    assert_eq!(history_count, 2);
}

#[tokio::test]
async fn concurrent_stale_enrollment_rotates_gateway_only_once() {
    let state = test_state();
    let router = public_router(state.clone());
    let enrolled = enroll_agent(&router).await;
    let stale_at = unix_time_ms().saturating_sub(GATEWAY_REPLACEMENT_STALE_AFTER_MS + 1);
    state
        .lock()
        .storage
        .connection()
        .execute(
            "UPDATE gateways SET last_seen = ?1",
            [i64::try_from(stale_at).unwrap()],
        )
        .unwrap();

    let first = router.clone().oneshot(enrollment_request(ENROLLMENT_TOKEN));
    let second = router.clone().oneshot(enrollment_request(ENROLLMENT_TOKEN));
    let (first, second) = tokio::join!(first, second);
    let statuses = [first.unwrap().status(), second.unwrap().status()];
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == StatusCode::OK)
            .count(),
        1
    );
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == StatusCode::CONFLICT)
            .count(),
        1
    );

    let gateway = state.lock().storage.gateway().unwrap().unwrap();
    assert_eq!(gateway.id, enrolled.gateway_id);
    assert_ne!(gateway.agent_token_hash, hash_token(&enrolled.agent_token));
}

#[tokio::test]
async fn invalid_agent_token_is_rejected_before_payload_processing() {
    let state = test_state();
    let router = public_router(state.clone());
    let _enrollment = enroll_agent(&router).await;
    let response = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/ingest/telemetry")
                .header(AUTHORIZATION, "Bearer wrong")
                .body(Body::from("not protobuf"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(state.stats().accepted_batches, 0);
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn duplicate_batch_counts_traffic_only_once() {
    let state = test_state();
    let router = public_router(state.clone());
    let enrollment = enroll_agent(&router).await;
    let batch = sample_batch(&enrollment.gateway_id, 1);

    let first = router
        .clone()
        .oneshot(telemetry_request(&batch, &enrollment.agent_token))
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::NO_CONTENT);
    let duplicate = router
        .oneshot(telemetry_request(&batch, &enrollment.agent_token))
        .await
        .unwrap();
    assert_eq!(duplicate.status(), StatusCode::OK);
    assert_eq!(
        state.stats(),
        IngestStats {
            accepted_batches: 1,
            dedupe_hits: 1,
            traffic_bytes: 150,
        }
    );
    state
        .lock()
        .realtime
        .publish_pending(tokio::time::Instant::now());
    let realtime = state.realtime_snapshot();
    assert_eq!(realtime.history.len(), 1);
    assert_eq!(realtime.total.upload_bytes_per_second, 100);
}

#[tokio::test]
async fn rejects_too_many_flows_and_oversized_wire_body() {
    let state = test_state();
    let router = public_router(state.clone());
    let enrollment = enroll_agent(&router).await;
    let mut batch = sample_batch(&enrollment.gateway_id, 1);
    batch.flows = vec![FlowDelta::default(); MAX_FLOWS_PER_BATCH + 1];
    let response = router
        .clone()
        .oneshot(telemetry_request(&batch, &enrollment.agent_token))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let response = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/ingest/telemetry")
                .header(AUTHORIZATION, format!("Bearer {}", enrollment.agent_token))
                .body(Body::from(vec![0; MAX_BODY_BYTES + 1]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(state.stats().accepted_batches, 0);
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn synthetic_agent_sustains_one_second_batches() {
    let state = test_state();
    let router = public_router(state.clone());
    let enrollment = enroll_agent(&router).await;

    for sequence in 1..=10 {
        let batch = sample_batch(&enrollment.gateway_id, sequence);
        let response = router
            .clone()
            .oneshot(telemetry_request(&batch, &enrollment.agent_token))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
    }
    assert_eq!(
        state.stats(),
        IngestStats {
            accepted_batches: 10,
            dedupe_hits: 0,
            traffic_bytes: 1_500,
        }
    );
}

#[cfg(feature = "storage-v2")]
#[test]
fn gateway_auth_and_traffic_survive_collector_restart() {
    let directory = tempdir().unwrap();
    let database_path = directory.path().join("netqmon.db");
    let request = EnrollRequest {
        enrollment_token: ENROLLMENT_TOKEN.to_owned(),
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        boot_id: "boot-1".to_owned(),
        gateway_name: "router".to_owned(),
    };
    let state = CollectorState::open(ENROLLMENT_TOKEN, &database_path).unwrap();
    let enrollment = state.enroll(&request).unwrap();
    let batch = sample_batch(&enrollment.gateway_id, 1);
    assert_eq!(
        state.accept_batch(&batch).unwrap(),
        BatchDisposition::Accepted
    );
    drop(state);

    let restarted = CollectorState::open(ENROLLMENT_TOKEN, &database_path).unwrap();
    assert_eq!(
        restarted.authenticate(&enrollment.agent_token),
        Some(enrollment.gateway_id)
    );
    let traffic: u64 = restarted
        .v2_queries
        .as_ref()
        .unwrap()
        .lock()
        .unwrap()
        .backend
        .sessions()
        .unwrap()
        .map(|fact| fact.upload_bytes + fact.download_bytes)
        .sum();
    assert_eq!(traffic, 150);
    assert_eq!(
        restarted.accept_batch(&batch).unwrap(),
        BatchDisposition::Duplicate
    );
}

#[test]
fn rotated_gateway_credentials_survive_collector_restart() {
    let directory = tempdir().unwrap();
    let database_path = directory.path().join("netqmon.db");
    let request = EnrollRequest {
        enrollment_token: ENROLLMENT_TOKEN.to_owned(),
        agent_version: "0.1.0-beta.4".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        boot_id: "boot-1".to_owned(),
        gateway_name: "router".to_owned(),
    };
    let state = CollectorState::open(ENROLLMENT_TOKEN, &database_path).unwrap();
    let initial = state.enroll(&request).unwrap();
    let stale_at = unix_time_ms().saturating_sub(GATEWAY_REPLACEMENT_STALE_AFTER_MS + 1);
    state
        .lock()
        .storage
        .connection()
        .execute(
            "UPDATE gateways SET last_seen = ?1",
            [i64::try_from(stale_at).unwrap()],
        )
        .unwrap();
    let replacement = state.enroll(&request).unwrap();
    assert_eq!(replacement.gateway_id, initial.gateway_id);
    assert_ne!(replacement.agent_token, initial.agent_token);
    drop(state);

    let restarted = CollectorState::open(ENROLLMENT_TOKEN, &database_path).unwrap();
    assert_eq!(
        restarted.authenticate(&replacement.agent_token),
        Some(replacement.gateway_id)
    );
    assert_eq!(restarted.authenticate(&initial.agent_token), None);
}

#[cfg(feature = "storage-v2")]
#[test]
fn dns_attribution_classifies_each_client_without_cross_talk() {
    let state = CollectorState::with_storage(
        ENROLLMENT_TOKEN,
        SqliteStorage::open_control_plane_in_memory().unwrap(),
        crate::classifier::ClassifierHandle::test_default(),
    )
    .unwrap();
    let enrollment = state
        .enroll(&EnrollRequest {
            enrollment_token: ENROLLMENT_TOKEN.to_owned(),
            agent_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            boot_id: "boot-1".to_owned(),
            gateway_name: "router".to_owned(),
        })
        .unwrap();
    let observed_at = 1_700_000_000_000;
    let shared_address = vec![203, 0, 113, 9];
    let clients = [vec![192, 0, 2, 10], vec![192, 0, 2, 11]];
    let domains = ["www.youtube.com", "api.openai.com"];
    let mut batch = TelemetryBatch {
        gateway_id: enrollment.gateway_id,
        boot_id: "boot-1".to_owned(),
        sequence: 1,
        sent_at: observed_at,
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        ..TelemetryBatch::default()
    };
    for (index, client) in clients.iter().enumerate() {
        batch.dns_observations.push(DnsObservation {
            client_ip: client.clone(),
            domain: domains[index].to_owned(),
            answer_ip: shared_address.clone(),
            record_type: DnsRecordType::A as i32,
            ttl_seconds: 60,
            observed_at_unix_ms: observed_at,
        });
        batch.flows.push(FlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: client.clone(),
            client_port: 50_000 + u32::try_from(index).unwrap(),
            remote_ip: shared_address.clone(),
            remote_port: 443,
            direction: 1,
            upload_bytes: 100,
            download_bytes: 50,
            packets: 3,
            first_seen_unix_ms: observed_at,
            last_seen_unix_ms: observed_at,
            lifecycle: FlowLifecycle::Ended as i32,
            ..FlowDelta::default()
        });
    }
    assert_eq!(
        state.accept_batch(&batch).unwrap(),
        BatchDisposition::Accepted
    );

    let v2 = state.v2_queries.as_ref().unwrap().lock().unwrap();
    let mut records: Vec<_> = v2.backend.session_records().unwrap().collect();
    records.sort_by_key(|record| record.fact.key.client_ip);
    let rows: Vec<_> = records
        .iter()
        .map(|record| {
            let attr = record.attribution;
            (
                attr.domain.clone().unwrap(),
                attr.application_id.clone(),
                attr.category_id.clone(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        vec![
            (
                "www.youtube.com".to_owned(),
                "youtube".to_owned(),
                "streaming".to_owned(),
            ),
            (
                "api.openai.com".to_owned(),
                "openai".to_owned(),
                "ai".to_owned(),
            ),
        ]
    );
}

// ---------- Phase 10 auth integration tests ----------

fn auth_status_request() -> Request<Body> {
    Request::builder()
        .uri("/internal/auth/status")
        .body(Body::empty())
        .unwrap()
}

fn auth_setup_request(username: &str, password: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/internal/auth/setup")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({ "username": username, "password": password }).to_string(),
        ))
        .unwrap()
}

fn auth_login_request(username: &str, password: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/internal/auth/login")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({ "username": username, "password": password }).to_string(),
        ))
        .unwrap()
}

fn auth_verify_request(token: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/internal/auth/verify")
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap()
}

fn auth_logout_request(token: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/internal/auth/logout")
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap()
}

async fn parse_json(response: axum::http::Response<Body>) -> serde_json::Value {
    let body = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
    serde_json::from_slice(&body).unwrap()
}

#[tokio::test]
async fn auth_status_reports_setup_required_initially() {
    let router = internal_router(test_state());
    let response = router.oneshot(auth_status_request()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = parse_json(response).await;
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["data"]["setup_required"], true);
}

#[tokio::test]
async fn auth_http_rejections_keep_status_and_body_bytes() {
    let router = internal_router(test_state());
    for path in ["/internal/auth/setup", "/internal/auth/login"] {
        for (content_type, body, expected_status, expected_body) in [
            (
                None,
                "{}",
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "Expected request with `Content-Type: application/json`",
            ),
            (
                Some("application/json"),
                "{",
                StatusCode::BAD_REQUEST,
                "Failed to parse the request body as JSON: EOF while parsing an object at line 1 column 1",
            ),
            (
                Some("application/json"),
                "{}",
                StatusCode::UNPROCESSABLE_ENTITY,
                "Failed to deserialize the JSON body into the target type: missing field `username` at line 1 column 2",
            ),
        ] {
            let mut request = Request::builder().method("POST").uri(path);
            if let Some(content_type) = content_type {
                request = request.header(CONTENT_TYPE, content_type);
            }
            let response = router
                .clone()
                .oneshot(request.body(Body::from(body)).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), expected_status, "{path}");
            let body = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
            assert_eq!(body.as_ref(), expected_body.as_bytes(), "{path}");
        }
    }

    for (request, expected_status, expected_body) in [
        (
            auth_login_request("", ""),
            StatusCode::UNAUTHORIZED,
            r#"{"error":{"code":"invalid_login","message":"invalid username or password"},"schema_version":1}"#,
        ),
        (
            auth_verify_request("invalid-token"),
            StatusCode::UNAUTHORIZED,
            r#"{"error":{"code":"unauthorized","message":"a valid session is required"},"schema_version":1}"#,
        ),
        (
            auth_logout_request("invalid-token"),
            StatusCode::NO_CONTENT,
            "",
        ),
    ] {
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), expected_status);
        let body = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
        assert_eq!(body.as_ref(), expected_body.as_bytes());
    }
}

#[tokio::test]
async fn setup_creates_admin_and_blocks_duplicate() {
    let state = test_state();
    let router = internal_router(state);

    // Initial setup succeeds.
    let response = router
        .clone()
        .oneshot(auth_setup_request("admin", "strongpassword12"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = parse_json(response).await;
    assert_eq!(json["schema_version"], 1);
    assert!(!json["data"]["session_token"].as_str().unwrap().is_empty());
    assert!(!json["data"]["user"]["id"].as_str().unwrap().is_empty());
    assert_eq!(json["data"]["user"]["username"], "admin");
    assert!(json["data"]["expires_at"].as_u64().unwrap() > 0);

    // Status now reports setup complete.
    let response = router.clone().oneshot(auth_status_request()).await.unwrap();
    let json = parse_json(response).await;
    assert_eq!(json["data"]["setup_required"], false);

    // Duplicate setup is rejected with 409.
    let response = router
        .oneshot(auth_setup_request("admin2", "anotherpassword12"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let json = parse_json(response).await;
    assert_eq!(json["error"]["code"], "setup_complete");
}

#[tokio::test]
async fn setup_validates_credential_requirements() {
    let router = internal_router(test_state());

    // Username too short.
    let response = router
        .clone()
        .oneshot(auth_setup_request("ab", "strongpassword12"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let json = parse_json(response).await;
    assert_eq!(json["error"]["code"], "invalid_credentials");

    // Password too short.
    let response = router
        .oneshot(auth_setup_request("admin", "short"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn login_with_valid_credentials_issues_session() {
    let state = test_state();
    let router = internal_router(state);

    // Setup admin first.
    let response = router
        .clone()
        .oneshot(auth_setup_request("admin", "correcthorsebattery"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // Login with valid credentials.
    let response = router
        .clone()
        .oneshot(auth_login_request("admin", "correcthorsebattery"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = parse_json(response).await;
    assert_eq!(json["schema_version"], 1);
    assert!(!json["data"]["session_token"].as_str().unwrap().is_empty());
    assert_eq!(json["data"]["user"]["username"], "admin");
}

#[tokio::test]
async fn login_with_invalid_credentials_returns_unauthorized() {
    let state = test_state();
    let router = internal_router(state);

    // Setup admin first.
    let response = router
        .clone()
        .oneshot(auth_setup_request("admin", "correcthorsebattery"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // Wrong password.
    let response = router
        .clone()
        .oneshot(auth_login_request("admin", "wrongpassword12"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let json = parse_json(response).await;
    assert_eq!(json["error"]["code"], "invalid_login");

    // Non-existent user.
    let response = router
        .oneshot(auth_login_request("nonexistent", "somepassword12"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn verify_with_valid_session_returns_user_info() {
    let state = test_state();
    let router = internal_router(state);

    // Setup admin and extract token.
    let response = router
        .clone()
        .oneshot(auth_setup_request("admin", "correcthorsebattery"))
        .await
        .unwrap();
    let json = parse_json(response).await;
    let token = json["data"]["session_token"].as_str().unwrap().to_owned();

    // Verify returns user info.
    let response = router
        .clone()
        .oneshot(auth_verify_request(&token))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = parse_json(response).await;
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["data"]["user"]["username"], "admin");
    assert!(json["data"]["expires_at"].as_u64().unwrap() > 0);

    // Verify with invalid token returns 401.
    let response = router
        .oneshot(auth_verify_request("invalid-token"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn logout_invalidates_session() {
    let state = test_state();
    let router = internal_router(state);

    // Setup admin and extract token.
    let response = router
        .clone()
        .oneshot(auth_setup_request("admin", "correcthorsebattery"))
        .await
        .unwrap();
    let json = parse_json(response).await;
    let token = json["data"]["session_token"].as_str().unwrap().to_owned();

    // Session is initially valid.
    let response = router
        .clone()
        .oneshot(auth_verify_request(&token))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // Logout.
    let response = router
        .clone()
        .oneshot(auth_logout_request(&token))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    // Session is now invalid.
    let response = router.oneshot(auth_verify_request(&token)).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn settings_retention_endpoints_and_manual_run() {
    let state = test_state();
    let router = internal_router(state);

    // 1. GET returns default retention
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/internal/settings/retention")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = parse_json(response).await;
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["data"]["flow_sessions_days"], 1);
    assert_eq!(json["data"]["dns_days"], 7);
    assert_eq!(json["data"]["minute_days"], 30);
    assert_eq!(json["data"]["hour_days"], 365);
    assert_eq!(json["data"]["day_days"], 0);

    // 2. PUT with invalid minute_days: 0 returns 400
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/internal/settings/retention")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"flow_sessions_days":7,"dns_days":7,"minute_days":0,"hour_days":30,"day_days":0}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // 3. PUT with valid policy updates and returns new policy
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/internal/settings/retention")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"flow_sessions_days":14,"dns_days":3,"minute_days":60,"hour_days":180,"day_days":730}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = parse_json(response).await;
    assert_eq!(json["data"]["flow_sessions_days"], 14);
    assert_eq!(json["data"]["dns_days"], 3);
    assert_eq!(json["data"]["minute_days"], 60);
    assert_eq!(json["data"]["hour_days"], 180);
    assert_eq!(json["data"]["day_days"], 730);

    // 4. GET verifies persisted update
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/internal/settings/retention")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = parse_json(response).await;
    assert_eq!(json["data"]["flow_sessions_days"], 14);

    // 5. POST manual retention run returns completed
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/settings/retention/run")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = parse_json(response).await;
    assert_eq!(json["data"]["status"], "completed");
}

#[tokio::test]
async fn settings_icon_cache_endpoints_report_and_clear_stats() {
    let router = internal_router(test_state());

    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/internal/settings/icon-cache")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = parse_json(response).await;
    assert_eq!(json["entry_count"], 0);
    assert_eq!(json["weighted_size_bytes"], 0);
    assert_eq!(json["capacity_bytes"], 32 * 1024 * 1024);
    assert_eq!(json["positive_ttl_seconds"], 24 * 60 * 60);
    assert_eq!(json["negative_ttl_seconds"], 60 * 60);

    let response = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/settings/icon-cache/clear")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = parse_json(response).await;
    assert_eq!(json["entry_count"], 0);
    assert_eq!(json["weighted_size_bytes"], 0);
}

#[tokio::test]
async fn settings_rules_reload_endpoint() {
    let state = test_state();
    let router = internal_router(state);

    let response = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/settings/rules/reload")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = parse_json(response).await;
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["data"]["application_count"], 3);
    assert_eq!(json["data"]["selfhost_application_count"], 1);
    assert_eq!(json["data"]["client_count"], 1);
    assert_eq!(json["data"]["protocol_count"], 2);
    assert_eq!(json["data"]["rule_version"], "test-rule-version");
    assert!(json["data"]["updated_at_unix_ms"].as_u64().unwrap() > 0);
    assert!(json["data"]["reloaded_at"].as_u64().unwrap() > 0);
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn settings_diagnostics_endpoint() {
    let state = query_state();
    let router = internal_router(state);

    let response = router
        .oneshot(
            Request::builder()
                .uri("/internal/settings/diagnostics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = parse_json(response).await;
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["data"]["db_backend"], "sqlite");
    assert!(json["data"]["db_size_bytes"].as_i64().unwrap() > 0);
    assert!(json["data"]["sqlite"]["page_size_bytes"].as_i64().unwrap() > 0);
    assert!(json["data"]["sqlite"]["freelist_pages"].as_i64().unwrap() >= 0);
    assert!(json["data"]["sqlite"]["wal_file_bytes"].is_null());
    assert!(json["data"]["gateway"].is_object());
    assert!(json["data"]["retention"].is_object());
    assert_eq!(json["data"]["collector_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(json["data"]["classification"]["availability"], "ready");
    assert_eq!(json["data"]["classification"]["classifier_version"], "test");
    assert_eq!(
        json["data"]["classification"]["stats"]["application_count"],
        3
    );
    assert_eq!(
        json["data"]["classification"]["stats"]["selfhost_application_count"],
        1
    );
    assert_eq!(json["data"]["classification"]["stats"]["client_count"], 1);
    assert_eq!(json["data"]["classification"]["stats"]["protocol_count"], 2);
    assert_eq!(
        json["data"]["classification"]["stats"]["sample_match_requests"],
        0
    );
    assert_eq!(
        json["data"]["classification"]["stats"]["signature_match_count"],
        0
    );
    assert_eq!(
        json["data"]["classification"]["stats"]["signature_match_application_count"],
        0
    );
    assert_eq!(
        json["data"]["classification"]["stats"]["rule_version"],
        "test-rule-version"
    );
    assert!(
        json["data"]["classification"]["stats"]["updated_at_unix_ms"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert!(json["data"].get("rule_sources").is_none());
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn sqlite_diagnostics_reports_database_and_wal_file_sizes() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("diagnostics.db");
    let storage = SqliteStorage::open_control_plane(&db).unwrap();
    storage
        .connection()
        .execute("CREATE TABLE diagnostic_probe (value INTEGER)", [])
        .unwrap();
    let wal = dir.path().join("diagnostics.db-wal");
    let wal_before = std::fs::metadata(&wal).unwrap().len();
    assert!(wal_before > 0);
    let state =
        CollectorState::with_storage(ENROLLMENT_TOKEN, storage, repository_rule_engine()).unwrap();
    let response = internal_router(state)
        .oneshot(
            Request::builder()
                .uri("/internal/settings/diagnostics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = parse_json(response).await;
    assert_eq!(
        json["data"]["sqlite"]["wal_file_bytes"].as_u64(),
        Some(wal_before)
    );
    assert!(
        json["data"]["sqlite"]["database_file_bytes"]
            .as_u64()
            .unwrap()
            > 0
    );
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
async fn settings_diagnostics_includes_classifier_manager_field() {
    let state = test_state();
    let router = internal_router(state);
    let response = router
        .oneshot(
            Request::builder()
                .uri("/internal/settings/diagnostics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = parse_json(response).await;
    assert!(json["data"].get("classifier_manager").is_some());
}

#[test]
fn classifier_manager_status_parsing() {
    let temp = tempfile::tempdir().unwrap();
    let status_file = temp.path().join("status.json");
    let status_json = serde_json::json!({
        "state": "running",
        "current_version": "0.1.0",
        "candidate_version": null,
        "last_checked_at": 1726000000,
        "last_error": null
    });
    std::fs::write(&status_file, serde_json::to_vec(&status_json).unwrap()).unwrap();

    let parsed = crate::query_api::classifier_manager_status_from_path(&status_file);
    assert!(parsed.is_some());
    let val = parsed.unwrap();
    assert_eq!(val["state"], "running");
    assert_eq!(val["current_version"], "0.1.0");
    assert_eq!(val["last_checked_at"], 1726000000);

    let nonexistent = temp.path().join("nonexistent.json");
    assert!(crate::query_api::classifier_manager_status_from_path(&nonexistent).is_none());
}

#[tokio::test]
async fn settings_geo_endpoints() {
    let state = test_state();
    let router = internal_router(state);

    let response = router
        .oneshot(
            Request::builder()
                .uri("/internal/settings/geo")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = parse_json(response).await;
    assert_eq!(json["schema_version"], 1);
    assert!(json["data"]["directory"].is_string());
    assert!(
        json["data"]["attribution"]
            .as_str()
            .unwrap()
            .contains("GeoLite2")
    );
    assert!(json["data"]["databases"].is_array());
    let databases = json["data"]["databases"].as_array().unwrap();
    assert!(
        databases
            .iter()
            .any(|d| d["filename"] == "GeoLite2-City.mmdb")
    );
    assert!(
        databases
            .iter()
            .any(|d| d["filename"] == "GeoLite2-ASN.mmdb")
    );
}

fn invalid_geo_update_sources() -> serde_json::Value {
    serde_json::json!({
        "city_url": "ftp://example.invalid/invalid-city.mmdb",
        "asn_url": "ftp://example.invalid/invalid-asn.mmdb",
    })
}

async fn post_geo_update_for_test(
    state: CollectorState,
    body: serde_json::Value,
) -> axum::response::Response {
    internal_router(state)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/settings/geo/update")
                .header("Content-Type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn settings_geo_update_endpoint_handles_error() {
    let _test_guard = geo_updater::tests::GEO_UPDATE_TEST_LOCK.lock().await;
    let directory = tempdir().unwrap();
    let state = test_state();
    state.lock().geo_directory = directory.path().to_path_buf();
    let original_provider = Arc::clone(&state.lock().geo_provider);
    let response = post_geo_update_for_test(state.clone(), invalid_geo_update_sources()).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let json = parse_json(response).await;
    assert_eq!(json["error"]["code"], "geo_update_error");
    assert!(json["error"].get("updated").is_none());
    assert!(json["error"].get("failed").is_none());
    assert!(
        std::fs::read_dir(directory.path())
            .unwrap()
            .next()
            .is_none()
    );
    assert!(Arc::ptr_eq(&original_provider, &state.lock().geo_provider));
}

#[tokio::test]
async fn settings_geo_update_endpoint_returns_conflict_while_update_is_running() {
    let _test_guard = geo_updater::tests::GEO_UPDATE_TEST_LOCK.lock().await;
    let (entered, locked) = tokio::sync::oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let running_update = tokio::task::spawn_blocking(move || {
        let _guard = geo_updater::GeoUpdateGuard::try_acquire().unwrap();
        entered.send(()).unwrap();
        let _ = wait.recv();
    });
    locked.await.unwrap();

    let response = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        post_geo_update_for_test(test_state(), invalid_geo_update_sources()),
    )
    .await;
    drop(release);
    running_update.await.unwrap();

    let response = response.expect("concurrent request must finish while the lock is held");
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let json = parse_json(response).await;
    assert_eq!(
        json["error"],
        serde_json::json!({
            "code": "geo_update_in_progress",
            "message": "Geo database update already in progress",
        })
    );
}

#[tokio::test]
async fn settings_geo_update_endpoint_reloads_city_when_asn_fails() {
    use geo_updater::{ASN_FILENAME, CITY_FILENAME, tests::build_minimal_valid_mmdb};

    let _test_guard = geo_updater::tests::GEO_UPDATE_TEST_LOCK.lock().await;
    let directory = tempdir().unwrap();
    let city_path = directory.path().join(CITY_FILENAME);
    std::fs::write(&city_path, build_minimal_valid_mmdb("Seattle")).unwrap();
    let state = test_state();
    let original: Arc<dyn GeoProvider> =
        Arc::new(netqmon_geo::LocalDbProvider::load(directory.path()).provider);
    {
        let mut inner = state.lock();
        inner.geo_directory = directory.path().to_path_buf();
        inner.geo_provider = Arc::clone(&original);
        *state.query_geo.write().unwrap() = Arc::clone(&original);
    }
    let lookup_city = |provider: &dyn GeoProvider| {
        provider
            .lookup("8.8.8.8".parse().unwrap())
            .unwrap()
            .unwrap()
            .city
            .unwrap()
    };
    assert_eq!(lookup_city(original.as_ref()), "Seattle");

    let new_city = build_minimal_valid_mmdb("New York");
    let served_city = new_city.clone();
    let fixture = Router::new()
        .route("/city.mmdb", get(move || async move { served_city }))
        .route("/asn.mmdb", get(|| async { StatusCode::NOT_FOUND }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, fixture).await.unwrap() });
    let response = post_geo_update_for_test(
        state.clone(),
        serde_json::json!({
            "city_url": format!("http://{address}/city.mmdb"),
            "asn_url": format!("http://{address}/asn.mmdb"),
        }),
    )
    .await;
    server.abort();

    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let json = parse_json(response).await;
    assert_eq!(json["error"]["code"], "geo_update_error");
    assert_eq!(json["error"]["updated"], serde_json::json!([CITY_FILENAME]));
    assert_eq!(json["error"]["failed"], ASN_FILENAME);
    assert!(json["error"]["message"].as_str().unwrap().contains("404"));
    assert_eq!(std::fs::read(&city_path).unwrap(), new_city);
    assert!(!directory.path().join(ASN_FILENAME).exists());
    assert_eq!(lookup_city(original.as_ref()), "Seattle");
    assert_eq!(lookup_city(state.lock().geo_provider.as_ref()), "New York");
    assert_eq!(
        lookup_city(state.query_geo.read().unwrap().as_ref()),
        "New York"
    );
}

#[tokio::test]
async fn settings_license_endpoints() {
    let state = test_state();
    let router = internal_router(state);

    // 1. GET /internal/settings/license initially returns valid status
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/internal/settings/license")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = parse_json(response).await;
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["data"]["activated"], false);
    assert_eq!(json["data"]["edition"], "community");

    // 2. POST with empty key returns BAD_REQUEST
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/settings/license/activate")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "license_key": "   " }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // 3. POST /internal/settings/license/check without activation returns bad gateway
    let response = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/settings/license/check")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn sample_endpoint_enforces_auth_gateway_and_limits() {
    use netqmon_protocol::v1::{FlowSample, FlowSampleBatch, FlowSampleKey, SamplePacket};
    let state = test_state();
    let enrolled = state
        .enroll(&EnrollRequest {
            boot_id: "sample-test".into(),
            agent_version: "test".into(),
            protocol_version: 1,
            gateway_name: "test".into(),
            enrollment_token: ENROLLMENT_TOKEN.into(),
        })
        .unwrap();
    let mut batch = FlowSampleBatch {
        gateway_id: enrolled.gateway_id.clone(),
        boot_id: "sample-test".into(),
        sequence: 1,
        sent_at: 1000,
        agent_version: "test".into(),
        protocol_version: 1,
        samples: vec![FlowSample {
            flow_id: "flow".into(),
            policy_flow_id: String::new(),
            key: Some(FlowSampleKey {
                ip_version: 4,
                protocol: 17,
                client_ip: vec![192, 0, 2, 1],
                client_port: 50000,
                remote_ip: vec![198, 51, 100, 1],
                remote_port: 443,
                first_seen_unix_ms: 1000,
            }),
            packets: vec![SamplePacket {
                direction: 1,
                timestamp_unix_ms: 1000,
                original_length: 64,
                captured_length: 64,
                payload: vec![0x45; 64],
            }],
            total_captured_bytes: 64,
        }],
    };
    let request = |batch: &FlowSampleBatch, token: &str| {
        Request::builder()
            .method("POST")
            .uri("/v1/ingest/samples")
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(batch.encode_to_vec()))
            .unwrap()
    };
    let router = public_router(state.clone());
    assert_eq!(
        router
            .clone()
            .oneshot(request(&batch, "wrong-token"))
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    batch.gateway_id = "other".into();
    assert_eq!(
        router
            .clone()
            .oneshot(request(&batch, &enrolled.agent_token))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    batch.gateway_id = enrolled.gateway_id;
    batch.samples[0].total_captured_bytes = 1;
    assert_eq!(
        router
            .clone()
            .oneshot(request(&batch, &enrolled.agent_token))
            .await
            .unwrap()
            .status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    batch.samples[0].total_captured_bytes = 64;
    assert_eq!(
        router
            .oneshot(request(&batch, &enrolled.agent_token))
            .await
            .unwrap()
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(state.lock().accepted_batches, 0);
}

#[cfg(feature = "storage-v2")]
#[cfg(ndpi_available)]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn real_sample_ingestion_updates_ended_flow_without_persisting_payload() {
    use netqmon_protocol::v1::{FlowSample, FlowSampleBatch, FlowSampleKey, SamplePacket};
    let mut state = test_state_with_repository_rules();
    let enrolled = state
        .enroll(&EnrollRequest {
            boot_id: "sample-test".into(),
            agent_version: "test".into(),
            protocol_version: 1,
            gateway_name: "test".into(),
            enrollment_token: ENROLLMENT_TOKEN.into(),
        })
        .unwrap();
    let inner = Arc::downgrade(&state.inner);
    let signature_matcher = Arc::new(classifier::ClassifierdSignatureMatcher::new(
        state.lock().classifier.clone(),
    ));
    state.sampling = Arc::new(dpi::SamplingService::new(
        true,
        dpi::default_engine(),
        signature_matcher,
        move |result| {
            if let Some(inner) = inner.upgrade() {
                apply_sample_result(&mut inner.lock().unwrap(), &result).unwrap();
            }
        },
    ));
    let timestamp = 1_700_000_000_000;
    let flow = FlowDelta {
        ip_version: 4,
        protocol: 6,
        client_ip: vec![192, 0, 2, 1],
        client_port: 50000,
        remote_ip: vec![198, 51, 100, 2],
        remote_port: 443,
        direction: 1,
        first_seen_unix_ms: timestamp,
        last_seen_unix_ms: timestamp,
        upload_bytes: 108,
        packets: 1,
        lifecycle: FlowLifecycle::Ended.into(),
        protocol_hint: "bittorrent_handshake".into(),
        ..Default::default()
    };
    let telemetry = TelemetryBatch {
        gateway_id: enrolled.gateway_id.clone(),
        boot_id: "sample-test".into(),
        sequence: 1,
        sent_at: timestamp,
        agent_version: "test".into(),
        protocol_version: 1,
        flows: vec![flow.clone()],
        ..Default::default()
    };
    state.accept_batch(&telemetry).unwrap();
    let read = || {
        let (attr, bytes) = recorded_attribution(&state, 50000);
        (attr.protocol_id, bytes, attr.evidence_json)
    };
    assert_eq!(read().0, "unknown", "legacy Agent hint must be ignored");
    let mut payload = vec![0; 108];
    payload[0] = 0x45;
    payload[2..4].copy_from_slice(&108u16.to_be_bytes());
    payload[8] = 64;
    payload[9] = 6;
    payload[12..16].copy_from_slice(&flow.client_ip);
    payload[16..20].copy_from_slice(&flow.remote_ip);
    payload[20..22].copy_from_slice(&50000u16.to_be_bytes());
    payload[22..24].copy_from_slice(&443u16.to_be_bytes());
    payload[32] = 0x50;
    payload[33] = 0x18;
    payload[40] = 19;
    payload[41..60].copy_from_slice(b"BitTorrent protocol");
    let batch = FlowSampleBatch {
        gateway_id: enrolled.gateway_id,
        boot_id: "sample-test".into(),
        sequence: 1,
        sent_at: timestamp,
        agent_version: "test".into(),
        protocol_version: 1,
        samples: vec![FlowSample {
            flow_id: "flow".into(),
            policy_flow_id: String::new(),
            key: Some(FlowSampleKey {
                ip_version: 4,
                protocol: 6,
                client_ip: flow.client_ip.clone(),
                client_port: flow.client_port,
                remote_ip: flow.remote_ip.clone(),
                remote_port: flow.remote_port,
                first_seen_unix_ms: timestamp,
            }),
            packets: vec![SamplePacket {
                direction: 1,
                timestamp_unix_ms: timestamp,
                original_length: 108,
                captured_length: 108,
                payload,
            }],
            total_captured_bytes: 108,
        }],
    };
    let encoded = netqmon_protocol::encode_flow_sample_batch(&batch, 0).unwrap();
    let response = public_router(state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/ingest/samples")
                .header(AUTHORIZATION, format!("Bearer {}", enrolled.agent_token))
                .header(CONTENT_ENCODING, "zstd")
                .body(Body::from(encoded.body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    for _ in 0..100 {
        if read().0 == "bittorrent" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let (protocol, bytes, evidence) = read();
    assert_eq!(protocol, "bittorrent");
    assert_eq!(bytes, 108);
    assert!(evidence.contains("ndpi"));
    assert!(!evidence.contains("BitTorrent protocol"));
    let diagnostics = state.sampling.diagnostics().to_string();
    assert!(!diagnostics.contains("payload"));
    assert!(!diagnostics.contains("BitTorrent protocol"));
    assert_eq!(state.lock().accepted_batches, 1);
}

#[cfg(feature = "storage-v2")]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn signature_sample_match_reclassifies_flow_without_dpi() {
    use crate::dpi::engine::{DpiEngine, DpiFlow, DpiResult};
    use netqmon_protocol::v1::{FlowSample, FlowSampleBatch, FlowSampleKey, SamplePacket};

    struct NoDpiEngine;
    struct NoDpiFlow;
    impl DpiEngine for NoDpiEngine {
        fn name(&self) -> &'static str {
            "fixture"
        }
        fn start(&self, _: &FlowSampleKey) -> Result<Box<dyn DpiFlow>, String> {
            Ok(Box::new(NoDpiFlow))
        }
    }
    impl DpiFlow for NoDpiFlow {
        fn classify(&mut self, _: &[SamplePacket]) -> Option<DpiResult> {
            None
        }
        fn finish(&mut self) -> Option<DpiResult> {
            None
        }
    }

    let mut state = test_state_with_repository_rules();
    let enrolled = state
        .enroll(&EnrollRequest {
            boot_id: "sample-signature".into(),
            agent_version: "test".into(),
            protocol_version: 1,
            gateway_name: "test".into(),
            enrollment_token: ENROLLMENT_TOKEN.into(),
        })
        .unwrap();
    let inner = Arc::downgrade(&state.inner);
    let signature_matcher = Arc::new(classifier::ClassifierdSignatureMatcher::new(
        state.lock().classifier.clone(),
    ));
    state.sampling = Arc::new(dpi::SamplingService::new(
        true,
        Arc::new(NoDpiEngine),
        signature_matcher,
        move |result| {
            if let Some(inner) = inner.upgrade() {
                apply_sample_result(&mut inner.lock().unwrap(), &result).unwrap();
            }
        },
    ));
    let timestamp = 1_700_000_000_000;
    let flow = FlowDelta {
        ip_version: 4,
        protocol: 6,
        client_ip: vec![192, 0, 2, 1],
        client_port: 50000,
        remote_ip: vec![198, 51, 100, 2],
        remote_port: 443,
        direction: 1,
        first_seen_unix_ms: timestamp,
        last_seen_unix_ms: timestamp,
        upload_bytes: 108,
        packets: 1,
        lifecycle: FlowLifecycle::Ended.into(),
        ..Default::default()
    };
    let telemetry = TelemetryBatch {
        gateway_id: enrolled.gateway_id.clone(),
        boot_id: "sample-signature".into(),
        sequence: 1,
        sent_at: timestamp,
        agent_version: "test".into(),
        protocol_version: 1,
        flows: vec![flow.clone()],
        ..Default::default()
    };
    state.accept_batch(&telemetry).unwrap();
    let read = || {
        let (attr, _) = recorded_attribution(&state, u16::try_from(flow.client_port).unwrap());
        (
            attr.application_id,
            attr.organization_id,
            attr.evidence_json,
        )
    };
    assert_eq!(read().0, "unknown");

    let mut payload = vec![0u8; 48];
    payload[0] = 0x45;
    payload[2..4].copy_from_slice(&48u16.to_be_bytes());
    payload[8] = 64;
    payload[9] = 6;
    payload[12..16].copy_from_slice(&flow.client_ip);
    payload[16..20].copy_from_slice(&flow.remote_ip);
    payload[20..22].copy_from_slice(&50000u16.to_be_bytes());
    payload[22..24].copy_from_slice(&443u16.to_be_bytes());
    payload[32] = 0x50;
    payload[33] = 0x10;
    payload[40..44].copy_from_slice(&[0x33, 0x66, 0x00, 0x0b]);
    payload[44] = 0x0c;
    let batch = FlowSampleBatch {
        gateway_id: enrolled.gateway_id.clone(),
        boot_id: "sample-signature".into(),
        sequence: 1,
        sent_at: timestamp,
        agent_version: "test".into(),
        protocol_version: 1,
        samples: vec![FlowSample {
            flow_id: "flow".into(),
            policy_flow_id: String::new(),
            key: Some(FlowSampleKey {
                ip_version: 4,
                protocol: 6,
                client_ip: flow.client_ip.clone(),
                client_port: flow.client_port,
                remote_ip: flow.remote_ip.clone(),
                remote_port: flow.remote_port,
                first_seen_unix_ms: timestamp,
            }),
            packets: vec![SamplePacket {
                direction: 1,
                timestamp_unix_ms: timestamp,
                original_length: u32::try_from(payload.len()).unwrap(),
                captured_length: u32::try_from(payload.len()).unwrap(),
                payload,
            }],
            total_captured_bytes: 48,
        }],
    };
    let encoded = netqmon_protocol::encode_flow_sample_batch(&batch, 0).unwrap();
    let response = public_router(state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/ingest/samples")
                .header(AUTHORIZATION, format!("Bearer {}", enrolled.agent_token))
                .header(CONTENT_ENCODING, "zstd")
                .body(Body::from(encoded.body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    for _ in 0..200 {
        let (_, _, evidence) = read();
        if evidence.contains("payload_signature") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let (_, _, evidence) = read();
    assert!(
        evidence.contains("payload_signature"),
        "the ended flow records the signature evidence: {evidence}"
    );
    assert!(
        !evidence.contains("3366000b"),
        "raw payload bytes must never be persisted"
    );

    // The next telemetry batch for the same flow attributes through the cache.
    let followup = TelemetryBatch {
        gateway_id: enrolled.gateway_id.clone(),
        boot_id: "sample-signature".into(),
        sequence: 2,
        sent_at: timestamp,
        agent_version: "test".into(),
        protocol_version: 1,
        flows: vec![flow.clone()],
        ..Default::default()
    };
    state.accept_batch(&followup).unwrap();
    let (attr, _) = recorded_attribution(&state, u16::try_from(flow.client_port).unwrap());
    let (application, organization, category, evidence) = (
        attr.application_id,
        attr.organization_id,
        attr.category_id,
        attr.evidence_json,
    );
    assert_eq!(application, "honor_of_kings");
    assert_eq!(organization, "tencent");
    assert_eq!(category, "gaming");
    assert!(evidence.contains("payload_signature"));
    assert_eq!(state.lock().accepted_batches, 2);
}

#[test]
fn missing_classifierd_never_blocks_signature_matching_or_sampling() {
    use crate::dpi::SignatureMatcher;
    use netqmon_protocol::v1::FlowSampleKey;

    let handle =
        classifier::ClassifierHandle::connect(PathBuf::from("/missing/netqmon-classifierd.sock"))
            .unwrap();
    let matcher = classifier::ClassifierdSignatureMatcher::new(handle);
    let key = FlowSampleKey {
        ip_version: 4,
        protocol: 6,
        client_ip: vec![192, 0, 2, 1],
        client_port: 50000,
        remote_ip: vec![198, 51, 100, 2],
        remote_port: 443,
        first_seen_unix_ms: 1,
    };
    let packets = vec![netqmon_protocol::v1::SamplePacket {
        direction: 1,
        timestamp_unix_ms: 1,
        original_length: 48,
        captured_length: 48,
        payload: vec![0x45; 48],
    }];
    let started = std::time::Instant::now();
    let observed = matcher.match_sample(&key, &packets);
    assert!(observed.is_empty());
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "a missing classifierd must fail fast, not stall the DPI worker"
    );
}

#[test]
fn hostname_domain_rules_fill_unknown_dns_without_overriding_dns_applications() {
    let state = test_state_with_repository_rules();
    let inner = state.lock();
    for (dns, hostname, native, expected, expected_domain) in [
        (
            "cdn.unmatched.test",
            "www.youtube.com",
            "Netflix",
            "youtube",
            "www.youtube.com",
        ),
        (
            "netflix.com",
            "www.youtube.com",
            "YouTube",
            "netflix",
            "netflix.com",
        ),
        (
            "cdn.unmatched.test",
            "",
            "YouTube",
            "youtube",
            "cdn.unmatched.test",
        ),
    ] {
        let batch = TelemetryBatch {
            sent_at: 1000,
            flows: vec![FlowDelta {
                client_ip: vec![192, 0, 2, 1],
                remote_ip: vec![198, 51, 100, 1],
                protocol: 6,
                remote_port: 443,
                last_seen_unix_ms: 1000,
                ..Default::default()
            }],
            dns_observations: vec![DnsObservation {
                client_ip: vec![192, 0, 2, 1],
                answer_ip: vec![198, 51, 100, 1],
                domain: dns.into(),
                observed_at_unix_ms: 1000,
                ttl_seconds: 60,
                ..Default::default()
            }],
            ..Default::default()
        };
        let dpi = dpi::engine::DpiResult {
            protocol: "tls".into(),
            source: "ndpi".into(),
            confidence: 1.0,
            metadata: std::collections::BTreeMap::from([
                ("hostname".into(), hostname.into()),
                ("application_protocol".into(), native.into()),
            ]),
        };
        let result = classify_batch(
            &inner.storage,
            &inner.classifier,
            inner.geo_provider.as_ref(),
            &mut ServiceBindingCache::default(),
            &DnsDomainCache::default(),
            &mut FaviconEndpointCache::default(),
            &batch,
            &[Some(dpi::SampleAnalysis {
                dpi: Some(dpi),
                signatures: Vec::new(),
            })],
            false,
        )
        .unwrap();
        assert_eq!(result[0].application_id, expected);
        assert_eq!(result[0].domain.as_deref(), Some(expected_domain));
        assert_eq!(result[0].category_id, "streaming");
        assert_eq!(result[0].protocol_id, "tls");
    }
}

#[test]
fn local_hostname_does_not_identify_selfhost_or_bind_reverse_proxy_port() {
    let state = test_state_with_repository_rules();
    let inner = state.lock();
    let batch = TelemetryBatch {
        sent_at: 1_000,
        flows: vec![FlowDelta {
            client_ip: vec![192, 168, 2, 10],
            remote_ip: vec![192, 168, 2, 20],
            protocol: 6,
            remote_port: 443,
            last_seen_unix_ms: 1_000,
            ..Default::default()
        }],
        ..Default::default()
    };
    let dpi = dpi::engine::DpiResult {
        protocol: "tls".into(),
        source: "ndpi".into(),
        confidence: 1.0,
        metadata: std::collections::BTreeMap::from([(
            "hostname".into(),
            "jellyfin.home.arpa".into(),
        )]),
    };
    let mut bindings = ServiceBindingCache::default();
    let identified = classify_batch(
        &inner.storage,
        &inner.classifier,
        inner.geo_provider.as_ref(),
        &mut bindings,
        &DnsDomainCache::default(),
        &mut FaviconEndpointCache::default(),
        &batch,
        &[Some(dpi::SampleAnalysis {
            dpi: Some(dpi),
            signatures: Vec::new(),
        })],
        false,
    )
    .unwrap();
    assert_eq!(identified[0].application_id, "unknown");

    let without_hostname = classify_batch(
        &inner.storage,
        &inner.classifier,
        inner.geo_provider.as_ref(),
        &mut bindings,
        &DnsDomainCache::default(),
        &mut FaviconEndpointCache::default(),
        &batch,
        &[None],
        false,
    )
    .unwrap();
    assert_eq!(without_hostname[0].application_id, "unknown");
    assert!(!attribution_has_evidence(
        &without_hostname[0],
        "service_binding"
    ));
}

#[test]
fn same_batch_dns_links_dual_stack_addresses_without_cross_device_leakage() {
    let mac = vec![2, 0, 0, 0, 0, 1];
    let ipv4 = vec![192, 0, 2, 1];
    let ipv6 = vec![0x20; 16];
    let mut batch = TelemetryBatch {
        device_observations: vec![
            netqmon_protocol::v1::DeviceObservation {
                mac: mac.clone(),
                ip: ipv4.clone(),
                last_seen_unix_ms: 1_000,
                ..Default::default()
            },
            netqmon_protocol::v1::DeviceObservation {
                mac: mac.clone(),
                ip: ipv6.clone(),
                last_seen_unix_ms: 1_000,
                ..Default::default()
            },
        ],
        dns_observations: vec![DnsObservation {
            client_ip: ipv6,
            answer_ip: vec![198, 51, 100, 1],
            domain: "video.example.test".into(),
            ttl_seconds: 60,
            observed_at_unix_ms: 1_000,
            ..Default::default()
        }],
        ..Default::default()
    };
    assert_eq!(
        resolve_batch_domain(&batch, &ipv4, &[198, 51, 100, 1], 1_001),
        Some("video.example.test")
    );
    assert_eq!(
        resolve_batch_domain(&batch, &ipv4, &[198, 51, 100, 1], 61_000),
        None
    );
    assert_eq!(
        resolve_batch_domain(&batch, &[192, 0, 2, 2], &[198, 51, 100, 1], 1_001),
        None
    );
    batch
        .device_observations
        .push(netqmon_protocol::v1::DeviceObservation {
            mac: vec![2, 0, 0, 0, 0, 2],
            ip: ipv4.clone(),
            last_seen_unix_ms: 1_000,
            ..Default::default()
        });
    assert_eq!(
        resolve_batch_domain(&batch, &ipv4, &[198, 51, 100, 1], 1_001),
        None
    );
}

#[allow(clippy::too_many_lines)]
fn spawn_batch_mock_classifier_server(
    socket_path: &Path,
    error_entry_id: Option<&'static str>,
) -> std::thread::JoinHandle<Vec<Vec<netqmon_classifier_client::ClassificationRequest>>> {
    let listener = std::os::unix::net::UnixListener::bind(socket_path).unwrap();
    std::thread::spawn(move || {
        use std::io::{BufRead, BufReader, Write};

        let mut observed_batches = Vec::new();
        if let Ok((stream, _)) = listener.accept() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            loop {
                let mut line = String::new();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
                let request: netqmon_classifier_client::ClientRequest =
                    serde_json::from_str(&line).unwrap();
                let response = match request {
                    netqmon_classifier_client::ClientRequest::Handshake {
                        request_id,
                        handshake,
                    } => netqmon_classifier_client::ServerResponse::Handshake {
                        request_id,
                        handshake: netqmon_classifier_client::Handshake {
                            min_protocol_version: 2,
                            max_protocol_version: 2,
                            capabilities: handshake.capabilities,
                            max_frame_bytes: 4 * 1024 * 1024,
                        },
                        accepted: true,
                        error: None,
                    },
                    netqmon_classifier_client::ClientRequest::Health { request_id } => {
                        netqmon_classifier_client::ServerResponse::Health {
                            request_id,
                            health: netqmon_classifier_client::ClassifierHealth {
                                ready: true,
                                detail: None,
                            },
                        }
                    }
                    netqmon_classifier_client::ClientRequest::ClassifyBatch {
                        request_id,
                        request,
                    } => {
                        observed_batches.push(request.entries.clone());
                        let entries = request
                            .entries
                            .into_iter()
                            .map(|entry| {
                                if error_entry_id == Some(entry.entry_id.as_str()) {
                                    return netqmon_classifier_client::ClassificationResult {
                                        entry_id: entry.entry_id,
                                        organization: None,
                                        application: None,
                                        traffic_class: None,
                                        traffic_role: None,
                                        protocol: None,
                                        evidence: Vec::new(),
                                        device_evidence: Vec::new(),
                                        error: Some(
                                            netqmon_classifier_client::ClassificationError {
                                                code: "entry_error".to_owned(),
                                                message: "simulated single-entry error".to_owned(),
                                            },
                                        ),
                                    };
                                }
                                let domain = entry
                                    .domain
                                    .as_deref()
                                    .unwrap_or_default()
                                    .to_ascii_lowercase();
                                let dpi_app = if entry.domain_only {
                                    None
                                } else {
                                    entry
                                        .dpi_evidence
                                        .as_ref()
                                        .and_then(|dpi| dpi.attributes.get("application_protocol"))
                                        .map(|v| v.to_ascii_lowercase())
                                };
                                let dpi_proto = if entry.domain_only {
                                    None
                                } else {
                                    entry
                                        .dpi_evidence
                                        .as_ref()
                                        .and_then(|dpi| dpi.attributes.get("protocol"))
                                        .cloned()
                                };
                                let (org, app, class) = if domain.contains("youtube.com") {
                                    (Some("google"), Some("youtube"), Some("streaming"))
                                } else if domain.contains("netflix.com") {
                                    (Some("netflix"), Some("netflix"), Some("streaming"))
                                } else if dpi_app.as_deref() == Some("youtube") {
                                    (Some("google"), Some("youtube"), Some("streaming"))
                                } else if dpi_app.as_deref() == Some("netflix") {
                                    (Some("netflix"), Some("netflix"), Some("streaming"))
                                } else {
                                    (None, None, None)
                                };
                                netqmon_classifier_client::ClassificationResult {
                                    entry_id: entry.entry_id,
                                    organization: org.map(|id| {
                                        netqmon_classifier_client::ClassifiedEntity {
                                            id: id.to_owned(),
                                            confidence: 1.0,
                                        }
                                    }),
                                    application: app.map(|id| {
                                        netqmon_classifier_client::ClassifiedEntity {
                                            id: id.to_owned(),
                                            confidence: 1.0,
                                        }
                                    }),
                                    traffic_class: class.map(|id| {
                                        netqmon_classifier_client::ClassifiedEntity {
                                            id: id.to_owned(),
                                            confidence: 1.0,
                                        }
                                    }),
                                    traffic_role: None,
                                    protocol: dpi_proto.map(|id| {
                                        netqmon_classifier_client::ClassifiedEntity {
                                            id,
                                            confidence: 1.0,
                                        }
                                    }),
                                    evidence: app
                                        .map(|id| {
                                            vec![
                                                netqmon_classifier_client::ClassificationEvidence {
                                                    evidence_type: "domain_suffix".to_owned(),
                                                    value: id.to_owned(),
                                                    source: "mock".to_owned(),
                                                    weight: 1.0,
                                                },
                                            ]
                                        })
                                        .unwrap_or_default(),
                                    device_evidence: Vec::new(),
                                    error: None,
                                }
                            })
                            .collect();
                        netqmon_classifier_client::ServerResponse::ClassificationBatch {
                            request_id,
                            result: netqmon_classifier_client::ClassificationBatchResult {
                                entries,
                                rule_context: None,
                            },
                        }
                    }
                    other => panic!("unexpected classifier request: {other:?}"),
                };
                writeln!(writer, "{}", serde_json::to_string(&response).unwrap()).unwrap();
                writer.flush().unwrap();
            }
        }
        observed_batches
    })
}

#[test]
fn resolved_batch_uses_at_most_two_ipc_rounds() {
    let temp = tempfile::tempdir().unwrap();
    let socket_path = temp.path().join("r2.sock");
    let server = spawn_batch_mock_classifier_server(&socket_path, None);
    let classifier = crate::classifier::ClassifierHandle::connect(socket_path).unwrap();

    let flows = (0..8)
        .map(|i| FlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: vec![192, 0, 2, 1],
            client_port: 40_000 + i,
            remote_ip: vec![198, 51, 100, u8::try_from(i + 1).unwrap()],
            remote_port: 443,
            first_seen_unix_ms: 1_000,
            last_seen_unix_ms: 1_000,
            ..Default::default()
        })
        .collect();
    let batch = TelemetryBatch {
        gateway_id: "gw-two-round".to_owned(),
        sent_at: 1_000,
        flows,
        ..Default::default()
    };
    let domains = vec![Some("cdn.unmatched.test".to_owned()); 8];
    let recent_dns = vec![None; 8];
    let mut analyses = vec![None; 8];
    for idx in [2_usize, 5_usize] {
        analyses[idx] = Some(dpi::SampleAnalysis {
            dpi: Some(dpi::engine::DpiResult {
                protocol: "tls".to_owned(),
                source: "ndpi".to_owned(),
                confidence: 1.0,
                metadata: std::collections::BTreeMap::from([
                    ("hostname".to_owned(), "www.youtube.com".to_owned()),
                    ("application_protocol".to_owned(), "Netflix".to_owned()),
                ]),
            }),
            signatures: Vec::new(),
        });
    }

    let attributions = classify_resolved_batch(
        &classifier,
        &DisabledGeoProvider,
        &mut ServiceBindingCache::default(),
        &DnsDomainCache::default(),
        &mut FaviconEndpointCache::default(),
        &batch,
        &analyses,
        false,
        &domains,
        &recent_dns,
        None,
    )
    .unwrap();

    assert_eq!(classifier.classify_batch_call_count(), 2);
    assert_eq!(attributions.len(), 8);
    for (idx, attribution) in attributions.iter().enumerate() {
        if idx == 2 || idx == 5 {
            assert_eq!(attribution.application_id, "youtube");
            assert_eq!(attribution.domain.as_deref(), Some("www.youtube.com"));
        } else {
            assert_eq!(attribution.application_id, "unknown");
            assert_eq!(attribution.domain.as_deref(), Some("cdn.unmatched.test"));
        }
    }

    drop(classifier);
    let observed_batches = server.join().unwrap();
    assert_eq!(observed_batches.len(), 2);
    assert_eq!(observed_batches[0].len(), 8);
    assert_eq!(observed_batches[1].len(), 6);
    assert_eq!(observed_batches[1][0].entry_id, "2:dns");
    assert!(observed_batches[1][0].domain_only);
    assert_eq!(observed_batches[1][1].entry_id, "2:host_id");
    assert!(observed_batches[1][1].domain_only);
    assert_eq!(observed_batches[1][2].entry_id, "2:host");
    assert!(!observed_batches[1][2].domain_only);
    assert_eq!(observed_batches[1][3].entry_id, "5:dns");
    assert_eq!(observed_batches[1][4].entry_id, "5:host_id");
    assert_eq!(observed_batches[1][5].entry_id, "5:host");
}

#[test]
fn resolved_batch_skips_hostname_override_when_dns_identity_has_application() {
    let temp = tempfile::tempdir().unwrap();
    let socket_path = temp.path().join("dns.sock");
    let server = spawn_batch_mock_classifier_server(&socket_path, None);
    let classifier = crate::classifier::ClassifierHandle::connect(socket_path).unwrap();

    let batch = TelemetryBatch {
        gateway_id: "gw-dns-wins".to_owned(),
        sent_at: 1_000,
        flows: vec![FlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: vec![192, 0, 2, 1],
            client_port: 41_000,
            remote_ip: vec![198, 51, 100, 10],
            remote_port: 443,
            first_seen_unix_ms: 1_000,
            last_seen_unix_ms: 1_000,
            ..Default::default()
        }],
        ..Default::default()
    };
    let domains = vec![Some("netflix.com".to_owned())];
    let recent_dns = vec![None];
    let analyses = vec![Some(dpi::SampleAnalysis {
        dpi: Some(dpi::engine::DpiResult {
            protocol: "tls".to_owned(),
            source: "ndpi".to_owned(),
            confidence: 1.0,
            metadata: std::collections::BTreeMap::from([
                ("hostname".to_owned(), "www.youtube.com".to_owned()),
                ("application_protocol".to_owned(), "YouTube".to_owned()),
            ]),
        }),
        signatures: Vec::new(),
    })];

    let attributions = classify_resolved_batch(
        &classifier,
        &DisabledGeoProvider,
        &mut ServiceBindingCache::default(),
        &DnsDomainCache::default(),
        &mut FaviconEndpointCache::default(),
        &batch,
        &analyses,
        false,
        &domains,
        &recent_dns,
        None,
    )
    .unwrap();

    assert_eq!(classifier.classify_batch_call_count(), 2);
    assert_eq!(attributions[0].application_id, "netflix");
    assert_eq!(attributions[0].domain.as_deref(), Some("netflix.com"));

    drop(classifier);
    let observed_batches = server.join().unwrap();
    assert_eq!(observed_batches.len(), 2);
}

#[test]
fn resolved_batch_fails_open_per_flow_on_single_entry_error() {
    let temp = tempfile::tempdir().unwrap();
    let socket_path = temp.path().join("err.sock");
    let server = spawn_batch_mock_classifier_server(&socket_path, Some("2"));
    let classifier = crate::classifier::ClassifierHandle::connect(socket_path).unwrap();

    let flows = (0..4)
        .map(|i| FlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: vec![192, 0, 2, 1],
            client_port: 42_000 + i,
            remote_ip: vec![198, 51, 100, u8::try_from(i + 1).unwrap()],
            remote_port: 443,
            first_seen_unix_ms: 1_000,
            last_seen_unix_ms: 1_000,
            ..Default::default()
        })
        .collect();
    let batch = TelemetryBatch {
        gateway_id: "gw-entry-error".to_owned(),
        sent_at: 1_000,
        flows,
        ..Default::default()
    };
    let domains = vec![
        Some("www.youtube.com".to_owned()),
        Some("netflix.com".to_owned()),
        Some("www.youtube.com".to_owned()),
        Some("netflix.com".to_owned()),
    ];
    let recent_dns = vec![None; 4];
    let mut analyses = vec![None; 4];
    analyses[2] = Some(dpi::SampleAnalysis {
        dpi: Some(dpi::engine::DpiResult {
            protocol: "tls".to_owned(),
            source: "ndpi".to_owned(),
            confidence: 1.0,
            metadata: std::collections::BTreeMap::from([(
                "hostname".to_owned(),
                "netflix.com".to_owned(),
            )]),
        }),
        signatures: Vec::new(),
    });

    let attributions = classify_resolved_batch(
        &classifier,
        &DisabledGeoProvider,
        &mut ServiceBindingCache::default(),
        &DnsDomainCache::default(),
        &mut FaviconEndpointCache::default(),
        &batch,
        &analyses,
        false,
        &domains,
        &recent_dns,
        None,
    )
    .unwrap();

    assert_eq!(classifier.classify_batch_call_count(), 1);
    assert_eq!(attributions[0].application_id, "youtube");
    assert_eq!(attributions[1].application_id, "netflix");
    assert_eq!(attributions[2].application_id, "unknown");
    assert_eq!(attributions[2].domain.as_deref(), Some("www.youtube.com"));
    assert_eq!(attributions[3].application_id, "netflix");

    drop(classifier);
    let observed_batches = server.join().unwrap();
    assert_eq!(observed_batches.len(), 1);
}
