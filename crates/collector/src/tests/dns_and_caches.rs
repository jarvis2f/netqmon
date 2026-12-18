use super::*;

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

    assert!(super::should_retry_maintenance_after_error(
        MaintenanceKind::Rollup,
        &busy
    ));
    assert!(super::should_retry_maintenance_after_error(
        MaintenanceKind::Rollup,
        &locked
    ));
    assert!(!super::should_retry_maintenance_after_error(
        MaintenanceKind::Rollup,
        &io
    ));
    assert!(super::should_retry_maintenance_after_error(
        MaintenanceKind::Retention,
        &io
    ));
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
                    Arc::new(key),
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
    let session = hub.replace_session_after_upgrade("gw-test").unwrap();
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
    let session = state
        .policy_hub
        .replace_session_after_upgrade(gateway)
        .unwrap();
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
    let session = hub.replace_session_after_upgrade(gateway).unwrap();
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
    let session = hub.replace_session_after_upgrade(gateway).unwrap();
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

#[test]
fn resolved_batch_normalizes_domain_sources_and_keeps_rejection_evidence() {
    let classifier = repository_rule_engine();
    let long_hostname = "a".repeat(300);
    let dpi_probe = |protocol: &str, hostname: Option<&str>| {
        Some(dpi::SampleAnalysis {
            dpi: Some(dpi::engine::DpiResult {
                protocol: protocol.to_owned(),
                source: "test".to_owned(),
                confidence: 1.0,
                metadata: hostname.map_or_else(std::collections::BTreeMap::new, |hostname| {
                    std::collections::BTreeMap::from([("hostname".to_owned(), hostname.to_owned())])
                }),
            }),
            signatures: Vec::new(),
        })
    };

    // Sources: 0 DNS Host:port/uppercase/root dot, 1 DPI hostname, 2 evicted
    // DNS after an address-literal DPI hostname, 3 `_` service labels,
    // 4 malformed DNS, 5 single-label DPI hostname, 6 empty DNS plus an
    // over-long DPI hostname, 7 IPv6-literal DPI hostname and evicted DNS,
    // 8 IPv4-literal DNS.
    let domains = vec![
        Some("Example.COM.:8443".to_owned()),
        None,
        None,
        Some("_airplay._tcp.local".to_owned()),
        Some("example.com..".to_owned()),
        None,
        Some("   ".to_owned()),
        None,
        Some("1.2.3.4".to_owned()),
    ];
    let recent_dns_domains = vec![
        None,
        None,
        Some("xn--bcher-kva.example".to_owned()),
        None,
        None,
        None,
        None,
        Some("device.local".to_owned()),
        None,
    ];
    let dpi_analyses = vec![
        None,
        dpi_probe("tls", Some("NAS.Office.LOCAL.")),
        dpi_probe("tls", Some("192.0.2.1")),
        None,
        None,
        dpi_probe("http", Some("router")),
        dpi_probe("tls", Some(long_hostname.as_str())),
        dpi_probe("tls", Some("::1")),
        None,
    ];
    let flows = (0..domains.len())
        .map(|index| FlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: vec![192, 0, 2, 10],
            client_port: 40_000 + u32::try_from(index).unwrap(),
            remote_ip: vec![198, 51, 100, u8::try_from(index + 1).unwrap()],
            remote_port: 443,
            first_seen_unix_ms: 1_000,
            last_seen_unix_ms: 1_000,
            ..Default::default()
        })
        .collect();
    let batch = TelemetryBatch {
        gateway_id: "gw-domain-normalization".to_owned(),
        sent_at: 1_000,
        flows,
        ..Default::default()
    };

    let attributions = classify_resolved_batch(
        &classifier,
        &DisabledGeoProvider,
        &mut ServiceBindingCache::default(),
        &DnsDomainCache::default(),
        &mut FaviconEndpointCache::default(),
        &batch,
        &dpi_analyses,
        false,
        &domains,
        &recent_dns_domains,
        None,
    )
    .unwrap();

    let expected = [
        Some("example.com"),
        Some("nas.office.local"),
        Some("xn--bcher-kva.example"),
        Some("_airplay._tcp.local"),
        None,
        Some("router"),
        None,
        Some("device.local"),
        None,
    ];
    for (index, expected) in expected.iter().enumerate() {
        assert_eq!(
            attributions[index].domain.as_deref(),
            *expected,
            "flow {index}"
        );
    }

    let rejections = |index: usize| {
        serde_json::from_str::<Vec<serde_json::Value>>(&attributions[index].evidence_json)
            .unwrap_or_default()
            .into_iter()
            .filter(|item| item["type"] == "rejected_domain")
            .map(|item| {
                (
                    item["source"].as_str().unwrap_or_default().to_owned(),
                    item["value"].as_str().unwrap_or_default().to_owned(),
                )
            })
            .collect::<Vec<_>>()
    };

    for index in [0, 1, 3, 5] {
        assert!(rejections(index).is_empty(), "flow {index}");
    }
    assert_eq!(
        rejections(2),
        vec![("dpi_hostname".to_owned(), "192.0.2.1".to_owned())]
    );
    assert_eq!(
        rejections(4),
        vec![("dns".to_owned(), "example.com..".to_owned())]
    );
    let over_long = rejections(6);
    assert_eq!(over_long.len(), 1);
    assert_eq!(over_long[0].0, "dpi_hostname");
    assert_eq!(over_long[0].1.chars().count(), 253);
    assert_eq!(
        rejections(7),
        vec![("dpi_hostname".to_owned(), "::1".to_owned())]
    );
    assert_eq!(
        rejections(8),
        vec![("dns".to_owned(), "1.2.3.4".to_owned())]
    );
}
