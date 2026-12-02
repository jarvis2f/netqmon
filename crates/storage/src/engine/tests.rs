use std::fs;

use super::*;

const HOUR: u64 = 3_600_000;
const DAY: u64 = 24 * HOUR;
const BASE: u64 = 10 * DAY;
const NOW: u64 = BASE + 3 * DAY;
const ALL: TimeWindow = TimeWindow {
    from_ms: 0,
    to_ms: i64::MAX,
};
const POLICY: TrafficRetention = TrafficRetention {
    minute_days: 1,
    hour_days: 2,
    day_days: 3,
};

fn batch(sequence: u64, at: u64, bytes: u64) -> TelemetryBatch {
    TelemetryBatch {
        gateway_id: "gateway".to_owned(),
        boot_id: "boot".to_owned(),
        sequence,
        sent_at: at,
        flows: vec![FlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: vec![10, 0, 0, 2],
            client_port: 12_345,
            remote_ip: vec![192, 0, 2, 1],
            remote_port: 443,
            scope: FlowScope::Internet as i32,
            direction: Direction::Upload as i32,
            lifecycle: FlowLifecycle::Ended as i32,
            first_seen_unix_ms: at,
            last_seen_unix_ms: at + 1,
            upload_bytes: bytes,
            download_bytes: bytes / 2,
            packets: 2,
            ..FlowDelta::default()
        }],
        ..TelemetryBatch::default()
    }
}

fn append(backend: &mut TrafficEngine, sequence: u64, at: u64, bytes: u64) {
    assert_eq!(
        backend
            .append_batch(&batch(sequence, at, bytes), &[], at)
            .unwrap(),
        PersistDisposition::Accepted,
    );
}

fn setup() -> (tempfile::TempDir, TrafficEngine) {
    let dir = tempfile::tempdir().unwrap();
    let backend = TrafficEngine::open(dir.path()).unwrap();
    (dir, backend)
}

fn window(from: u64, to: u64) -> TimeWindow {
    TimeWindow {
        from_ms: i64::try_from(from).unwrap(),
        to_ms: i64::try_from(to).unwrap(),
    }
}

fn totals(facts: &[TrafficFact]) -> [u64; 4] {
    let mut total = [0; 4];
    for fact in facts {
        total[0] += fact.upload_bytes;
        total[1] += fact.download_bytes;
        total[2] += fact.packets;
        total[3] += fact.flow_count;
    }
    total
}

#[test]
fn tier_assignment_is_mutually_exclusive() {
    let (_dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);
    append(&mut backend, 2, BASE + HOUR, 12);
    append(&mut backend, 3, BASE + DAY, 20);
    append(&mut backend, 4, BASE + 2 * DAY, 30);
    let before = totals(&backend.query_window(ALL).unwrap());
    backend.maintain_traffic(NOW, POLICY).unwrap();
    let slices = backend.query_routed(window(BASE, NOW), Tier::Day).unwrap();
    let observed = slices
        .iter()
        .map(|slice| (slice.tier, slice.window, totals(&slice.facts)[0]))
        .collect::<Vec<_>>();
    assert_eq!(
        observed,
        vec![
            (Tier::Day, window(BASE, BASE + DAY), 22),
            (Tier::Hour, window(BASE + DAY, BASE + 2 * DAY), 20),
            (Tier::Minute, window(BASE + 2 * DAY, NOW), 30),
        ]
    );
    assert_eq!(
        slices[0].facts.len(),
        1,
        "two minute contributions form one daily fact"
    );
    assert_eq!(totals(&backend.query_window(ALL).unwrap()), before);
}

#[test]
fn compaction_preserves_totals_and_advances_generation() {
    let (dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);
    append(&mut backend, 2, BASE + HOUR, 20);
    backend
        .maintain_traffic(BASE + DAY + 2 * HOUR, POLICY)
        .unwrap();
    let snapshot = backend.archive.snapshot().unwrap().unwrap();
    let generation = snapshot.generation();
    assert_eq!(snapshot.entries_for_query().unwrap().len(), 2);
    let original = snapshot.entries_for_query().unwrap().to_vec();
    drop(snapshot);
    let before = backend.query_window(ALL).unwrap();

    assert!(backend.compact_archive().unwrap());
    let snapshot = backend.archive.snapshot().unwrap().unwrap();
    assert_eq!(snapshot.generation(), generation + 1);
    assert_eq!(snapshot.entries_for_query().unwrap().len(), 1);
    assert_eq!(backend.query_window(ALL).unwrap(), before);
    assert!(original.iter().all(|part| {
        !dir.path()
            .join("traffic-archive")
            .join(&part.filename)
            .exists()
    }));
    assert!(!backend.compact_archive().unwrap());
}

#[test]
fn retention_deletes_only_expired_tiers() {
    let (dir, mut backend) = setup();
    for (index, (time, bytes)) in [
        (BASE - DAY, 2),
        (BASE, 4),
        (BASE + DAY, 6),
        (BASE + 2 * DAY, 8),
    ]
    .into_iter()
    .enumerate()
    {
        append(&mut backend, index as u64 + 1, time, bytes);
    }
    backend
        .maintain_traffic(
            NOW,
            TrafficRetention {
                day_days: 4,
                ..POLICY
            },
        )
        .unwrap();
    let snapshot = backend.archive.snapshot().unwrap().unwrap();
    let original = snapshot.entries_for_query().unwrap().to_vec();
    assert_eq!(original.len(), 3);
    drop(snapshot);

    backend.maintain_traffic(NOW, POLICY).unwrap();
    let snapshot = backend.archive.snapshot().unwrap().unwrap();
    assert_eq!(snapshot.entries_for_query().unwrap(), &original[1..]);
    assert!(
        !dir.path()
            .join("traffic-archive")
            .join(&original[0].filename)
            .exists()
    );
    assert_eq!(totals(&backend.query_window(ALL).unwrap()), [18, 9, 6, 3]);
    drop(snapshot);
    drop(backend);

    let mut backend = TrafficEngine::open(dir.path()).unwrap();
    backend
        .maintain_traffic(
            NOW - DAY,
            TrafficRetention {
                day_days: 0,
                ..POLICY
            },
        )
        .unwrap();
    assert!(
        backend
            .query_window(window(BASE - DAY, BASE))
            .unwrap()
            .is_empty()
    );
    assert_eq!(totals(&backend.query_window(ALL).unwrap()), [18, 9, 6, 3]);
}

#[test]
fn dedup_state_survives_traffic_retention() {
    let (dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);
    backend.maintain_traffic(NOW + DAY, POLICY).unwrap();
    assert!(backend.query_window(ALL).unwrap().is_empty());
    drop(backend);

    let mut backend = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(
        backend
            .append_batch(&batch(1, BASE, 10), &[], NOW + DAY)
            .unwrap(),
        PersistDisposition::Duplicate,
    );
    assert!(backend.query_window(ALL).unwrap().is_empty());
    // A new identity with old event time is acknowledged without recreating expired traffic.
    assert_eq!(
        backend
            .append_batch(&batch(2, BASE, 10), &[], NOW + DAY)
            .unwrap(),
        PersistDisposition::Accepted,
    );
    assert!(backend.query_window(ALL).unwrap().is_empty());
}

#[test]
fn query_routes_to_hour_tier_after_minute_retention() {
    let (_dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 40_000);
    backend.maintain_traffic(BASE + DAY + HOUR, POLICY).unwrap();
    let historical = window(BASE, BASE + HOUR);
    let routed = backend.query_routed(historical, Tier::Hour).unwrap();
    assert_eq!(routed.len(), 1);
    assert_eq!(routed[0].tier, Tier::Hour);
    assert_eq!(totals(&routed[0].facts), [40_000, 20_000, 2, 1]);
    assert_eq!(
        backend
            .query_routed(historical, Tier::Minute)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        backend
            .query_window(window(BASE + 1, BASE + HOUR))
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    backend.maintain_traffic(NOW, POLICY).unwrap();
    let daily = backend
        .query_routed(window(BASE, BASE + DAY), Tier::Day)
        .unwrap();
    assert_eq!(daily[0].tier, Tier::Day);
    assert_eq!(daily[0].facts[0].upload_bytes, 40_000);
}

#[test]
fn pinned_generation_blocks_compaction_and_reclaim() {
    let (dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);
    append(&mut backend, 2, BASE + HOUR, 20);
    backend
        .maintain_traffic(BASE + DAY + 2 * HOUR, POLICY)
        .unwrap();
    let pin = backend.archive.snapshot().unwrap().unwrap();
    let generation = pin.generation();
    let first_part = dir
        .path()
        .join("traffic-archive")
        .join(&pin.entries_for_query().unwrap()[0].filename);
    assert_eq!(
        backend.compact_archive().unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    assert_eq!(
        backend.archive.snapshot().unwrap().unwrap().generation(),
        generation
    );

    backend.maintain_traffic(NOW + DAY, POLICY).unwrap();
    assert!(backend.query_window(ALL).unwrap().is_empty());
    assert!(first_part.exists());
    let old = backend
        .archive
        .query(&pin, Tier::Hour, window(BASE, BASE + 2 * HOUR))
        .unwrap();
    assert_eq!(totals(&old), [30, 15, 4, 2]);
    drop(pin);
    backend.maintain_traffic(NOW + DAY, POLICY).unwrap();
    assert!(!first_part.exists());
}

#[test]
fn archive_recovers_journaled_evidence_after_failed_manifest_publish() {
    let (dir, mut backend) = setup();
    let batch = batch(1, BASE, 40_000);
    backend.append_batch(&batch, &[], BASE).unwrap();
    backend.maintain_traffic(BASE + DAY + HOUR, POLICY).unwrap();
    let before = backend.query_window(ALL).unwrap();
    let snapshot = backend.archive.snapshot().unwrap().unwrap();
    let generation = snapshot.generation();
    drop(snapshot);

    // Force manifest staging to fail after the evidence and new part are durable.
    let blocker = dir
        .path()
        .join("traffic-archive")
        .join(format!("manifest-{}.json.tmp", generation + 1));
    fs::create_dir(&blocker).unwrap();
    let attribution = FlowAttribution {
        application_id: "youtube".to_owned(),
        application_confidence: 0.99,
        confidence: 0.99,
        ..FlowAttribution::default()
    };
    backend
        .reclassify_flow(&batch.gateway_id, &batch.flows[0], &attribution, NOW)
        .unwrap();
    assert!(
        backend
            .maintain_traffic(BASE + DAY + 2 * HOUR, POLICY)
            .is_err()
    );
    assert!(backend.query_window(ALL).is_err());
    assert_eq!(
        backend.archive.snapshot().unwrap().unwrap().generation(),
        generation
    );
    fs::remove_dir(&blocker).unwrap();
    drop(backend);

    let backend = TrafficEngine::open(dir.path()).unwrap();
    let after = backend.query_window(ALL).unwrap();
    assert_eq!(
        backend.archive.snapshot().unwrap().unwrap().generation(),
        generation
    );
    assert_eq!(totals(&after), totals(&before));
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].bucket_ms, Tier::Hour.bucket_ms());
    assert_eq!(
        backend.resolve(Application, after[0].application_id.0),
        Some("youtube")
    );
}

#[test]
fn session_indexes_survive_archive_retention_and_reclassify() {
    let (_dir, mut backend) = setup();
    let mac_one = vec![2, 0, 0, 0, 0, 1];
    let mac_two = vec![2, 0, 0, 0, 0, 2];
    let first = TelemetryBatch {
        gateway_id: "gateway".into(),
        boot_id: "boot".into(),
        sequence: 1,
        sent_at: BASE,
        device_observations: vec![
            netqmon_protocol::v1::DeviceObservation {
                mac: mac_one.clone(),
                ip: vec![10, 0, 0, 2],
                hostname: "d1".into(),
                last_seen_unix_ms: BASE,
                dhcp: None,
            },
            netqmon_protocol::v1::DeviceObservation {
                mac: mac_two.clone(),
                ip: vec![10, 0, 0, 3],
                hostname: "d2".into(),
                last_seen_unix_ms: BASE,
                dhcp: None,
            },
        ],
        flows: vec![
            FlowDelta {
                ip_version: 4,
                protocol: 6,
                client_ip: vec![10, 0, 0, 2],
                client_port: 10_001,
                remote_ip: vec![192, 0, 2, 1],
                remote_port: 443,
                scope: FlowScope::Internet as i32,
                direction: Direction::Upload as i32,
                lifecycle: FlowLifecycle::Active as i32,
                first_seen_unix_ms: BASE,
                last_seen_unix_ms: BASE + 100,
                client_mac: mac_one.clone(),
                upload_bytes: 50,
                packets: 1,
                ..FlowDelta::default()
            },
            FlowDelta {
                ip_version: 4,
                protocol: 6,
                client_ip: vec![10, 0, 0, 3],
                client_port: 10_002,
                remote_ip: vec![192, 0, 2, 1],
                remote_port: 443,
                scope: FlowScope::Internet as i32,
                direction: Direction::Upload as i32,
                lifecycle: FlowLifecycle::Ended as i32,
                first_seen_unix_ms: BASE + 200,
                last_seen_unix_ms: BASE + 250,
                client_mac: mac_two,
                upload_bytes: 80,
                packets: 1,
                ..FlowDelta::default()
            },
        ],
        ..TelemetryBatch::default()
    };
    let attrs = vec![
        FlowAttribution {
            application_id: "app-one".into(),
            organization_id: "org-one".into(),
            protocol_id: "tls".into(),
            domain: Some("first.example".into()),
            ..FlowAttribution::default()
        },
        FlowAttribution {
            application_id: "unknown".into(),
            organization_id: "org-one".into(),
            protocol_id: "tls".into(),
            domain: Some("second.example".into()),
            ..FlowAttribution::default()
        },
    ];
    assert_eq!(
        backend.append_batch(&first, &attrs, BASE).unwrap(),
        PersistDisposition::Accepted
    );
    // Zero-byte Ended event must not advance device_last_traffic_seen.
    let heartbeat = TelemetryBatch {
        gateway_id: "gateway".into(),
        boot_id: "boot".into(),
        sequence: 2,
        sent_at: BASE + 900,
        flows: vec![FlowDelta {
            upload_bytes: 0,
            download_bytes: 0,
            packets: 0,
            lifecycle: FlowLifecycle::Ended as i32,
            last_seen_unix_ms: BASE + 900,
            ..first.flows[0].clone()
        }],
        ..TelemetryBatch::default()
    };
    assert_eq!(
        backend.append_batch(&heartbeat, &[], BASE + 900).unwrap(),
        PersistDisposition::Accepted
    );
    // Reclassify first flow to a higher-confidence org and app.
    backend
        .reclassify_flow(
            "gateway",
            &first.flows[0],
            &FlowAttribution {
                application_id: "app-reclassified".into(),
                application_confidence: 1.0,
                organization_id: "org-reclassified".into(),
                organization_confidence: 1.0,
                confidence: 1.0,
                ..FlowAttribution::default()
            },
            BASE + 1_000,
        )
        .unwrap();
    // Expire all traffic tiers via retention and verify session-derived indexes remain intact.
    backend.maintain_traffic(NOW + 10 * DAY, POLICY).unwrap();
    assert!(backend.query_window(ALL).unwrap().is_empty());

    let d1 = DeviceId(
        backend
            .dictionary_id(Device, &device_value("gateway", &mac_one).unwrap())
            .unwrap(),
    );
    let last_all = backend.device_last_traffic_seen(None).unwrap();
    assert_eq!(last_all.get(&d1).copied(), Some((BASE + 100) as i64));
    let last_in_window = backend
        .device_last_traffic_seen(Some(window(BASE + 200, BASE + 300)))
        .unwrap();
    assert!(!last_in_window.contains_key(&d1));

    let app_id = ApplicationId(
        backend
            .dictionary_id(Application, "app-reclassified")
            .unwrap(),
    );
    let org_id = OrganizationId(
        backend
            .dictionary_id(Organization, "org-reclassified")
            .unwrap(),
    );
    assert_eq!(
        backend
            .application_organizations()
            .unwrap()
            .get(&app_id)
            .copied(),
        Some(org_id)
    );

    let org_stats = backend.organization_session_stats().unwrap();
    assert_eq!(
        org_stats.get(&org_id).copied(),
        Some(FlowGroupSessionStats {
            flows: 1,
            last_seen_ms: Some((BASE + 100) as i64),
            clients: 1,
        })
    );
    let tls_id = ProtocolId(backend.dictionary_id(Protocol, "tls").unwrap());
    let proto_stats = backend.protocol_session_stats().unwrap();
    assert_eq!(
        proto_stats.get(&tls_id).copied(),
        Some(FlowGroupSessionStats {
            flows: 2,
            last_seen_ms: Some((BASE + 250) as i64),
            clients: 2,
        })
    );

    let ip: IpAddr = "192.0.2.1".parse().unwrap();
    let dest = backend.destination_metadata(&[ip]).unwrap();
    assert_eq!(
        dest.get(&ip),
        Some(&DestinationMetadata {
            domain: Some("second.example".into()),
            client_count: 2,
            application: Some("app-reclassified".into()),
        })
    );
}

#[test]
fn v2_path_does_not_depend_on_legacy_attribution_module() {
    for (name, source) in [
        ("engine.rs", include_str!("../engine.rs")),
        ("query.rs", include_str!("../query.rs")),
        ("aggregate.rs", include_str!("../aggregate.rs")),
        ("archive.rs", include_str!("../archive.rs")),
        ("dedup.rs", include_str!("../dedup.rs")),
        ("dictionary.rs", include_str!("../dictionary.rs")),
        ("fact.rs", include_str!("../fact.rs")),
        ("ingest.rs", include_str!("../ingest.rs")),
        ("journal.rs", include_str!("../journal.rs")),
        ("manifest.rs", include_str!("../manifest.rs")),
        ("seal.rs", include_str!("../seal.rs")),
        ("store.rs", include_str!("../store.rs")),
    ] {
        let imports_legacy_attribution = source.lines().any(|line| {
            let trimmed = line.trim();
            (trimmed.starts_with("use ")
                || trimmed.starts_with("pub use ")
                || trimmed.starts_with("mod "))
                && trimmed
                    .split(|c: char| !c.is_alphanumeric() && c != '_')
                    .any(|token| token == "attribution")
        });
        assert!(
            !source.contains("crate::attribution")
                && !source.contains("super::attribution")
                && !source.contains("attribution::")
                && !imports_legacy_attribution,
            "{name} must not depend on the legacy SQLite attribution module"
        );
    }

    let (_dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 100);
    let flow = batch(1, BASE, 100).flows.pop().unwrap();
    let incoming = FlowAttribution {
        application_id: "v2-app".into(),
        category_id: "cloud".into(),
        organization_id: "v2-org".into(),
        protocol_id: "tls".into(),
        domain: Some("v2.example".into()),
        application_confidence: 0.95,
        organization_confidence: 0.90,
        protocol_confidence: 0.85,
        confidence: 0.95,
        reason: "v2-reclassify".into(),
        evidence_json: r#"[{"source":"v2"}]"#.into(),
        ..FlowAttribution::default()
    };
    backend
        .reclassify_flow("gateway", &flow, &incoming, BASE + 10)
        .unwrap();
    // Re-applying identical evidence must be a no-op via FlowAttribution::merge.
    backend
        .reclassify_flow("gateway", &flow, &incoming, BASE + 20)
        .unwrap();
    let sessions: Vec<_> = backend.sessions().unwrap().collect();
    assert_eq!(sessions.len(), 1);
    assert_eq!(
        backend.resolve(Application, sessions[0].application_id.0),
        Some("v2-app")
    );
    assert_eq!(
        backend.resolve(Organization, sessions[0].organization_id.0),
        Some("v2-org")
    );
}

#[test]
fn contribution_limit_parses_environment_and_rejects_invalid_values() {
    for value in ["0", "-1", "invalid"] {
        let dir = tempfile::tempdir().unwrap();
        let result = TrafficEngine::open_with_contribution_limit(dir.path(), Ok(value.to_owned()));
        assert_eq!(result.err().unwrap().kind(), ErrorKind::InvalidData);
        assert!(!dir.path().join(CONTRIBUTION_LIMIT_FILE).exists());
    }
    let dir = tempfile::tempdir().unwrap();
    TrafficEngine::open_with_contribution_limit(dir.path(), Ok("7".to_owned())).unwrap();
    let path = dir.path().join(CONTRIBUTION_LIMIT_FILE);
    assert_eq!(fs::read_to_string(&path).unwrap(), "7");
    let result = TrafficEngine::open_with_contribution_limit(dir.path(), Ok("8".to_owned()));
    assert_eq!(result.err().unwrap().kind(), ErrorKind::InvalidData);
    assert_eq!(fs::read_to_string(path).unwrap(), "7");
}

#[test]
fn contribution_limit_persists_default_and_reopens_without_environment() {
    let dir = tempfile::tempdir().unwrap();
    for _ in 0..2 {
        let backend = TrafficEngine::open_with_contribution_limit(
            dir.path(),
            Err(std::env::VarError::NotPresent),
        )
        .unwrap();
        assert_eq!(
            backend
                .projection()
                .unwrap()
                .traffic
                .contribution_limit
                .get(),
            4096
        );
        assert_eq!(
            fs::read_to_string(dir.path().join(CONTRIBUTION_LIMIT_FILE)).unwrap(),
            "4096"
        );
    }
}

#[test]
fn contribution_limit_recovers_from_manifest_after_rejecting_conflicts() {
    let dir = tempfile::tempdir().unwrap();
    let mut backend =
        TrafficEngine::open_with_contribution_limit(dir.path(), Ok("7".to_owned())).unwrap();
    backend
        .append_batch(&batch(1, BASE, 10), &[], BASE)
        .unwrap();
    backend.maintain_traffic(NOW, POLICY).unwrap();
    drop(backend);

    let path = dir.path().join(CONTRIBUTION_LIMIT_FILE);
    fs::remove_file(&path).unwrap();
    let result = TrafficEngine::open_with_contribution_limit(dir.path(), Ok("8".to_owned()));
    assert_eq!(result.err().unwrap().kind(), ErrorKind::InvalidData);
    assert!(!path.exists());

    TrafficEngine::open_with_contribution_limit(dir.path(), Err(std::env::VarError::NotPresent))
        .unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), "7");

    fs::write(&path, "8").unwrap();
    let result = TrafficEngine::open_with_contribution_limit(
        dir.path(),
        Err(std::env::VarError::NotPresent),
    );
    assert_eq!(result.err().unwrap().kind(), ErrorKind::InvalidData);
    assert_eq!(fs::read_to_string(path).unwrap(), "8");
}

#[test]
fn contribution_limit_reprojects_legacy_archive() {
    let dir = tempfile::tempdir().unwrap();
    let mut backend =
        TrafficEngine::open_with_contribution_limit(dir.path(), Ok("7".to_owned())).unwrap();
    backend
        .append_batch(&batch(1, BASE, 10), &[], BASE)
        .unwrap();
    backend.maintain_traffic(NOW, POLICY).unwrap();
    let before = backend.query_window(ALL).unwrap();
    let snapshot = backend.archive.snapshot().unwrap().unwrap();
    let mut legacy = crate::manifest::Manifest::new(
        snapshot.generation() + 1,
        snapshot.entries_for_query().unwrap().to_vec(),
    );
    assert!(!legacy.entries.is_empty());
    let state = snapshot.archive().unwrap();
    legacy.archive = Some(ArchiveState {
        contribution_limit: None,
        ..state
    });
    drop(snapshot);
    crate::manifest::commit(backend.archive.directory(), &legacy).unwrap();
    drop(backend);

    let backend = TrafficEngine::open_with_contribution_limit(
        dir.path(),
        Err(std::env::VarError::NotPresent),
    )
    .unwrap();
    let snapshot = backend.archive.snapshot().unwrap().unwrap();
    assert!(snapshot.generation() > legacy.generation);
    assert_eq!(snapshot.archive(), Some(state));
    assert_ne!(snapshot.entries_for_query().unwrap(), legacy.entries);
    assert_eq!(backend.query_window(ALL).unwrap(), before);
}

#[test]
fn contribution_limit_warns_on_first_eviction() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tracing_subscriber::prelude::*;

    struct Warnings(Arc<AtomicUsize>);
    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Warnings {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            if *event.metadata().level() == tracing::Level::WARN
                && event.metadata().target() == module_path!().trim_end_matches("::tests")
            {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let mut backend =
        TrafficEngine::open_with_contribution_limit(dir.path(), Ok("1".to_owned())).unwrap();
    let warnings = Arc::new(AtomicUsize::new(0));
    let subscriber = tracing_subscriber::registry().with(Warnings(warnings.clone()));
    tracing::subscriber::with_default(subscriber, || {
        let mut input = batch(1, BASE, 10);
        backend.append_batch(&input, &[], BASE).unwrap();
        assert_eq!(warnings.load(Ordering::Relaxed), 0);
        input.flows.push(input.flows[0].clone());
        input.sequence = 2;
        backend.append_batch(&input, &[], BASE).unwrap();
        assert_eq!(warnings.load(Ordering::Relaxed), 1);
    });
}

#[test]
fn contribution_limit_bounds_storage_and_survives_replay() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join(CONTRIBUTION_LIMIT_FILE), "3").unwrap();
    let mut backend = TrafficEngine::open(dir.path()).unwrap();
    let mut input = batch(1, BASE, 10);
    input.flows = vec![input.flows[0].clone(); 100_000];
    backend.append_batch(&input, &[], BASE).unwrap();
    assert_eq!(
        backend.append_batch(&input, &[], BASE).unwrap(),
        PersistDisposition::Duplicate
    );
    let session = backend
        .projection()
        .unwrap()
        .sessions
        .values()
        .next()
        .unwrap();
    assert_eq!(session.contributions.len(), 3);
    assert_eq!(session.contributions.capacity(), 3);
    assert_eq!(session.dropped_contributions, 99_997);
    let attribution = FlowAttribution {
        application_id: "youtube".to_owned(),
        application_confidence: 0.99,
        confidence: 0.99,
        ..FlowAttribution::default()
    };
    backend
        .reclassify_flow(&input.gateway_id, &input.flows[0], &attribution, NOW)
        .unwrap();
    let mut before = backend.query_window(ALL).unwrap();
    before.sort_unstable_by_key(|fact| crate::aggregate::FactAddress::from(fact));
    assert_eq!(totals(&before), [1_000_000, 500_000, 200_000, 100_000]);
    let revised = before
        .iter()
        .find(|fact| backend.resolve(Application, fact.application_id.0) == Some("youtube"))
        .unwrap();
    assert_eq!(revised.flow_count, 3);
    drop(backend);

    let backend = TrafficEngine::open(dir.path()).unwrap();
    let mut replayed = backend.query_window(ALL).unwrap();
    replayed.sort_unstable_by_key(|fact| crate::aggregate::FactAddress::from(fact));
    assert_eq!(replayed, before);

    let mut backend = backend;
    backend.maintain_traffic(NOW, POLICY).unwrap();
    let archived = backend.query_window(ALL).unwrap();
    assert_eq!(totals(&archived), totals(&before));
    assert!(
        archived
            .iter()
            .all(|fact| fact.bucket_ms == Tier::Day.bucket_ms())
    );
    let revised = archived
        .iter()
        .find(|fact| backend.resolve(Application, fact.application_id.0) == Some("youtube"))
        .unwrap();
    assert_eq!(revised.flow_count, 3);
}

#[test]
fn contributions_follow_the_published_retention_boundary() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join(CONTRIBUTION_LIMIT_FILE), "2").unwrap();
    let mut backend = TrafficEngine::open(dir.path()).unwrap();
    let mut input = batch(1, BASE, 10);
    let mut retained = input.flows[0].clone();
    retained.last_seen_unix_ms = BASE + DAY;
    input.flows.push(retained);
    backend.append_batch(&input, &[], BASE).unwrap();

    let contribution_count = |backend: &TrafficEngine| {
        backend
            .projection()
            .unwrap()
            .sessions
            .values()
            .next()
            .unwrap()
            .contributions
            .len()
    };
    backend.maintain_traffic(NOW, POLICY).unwrap();
    assert_eq!(contribution_count(&backend), 2);
    assert_eq!(backend.query_window(ALL).unwrap().len(), 2);

    let attribution = FlowAttribution {
        application_id: "youtube".to_owned(),
        application_confidence: 0.99,
        confidence: 0.99,
        ..FlowAttribution::default()
    };
    backend
        .reclassify_flow(&input.gateway_id, &input.flows[0], &attribution, NOW)
        .unwrap();
    assert!(
        backend
            .query_window(ALL)
            .unwrap()
            .iter()
            .all(|fact| backend.resolve(Application, fact.application_id.0) == Some("youtube"))
    );
    backend.maintain_traffic(NOW + DAY, POLICY).unwrap();
    assert_eq!(contribution_count(&backend), 1);
    let snapshot = backend.archive.snapshot().unwrap().unwrap();
    let state = snapshot.archive().unwrap();
    assert_eq!(state.layout.owner(BASE as i64 + 1), None);
    assert_eq!(state.layout.owner((BASE + DAY) as i64), Some(Tier::Day));

    input.sequence = 2;
    input.flows.truncate(1);
    backend.append_batch(&input, &[], NOW + DAY).unwrap();
    assert_eq!(contribution_count(&backend), 1);
    // A second expired delta moves the window past the surviving contribution
    // even though the expired traffic itself is never added to the archive.
    input.sequence = 3;
    backend.append_batch(&input, &[], NOW + DAY).unwrap();
    assert_eq!(contribution_count(&backend), 0);
    let before = backend.query_window(ALL).unwrap();
    assert_eq!(totals(&before), [10, 5, 2, 1]);
    drop(backend);
    let backend = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(contribution_count(&backend), 0);
    assert_eq!(backend.query_window(ALL).unwrap(), before);
}

fn sorted_facts(mut facts: Vec<TrafficFact>) -> Vec<TrafficFact> {
    facts.sort_unstable_by_key(|fact| crate::aggregate::FactAddress::from(fact));
    facts
}

fn assert_matches_replay(backend: &TrafficEngine) {
    let traffic = &backend.projection().unwrap().traffic;
    let replayed = TrafficEngine::replay(
        &backend.ingest,
        traffic.layout,
        None,
        traffic.contribution_limit,
    )
    .unwrap();
    let expected = replayed
        .traffic
        .aggregate
        .facts(ALL)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(
        sorted_facts(backend.query_window(ALL).unwrap()),
        sorted_facts(expected)
    );
}

#[test]
fn incremental_retention_matches_replay_across_three_hour_boundaries() {
    let (_dir, mut backend) = setup();
    // Start just before midnight so that the second advance also promotes
    // existing hour data into the day tier.
    for index in 0..6 {
        append(
            &mut backend,
            index + 1,
            BASE + DAY - 2 * HOUR + index * HOUR,
            10 + index,
        );
    }
    for index in 0..4 {
        append(
            &mut backend,
            index + 7,
            BASE + 2 * DAY - 2 * HOUR + index * HOUR,
            20 + index,
        );
    }
    let first_boundary = BASE + 3 * DAY - HOUR;
    for offset in 0..3 {
        backend
            .maintain_traffic(first_boundary + offset * HOUR, POLICY)
            .unwrap();
        assert_matches_replay(&backend);
        if offset == 0 {
            // The third hour is on the next day. Its part will have to
            // split on the next advance, preserving the still-hourly rows.
            assert!(backend.compact_archive().unwrap());
            assert!(backend.compact_archive().unwrap());
        }
    }
}

#[test]
fn incremental_retention_unloads_sealed_facts_from_the_same_aggregate() {
    let (dir, mut backend) = setup();
    for index in 0..4 {
        append(&mut backend, index + 1, BASE + DAY + index * HOUR, 10);
    }
    let aggregate = |backend: &TrafficEngine| {
        let aggregate = &backend.projection().unwrap().traffic.aggregate;
        (aggregate.revision().0, aggregate.fact_count())
    };
    let (id, before) = aggregate(&backend);
    assert_eq!(before, 4);
    for index in 1..=3 {
        backend
            .maintain_traffic(BASE + 2 * DAY + index * HOUR, POLICY)
            .unwrap();
        assert_eq!(aggregate(&backend), (id, before - index as usize));
    }
    drop(backend);
    let reopened = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(aggregate(&reopened).1, 1);
}

#[test]
fn incremental_retention_preserves_session_dictionary_and_evidence_after_reopen() {
    let (dir, mut backend) = setup();
    let mut input = batch(1, BASE, 10);
    let first = input.flows[0].clone();
    input.flows.push(FlowDelta {
        last_seen_unix_ms: BASE + DAY + 1,
        ..first.clone()
    });
    input.flows.push(FlowDelta {
        last_seen_unix_ms: BASE + 2 * DAY + 1,
        ..first.clone()
    });
    backend.append_batch(&input, &[], BASE).unwrap();
    backend.maintain_traffic(NOW, POLICY).unwrap();

    let attribution = FlowAttribution {
        application_id: "youtube".into(),
        application_confidence: 0.99,
        confidence: 0.99,
        ..FlowAttribution::default()
    };
    backend
        .reclassify_flow(&input.gateway_id, &first, &attribution, NOW)
        .unwrap();
    assert_matches_replay(&backend);
    let record = backend.session_records().unwrap().next().unwrap();
    let before = (record.fact.clone(), record.attribution.clone());
    let application = backend.dictionary_id(Application, "youtube").unwrap();
    let facts = sorted_facts(backend.query_window(ALL).unwrap());
    assert_eq!(facts.len(), 3);
    assert!(
        facts
            .iter()
            .all(|fact| fact.application_id.0 == application)
    );
    drop(backend);

    let mut reopened = TrafficEngine::open(dir.path()).unwrap();
    let record = reopened.session_records().unwrap().next().unwrap();
    assert_eq!((record.fact.clone(), record.attribution.clone()), before);
    assert_eq!(reopened.resolve(Application, application), Some("youtube"));
    assert_eq!(sorted_facts(reopened.query_window(ALL).unwrap()), facts);
    assert_eq!(
        reopened.append_batch(&input, &[], NOW).unwrap(),
        PersistDisposition::Duplicate
    );
}

#[test]
fn late_traffic_rewrites_dirty_bucket_without_losing_compacted_neighbor() {
    let (dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);
    append(&mut backend, 2, BASE + HOUR, 20);
    let now = BASE + DAY + 2 * HOUR;
    backend.maintain_traffic(now, POLICY).unwrap();
    assert!(backend.compact_archive().unwrap());
    let generation = backend.archive.snapshot().unwrap().unwrap().generation();

    append(&mut backend, 3, BASE, 30);
    assert_eq!(
        backend.archive.snapshot().unwrap().unwrap().generation(),
        generation
    );
    assert_eq!(backend.dirty_archive().unwrap().len(), 1);
    let facts = sorted_facts(backend.query_window(ALL).unwrap());
    assert_eq!(
        facts.iter().map(|f| f.upload_bytes).collect::<Vec<_>>(),
        [40, 20]
    );
    assert_matches_replay(&backend);
    drop(backend);
    let reopened = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(sorted_facts(reopened.query_window(ALL).unwrap()), facts);
}

#[test]
fn failed_retention_publish_recovers_previous_layout_and_can_retry() {
    let (dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);
    let before = backend.query_window(ALL).unwrap();
    let blocker = backend.archive.directory().join("manifest-1.json.tmp");
    fs::create_dir(&blocker).unwrap();
    assert!(backend.maintain_traffic(NOW, POLICY).is_err());
    assert!(backend.query_window(ALL).is_err());
    assert!(backend.archive.snapshot().unwrap().is_none());
    assert!(dir.path().join("projection-1.json.zst").is_file());
    fs::remove_dir(blocker).unwrap();
    drop(backend);

    let mut reopened = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(reopened.query_window(ALL).unwrap(), before);
    reopened.maintain_traffic(NOW, POLICY).unwrap();
    assert_eq!(
        reopened
            .projection()
            .unwrap()
            .traffic
            .aggregate
            .fact_count(),
        0
    );
    assert_matches_replay(&reopened);
}

#[test]
fn checkpoint_rotation_reclaims_bounded_segments_and_recovers_reference_state() {
    let (dir, mut backend) = setup();
    let (_reference_dir, mut reference) = setup();
    for round in 0..4 {
        let at = BASE + round * HOUR;
        append(&mut backend, round + 1, at, 10 + round);
        append(&mut reference, round + 1, at, 10 + round);
        let projection = backend.projection.take().unwrap();
        TrafficEngine::publish_checkpoint(
            &backend.archive,
            &backend.ingest,
            &projection,
            projection.traffic.layout,
        )
        .unwrap();
        TrafficEngine::rotate(&backend.archive, &mut backend.ingest, &projection).unwrap();
        backend.projection = Some(projection);
        backend.maintain_traffic(0, POLICY).unwrap();

        let logs: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(Result::unwrap)
            .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "log"))
            .collect();
        assert_eq!(logs.len(), 2);
        assert_eq!(
            logs.iter()
                .map(|entry| entry.metadata().unwrap().len())
                .sum::<u64>(),
            0
        );
        drop(backend);
        backend = TrafficEngine::open(dir.path()).unwrap();
        assert_eq!(
            sorted_facts(backend.query_window(ALL).unwrap()),
            sorted_facts(reference.query_window(ALL).unwrap())
        );
        let sessions = |backend: &TrafficEngine| {
            let mut sessions: Vec<_> = backend.sessions().unwrap().cloned().collect();
            sessions.sort_by_key(|session| session.key.started_at_ms);
            sessions
        };
        assert_eq!(sessions(&backend), sessions(&reference));
        assert_eq!(
            backend.dictionary_id(RemoteIp, "192.0.2.1"),
            reference.dictionary_id(RemoteIp, "192.0.2.1")
        );
        assert_eq!(
            backend
                .append_batch(&batch(round + 1, at, 10 + round), &[], at)
                .unwrap(),
            PersistDisposition::Duplicate
        );
    }
}

#[test]
fn manifest_publication_before_ingest_switch_recovers_and_repairs_tail() {
    use std::io::Write;
    let (dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);
    let expected = backend.query_window(ALL).unwrap();
    let projection = backend.projection().unwrap();
    TrafficEngine::publish_checkpoint(
        &backend.archive,
        &backend.ingest,
        projection,
        projection.traffic.layout,
    )
    .unwrap();
    drop(backend);
    let journal = dir.path().join("journal-0.log");
    let len = fs::metadata(&journal).unwrap().len();
    fs::OpenOptions::new()
        .append(true)
        .open(&journal)
        .unwrap()
        .write_all(&[1, 2, 3])
        .unwrap();
    let mut backend = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(fs::metadata(journal).unwrap().len(), len);
    assert_eq!(backend.query_window(ALL).unwrap(), expected);
    assert_eq!(
        backend
            .append_batch(&batch(1, BASE, 10), &[], BASE)
            .unwrap(),
        PersistDisposition::Duplicate
    );
}

#[test]
fn rotation_defers_journal_reclamation_until_query_pin_drops() {
    let (dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);
    backend.maintain_traffic(NOW, POLICY).unwrap();
    let pin = crate::manifest::pin_for_query(backend.archive.directory())
        .unwrap()
        .unwrap();
    let projection = backend.projection.take().unwrap();
    TrafficEngine::rotate(&backend.archive, &mut backend.ingest, &projection).unwrap();
    backend.projection = Some(projection);
    let retired = dir.path().join("journal-0.log");
    backend.maintain_traffic(NOW, POLICY).unwrap();
    assert!(retired.exists());
    assert!(dir.path().join("journal-0-0.log").exists());
    append(&mut backend, 2, NOW, 20);
    let mut reader = crate::journal::JournalReader::open(dir.path()).unwrap();
    assert_eq!(reader.read_next().unwrap().unwrap().seq, 0);
    assert_eq!(reader.read_next().unwrap().unwrap().seq, 1);
    assert!(reader.read_next().unwrap().is_none());
    drop(pin);
    backend.maintain_traffic(NOW, POLICY).unwrap();
    assert!(!retired.exists());
}

#[test]
fn session_retention_evicts_ended_sessions_and_preserves_recent_evidence() {
    let (dir, mut backend) = setup();
    let mut old = batch(1, BASE, 10);
    old.flows[0].policy_flow_id = "expired-policy".to_owned();
    backend.append_batch(&old, &[], BASE).unwrap();
    let now = BASE + 2 * DAY;
    let recent = batch(2, now - 1_000, 20);
    backend.append_batch(&recent, &[], now - 1_000).unwrap();
    backend.maintain_retention(now, POLICY, 1).unwrap();
    assert_eq!(backend.sessions().unwrap().count(), 1);
    assert_eq!(
        backend
            .projection()
            .unwrap()
            .sessions_by_remote_ip
            .values()
            .next()
            .unwrap()
            .len(),
        1
    );
    assert!(
        backend
            .dictionary_id(PolicyFlow, "expired-policy")
            .is_none()
    );
    let attribution = FlowAttribution {
        application_id: "youtube".into(),
        application_confidence: 0.99,
        confidence: 0.99,
        ..FlowAttribution::default()
    };
    backend
        .reclassify_flow("gateway", &recent.flows[0], &attribution, now)
        .unwrap();
    let facts = backend.query_window(ALL).unwrap();
    let youtube = ApplicationId(backend.dictionary_id(Application, "youtube").unwrap());
    assert_eq!(
        facts
            .iter()
            .filter(|fact| fact.application_id == youtube)
            .map(|fact| fact.upload_bytes)
            .sum::<u64>(),
        20
    );
    drop(backend);
    let backend = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(backend.sessions().unwrap().count(), 1);
    assert_eq!(
        backend
            .session_records()
            .unwrap()
            .next()
            .unwrap()
            .attribution
            .application_id,
        "youtube"
    );
}

#[test]
fn oversized_batch_rotates_at_the_committed_batch_boundary() {
    let (dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);
    assert!(backend.archive.snapshot().unwrap().is_none());
    let mut input = batch(2, BASE + HOUR, 10);
    input.flows[0].source_segment = "x".repeat(16 * 1024 * 1024);
    backend.append_batch(&input, &[], BASE).unwrap();
    assert!(!dir.path().join("journal-0.log").exists());
    assert_eq!(
        fs::metadata(dir.path().join("journal-2.log"))
            .unwrap()
            .len(),
        0
    );
    assert_eq!(backend.archive.snapshot().unwrap().unwrap().generation(), 1);
    assert!(dir.path().join("projection-1.json.zst").is_file());
    assert!(!dir.path().join("projection-2.json.zst").exists());
    drop(backend);
    let backend = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(
        backend
            .session_records()
            .unwrap()
            .find(|record| !record.source_segment.is_empty())
            .unwrap()
            .source_segment
            .len(),
        input.flows[0].source_segment.len()
    );
}

#[test]
fn reopen_finishes_interrupted_rotation_without_a_second_checkpoint() {
    let (dir, mut backend) = setup();
    let blocker = dir.path().join("ingest-base-1.json.tmp");
    fs::create_dir(&blocker).unwrap();
    let mut input = batch(1, BASE, 10);
    input.flows[0].source_segment = "x".repeat(16 * 1024 * 1024);
    assert!(backend.append_batch(&input, &[], BASE).is_err());
    assert!(dir.path().join("journal-0.log").exists());
    assert_eq!(backend.archive.snapshot().unwrap().unwrap().generation(), 1);
    drop(backend);
    fs::remove_dir(blocker).unwrap();

    let backend = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(backend.archive.snapshot().unwrap().unwrap().generation(), 1);
    assert_eq!(backend.ingest.base_through(), Some(0));
    assert!(!dir.path().join("journal-0.log").exists());
    assert_eq!(totals(&backend.query_window(ALL).unwrap()), [10, 5, 2, 1]);
}

#[test]
fn manifest_without_a_projection_checkpoint_recovers_from_full_journal() {
    let (dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);
    let expected = backend.query_window(ALL).unwrap();
    let state = backend
        .projection()
        .unwrap()
        .traffic
        .archive_state(TierLayout::default(), backend.ingest.acknowledged_through());
    backend
        .archive
        .publish(state, std::iter::empty(), &BTreeSet::new())
        .unwrap();
    assert!(
        backend
            .archive
            .snapshot()
            .unwrap()
            .unwrap()
            .checkpoint()
            .is_none()
    );
    drop(backend);
    let backend = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(backend.query_window(ALL).unwrap(), expected);
    assert_eq!(backend.sessions().unwrap().count(), 1);
}

fn traffic_flow(first_seen: u64, last_seen: u64, lifecycle: FlowLifecycle) -> FlowDelta {
    FlowDelta {
        ip_version: 4,
        protocol: 6,
        client_ip: vec![10, 0, 0, 2],
        client_port: 12_345,
        remote_ip: vec![192, 0, 2, 1],
        remote_port: 443,
        scope: FlowScope::Internet as i32,
        direction: Direction::Upload as i32,
        lifecycle: lifecycle as i32,
        first_seen_unix_ms: first_seen,
        last_seen_unix_ms: last_seen,
        upload_bytes: 10,
        download_bytes: 0,
        packets: 1,
        ..FlowDelta::default()
    }
}

fn zero_flow(first_seen: u64, last_seen: u64, lifecycle: FlowLifecycle) -> FlowDelta {
    FlowDelta {
        upload_bytes: 0,
        download_bytes: 0,
        packets: 0,
        ..traffic_flow(first_seen, last_seen, lifecycle)
    }
}

fn append_flow(backend: &mut TrafficEngine, sequence: u64, sent_at: u64, flow: FlowDelta) {
    let input = TelemetryBatch {
        gateway_id: "gateway".into(),
        boot_id: "boot".into(),
        sequence,
        sent_at,
        flows: vec![flow],
        ..TelemetryBatch::default()
    };
    assert_eq!(
        backend.append_batch(&input, &[], sent_at).unwrap(),
        PersistDisposition::Accepted
    );
}

#[test]
fn zero_traffic_lifecycle_without_a_match_creates_no_session() {
    let (_dir, mut backend) = setup();
    append_flow(
        &mut backend,
        1,
        BASE,
        zero_flow(BASE, BASE + 1, FlowLifecycle::Ended),
    );
    let projection = backend.projection().unwrap();
    assert_eq!(projection.sessions.len(), 0);
    assert_eq!(projection.ambiguous_legacy_lifecycle_dropped, 1);
}

#[test]
fn zero_traffic_lifecycle_matches_by_policy_flow() {
    let (_dir, mut backend) = setup();
    let mut established = traffic_flow(BASE, BASE + 100, FlowLifecycle::Active);
    established.policy_flow_id = "policy-1".into();
    append_flow(&mut backend, 1, BASE + 100, established);

    // The broken agent emits a fresh first_seen on lifecycles, which misses L1.
    let mut ended = zero_flow(BASE + 5_000, BASE + 5_100, FlowLifecycle::Ended);
    ended.policy_flow_id = "policy-1".into();
    append_flow(&mut backend, 2, BASE + 5_100, ended);

    let projection = backend.projection().unwrap();
    assert_eq!(projection.sessions.len(), 1);
    let fact = &projection.sessions.values().next().unwrap().fact;
    assert_eq!(fact.key.started_at_ms, BASE);
    assert_eq!(fact.ended_at_ms, Some(BASE + 5_100));
    assert_eq!(projection.ambiguous_legacy_lifecycle_dropped, 0);
}

#[test]
fn zero_traffic_lifecycle_matches_a_unique_legacy_tuple() {
    let (_dir, mut backend) = setup();
    append_flow(
        &mut backend,
        1,
        BASE,
        traffic_flow(BASE, BASE + 100, FlowLifecycle::Active),
    );
    append_flow(
        &mut backend,
        2,
        BASE + 5_000,
        zero_flow(BASE + 5_000, BASE + 5_100, FlowLifecycle::Ended),
    );

    let projection = backend.projection().unwrap();
    assert_eq!(projection.sessions.len(), 1);
    let fact = &projection.sessions.values().next().unwrap().fact;
    assert_eq!(fact.ended_at_ms, Some(BASE + 5_100));
    assert_eq!(projection.ambiguous_legacy_lifecycle_dropped, 0);
}

#[test]
fn zero_traffic_lifecycle_with_multiple_legacy_candidates_is_dropped() {
    let (_dir, mut backend) = setup();
    append_flow(
        &mut backend,
        1,
        BASE,
        traffic_flow(BASE, BASE + 100, FlowLifecycle::Active),
    );
    append_flow(
        &mut backend,
        2,
        BASE + 100,
        traffic_flow(BASE + 100, BASE + 200, FlowLifecycle::Active),
    );
    append_flow(
        &mut backend,
        3,
        BASE + 5_000,
        zero_flow(BASE + 5_000, BASE + 5_100, FlowLifecycle::Ended),
    );

    let projection = backend.projection().unwrap();
    assert_eq!(projection.sessions.len(), 2);
    assert!(
        projection
            .sessions
            .values()
            .all(|session| session.fact.ended_at_ms.is_none())
    );
    assert_eq!(projection.ambiguous_legacy_lifecycle_dropped, 1);
}

#[test]
fn maintenance_evicts_stale_open_sessions_without_faking_an_end() {
    let (_dir, mut backend) = setup();
    append_flow(
        &mut backend,
        1,
        BASE,
        traffic_flow(BASE, BASE + 1, FlowLifecycle::Active),
    );
    backend.projection.as_mut().unwrap().stale_open_grace_ms = 1_000;

    backend.maintain_traffic(BASE + HOUR, POLICY).unwrap();
    assert_eq!(backend.projection().unwrap().sessions.len(), 0);
}

#[test]
fn hard_cap_evicts_the_least_recently_seen_ended_sessions() {
    let (_dir, mut backend) = setup();
    for index in 0..3u64 {
        let at = BASE + index * 1_000;
        append_flow(
            &mut backend,
            index + 1,
            at,
            traffic_flow(at, at + 1, FlowLifecycle::Ended),
        );
    }
    backend.projection.as_mut().unwrap().max_sessions = 2;

    backend.maintain_traffic(BASE + HOUR, POLICY).unwrap();
    let projection = backend.projection().unwrap();
    assert_eq!(projection.sessions.len(), 2);
    assert!(
        projection
            .sessions
            .values()
            .all(|session| session.fact.key.started_at_ms != BASE)
    );
}

#[test]
fn open_prunes_a_ghost_only_after_replaying_tail_evidence() {
    let (dir, mut backend) = setup();
    append(&mut backend, 1, BASE, 10);

    // Simulate a legacy projection checkpoint that still holds a zero-traffic
    // ghost created by the old unconditional insert.
    let ghost_flow = zero_flow(BASE + 1_000, BASE + 1_001, FlowLifecycle::Active);
    let gateway_id = GatewayId(backend.dictionary_id(Gateway, "gateway").unwrap());
    let ghost_key = Flow::new(&ghost_flow, &FlowAttribution::default())
        .unwrap()
        .key(gateway_id, BASE + 1_000)
        .unwrap();
    let mut projection = backend.projection.take().unwrap();
    projection
        .sessions
        .insert(ghost_key, Session::new(ghost_key));
    projection
        .sessions_by_remote_ip
        .entry(ghost_key.remote_ip)
        .or_default()
        .push(ghost_key);
    TrafficEngine::publish_checkpoint(
        &backend.archive,
        &backend.ingest,
        &projection,
        projection.traffic.layout,
    )
    .unwrap();
    backend.projection = Some(projection);

    // Tail evidence reclassifies the ghost, so replay must still resolve it
    // before pruning runs.
    let attribution = FlowAttribution {
        application_id: "ghost-app".into(),
        application_confidence: 0.9,
        confidence: 0.9,
        ..FlowAttribution::default()
    };
    backend
        .reclassify_flow("gateway", &ghost_flow, &attribution, BASE + 2_000)
        .unwrap();
    drop(backend);

    let backend = TrafficEngine::open(dir.path()).unwrap();
    let projection = backend.projection().unwrap();
    assert_eq!(projection.sessions.len(), 1);
    assert!(!projection.sessions.contains_key(&ghost_key));
    assert_eq!(backend.sessions().unwrap().count(), 1);
}
