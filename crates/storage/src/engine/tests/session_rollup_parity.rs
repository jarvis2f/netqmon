//! Session/rollup parity: every byte must be visible to both the rollup
//! dimensions and the session scan for the same client and window.
//!
//! Background: a production client showed ~1.59 GiB of rollup download bytes
//! for one device while its session rows (hot + cold) held only ~0.72 GiB.
//! The largest missing destinations were TCP flows whose only session row was
//! the upload direction. These tests pin the invariant that a download-bearing
//! delta always produces a session that carries its bytes.

use super::*;
use netqmon_protocol::v1::DeviceObservation;

const MAC: [u8; 6] = [0x7c, 0x01, 0x3e, 0x7f, 0xbe, 0x20];
const CLIENT: [u8; 4] = [192, 168, 2, 136];
const REMOTE: [u8; 4] = [23, 226, 71, 58];

fn device_observation(at: u64) -> DeviceObservation {
    DeviceObservation {
        mac: MAC.to_vec(),
        ip: CLIENT.to_vec(),
        hostname: "tv".to_owned(),
        last_seen_unix_ms: at,
        ..DeviceObservation::default()
    }
}

fn flow(at: u64, direction: Direction, mac: &[u8], up: u64, down: u64, packets: u64) -> FlowDelta {
    FlowDelta {
        ip_version: 4,
        protocol: 6,
        client_ip: CLIENT.to_vec(),
        client_port: 40_000,
        remote_ip: REMOTE.to_vec(),
        remote_port: 65,
        scope: FlowScope::Internet as i32,
        direction: direction as i32,
        lifecycle: FlowLifecycle::Ended as i32,
        first_seen_unix_ms: at,
        last_seen_unix_ms: at + 1_000,
        upload_bytes: up,
        download_bytes: down,
        packets,
        client_mac: mac.to_vec(),
        ..FlowDelta::default()
    }
}

fn batch_with(sequence: u64, at: u64, flows: Vec<FlowDelta>) -> TelemetryBatch {
    TelemetryBatch {
        gateway_id: "gateway".to_owned(),
        boot_id: "boot".to_owned(),
        sequence,
        sent_at: at,
        flows,
        device_observations: vec![device_observation(at)],
        ..TelemetryBatch::default()
    }
}

/// Sum session counters for the only device in the fixture, optionally filtered
/// to one direction.
fn session_totals(backend: &TrafficEngine, direction: Option<Direction>) -> (u64, u64) {
    let projection = backend.projection().unwrap();
    let device = *projection
        .devices
        .iter()
        .next()
        .expect("fixture has exactly one device");
    projection
        .sessions
        .values()
        .filter(|session| session.fact.device_id == device)
        .filter(|session| direction.is_none_or(|want| session.fact.key.direction == want))
        .fold((0, 0), |acc, session| {
            (
                acc.0 + session.fact.upload_bytes,
                acc.1 + session.fact.download_bytes,
            )
        })
}

/// Sum every session regardless of device, to separate "lost" from
/// "attributed to another device".
fn global_session_totals(backend: &TrafficEngine, direction: Option<Direction>) -> (u64, u64) {
    backend
        .projection()
        .unwrap()
        .sessions
        .values()
        .filter(|session| direction.is_none_or(|want| session.fact.key.direction == want))
        .fold((0, 0), |acc, session| {
            (
                acc.0 + session.fact.upload_bytes,
                acc.1 + session.fact.download_bytes,
            )
        })
}

/// Rollup counters for the same device and direction.
fn rollup_totals(
    backend: &TrafficEngine,
    direction: Direction,
    window_rows: (u64, u64),
) -> (u64, u64) {
    let projection = backend.projection().unwrap();
    let device = *projection
        .devices
        .iter()
        .next()
        .expect("fixture has exactly one device");
    let engine = crate::query::QueryEngine::new(crate::query::QueryLimits::default()).unwrap();
    let plan = crate::query::QueryPlan {
        window: crate::query::TimeWindow {
            from_ms: i64::try_from(window_rows.0).unwrap(),
            to_ms: i64::try_from(window_rows.1).unwrap(),
        },
        tier: None,
        dimension: crate::query::Dimension::Device,
        limit: 100,
        offset: 0,
    };
    let result = engine
        .execute_rollup(
            backend,
            plan,
            crate::query::RollupProjection {
                device_id: Some(device),
                direction: Some(direction),
                ..crate::query::RollupProjection::default()
            },
        )
        .unwrap();
    result.rows.iter().fold((0, 0), |acc, row| {
        (
            acc.0 + row.traffic.upload_bytes,
            acc.1 + row.traffic.download_bytes,
        )
    })
}

#[test]
fn tcp_both_directions_create_sessions_and_reconcile_with_rollup() {
    let (_dir, mut backend) = setup();
    let at = NOW;
    let batch = batch_with(
        1,
        at,
        vec![
            flow(at, Direction::Upload, &MAC, 1_000, 0, 10),
            flow(at, Direction::Download, &MAC, 0, 5_000_000, 3_000),
        ],
    );
    assert_eq!(
        backend.append_batch(&batch, &[], at).unwrap(),
        PersistDisposition::Accepted
    );

    assert_eq!(
        session_totals(&backend, Some(Direction::Download)),
        (0, 5_000_000),
        "download direction must own a session carrying its bytes"
    );
    assert_eq!(
        rollup_totals(&backend, Direction::Download, (at, at + 60_000)),
        (0, 5_000_000),
        "rollup and session scan must agree for the download direction"
    );
    assert_eq!(
        global_session_totals(&backend, None),
        (1_000, 5_000_000),
        "client totals keep both directions"
    );
}

#[test]
fn download_without_client_mac_still_reconciles() {
    let (_dir, mut backend) = setup();
    let at = NOW;
    // WAN ingress cannot observe the client MAC; the agent may send an empty one.
    let batch = batch_with(
        1,
        at,
        vec![
            flow(at, Direction::Upload, &MAC, 1_000, 0, 10),
            flow(at, Direction::Download, &[], 0, 5_000_000, 3_000),
        ],
    );
    assert_eq!(
        backend.append_batch(&batch, &[], at).unwrap(),
        PersistDisposition::Accepted
    );

    let (down_sessions, down_bytes) = {
        let projection = backend.projection().unwrap();
        projection
            .sessions
            .values()
            .filter(|session| session.fact.key.direction == Direction::Download)
            .fold((0u64, 0u64), |acc, session| {
                (acc.0 + 1, acc.1 + session.fact.download_bytes)
            })
    };
    assert_eq!(down_sessions, 1, "download delta must create a session");
    assert_eq!(down_bytes, 5_000_000);
    assert_eq!(
        global_session_totals(&backend, None),
        (1_000, 5_000_000),
        "download bytes must not be lost when the client MAC is unknown"
    );
}

#[test]
#[ignore = "P0/B: enabled by the re-attribution fix. Same gateway + same session lifetime (identical started_at) + later client MAC evidence must move the UNIDENTIFIED download bytes to the client."]
fn download_first_then_upload_does_not_lose_bytes() {
    let (_dir, mut backend) = setup();
    let at = NOW;
    // Real gateways usually see the download direction first (WAN ingress).
    assert_eq!(
        backend
            .append_batch(
                &batch_with(
                    1,
                    at,
                    vec![flow(at, Direction::Download, &[], 0, 5_000_000, 3_000)]
                ),
                &[],
                at
            )
            .unwrap(),
        PersistDisposition::Accepted
    );
    assert_eq!(
        backend
            .append_batch(
                &batch_with(
                    2,
                    at + 1_000,
                    vec![flow(at, Direction::Upload, &MAC, 1_000, 0, 10)]
                ),
                &[],
                at + 1_000
            )
            .unwrap(),
        PersistDisposition::Accepted
    );

    assert_eq!(global_session_totals(&backend, None), (1_000, 5_000_000));
    assert_eq!(
        rollup_totals(&backend, Direction::Download, (at, at + 60_000)),
        (0, 5_000_000),
        "the rollup row for the observed device must carry the download bytes"
    );
    assert_eq!(
        rollup_totals(&backend, Direction::Upload, (at, at + 60_000)),
        (1_000, 0)
    );
}

#[test]
fn same_lifetime_per_direction_is_not_deduplicated_by_session_id() {
    let (_dir, mut backend) = setup();
    let at = NOW;
    // Identical tuple and start time, different directions: two identities.
    let batch = batch_with(
        1,
        at,
        vec![
            flow(at, Direction::Upload, &MAC, 1_000, 0, 10),
            flow(at, Direction::Download, &MAC, 0, 2_000, 20),
        ],
    );
    backend.append_batch(&batch, &[], at).unwrap();
    let projection = backend.projection().unwrap();
    let ids: std::collections::HashSet<_> = projection
        .sessions
        .values()
        .filter_map(|session| session.cursor_id.as_deref())
        .collect();
    assert_eq!(projection.sessions.len(), 2);
    assert_eq!(ids.len(), 2, "session identities must include direction");
}

/// Negative case for the confirmed re-attribution rule: a matching five-tuple
/// with a *different* session lifetime is a different connection and must not
/// inherit another lifetime's client identity.
#[test]
fn same_tuple_different_lifetime_is_not_reattributed() {
    let (_dir, mut backend) = setup();
    let at = NOW;
    // Lifetime A: download only, no MAC evidence.
    assert_eq!(
        backend
            .append_batch(
                &batch_with(
                    1,
                    at,
                    vec![flow(at, Direction::Download, &[], 0, 5_000_000, 3_000)]
                ),
                &[],
                at
            )
            .unwrap(),
        PersistDisposition::Accepted
    );
    // Lifetime B: same five-tuple, different start time, with MAC evidence.
    let later = at + 10 * 60_000;
    assert_eq!(
        backend
            .append_batch(
                &batch_with(
                    2,
                    later,
                    vec![flow(later, Direction::Download, &MAC, 0, 1_000_000, 600)]
                ),
                &[],
                later
            )
            .unwrap(),
        PersistDisposition::Accepted
    );

    let projection = backend.projection().unwrap();
    let unidentified: Vec<_> = projection
        .sessions
        .values()
        .filter(|session| session.fact.key.direction == Direction::Download)
        .filter(|session| session.fact.device_id == DeviceId::UNIDENTIFIED)
        .collect();
    assert_eq!(unidentified.len(), 1, "lifetime A must stay unidentified");
    assert_eq!(unidentified[0].fact.download_bytes, 5_000_000);
    assert_eq!(projection.sessions.len(), 2);
}

/// Reproduces the production gap: an open (never-ended) traffic-bearing
/// download session is evicted by the stale-open rule without ever reaching the
/// cold session archive, while its contributions and rollups keep the bytes.
#[test]
#[ignore = "P0/A2 root cause repro: open sessions are never archived (maintenance.rs skips ended_at.is_none()) and stale-open eviction drops them. Enable with the archive-before-evict fix."]
fn stale_open_session_with_traffic_is_preserved_in_cold_archive() {
    let (_dir, mut backend) = setup();
    backend.set_test_hot_session_evict_enabled(true);
    let at = NOW;
    let mut delta = flow(at, Direction::Download, &MAC, 0, 5_000_000, 3_000);
    delta.lifecycle = FlowLifecycle::Active as i32;
    assert_eq!(
        backend
            .append_batch(&batch_with(1, at, vec![delta]), &[], at)
            .unwrap(),
        PersistDisposition::Accepted
    );
    assert_eq!(
        session_totals(&backend, Some(Direction::Download)),
        (0, 5_000_000)
    );

    backend.projection.as_mut().unwrap().stale_open_grace_ms = 1_000;
    backend.maintain_retention(at + HOUR, POLICY, 0).unwrap();

    assert!(
        backend.projection().unwrap().sessions.is_empty(),
        "stale open session leaves the hot projection"
    );
    let query = crate::query::QueryEngine::new(crate::query::QueryLimits::default()).unwrap();
    let page = backend
        .session_page(
            &query.session_scan_budget(),
            Some((at, at + HOUR)),
            None,
            false,
            10,
        )
        .unwrap();
    assert_eq!(
        page.len(),
        1,
        "the stale open session must be archived before it leaves hot storage"
    );
    assert_eq!(page[0].fact.download_bytes, 5_000_000);
    assert_eq!(
        rollup_totals(&backend, Direction::Download, (at, at + HOUR)),
        (0, 5_000_000),
        "rollup bytes must stay equal to the archived session bytes"
    );
}
