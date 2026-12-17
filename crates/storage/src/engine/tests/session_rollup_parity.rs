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
use std::time::Instant;

fn dir_bytes(path: &std::path::Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    entries
        .flatten()
        .map(|entry| {
            let Ok(meta) = entry.metadata() else { return 0 };
            if meta.is_dir() {
                dir_bytes(&entry.path())
            } else {
                meta.len()
            }
        })
        .sum()
}

fn cold_row_count(backend: &TrafficEngine) -> u64 {
    backend
        .session_archive
        .as_ref()
        .and_then(|archive| archive.pin_for_query().ok().flatten())
        .map_or(0, |pin| pin.manifest.total_rows)
}

fn bulk_open_sessions(backend: &mut TrafficEngine, at: u64, count: u32) {
    let flows: Vec<FlowDelta> = (0..count)
        .map(|index| {
            let mut delta = open_download(at, 20_000, 20);
            delta.client_port = 20_000 + index;
            delta.remote_ip = vec![198, 51, 100, u8::try_from(index % 200).unwrap()];
            delta.remote_port = 65;
            delta.protocol = 17;
            delta
        })
        .collect();
    backend
        .append_batch(&batch_with(1, at, flows), &[], at)
        .unwrap();
}

const MAC: [u8; 6] = [0x7c, 0x01, 0x3e, 0x7f, 0xbe, 0x20];
const MAC_B: [u8; 6] = [0x7c, 0x01, 0x3e, 0x7f, 0xbe, 0x21];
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

fn batch_with_mac(sequence: u64, at: u64, flows: Vec<FlowDelta>, mac: &[u8]) -> TelemetryBatch {
    let mut batch = batch_with(sequence, at, flows);
    batch.device_observations = vec![DeviceObservation {
        mac: mac.to_vec(),
        ip: CLIENT.to_vec(),
        hostname: "tv".to_owned(),
        last_seen_unix_ms: at,
        ..DeviceObservation::default()
    }];
    batch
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

fn flow_window(
    first_seen: u64,
    last_seen: u64,
    direction: Direction,
    mac: &[u8],
    up: u64,
    down: u64,
    packets: u64,
) -> FlowDelta {
    let mut delta = flow(first_seen, direction, mac, up, down, packets);
    delta.last_seen_unix_ms = last_seen;
    delta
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
    rollup_totals_for_device(backend, device, direction, window_rows)
}

fn rollup_totals_for_device(
    backend: &TrafficEngine,
    device: DeviceId,
    direction: Direction,
    window_rows: (u64, u64),
) -> (u64, u64) {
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
#[ignore = "cross-direction re-attribution requires an explicit connection identity on the wire"]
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
                    vec![flow_window(
                        at + 600,
                        at + 1_000,
                        Direction::Upload,
                        &MAC,
                        1_000,
                        0,
                        10
                    )]
                ),
                &[],
                at + 1_000
            )
            .unwrap(),
        PersistDisposition::Accepted
    );

    assert_eq!(global_session_totals(&backend, None), (1_000, 5_000_000));
    assert_eq!(
        session_totals(&backend, Some(Direction::Download)),
        (0, 5_000_000),
        "the download session must carry its bytes under the observed client"
    );
    assert_eq!(
        rollup_totals(&backend, Direction::Download, (at, at + 60_000)),
        (0, 5_000_000),
        "the rollup row for the observed device must carry the download bytes"
    );
    assert_eq!(
        rollup_totals(&backend, Direction::Upload, (at, at + 60_000)),
        (1_000, 0)
    );
    let records = page_records(&backend, at, at + 60_000);
    let download = direction_records(&records, Direction::Download);
    let upload = direction_records(&records, Direction::Upload);
    assert_eq!(download.len(), 1);
    assert_eq!(upload.len(), 1);
    assert_ne!(
        download[0].fact.key.started_at_ms, upload[0].fact.key.started_at_ms,
        "the agent records a separate first-seen clock per direction"
    );
    assert_eq!(download[0].fact.device_id, upload[0].fact.device_id);
    assert_eq!(
        contribution_totals(&backend, download[0]).1,
        5_000_000,
        "cold/hot contributions must agree with the session bytes"
    );
}

/// The agent records `first_seen` per BPF direction, so the client SYN and the
/// server SYN-ACK/data have different start clocks. The peer must still pair
/// when the lifetimes overlap and the match is unique.
#[test]
#[ignore = "cross-direction re-attribution requires an explicit connection identity on the wire"]
fn opposite_direction_with_different_first_seen_is_reattributed() {
    let (_dir, mut backend) = setup();
    let at = NOW;
    assert_eq!(
        backend
            .append_batch(
                &batch_with(
                    1,
                    at,
                    vec![flow_window(
                        at,
                        at + 30_000,
                        Direction::Download,
                        &[],
                        0,
                        5_000_000,
                        3_000
                    )]
                ),
                &[],
                at + 30_000
            )
            .unwrap(),
        PersistDisposition::Accepted
    );
    assert_eq!(
        backend
            .append_batch(
                &batch_with(
                    2,
                    at + 30_000,
                    vec![flow_window(
                        at + 2_000,
                        at + 30_000,
                        Direction::Upload,
                        &MAC,
                        1_000,
                        0,
                        10
                    )]
                ),
                &[],
                at + 30_000
            )
            .unwrap(),
        PersistDisposition::Accepted
    );

    let records = page_records(&backend, at, at + 60_000);
    let download = direction_records(&records, Direction::Download);
    let upload = direction_records(&records, Direction::Upload);
    assert_eq!(download.len(), 1);
    assert_eq!(upload.len(), 1);
    assert_eq!(download[0].fact.key.started_at_ms, at);
    assert_eq!(upload[0].fact.key.started_at_ms, at + 2_000);
    assert_ne!(download[0].fact.device_id, DeviceId::UNIDENTIFIED);
    assert_eq!(download[0].fact.device_id, upload[0].fact.device_id);
    assert_eq!(
        rollup_totals(&backend, Direction::Download, (at, at + 60_000)),
        (0, 5_000_000)
    );
}

/// A previous connection that closed before the new one began is not the peer,
/// even when the new start falls inside the attribution window.
#[test]
fn new_connection_on_the_same_tuple_with_close_start_is_not_reattributed() {
    let (_dir, mut backend) = setup();
    let at = NOW;
    assert_eq!(
        backend
            .append_batch(
                &batch_with(
                    1,
                    at,
                    vec![flow_window(
                        at,
                        at + 10_000,
                        Direction::Download,
                        &[],
                        0,
                        5_000_000,
                        3_000
                    )]
                ),
                &[],
                at + 10_000
            )
            .unwrap(),
        PersistDisposition::Accepted
    );
    assert_eq!(
        backend
            .append_batch(
                &batch_with(
                    2,
                    at + 11_000,
                    vec![flow_window(
                        at + 11_000,
                        at + 20_000,
                        Direction::Upload,
                        &MAC,
                        1_000,
                        0,
                        10
                    )]
                ),
                &[],
                at + 20_000
            )
            .unwrap(),
        PersistDisposition::Accepted
    );

    let records = page_records(&backend, at, at + 60_000);
    let download = direction_records(&records, Direction::Download);
    let upload = direction_records(&records, Direction::Upload);
    assert_eq!(download.len(), 1);
    assert_eq!(upload.len(), 1);
    assert_eq!(
        download[0].fact.device_id,
        DeviceId::UNIDENTIFIED,
        "the closed previous connection must not inherit the new client"
    );
    assert_ne!(upload[0].fact.device_id, DeviceId::UNIDENTIFIED);
}

/// A reused tuple whose previous lifetime ended well before the new one started
/// is outside the attribution window.
#[test]
fn reused_tuple_after_the_attribution_window_is_not_reattributed() {
    let (_dir, mut backend) = setup();
    let at = NOW;
    let mut previous = open_download(at, 5_000_000, 3_000);
    previous.client_mac.clear();
    assert_eq!(
        backend
            .append_batch(&batch_with(1, at, vec![previous]), &[], at)
            .unwrap(),
        PersistDisposition::Accepted
    );

    let next_start = at + 2 * 60_000;
    assert_eq!(
        backend
            .append_batch(
                &batch_with(
                    2,
                    next_start,
                    vec![flow_window(
                        next_start,
                        next_start + 10_000,
                        Direction::Upload,
                        &MAC,
                        1_000,
                        0,
                        10
                    )]
                ),
                &[],
                next_start + 10_000
            )
            .unwrap(),
        PersistDisposition::Accepted
    );

    let records = page_records(&backend, at, at + 4 * 60_000);
    let download = direction_records(&records, Direction::Download);
    assert_eq!(download.len(), 1);
    assert_eq!(
        download[0].fact.device_id,
        DeviceId::UNIDENTIFIED,
        "a reused tuple outside the attribution window stays unidentified"
    );
}

/// UDP five-tuple reuse after idle: the previous lifetime has different
/// `started_at_ms`, so the later MAC belongs only to the new lifetime.
#[test]
fn udp_tuple_reuse_after_idle_keeps_old_lifetime_unidentified() {
    let (_dir, mut backend) = setup();
    let at = NOW;
    let mut previous = flow_window(at, at + 10_000, Direction::Download, &[], 0, 1_000_000, 600);
    previous.protocol = 17;
    assert_eq!(
        backend
            .append_batch(&batch_with(1, at, vec![previous]), &[], at + 10_000)
            .unwrap(),
        PersistDisposition::Accepted
    );

    let new_start = at + 5 * 60_000;
    let mut next = flow_window(
        new_start,
        new_start + 10_000,
        Direction::Download,
        &MAC,
        0,
        2_000_000,
        1_200,
    );
    next.protocol = 17;
    assert_eq!(
        backend
            .append_batch(
                &batch_with(2, new_start, vec![next]),
                &[],
                new_start + 10_000
            )
            .unwrap(),
        PersistDisposition::Accepted
    );

    let records = page_records(&backend, at, at + 10 * 60_000);
    let downloads = direction_records(&records, Direction::Download);
    assert_eq!(downloads.len(), 2);
    let previous = downloads
        .iter()
        .find(|record| record.fact.key.started_at_ms == at)
        .unwrap();
    assert_eq!(previous.fact.device_id, DeviceId::UNIDENTIFIED);
    let next = downloads
        .iter()
        .find(|record| record.fact.key.started_at_ms == new_start)
        .unwrap();
    assert_ne!(next.fact.device_id, DeviceId::UNIDENTIFIED);
}

/// An open lifetime with no End followed by a new lifetime is not the same
/// session, even when the tuple matches.
#[test]
fn unended_lifetime_followed_by_new_lifetime_keeps_old_unidentified() {
    let (_dir, mut backend) = setup();
    let at = NOW;
    let mut previous = open_download(at, 5_000_000, 3_000);
    previous.client_mac.clear();
    assert_eq!(
        backend
            .append_batch(&batch_with(1, at, vec![previous]), &[], at)
            .unwrap(),
        PersistDisposition::Accepted
    );

    let new_start = at + 2 * 60_000;
    assert_eq!(
        backend
            .append_batch(
                &batch_with(
                    2,
                    new_start,
                    vec![flow_window(
                        new_start,
                        new_start + 10_000,
                        Direction::Download,
                        &MAC,
                        0,
                        1_000_000,
                        600
                    )]
                ),
                &[],
                new_start + 10_000
            )
            .unwrap(),
        PersistDisposition::Accepted
    );

    let records = page_records(&backend, at, at + 4 * 60_000);
    let downloads = direction_records(&records, Direction::Download);
    assert_eq!(downloads.len(), 2);
    let previous = downloads
        .iter()
        .find(|record| record.fact.key.started_at_ms == at)
        .unwrap();
    assert_eq!(previous.fact.device_id, DeviceId::UNIDENTIFIED);
}

/// A new agent boot starts a new lifetime identity; the old lifetime keeps its
/// original UNIDENTIFIED attribution.
#[test]
fn agent_restart_with_new_boot_keeps_old_lifetime_unidentified() {
    let (_dir, mut backend) = setup();
    let at = NOW;
    let mut previous = open_download(at, 5_000_000, 3_000);
    previous.client_mac.clear();
    assert_eq!(
        backend
            .append_batch(&batch_with(1, at, vec![previous]), &[], at)
            .unwrap(),
        PersistDisposition::Accepted
    );

    let new_start = at + 2 * 60_000;
    let mut restarted = batch_with(
        2,
        new_start,
        vec![flow_window(
            new_start,
            new_start + 10_000,
            Direction::Download,
            &MAC,
            0,
            1_000_000,
            600,
        )],
    );
    restarted.boot_id = "boot-2".to_owned();
    assert_eq!(
        backend
            .append_batch(&restarted, &[], new_start + 10_000)
            .unwrap(),
        PersistDisposition::Accepted
    );

    let records = page_records(&backend, at, at + 4 * 60_000);
    let downloads = direction_records(&records, Direction::Download);
    assert_eq!(downloads.len(), 2);
    let previous = downloads
        .iter()
        .find(|record| record.fact.key.started_at_ms == at)
        .unwrap();
    assert_eq!(previous.fact.device_id, DeviceId::UNIDENTIFIED);
}

/// An IP rewrite produces a different session key, so the previous
/// UNIDENTIFIED lifetime is not moved.
#[test]
fn ip_change_on_a_new_key_keeps_old_lifetime_unidentified() {
    let (_dir, mut backend) = setup();
    let at = NOW;
    let mut previous = open_download(at, 5_000_000, 3_000);
    previous.client_mac.clear();
    assert_eq!(
        backend
            .append_batch(&batch_with(1, at, vec![previous]), &[], at)
            .unwrap(),
        PersistDisposition::Accepted
    );

    let mut rewritten = flow_window(
        at,
        at + 10_000,
        Direction::Download,
        &MAC,
        0,
        1_000_000,
        600,
    );
    rewritten.client_ip = vec![192, 168, 2, 137];
    assert_eq!(
        backend
            .append_batch(&batch_with(2, at, vec![rewritten]), &[], at + 10_000)
            .unwrap(),
        PersistDisposition::Accepted
    );

    let records = page_records(&backend, at, at + 60_000);
    let downloads = direction_records(&records, Direction::Download);
    assert_eq!(downloads.len(), 2);
    let previous = downloads
        .iter()
        .find(|record| record.fact.key.client_ip == IpAddr::V4(Ipv4Addr::from(CLIENT)))
        .unwrap();
    assert_eq!(previous.fact.device_id, DeviceId::UNIDENTIFIED);
}

/// NAT-like tuple rewrite changes the client port, so the old lifetime is a
/// different exact key and stays UNIDENTIFIED.
#[test]
fn nat_like_tuple_rewrite_keeps_old_lifetime_unidentified() {
    let (_dir, mut backend) = setup();
    let at = NOW;
    let mut previous = open_download(at, 5_000_000, 3_000);
    previous.client_mac.clear();
    assert_eq!(
        backend
            .append_batch(&batch_with(1, at, vec![previous]), &[], at)
            .unwrap(),
        PersistDisposition::Accepted
    );

    let mut rewritten = flow_window(
        at,
        at + 10_000,
        Direction::Download,
        &MAC,
        0,
        1_000_000,
        600,
    );
    rewritten.client_port = 40_100;
    assert_eq!(
        backend
            .append_batch(&batch_with(2, at, vec![rewritten]), &[], at + 10_000)
            .unwrap(),
        PersistDisposition::Accepted
    );

    let records = page_records(&backend, at, at + 60_000);
    let downloads = direction_records(&records, Direction::Download);
    assert_eq!(downloads.len(), 2);
    let previous = downloads
        .iter()
        .find(|record| record.fact.key.client_port == 40_000)
        .unwrap();
    assert_eq!(previous.fact.device_id, DeviceId::UNIDENTIFIED);
}

/// Two overlapping opposite lifetimes make the peer ambiguous, so neither may
/// inherit the observed client.
#[test]
fn ambiguous_overlapping_opposite_lifetimes_are_not_reattributed() {
    let (_dir, mut backend) = setup();
    let at = NOW;
    let batch = batch_with(
        1,
        at,
        vec![
            flow_window(
                at + 1_000,
                at + 9_000,
                Direction::Download,
                &[],
                0,
                2_000_000,
                1_200,
            ),
            flow_window(
                at + 2_000,
                at + 10_000,
                Direction::Download,
                &[],
                0,
                3_000_000,
                1_800,
            ),
        ],
    );
    assert_eq!(
        backend.append_batch(&batch, &[], at).unwrap(),
        PersistDisposition::Accepted
    );
    assert_eq!(
        backend
            .append_batch(
                &batch_with(
                    2,
                    at + 10_000,
                    vec![flow_window(
                        at,
                        at + 10_000,
                        Direction::Upload,
                        &MAC,
                        1_000,
                        0,
                        10
                    )]
                ),
                &[],
                at + 10_000
            )
            .unwrap(),
        PersistDisposition::Accepted
    );

    let records = page_records(&backend, at, at + 60_000);
    let downloads = direction_records(&records, Direction::Download);
    assert_eq!(downloads.len(), 2);
    assert!(
        downloads
            .iter()
            .all(|record| record.fact.device_id == DeviceId::UNIDENTIFIED),
        "an ambiguous peer pair must leave every candidate unidentified"
    );
    assert_eq!(backend.projection().unwrap().sessions.len(), 3);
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

    // Lifetime C: the opposite direction with its own later start is still a
    // different connection and must not lend its MAC to lifetime A.
    let elsewhere = at + 20 * 60_000;
    assert_eq!(
        backend
            .append_batch(
                &batch_with(
                    3,
                    elsewhere,
                    vec![flow(elsewhere, Direction::Upload, &MAC, 1_000, 0, 10)]
                ),
                &[],
                elsewhere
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
    assert_eq!(
        unidentified.len(),
        1,
        "opposite-direction evidence from a different lifetime must not re-attribute lifetime A"
    );
    assert_eq!(unidentified[0].fact.key.started_at_ms, at);
    assert_eq!(unidentified[0].fact.download_bytes, 5_000_000);
    assert_eq!(projection.sessions.len(), 3);
}

/// Reliability evidence can arrive in the same batch after the unidentified
/// direction was already created, because flow order within a batch is not a
/// connection-ordering guarantee.
#[test]
#[ignore = "cross-direction re-attribution requires an explicit connection identity on the wire"]
fn same_batch_evidence_reattributes_the_unidentified_direction() {
    let (_dir, mut backend) = setup();
    let at = NOW;
    let batch = batch_with(
        1,
        at,
        vec![
            flow_window(at, at + 1_000, Direction::Upload, &MAC, 1_000, 0, 10),
            flow_window(
                at + 600,
                at + 1_500,
                Direction::Download,
                &[],
                0,
                5_000_000,
                3_000,
            ),
        ],
    );
    assert_eq!(
        backend.append_batch(&batch, &[], at).unwrap(),
        PersistDisposition::Accepted
    );

    let records = page_records(&backend, at, at + 60_000);
    let download = direction_records(&records, Direction::Download);
    let upload = direction_records(&records, Direction::Upload);
    assert_eq!(download.len(), 1);
    assert_eq!(upload.len(), 1);
    assert_eq!(
        download[0].fact.device_id, upload[0].fact.device_id,
        "an already-known peer device applies to the unidentified direction"
    );
    assert_ne!(download[0].fact.device_id, DeviceId::UNIDENTIFIED);
    assert_eq!(
        rollup_totals(&backend, Direction::Download, (at, at + 60_000)),
        (0, 5_000_000)
    );
}

#[test]
fn cold_same_key_reattribution_survives_archive_and_restart() {
    let (dir, mut backend) = setup();
    let at = NOW;
    let mut download = open_download(at, 5_000_000, 3_000);
    download.client_mac.clear();
    assert_eq!(
        backend
            .append_batch(&batch_with(1, at, vec![download]), &[], at)
            .unwrap(),
        PersistDisposition::Accepted
    );
    let device = backend.device_id("gateway", &MAC).unwrap();
    let unknown = page_records(&backend, at, at + 60_000);
    assert_eq!(
        direction_records(&unknown, Direction::Download)[0]
            .fact
            .device_id,
        DeviceId::UNIDENTIFIED
    );

    // Normal retention cadence: contributions cool while the session is still
    // resident, before the stale-open boundary archives and evicts it.
    backend.set_test_hot_session_evict_enabled(false);
    backend
        .maintain_retention(at + 2 * 60_000, POLICY, 0)
        .unwrap();
    assert!(!backend.projection().unwrap().sessions.is_empty());
    backend.set_test_hot_session_evict_enabled(true);
    backend.projection.as_mut().unwrap().max_sessions = 0;
    let archived_at = at + 31 * 60_000;
    backend.maintain_retention(archived_at, POLICY, 0).unwrap();
    assert!(
        backend.projection().unwrap().sessions.is_empty(),
        "the download-only session is archived before evidence arrives"
    );
    let archived = page_records(&backend, at, archived_at);
    let archived_download = direction_records(&archived, Direction::Download);
    assert_eq!(archived_download.len(), 1);
    assert_eq!(archived_download[0].fact.device_id, DeviceId::UNIDENTIFIED);
    assert_eq!(
        contribution_totals(&backend, archived_download[0]).1,
        5_000_000,
        "the cold contribution archive must own the archived bytes"
    );
    drop(backend);

    // Agent restart, then a later delta on the exact same session key carrying
    // the client MAC. Same gateway, direction, five-tuple and started_at.
    let mut backend = TrafficEngine::open(dir.path()).unwrap();
    backend.set_test_hot_session_evict_enabled(true);
    let evidence_at = at + 32 * 60_000;
    let evidence = flow_window(
        at,
        evidence_at,
        Direction::Download,
        &MAC,
        0,
        1_000_000,
        600,
    );
    assert_eq!(
        backend
            .append_batch(
                &batch_with(2, evidence_at, vec![evidence]),
                &[],
                evidence_at
            )
            .unwrap(),
        PersistDisposition::Accepted
    );
    backend
        .maintain_retention(at + 41 * 60_000, POLICY, 0)
        .unwrap();

    let records = page_records(&backend, at, at + 42 * 60_000);
    let download = direction_records(&records, Direction::Download);
    assert_eq!(download.len(), 1, "recall must not duplicate the cold row");
    assert_eq!(download[0].fact.device_id, device);
    assert_eq!(download[0].fact.download_bytes, 6_000_000);
    assert_eq!(
        rollup_totals(&backend, Direction::Download, (at, at + 42 * 60_000)),
        (0, 6_000_000),
        "rollup bytes must agree with the recalled session"
    );
    let (contrib_upload, contrib_download, devices) = contribution_totals(&backend, download[0]);
    assert_eq!(contrib_upload, 0);
    assert_eq!(contrib_download, 6_000_000);
    assert!(!devices.is_empty());
    assert!(devices.iter().all(|device_id| *device_id == device.0));
    drop(backend);

    // The re-attributed row and its contribution buckets are durable.
    let backend = TrafficEngine::open(dir.path()).unwrap();
    let records = page_records(&backend, at, at + 42 * 60_000);
    let download = direction_records(&records, Direction::Download);
    assert_eq!(download.len(), 1);
    assert_eq!(download[0].fact.device_id, device);
    assert_eq!(download[0].fact.download_bytes, 6_000_000);
    assert_eq!(contribution_totals(&backend, download[0]).1, 6_000_000);
    assert_eq!(
        rollup_totals(&backend, Direction::Download, (at, at + 42 * 60_000)),
        (0, 6_000_000)
    );
}

#[test]
fn conflicting_same_key_mac_does_not_overwrite_an_identified_device() {
    let (_dir, mut backend) = setup();
    let at = NOW;
    let first = flow_window(
        at,
        at + 1_000,
        Direction::Download,
        &MAC,
        0,
        5_000_000,
        3_000,
    );
    assert_eq!(
        backend
            .append_batch(&batch_with(1, at, vec![first]), &[], at + 1_000)
            .unwrap(),
        PersistDisposition::Accepted
    );
    let device_a = backend.device_id("gateway", &MAC).unwrap();

    let conflicting = flow_window(
        at,
        at + 2_000,
        Direction::Download,
        &MAC_B,
        0,
        1_000_000,
        600,
    );
    assert_eq!(
        backend
            .append_batch(
                &batch_with_mac(2, at + 2_000, vec![conflicting], &MAC_B),
                &[],
                at + 2_000
            )
            .unwrap(),
        PersistDisposition::Accepted
    );
    let device_b = backend.device_id("gateway", &MAC_B).unwrap();
    assert_ne!(device_a, device_b);

    let records = page_records(&backend, at, at + 60_000);
    let download = direction_records(&records, Direction::Download);
    assert_eq!(download.len(), 1);
    assert_eq!(
        download[0].fact.device_id, device_a,
        "an already-identified session keeps its device on conflicting evidence"
    );
    assert_eq!(download[0].fact.download_bytes, 6_000_000);
    assert_eq!(
        rollup_totals_for_device(&backend, device_a, Direction::Download, (at, at + 60_000)),
        (0, 6_000_000)
    );
    assert_eq!(
        rollup_totals_for_device(&backend, device_b, Direction::Download, (at, at + 60_000)),
        (0, 0),
        "conflicting evidence must not create rollup bytes for the other device"
    );
}

#[test]
fn cold_conflicting_same_key_mac_does_not_overwrite_an_identified_device() {
    let (dir, mut backend) = setup();
    let at = NOW;
    let first = open_download(at, 5_000_000, 3_000);
    assert_eq!(
        backend
            .append_batch(&batch_with(1, at, vec![first]), &[], at)
            .unwrap(),
        PersistDisposition::Accepted
    );
    let device_a = backend.device_id("gateway", &MAC).unwrap();

    // Cool contributions while the identified session is still hot, then
    // archive and evict it.
    backend.set_test_hot_session_evict_enabled(false);
    backend
        .maintain_retention(at + 2 * 60_000, POLICY, 0)
        .unwrap();
    backend.set_test_hot_session_evict_enabled(true);
    backend.projection.as_mut().unwrap().max_sessions = 0;
    backend
        .maintain_retention(at + 31 * 60_000, POLICY, 0)
        .unwrap();
    assert!(backend.projection().unwrap().sessions.is_empty());
    drop(backend);

    let mut backend = TrafficEngine::open(dir.path()).unwrap();
    backend.set_test_hot_session_evict_enabled(true);
    let evidence_at = at + 32 * 60_000;
    let conflicting = flow_window(
        at,
        evidence_at,
        Direction::Download,
        &MAC_B,
        0,
        1_000_000,
        600,
    );
    assert_eq!(
        backend
            .append_batch(
                &batch_with_mac(2, evidence_at, vec![conflicting], &MAC_B),
                &[],
                evidence_at
            )
            .unwrap(),
        PersistDisposition::Accepted
    );
    backend
        .maintain_retention(at + 41 * 60_000, POLICY, 0)
        .unwrap();

    let device_b = backend.device_id("gateway", &MAC_B).unwrap();
    let records = page_records(&backend, at, at + 42 * 60_000);
    let download = direction_records(&records, Direction::Download);
    assert_eq!(download.len(), 1);
    assert_eq!(download[0].fact.device_id, device_a);
    assert_eq!(download[0].fact.download_bytes, 6_000_000);
    assert_eq!(
        rollup_totals_for_device(
            &backend,
            device_a,
            Direction::Download,
            (at, at + 42 * 60_000)
        ),
        (0, 6_000_000)
    );
    assert_eq!(
        rollup_totals_for_device(
            &backend,
            device_b,
            Direction::Download,
            (at, at + 42 * 60_000)
        ),
        (0, 0)
    );
    let (_, contrib_download, devices) = contribution_totals(&backend, download[0]);
    assert_eq!(contrib_download, 6_000_000);
    assert!(devices.iter().all(|device_id| *device_id == device_a.0));
}

#[test]
fn incomplete_cold_contribution_coverage_keeps_the_session_unidentified() {
    let (dir, mut backend) = setup();
    let at = NOW;
    let mut first = open_download(at, 5_000_000, 3_000);
    first.client_mac.clear();
    assert_eq!(
        backend
            .append_batch(&batch_with(1, at, vec![first]), &[], at)
            .unwrap(),
        PersistDisposition::Accepted
    );

    // Archive and evict in one tick: the session detail is durable but its
    // contribution rows never cooled, so the device cannot move consistently.
    backend.set_test_hot_session_evict_enabled(true);
    backend.projection.as_mut().unwrap().max_sessions = 0;
    backend
        .maintain_retention(at + 31 * 60_000, POLICY, 0)
        .unwrap();
    assert!(backend.projection().unwrap().sessions.is_empty());
    drop(backend);

    let mut backend = TrafficEngine::open(dir.path()).unwrap();
    let evidence_at = at + 32 * 60_000;
    let evidence = flow_window(
        at,
        evidence_at,
        Direction::Download,
        &MAC,
        0,
        1_000_000,
        600,
    );
    assert_eq!(
        backend
            .append_batch(
                &batch_with(2, evidence_at, vec![evidence]),
                &[],
                evidence_at
            )
            .unwrap(),
        PersistDisposition::Accepted
    );

    let records = page_records(&backend, at, at + 42 * 60_000);
    let download = direction_records(&records, Direction::Download);
    assert_eq!(download.len(), 1);
    assert_eq!(
        download[0].fact.device_id,
        DeviceId::UNIDENTIFIED,
        "missing contribution rows must not move the session device"
    );
    assert_eq!(download[0].fact.download_bytes, 6_000_000);
    let device = backend.device_id("gateway", &MAC).unwrap();
    assert_eq!(
        rollup_totals_for_device(
            &backend,
            device,
            Direction::Download,
            (at, at + 42 * 60_000)
        ),
        (0, 0),
        "rollup bytes stay on the unidentified device when coverage is incomplete"
    );
}

#[test]
fn marked_partial_contributions_keep_the_session_unidentified() {
    let (_dir, mut backend) = setup();
    let at = NOW;
    let mut first = open_download(at, 5_000_000, 3_000);
    first.client_mac.clear();
    assert_eq!(
        backend
            .append_batch(&batch_with(1, at, vec![first]), &[], at)
            .unwrap(),
        PersistDisposition::Accepted
    );
    {
        let projection = backend.projection.as_mut().unwrap();
        let session = projection.sessions.values_mut().next().unwrap();
        session.dropped_contributions = 1;
    }

    let evidence = flow_window(at, at + 2_000, Direction::Download, &MAC, 0, 1_000_000, 600);
    assert_eq!(
        backend
            .append_batch(&batch_with(2, at + 2_000, vec![evidence]), &[], at + 2_000)
            .unwrap(),
        PersistDisposition::Accepted
    );

    let records = page_records(&backend, at, at + 60_000);
    let download = direction_records(&records, Direction::Download);
    assert_eq!(download.len(), 1);
    assert_eq!(
        download[0].fact.device_id,
        DeviceId::UNIDENTIFIED,
        "known partial contribution coverage must not move the device"
    );
    assert_eq!(download[0].fact.download_bytes, 6_000_000);
    let device = backend.device_id("gateway", &MAC).unwrap();
    assert_eq!(
        rollup_totals_for_device(&backend, device, Direction::Download, (at, at + 60_000)),
        (0, 0)
    );
}

#[test]
fn repeated_same_key_evidence_is_idempotent_across_restart() {
    let (dir, mut backend) = setup();
    let at = NOW;
    let mut download = open_download(at, 5_000_000, 3_000);
    download.client_mac.clear();
    assert_eq!(
        backend
            .append_batch(&batch_with(1, at, vec![download]), &[], at)
            .unwrap(),
        PersistDisposition::Accepted
    );
    let evidence_at = at + 1_000;
    let evidence_batch = batch_with(
        2,
        evidence_at,
        vec![flow_window(
            at,
            evidence_at,
            Direction::Download,
            &MAC,
            0,
            1_000_000,
            600,
        )],
    );
    assert_eq!(
        backend
            .append_batch(&evidence_batch, &[], evidence_at)
            .unwrap(),
        PersistDisposition::Accepted
    );
    assert_eq!(
        backend
            .append_batch(&evidence_batch, &[], evidence_at)
            .unwrap(),
        PersistDisposition::Duplicate,
        "a duplicate identity delta must not add bytes twice"
    );

    let device = backend.device_id("gateway", &MAC).unwrap();
    let records = page_records(&backend, at, at + 60_000);
    assert_eq!(direction_records(&records, Direction::Download).len(), 1);
    assert_eq!(
        direction_records(&records, Direction::Download)[0]
            .fact
            .device_id,
        device
    );
    let corrections = backend.projection().unwrap().traffic.next_correction_id;
    let download_bytes = direction_records(&records, Direction::Download)[0]
        .fact
        .download_bytes;
    assert_eq!(download_bytes, 6_000_000);

    // The same client witness arrives again with new traffic on the same key.
    // It must not move the earlier bytes a second time.
    let repeated_at = at + 2_000;
    assert_eq!(
        backend
            .append_batch(
                &batch_with(
                    3,
                    repeated_at,
                    vec![flow_window(
                        at,
                        repeated_at,
                        Direction::Download,
                        &MAC,
                        0,
                        500_000,
                        300
                    )]
                ),
                &[],
                repeated_at
            )
            .unwrap(),
        PersistDisposition::Accepted
    );
    assert_eq!(
        backend.projection().unwrap().traffic.next_correction_id,
        corrections,
        "a repeated witness must not emit another correction pair"
    );
    let records = page_records(&backend, at, at + 60_000);
    let download = direction_records(&records, Direction::Download);
    assert_eq!(download.len(), 1);
    assert_eq!(download[0].fact.device_id, device);
    assert_eq!(download[0].fact.download_bytes, 6_500_000);
    assert_eq!(
        rollup_totals(&backend, Direction::Download, (at, at + 60_000)),
        (0, 6_500_000)
    );
    assert_eq!(contribution_totals(&backend, download[0]).1, 6_500_000);
    drop(backend);

    let backend = TrafficEngine::open(dir.path()).unwrap();
    let records = page_records(&backend, at, at + 60_000);
    let download = direction_records(&records, Direction::Download);
    assert_eq!(
        download.len(),
        1,
        "replay must not duplicate the re-attributed row"
    );
    assert_eq!(download[0].fact.device_id, device);
    assert_eq!(download[0].fact.download_bytes, 6_500_000);
    assert_eq!(
        rollup_totals(&backend, Direction::Download, (at, at + 60_000)),
        (0, 6_500_000)
    );
}

/// Reproduces the production gap: an open (never-ended) traffic-bearing
/// download session is evicted by the stale-open rule without ever reaching the
/// cold session archive, while its contributions and rollups keep the bytes.
#[test]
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

fn open_download(at: u64, bytes: u64, packets: u64) -> FlowDelta {
    let mut delta = flow(at, Direction::Download, &MAC, 0, bytes, packets);
    delta.lifecycle = FlowLifecycle::Active as i32;
    delta
}

fn session_page_sum(backend: &TrafficEngine, from: u64, to: u64) -> u64 {
    let query = crate::query::QueryEngine::new(crate::query::QueryLimits::default()).unwrap();
    backend
        .session_page(
            &query.session_scan_budget(),
            Some((from, to)),
            None,
            false,
            10_000,
        )
        .unwrap()
        .iter()
        .map(|record| record.fact.upload_bytes + record.fact.download_bytes)
        .sum()
}

fn session_page_rows(backend: &TrafficEngine, from: u64, to: u64) -> Vec<u64> {
    let query = crate::query::QueryEngine::new(crate::query::QueryLimits::default()).unwrap();
    backend
        .session_page(
            &query.session_scan_budget(),
            Some((from, to)),
            None,
            false,
            10,
        )
        .unwrap()
        .iter()
        .map(|record| record.fact.download_bytes)
        .collect()
}

fn page_records(backend: &TrafficEngine, from: u64, to: u64) -> Vec<OwnedSessionRecord> {
    let query = crate::query::QueryEngine::new(crate::query::QueryLimits::default()).unwrap();
    backend
        .session_page(
            &query.session_scan_budget(),
            Some((from, to)),
            None,
            false,
            10_000,
        )
        .unwrap()
}

fn direction_records<'a>(
    records: &'a [OwnedSessionRecord],
    direction: Direction,
) -> Vec<&'a OwnedSessionRecord> {
    records
        .iter()
        .filter(|record| record.fact.key.direction == direction)
        .collect()
}

fn contribution_totals(
    backend: &TrafficEngine,
    record: &OwnedSessionRecord,
) -> (u64, u64, Vec<u64>) {
    if let Some(contributions) = &record.contributions
        && !contributions.is_empty()
    {
        let upload = contributions.iter().map(|fact| fact.upload_bytes).sum();
        let download = contributions.iter().map(|fact| fact.download_bytes).sum();
        let devices = contributions.iter().map(|fact| fact.device_id.0).collect();
        return (upload, download, devices);
    }
    let session_id = record_cursor(backend, record).1;
    let rows = backend
        .contrib_archive
        .pull_session_contributions(&session_id, None)
        .unwrap();
    let upload = rows.iter().map(|row| row.upload_bytes).sum();
    let download = rows.iter().map(|row| row.download_bytes).sum();
    let devices = rows.iter().map(|row| row.device_id).collect();
    (upload, download, devices)
}

#[test]
fn max_sessions_pressure_archives_open_sessions_before_eviction() {
    let (_dir, mut backend) = setup();
    backend.set_test_hot_session_evict_enabled(true);
    let at = NOW;
    assert_eq!(
        backend
            .append_batch(
                &batch_with(1, at, vec![open_download(at, 5_000_000, 3_000)]),
                &[],
                at
            )
            .unwrap(),
        PersistDisposition::Accepted
    );
    backend.projection.as_mut().unwrap().max_sessions = 0;
    let now = at + 31 * 60_000;
    backend.maintain_retention(now, POLICY, 0).unwrap();

    assert!(
        backend.projection().unwrap().sessions.is_empty(),
        "cold-ready open sessions are evicted under the session cap"
    );
    assert_eq!(session_page_rows(&backend, at, now).len(), 1);
    assert_eq!(
        rollup_totals(&backend, Direction::Download, (at, now)),
        (0, 5_000_000)
    );
}

#[test]
fn archive_unavailable_keeps_traffic_session_detail() {
    let (_dir, mut backend) = setup();
    backend.set_test_hot_session_evict_enabled(true);
    // No cold session archive: nothing can be made durable.
    backend.session_archive = None;
    let at = NOW;
    backend
        .append_batch(
            &batch_with(1, at, vec![open_download(at, 5_000_000, 3_000)]),
            &[],
            at,
        )
        .unwrap();
    backend.projection.as_mut().unwrap().max_sessions = 0;

    backend
        .maintain_retention(at + 31 * 60_000, POLICY, 0)
        .unwrap();

    assert_eq!(
        backend.projection().unwrap().sessions.len(),
        1,
        "a traffic session must not be dropped while its cold row is not durable"
    );
    assert_eq!(
        rollup_totals(&backend, Direction::Download, (at, at + 31 * 60_000)),
        (0, 5_000_000)
    );
}

#[test]
fn late_delta_after_archive_recalls_and_conserves_bytes() {
    let (_dir, mut backend) = setup();
    backend.set_test_hot_session_evict_enabled(true);
    let at = NOW;
    backend
        .append_batch(
            &batch_with(1, at, vec![open_download(at, 5_000_000, 3_000)]),
            &[],
            at,
        )
        .unwrap();
    backend.projection.as_mut().unwrap().max_sessions = 0;
    let archived_at = at + 31 * 60_000;
    backend.maintain_retention(archived_at, POLICY, 0).unwrap();
    assert!(backend.projection().unwrap().sessions.is_empty());
    assert_eq!(session_page_rows(&backend, at, archived_at).len(), 1);

    // Same five-tuple and same lifetime (identical started_at): the session is
    // recalled from cold and updated by revision.
    let mut late = open_download(at, 0, 600);
    late.download_bytes = 1_000_000;
    late.last_seen_unix_ms = at + 32 * 60_000;
    backend
        .append_batch(
            &batch_with(2, at + 32 * 60_000, vec![late]),
            &[],
            at + 32 * 60_000,
        )
        .unwrap();
    backend
        .maintain_retention(at + 41 * 60_000, POLICY, 0)
        .unwrap();

    assert_eq!(
        session_page_rows(&backend, at, at + 33 * 60_000).len(),
        1,
        "recall must not duplicate the session row"
    );
    assert_eq!(
        rollup_totals(&backend, Direction::Download, (at, at + 33 * 60_000)),
        (0, 6_000_000),
        "recalled bytes must not be counted twice"
    );
}

#[test]
fn restart_after_archive_keeps_one_row_and_the_same_bytes() {
    let (dir, mut backend) = setup();
    backend.set_test_hot_session_evict_enabled(true);
    let at = NOW;
    backend
        .append_batch(
            &batch_with(1, at, vec![open_download(at, 5_000_000, 3_000)]),
            &[],
            at,
        )
        .unwrap();
    backend.projection.as_mut().unwrap().max_sessions = 0;
    backend
        .maintain_retention(at + 31 * 60_000, POLICY, 0)
        .unwrap();
    assert!(backend.projection().unwrap().sessions.is_empty());
    drop(backend);

    let backend = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(
        session_page_rows(&backend, at, at + 31 * 60_000).len(),
        1,
        "the archived session survives a restart exactly once"
    );
    assert_eq!(
        rollup_totals(&backend, Direction::Download, (at, at + 31 * 60_000)),
        (0, 5_000_000)
    );
}

#[test]
fn retention_expiry_still_reclaims_without_archive() {
    let (_dir, mut backend) = setup();
    backend.session_archive = None;
    let at = NOW;
    let mut delta = flow(at, Direction::Download, &MAC, 0, 5_000_000, 3_000);
    delta.lifecycle = FlowLifecycle::Ended as i32;
    backend
        .append_batch(&batch_with(1, at, vec![delta]), &[], at)
        .unwrap();

    backend.maintain_retention(at + 2 * DAY, POLICY, 1).unwrap();
    assert!(
        backend.projection().unwrap().sessions.is_empty(),
        "expired sessions are reclaimed by retention"
    );
}

#[test]
fn degraded_ceiling_drops_oldest_detail_when_archive_is_unavailable() {
    let (_dir, mut backend) = setup();
    backend.session_archive = None;
    let at = NOW;
    for index in 0..2u64 {
        let ts = at + index * 1_000;
        let mut delta = open_download(ts, 1_000, 10);
        delta.client_port = 40_000 + u32::try_from(index).unwrap();
        backend
            .append_batch(&batch_with(index + 1, ts, vec![delta]), &[], ts)
            .unwrap();
    }
    let doomed: std::collections::HashSet<_> = backend
        .projection()
        .unwrap()
        .sessions
        .keys()
        .copied()
        .collect();
    let projection = backend.projection.as_mut().unwrap();
    // Only the first session is past the open-session archive boundary.
    let cutoffs = (
        i64::try_from(at + 2_000).unwrap(),
        i64::try_from(at + 2_000).unwrap(),
        0,
    );
    let outcome = projection.evict_sessions(
        &backend.ingest,
        doomed,
        &std::collections::HashSet::new(),
        None,
        None,
    );
    assert_eq!(outcome.retained_unarchived, 2);
    assert_eq!(outcome.detail_dropped, 0);
    let plan = projection
        .plan_degraded_drops(None, cutoffs, 1)
        .expect("one session over the ceiling");
    assert_eq!(plan.delta.rows, 1);
    projection.apply_degraded_drops(&backend.ingest, &plan);
    assert_eq!(backend.projection().unwrap().sessions.len(), 1);
}

#[test]
fn archived_session_storage_growth_is_bounded() {
    let (dir, mut backend) = setup();
    let at = NOW;
    let count = 200u32;
    bulk_open_sessions(&mut backend, at, count);
    let before = dir_bytes(dir.path());
    backend
        .maintain_retention(at + 31 * 60_000, POLICY, 0)
        .unwrap();
    let after = dir_bytes(dir.path());
    let rows = cold_row_count(&backend);
    let delta = after.saturating_sub(before);
    println!(
        "archived_rows={rows} archive_growth_bytes={delta} bytes_per_row={:.1}",
        delta as f64 / rows.max(1) as f64
    );
    assert_eq!(rows, u64::from(count));
    assert!(
        delta < u64::from(count) * 4_096,
        "cold archive growth per session row must stay bounded"
    );
}

#[test]
#[ignore = "operator benchmark: run with --ignored --nocapture"]
fn maintenance_tick_archives_many_stale_open_sessions() {
    let (dir, mut backend) = setup();
    let at = NOW;
    let count = 2_000u32;
    bulk_open_sessions(&mut backend, at, count);
    let before = dir_bytes(dir.path());
    let started = Instant::now();
    backend
        .maintain_retention(at + 31 * 60_000, POLICY, 0)
        .unwrap();
    let elapsed = started.elapsed();
    let after = dir_bytes(dir.path());
    println!(
        "open_sessions={count} tick_ms={:.1} hot={} cold_rows={} dir_delta={} bytes_per_row={:.1}",
        elapsed.as_secs_f64() * 1e3,
        backend.projection().unwrap().sessions.len(),
        cold_row_count(&backend),
        after.saturating_sub(before),
        after.saturating_sub(before) as f64 / cold_row_count(&backend).max(1) as f64
    );
    assert!(backend.projection().unwrap().sessions.is_empty());
}

#[test]
fn repeated_archive_recall_cycles_conserve_bytes_without_duplicates() {
    let (_dir, mut backend) = setup();
    backend.set_test_hot_session_evict_enabled(true);
    let at = NOW;
    backend
        .append_batch(
            &batch_with(1, at, vec![open_download(at, 1_000_000, 100)]),
            &[],
            at,
        )
        .unwrap();
    backend.projection.as_mut().unwrap().max_sessions = 0;

    let mut expected = 1_000_000u64;
    let step = 31 * 60_000;
    for round in 1..=3u64 {
        let archive_at = at + round * step;
        backend.maintain_retention(archive_at, POLICY, 0).unwrap();
        assert!(
            backend.projection().unwrap().sessions.is_empty(),
            "round {round}: the recalled session is archived and evicted again"
        );
        let mut late = open_download(at, 0, 100);
        late.download_bytes = 500_000;
        late.last_seen_unix_ms = archive_at + 1_000;
        backend
            .append_batch(
                &batch_with(round + 1, archive_at + 1_000, vec![late]),
                &[],
                archive_at + 1_000,
            )
            .unwrap();
        expected += 500_000;
        let page = session_page_rows(&backend, at, at + 5 * step);
        assert_eq!(page.len(), 1, "round {round}: no duplicate rows");
        assert_eq!(page[0], expected, "round {round}: bytes are conserved");
    }
    backend
        .maintain_retention(at + 4 * step, POLICY, 0)
        .unwrap();
    let page = session_page_rows(&backend, at, at + 5 * step);
    assert_eq!(page.len(), 1);
    assert_eq!(page[0], expected);
    assert_eq!(
        rollup_totals(&backend, Direction::Download, (at, at + 5 * step)),
        (0, expected)
    );
}

#[test]
fn active_sessions_above_max_sessions_are_not_dropped_when_the_archive_is_healthy() {
    let (_dir, mut backend) = setup();
    backend.set_test_hot_session_evict_enabled(true);
    let at = NOW;
    let count = 1_500u32;
    backend.projection.as_mut().unwrap().max_sessions = 100;
    for round in 0..3u64 {
        let ts = at + round * 60_000;
        let flows: Vec<FlowDelta> = (0..count)
            .map(|index| {
                let mut delta = open_download(at, 20_000, 20);
                delta.client_port = 20_000 + index;
                delta.remote_ip = vec![198, 51, 100, u8::try_from(index % 200).unwrap()];
                delta.last_seen_unix_ms = ts;
                delta
            })
            .collect();
        backend
            .append_batch(&batch_with(round + 1, ts, flows), &[], ts)
            .unwrap();
        backend.maintain_retention(ts, POLICY, 0).unwrap();
    }
    assert_eq!(
        backend.projection().unwrap().sessions.len(),
        count as usize,
        "active sessions stay resident; the count cap only trims cold-ready rows"
    );
    assert_eq!(
        rollup_totals(&backend, Direction::Download, (at, at + 10 * 60_000)),
        (0, u64::from(count) * 20_000 * 3),
        "no bytes are lost from the rollup"
    );
}

#[test]
fn degraded_ceiling_only_drops_sessions_past_the_archive_boundary() {
    let (_dir, mut backend) = setup();
    backend.session_archive = None;
    let at = NOW;
    // One archived-boundary session (stale) and one active session.
    let mut stale = open_download(at, 1_000, 10);
    stale.client_port = 40_000;
    stale.last_seen_unix_ms = at + 1_000;
    let mut active = open_download(at, 1_000, 10);
    active.client_port = 40_001;
    active.last_seen_unix_ms = at + 10 * 60_000;
    backend
        .append_batch(&batch_with(1, at, vec![stale, active]), &[], at)
        .unwrap();
    let doomed: std::collections::HashSet<_> = backend
        .projection()
        .unwrap()
        .sessions
        .keys()
        .copied()
        .collect();
    // cool_before/stale cutoff are both at+2s: only the stale session qualifies.
    let cutoffs = (
        i64::try_from(at + 2_000).unwrap(),
        i64::try_from(at + 2_000).unwrap(),
        0,
    );
    let projection = backend.projection.as_mut().unwrap();
    let outcome = projection.evict_sessions(
        &backend.ingest,
        doomed,
        &std::collections::HashSet::new(),
        None,
        None,
    );
    assert_eq!(outcome.retained_unarchived, 2);
    assert_eq!(outcome.detail_dropped, 0);
    let plan = projection
        .plan_degraded_drops(None, cutoffs, 1)
        .expect("one session over the ceiling");
    assert_eq!(plan.delta.rows, 1);
    projection.apply_degraded_drops(&backend.ingest, &plan);
    let remaining: Vec<u16> = backend
        .projection()
        .unwrap()
        .sessions
        .values()
        .map(|session| session.fact.key.client_port)
        .collect();
    assert_eq!(remaining, vec![40_001], "the active session must survive");
}

fn spawn_detail_drop(backend: &mut TrafficEngine, at: u64, count: u32) {
    backend.session_archive = None;
    let flows: Vec<FlowDelta> = (0..count)
        .map(|index| {
            let mut delta = open_download(at, 20_000, 20);
            delta.client_port = 20_000 + index;
            delta.remote_ip = vec![198, 51, 100, u8::try_from(index % 200).unwrap()];
            delta
        })
        .collect();
    backend
        .append_batch(&batch_with(1, at, flows), &[], at)
        .unwrap();
    backend.projection.as_mut().unwrap().max_sessions = 0;
    backend
        .maintain_retention(at + 31 * 60_000, POLICY, 0)
        .unwrap();
}

#[test]
fn detail_loss_marker_survives_restart_and_reports_partial_history() {
    let (dir, mut backend) = setup();
    let at = NOW;
    spawn_detail_drop(&mut backend, at, 1_500);
    let health = backend.session_storage_health();
    assert!(health.detail_loss.known);
    assert_eq!(health.detail_loss.rows, 476);
    assert!(health.detail_loss.bytes > 0);
    drop(backend);

    let backend = TrafficEngine::open(dir.path()).unwrap();
    let health = backend.session_storage_health();
    assert!(health.detail_loss.known, "the marker survives a restart");
    assert_eq!(health.detail_loss.rows, 476);
    assert!(health.detail_loss.last_ms.unwrap() >= health.detail_loss.first_ms.unwrap());
}

#[test]
fn detail_loss_marker_clears_after_the_range_leaves_retention() {
    let (_dir, mut backend) = setup();
    let at = NOW;
    spawn_detail_drop(&mut backend, at, 1_500);
    assert!(backend.session_storage_health().detail_loss.rows > 0);

    backend.maintain_retention(at + 2 * DAY, POLICY, 1).unwrap();
    let health = backend.session_storage_health();
    assert_eq!(
        health.detail_loss.rows, 0,
        "expired range clears the warning"
    );
    assert!(health.detail_loss.known);
    assert!(health.detail_loss.since_ms.unwrap() > 0);
}

#[test]
fn confirmed_import_reports_detail_complete_from_the_imported_start() {
    let (dir, mut backend) = setup();
    assert!(!backend.session_storage_health().detail_loss.known);
    let imported_from = NOW - 7 * DAY;
    backend
        .confirm_session_detail_from(i64::try_from(imported_from).unwrap(), NOW)
        .unwrap();
    let health = backend.session_storage_health();
    assert!(health.detail_loss.known);
    assert_eq!(health.detail_loss.rows, 0);
    assert_eq!(
        health.detail_loss.since_ms,
        Some(i64::try_from(imported_from).unwrap())
    );
    drop(backend);

    let backend = TrafficEngine::open(dir.path()).unwrap();
    assert_eq!(
        backend.session_storage_health().detail_loss.since_ms,
        Some(i64::try_from(imported_from).unwrap()),
        "the imported confirmation survives a restart"
    );
}

#[test]
fn detail_loss_is_unconfirmed_until_a_marker_exists() {
    let (_dir, mut backend) = setup();
    assert!(!backend.session_storage_health().detail_loss.known);
    backend.maintain_retention(NOW, POLICY, 0).unwrap();
    let health = backend.session_storage_health();
    assert!(health.detail_loss.known);
    assert_eq!(health.detail_loss.rows, 0);
    assert!(health.detail_loss.since_ms.is_some());
}

#[test]
fn sustained_archive_unavailable_keeps_detail_and_recovers_after_restart() {
    let (dir, mut backend) = setup();
    backend.set_test_hot_session_evict_enabled(true);
    let at = NOW;
    backend.session_archive = None;
    // Continuous ingest while the archive cannot persist.
    for round in 0..3u64 {
        let ts = at + round * 60_000;
        let flows: Vec<FlowDelta> = (0..200u32)
            .map(|index| {
                let mut delta = open_download(ts, 10_000, 10);
                delta.client_port = 20_000 + u32::try_from(round).unwrap() * 1_000 + index;
                delta.remote_ip = vec![198, 51, 100, u8::try_from(index % 200).unwrap()];
                delta.last_seen_unix_ms = ts + 1_000;
                delta
            })
            .collect();
        backend
            .append_batch(&batch_with(round + 1, ts, flows), &[], ts)
            .unwrap();
        backend.maintain_retention(ts, POLICY, 0).unwrap();
    }
    // Make every session stale and force eviction pressure; nothing can be archived.
    backend.projection.as_mut().unwrap().max_sessions = 0;
    backend
        .maintain_retention(at + 40 * 60_000, POLICY, 0)
        .unwrap();
    assert_eq!(
        backend.projection().unwrap().sessions.len(),
        600,
        "no session detail is dropped while the archive is unavailable"
    );
    let health = backend.session_storage_health();
    assert_eq!(health.retained_unarchived, 600);
    assert_eq!(health.detail_dropped, 0);
    assert_eq!(
        rollup_totals(&backend, Direction::Download, (at, at + 41 * 60_000)),
        (0, 6_000_000)
    );
    assert_eq!(session_page_sum(&backend, at, at + 41 * 60_000), 6_000_000);
    drop(backend);

    // Recovery: the archive is available again after a restart.
    let mut backend = TrafficEngine::open(dir.path()).unwrap();
    backend
        .maintain_retention(at + 41 * 60_000, POLICY, 0)
        .unwrap();
    assert_eq!(cold_row_count(&backend), 600);
    assert!(backend.projection().unwrap().sessions.is_empty());
    let health = backend.session_storage_health();
    assert_eq!(health.retained_unarchived, 0);
    assert_eq!(health.detail_loss.rows, 0);
    assert_eq!(
        session_page_sum(&backend, at, at + 42 * 60_000),
        6_000_000,
        "recovered detail matches the rollup byte for byte"
    );
}

#[test]
fn dirty_detail_loss_marker_is_never_read_as_complete() {
    let (dir, mut backend) = setup();
    let at = NOW;
    spawn_detail_drop(&mut backend, at, 1_500);
    let marker = dir.path().join("session-detail-loss.json");
    let mut value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&marker).unwrap()).unwrap();
    assert_eq!(value["state"], "clean");
    // Simulate a crash after the write-ahead marker was persisted but before
    // the checkpoint and the clean seal: the drop is only an intent.
    value["state"] = serde_json::Value::String("dirty".to_owned());
    std::fs::write(&marker, serde_json::to_vec(&value).unwrap()).unwrap();
    drop(backend);

    let backend = TrafficEngine::open(dir.path()).unwrap();
    let health = backend.session_storage_health();
    assert!(
        !health.detail_loss.known,
        "a dirty marker records intent, never complete coverage"
    );
    assert_eq!(
        health.detail_loss.rows, 476,
        "the planned loss delta stays visible as unconfirmed"
    );
}

#[test]
fn zero_marker_write_failure_keeps_detail_during_continuous_ingest() {
    let (dir, mut backend) = setup();
    let at = NOW;
    // A durable zero-loss marker already exists.
    backend.maintain_retention(at, POLICY, 0).unwrap();
    let health = backend.session_storage_health();
    assert!(health.detail_loss.known);
    assert_eq!(health.detail_loss.rows, 0);

    backend.session_archive = None;
    backend.set_test_hot_session_evict_enabled(true);
    // Force the durable write to fail at the same boundary as ENOSPC: the
    // temporary file cannot be created, while the previous clean marker stays
    // readable on disk.
    let blocker = dir.path().join("session-detail-loss.json.tmp");
    std::fs::create_dir(&blocker).unwrap();

    let initial: Vec<FlowDelta> = (0..1_500u32)
        .map(|index| {
            let mut delta = open_download(at, 1_000, 10);
            delta.client_port = 10_000 + index;
            delta.remote_ip = vec![198, 51, 100, u8::try_from(index % 200).unwrap()];
            delta
        })
        .collect();
    backend
        .append_batch(&batch_with(1, at, initial), &[], at)
        .unwrap();
    backend.projection.as_mut().unwrap().max_sessions = 0;

    for round in 0..4u32 {
        let ts = at + u64::from(round) * 60_000;
        let flows: Vec<FlowDelta> = (0..50u32)
            .map(|index| {
                let mut delta = open_download(ts, 1_000, 10);
                delta.client_port = 40_000 + round * 100 + index;
                delta.remote_ip = vec![203, 0, 113, u8::try_from(index % 200).unwrap()];
                delta
            })
            .collect();
        backend
            .append_batch(&batch_with(u64::from(round) + 2, ts, flows), &[], ts)
            .unwrap();
        backend
            .maintain_retention(ts + 31 * 60_000, POLICY, 0)
            .unwrap();
        let health = backend.session_storage_health();
        assert_eq!(health.detail_dropped, 0, "no unrecorded drop is allowed");
        assert!(!health.detail_loss.known);
        assert_eq!(
            health.retained_unarchived as usize,
            backend.projection().unwrap().sessions.len(),
            "every unarchived session is reported as backlog"
        );
    }
    let sessions_before = backend.projection().unwrap().sessions.len();
    assert_eq!(sessions_before, 1_700);
    assert!(
        backend.last_projection_checkpoint_ms.is_some(),
        "checkpoints keep publishing while the marker write fails"
    );

    std::fs::remove_dir(&blocker).unwrap();
    let final_at = at + 40 * 60_000;
    backend.maintain_retention(final_at, POLICY, 0).unwrap();
    let health = backend.session_storage_health();
    assert_eq!(backend.projection().unwrap().sessions.len(), 1_024);
    assert_eq!(health.detail_dropped, 676, "the over-ceiling rows dropped");
    assert!(
        health.detail_loss.known,
        "a clean marker is sealed after the checkpoint"
    );
    assert_eq!(health.detail_loss.rows, 676);
    assert_eq!(
        rollup_totals(&backend, Direction::Download, (at, final_at)),
        (0, 1_700_000),
        "rollup bytes are untouched by the detail drop"
    );
    drop(backend);

    let mut backend = TrafficEngine::open(dir.path()).unwrap();
    let health = backend.session_storage_health();
    assert!(health.detail_loss.known, "the marker survives a restart");
    assert_eq!(health.detail_loss.rows, 676);
    assert_eq!(
        backend.projection().unwrap().sessions.len(),
        1_024,
        "the checkpoint persisted the degradation drop"
    );
    backend
        .maintain_retention(final_at + 60_000, POLICY, 0)
        .unwrap();
    assert_eq!(
        backend.session_storage_health().detail_dropped,
        0,
        "a retry after restart does not double count the loss"
    );
}

#[cfg(unix)]
#[test]
fn archive_failure_still_updates_health_and_runs_the_degraded_ceiling() {
    use std::os::unix::fs::PermissionsExt;

    let (dir, mut backend) = setup();
    let at = NOW;
    let flows: Vec<FlowDelta> = (0..1_500u32)
        .map(|index| {
            let mut delta = open_download(at, 1_000, 10);
            delta.client_port = 10_000 + index;
            delta.remote_ip = vec![198, 51, 100, u8::try_from(index % 200).unwrap()];
            delta
        })
        .collect();
    backend
        .append_batch(&batch_with(1, at, flows), &[], at)
        .unwrap();
    backend.set_test_hot_session_evict_enabled(true);
    backend.projection.as_mut().unwrap().max_sessions = 0;

    // Keep the directory readable but not writable so the session-archive COW
    // publication fails at the filesystem boundary, like a full or read-only
    // volume, while the maintenance tick can still inspect paths and backlogs.
    let archive_dir = dir.path().join("sessions-archive");
    assert!(archive_dir.is_dir());
    let original = std::fs::metadata(&archive_dir).unwrap().permissions();
    std::fs::set_permissions(&archive_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    let result = backend.maintain_retention(at + 31 * 60_000, POLICY, 0);
    std::fs::set_permissions(&archive_dir, original).unwrap();

    let health = backend.session_storage_health();
    if health.maintenance_failures == 0 {
        // Privileged test users can write through the mode bits; the
        // permission-based injection cannot be exercised there.
        eprintln!("skipping archive failure injection: running with write privileges");
        return;
    }
    assert!(result.is_err(), "the archive failure is still reported");
    assert_eq!(
        health.retained_unarchived, 1_024,
        "the backlog is updated even when the archive step fails"
    );
    assert_eq!(
        health.detail_dropped, 476,
        "the degraded ceiling acts after the archive failure"
    );
    assert_eq!(backend.projection().unwrap().sessions.len(), 1_024);
    assert!(
        health.detail_loss.known,
        "the checkpoint published before the failure was reported, so the loss is durable"
    );
    assert_eq!(health.detail_loss.rows, 476);
}

#[test]
fn unconfirmed_detail_coverage_when_the_marker_cannot_be_written() {
    let (dir, mut backend) = setup();
    let at = NOW;
    spawn_detail_drop(&mut backend, at, 1_500);
    let marker = dir.path().join("session-detail-loss.json");
    assert!(marker.is_file());
    // A rename onto a non-empty directory fails at the same durable-write
    // boundary as a real ENOSPC write, after the temporary file was staged.
    std::fs::remove_file(&marker).unwrap();
    std::fs::create_dir(&marker).unwrap();

    // Force another detail drop so the marker is rewritten. The write-ahead
    // marker cannot be persisted, so the detail must stay hot instead of
    // being dropped behind an unrecorded loss.
    let more_at = at + 60 * 60_000;
    let flows: Vec<FlowDelta> = (0..800u32)
        .map(|index| {
            let mut delta = open_download(more_at, 1_000, 10);
            delta.client_port = 30_000 + index;
            delta.remote_ip = vec![198, 51, 100, u8::try_from(index % 200).unwrap()];
            delta
        })
        .collect();
    backend
        .append_batch(&batch_with(2, more_at, flows), &[], more_at)
        .unwrap();
    backend
        .maintain_retention(more_at + 31 * 60_000, POLICY, 0)
        .unwrap();

    let health = backend.session_storage_health();
    assert_eq!(
        backend.projection().unwrap().sessions.len(),
        1_824,
        "no detail is dropped without a durable loss intent"
    );
    assert_eq!(health.detail_dropped, 476, "only the earlier drop counts");
    assert_eq!(health.retained_unarchived, 1_824, "the backlog is reported");
    assert_eq!(health.detail_loss.rows, 476);
    assert!(
        !health.detail_loss.known,
        "an unwritable marker must not claim complete coverage"
    );
    assert!(
        health
            .last_error
            .as_deref()
            .unwrap_or_default()
            .contains("marker")
    );

    // Bounded retry: the next tick (before the backoff expires) keeps detail
    // resident without hammering the failed write.
    backend
        .maintain_retention(more_at + 31 * 60_000 + 500, POLICY, 0)
        .unwrap();
    assert_eq!(backend.projection().unwrap().sessions.len(), 1_824);
    assert_eq!(backend.session_storage_health().detail_dropped, 476);
    drop(backend);

    let backend = TrafficEngine::open(dir.path()).unwrap();
    assert!(
        !backend.session_storage_health().detail_loss.known,
        "restart without a readable marker stays unconfirmed"
    );
    drop(backend);

    // Clearing the fault lets the bounded retry record the intent, drop the
    // detail behind a checkpoint and seal the clean summary.
    std::fs::remove_dir(&marker).unwrap();
    let mut backend = TrafficEngine::open(dir.path()).unwrap();
    backend.session_archive = None;
    backend.set_test_hot_session_evict_enabled(true);
    backend.projection.as_mut().unwrap().max_sessions = 0;
    backend
        .maintain_retention(more_at + 32 * 60_000, POLICY, 0)
        .unwrap();
    let health = backend.session_storage_health();
    assert_eq!(backend.projection().unwrap().sessions.len(), 1_024);
    assert_eq!(health.detail_dropped, 800);
    assert!(health.detail_loss.known, "the sealed marker is complete");
    assert_eq!(health.detail_loss.rows, 800);
    drop(backend);

    let backend = TrafficEngine::open(dir.path()).unwrap();
    let health = backend.session_storage_health();
    assert!(health.detail_loss.known);
    assert_eq!(health.detail_loss.rows, 800);
    assert_eq!(backend.projection().unwrap().sessions.len(), 1_024);
}
