use netqmon_protocol::v1::{AgentHealth, DeviceObservation, FlowDelta};

use super::*;

#[test]
fn published_snapshots_remain_immutable_when_a_flow_changes() {
    let mut engine = RealtimeEngine::default();
    engine.update(
        &batch(1, FlowLifecycle::Active),
        &[attribution()],
        2_000,
        2_000,
    );
    engine.publish_pending(tokio::time::Instant::now());
    let original = engine.snapshot();
    let mut receiver = engine.subscribe();
    engine.update(
        &batch(2, FlowLifecycle::Active),
        &[attribution()],
        3_000,
        3_000,
    );
    engine.publish_pending(tokio::time::Instant::now());
    assert_eq!(original.active_flows[0].upload_bytes, 100);
    assert_eq!(engine.snapshot().active_flows[0].upload_bytes, 200);
    assert_eq!(engine.flow_order.len(), engine.active_flows.len());
    let mut snapshots = 0;
    while let Ok(event) = receiver.try_recv() {
        if let RealtimeEvent::Snapshot(snapshot) = event {
            assert_eq!(snapshot.active_flows[0].upload_bytes, 200);
            let wire = serde_json::to_value(snapshot).unwrap();
            assert!(wire["active_flows"].is_array());
            snapshots += 1;
        }
    }
    assert_eq!(snapshots, 1);
    engine.update(&batch(3, FlowLifecycle::Ended), &[], 4_000, 4_000);
    assert!(engine.flow_order.is_empty());
}

#[test]
#[ignore = "manual realtime snapshot benchmark"]
fn large_realtime_snapshot_benchmark() {
    let mut engine = RealtimeEngine::default();
    let mut initial = batch(1, FlowLifecycle::Active);
    let prototype = initial.flows[0].clone();
    initial.flows = (0..10_000)
        .map(|index| {
            let mut flow = prototype.clone();
            flow.remote_port = 1_000 + index;
            flow
        })
        .collect();
    engine.update(&initial, &[], 2_000, 2_000);
    engine.publish_pending(tokio::time::Instant::now());
    let start = std::time::Instant::now();
    for sequence in 2..102 {
        let mut input = batch(sequence, FlowLifecycle::Active);
        input.flows[0].remote_port = 1_000;
        engine.update(&input, &[], input.sent_at, input.sent_at);
    }
    let updates = start.elapsed();
    let start = std::time::Instant::now();
    for _ in 0..100 {
        std::hint::black_box(engine.snapshot());
    }
    eprintln!(
        "realtime_10000_flows update_100={updates:?} snapshot_read_100={:?}",
        start.elapsed()
    );
    assert_eq!(engine.snapshot().active_flows.len(), 10_000);
}

#[test]
fn status_snapshots_stay_small_with_10000_active_flows() {
    let mut engine = RealtimeEngine::default();
    let mut input = batch(1, FlowLifecycle::Active);
    let prototype = input.flows[0].clone();
    input.flows = (0..10_000)
        .map(|index| {
            let mut flow = prototype.clone();
            flow.remote_port = 1_000 + index;
            flow
        })
        .collect();
    engine.update(&input, &[], 2_000, 2_000);
    engine.publish_pending(tokio::time::Instant::now());
    let event = RealtimeEvent::Snapshot(engine.snapshot());
    let full = event.json().unwrap();
    let status = event.status_json().unwrap().unwrap();
    eprintln!(
        "realtime payload: full={} bytes, status={} bytes",
        full.len(),
        status.len()
    );
    assert!(status.len() < 256);
    assert!(full.len() > status.len() * 1_000);
    let value: serde_json::Value = serde_json::from_str(&status).unwrap();
    assert!(value.get("active_flows").is_none());
    assert!(value.get("history").is_none());
    assert_eq!(value["gateway_health"]["observed_at"], 2_000);
    let warning = RealtimeEvent::Warning(WarningEvent {
        code: "test".to_owned(),
        message: "not a status event".to_owned(),
        observed_at: 2_000,
    });
    assert!(warning.status_json().is_none());
}

#[test]
fn overview_summary_omits_flows_and_sends_history_only_on_connect() {
    let mut engine = RealtimeEngine::default();
    let mut input = batch(1, FlowLifecycle::Active);
    let prototype = input.flows[0].clone();
    input.flows = (0..10_000)
        .map(|index| {
            let mut flow = prototype.clone();
            flow.remote_port = 1_000 + index;
            flow
        })
        .collect();
    engine.update(&input, &[], 2_000, 2_000);
    input.sequence = 2;
    engine.update(&input, &[], 3_000, 3_000);
    engine.publish_pending(tokio::time::Instant::now());
    let snapshot = engine.snapshot();
    let initial = snapshot.summary(true);
    let update = snapshot.summary(false);
    assert!(initial.get("active_flows").is_none());
    assert!(initial.get("clients").is_none());
    assert!(initial.get("applications").is_none());
    assert_eq!(initial["active_client_count"], snapshot.clients.len());
    assert_eq!(
        initial["active_internet_flow_count"],
        snapshot
            .active_flows
            .iter()
            .filter(|flow| flow.scope == "internet")
            .count()
    );
    assert_eq!(initial["history"].as_array().unwrap().len(), 2);
    assert_eq!(update["history"].as_array().unwrap().len(), 1);
    assert_eq!(update["history"][0]["timestamp"], 3_000);
    assert_eq!(update["history_complete"], false);
    let bytes = serde_json::to_vec(&update).unwrap().len();
    eprintln!("overview summary with 10000 flows: {bytes} bytes");
    assert!(bytes < 4096);
}

#[test]
fn client_summary_counts_each_address_and_scope_without_flow_details() {
    let mut engine = RealtimeEngine::default();
    let mut input = batch(1, FlowLifecycle::Active);
    input.flows[0].scope = WireFlowScope::Internet as i32;
    let mut second = input.flows[0].clone();
    second.remote_port += 1;
    second.scope = WireFlowScope::Internal as i32;
    input.flows.push(second);
    engine.update(&input, &[], 2_000, 2_000);
    engine.publish_pending(tokio::time::Instant::now());
    let snapshot = engine.snapshot();
    let summary = snapshot.client_summary(false);
    let ip = snapshot.active_flows[0].client_ip.as_str();
    assert_eq!(summary["active_flow_counts"][ip]["internet"], 1);
    assert_eq!(summary["active_flow_counts"][ip]["internal"], 1);
    assert_eq!(summary["active_flow_counts"][ip]["all"], 2);
    assert_eq!(
        summary["clients"],
        serde_json::to_value(&snapshot.clients).unwrap()
    );
    assert_eq!(
        summary["client_scopes"],
        serde_json::to_value(&snapshot.client_scopes).unwrap()
    );
    assert!(summary.get("active_flows").is_none());
}

fn batch(sequence: u64, lifecycle: FlowLifecycle) -> TelemetryBatch {
    TelemetryBatch {
        gateway_id: "gateway-1".to_owned(),
        sequence,
        sent_at: 1_000 + sequence * 1_000,
        flows: vec![FlowDelta {
            protocol: 6,
            client_ip: vec![192, 0, 2, 10],
            client_port: 50_000,
            remote_ip: vec![198, 51, 100, 2],
            remote_port: 443,
            upload_bytes: 100,
            download_bytes: 200,
            packets: 3,
            client_mac: vec![2, 0, 0, 0, 0, 1],
            last_seen_unix_ms: 1_000 + sequence * 1_000,
            lifecycle: lifecycle as i32,
            scope: WireFlowScope::Internet as i32,
            path_type: WirePathType::Forwarded as i32,
            nat: NatType::Snat as i32,
            source_segment: "192.0.2.0/24".to_owned(),
            destination_segment: "internet".to_owned(),
            ..FlowDelta::default()
        }],
        device_observations: vec![DeviceObservation {
            mac: vec![2, 0, 0, 0, 0, 1],
            ip: vec![192, 0, 2, 10],
            hostname: "laptop".to_owned(),
            last_seen_unix_ms: 1_000 + sequence * 1_000,
            dhcp: None,
        }],
        health: Some(AgentHealth {
            observed_at_unix_ms: 1_000 + sequence * 1_000,
            uptime_seconds: sequence,
            kernel_version: "6.6.73".to_owned(),
            openwrt_version: "24.10.0".to_owned(),
            ..AgentHealth::default()
        }),
        ..TelemetryBatch::default()
    }
}

fn attribution() -> FlowAttribution {
    FlowAttribution {
        domain: Some("api.openai.com".to_owned()),
        application_id: "openai".to_owned(),
        category_id: "ai".to_owned(),
        confidence: 0.98,
        reason: "domain:api.openai.com".to_owned(),
        ..FlowAttribution::default()
    }
}

#[test]
fn tracks_one_second_rates_and_active_flow_lifecycle() {
    let mut engine = RealtimeEngine::default();
    engine.update(
        &batch(1, FlowLifecycle::Active),
        &[attribution()],
        2_000,
        2_000,
    );
    engine.publish_pending(tokio::time::Instant::now());
    let first = engine.snapshot();
    assert_eq!(first.total.upload_bytes_per_second, 100);
    assert_eq!(first.total.download_bytes_per_second, 200);
    assert_eq!(first.generated_at, 2_000);
    assert_eq!(first.agent_batch_time, 2_000);
    assert_eq!(first.internet.download_bytes_per_second, 200);
    assert_eq!(first.internal.download_bytes_per_second, 0);
    assert_eq!(
        first.clients["02:00:00:00:00:01"].upload_bytes_per_second,
        100
    );
    assert_eq!(first.applications["openai"].download_bytes_per_second, 200);
    assert_eq!(
        first.client_scopes["02:00:00:00:00:01"]
            .internet
            .download_bytes_per_second,
        200
    );
    assert_eq!(first.active_flows.len(), 1);
    assert_eq!(first.active_flows[0].scope, "internet");
    assert_eq!(first.active_flows[0].nat, "snat");
    let health = first.gateway_health.as_ref().unwrap();
    assert_eq!(health.kernel_version, "6.6.73");
    assert_eq!(health.openwrt_version, "24.10.0");

    engine.update(
        &batch(2, FlowLifecycle::Active),
        &[attribution()],
        3_000,
        3_000,
    );
    engine.publish_pending(tokio::time::Instant::now());
    assert_eq!(engine.snapshot().active_flows[0].upload_bytes, 200);

    engine.update(
        &batch(3, FlowLifecycle::Ended),
        &[attribution()],
        4_000,
        4_000,
    );
    engine.publish_pending(tokio::time::Instant::now());
    let ended = engine.snapshot();
    assert!(ended.active_flows.is_empty());
    assert_eq!(ended.history.len(), 3);
}

#[test]
fn partitions_total_throughput_by_scope() {
    let mut scoped = batch(1, FlowLifecycle::Active);
    let mut internal = scoped.flows[0].clone();
    internal.scope = WireFlowScope::Internal as i32;
    internal.path_type = WirePathType::Internal as i32;
    internal.upload_bytes = 40;
    internal.download_bytes = 60;
    internal.remote_ip = vec![192, 0, 2, 20];
    scoped.flows.push(internal);
    engine_update_assertions(scoped);
}

fn engine_update_assertions(batch: TelemetryBatch) {
    let mut engine = RealtimeEngine::default();
    engine.update(&batch, &[attribution(), attribution()], 2_000, 2_000);
    engine.publish_pending(tokio::time::Instant::now());
    let snapshot = engine.snapshot();
    assert_eq!(snapshot.total.upload_bytes_per_second, 140);
    assert_eq!(snapshot.internet.upload_bytes_per_second, 100);
    assert_eq!(snapshot.internal.upload_bytes_per_second, 40);
    assert_eq!(snapshot.tunnel.upload_bytes_per_second, 0);
    assert_eq!(snapshot.unknown.upload_bytes_per_second, 0);
    assert_eq!(snapshot.history[0].upload_bytes_per_second, 100);
}

#[tokio::test]
async fn publishes_all_realtime_event_types() {
    let mut engine = RealtimeEngine::default();
    let mut receiver = engine.subscribe();
    engine.update(
        &batch(1, FlowLifecycle::Active),
        &[FlowAttribution::default()],
        2_000,
        2_000,
    );
    engine.publish_pending(tokio::time::Instant::now());
    let mut names = Vec::new();
    while let Ok(event) = receiver.try_recv() {
        names.push(event.name());
    }
    assert_eq!(
        names,
        vec!["gateway_status", "device_seen", "warning", "snapshot"]
    );
}

#[test]
fn history_is_bounded_to_fifteen_minutes() {
    let mut engine = RealtimeEngine::default();
    for sequence in 1..=905 {
        engine.update(
            &batch(sequence, FlowLifecycle::Active),
            &[attribution()],
            sequence * 1_000,
            sequence * 1_000,
        );
    }
    engine.publish_pending(tokio::time::Instant::now());
    assert_eq!(engine.snapshot().history.len(), MAX_HISTORY_POINTS);
}

#[test]
fn snapshot_time_and_active_clients_follow_received_telemetry() {
    let mut realtime = RealtimeEngine::default();
    let batch = TelemetryBatch {
        flows: vec![FlowDelta {
            client_ip: vec![192, 0, 2, 10],
            remote_ip: vec![1, 1, 1, 1],
            client_mac: vec![2, 0, 0, 0, 0, 1],
            upload_bytes: 1_000,
            last_seen_unix_ms: 1_000,
            lifecycle: FlowLifecycle::Active as i32,
            ..FlowDelta::default()
        }],
        ..TelemetryBatch::default()
    };
    realtime.update(&batch, &[FlowAttribution::default()], 1_000, 50_000);

    realtime.publish_pending(tokio::time::Instant::now());
    assert_eq!(realtime.snapshot.generated_at, 50_000);
    assert_eq!(realtime.snapshot.agent_batch_time, 1_000);
    assert_eq!(realtime.snapshot.clients.len(), 1);

    realtime.update(&TelemetryBatch::default(), &[], 2_000, 55_000);
    realtime.publish_pending(tokio::time::Instant::now());
    assert_eq!(realtime.snapshot.generated_at, 55_000);
    assert_eq!(realtime.snapshot.clients.len(), 1);
    assert_eq!(
        realtime.snapshot.clients.values().next(),
        Some(&Throughput::default())
    );

    realtime.update(&TelemetryBatch::default(), &[], 3_000, 81_000);
    realtime.publish_pending(tokio::time::Instant::now());
    assert!(realtime.snapshot.clients.is_empty());
}

#[test]
fn throttles_snapshots_without_losing_ingested_deltas_or_events() {
    let mut engine = RealtimeEngine::default();
    let mut receiver = engine.subscribe();
    let start = tokio::time::Instant::now();
    for sequence in 1..=5 {
        let offset = (sequence - 1) * 100;
        engine.update(
            &batch(sequence, FlowLifecycle::Active),
            &[FlowAttribution::default()],
            2_000 + offset,
            2_000 + offset,
        );
        engine.publish_if_due(start + std::time::Duration::from_millis(offset));
        for expected in ["gateway_status", "device_seen", "warning"] {
            assert_eq!(receiver.try_recv().unwrap().name(), expected);
        }
        if sequence == 1 {
            assert_eq!(receiver.try_recv().unwrap().name(), "snapshot");
        }
        assert!(matches!(
            receiver.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));
    }
    assert_eq!(engine.snapshot_rebuilds, 1);
    let deadline = start + std::time::Duration::from_millis(DEFAULT_INTERVAL_MS);
    engine.publish_if_due(deadline);
    let RealtimeEvent::Snapshot(snapshot) = receiver.try_recv().unwrap() else {
        panic!("expected the accumulated snapshot");
    };
    assert_eq!(engine.snapshot_rebuilds, 2);
    assert_eq!(snapshot.active_flows[0].upload_bytes, 500);
    assert_eq!(snapshot.history.len(), 5);
    assert_eq!(snapshot.generated_at, 2_400);
    let event = RealtimeEvent::Snapshot(snapshot);
    for clients in [false, true] {
        let summary: serde_json::Value =
            serde_json::from_str(&event.summary_json(false, clients).unwrap()).unwrap();
        assert_eq!(summary["history"].as_array().unwrap().len(), 4);
    }
    engine.publish_if_due(deadline + std::time::Duration::from_secs(1));
    assert_eq!(engine.snapshot_rebuilds, 2);
}

#[test]
fn coalesced_snapshot_omits_flows_that_end_before_publication() {
    let mut engine = RealtimeEngine::default();
    engine.update(&batch(1, FlowLifecycle::Active), &[], 2_000, 2_000);
    engine.update(&batch(2, FlowLifecycle::Ended), &[], 2_100, 2_100);
    engine.publish_pending(tokio::time::Instant::now());
    assert!(engine.snapshot().active_flows.is_empty());
    assert_eq!(engine.snapshot().history.len(), 2);
}

#[test]
fn coalesced_snapshot_uses_latest_batch_rates() {
    let mut engine = RealtimeEngine::default();
    engine.update(&batch(1, FlowLifecycle::Active), &[], 2_000, 2_000);
    let mut latest = batch(2, FlowLifecycle::Active);
    latest.flows[0].upload_bytes = 250;
    engine.update(&latest, &[], 2_500, 2_500);
    engine.publish_pending(tokio::time::Instant::now());
    let snapshot = engine.snapshot();
    assert_eq!(snapshot.total.upload_bytes_per_second, 500);
    assert_eq!(snapshot.active_flows[0].upload_bytes, 350);
}

#[test]
fn latest_health_survives_an_unpublished_batch_without_health() {
    let mut engine = RealtimeEngine::default();
    engine.update(&batch(1, FlowLifecycle::Active), &[], 2_000, 2_000);
    engine.update(&batch(2, FlowLifecycle::Active), &[], 2_100, 2_100);
    engine.update(&TelemetryBatch::default(), &[], 2_200, 2_200);
    engine.publish_pending(tokio::time::Instant::now());
    let snapshot = engine.snapshot();
    assert_eq!(snapshot.generated_at, 2_200);
    assert_eq!(snapshot.gateway_health.as_ref().unwrap().uptime_seconds, 2);
}

#[test]
fn refreshed_client_survives_its_previous_expiration() {
    let mut engine = RealtimeEngine::default();
    engine.update(&batch(1, FlowLifecycle::Active), &[], 2_000, 2_000);
    let refreshed_at = 2_000 + ACTIVE_CLIENT_WINDOW_MS;
    engine.update(
        &batch(2, FlowLifecycle::Active),
        &[],
        refreshed_at,
        refreshed_at,
    );
    engine.update(
        &TelemetryBatch::default(),
        &[],
        refreshed_at + 1,
        refreshed_at + 1,
    );
    engine.publish_pending(tokio::time::Instant::now());
    assert_eq!(engine.client_order.len(), 1);
    assert_eq!(engine.snapshot().clients.len(), 1);
}

#[test]
fn client_expiration_is_preserved_when_receive_clock_goes_backwards() {
    let mut engine = RealtimeEngine::default();
    engine.update(&batch(1, FlowLifecycle::Active), &[], 2_000, 2_000);
    engine.update(
        &TelemetryBatch::default(),
        &[],
        3_000,
        2_001 + ACTIVE_CLIENT_WINDOW_MS,
    );
    engine.update(&TelemetryBatch::default(), &[], 4_000, 2_001);
    engine.publish_pending(tokio::time::Instant::now());
    assert!(engine.snapshot().clients.is_empty());
}

#[test]
fn summary_publication_caps_unpublished_history_to_the_retained_window() {
    let mut engine = RealtimeEngine::default();
    for received_at in 1..=(MAX_HISTORY_POINTS as u64 + 1) {
        engine.update(&TelemetryBatch::default(), &[], received_at, received_at);
    }
    engine.publish_pending(tokio::time::Instant::now());
    let event = RealtimeEvent::Snapshot(engine.snapshot());
    let summary: serde_json::Value =
        serde_json::from_str(&event.summary_json(false, false).unwrap()).unwrap();
    let history = summary["history"].as_array().unwrap();
    assert_eq!(history.len(), MAX_HISTORY_POINTS);
    assert_eq!(history[0]["timestamp"], 2);
}

#[test]
fn overview_and_rates_include_all_clients_in_the_activity_window() {
    let mut engine = RealtimeEngine::default();
    let mut input = batch(1, FlowLifecycle::Active);
    let prototype = input.flows[0].clone();
    let total_clients = 15_000u16;
    input.flows = (0..total_clients)
        .map(|index| {
            let mut flow = prototype.clone();
            let [high, low] = index.to_be_bytes();
            flow.client_mac = vec![2, 0, 0, 0, high, low];
            flow.remote_port = 1_000 + u32::from(index);
            flow
        })
        .collect();
    let mut second_flow = input.flows[0].clone();
    second_flow.remote_port = 443;
    input.flows.push(second_flow);

    engine.update(&input, &[], 2_000, 2_000);
    engine.publish_pending(tokio::time::Instant::now());
    let snapshot = engine.snapshot();
    assert_eq!(
        snapshot.summary(false)["active_client_count"],
        total_clients
    );
    assert_eq!(snapshot.active_flows.len(), MAX_ACTIVE_FLOWS);
    let summary = snapshot.client_summary(false);
    let clients = summary["clients"].as_object().unwrap();
    assert_eq!(clients.len(), usize::from(total_clients));
    for (index, flow) in input.flows[..usize::from(total_clients)].iter().enumerate() {
        let flow_count = if index == 0 { 2 } else { 1 };
        let rate = &clients[&client_id(flow)];
        assert_eq!(
            rate["upload_bytes_per_second"],
            flow.upload_bytes * flow_count
        );
        assert_eq!(
            rate["download_bytes_per_second"],
            flow.download_bytes * flow_count
        );
    }

    let ttl_boundary = 2_000 + ACTIVE_CLIENT_WINDOW_MS;
    engine.update(&TelemetryBatch::default(), &[], ttl_boundary, ttl_boundary);
    engine.publish_pending(tokio::time::Instant::now());
    let snapshot = engine.snapshot();
    assert_eq!(
        snapshot.summary(false)["active_client_count"],
        total_clients
    );
    assert!(
        snapshot
            .clients
            .values()
            .all(|rate| *rate == Throughput::default())
    );

    let expired_at = ttl_boundary + 1;
    engine.update(&TelemetryBatch::default(), &[], expired_at, expired_at);
    engine.publish_pending(tokio::time::Instant::now());
    assert_eq!(engine.snapshot().summary(false)["active_client_count"], 0);
}

#[test]
#[ignore = "manual p2a-4 measurement"]
fn p2a4_measure_realtime() {
    use std::mem::size_of;
    eprintln!(
        "RT_SIZES active_flow={}B snapshot={}B engine={}B throughput={}B scoped_throughput={}B",
        size_of::<ActiveFlowSnapshot>(),
        size_of::<RealtimeSnapshot>(),
        size_of::<RealtimeEngine>(),
        size_of::<Throughput>(),
        size_of::<ScopedThroughput>(),
    );

    fn flow_heap_bytes(f: &ActiveFlowSnapshot) -> usize {
        size_of::<ActiveFlowSnapshot>()
            + 16 // Arc<ActiveFlowSnapshot> strong+weak
            + 16 // Arc<str> strong+weak (shared with active_flows & flow_order)
            + f.id.len()
            + f.client_ip.capacity()
            + f.remote_ip.capacity()
            + f.application.capacity()
            + f.category.capacity()
            + f.domain.as_ref().map_or(0, |d| d.capacity())
            + f.source_segment.capacity()
            + f.destination_segment.capacity()
    }

    fn estimate_engine_bytes(engine: &RealtimeEngine) -> usize {
        let flows_table = engine.active_flows.capacity()
            * (size_of::<Arc<str>>() + size_of::<Arc<ActiveFlowSnapshot>>() + 8);
        let flows_heap: usize = engine
            .active_flows
            .values()
            .map(|v| flow_heap_bytes(v))
            .sum();
        let flow_order_bytes =
            engine.flow_order.len() * (size_of::<(std::cmp::Reverse<u64>, Arc<str>)>() + 24);
        let recent_clients_bytes = engine.recent_clients.capacity()
            * (size_of::<Arc<str>>() + size_of::<(Throughput, u64)>() + 8)
            + engine
                .recent_clients
                .keys()
                .map(|k| 16 + k.len())
                .sum::<usize>();
        let client_order_bytes = engine.client_order.len() * (size_of::<(u64, Arc<str>)>() + 24);
        let snap = &engine.snapshot;
        let snap_vec_bytes = snap.active_flows.capacity() * size_of::<Arc<ActiveFlowSnapshot>>();
        let snap_clients_bytes = snap.clients.capacity()
            * (size_of::<String>() + size_of::<Throughput>() + 8)
            + snap.clients.keys().map(|k| k.capacity()).sum::<usize>();
        let snap_scopes_bytes = snap.client_scopes.capacity()
            * (size_of::<String>() + size_of::<ScopedThroughput>() + 8)
            + snap
                .client_scopes
                .keys()
                .map(|k| k.capacity())
                .sum::<usize>();
        let snap_apps_bytes = snap.applications.capacity()
            * (size_of::<String>() + size_of::<Throughput>() + 8)
            + snap
                .applications
                .keys()
                .map(|k| k.capacity())
                .sum::<usize>();
        flows_table
            + flows_heap
            + flow_order_bytes
            + recent_clients_bytes
            + client_order_bytes
            + snap_vec_bytes
            + snap_clients_bytes
            + snap_scopes_bytes
            + snap_apps_bytes
    }

    for flow_count in [1_000usize, 5_000, 10_000, 15_000] {
        let mut engine = RealtimeEngine::default();
        let mut input = batch(1, FlowLifecycle::Active);
        let prototype = input.flows[0].clone();
        let attr = attribution();
        input.flows = (0..flow_count)
            .map(|index| {
                let mut flow = prototype.clone();
                flow.client_ip = vec![
                    192,
                    168,
                    ((index / 250) % 250) as u8,
                    (index % 250 + 1) as u8,
                ];
                flow.client_mac = vec![
                    2,
                    0,
                    0,
                    0,
                    ((index >> 8) & 0xff) as u8,
                    (index & 0xff) as u8,
                ];
                flow.remote_port = 1_000 + (index % 60_000) as u32;
                flow.client_port = 20_000 + (index / 60_000) as u32;
                flow.scope = if index % 5 == 0 {
                    WireFlowScope::Internal as i32
                } else {
                    WireFlowScope::Internet as i32
                };
                flow
            })
            .collect();
        let attrs = vec![attr; flow_count];

        let t0 = std::time::Instant::now();
        engine.update(&input, &attrs, 2_000, 2_000);
        let update_us = t0.elapsed().as_micros();

        let t1 = std::time::Instant::now();
        engine.publish_pending(tokio::time::Instant::now());
        let publish_us = t1.elapsed().as_micros();

        let snap = engine.snapshot();
        let est_bytes = estimate_engine_bytes(&engine);
        let event = RealtimeEvent::Snapshot(snap.clone());
        let full_json_len = event.json().unwrap().len();
        let summary_json_len = event.summary_json(false, false).unwrap().len();
        let clients_summary_len = event.summary_json(false, true).unwrap().len();
        let summary_val = snap.summary(false);
        let active_internet = summary_val["active_internet_flow_count"].as_u64().unwrap();

        eprintln!(
            "RT_BENCH input_flows={flow_count} stored_flows={} snap_flows={} clients={} internet_cnt={active_internet} est_bytes={est_bytes} update_us={update_us} publish_us={publish_us} full_json={}B summary_json={}B clients_summary={}B",
            engine.active_flows.len(),
            snap.active_flows.len(),
            snap.clients.len(),
            full_json_len,
            summary_json_len,
            clients_summary_len,
        );
    }
}
