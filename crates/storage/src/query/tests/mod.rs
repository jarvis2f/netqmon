use tempfile::TempDir;

use netqmon_protocol::v1::{Direction, FlowDelta, FlowLifecycle, FlowScope, TelemetryBatch};

use super::*;
use crate::aggregate::HotAggregator;
use crate::dictionary::DictionaryKind;
use crate::engine::TrafficRetention;
use crate::fact::TrafficFact;
use crate::manifest::Manifest;
use crate::seal::seal;
use crate::{FlowAttribution, PersistDisposition};

const HOUR: i64 = 3_600_000;
const DAY: i64 = 24 * HOUR;
const POLICY: TrafficRetention = TrafficRetention {
    minute_days: 1,
    hour_days: 2,
    day_days: 0,
};

fn setup() -> (TempDir, TrafficEngine) {
    let dir = tempfile::Builder::new()
        .prefix("netqmon's [data]-")
        .tempdir()
        .unwrap();
    let backend = TrafficEngine::open(dir.path()).unwrap();
    (dir, backend)
}

fn plan(from_ms: i64, to_ms: i64) -> QueryPlan {
    QueryPlan {
        window: TimeWindow { from_ms, to_ms },
        tier: None,
        dimension: Dimension::Total,
        limit: 100,
        offset: 0,
    }
}

fn batch(seq: u64, ms: i64, bytes: u64) -> TelemetryBatch {
    let at = u64::try_from(ms).unwrap();
    TelemetryBatch {
        gateway_id: "gateway".into(),
        boot_id: "boot".into(),
        sequence: seq,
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
            packets: 1,
            ..FlowDelta::default()
        }],
        ..TelemetryBatch::default()
    }
}

fn append(backend: &mut TrafficEngine, seq: u64, ms: i64, bytes: u64) {
    let batch = batch(seq, ms, bytes);
    assert_eq!(
        backend.append_batch(&batch, &[], batch.sent_at).unwrap(),
        PersistDisposition::Accepted
    );
}

fn maintain(backend: &mut TrafficEngine) {
    backend
        .maintain_traffic(u64::try_from(3 * DAY).unwrap(), POLICY)
        .unwrap();
}

fn fact(bucket_start_ms: i64) -> TrafficFact {
    TrafficFact {
        gateway_id: GatewayId(1),
        scope: FlowScope::Internet,
        direction: Direction::Upload,
        protocol: 6,
        ip_version: IpVersion::V4,
        device_id: DeviceId(2),
        application_id: ApplicationId(3),
        category_id: CategoryId(4),
        organization_id: OrganizationId(5),
        protocol_id: ProtocolId(6),
        domain_id: DomainId(7),
        remote_ip_id: RemoteIpId(8),
        upload_bytes: 19,
        download_bytes: 11,
        packets: 2,
        flow_count: 1,
        bucket_ms: Tier::Hour.bucket_ms(),
        bucket_start_ms,
    }
}

fn hot_query_input(hot: &HotAggregator, window: TimeWindow) -> RustQueryInput<'_> {
    static NO_DIRTY_BUCKETS: BTreeSet<i64> = BTreeSet::new();
    RustQueryInput {
        dir: Path::new(""),
        limits: QueryLimits::default(),
        hot: Some(window),
        hot_aggregator: hot,
        archive_window: window,
        dirty_buckets: &NO_DIRTY_BUCKETS,
        parts: &[],
    }
}

fn query_hot(
    cache: &mut PartCache,
    hot: &HotAggregator,
    plan: QueryPlan,
) -> Result<Vec<FactRow>, QueryError> {
    let wrapped = std::sync::Mutex::new(std::mem::take(cache));
    let res = rust_exec::execute_query(
        &wrapped,
        plan,
        hot_query_input(hot, plan.window),
        Instant::now() + DEFAULT_QUERY_TIMEOUT,
    );
    *cache = wrapped.into_inner().unwrap();
    res
}

fn rich_batch(
    seq: u64,
    ms: i64,
    gateway: &str,
    client_mac: Vec<u8>,
    remote_ip: Vec<u8>,
    ip_version: u32,
    protocol: u32,
    scope: FlowScope,
    direction: Direction,
    upload_bytes: u64,
    download_bytes: u64,
) -> TelemetryBatch {
    let at = u64::try_from(ms).unwrap();
    let client_ip = if ip_version == 6 {
        vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
    } else {
        vec![10, 0, 0, 2]
    };
    TelemetryBatch {
        gateway_id: gateway.into(),
        boot_id: "boot".into(),
        sequence: seq,
        sent_at: at,
        flows: vec![FlowDelta {
            ip_version,
            protocol,
            client_ip,
            client_port: 10_000 + u32::try_from(seq % 50_000).unwrap(),
            remote_ip,
            remote_port: 443,
            scope: scope as i32,
            direction: direction as i32,
            lifecycle: FlowLifecycle::Ended as i32,
            first_seen_unix_ms: at,
            last_seen_unix_ms: at + 1,
            client_mac,
            upload_bytes,
            download_bytes,
            packets: 1,
            ..FlowDelta::default()
        }],
        ..TelemetryBatch::default()
    }
}

fn seed_mixed_four_tier_dataset() -> (TempDir, TrafficEngine, i64, i64) {
    use netqmon_protocol::v1::DeviceObservation;

    let (dir, mut backend) = setup();
    let minute = i64::from(Tier::Minute.bucket_ms());
    let hot_from = 3 * DAY - 2 * HOUR;
    let mac1 = vec![2, 0, 0, 0, 0, 1];
    let mac2 = vec![2, 0, 0, 0, 0, 2];

    let attr_a = FlowAttribution {
        application_id: "app-a".into(),
        category_id: "cat-1".into(),
        organization_id: "org-1".into(),
        protocol_id: "tls".into(),
        domain: Some("alpha.example".into()),
        ..FlowAttribution::default()
    };
    let attr_b = FlowAttribution {
        application_id: "app-b".into(),
        category_id: "cat-2".into(),
        organization_id: "org-2".into(),
        protocol_id: "quic".into(),
        domain: Some("beta.example".into()),
        ..FlowAttribution::default()
    };
    let attr_unknown_domain = FlowAttribution {
        application_id: "app-c".into(),
        category_id: "cat-1".into(),
        organization_id: "org-1".into(),
        protocol_id: "dns".into(),
        domain: Some("unknown".into()),
        ..FlowAttribution::default()
    };

    let mut b1 = rich_batch(
        1,
        0,
        "gw-1",
        mac1.clone(),
        vec![192, 0, 2, 10],
        4,
        6,
        FlowScope::Internet,
        Direction::Upload,
        100,
        50,
    );
    b1.device_observations = vec![
        DeviceObservation {
            mac: mac1.clone(),
            ip: vec![10, 0, 0, 2],
            hostname: "d1".into(),
            last_seen_unix_ms: 0,
            dhcp: None,
        },
        DeviceObservation {
            mac: mac2.clone(),
            ip: vec![10, 0, 0, 3],
            hostname: "d2".into(),
            last_seen_unix_ms: 0,
            dhcp: None,
        },
    ];
    let b2 = rich_batch(
        2,
        DAY,
        "gw-2",
        mac2.clone(),
        vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        6,
        17,
        FlowScope::Internal,
        Direction::Download,
        200,
        100,
    );
    let b3 = rich_batch(
        3,
        hot_from - 2 * minute,
        "gw-1",
        mac1.clone(),
        vec![192, 0, 2, 11],
        4,
        6,
        FlowScope::Tunnel,
        Direction::Upload,
        300,
        150,
    );
    let b4 = rich_batch(
        4,
        hot_from - minute,
        "gw-2",
        vec![],
        vec![192, 0, 2, 12],
        4,
        17,
        FlowScope::Internet,
        Direction::Download,
        400,
        200,
    );
    let b5 = rich_batch(
        5,
        hot_from,
        "gw-1",
        mac2,
        vec![192, 0, 2, 10],
        4,
        6,
        FlowScope::Internet,
        Direction::Upload,
        500,
        250,
    );

    backend
        .append_batch(&b1, &[attr_a.clone()], b1.sent_at)
        .unwrap();
    backend
        .append_batch(&b2, &[attr_b.clone()], b2.sent_at)
        .unwrap();
    backend
        .append_batch(&b3, &[attr_unknown_domain.clone()], b3.sent_at)
        .unwrap();
    backend.append_batch(&b4, &[attr_a], b4.sent_at).unwrap();
    backend.append_batch(&b5, &[attr_b], b5.sent_at).unwrap();
    maintain(&mut backend);

    let b6 = rich_batch(
        6,
        hot_from - 2 * minute,
        "gw-1",
        mac1.clone(),
        vec![192, 0, 2, 11],
        4,
        6,
        FlowScope::Tunnel,
        Direction::Upload,
        30,
        15,
    );
    let b7 = rich_batch(
        7,
        hot_from + minute,
        "gw-1",
        mac1,
        vec![192, 0, 2, 13],
        4,
        6,
        FlowScope::Internet,
        Direction::Upload,
        600,
        300,
    );
    backend
        .append_batch(&b6, &[attr_unknown_domain], b6.sent_at)
        .unwrap();
    backend
        .reclassify_flow(
            "gw-1",
            &b1.flows[0],
            &FlowAttribution {
                application_id: "app-reclassified".into(),
                category_id: "cat-3".into(),
                organization_id: "org-3".into(),
                protocol_id: "http2".into(),
                domain: Some("gamma.example".into()),
                application_confidence: 1.0,
                confidence: 1.0,
                ..FlowAttribution::default()
            },
            u64::try_from(hot_from + minute).unwrap(),
        )
        .unwrap();
    backend
        .append_batch(&b7, &[FlowAttribution::default()], b7.sent_at)
        .unwrap();

    assert!(!backend.dirty_archive().unwrap().is_empty());
    (dir, backend, hot_from, minute)
}

mod pin_snapshot;
mod routing_and_hot;
mod rust_engine;
