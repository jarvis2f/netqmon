use netqmon_protocol::v1::{
    DeviceObservation, Direction, FlowDelta, FlowLifecycle, FlowScope, TelemetryBatch,
};
use netqmon_storage::FlowAttribution;

use super::*;

#[derive(Debug)]
pub(super) struct DistinctAsnGeo;

impl GeoProvider for DistinctAsnGeo {
    fn lookup(
        &self,
        ip: std::net::IpAddr,
    ) -> Result<Option<netqmon_geo::GeoRecord>, netqmon_geo::GeoError> {
        let std::net::IpAddr::V4(ip) = ip else {
            return Ok(None);
        };
        Ok(Some(netqmon_geo::GeoRecord {
            country_code: Some("US".to_owned()),
            country_name: Some("United States".to_owned()),
            asn: Some(u32::from(ip)),
            organization: Some("Test network".to_owned()),
            ..Default::default()
        }))
    }

    fn is_enabled(&self) -> bool {
        true
    }
}

fn geo_flow(
    remote_ip: [u8; 4],
    client_port: u32,
    at: u64,
    upload: u64,
    download: u64,
) -> FlowDelta {
    FlowDelta {
        ip_version: 4,
        protocol: 6,
        client_ip: vec![192, 0, 2, 10],
        client_port,
        remote_ip: remote_ip.to_vec(),
        remote_port: 443,
        scope: FlowScope::Internet as i32,
        direction: Direction::Upload as i32,
        lifecycle: FlowLifecycle::Ended as i32,
        first_seen_unix_ms: 1000,
        last_seen_unix_ms: at,
        client_mac: vec![2, 0, 0, 0, 0, 1],
        upload_bytes: upload,
        download_bytes: download,
        packets: 1,
        ..FlowDelta::default()
    }
}

#[tokio::test]
async fn file_geo_preserves_totals_above_signed_integer_range() {
    let directory = tempfile::tempdir().unwrap();
    let state = CollectorState::open_with_traffic_dir(
        ENROLLMENT_TOKEN,
        &directory.path().join("geo-large.db"),
        &directory.path().join("geo-large.traffic"),
    )
    .unwrap();
    state
        .lock()
        .storage
        .save_gateway("benchmark", "router", "test", &[7; 32], 1000)
        .unwrap();
    {
        let inner = state.lock();
        let traffic_queries = inner.traffic_store.as_ref().unwrap().clone();
        let mut traffic = traffic_queries.lock().unwrap();
        let max_i64 = u64::try_from(i64::MAX).unwrap();
        let flows = vec![
            geo_flow([0, 0, 0, 1], 10001, 1000, max_i64, max_i64),
            geo_flow([0, 0, 0, 1], 10002, 61000, 1, 0),
        ];
        let attrs = vec![FlowAttribution::default(); flows.len()];
        let batch = TelemetryBatch {
            gateway_id: "benchmark".into(),
            boot_id: "boot-1".into(),
            sequence: 1,
            sent_at: 61000,
            flows,
            device_observations: vec![DeviceObservation {
                mac: vec![2, 0, 0, 0, 0, 1],
                ip: vec![192, 0, 2, 10],
                hostname: "bench".into(),
                last_seen_unix_ms: 61000,
                dhcp: None,
            }],
            ..TelemetryBatch::default()
        };
        traffic.backend.append_batch(&batch, &attrs, 61000).unwrap();
    }
    state.lock().geo_provider = Arc::new(DistinctAsnGeo);
    *state.query_geo.write().unwrap() = Arc::new(DistinctAsnGeo);
    let response = internal_router(state)
        .oneshot(
            Request::builder()
                .uri("/internal/geo")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let value = parse_json(response).await;
    assert_eq!(
        value["data"]["top_countries"][0]["bytes"].as_u64(),
        Some(u64::MAX)
    );
}

#[tokio::test]
async fn file_geo_summary_preserves_top_results_at_high_cardinality() {
    let directory = tempfile::tempdir().unwrap();
    let state = CollectorState::open_with_traffic_dir(
        ENROLLMENT_TOKEN,
        &directory.path().join("geo-spill.db"),
        &directory.path().join("geo-spill.traffic"),
    )
    .unwrap();
    state
        .lock()
        .storage
        .save_gateway("benchmark", "router", "test", &[7; 32], 1_700_000_000_000)
        .unwrap();
    {
        let inner = state.lock();
        let traffic_queries = inner.traffic_store.as_ref().unwrap().clone();
        let mut traffic = traffic_queries.lock().unwrap();
        traffic
            .backend
            .set_test_hot_session_max_bytes(LARGE_TEST_HOT_SESSION_BUDGET);
        let flows: Vec<FlowDelta> = (1_u32..=5000)
            .map(|i| {
                geo_flow(
                    i.to_be_bytes(),
                    10_000 + (i % 50_000),
                    1_700_000_000_000,
                    u64::from(i % 1000),
                    1,
                )
            })
            .collect();
        let attrs = vec![FlowAttribution::default(); flows.len()];
        let batch = TelemetryBatch {
            gateway_id: "benchmark".into(),
            boot_id: "boot-1".into(),
            sequence: 1,
            sent_at: 1_700_000_000_000,
            flows,
            device_observations: vec![DeviceObservation {
                mac: vec![2, 0, 0, 0, 0, 1],
                ip: vec![192, 0, 2, 10],
                hostname: "bench".into(),
                last_seen_unix_ms: 1_700_000_000_000,
                dhcp: None,
            }],
            ..TelemetryBatch::default()
        };
        traffic
            .backend
            .append_batch(&batch, &attrs, 1_700_000_000_000)
            .unwrap();
    }
    state.lock().geo_provider = Arc::new(DistinctAsnGeo);
    *state.query_geo.write().unwrap() = Arc::new(DistinctAsnGeo);
    let response = internal_router(state)
        .oneshot(
            Request::builder()
                .uri("/internal/geo")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let result = parse_json(response).await;
    assert_eq!(result["data"]["top_countries"][0]["bytes"], 2_502_500);
    for (index, asn) in [999, 1999, 2999, 3999, 4999].iter().enumerate() {
        assert_eq!(result["data"]["top_asns"][index]["asn"], *asn);
        assert_eq!(result["data"]["top_asns"][index]["bytes"], 1000);
    }
}
