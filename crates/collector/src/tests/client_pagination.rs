use netqmon_protocol::v1::{
    DeviceObservation, Direction, FlowDelta, FlowLifecycle, FlowScope, TelemetryBatch,
};
use netqmon_storage::FlowAttribution;

use super::*;

#[tokio::test]
async fn clients_file_pagination_preserves_metadata_and_window_semantics() {
    let directory = tempfile::tempdir().unwrap();
    let state = CollectorState::open_with_traffic_dir(
        ENROLLMENT_TOKEN,
        &directory.path().join("clients.db"),
        &directory.path().join("clients.traffic"),
    )
    .unwrap();
    {
        let mut inner = state.lock();
        inner
            .storage
            .save_gateway("gateway-1", "router", "test", &[7; 32], 60000)
            .unwrap();
        inner
            .storage
            .connection()
            .execute_batch(
                "INSERT INTO devices(id,gateway_id,mac,hostname,first_seen,last_seen) VALUES
                    (1,'gateway-1',X'020000000001','one',60000,540000),
                    (2,'gateway-1',X'020000000002','two',60000,540000),
                    (3,'gateway-1',X'020000000003','three',60000,540000),
                    (4,'gateway-1',X'020000000004','four',60000,540000);
                 INSERT INTO device_addresses(device_id,ip,ip_version,first_seen,last_seen,application_id,application_confidence,application_source) VALUES
                    (1,X'C0000201',4,60000,60000,'nas',0.9,'signature'),
                    (2,X'C0000202',4,60000,60000,'nas',0.9,'signature'),
                    (2,X'C0000203',4,60000,120000,'other',0.8,'signature');
                 INSERT INTO device_evidence(gateway_id,mac,source,field,value,confidence,first_seen,last_seen) VALUES
                    ('gateway-1',X'020000000001','test','model','model-one',0.8,60000,120000);",
            )
            .unwrap();
        let traffic_queries = inner.traffic_store.as_ref().unwrap().clone();
        let mut traffic = traffic_queries.lock().unwrap();
        for (seq, at, mac_last, ip_last, remote_last, upload_bytes, download_bytes, packets) in [
            (1_u64, 1000_u64, 1_u8, 1_u8, 1_u8, 100_u64, 20_u64, 2_u64),
            (2, 120000, 1, 1, 2, 0, 0, 0),
            (3, 120000, 1, 1, 5, 50, 10, 1),
            (4, 120000, 2, 2, 3, 200, 30, 3),
            (5, 120000, 4, 4, 4, 0, 0, 0),
        ] {
            let batch = TelemetryBatch {
                gateway_id: "gateway-1".into(),
                boot_id: "boot-1".into(),
                sequence: seq,
                sent_at: at,
                flows: vec![FlowDelta {
                    ip_version: 4,
                    protocol: 6,
                    client_ip: vec![192, 0, 2, ip_last],
                    client_port: seq as u32,
                    remote_ip: vec![198, 51, 100, remote_last],
                    remote_port: 443,
                    scope: FlowScope::Internet as i32,
                    direction: Direction::Upload as i32,
                    lifecycle: FlowLifecycle::Ended as i32,
                    first_seen_unix_ms: 60000,
                    last_seen_unix_ms: at,
                    client_mac: vec![2, 0, 0, 0, 0, mac_last],
                    upload_bytes,
                    download_bytes,
                    packets,
                    ..FlowDelta::default()
                }],
                device_observations: vec![DeviceObservation {
                    mac: vec![2, 0, 0, 0, 0, mac_last],
                    ip: vec![192, 0, 2, ip_last],
                    hostname: format!("dev-{mac_last}"),
                    last_seen_unix_ms: at,
                    dhcp: None,
                }],
                ..TelemetryBatch::default()
            };
            traffic
                .backend
                .append_batch(&batch, &[FlowAttribution::default()], at)
                .unwrap();
        }
    }
    let router = internal_router(state);
    for (query, ids) in [
        ("limit=10", vec![2, 1, 3, 4]),
        ("limit=2&offset=1", vec![1, 3]),
        ("limit=2&offset=100", vec![]),
        ("limit=10&from=60000&to=120000", vec![1, 2, 3, 4]),
        ("limit=10&from=180000&to=240000", vec![1, 2, 3, 4]),
    ] {
        let uri = format!("/internal/clients?{query}");
        let response = router
            .clone()
            .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let body = parse_json(response).await;
        assert_eq!(body["pagination"]["total"], 4, "{query}");
        let items = body["data"].as_array().unwrap();
        assert_eq!(
            items
                .iter()
                .map(|item| item["id"].as_i64().unwrap())
                .collect::<Vec<_>>(),
            ids,
            "{query}"
        );
        for item in items {
            let id = item["id"].as_i64().unwrap();
            if id == 1 {
                assert_eq!(item["name"], "one");
                assert_eq!(item["ip"], "192.0.2.1");
                assert_eq!(item["self_host_application"]["application_id"], "nas");
                assert_eq!(item["identity"]["evidence"].as_array().unwrap().len(), 1);
                if query.contains("from=180000") {
                    assert!(item["last_traffic_seen"].is_null());
                } else if query.contains("from=60000") {
                    assert_eq!(item["last_traffic_seen"], 60000);
                } else {
                    assert_eq!(item["last_traffic_seen"], 120000);
                }
            } else if id == 2 {
                assert!(item["self_host_application"].is_null());
                assert_eq!(item["ip"], "192.0.2.3");
            }
        }
    }
}
