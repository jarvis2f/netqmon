use super::*;

#[derive(Debug)]
struct TestGeoProvider;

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

#[derive(Debug)]
struct CountingAsnGeoProvider {
    asns: HashMap<IpAddr, u32>,
    failures: std::collections::HashSet<IpAddr>,
    calls: std::sync::Mutex<HashMap<IpAddr, usize>>,
}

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

#[derive(Debug)]
struct AsnClassifierRequest {
    domain: Option<String>,
    remote_ip: Option<String>,
    remote_asn: Option<u32>,
    has_dpi: bool,
}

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

pub(super) fn recorded_attribution(
    state: &CollectorState,
    client_port: u16,
) -> (FlowAttribution, u64) {
    let traffic = state.traffic_queries.as_ref().unwrap().lock().unwrap();
    let record = traffic
        .backend
        .session_records()
        .unwrap()
        .find(|record| record.fact.key.client_port == client_port)
        .unwrap();
    (record.attribution.clone(), record.fact.upload_bytes)
}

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
        1
    );
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.remote_ip.as_deref() == Some("2001:db8::bad"))
            .filter(|request| request.remote_asn.is_none())
            .count(),
        1
    );
    assert!(requests.iter().any(|request| {
        request.remote_ip.as_deref() == Some("203.0.113.10") && request.remote_asn == Some(64_514)
    }));
}

#[tokio::test]
async fn destinations_are_enriched_by_the_configured_geo_provider() {
    let state = query_state();
    state.lock().geo_provider = Arc::new(TestGeoProvider);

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
                assert!(body.len() < 2048);
            }
            responses.push(serde_json::from_slice::<serde_json::Value>(&body).unwrap());
        }
        let status = &responses[0]["data"];
        let full = &responses[1]["data"];
        assert_eq!(status.as_object().unwrap().len(), 6);
        assert!(status["ingest"].is_object());
        assert!(status["storage"].is_object());
        assert!(status["storage"].get("session_archive").is_some());
        assert!(status["storage"].get("compaction").is_some());
        assert_eq!(status["controller_version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(
            status["gateway_status"],
            if online { "online" } else { "offline" }
        );
        assert_eq!(status["gateway_status"], full["gateway_status"]);
        assert_eq!(status["gateway"].as_object().unwrap().len(), 9);
        for field in [
            "id",
            "name",
            "last_seen",
            "offline_after_ms",
            "agent_version",
            "public_address",
            "public_address_updated_at",
            "latitude",
            "longitude",
        ] {
            assert_eq!(status["gateway"][field], full["gateway"][field]);
        }
        // Nothing has been recorded yet, so the gateway location stays unknown
        // rather than falling back to a guessed coordinate.
        assert_eq!(status["gateway"]["public_address"], serde_json::Value::Null);
        assert_eq!(
            status["gateway"]["public_address_updated_at"],
            serde_json::Value::Null
        );
        assert_eq!(status["gateway"]["latitude"], serde_json::Value::Null);
        assert_eq!(status["gateway"]["longitude"], serde_json::Value::Null);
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
    let data = &value["data"];
    assert_eq!(data["gateway_status"], "unenrolled");
    assert_eq!(data["gateway"], serde_json::Value::Null);
    assert_eq!(data["controller_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(data["topology"], serde_json::Value::Null);
    // Additive storage section: shape is fixed, values depend on the engine
    // state (a fresh engine has no detail-loss marker yet).
    assert!(data["storage"].is_object());
    assert!(data["storage"].get("session_archive").is_some());
    assert!(data["storage"].get("warning").is_some());
}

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
        ("/internal/traffic?include_points=notabool", "invalid_query"),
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
async fn ingest_routes_have_no_request_deadline() {
    // Control routes keep the short deadline, while a batch is answered even
    // when it outlives it: the collector only acknowledges after committing, so
    // cutting the response short would turn a slow batch into a retry.
    let router = public_router(test_state());
    let control = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/test/slow")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(control.status(), StatusCode::REQUEST_TIMEOUT);

    let ingest = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/test/ingest-slow")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ingest.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(ingest.into_body(), usize::MAX).await.unwrap(),
        "late but answered"
    );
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
        storage_backend: StorageBackendMode::Local,
        traffic_data_dir: None,
        clickhouse_config: ClickHouseConfig::default(),
        classifier_socket: PathBuf::from("/tmp/classifierd.sock"),
        geo_directory: PathBuf::from(DEFAULT_GEO_DIRECTORY),
        mac_dataset_path: default_mac_dataset_path(&PathBuf::from(":memory:")),
        mac_dataset_source_url: DEFAULT_MAC_DATASET_SOURCE_URL.to_owned(),
        icon_cache_config: IconCacheConfig::default(),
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

pub(super) fn test_ui_router(dir: &Path, state: CollectorState) -> Router {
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
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
    }
}

pub(super) async fn ui_policy_spec(state: &CollectorState) -> serde_json::Value {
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
        .traffic_queries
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

    let traffic = state.traffic_queries.as_ref().unwrap().lock().unwrap();
    let mut records: Vec<_> = traffic.backend.session_records().unwrap().collect();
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
