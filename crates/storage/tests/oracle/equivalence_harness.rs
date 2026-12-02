//! Adapt the V2 journal and its retained tiers to the oracle's observations.

use std::collections::BTreeMap;
use std::net::IpAddr;

use netqmon_protocol::v1::{DeviceObservation, DnsObservation, FlowDelta, TelemetryBatch};
use netqmon_storage::engine::{
    DeviceId, DictionaryKind, Tier, TimeWindow, TrafficEngine, TrafficFact, TrafficRetention,
};
use netqmon_storage::{FlowAttribution, PersistDisposition};
use tempfile::TempDir;

use crate::harness::{Counters, FlowSessionRow, OracleHarness};
use crate::model::{CanonicalBatch, CanonicalFlowDelta, EvidenceAttribution, OracleEvent};

pub struct EquivalenceHarness {
    backend: Option<TrafficEngine>,
    dir: TempDir,
    dispositions: Vec<(String, u64, PersistDisposition)>,
}

const ALL: TimeWindow = TimeWindow {
    from_ms: i64::MIN,
    to_ms: i64::MAX,
};

impl EquivalenceHarness {
    fn backend(&self) -> &TrafficEngine {
        self.backend.as_ref().expect("V2 backend is open")
    }

    fn facts(&self, window: TimeWindow) -> Vec<TrafficFact> {
        self.backend().query_window(window).expect("query V2 facts")
    }

    fn tier_facts(&self, tier: Tier, window: TimeWindow) -> impl Iterator<Item = TrafficFact> {
        self.facts(window)
            .into_iter()
            .filter(move |fact| fact.bucket_ms == tier.bucket_ms())
    }

    fn label(&self, kind: DictionaryKind, id: u64) -> &str {
        self.backend()
            .resolve(kind, id)
            .expect("resolve V2 dictionary ID")
    }
}

impl OracleHarness for EquivalenceHarness {
    const EXCLUSIVE_TIERS: bool = true;

    fn new(_use_disk: bool) -> Self {
        // Every V2 append uses a journal, including fixtures that run SQLite in memory.
        let dir = tempfile::tempdir().expect("create V2 tempdir");
        Self {
            backend: Some(TrafficEngine::open(dir.path()).expect("open V2 backend")),
            dir,
            dispositions: Vec::new(),
        }
    }

    fn apply_event(&mut self, event: &OracleEvent) {
        match event {
            OracleEvent::IngestBatch(batch) => {
                let (wire, attrs) = to_wire_batch(batch);
                let backend = self.backend.as_mut().expect("V2 backend is open");
                let disposition = backend
                    .append_batch(&wire, &attrs, batch.received_at)
                    .expect("append V2 batch");
                self.dispositions
                    .push((batch.boot_id.clone(), batch.sequence, disposition));
            }
            OracleEvent::ReclassifyFlow {
                gateway_id,
                flow,
                attribution,
                received_at,
            } => {
                self.backend
                    .as_mut()
                    .expect("V2 backend is open")
                    .reclassify_flow(
                        gateway_id,
                        &to_wire_flow(flow),
                        &to_wire_attr(attribution),
                        *received_at,
                    )
                    .expect("reclassify V2 flow");
            }
            OracleEvent::SimulateCrashRestart => {
                drop(self.backend.take());
                self.backend =
                    Some(TrafficEngine::open(self.dir.path()).expect("replay V2 journal"));
            }
            // SQLite maintains materialized copies on this event. V2 advances
            // exclusive ownership when the fixture supplies a retention policy.
            OracleEvent::RollUpHourAndDay { .. } => self.backend().flush().expect("flush V2"),
            OracleEvent::RunRetention { now_ms, policy } => self
                .backend
                .as_mut()
                .expect("V2 backend is open")
                .maintain_traffic(
                    *now_ms,
                    TrafficRetention {
                        minute_days: policy.minute_days,
                        hour_days: policy.hour_days,
                        day_days: policy.day_days,
                    },
                )
                .expect("publish V2 retention"),
        }
    }

    fn dispositions(&self) -> &[(String, u64, PersistDisposition)] {
        &self.dispositions
    }

    fn sum_table(&self, table: &str) -> Counters {
        let mut totals = Counters::default();
        for fact in self.tier_facts(table_tier(table), ALL) {
            if table == "traffic_device_minute" && fact.device_id == DeviceId::UNIDENTIFIED {
                continue;
            }
            totals.upload_bytes += i128::from(fact.upload_bytes);
            totals.download_bytes += i128::from(fact.download_bytes);
            totals.packets += i128::from(fact.packets);
            totals.flow_count += i128::from(fact.flow_count);
            totals.row_count += 1;
        }
        totals
    }

    fn sum_flow_sessions(&self) -> Counters {
        let mut totals = Counters::default();
        for fact in self.backend().sessions().expect("read V2 sessions") {
            totals.upload_bytes += i128::from(fact.upload_bytes);
            totals.download_bytes += i128::from(fact.download_bytes);
            totals.packets += i128::from(fact.packets);
            totals.flow_count += 1;
            totals.row_count += 1;
        }
        totals
    }

    fn session_count_for_gate(&self) -> i128 {
        i128::from(
            self.backend()
                .unique_session_count(ALL)
                .expect("count V2 sessions"),
        )
    }

    fn flow_sessions(&self) -> Vec<FlowSessionRow> {
        let mut rows = self
            .backend()
            .sessions()
            .expect("read V2 sessions")
            .map(|fact| FlowSessionRow {
                id: format!("{:?}", fact.key),
                started_at: i64::try_from(fact.key.started_at_ms).unwrap(),
                last_seen_at: i64::try_from(fact.last_seen_at_ms).unwrap(),
                upload_bytes: i64::try_from(fact.upload_bytes).unwrap(),
                download_bytes: i64::try_from(fact.download_bytes).unwrap(),
                packets: i64::try_from(fact.packets).unwrap(),
                application_id: self
                    .label(DictionaryKind::Application, fact.application_id.0)
                    .to_owned(),
                protocol_id: self
                    .label(DictionaryKind::Protocol, fact.protocol_id.0)
                    .to_owned(),
                domain: self
                    .backend()
                    .resolve(DictionaryKind::Domain, fact.domain_id.0)
                    .map(str::to_owned),
                device_id: (fact.device_id != DeviceId::UNIDENTIFIED)
                    .then(|| i64::try_from(fact.device_id.0).unwrap()),
                scope: fact.scope as i64,
            })
            .collect::<Vec<_>>();
        rows.sort_unstable_by(|a, b| (a.started_at, &a.id).cmp(&(b.started_at, &b.id)));
        rows
    }

    fn bytes_by_application(
        &self,
        table: &str,
        timestamp_filter: Option<i64>,
    ) -> BTreeMap<String, i128> {
        let tier = table_tier(table);
        let window = timestamp_filter.map_or(ALL, |from_ms| TimeWindow {
            from_ms,
            to_ms: from_ms + i64::from(tier.bucket_ms()),
        });
        let mut by_application = BTreeMap::new();
        for fact in self.tier_facts(tier, window) {
            let app = self.label(DictionaryKind::Application, fact.application_id.0);
            *by_application.entry(app.to_owned()).or_default() += bytes(&fact);
        }
        by_application
    }

    fn bytes_by_domain(&self, table: &str) -> BTreeMap<String, i128> {
        assert_eq!(table, "traffic_domain_minute");
        let mut by_domain = BTreeMap::new();
        for fact in self.facts(ALL) {
            if let Some(domain) = self
                .backend()
                .resolve(DictionaryKind::Domain, fact.domain_id.0)
            {
                *by_domain.entry(domain.to_owned()).or_default() += bytes(&fact);
            }
        }
        by_domain
    }

    fn bytes_by_destination(&self, table: &str) -> BTreeMap<Vec<u8>, i128> {
        assert_eq!(table, "traffic_destination_minute");
        let mut by_ip = BTreeMap::new();
        for fact in self.facts(ALL) {
            let ip = self.label(DictionaryKind::RemoteIp, fact.remote_ip_id.0);
            let octets = match ip.parse::<IpAddr>().expect("valid dictionary IP") {
                IpAddr::V4(ip) => ip.octets().to_vec(),
                IpAddr::V6(ip) => ip.octets().to_vec(),
            };
            *by_ip.entry(octets).or_default() += bytes(&fact);
        }
        by_ip
    }

    fn device_count(&self) -> i64 {
        i64::try_from(self.backend().device_count().expect("read devices")).unwrap()
    }

    fn scope_bytes(&self, scope: i64) -> i128 {
        self.facts(ALL)
            .iter()
            .filter(|fact| fact.scope as i64 == scope)
            .map(bytes)
            .sum()
    }

    fn unidentified_scope_bytes(&self) -> i128 {
        self.facts(ALL)
            .iter()
            .filter(|fact| fact.device_id == DeviceId::UNIDENTIFIED)
            .map(bytes)
            .sum()
    }

    fn total_traffic_bytes(&self, from: u64, to: u64) -> Vec<i128> {
        let mut buckets = BTreeMap::new();
        for fact in self.facts(window(from, to)) {
            *buckets.entry(fact.bucket_start_ms).or_default() += bytes(&fact);
        }
        buckets.into_values().collect()
    }

    fn session_bytes_by_last_seen(&self, from: u64, to: u64) -> i128 {
        self.backend()
            .sessions()
            .expect("read V2 sessions")
            .filter(|fact| (from..to).contains(&fact.last_seen_at_ms))
            .map(|fact| i128::from(fact.upload_bytes) + i128::from(fact.download_bytes))
            .sum()
    }

    fn hour_table_bytes(&self, from: u64, to: u64) -> i128 {
        self.tier_facts(Tier::Hour, window(from, to))
            .map(|fact| bytes(&fact))
            .sum()
    }

    fn unknown_ratio(&self, since: u64) -> f64 {
        let mut total = 0;
        let mut unknown = 0;
        for fact in self.facts(window(since, i64::MAX as u64)) {
            let bytes = bytes(&fact);
            total += bytes;
            if self.label(DictionaryKind::Application, fact.application_id.0) == "unknown" {
                unknown += bytes;
            }
        }
        if total == 0 {
            0.0
        } else {
            unknown as f64 / total as f64
        }
    }
}

fn table_tier(table: &str) -> Tier {
    match table.rsplit('_').next() {
        Some("minute") => Tier::Minute,
        Some("hour") => Tier::Hour,
        Some("day") => Tier::Day,
        _ => panic!("unavailable V2 projection for {table}"),
    }
}

fn bytes(fact: &TrafficFact) -> i128 {
    i128::from(fact.upload_bytes) + i128::from(fact.download_bytes)
}

fn window(from: u64, to: u64) -> TimeWindow {
    let bound = |value| i64::try_from(value).unwrap_or(i64::MAX);
    TimeWindow {
        from_ms: bound(from),
        to_ms: bound(to),
    }
}

fn to_wire_batch(batch: &CanonicalBatch) -> (TelemetryBatch, Vec<FlowAttribution>) {
    let flows = batch.flows.iter().map(to_wire_flow).collect();
    let attrs = batch
        .flows
        .iter()
        .map(|f| to_wire_attr(&f.attribution))
        .collect();
    let device_observations = batch
        .devices
        .iter()
        .map(|d| DeviceObservation {
            mac: d.mac.clone(),
            ip: d.ip.clone(),
            hostname: d.hostname.clone(),
            last_seen_unix_ms: d.last_seen_unix_ms,
            dhcp: None,
        })
        .collect();
    let dns_observations = batch
        .dns
        .iter()
        .map(|dns| DnsObservation {
            client_ip: dns.client_ip.clone(),
            domain: dns.domain.clone(),
            answer_ip: dns.answer_ip.clone(),
            record_type: dns.record_type,
            ttl_seconds: dns.ttl_seconds,
            observed_at_unix_ms: dns.observed_at_unix_ms,
        })
        .collect();
    (
        TelemetryBatch {
            gateway_id: batch.gateway_id.clone(),
            boot_id: batch.boot_id.clone(),
            sequence: batch.sequence,
            sent_at: batch.sent_at,
            agent_version: "oracle-test".to_owned(),
            protocol_version: 1,
            flows,
            dns_observations,
            device_observations,
            health: None,
            device_discovery_observations: Vec::new(),
            probe_results: Vec::new(),
        },
        attrs,
    )
}

fn to_wire_flow(f: &CanonicalFlowDelta) -> FlowDelta {
    FlowDelta {
        ip_version: f.ip_version,
        protocol: f.protocol,
        client_ip: f.client_ip.clone(),
        client_port: f.client_port,
        remote_ip: f.remote_ip.clone(),
        remote_port: f.remote_port,
        direction: f.direction as i32,
        upload_bytes: f.upload_bytes,
        download_bytes: f.download_bytes,
        packets: f.packets,
        first_seen_unix_ms: f.first_seen_unix_ms,
        last_seen_unix_ms: f.last_seen_unix_ms,
        tcp_flags: 0,
        lifecycle: f.lifecycle as i32,
        client_mac: f.client_mac.clone(),
        protocol_hint: String::new(),
        scope: f.scope as i32,
        path_type: 1,
        nat: 1,
        source_segment: String::new(),
        destination_segment: String::new(),
        policy_flow_id: f.policy_flow_id.clone(),
    }
}

fn to_wire_attr(a: &EvidenceAttribution) -> FlowAttribution {
    let confidence = if a.application_id != "unknown" && !a.application_id.is_empty() {
        a.application_confidence
    } else if a.protocol_id != "unknown" && !a.protocol_id.is_empty() {
        a.protocol_confidence
    } else {
        a.organization_confidence
    };
    FlowAttribution {
        domain: a.domain.clone(),
        organization_id: a.organization_id.clone(),
        application_id: a.application_id.clone(),
        category_id: a.category_id.clone(),
        traffic_role: a.traffic_role.clone(),
        protocol_id: a.protocol_id.clone(),
        organization_confidence: a.organization_confidence,
        application_confidence: a.application_confidence,
        protocol_confidence: a.protocol_confidence,
        confidence,
        reason: a.reason.clone(),
        evidence_json: a.evidence_json.clone(),
    }
}

#[test]
fn v2_counts_unique_sessions_across_buckets_and_tuple_reuse() {
    use crate::fixtures::{
        f1_short_flows_and_zero_byte_lifecycle, f2_long_flow_across_correction_window,
        f3_high_rate_five_tuple_port_reuse,
    };
    use crate::model::{BASE_ALIGNED_MS, MINUTE_MS, OracleModel};

    let start = BASE_ALIGNED_MS;
    let end = start + 95 * MINUTE_MS;
    for (scenario, windows) in [
        (f1_short_flows_and_zero_byte_lifecycle(), vec![]),
        (
            f2_long_flow_across_correction_window(),
            vec![
                (start, end, 1),
                (start + MINUTE_MS, start + 2 * MINUTE_MS, 1),
                (end, end + MINUTE_MS, 0),
            ],
        ),
        (
            f3_high_rate_five_tuple_port_reuse(),
            vec![
                (start, start + MINUTE_MS, 3),
                (start + 2_000, start + 4_000, 1),
            ],
        ),
    ] {
        let mut harness = EquivalenceHarness::new(scenario.use_disk_storage);
        harness.replay_scenario(&scenario);
        let expected = u64::try_from(
            OracleModel::evaluate(&scenario)
                .total_counters()
                .unique_flows,
        )
        .unwrap();
        for (window, expected) in std::iter::once((ALL, expected)).chain(
            windows
                .into_iter()
                .map(|(from, to, expected)| (window(from, to), expected)),
        ) {
            let actual = harness
                .backend()
                .unique_session_count(window)
                .expect("count V2 sessions");
            println!(
                "{} {window:?} unique sessions: expected={expected}, actual={actual}",
                scenario.id
            );
            assert_eq!(actual, expected, "{} {window:?}", scenario.id);
        }
    }
}

#[test]
fn v2_rebuild_preserves_corrected_facts_and_sessions() {
    use crate::fixtures::{
        f2_long_flow_across_correction_window, f9_late_evidence_and_cross_retention_transfer,
    };
    use crate::model::OracleModel;

    for scenario in [
        f2_long_flow_across_correction_window(),
        f9_late_evidence_and_cross_retention_transfer(),
    ] {
        let mut harness = EquivalenceHarness::new(scenario.use_disk_storage);
        harness.replay_scenario(&scenario);
        let expected = OracleModel::evaluate(&scenario)
            .bytes_by_application()
            .into_iter()
            .map(|(app, bytes)| (app, i128::try_from(bytes).unwrap()))
            .collect();
        let bytes_by_application = |harness: &EquivalenceHarness| {
            let mut counts = BTreeMap::new();
            for fact in harness.facts(ALL) {
                let name = harness.label(DictionaryKind::Application, fact.application_id.0);
                *counts.entry(name.to_owned()).or_default() += bytes(&fact);
            }
            counts
        };
        let applications = bytes_by_application(&harness);
        assert_eq!(applications, expected, "{} before restart", scenario.id);

        // These fixtures have one final fact per bucket and one session per start time.
        let snapshot = |harness: &EquivalenceHarness| {
            let mut facts = harness.facts(ALL);
            facts.sort_unstable_by_key(|fact| fact.bucket_start_ms);
            let mut sessions = harness
                .backend()
                .sessions()
                .expect("read V2 sessions")
                .cloned()
                .collect::<Vec<_>>();
            sessions.sort_unstable_by_key(|session| session.key.started_at_ms);
            (facts, sessions)
        };
        let before = snapshot(&harness);
        harness.apply_event(&OracleEvent::SimulateCrashRestart);
        let after = snapshot(&harness);
        assert_eq!(
            after, before,
            "{} after rebuilding from the journal",
            scenario.id
        );
        assert_eq!(
            bytes_by_application(&harness),
            expected,
            "{} attribution labels after restart",
            scenario.id,
        );
        println!(
            "{} correction recovery: expected/actual applications={applications:?}; {} facts and {} sessions matched after journal rebuild",
            scenario.id,
            after.0.len(),
            after.1.len()
        );
    }
}
