use super::{Identity, PassiveWindow};
use netqmon_protocol::{
    quality::{LATENCY_BOUNDS_US, attribution_key},
    v1::{quality_observation::Detail, *},
};
use std::sync::OnceLock;

static CLOCK: OnceLock<(String, u64)> = OnceLock::new();

pub(crate) fn initialize(boot_id: &str, boot_epoch_ms: u64) {
    let _ = CLOCK.set((boot_id.to_owned(), boot_epoch_ms));
}

fn link(id: &Identity) -> Option<AttributionRevision> {
    let (boot, epoch) = CLOCK.get()?;
    if id.first_seen_ns == 0 || id.client_to_router {
        return None;
    }
    let key = &id.original;
    let flow = FlowDelta {
        client_ip: crate::telemetry::ip_bytes(key.source),
        client_port: key.source_port.into(),
        remote_ip: crate::telemetry::ip_bytes(key.destination),
        remote_port: key.destination_port.into(),
        protocol: key.protocol.into(),
        ip_version: if key.source.is_ipv4() { 4 } else { 6 },
        first_seen_unix_ms: epoch.saturating_add(id.first_seen_ns / 1_000_000),
        ..Default::default()
    };
    Some(AttributionRevision {
        flow_key: attribution_key(boot, &flow),
        first_seen_ns: id.first_seen_ns,
        generation: id.generation.into(),
    })
}

fn metrics(row: &PassiveWindow) -> QualityMetrics {
    let latency = row.dns_ns.or(row.synack_ns).map(|ns| ns / 1000);
    let successes = row.completed + u64::from(row.dns_ns.is_some());
    let timeouts = row.timeouts + row.dns_timeouts;
    let mut m = QualityMetrics {
        attempts: successes + timeouts,
        successes,
        timeouts,
        eligible: row.eligible,
        observed: row.admitted,
        excluded: row.excluded + row.late,
        dropped: row.dropped,
        ..Default::default()
    };
    if let Some(us) = latency {
        m.latency_count = 1;
        m.latency_min_us = us;
        m.latency_max_us = us;
        m.latency_sum_us = us;
        m.histogram_schema = 1;
        m.histogram = vec![0; LATENCY_BOUNDS_US.len() + 1];
        m.histogram[LATENCY_BOUNDS_US.partition_point(|b| *b < us)] = 1;
    }
    m
}

pub(crate) fn observations(
    grant: &str,
    deep: bool,
    retransmission: bool,
) -> Vec<QualityObservation> {
    let mut result = Vec::new();
    let now = crate::telemetry::unix_ms(std::time::SystemTime::now());
    let mono = crate::linux::monotonic_ns();
    for row in super::drain() {
        let mut observation = QualityObservation {
            observed_at_ms: now.saturating_sub(mono.saturating_sub(row.end_ns) / 1_000_000),
            metrics: Some(metrics(&row)),
            ..Default::default()
        };
        let Some(id) = row.identity.as_ref() else {
            let reasons = if row.dropped > 0 {
                vec!["event_drop".into()]
            } else {
                Vec::new()
            };
            observation.detail = Some(Detail::Coverage(QualityCoverage {
                reasons,
                ..row.coverage
            }));
            result.push(observation);
            continue;
        };
        observation.client_id = id.original.source.to_string();
        observation.family = if id.original.source.is_ipv4() {
            "ipv4"
        } else {
            "ipv6"
        }
        .into();
        observation.path = format!("if-{}", id.ifindex);
        observation.quality_flow_id = format!("{:032x}", u128::from_be_bytes(id.quality_flow_id));
        let dns = id.original.protocol == 17;
        let basic = if dns {
            Detail::Dns(DnsQualityWindow {
                scope: if id.client_to_router {
                    "client_to_router"
                } else {
                    "forwarded_dns"
                }
                .into(),
                rcode: row.rcode.unwrap_or_default().into(),
            })
        } else {
            Detail::Tcp(TcpQualityWindow {
                syn_retries: row.retries,
                resets: row.resets.iter().flatten().sum(),
                incomplete: row.timeouts,
                ..Default::default()
            })
        };
        observation.detail = Some(basic);
        if dns
            || row.completed + row.retries + row.timeouts + row.late > 0
            || row.resets.iter().flatten().any(|v| *v > 0)
        {
            result.push(observation.clone());
        }
        if !deep || grant.is_empty() {
            continue;
        }
        observation.grant_id = grant.to_owned();
        if let Some(Detail::Tcp(t)) = observation.detail.as_mut() {
            t.deep = true;
            t.zero_windows = row.zero_window;
            t.ecn_ce = row.ce;
            t.ece = row.ece;
            t.cwr = row.cwr;
            if let (Some(total), Some(remote)) = (row.handshake_ns, row.synack_ns) {
                t.client_latency_us = total.saturating_sub(remote) / 1000;
                t.client_latency_count = 1;
            }
            if retransmission {
                t.direction = "upload".into();
                t.retransmitted = row.suspected_bytes[0];
                t.segments = row.payload_bytes[0];
            }
        }
        if let Some(a) = link(id) {
            result.push(QualityObservation {
                metrics: None,
                detail: Some(Detail::Attribution(a)),
                ..observation.clone()
            });
        }
        if retransmission && row.payload_bytes[1] > 0 {
            result.push(QualityObservation {
                metrics: None,
                detail: Some(Detail::Tcp(TcpQualityWindow {
                    deep: true,
                    direction: "download".into(),
                    retransmitted: row.suspected_bytes[1],
                    segments: row.payload_bytes[1],
                    ..Default::default()
                })),
                ..observation.clone()
            });
        }
        result.push(observation);
    }
    result
}
