use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use netqmon_storage::engine::{DeviceId, DictionaryKind, FlowSessionRecord};
use netqmon_storage::query::{Dimension, FactKey, RollupProjection, SessionScanBudget};
use serde_json::json;

use super::*;
use crate::QueryContext;
use crate::insights::{AffectedClient, Insight, InsightSeverity, InsightWindow};
use crate::realtime::RealtimeSnapshot;

const PT_CORRELATION_WINDOW_MS: u64 = 30 * 60 * 1000;

struct DeviceInsightMeta {
    sqlite_id: i64,
    name: String,
    mac: String,
    ip: Option<String>,
}

impl StoreQueries {
    fn insight_device_map(
        &self,
        connection: &Connection,
    ) -> Result<HashMap<DeviceId, DeviceInsightMeta>, ApiError> {
        let mut stmt = connection.prepare(
            "SELECT d.id, d.gateway_id, d.mac, COALESCE(d.display_name, d.hostname, 'Unknown device'),
                    (SELECT ip FROM device_addresses
                     WHERE device_addresses.device_id = d.id
                     ORDER BY last_seen DESC, ip_version ASC LIMIT 1)
             FROM devices d",
        )?;
        let rows = stmt.query_map([], |row| {
            let sqlite_id: i64 = row.get(0)?;
            let gateway_id: String = row.get(1)?;
            let mac: Vec<u8> = row.get(2)?;
            let name: String = row.get(3)?;
            let ip: Option<Vec<u8>> = row.get(4)?;
            Ok((sqlite_id, gateway_id, mac, name, ip))
        })?;
        let mut map = HashMap::new();
        for row in rows {
            let (sqlite_id, gateway_id, mac, name, ip) = row?;
            if let Some(v2_id) = self.backend.device_id(&gateway_id, &mac) {
                map.insert(
                    v2_id,
                    DeviceInsightMeta {
                        sqlite_id,
                        name,
                        mac: format_mac(&mac),
                        ip: ip.as_deref().map(format_ip),
                    },
                );
            }
        }
        Ok(map)
    }

    pub(crate) fn insights(
        &self,
        inner: &QueryContext<'_>,
        snapshot: &RealtimeSnapshot,
        window: InsightWindow,
        lag_threshold_ms: u64,
        high_upload_threshold_bytes: u64,
    ) -> Response {
        let result = (|| -> Result<Value, ApiError> {
            let budget = self.engine.session_scan_budget();
            let sessions = self
                .backend
                .bounded_session_records(&budget)?
                .collect::<Result<Vec<_>, _>>()?;
            let connection = inner.storage.connection();
            let device_map = self.insight_device_map(connection)?;
            let mut items = crate::insights::device::query_new_device_insights(connection, window)?;

            if let Some(insight) = self.unknown_ratio_insight(window)? {
                items.push(insight);
            }
            items.extend(self.client_unknown_ratio_insights(&sessions, &device_map, window));
            items.extend(self.encrypted_dns_insights(&sessions, &device_map, window)?);
            items.extend(pt_tracker_correlation_insights(
                &sessions,
                &device_map,
                window,
                &budget,
            )?);
            items.extend(ike_esp_correlation_insights(
                &sessions,
                &device_map,
                window,
                &budget,
            )?);
            items.extend(pptp_gre_correlation_insights(
                &sessions,
                &device_map,
                window,
                &budget,
            )?);
            items.extend(l2tp_ipsec_correlation_insights(
                &sessions,
                &device_map,
                window,
                &budget,
            )?);
            items.extend(new_protocol_insights(&sessions, window));
            items.extend(self.high_upload_insights(
                &device_map,
                window,
                high_upload_threshold_bytes,
            )?);
            items.extend(self.client_spike_insights(&device_map, window)?);
            items.extend(self.application_spike_insights(window)?);
            items.extend(fanout_spike_insights(&sessions, &device_map, window));
            items.extend(crate::insights::capture::query_capture_insights(
                connection,
                snapshot,
                window,
                lag_threshold_ms,
            )?);

            budget.check_deadline()?;
            items.sort_by_key(|item| std::cmp::Reverse(item.time));
            items.truncate(window.limit as usize);
            Ok(serde_json::to_value(items).unwrap_or(Value::Array(Vec::new())))
        })();
        respond(result.map(api_ok))
    }

    fn unknown_ratio_insight(&self, window: InsightWindow) -> Result<Option<Insight>, ApiError> {
        let rollup = self.rollup(
            Some((to_i64(window.from), to_i64(window.to))),
            Dimension::ApplicationProtocol,
            RollupProjection::default(),
        )?;
        let mut unknown_bytes = 0_u64;
        let mut total_bytes = 0_u64;
        let mut observed_at: Option<i64> = None;
        for row in rollup.rows {
            let row_bytes = row
                .traffic
                .upload_bytes
                .saturating_add(row.traffic.download_bytes);
            total_bytes = total_bytes.saturating_add(row_bytes);
            let (eff_app, _) = self.application_id(row.traffic.key)?;
            if eff_app == "unknown" {
                unknown_bytes = unknown_bytes.saturating_add(row_bytes);
            }
            observed_at =
                Some(observed_at.map_or(row.last_bucket_ms, |prev| prev.max(row.last_bucket_ms)));
        }
        if total_bytes == 0 {
            return Ok(None);
        }
        let ratio_ppm = (u128::from(unknown_bytes).saturating_mul(1_000_000)
            / u128::from(total_bytes))
        .min(1_000_000) as u32;
        let ratio = f64::from(ratio_ppm) / 1_000_000.0;
        let percent = ratio * 100.0;
        let time = observed_at.unwrap_or_else(|| to_i64(window.to));
        Ok(Some(Insight {
            id: format!("unknown-traffic-{}-{}", window.from, window.to),
            category: "classification".to_owned(),
            code: "classification.unknown_ratio_high".to_owned(),
            severity: if ratio >= 0.1 {
                InsightSeverity::Warning
            } else {
                InsightSeverity::Info
            },
            time,
            source: "classifier".to_owned(),
            affected_client: None,
            params: json!({
                "unknown_bytes": to_i64(unknown_bytes),
                "total_bytes": to_i64(total_bytes),
                "ratio": ratio,
                "percent": format!("{percent:.1}"),
            }),
            evidence: json!({
                "unknown_bytes": to_i64(unknown_bytes),
                "total_bytes": to_i64(total_bytes),
                "ratio": ratio,
                "window_from": window.from,
                "window_to": window.to,
                "rule": "application_id = unknown",
            }),
            fingerprint: None,
            status: None,
            first_seen: Some(time),
            last_seen: Some(time),
            occurrences: Some(1),
            confidence: Some(1.0),
        }))
    }

    fn client_unknown_ratio_insights(
        &self,
        sessions: &[FlowSessionRecord<'_>],
        device_map: &HashMap<DeviceId, DeviceInsightMeta>,
        window: InsightWindow,
    ) -> Vec<Insight> {
        let mut grouped: HashMap<(DeviceId, IpAddr), (u64, u64, u64)> = HashMap::new();
        for record in sessions {
            let fact = record.fact;
            if fact.last_seen_at_ms < window.from || fact.last_seen_at_ms >= window.to {
                continue;
            }
            let total = fact.upload_bytes.saturating_add(fact.download_bytes);
            let (eff_app, _) = effective_application_id(
                &record.attribution.application_id,
                &record.attribution.protocol_id,
            );
            let entry = grouped
                .entry((fact.device_id, fact.key.client_ip))
                .or_insert((0, 0, 0));
            if eff_app == "unknown" {
                entry.0 = entry.0.saturating_add(total);
            }
            entry.1 = entry.1.saturating_add(total);
            entry.2 = entry.2.max(fact.last_seen_at_ms);
        }
        let mut rows: Vec<_> = grouped
            .into_iter()
            .filter(|(_, (unknown, total, _))| {
                *total >= 1_048_576 && unknown.saturating_mul(2) >= *total
            })
            .collect();
        rows.sort_unstable_by(|a, b| b.1.0.cmp(&a.1.0));
        rows.into_iter()
            .take(window.limit as usize)
            .map(
                |((device_id, client_ip), (unknown_bytes, total_bytes, time))| {
                    let meta = (device_id != DeviceId::UNIDENTIFIED)
                        .then(|| device_map.get(&device_id))
                        .flatten();
                    let name = meta.map_or_else(|| "Unknown client".to_owned(), |m| m.name.clone());
                    let client_ip_text = client_ip.to_string();
                    let ratio = (unknown_bytes as f64) / (total_bytes as f64);
                    let percent = ratio * 100.0;
                    let time = to_i64(time);
                    Insight {
                        id: format!(
                            "client-unknown-traffic-{client_ip_text}-{}-{}",
                            window.from, window.to
                        ),
                        category: "classification".to_owned(),
                        code: "classification.client_unknown_ratio_high".to_owned(),
                        severity: if ratio >= 0.8 {
                            InsightSeverity::Warning
                        } else {
                            InsightSeverity::Notice
                        },
                        time,
                        source: "classifier".to_owned(),
                        affected_client: Some(AffectedClient {
                            id: meta.map(|m| m.sqlite_id),
                            name: name.clone(),
                            mac: meta.map(|m| m.mac.clone()),
                            ip: Some(client_ip_text.clone()),
                        }),
                        params: json!({
                            "client": name,
                            "unknown_bytes": to_i64(unknown_bytes),
                            "total_bytes": to_i64(total_bytes),
                            "ratio": ratio,
                            "percent": format!("{percent:.1}"),
                        }),
                        evidence: json!({
                            "client_ip": client_ip_text,
                            "unknown_bytes": to_i64(unknown_bytes),
                            "total_bytes": to_i64(total_bytes),
                            "ratio": ratio,
                            "window_from": window.from,
                            "window_to": window.to,
                        }),
                        fingerprint: None,
                        status: None,
                        first_seen: Some(time),
                        last_seen: Some(time),
                        occurrences: Some(1),
                        confidence: Some(1.0),
                    }
                },
            )
            .collect()
    }

    fn encrypted_dns_insights(
        &self,
        sessions: &[FlowSessionRecord<'_>],
        device_map: &HashMap<DeviceId, DeviceInsightMeta>,
        window: InsightWindow,
    ) -> Result<Vec<Insight>, ApiError> {
        let mut candidates = Vec::new();
        for record in sessions {
            let fact = record.fact;
            if fact.last_seen_at_ms < window.from || fact.last_seen_at_ms >= window.to {
                continue;
            }
            let port = fact.key.remote_port;
            let remote_ip = fact.key.remote_ip.to_string();
            let provider = crate::insights::dns::encrypted_dns_provider(&remote_ip);
            if port != 853 && !(port == 443 && provider.is_some()) {
                continue;
            }
            let gateway = self.resolve(DictionaryKind::Gateway, fact.key.gateway_id.0)?;
            let flow_id = super::flows::session_id_string(&fact.key, gateway);
            candidates.push((fact.last_seen_at_ms, flow_id, record, remote_ip, provider));
        }
        candidates.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        Ok(candidates
            .into_iter()
            .take(window.limit as usize)
            .map(|(last_seen, flow_id, record, remote_ip, provider)| {
                let fact = record.fact;
                let port = i64::from(fact.key.remote_port);
                let rule = if port == 853 {
                    "dot_port_853"
                } else {
                    "known_doh_provider"
                };
                let protocol = if port == 853 { "DoT" } else { "DoH" };
                let provider_name = provider.unwrap_or(protocol);
                let meta = (fact.device_id != DeviceId::UNIDENTIFIED)
                    .then(|| device_map.get(&fact.device_id))
                    .flatten();
                let name = meta.map_or_else(|| "Unknown client".to_owned(), |m| m.name.clone());
                let time = to_i64(last_seen);
                let bytes = to_i64(fact.upload_bytes.saturating_add(fact.download_bytes));
                Insight {
                    id: format!("encrypted-dns-{flow_id}"),
                    category: "dns".to_owned(),
                    code: "dns.encrypted_dns_detected".to_owned(),
                    severity: InsightSeverity::Notice,
                    time,
                    source: "flow-rules".to_owned(),
                    affected_client: Some(AffectedClient {
                        id: meta.map(|m| m.sqlite_id),
                        name: name.clone(),
                        mac: meta.map(|m| m.mac.clone()),
                        ip: Some(fact.key.client_ip.to_string()),
                    }),
                    params: json!({
                        "name": name,
                        "client": name,
                        "remote_ip": remote_ip,
                        "remote_port": port,
                        "protocol": protocol,
                        "provider": provider_name,
                        "rule": rule,
                        "provider_or_rule": provider_name,
                    }),
                    evidence: json!({
                        "rule": rule,
                        "provider": provider,
                        "remote_ip": remote_ip,
                        "remote_port": port,
                        "protocol": protocol,
                        "observed_bytes": bytes,
                        "domain": Value::Null,
                        "domain_limit": "Encrypted DNS contents are not visible",
                    }),
                    fingerprint: None,
                    status: None,
                    first_seen: Some(time),
                    last_seen: Some(time),
                    occurrences: Some(1),
                    confidence: Some(1.0),
                }
            })
            .collect())
    }

    fn high_upload_insights(
        &self,
        device_map: &HashMap<DeviceId, DeviceInsightMeta>,
        window: InsightWindow,
        threshold_bytes: u64,
    ) -> Result<Vec<Insight>, ApiError> {
        let rollup = self.rollup(
            Some((to_i64(window.from), to_i64(window.to))),
            Dimension::Device,
            RollupProjection::default(),
        )?;
        let mut matched = Vec::new();
        for row in rollup.rows {
            let FactKey::Device(v2_id) = row.traffic.key else {
                unreachable!("device rollup returns device keys");
            };
            if v2_id == DeviceId::UNIDENTIFIED || row.traffic.upload_bytes < threshold_bytes {
                continue;
            }
            let Some(meta) = device_map.get(&v2_id) else {
                continue;
            };
            matched.push((
                row.traffic.upload_bytes,
                meta.sqlite_id,
                row.last_bucket_ms,
                meta,
            ));
        }
        matched.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        Ok(matched
            .into_iter()
            .map(|(upload_bytes, id, time, meta)| {
                let upload_i64 = to_i64(upload_bytes);
                Insight {
                    id: format!("high-upload-{id}-{}-{}", window.from, window.to),
                    category: "traffic".to_owned(),
                    code: "traffic.high_upload".to_owned(),
                    severity: InsightSeverity::Warning,
                    time,
                    source: "traffic-history".to_owned(),
                    affected_client: Some(AffectedClient {
                        id: Some(id),
                        name: meta.name.clone(),
                        mac: Some(meta.mac.clone()),
                        ip: meta.ip.clone(),
                    }),
                    params: json!({
                        "name": meta.name,
                        "client": meta.name,
                        "upload_bytes": upload_i64,
                        "bytes": upload_i64,
                        "tx_bytes": upload_i64,
                        "threshold_bytes": threshold_bytes,
                    }),
                    evidence: json!({
                        "upload_bytes": upload_i64,
                        "threshold_bytes": threshold_bytes,
                        "window_from": window.from,
                        "window_to": window.to,
                        "action": "observation_only",
                    }),
                    fingerprint: None,
                    status: None,
                    first_seen: Some(time),
                    last_seen: Some(time),
                    occurrences: Some(1),
                    confidence: Some(1.0),
                }
            })
            .collect())
    }

    fn client_spike_insights(
        &self,
        device_map: &HashMap<DeviceId, DeviceInsightMeta>,
        window: InsightWindow,
    ) -> Result<Vec<Insight>, ApiError> {
        let duration = window.to.saturating_sub(window.from);
        let baseline_from = window.from.saturating_sub(duration);
        let current = self.rollup(
            Some((to_i64(window.from), to_i64(window.to))),
            Dimension::Device,
            RollupProjection::default(),
        )?;
        let baseline = self.rollup(
            Some((to_i64(baseline_from), to_i64(window.from))),
            Dimension::Device,
            RollupProjection::default(),
        )?;
        let mut baseline_map = HashMap::new();
        for row in baseline.rows {
            if let FactKey::Device(id) = row.traffic.key {
                baseline_map.insert(
                    id,
                    row.traffic
                        .upload_bytes
                        .saturating_add(row.traffic.download_bytes),
                );
            }
        }
        let mut matched = Vec::new();
        for row in current.rows {
            let FactKey::Device(v2_id) = row.traffic.key else {
                continue;
            };
            if v2_id == DeviceId::UNIDENTIFIED {
                continue;
            }
            let current_bytes = row
                .traffic
                .upload_bytes
                .saturating_add(row.traffic.download_bytes);
            if current_bytes < 10_485_760 {
                continue;
            }
            let base_bytes = baseline_map.get(&v2_id).copied().unwrap_or(0);
            if base_bytes == 0 || current_bytes < base_bytes.saturating_mul(3) {
                continue;
            }
            let Some(meta) = device_map.get(&v2_id) else {
                continue;
            };
            matched.push((current_bytes, base_bytes, row.last_bucket_ms, meta));
        }
        matched.sort_unstable_by(|a, b| b.0.cmp(&a.0));
        Ok(matched
            .into_iter()
            .take(window.limit as usize)
            .map(|(current_bytes, baseline_bytes, time, meta)| {
                let multiplier = (current_bytes as f64) / (baseline_bytes as f64);
                Insight {
                    id: format!(
                        "client-spike-{}-{}-{}",
                        meta.sqlite_id, window.from, window.to
                    ),
                    category: "traffic".to_owned(),
                    code: "traffic.client_spike".to_owned(),
                    severity: if multiplier >= 5.0 {
                        InsightSeverity::Warning
                    } else {
                        InsightSeverity::Notice
                    },
                    time,
                    source: "traffic-history".to_owned(),
                    affected_client: Some(AffectedClient {
                        id: Some(meta.sqlite_id),
                        name: meta.name.clone(),
                        mac: Some(meta.mac.clone()),
                        ip: meta.ip.clone(),
                    }),
                    params: json!({
                        "name": meta.name,
                        "client": meta.name,
                        "bytes": to_i64(current_bytes),
                        "current_bytes": to_i64(current_bytes),
                        "baseline_bytes": to_i64(baseline_bytes),
                        "multiplier": format!("{multiplier:.1}"),
                        "ratio": format!("{multiplier:.1}x"),
                    }),
                    evidence: json!({
                        "current_bytes": to_i64(current_bytes),
                        "baseline_bytes": to_i64(baseline_bytes),
                        "multiplier": multiplier,
                        "window_from": window.from,
                        "window_to": window.to,
                    }),
                    fingerprint: None,
                    status: None,
                    first_seen: Some(time),
                    last_seen: Some(time),
                    occurrences: Some(1),
                    confidence: Some(1.0),
                }
            })
            .collect())
    }

    fn application_spike_insights(&self, window: InsightWindow) -> Result<Vec<Insight>, ApiError> {
        let duration = window.to.saturating_sub(window.from);
        let baseline_from = window.from.saturating_sub(duration);
        let current = self.rollup(
            Some((to_i64(window.from), to_i64(window.to))),
            Dimension::ApplicationProtocol,
            RollupProjection::default(),
        )?;
        let baseline = self.rollup(
            Some((to_i64(baseline_from), to_i64(window.from))),
            Dimension::ApplicationProtocol,
            RollupProjection::default(),
        )?;
        let mut baseline_map: HashMap<String, u64> = HashMap::new();
        for row in baseline.rows {
            let (app_id, _) = self.application_id(row.traffic.key)?;
            if app_id == "unknown" {
                continue;
            }
            let total = row
                .traffic
                .upload_bytes
                .saturating_add(row.traffic.download_bytes);
            *baseline_map.entry(app_id.into_owned()).or_default() += total;
        }
        let mut current_map: HashMap<String, (u64, i64)> = HashMap::new();
        for row in current.rows {
            let (app_id, _) = self.application_id(row.traffic.key)?;
            if app_id == "unknown" {
                continue;
            }
            let total = row
                .traffic
                .upload_bytes
                .saturating_add(row.traffic.download_bytes);
            let entry = current_map.entry(app_id.into_owned()).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(total);
            entry.1 = entry.1.max(row.last_bucket_ms);
        }
        let mut matched = Vec::new();
        for (app_id, (current_bytes, time)) in current_map {
            if current_bytes < 10_485_760 {
                continue;
            }
            let base_bytes = baseline_map.get(&app_id).copied().unwrap_or(0);
            if base_bytes == 0 || current_bytes < base_bytes.saturating_mul(3) {
                continue;
            }
            matched.push((current_bytes, base_bytes, time, app_id));
        }
        matched.sort_unstable_by(|a, b| b.0.cmp(&a.0));
        Ok(matched
            .into_iter()
            .take(window.limit as usize)
            .map(|(current_bytes, baseline_bytes, time, app_id)| {
                let multiplier = (current_bytes as f64) / (baseline_bytes as f64);
                Insight {
                    id: format!("app-spike-{app_id}-{}-{}", window.from, window.to),
                    category: "traffic".to_owned(),
                    code: "traffic.application_spike".to_owned(),
                    severity: if multiplier >= 5.0 {
                        InsightSeverity::Warning
                    } else {
                        InsightSeverity::Notice
                    },
                    time,
                    source: "traffic-history".to_owned(),
                    affected_client: None,
                    params: json!({
                        "application": app_id,
                        "application_name": app_id,
                        "bytes": to_i64(current_bytes),
                        "current_bytes": to_i64(current_bytes),
                        "baseline_bytes": to_i64(baseline_bytes),
                        "multiplier": format!("{multiplier:.1}"),
                        "ratio": format!("{multiplier:.1}x"),
                    }),
                    evidence: json!({
                        "application_id": app_id,
                        "current_bytes": to_i64(current_bytes),
                        "baseline_bytes": to_i64(baseline_bytes),
                        "multiplier": multiplier,
                        "window_from": window.from,
                        "window_to": window.to,
                    }),
                    fingerprint: None,
                    status: None,
                    first_seen: Some(time),
                    last_seen: Some(time),
                    occurrences: Some(1),
                    confidence: Some(1.0),
                }
            })
            .collect())
    }
}

fn device_client(
    device_id: DeviceId,
    client_ip: IpAddr,
    device_map: &HashMap<DeviceId, DeviceInsightMeta>,
    default_name: &str,
) -> (AffectedClient, String) {
    let meta = (device_id != DeviceId::UNIDENTIFIED)
        .then(|| device_map.get(&device_id))
        .flatten();
    let name = meta.map_or_else(|| default_name.to_owned(), |m| m.name.clone());
    (
        AffectedClient {
            id: meta.map(|m| m.sqlite_id),
            name: name.clone(),
            mac: meta.map(|m| m.mac.clone()),
            ip: Some(client_ip.to_string()),
        },
        name,
    )
}

fn fanout_spike_insights(
    sessions: &[FlowSessionRecord<'_>],
    device_map: &HashMap<DeviceId, DeviceInsightMeta>,
    window: InsightWindow,
) -> Vec<Insight> {
    let mut grouped: HashMap<(DeviceId, IpAddr), (HashSet<IpAddr>, u64)> = HashMap::new();
    for record in sessions {
        let fact = record.fact;
        if fact.last_seen_at_ms < window.from || fact.last_seen_at_ms >= window.to {
            continue;
        }
        let entry = grouped
            .entry((fact.device_id, fact.key.client_ip))
            .or_insert_with(|| (HashSet::new(), 0));
        entry.0.insert(fact.key.remote_ip);
        entry.1 = entry.1.max(fact.last_seen_at_ms);
    }
    let mut matched: Vec<_> = grouped
        .into_iter()
        .filter_map(|((device_id, client_ip), (dests, time))| {
            let count = dests.len() as u64;
            (count >= 50).then_some((count, device_id, client_ip, time))
        })
        .collect();
    matched.sort_unstable_by(|a, b| b.0.cmp(&a.0));
    matched
        .into_iter()
        .take(window.limit as usize)
        .map(|(dest_count, device_id, client_ip, time)| {
            let (affected_client, name) =
                device_client(device_id, client_ip, device_map, "Unknown client");
            let client_ip_text = client_ip.to_string();
            let time = to_i64(time);
            Insight {
                id: format!(
                    "fanout-spike-{client_ip_text}-{}-{}",
                    window.from, window.to
                ),
                category: "destination".to_owned(),
                code: "destination.fanout_spike".to_owned(),
                severity: if dest_count >= 100 {
                    InsightSeverity::Warning
                } else {
                    InsightSeverity::Notice
                },
                time,
                source: "flow-history".to_owned(),
                affected_client: Some(affected_client),
                params: json!({
                    "name": name,
                    "client": name,
                    "count": dest_count,
                    "destination_count": dest_count,
                }),
                evidence: json!({
                    "client_ip": client_ip_text,
                    "destination_count": dest_count,
                    "window_from": window.from,
                    "window_to": window.to,
                }),
                fingerprint: None,
                status: None,
                first_seen: Some(time),
                last_seen: Some(time),
                occurrences: Some(1),
                confidence: Some(1.0),
            }
        })
        .collect()
}

fn new_protocol_insights(
    sessions: &[FlowSessionRecord<'_>],
    window: InsightWindow,
) -> Vec<Insight> {
    let mut seen_before = HashSet::new();
    let mut latest_in_window: HashMap<&str, u64> = HashMap::new();
    for record in sessions {
        let proto = record.attribution.protocol_id.as_str();
        if proto.is_empty() || proto == "unknown" {
            continue;
        }
        let ts = record.fact.last_seen_at_ms;
        if ts < window.from {
            seen_before.insert(proto);
        } else if ts < window.to {
            let entry = latest_in_window.entry(proto).or_insert(0);
            *entry = (*entry).max(ts);
        }
    }
    let mut matched: Vec<_> = latest_in_window
        .into_iter()
        .filter(|(proto, _)| !seen_before.contains(proto))
        .collect();
    matched.sort_unstable_by(|a, b| b.1.cmp(&a.1));
    matched
        .into_iter()
        .take(window.limit as usize)
        .map(|(protocol_id, time)| {
            let time = to_i64(time);
            Insight {
                id: format!("new-protocol-{protocol_id}-{time}"),
                category: "protocol".to_owned(),
                code: "protocol.new_protocol".to_owned(),
                severity: InsightSeverity::Info,
                time,
                source: "classifier".to_owned(),
                affected_client: None,
                params: json!({
                    "protocol": protocol_id,
                    "protocol_name": protocol_id,
                }),
                evidence: json!({
                    "protocol_id": protocol_id,
                    "window_from": window.from,
                    "window_to": window.to,
                }),
                fingerprint: None,
                status: None,
                first_seen: Some(time),
                last_seen: Some(time),
                occurrences: Some(1),
                confidence: Some(1.0),
            }
        })
        .collect()
}

fn pt_tracker_correlation_insights(
    sessions: &[FlowSessionRecord<'_>],
    device_map: &HashMap<DeviceId, DeviceInsightMeta>,
    window: InsightWindow,
    budget: &SessionScanBudget,
) -> Result<Vec<Insight>, QueryError> {
    let in_window: Vec<_> = sessions
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            r.fact.last_seen_at_ms >= window.from && r.fact.last_seen_at_ms < window.to
        })
        .collect();
    let mut grouped: HashMap<(IpAddr, DeviceId), (HashSet<usize>, HashSet<usize>, u64)> =
        HashMap::new();
    for &(ti, tracker) in &in_window {
        if tracker.attribution.traffic_role != "tracker_service"
            || tracker.attribution.category_id != "p2p"
        {
            continue;
        }
        for &(pi, peer) in &in_window {
            budget.check_deadline()?;
            if ti == pi
                || peer.fact.key.client_ip != tracker.fact.key.client_ip
                || peer.attribution.protocol_id != "bittorrent"
                || tracker
                    .fact
                    .last_seen_at_ms
                    .abs_diff(peer.fact.last_seen_at_ms)
                    > PT_CORRELATION_WINDOW_MS
            {
                continue;
            }
            let dev = if tracker.fact.device_id != DeviceId::UNIDENTIFIED {
                tracker.fact.device_id
            } else {
                peer.fact.device_id
            };
            let entry = grouped
                .entry((tracker.fact.key.client_ip, dev))
                .or_insert_with(|| (HashSet::new(), HashSet::new(), 0));
            entry.0.insert(ti);
            entry.1.insert(pi);
            entry.2 = entry
                .2
                .max(tracker.fact.last_seen_at_ms.max(peer.fact.last_seen_at_ms));
        }
    }
    let mut rows: Vec<_> = grouped.into_iter().collect();
    rows.sort_unstable_by(|a, b| b.1.2.cmp(&a.1.2));
    Ok(rows
        .into_iter()
        .take(window.limit as usize)
        .map(|((client_ip, device_id), (trackers, peers, time))| {
            let tracker_bytes: u64 = trackers
                .iter()
                .map(|&i| sessions[i].fact.upload_bytes + sessions[i].fact.download_bytes)
                .sum();
            let peer_bytes: u64 = peers
                .iter()
                .map(|&i| sessions[i].fact.upload_bytes + sessions[i].fact.download_bytes)
                .sum();
            let (affected_client, name) =
                device_client(device_id, client_ip, device_map, "Unknown client");
            let time = to_i64(time);
            Insight {
                id: format!(
                    "pt-bittorrent-correlation-{client_ip}-{}-{}",
                    window.from, window.to
                ),
                category: "protocol".to_owned(),
                code: "protocol.p2p_tracker_correlation".to_owned(),
                severity: InsightSeverity::Notice,
                time,
                source: "classifier-correlation".to_owned(),
                affected_client: Some(affected_client),
                params: json!({
                    "name": name,
                    "client": name,
                    "tracker_flows": trackers.len(),
                    "peer_flows": peers.len(),
                }),
                evidence: json!({
                    "tracker_role": "tracker_service",
                    "tracker_class": "p2p",
                    "peer_protocol": "bittorrent",
                    "tracker_flows": trackers.len(),
                    "peer_flows": peers.len(),
                    "tracker_bytes": to_i64(tracker_bytes),
                    "peer_bytes": to_i64(peer_bytes),
                    "window_from": window.from,
                    "window_to": window.to,
                    "action": "observation_only",
                }),
                fingerprint: None,
                status: None,
                first_seen: Some(time),
                last_seen: Some(time),
                occurrences: Some(1),
                confidence: Some(1.0),
            }
        })
        .collect())
}

fn pair_correlation_groups<'a>(
    sessions: &'a [FlowSessionRecord<'a>],
    window: InsightWindow,
    budget: &SessionScanBudget,
    is_left: impl Fn(&FlowSessionRecord<'_>) -> bool,
    is_right: impl Fn(&FlowSessionRecord<'_>) -> bool,
) -> Result<
    Vec<(
        (IpAddr, IpAddr, DeviceId),
        HashSet<usize>,
        HashSet<usize>,
        u64,
    )>,
    QueryError,
> {
    let in_window: Vec<_> = sessions
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            r.fact.last_seen_at_ms >= window.from && r.fact.last_seen_at_ms < window.to
        })
        .collect();
    let mut grouped: HashMap<(IpAddr, IpAddr, DeviceId), (HashSet<usize>, HashSet<usize>, u64)> =
        HashMap::new();
    for &(li, left) in &in_window {
        if !is_left(left) {
            continue;
        }
        for &(ri, right) in &in_window {
            budget.check_deadline()?;
            if li == ri
                || left.fact.key.client_ip != right.fact.key.client_ip
                || left.fact.key.remote_ip != right.fact.key.remote_ip
                || !is_right(right)
                || left
                    .fact
                    .last_seen_at_ms
                    .abs_diff(right.fact.last_seen_at_ms)
                    > PT_CORRELATION_WINDOW_MS
            {
                continue;
            }
            let dev = if left.fact.device_id != DeviceId::UNIDENTIFIED {
                left.fact.device_id
            } else {
                right.fact.device_id
            };
            let entry = grouped
                .entry((left.fact.key.client_ip, left.fact.key.remote_ip, dev))
                .or_insert_with(|| (HashSet::new(), HashSet::new(), 0));
            entry.0.insert(li);
            entry.1.insert(ri);
            entry.2 = entry
                .2
                .max(left.fact.last_seen_at_ms.max(right.fact.last_seen_at_ms));
        }
    }
    let mut rows: Vec<_> = grouped
        .into_iter()
        .map(|(k, (l, r, t))| (k, l, r, t))
        .collect();
    rows.sort_unstable_by(|a, b| b.3.cmp(&a.3));
    rows.truncate(window.limit as usize);
    Ok(rows)
}

fn ike_esp_correlation_insights(
    sessions: &[FlowSessionRecord<'_>],
    device_map: &HashMap<DeviceId, DeviceInsightMeta>,
    window: InsightWindow,
    budget: &SessionScanBudget,
) -> Result<Vec<Insight>, QueryError> {
    Ok(pair_correlation_groups(
        sessions,
        window,
        budget,
        |r| r.attribution.protocol_id == "ike",
        |r| r.attribution.protocol_id == "ipsec_esp",
    )?
    .into_iter()
    .map(|((client_ip, remote_ip, device_id), ike, esp, time)| {
        let ike_bytes: u64 = ike
            .iter()
            .map(|&i| sessions[i].fact.upload_bytes + sessions[i].fact.download_bytes)
            .sum();
        let esp_bytes: u64 = esp
            .iter()
            .map(|&i| sessions[i].fact.upload_bytes + sessions[i].fact.download_bytes)
            .sum();
        let (affected_client, name) =
            device_client(device_id, client_ip, device_map, "Unknown client");
        let time = to_i64(time);
        Insight {
            id: format!(
                "ike-esp-correlation-{client_ip}-{remote_ip}-{}-{}",
                window.from, window.to
            ),
            category: "protocol".to_owned(),
            code: "protocol.ipsec_detected".to_owned(),
            severity: InsightSeverity::Notice,
            time,
            source: "classifier-correlation".to_owned(),
            affected_client: Some(affected_client),
            params: json!({
                "name": name,
                "client": name,
                "client_ip": client_ip.to_string(),
                "remote_ip": remote_ip.to_string(),
            }),
            evidence: json!({
                "remote_ip": remote_ip.to_string(),
                "ike_flows": ike.len(),
                "esp_flows": esp.len(),
                "ike_bytes": to_i64(ike_bytes),
                "esp_bytes": to_i64(esp_bytes),
            }),
            fingerprint: None,
            status: None,
            first_seen: Some(time),
            last_seen: Some(time),
            occurrences: Some(1),
            confidence: Some(1.0),
        }
    })
    .collect())
}

fn pptp_gre_correlation_insights(
    sessions: &[FlowSessionRecord<'_>],
    device_map: &HashMap<DeviceId, DeviceInsightMeta>,
    window: InsightWindow,
    budget: &SessionScanBudget,
) -> Result<Vec<Insight>, QueryError> {
    Ok(pair_correlation_groups(
        sessions,
        window,
        budget,
        |r| {
            r.attribution.protocol_id == "pptp"
                || (r.fact.key.protocol == 6 && r.fact.key.remote_port == 1723)
        },
        |r| r.attribution.protocol_id == "gre" || r.fact.key.protocol == 47,
    )?
    .into_iter()
    .map(|((client_ip, remote_ip, device_id), pptp, gre, time)| {
        let pptp_bytes: u64 = pptp
            .iter()
            .map(|&i| sessions[i].fact.upload_bytes + sessions[i].fact.download_bytes)
            .sum();
        let gre_bytes: u64 = gre
            .iter()
            .map(|&i| sessions[i].fact.upload_bytes + sessions[i].fact.download_bytes)
            .sum();
        let (affected_client, name) =
            device_client(device_id, client_ip, device_map, "Unknown client");
        let time = to_i64(time);
        Insight {
            id: format!(
                "pptp-gre-correlation-{client_ip}-{remote_ip}-{}-{}",
                window.from, window.to
            ),
            category: "protocol".to_owned(),
            code: "protocol.pptp_detected".to_owned(),
            severity: InsightSeverity::Notice,
            time,
            source: "classifier-correlation".to_owned(),
            affected_client: Some(affected_client),
            params: json!({
                "name": name,
                "client": name,
                "client_ip": client_ip.to_string(),
                "remote_ip": remote_ip.to_string(),
            }),
            evidence: json!({
                "remote_ip": remote_ip.to_string(),
                "pptp_flows": pptp.len(),
                "gre_flows": gre.len(),
                "pptp_bytes": to_i64(pptp_bytes),
                "gre_bytes": to_i64(gre_bytes),
            }),
            fingerprint: None,
            status: None,
            first_seen: Some(time),
            last_seen: Some(time),
            occurrences: Some(1),
            confidence: Some(1.0),
        }
    })
    .collect())
}

fn l2tp_ipsec_correlation_insights(
    sessions: &[FlowSessionRecord<'_>],
    device_map: &HashMap<DeviceId, DeviceInsightMeta>,
    window: InsightWindow,
    budget: &SessionScanBudget,
) -> Result<Vec<Insight>, QueryError> {
    Ok(pair_correlation_groups(
        sessions,
        window,
        budget,
        |r| {
            r.attribution.protocol_id == "l2tp"
                || (r.fact.key.protocol == 17 && r.fact.key.remote_port == 1701)
        },
        |r| {
            matches!(r.attribution.protocol_id.as_str(), "ike" | "ipsec_esp")
                || r.fact.key.protocol == 50
        },
    )?
    .into_iter()
    .map(|((client_ip, remote_ip, device_id), l2tp, ipsec, time)| {
        let ike_flows = ipsec
            .iter()
            .filter(|&&i| sessions[i].attribution.protocol_id == "ike")
            .count();
        let esp_flows = ipsec
            .iter()
            .filter(|&&i| {
                sessions[i].attribution.protocol_id == "ipsec_esp"
                    || sessions[i].fact.key.protocol == 50
            })
            .count();
        let l2tp_bytes: u64 = l2tp
            .iter()
            .map(|&i| sessions[i].fact.upload_bytes + sessions[i].fact.download_bytes)
            .sum();
        let ipsec_bytes: u64 = ipsec
            .iter()
            .map(|&i| sessions[i].fact.upload_bytes + sessions[i].fact.download_bytes)
            .sum();
        let (affected_client, name) =
            device_client(device_id, client_ip, device_map, "Unknown client");
        let time = to_i64(time);
        Insight {
            id: format!(
                "l2tp-ipsec-correlation-{client_ip}-{remote_ip}-{}-{}",
                window.from, window.to
            ),
            category: "protocol".to_owned(),
            code: "protocol.l2tp_ipsec_detected".to_owned(),
            severity: InsightSeverity::Notice,
            time,
            source: "classifier-correlation".to_owned(),
            affected_client: Some(affected_client),
            params: json!({
                "name": name,
                "client": name,
                "client_ip": client_ip.to_string(),
                "remote_ip": remote_ip.to_string(),
            }),
            evidence: json!({
                "remote_ip": remote_ip.to_string(),
                "l2tp_flows": l2tp.len(),
                "ike_flows": ike_flows,
                "esp_flows": esp_flows,
                "l2tp_bytes": to_i64(l2tp_bytes),
                "ipsec_bytes": to_i64(ipsec_bytes),
                "observed_time": time,
                "window_ms": PT_CORRELATION_WINDOW_MS,
            }),
            fingerprint: None,
            status: None,
            first_seen: Some(time),
            last_seen: Some(time),
            occurrences: Some(1),
            confidence: Some(1.0),
        }
    })
    .collect())
}
