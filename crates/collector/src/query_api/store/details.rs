use std::collections::{BTreeSet, HashMap, HashSet};
use std::io;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use netqmon_protocol::v1::FlowScope;
use netqmon_storage::engine::{
    ApplicationId, CategoryId, ClientAssociationRecord, DeviceId, DictionaryKind, GatewayId,
    ProtocolId, SessionDictMatch, SessionPageFilter,
};
use netqmon_storage::is_ip_literal_domain;
use netqmon_storage::query::{
    Dimension, FactKey, MAX_PAGE_END, QueryError, QueryPruning, RollupProjection, RollupRow,
    TimeWindow, chart_bucket_ms,
};

use super::*;
use crate::QueryContext;
use crate::query_api::settings::AuxiliaryFiles;
use crate::realtime::RealtimeSnapshot;

#[derive(Eq, Hash, Ord, PartialEq, PartialOrd)]
enum ClientAssociationKey {
    Application(String, String),
    Domain(String),
    Destination(IpAddr),
}

#[derive(Default)]
struct ClientAssociation {
    upload_bytes: u64,
    download_bytes: u64,
    packets: u64,
    flow_count: u64,
    first_seen: u64,
    last_seen: u64,
    last_bucket_ms: i64,
    confidence_sum: f64,
    domain: Option<String>,
    application: Option<String>,
}

fn association_total(lhs: u64, rhs: u64) -> Result<u64, QueryError> {
    lhs.checked_add(rhs).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "client association counter overflow",
        )
        .into()
    })
}

impl ClientAssociation {
    fn add_values(&mut self, record: &ClientAssociationRecord<'_>) -> Result<(), QueryError> {
        self.upload_bytes = association_total(self.upload_bytes, record.upload_bytes)?;
        self.download_bytes = association_total(self.download_bytes, record.download_bytes)?;
        self.packets = association_total(self.packets, record.packets)?;
        self.flow_count += 1;
        if self.first_seen == 0 || record.first_seen_at_ms < self.first_seen {
            self.first_seen = record.first_seen_at_ms;
        }
        self.last_seen = self.last_seen.max(record.last_seen_at_ms);
        self.confidence_sum += record.confidence;
        if record.domain.as_deref() > self.domain.as_deref() {
            self.domain = record.domain.map(ToOwned::to_owned);
        }
        if record.application_id != "unknown"
            && !record.application_id.is_empty()
            && self.application.as_deref() != Some(record.application_id)
        {
            self.application = Some(record.application_id.to_owned());
        }
        Ok(())
    }

    fn add_fact(
        &mut self,
        row: &netqmon_storage::query::FactRow,
        last_bucket_ms: i64,
    ) -> Result<(), QueryError> {
        self.upload_bytes = association_total(self.upload_bytes, row.upload_bytes)?;
        self.download_bytes = association_total(self.download_bytes, row.download_bytes)?;
        self.packets = association_total(self.packets, row.packets)?;
        self.flow_count = self.flow_count.saturating_add(row.flow_count);
        self.last_bucket_ms = self.last_bucket_ms.max(last_bucket_ms);
        Ok(())
    }

    fn add_group(&mut self, other: &Self) -> Result<(), QueryError> {
        self.upload_bytes = association_total(self.upload_bytes, other.upload_bytes)?;
        self.download_bytes = association_total(self.download_bytes, other.download_bytes)?;
        self.packets = association_total(self.packets, other.packets)?;
        self.flow_count = self.flow_count.saturating_add(other.flow_count);
        if self.first_seen == 0 || (other.first_seen > 0 && other.first_seen < self.first_seen) {
            self.first_seen = other.first_seen;
        }
        self.last_seen = self.last_seen.max(other.last_seen);
        self.last_bucket_ms = self.last_bucket_ms.max(other.last_bucket_ms);
        self.confidence_sum += other.confidence_sum;
        Ok(())
    }

    fn metrics_json(&self) -> Result<Value, ApiError> {
        Ok(json!({
            "upload_bytes": signed(self.upload_bytes)?,
            "download_bytes": signed(self.download_bytes)?,
            "packets": signed(self.packets)?,
            "flow_count": self.flow_count,
            "first_seen": (self.first_seen > 0).then_some(self.first_seen),
            "last_seen": (self.last_seen > 0).then_some(self.last_seen),
        }))
    }

    fn into_json(
        self,
        key: ClientAssociationKey,
        classifier: &crate::classifier::ClassifierHandle,
    ) -> Result<Value, ApiError> {
        let mut item = json!({
            "upload_bytes": signed(self.upload_bytes)?,
            "download_bytes": signed(self.download_bytes)?,
            "packets": signed(self.packets)?,
            "flow_count": self.flow_count,
            "last_seen": self.last_seen,
        });
        match key {
            ClientAssociationKey::Application(app, category) => {
                let metadata = classifier.application_metadata(&app);
                item["application_id"] = json!(app);
                item["name"] = json!(metadata.as_ref().map(|value| &value.name));
                item["category_id"] = json!(category);
                item["confidence"] = json!(self.confidence_sum / self.flow_count as f64);
                item["client_count"] = json!(1);
                item["icon"] = icon_json(metadata);
            }
            ClientAssociationKey::Domain(domain) => item["domain"] = json!(domain),
            ClientAssociationKey::Destination(ip) => {
                item["remote_ip"] = json!(ip.to_string());
                item["domain"] = json!(self.domain);
            }
        }
        Ok(item)
    }
}

#[derive(Clone, Debug, Default)]
struct DestinationLabel {
    domain: Option<String>,
    application: Option<String>,
}

#[derive(Default)]
struct DestinationLabelAccumulator {
    applications: HashMap<(IpAddr, String), (f64, u64)>,
    domains: HashMap<(IpAddr, String), u64>,
}

impl DestinationLabelAccumulator {
    fn add(&mut self, record: &ClientAssociationRecord<'_>) -> Result<(), QueryError> {
        let bytes = association_total(record.upload_bytes, record.download_bytes)?;
        let (application, _) = effective_application_id(record.application_id, record.protocol_id);
        if application != "unknown" {
            let confidence = record.confidence;
            let entry = self
                .applications
                .entry((record.remote_ip, application.into_owned()))
                .or_default();
            entry.0 = entry.0.max(confidence);
            entry.1 = association_total(entry.1, bytes)?;
        }
        if let Some(domain) = record
            .domain
            .filter(|domain| !domain.is_empty() && *domain != "unknown")
        {
            let entry = self
                .domains
                .entry((record.remote_ip, domain.to_owned()))
                .or_default();
            *entry = association_total(*entry, bytes)?;
        }
        Ok(())
    }

    fn finish(self) -> HashMap<IpAddr, DestinationLabel> {
        let mut applications: HashMap<IpAddr, (f64, u64, String)> = HashMap::new();
        for ((ip, application), (confidence, bytes)) in self.applications {
            let candidate = (confidence, bytes, application);
            applications
                .entry(ip)
                .and_modify(|current| {
                    if label_is_better(&candidate, current) {
                        *current = candidate.clone();
                    }
                })
                .or_insert(candidate);
        }
        let mut domains: HashMap<IpAddr, (u64, String)> = HashMap::new();
        for ((ip, domain), bytes) in self.domains {
            let candidate = (bytes, domain);
            domains
                .entry(ip)
                .and_modify(|current| {
                    if domain_label_is_better(&candidate, current) {
                        *current = candidate.clone();
                    }
                })
                .or_insert(candidate);
        }
        let ips: HashSet<IpAddr> = applications.keys().chain(domains.keys()).copied().collect();
        let mut labels = HashMap::with_capacity(ips.len());
        for ip in ips {
            labels.insert(
                ip,
                DestinationLabel {
                    application: applications
                        .get(&ip)
                        .map(|(_, _, application)| application.clone()),
                    domain: domains.get(&ip).map(|(_, domain)| domain.clone()),
                },
            );
        }
        labels
    }
}

/// Highest attribution confidence, then byte weight, then the stable id.
fn label_is_better(candidate: &(f64, u64, String), current: &(f64, u64, String)) -> bool {
    candidate
        .0
        .total_cmp(&current.0)
        .then_with(|| candidate.1.cmp(&current.1))
        .then_with(|| current.2.cmp(&candidate.2))
        .is_gt()
}

/// Highest byte weight, then the stable domain id.
fn domain_label_is_better(candidate: &(u64, String), current: &(u64, String)) -> bool {
    candidate
        .0
        .cmp(&current.0)
        .then_with(|| current.1.cmp(&candidate.1))
        .is_gt()
}

fn destination_item_json(
    ip: IpAddr,
    association: ClientAssociation,
    label: Option<&DestinationLabel>,
    geo: netqmon_geo::GeoRecord,
    classifier: &crate::classifier::ClassifierHandle,
) -> Result<Value, ApiError> {
    let application = label.and_then(|label| label.application.as_deref());
    let application_metadata = application.and_then(|id| classifier.application_metadata(id));
    let mut item = association.metrics_json()?;
    item["remote_ip"] = json!(ip.to_string());
    item["domain"] = json!(label.and_then(|label| label.domain.clone()));
    item["application"] = json!(application);
    item["application_name"] = json!(application_metadata.as_ref().map(|value| &value.name));
    item["client_count"] = json!(1);
    item["country_code"] = json!(geo.country_code);
    item["country_name"] = json!(geo.country_name);
    item["region"] = json!(geo.region);
    item["city"] = json!(geo.city);
    item["latitude"] = json!(geo.latitude);
    item["longitude"] = json!(geo.longitude);
    item["asn"] = json!(geo.asn);
    item["isp"] = json!(geo.organization);
    Ok(item)
}

fn port_item_json(
    protocol: u8,
    port: u16,
    association: ClientAssociation,
) -> Result<Value, ApiError> {
    let mut item = association.metrics_json()?;
    item["protocol"] = json!(protocol);
    item["port"] = json!(port);
    Ok(item)
}

struct SessionAssociations {
    applications: Value,
    domains: Value,
    destinations: Value,
    ports: Value,
    totals: ClientAssociation,
    labels: HashMap<IpAddr, DestinationLabel>,
    coverage: Value,
}

fn page_association_groups<K: Ord>(
    groups: HashMap<K, ClientAssociation>,
    page: Page,
) -> Result<(Vec<(K, ClientAssociation)>, ClientAssociation, u64), ApiError> {
    let mut groups: Vec<_> = groups
        .into_iter()
        .map(|(key, group)| {
            (
                u128::from(group.upload_bytes) + u128::from(group.download_bytes),
                key,
                group,
            )
        })
        .collect();
    sort_groups(&mut groups);
    let total_items = u64::try_from(groups.len()).unwrap_or(u64::MAX);
    let start = page.offset as usize;
    let end = start.saturating_add(page.limit as usize);
    let mut other = ClientAssociation::default();
    let mut selected = Vec::new();
    for (index, (_, key, group)) in groups.into_iter().enumerate() {
        if (start..end).contains(&index) {
            selected.push((key, group));
        } else {
            other.add_group(&group)?;
        }
    }
    Ok((selected, other, total_items))
}

#[allow(clippy::too_many_arguments)]
fn association_group_json(
    items: Vec<Value>,
    unknown: &ClientAssociation,
    other: &ClientAssociation,
    total: &ClientAssociation,
    total_items: u64,
    page_truncated: bool,
    partial: bool,
    basis: &str,
    coverage_ref: &str,
) -> Result<Value, ApiError> {
    Ok(json!({
        "items": items,
        "unattributed": {
            "unknown": unknown.metrics_json()?,
            "other": other.metrics_json()?,
        },
        "partial": partial,
        "truncated": page_truncated,
        "total": total.metrics_json()?,
        "total_items": total_items,
        "basis": basis,
        "coverage_ref": coverage_ref,
    }))
}

fn finalize_last_seen(group: &mut ClientAssociation, pruning: &QueryPruning) {
    group.last_seen = last_minute(group.last_bucket_ms, pruning)
        .and_then(|value| u64::try_from(value).ok())
        .unwrap_or(0);
}

fn rollup_coverage_json(requested: (u64, u64), precision: &Option<Value>) -> Value {
    let (complete, effective_from, effective_to) = match precision {
        None => (true, requested.0, requested.1),
        Some(value) => {
            if value["tier"].as_str() == Some("unavailable") {
                (false, requested.0, requested.1)
            } else {
                let from = value["effective_from"]
                    .as_i64()
                    .and_then(|value| u64::try_from(value).ok());
                let to = value["effective_to"]
                    .as_i64()
                    .and_then(|value| u64::try_from(value).ok());
                match (from, to) {
                    (Some(from), Some(to)) => (from <= requested.0 && to >= requested.1, from, to),
                    _ => (false, requested.0, requested.1),
                }
            }
        }
    };
    json!({
        "basis": "rollup_window",
        "requested": {"from": requested.0, "to": requested.1},
        "effective": {"from": effective_from, "to": effective_to},
        "complete": complete,
        "precision": precision,
    })
}

fn session_detail_loss_json(
    health: &netqmon_storage::engine::SessionStorageHealth,
    from: u64,
    to: u64,
) -> Value {
    let loss = &health.detail_loss;
    let overlaps_window = loss.rows > 0
        && loss.known
        && match (loss.first_ms, loss.last_ms) {
            (Some(first), Some(last)) => {
                u64::try_from(last).unwrap_or(0) >= from
                    && u64::try_from(first).unwrap_or(u64::MAX) < to
            }
            _ => true,
        };
    json!({
        "known": loss.known,
        "rows": loss.rows,
        "bytes": loss.bytes,
        "first_ms": loss.first_ms,
        "last_ms": loss.last_ms,
        "since_ms": loss.since_ms,
        "overlaps_window": overlaps_window,
    })
}

fn client_coverage_json(
    requested: (u64, u64),
    retained_from_ms: i64,
    health: &netqmon_storage::engine::SessionStorageHealth,
    stats: Option<&netqmon_storage::engine::SessionClientScanStats>,
    scan_partial: bool,
    page_truncated: bool,
) -> Value {
    let retained_from = u64::try_from(retained_from_ms.max(0)).unwrap_or(0);
    let effective_from = requested.0.max(retained_from).min(requested.1);
    let retention_clipped = effective_from > requested.0;
    let detail_loss = session_detail_loss_json(health, effective_from, requested.1);
    let detail_loss_overlaps = detail_loss["overlaps_window"].as_bool().unwrap_or(true);
    let confirmed_from = health
        .detail_loss
        .known
        .then_some(health.detail_loss.since_ms)
        .flatten()
        .and_then(|value| u64::try_from(value).ok());
    let history_unconfirmed = confirmed_from.is_none_or(|from| effective_from < from);
    let complete = health.detail_loss.known
        && !history_unconfirmed
        && !detail_loss_overlaps
        && !retention_clipped
        && !scan_partial;
    json!({
        "basis": "session_lifetime",
        "requested": {"from": requested.0, "to": requested.1},
        "effective": {"from": effective_from, "to": requested.1},
        "retained_from": retained_from,
        "retention_clipped": retention_clipped,
        "confirmed_from": confirmed_from,
        "history_unconfirmed": history_unconfirmed,
        "complete": complete,
        "scan_partial": scan_partial,
        "page_truncated": page_truncated,
        "rows_decoded": stats.map_or(0, |stats| stats.rows_decoded),
        "rows_matched": stats.map_or(0, |stats| stats.rows_matched),
        "parts_skipped": stats.map_or(0, |stats| stats.parts_skipped),
        "detail_loss": detail_loss,
    })
}

#[derive(Serialize)]
#[serde(untagged)]
enum OverviewRealtime<'a> {
    Summary(Value),
    Full(&'a RealtimeSnapshot),
}

#[derive(Serialize)]
struct OverviewData<'a> {
    gateway_status: &'static str,
    gateway: Option<Value>,
    realtime: OverviewRealtime<'a>,
    last_24_hours: Value,
    device_count: i64,
    application_count: i64,
}

pub(super) const OVERVIEW_TTL: Duration = Duration::from_secs(10);

#[derive(Clone, Copy)]
struct OverviewTotals {
    applications: i64,
    upload_24h: i64,
    download_24h: i64,
}

pub(super) struct CachedOverview {
    generation: (Option<u64>, Option<u64>),
    pub(super) started_at: Instant,
    totals: OverviewTotals,
}

#[derive(Default)]
pub(super) struct OverviewCache {
    pub(super) entry: Option<CachedOverview>,
    #[cfg(test)]
    pub(super) rollup_calls: usize,
}

/// Resolve a controller device id to its gateway and MAC address.
pub(crate) fn device_identity(
    connection: &Connection,
    sqlite_id: i64,
) -> Result<Option<(String, Vec<u8>)>, ApiError> {
    Ok(connection
        .query_row(
            "SELECT gateway_id, mac FROM devices WHERE id = ?1",
            [sqlite_id],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .optional()?)
}

impl StoreQueries {
    pub(crate) fn recognition_aggregate(
        &self,
        window: TimeWindow,
    ) -> Result<crate::cloud_reporting::snapshot::RecognitionAggregate, String> {
        crate::cloud_reporting::snapshot::local_aggregate(self, window)
    }

    fn overview_totals(&self, now: u64, started_at: Instant) -> Result<OverviewTotals, ApiError> {
        let generation = self.backend.query_generation()?;
        let mut cache = self.overview_cache.borrow_mut();
        if let Some(entry) = cache.entry.as_ref().filter(|entry| {
            entry.generation == generation
                && started_at.duration_since(entry.started_at) < OVERVIEW_TTL
        }) {
            return Ok(entry.totals);
        }
        cache.entry = None;

        #[cfg(test)]
        {
            cache.rollup_calls += 1;
        }
        let apps_rollup = self.rollup(
            None,
            Dimension::ApplicationProtocol,
            RollupProjection::default(),
        )?;
        let mut app_ids = HashSet::new();
        for row in apps_rollup.rows {
            let (app_id, _) = self.application_id(row.traffic.key)?;
            app_ids.insert(app_id.into_owned());
        }
        let applications = i64::try_from(app_ids.len()).unwrap_or(i64::MAX);

        let from_24h = to_i64(now.saturating_sub(DAY_MS));
        let to_24h = to_i64(now);
        #[cfg(test)]
        {
            cache.rollup_calls += 1;
        }
        let hist_rollup = self.rollup(
            Some((from_24h, to_24h)),
            Dimension::Total,
            RollupProjection::default(),
        )?;
        let mut upload_24h = 0_u64;
        let mut download_24h = 0_u64;
        for row in hist_rollup.rows {
            upload_24h = add(upload_24h, row.traffic.upload_bytes)?;
            download_24h = add(download_24h, row.traffic.download_bytes)?;
        }

        let totals = OverviewTotals {
            applications,
            upload_24h: signed(upload_24h)?,
            download_24h: signed(download_24h)?,
        };
        cache.entry = Some(CachedOverview {
            generation,
            started_at,
            totals,
        });
        Ok(totals)
    }

    pub(crate) fn overview(
        &self,
        inner: &QueryContext<'_>,
        snapshot: &RealtimeSnapshot,
        summary: bool,
    ) -> Response {
        let realtime = if summary {
            OverviewRealtime::Summary(snapshot.summary(true))
        } else {
            OverviewRealtime::Full(snapshot)
        };
        let result = (|| -> Result<OverviewData<'_>, ApiError> {
            let started_at = Instant::now();
            let now = now_ms();
            let offline_after_ms = gateway_offline_after_ms();
            let connection = inner.storage.connection();
            let devices: i64 = scalar(connection, "SELECT COUNT(*) FROM devices", [])?;

            let totals = self.overview_totals(now, started_at)?;

            let gateway = connection
                .query_row(
                    "SELECT id, name, agent_version, kernel_version, openwrt_version, last_seen
                     FROM gateways ORDER BY created_at LIMIT 1",
                    [],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, String>(3)?,
                            row.get::<_, String>(4)?,
                            row.get::<_, i64>(5)?,
                        ))
                    },
                )
                .optional()?;
            let gateway_status = gateway.as_ref().map_or("unenrolled", |gateway| {
                if now.saturating_sub(to_u64(gateway.5)) <= offline_after_ms {
                    "online"
                } else {
                    "offline"
                }
            });
            let capture_warning = capture_warning(gateway_status, snapshot);
            let gateway = gateway.map(|gateway| {
                let health = snapshot.gateway_health.as_ref();
                let record = crate::query_api::stored_gateway_public_address(
                    &inner.storage,
                    &gateway.0,
                );
                let (public_address, public_address_updated_at) =
                    crate::query_api::fresh_gateway_public_address(record);
                let (latitude, longitude) = public_address.as_deref().map_or((None, None), |address| {
                    crate::query_api::gateway_coordinates(inner.geo_provider.as_ref(), address)
                });
                json!({
                    "id": gateway.0,
                    "name": gateway.1,
                    "status": gateway_status,
                    "last_seen": gateway.5,
                    "public_address": public_address,
                    "public_address_updated_at": public_address_updated_at,
                    "latitude": latitude,
                    "longitude": longitude,
                    "agent_version": health.map_or(gateway.2.as_str(), |value| value.agent_version.as_str()),
                    "kernel_version": health.map_or(gateway.3.as_str(), |value| value.kernel_version.as_str()),
                    "openwrt_version": health.map_or(gateway.4.as_str(), |value| value.openwrt_version.as_str()),
                    "offloading_status": health.map_or("unknown", |value| value.hardware_flow_offload.as_str()),
                    "capture_interface": health.map_or("", |value| value.capture_interface.as_str()),
                    "capture_interfaces": health.map_or_else(Vec::new, |value| value.capture_interfaces.clone()),
                    "interface_counter_sanity": health.map_or("unknown", |value| value.interface_counter_sanity.as_str()),
                    "interface_delta_bytes": health.map_or(0, |value| value.interface_delta_bytes),
                    "flow_delta_bytes": health.map_or(0, |value| value.flow_delta_bytes),
                    "capture_warning": capture_warning,
                    "offline_after_ms": offline_after_ms,
                })
            });
            Ok(OverviewData {
                gateway_status,
                gateway,
                realtime,
                last_24_hours: json!({
                    "upload_bytes": totals.upload_24h,
                    "download_bytes": totals.download_24h,
                }),
                device_count: devices,
                application_count: totals.applications,
            })
        })();
        respond(result.map(|data| success(data, None, None)))
    }

    pub(super) fn client_detail_value(
        &self,
        inner: &QueryContext<'_>,
        id: i64,
    ) -> Result<Option<Value>, ApiError> {
        let connection = inner.storage.connection();
        let row = connection
            .query_row(
                "SELECT d.id, d.mac, COALESCE(d.display_name, d.hostname, ''), d.vendor,
                        COALESCE(d.device_type_override, d.device_type), d.os_family, d.model, d.identity_confidence,
                        COALESCE((SELECT json_group_array(json_object(
                            'source', e.source, 'field', e.field, 'value', e.value,
                            'confidence', e.confidence, 'first_seen', e.first_seen,
                            'last_seen', e.last_seen, 'hit_count', e.hit_count,
                            'metadata_json', e.metadata_json))
                          FROM device_evidence e WHERE e.gateway_id = d.gateway_id AND e.mac = d.mac), '[]'),
                        d.vendor_confidence, d.device_type_confidence, d.os_confidence,
                        d.model_confidence, d.private_mac, d.first_seen, d.last_seen,
                        d.device_type_override, d.gateway_id
                 FROM devices d WHERE d.id = ?1",
                [id],
                |row| {
                    let mac: Vec<u8> = row.get(1)?;
                    let gateway_id: String = row.get(17)?;
                    let client = json!({
                        "id": row.get::<_, i64>(0)?,
                        "mac": format_mac(&mac),
                        "name": row.get::<_, String>(2)?,
                        "vendor": row.get::<_, Option<String>>(3)?,
                        "identity": device_identity_json(row, 3)?,
                        "first_seen": row.get::<_, i64>(14)?,
                        "last_seen": row.get::<_, i64>(15)?,
                    });
                    Ok((client, gateway_id, mac))
                },
            )
            .optional()?;
        let Some((mut client, gateway_id, mac)) = row else {
            return Ok(None);
        };

        let (last_traffic_seen, upload_bytes, download_bytes, flow_count) =
            if let Some(traffic_device_id) = self.backend.device_id(&gateway_id, &mac) {
                let last_seen = self
                    .backend
                    .device_last_traffic_seen_one(traffic_device_id)?;
                let rollup = self.rollup(
                    None,
                    Dimension::Device,
                    RollupProjection {
                        device_id: Some(traffic_device_id),
                        ..RollupProjection::default()
                    },
                )?;
                let mut up = 0_u64;
                let mut down = 0_u64;
                let mut flows = 0_u64;
                for r in rollup.rows {
                    up = add(up, r.traffic.upload_bytes)?;
                    down = add(down, r.traffic.download_bytes)?;
                    flows = add(flows, r.traffic.flow_count)?;
                }
                (last_seen, signed(up)?, signed(down)?, signed(flows)?)
            } else {
                (None, 0, 0, 0)
            };
        client["last_traffic_seen"] = json!(last_traffic_seen);
        client["upload_bytes"] = json!(upload_bytes);
        client["download_bytes"] = json!(download_bytes);
        client["flow_count"] = json!(flow_count);

        let mut statement = connection.prepare_cached(
            "SELECT ip, ip_version, first_seen, last_seen, application_id,
                    application_confidence, application_source, application_last_seen
             FROM device_addresses
             WHERE device_id = ?1 ORDER BY last_seen DESC, hex(ip)",
        )?;
        let addresses = statement
            .query_map([id], |row| {
                let address: Vec<u8> = row.get(0)?;
                Ok(json!({
                    "ip": format_ip(&address),
                    "ip_version": row.get::<_, i64>(1)?,
                    "first_seen": row.get::<_, i64>(2)?,
                    "last_seen": row.get::<_, i64>(3)?,
                    "self_host_application": row.get::<_, Option<String>>(4)?.map(|application_id| json!({
                        "application_id": application_id,
                        "confidence": row.get::<_, f64>(5).unwrap_or(0.0),
                        "source": row.get::<_, Option<String>>(6).ok().flatten(),
                        "last_seen": row.get::<_, Option<i64>>(7).ok().flatten(),
                        "role": "server",
                    })),
                }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if addresses.len() == 1
            && let Some(application) = addresses[0].get("self_host_application")
            && !application.is_null()
        {
            client["self_host_application"] = application.clone();
        }
        Ok(Some(json!({ "client": client, "addresses": addresses })))
    }

    pub(crate) fn client_detail(&self, inner: &QueryContext<'_>, id: i64) -> Response {
        match self.client_detail_value(inner, id) {
            Ok(Some(value)) => api_ok(value),
            Ok(None) => api_error(StatusCode::NOT_FOUND, "not_found", "client was not found"),
            Err(error) => respond(Err(error)),
        }
    }

    pub(crate) fn client_detail_after_update(&self, inner: &QueryContext<'_>, id: i64) -> Response {
        match self.client_detail_value(inner, id) {
            Ok(Some(value)) => api_ok(value),
            Ok(None) => api_ok(json!({ "id": id })),
            Err(error) => respond(Err(error)),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn session_associations(
        &self,
        classifier: &crate::classifier::ClassifierHandle,
        geo_provider: &dyn netqmon_geo::GeoProvider,
        traffic_device_id: Option<DeviceId>,
        page: Page,
        window_u64: (u64, u64),
        scope_enum: Option<FlowScope>,
    ) -> Result<SessionAssociations, ApiError> {
        let health = self.backend.session_storage_health();
        let retained_from = self.backend.sessions_retained_from_ms()?;

        let mut applications = HashMap::<ClientAssociationKey, ClientAssociation>::new();
        let mut domains = HashMap::<ClientAssociationKey, ClientAssociation>::new();
        let mut destinations = HashMap::<ClientAssociationKey, ClientAssociation>::new();
        let mut ports = HashMap::<(u8, u16), ClientAssociation>::new();
        let mut unknown_applications = ClientAssociation::default();
        let mut unknown_domains = ClientAssociation::default();
        let mut unknown_destinations = ClientAssociation::default();
        let mut unknown_ports = ClientAssociation::default();
        let mut totals = ClientAssociation::default();
        let mut labels = DestinationLabelAccumulator::default();
        let mut scan_stats = None;

        if let Some(traffic_device_id) = traffic_device_id {
            let budget = self.engine.session_scan_budget();
            let scan = self.backend.visit_client_associations(
                &budget,
                window_u64,
                traffic_device_id,
                scope_enum,
                &mut |record| {
                    totals.add_values(&record)?;
                    labels.add(&record)?;
                    let (application, protocol_fallback) =
                        effective_application_id(record.application_id, record.protocol_id);
                    if application == "unknown" {
                        unknown_applications.add_values(&record)?;
                    } else {
                        let category = if protocol_fallback || record.category_id.is_empty() {
                            "unknown"
                        } else {
                            record.category_id
                        };
                        applications
                            .entry(ClientAssociationKey::Application(
                                application.into_owned(),
                                category.into(),
                            ))
                            .or_default()
                            .add_values(&record)?;
                    }
                    if let Some(domain) = record.domain.filter(|domain| {
                        // Legacy IP-literal domains are hidden and counted as
                        // unattributed, never dropped, so bytes stay conserved.
                        !domain.is_empty() && *domain != "unknown" && !is_ip_literal_domain(domain)
                    }) {
                        domains
                            .entry(ClientAssociationKey::Domain(domain.to_owned()))
                            .or_default()
                            .add_values(&record)?;
                    } else {
                        unknown_domains.add_values(&record)?;
                    }
                    if record.remote_ip.is_unspecified() {
                        unknown_destinations.add_values(&record)?;
                    } else {
                        destinations
                            .entry(ClientAssociationKey::Destination(record.remote_ip))
                            .or_default()
                            .add_values(&record)?;
                    }
                    if record.remote_port == 0 {
                        unknown_ports.add_values(&record)?;
                    } else {
                        ports
                            .entry((record.protocol, record.remote_port))
                            .or_default()
                            .add_values(&record)?;
                    }
                    Ok(())
                },
            );
            let truncated = match scan {
                Ok(stats) => {
                    #[cfg(test)]
                    self.last_client_scan.set(Some(stats));
                    scan_stats = Some(stats);
                    false
                }
                Err(QueryError::TimedOut | QueryError::Busy) => true,
                Err(error) => return Err(error.into()),
            };
            let partial = truncated;
            let (application_rows, other_applications, app_total_items) =
                page_association_groups(applications, page)?;
            let (domain_rows, other_domains, domain_total_items) =
                page_association_groups(domains, page)?;
            let (destination_rows, other_destinations, destination_total_items) =
                page_association_groups(destinations, page)?;
            let (port_rows, other_ports, port_total_items) = page_association_groups(ports, page)?;

            let application_items = application_rows
                .into_iter()
                .map(|(key, group)| group.into_json(key, classifier))
                .collect::<Result<Vec<_>, ApiError>>()?;
            let domain_items = domain_rows
                .into_iter()
                .map(|(key, group)| group.into_json(key, classifier))
                .collect::<Result<Vec<_>, ApiError>>()?;
            let labels = labels.finish();
            let destination_ips: Vec<IpAddr> = destination_rows
                .iter()
                .map(|(key, _)| match key {
                    ClientAssociationKey::Destination(ip) => *ip,
                    _ => unreachable!("destination group key"),
                })
                .collect();
            let mut geo_by_ip = self.lookup_geo_many(geo_provider, destination_ips, None);
            let destination_items = destination_rows
                .into_iter()
                .map(|(key, group)| match key {
                    ClientAssociationKey::Destination(ip) => Ok(destination_item_json(
                        ip,
                        group,
                        labels.get(&ip),
                        geo_by_ip.remove(&ip).unwrap_or_default(),
                        classifier,
                    )?),
                    _ => unreachable!("destination group key"),
                })
                .collect::<Result<Vec<_>, ApiError>>()?;
            let port_items = port_rows
                .into_iter()
                .map(|((protocol, port), group)| port_item_json(protocol, port, group))
                .collect::<Result<Vec<_>, ApiError>>()?;

            let page_end = page.offset.saturating_add(u64::from(page.limit));
            let page_truncated = app_total_items > page_end
                || domain_total_items > page_end
                || destination_total_items > page_end
                || port_total_items > page_end;
            let coverage = client_coverage_json(
                window_u64,
                retained_from,
                &health,
                scan_stats.as_ref(),
                partial,
                page_truncated,
            );
            return Ok(SessionAssociations {
                applications: association_group_json(
                    application_items,
                    &unknown_applications,
                    &other_applications,
                    &totals,
                    app_total_items,
                    app_total_items > page_end,
                    partial,
                    "session_lifetime",
                    "coverage.session",
                )?,
                domains: association_group_json(
                    domain_items,
                    &unknown_domains,
                    &other_domains,
                    &totals,
                    domain_total_items,
                    domain_total_items > page_end,
                    partial,
                    "session_lifetime",
                    "coverage.session",
                )?,
                destinations: association_group_json(
                    destination_items,
                    &unknown_destinations,
                    &other_destinations,
                    &totals,
                    destination_total_items,
                    destination_total_items > page_end,
                    partial,
                    "session_lifetime",
                    "coverage.session",
                )?,
                ports: association_group_json(
                    port_items,
                    &unknown_ports,
                    &other_ports,
                    &totals,
                    port_total_items,
                    port_total_items > page_end,
                    partial,
                    "session_lifetime",
                    "coverage.session",
                )?,
                totals,
                labels,
                coverage,
            });
        }

        let coverage = client_coverage_json(window_u64, retained_from, &health, None, false, false);
        Ok(SessionAssociations {
            applications: association_group_json(
                Vec::new(),
                &ClientAssociation::default(),
                &ClientAssociation::default(),
                &ClientAssociation::default(),
                0,
                false,
                false,
                "session_lifetime",
                "coverage.session",
            )?,
            domains: association_group_json(
                Vec::new(),
                &ClientAssociation::default(),
                &ClientAssociation::default(),
                &ClientAssociation::default(),
                0,
                false,
                false,
                "session_lifetime",
                "coverage.session",
            )?,
            destinations: association_group_json(
                Vec::new(),
                &ClientAssociation::default(),
                &ClientAssociation::default(),
                &ClientAssociation::default(),
                0,
                false,
                false,
                "session_lifetime",
                "coverage.session",
            )?,
            ports: association_group_json(
                Vec::new(),
                &ClientAssociation::default(),
                &ClientAssociation::default(),
                &ClientAssociation::default(),
                0,
                false,
                false,
                "session_lifetime",
                "coverage.session",
            )?,
            totals: ClientAssociation::default(),
            labels: HashMap::new(),
            coverage,
        })
    }

    fn rollup_total(
        &self,
        window: Option<(i64, i64)>,
        filter: RollupProjection,
    ) -> Result<(ClientAssociation, Option<Value>), ApiError> {
        let result = self.rollup(window, Dimension::Total, filter)?;
        let mut total = ClientAssociation::default();
        for row in &result.rows {
            total.add_fact(&row.traffic, row.last_bucket_ms)?;
        }
        finalize_last_seen(&mut total, &result.pruning);
        Ok((total, precision(&result.pruning, window)))
    }

    fn rollup_applications_group(
        &self,
        window: Option<(i64, i64)>,
        filter: RollupProjection,
        classifier: &crate::classifier::ClassifierHandle,
        page: Page,
        total: &ClientAssociation,
    ) -> Result<Value, ApiError> {
        let result = self.rollup(
            window,
            Dimension::ApplicationProtocol,
            RollupProjection {
                application_category: true,
                ..filter
            },
        )?;
        let mut groups = HashMap::<ClientAssociationKey, ClientAssociation>::new();
        let mut unknown = ClientAssociation::default();
        for row in result.rows {
            let (application, protocol_fallback) = self.application_id(row.traffic.key)?;
            if application == "unknown" {
                unknown.add_fact(&row.traffic, row.last_bucket_ms)?;
                continue;
            }
            let category = if protocol_fallback {
                "unknown".to_owned()
            } else {
                row.category.map_or_else(
                    || Ok::<_, ApiError>("unknown".to_owned()),
                    |id| Ok(self.resolve(DictionaryKind::Category, id.0)?.to_owned()),
                )?
            };
            groups
                .entry(ClientAssociationKey::Application(
                    application.into_owned(),
                    category,
                ))
                .or_default()
                .add_fact(&row.traffic, row.last_bucket_ms)?;
        }
        let (mut rows, mut other, total_items) = page_association_groups(groups, page)?;
        for (_, group) in &mut rows {
            finalize_last_seen(group, &result.pruning);
        }
        finalize_last_seen(&mut other, &result.pruning);
        finalize_last_seen(&mut unknown, &result.pruning);
        let items = rows
            .into_iter()
            .map(|(key, group)| group.into_json(key, classifier))
            .collect::<Result<Vec<_>, ApiError>>()?;
        let page_end = page.offset.saturating_add(u64::from(page.limit));
        association_group_json(
            items,
            &unknown,
            &other,
            total,
            total_items,
            total_items > page_end,
            false,
            "rollup_window",
            "coverage.rollup",
        )
    }

    fn rollup_domains_group(
        &self,
        window: Option<(i64, i64)>,
        filter: RollupProjection,
        classifier: &crate::classifier::ClassifierHandle,
        page: Page,
        total: &ClientAssociation,
    ) -> Result<Value, ApiError> {
        let result = self.rollup(window, Dimension::Domain, filter)?;
        let mut groups = HashMap::<ClientAssociationKey, ClientAssociation>::new();
        let mut unknown = ClientAssociation::default();
        for row in result.rows {
            let FactKey::Domain(id) = row.traffic.key else {
                unreachable!("domain rollup returns domain keys");
            };
            let domain = if id.0 == 0 {
                None
            } else {
                self.resolve(DictionaryKind::Domain, id.0)
                    .ok()
                    .filter(|domain| {
                        // Legacy rows may still hold an address in the Domain
                        // dictionary. Treat it as absent so its bytes land in
                        // the unattributed bucket instead of a fake domain.
                        !domain.is_empty() && *domain != "unknown" && !is_ip_literal_domain(domain)
                    })
            };
            if let Some(domain) = domain {
                groups
                    .entry(ClientAssociationKey::Domain(domain.to_owned()))
                    .or_default()
                    .add_fact(&row.traffic, row.last_bucket_ms)?;
            } else {
                unknown.add_fact(&row.traffic, row.last_bucket_ms)?;
            }
        }
        let (mut rows, mut other, total_items) = page_association_groups(groups, page)?;
        for (_, group) in &mut rows {
            finalize_last_seen(group, &result.pruning);
        }
        finalize_last_seen(&mut other, &result.pruning);
        finalize_last_seen(&mut unknown, &result.pruning);
        let items = rows
            .into_iter()
            .map(|(key, group)| group.into_json(key, classifier))
            .collect::<Result<Vec<_>, ApiError>>()?;
        let page_end = page.offset.saturating_add(u64::from(page.limit));
        association_group_json(
            items,
            &unknown,
            &other,
            total,
            total_items,
            total_items > page_end,
            false,
            "rollup_window",
            "coverage.rollup",
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn rollup_destinations_group(
        &self,
        window: Option<(i64, i64)>,
        filter: RollupProjection,
        classifier: &crate::classifier::ClassifierHandle,
        geo_provider: &dyn netqmon_geo::GeoProvider,
        session_labels: &HashMap<IpAddr, DestinationLabel>,
        page: Page,
        total: &ClientAssociation,
    ) -> Result<Value, ApiError> {
        let result = self.rollup(window, Dimension::Destination, filter)?;
        let mut groups = HashMap::<IpAddr, ClientAssociation>::new();
        let mut unknown = ClientAssociation::default();
        for row in result.rows {
            let ip = self.remote_ip(row.traffic.key)?;
            if ip.is_unspecified() {
                unknown.add_fact(&row.traffic, row.last_bucket_ms)?;
            } else {
                groups
                    .entry(ip)
                    .or_default()
                    .add_fact(&row.traffic, row.last_bucket_ms)?;
            }
        }
        let (mut rows, mut other, total_items) = page_association_groups(groups, page)?;
        for (_, group) in &mut rows {
            finalize_last_seen(group, &result.pruning);
        }
        finalize_last_seen(&mut other, &result.pruning);
        finalize_last_seen(&mut unknown, &result.pruning);
        let ips: Vec<IpAddr> = rows.iter().map(|(ip, _)| *ip).collect();
        let mut geo_by_ip = self.lookup_geo_many(geo_provider, ips, None);
        let items = rows
            .into_iter()
            .map(|(ip, group)| {
                destination_item_json(
                    ip,
                    group,
                    session_labels.get(&ip),
                    geo_by_ip.remove(&ip).unwrap_or_default(),
                    classifier,
                )
            })
            .collect::<Result<Vec<_>, ApiError>>()?;
        let page_end = page.offset.saturating_add(u64::from(page.limit));
        let mut group = association_group_json(
            items,
            &unknown,
            &other,
            total,
            total_items,
            total_items > page_end,
            false,
            "rollup_window",
            "coverage.rollup",
        )?;
        group["labels_basis"] = json!("session_lifetime");
        group["labels_coverage_ref"] = json!("coverage.session");
        Ok(group)
    }

    #[allow(clippy::too_many_lines)]
    pub(in crate::query_api) fn client_associations_v2(
        &self,
        classifier: &crate::classifier::ClassifierHandle,
        geo_provider: &dyn netqmon_geo::GeoProvider,
        identity: Option<&(String, Vec<u8>)>,
        page: Page,
        window_u64: (u64, u64),
        scope: Option<i64>,
    ) -> Result<Value, ApiError> {
        let (from, to) = window_u64;
        let window = Some((to_i64(from), to_i64(to)));
        let scope_enum = scope.map(|value| FlowScope::try_from(value as i32).unwrap());
        let traffic_device_id =
            identity.and_then(|(gateway_id, mac)| self.backend.device_id(gateway_id, mac));
        let session = self.session_associations(
            classifier,
            geo_provider,
            traffic_device_id,
            page,
            window_u64,
            scope_enum,
        )?;
        let Some(device) = traffic_device_id else {
            let empty = || {
                association_group_json(
                    Vec::new(),
                    &ClientAssociation::default(),
                    &ClientAssociation::default(),
                    &ClientAssociation::default(),
                    0,
                    false,
                    false,
                    "rollup_window",
                    "coverage.rollup",
                )
            };
            return Ok(json!({
                "contract": "client-associations-v2",
                "coverage": {
                    "rollup": rollup_coverage_json(window_u64, &None),
                    "session": session.coverage,
                },
                "applications": empty()?,
                "domains": empty()?,
                "destinations": empty()?,
                "ports": session.ports,
                "session": {
                    "applications": session.applications,
                    "domains": session.domains,
                    "destinations": session.destinations,
                },
                "totals": {
                    "rollup": ClientAssociation::default().metrics_json()?,
                    "session": session.totals.metrics_json()?,
                },
            }));
        };
        let base = RollupProjection {
            device_id: Some(device),
            scope: scope_enum,
            ..RollupProjection::default()
        };
        let (total, precision) = self.rollup_total(window, base)?;
        let applications =
            self.rollup_applications_group(window, base, classifier, page, &total)?;
        let domains = self.rollup_domains_group(window, base, classifier, page, &total)?;
        let destinations = self.rollup_destinations_group(
            window,
            base,
            classifier,
            geo_provider,
            &session.labels,
            page,
            &total,
        )?;
        Ok(json!({
            "contract": "client-associations-v2",
            "coverage": {
                "rollup": rollup_coverage_json(window_u64, &precision),
                "session": session.coverage,
            },
            "applications": applications,
            "domains": domains,
            "destinations": destinations,
            "ports": session.ports,
            "session": {
                "applications": session.applications,
                "domains": session.domains,
                "destinations": session.destinations,
            },
            "totals": {
                "rollup": total.metrics_json()?,
                "session": session.totals.metrics_json()?,
            },
        }))
    }

    #[allow(clippy::too_many_lines)]
    pub(in crate::query_api) fn client_flows_v2(
        &self,
        classifier: &crate::classifier::ClassifierHandle,
        identity: Option<&(String, Vec<u8>)>,
        page: Page,
        window_u64: (u64, u64),
        scope: Option<i64>,
    ) -> Result<Value, ApiError> {
        let health = self.backend.session_storage_health();
        let retained_from = self.backend.sessions_retained_from_ms()?;
        let scope_enum = scope.map(|value| FlowScope::try_from(value as i32).unwrap());
        let traffic_device_id =
            identity.and_then(|(gateway_id, mac)| self.backend.device_id(gateway_id, mac));
        let Some(traffic_device_id) = traffic_device_id else {
            return Ok(json!({
                "items": [],
                "coverage": client_coverage_json(
                    window_u64, retained_from, &health, None, false, false,
                ),
            }));
        };
        if page.limit == 0 {
            return Ok(json!({
                "items": [],
                "coverage": client_coverage_json(
                    window_u64, retained_from, &health, None, false, false,
                ),
            }));
        }
        let limit = page.limit as usize;
        let offset = page.offset as usize;
        if offset.saturating_add(limit) > MAX_PAGE_END as usize {
            return Err(QueryError::InvalidPlan(
                "client flows offset exceeds the page bound".into(),
            )
            .into());
        }
        let budget = self.engine.session_scan_budget();
        let mut scan_stats = None;
        let (records, scan_partial) = match self.backend.client_flow_page(
            &budget,
            window_u64,
            traffic_device_id,
            scope_enum,
            offset,
            limit,
        ) {
            Ok((records, stats)) => {
                #[cfg(test)]
                self.last_client_scan.set(Some(stats));
                scan_stats = Some(stats);
                (records, false)
            }
            Err(QueryError::TimedOut | QueryError::Busy) => (Vec::new(), true),
            Err(error) => return Err(error.into()),
        };
        let mut items = Vec::with_capacity(records.len());
        for record in &records {
            let record = record.as_record();
            let gateway = self.resolve(DictionaryKind::Gateway, record.fact.key.gateway_id.0)?;
            let session_id = super::flows::session_id_string(&record.fact.key, gateway);
            items.push(super::flows::client_flow_json(
                &session_id,
                record,
                classifier,
            ));
        }
        Ok(json!({
            "items": items,
            "coverage": client_coverage_json(
                window_u64,
                retained_from,
                &health,
                scan_stats.as_ref(),
                scan_partial,
                false,
            ),
        }))
    }

    #[allow(clippy::too_many_lines)]
    pub(in crate::query_api) fn client_related(
        &self,
        classifier: &crate::classifier::ClassifierHandle,
        identity: Option<&(String, Vec<u8>)>,
        relation: &str,
        page: Page,
        window_u64: (u64, u64),
        scope: Option<i64>,
    ) -> Response {
        if !matches!(
            relation,
            "traffic" | "applications" | "domains" | "destinations" | "flows" | "associations"
        ) {
            return api_error(
                StatusCode::NOT_FOUND,
                "not_found",
                "client relation was not found",
            );
        }
        let (from, to) = window_u64;
        let window = (to_i64(from), to_i64(to));
        let scope_enum = scope.map(|value| FlowScope::try_from(value as i32).unwrap());
        let result = (|| -> Result<Response, ApiError> {
            let traffic_device_id =
                identity.and_then(|(gateway_id, mac)| self.backend.device_id(gateway_id, mac));
            let Some(traffic_device_id) = traffic_device_id else {
                if relation == "traffic" {
                    let bucket_ms = to
                        .saturating_sub(from)
                        .div_ceil(180)
                        .max(60_000)
                        .div_ceil(60_000)
                        * 60_000;
                    return Ok(api_ok(json!({ "bucket_ms": bucket_ms, "points": [] })));
                }
                if relation == "associations" {
                    return Ok(api_ok(json!({
                        "applications": [],
                        "domains": [],
                        "destinations": [],
                    })));
                }
                return Ok(api_ok(json!([])));
            };
            let base_filter = RollupProjection {
                scope: scope_enum,
                device_id: Some(traffic_device_id),
                ..RollupProjection::default()
            };

            match relation {
                "traffic" => {
                    let requested = to_i64(
                        to.saturating_sub(from)
                            .div_ceil(180)
                            .max(60_000)
                            .div_ceil(60_000)
                            * 60_000,
                    );
                    let rollup = self.rollup(
                        Some(window),
                        Dimension::Total,
                        RollupProjection {
                            chart_bucket_ms: Some(requested),
                            ..base_filter
                        },
                    )?;
                    let mut points = rollup.rows;
                    points.sort_unstable_by_key(|row| row.chart_start_ms);
                    let bucket_ms = chart_bucket_ms(requested, &rollup.pruning.tiers);
                    let points: Vec<_> = points
                        .into_iter()
                        .map(|row| {
                            let mut point = metrics(&row.traffic);
                            point["timestamp"] = json!(row.chart_start_ms);
                            point
                        })
                        .collect();
                    Ok(success(
                        json!({ "bucket_ms": bucket_ms, "points": points }),
                        None,
                        precision(&rollup.pruning, Some(window)),
                    ))
                }
                "applications" | "domains" | "destinations" | "associations" => {
                    let budget = self.engine.session_scan_budget();
                    let mut applications =
                        HashMap::<ClientAssociationKey, ClientAssociation>::new();
                    let mut domains = HashMap::<ClientAssociationKey, ClientAssociation>::new();
                    let mut destinations =
                        HashMap::<ClientAssociationKey, ClientAssociation>::new();
                    let scan = self.backend.visit_client_associations(
                        &budget,
                        window_u64,
                        traffic_device_id,
                        scope_enum,
                        &mut |record| {
                            let application_key = {
                                let (application, protocol_fallback) = effective_application_id(
                                    record.application_id,
                                    record.protocol_id,
                                );
                                let category = if protocol_fallback || record.category_id.is_empty()
                                {
                                    "unknown"
                                } else {
                                    record.category_id
                                };
                                ClientAssociationKey::Application(
                                    application.into_owned(),
                                    category.into(),
                                )
                            };
                            applications
                                .entry(application_key)
                                .or_default()
                                .add_values(&record)?;
                            if let Some(domain) = record.domain.filter(|domain| !domain.is_empty())
                            {
                                domains
                                    .entry(ClientAssociationKey::Domain(domain.to_owned()))
                                    .or_default()
                                    .add_values(&record)?;
                            }
                            destinations
                                .entry(ClientAssociationKey::Destination(record.remote_ip))
                                .or_default()
                                .add_values(&record)?;
                            Ok(())
                        },
                    );
                    let truncated = match scan {
                        Ok(stats) => {
                            #[cfg(test)]
                            self.last_client_scan.set(Some(stats));
                            let _ = stats;
                            false
                        }
                        Err(QueryError::TimedOut | QueryError::Busy) => true,
                        Err(error) => return Err(error.into()),
                    };
                    let items = |groups: HashMap<ClientAssociationKey, ClientAssociation>| {
                        let mut groups: Vec<_> = groups
                            .into_iter()
                            .map(|(key, group)| {
                                (
                                    u128::from(group.upload_bytes)
                                        + u128::from(group.download_bytes),
                                    key,
                                    group,
                                )
                            })
                            .collect();
                        sort_groups(&mut groups);
                        groups
                            .into_iter()
                            .skip(page.offset as usize)
                            .take(page.limit as usize)
                            .map(|(_, key, group)| group.into_json(key, classifier))
                            .collect::<Result<Vec<_>, ApiError>>()
                    };
                    let data = match relation {
                        "applications" => json!(items(applications)?),
                        "domains" => json!(items(domains)?),
                        "destinations" => json!(items(destinations)?),
                        _ => json!({
                            "applications": items(applications)?,
                            "domains": items(domains)?,
                            "destinations": items(destinations)?,
                        }),
                    };
                    Ok(if truncated {
                        partial_ok(data)
                    } else {
                        api_ok(data)
                    })
                }
                "flows" => {
                    if page.limit == 0 {
                        return Ok(api_ok(json!([])));
                    }
                    let limit = page.limit as usize;
                    let offset = page.offset as usize;
                    if offset.saturating_add(limit) > MAX_PAGE_END as usize {
                        return Err(QueryError::InvalidPlan(
                            "client flows offset exceeds the page bound".into(),
                        )
                        .into());
                    }
                    let budget = self.engine.session_scan_budget();
                    let records = match self.backend.client_flow_page(
                        &budget,
                        window_u64,
                        traffic_device_id,
                        scope_enum,
                        offset,
                        limit,
                    ) {
                        Ok((records, stats)) => {
                            #[cfg(test)]
                            self.last_client_scan.set(Some(stats));
                            let _ = stats;
                            records
                        }
                        Err(QueryError::TimedOut | QueryError::Busy) => {
                            return Ok(partial_ok(json!([])));
                        }
                        Err(error) => return Err(error.into()),
                    };
                    let mut items = Vec::with_capacity(records.len());
                    for record in &records {
                        let record = record.as_record();
                        let gateway =
                            self.resolve(DictionaryKind::Gateway, record.fact.key.gateway_id.0)?;
                        let session_id = super::flows::session_id_string(&record.fact.key, gateway);
                        items.push(super::flows::client_flow_json(
                            &session_id,
                            record,
                            classifier,
                        ));
                    }
                    Ok(api_ok(json!(items)))
                }
                _ => unreachable!("validated client relation"),
            }
        })();
        respond(result)
    }

    fn resolve_application_filter(
        &self,
        id: &str,
        category: Option<&str>,
    ) -> Result<Option<(RollupProjection, bool)>, ApiError> {
        if id == "protocol-only" {
            return Ok(None);
        }
        if let Some(proto) = id.strip_prefix(PROTOCOL_APPLICATION_PREFIX) {
            if proto.is_empty() || proto == "unknown" {
                return Ok(None);
            }
            if category.is_some_and(|cat| cat != "unknown") {
                return Ok(None);
            }
            let Some(unknown_app) = self
                .backend
                .dictionary_id(DictionaryKind::Application, "unknown")
                .map(ApplicationId)
            else {
                return Ok(None);
            };
            let Some(proto_id) = self
                .backend
                .dictionary_id(DictionaryKind::Protocol, proto)
                .map(ProtocolId)
            else {
                return Ok(None);
            };
            return Ok(Some((
                RollupProjection {
                    application_id: Some(unknown_app),
                    protocol_id: Some(proto_id),
                    ..RollupProjection::default()
                },
                true,
            )));
        }
        let cat_id = match category {
            Some(cat) => {
                let Some(cid) = self
                    .backend
                    .dictionary_id(DictionaryKind::Category, cat)
                    .map(CategoryId)
                else {
                    return Ok(None);
                };
                Some(cid)
            }
            None => None,
        };
        if id == "unknown" {
            let (Some(unknown_app), Some(unknown_proto)) = (
                self.backend
                    .dictionary_id(DictionaryKind::Application, "unknown")
                    .map(ApplicationId),
                self.backend
                    .dictionary_id(DictionaryKind::Protocol, "unknown")
                    .map(ProtocolId),
            ) else {
                return Ok(None);
            };
            return Ok(Some((
                RollupProjection {
                    application_id: Some(unknown_app),
                    protocol_id: Some(unknown_proto),
                    category_id: cat_id,
                    ..RollupProjection::default()
                },
                false,
            )));
        }
        let Some(app_id) = self
            .backend
            .dictionary_id(DictionaryKind::Application, id)
            .map(ApplicationId)
        else {
            return Ok(None);
        };
        Ok(Some((
            RollupProjection {
                application_id: Some(app_id),
                category_id: cat_id,
                ..RollupProjection::default()
            },
            false,
        )))
    }

    fn unknown_or_zero_match(&self, kind: DictionaryKind) -> SessionDictMatch {
        SessionDictMatch::UnknownOrZero {
            unknown_id: self.backend.dictionary_id(kind, "unknown"),
            empty_id: self.backend.dictionary_id(kind, ""),
        }
    }

    fn resolve_application_page_filter(
        &self,
        id: &str,
        category: Option<&str>,
    ) -> Option<SessionPageFilter> {
        if id == "protocol-only" {
            return None;
        }
        if let Some(proto) = id.strip_prefix(PROTOCOL_APPLICATION_PREFIX) {
            if proto.is_empty() || proto == "unknown" {
                return None;
            }
            if category.is_some_and(|cat| cat != "unknown") {
                return None;
            }
            let proto_id = self
                .backend
                .dictionary_id(DictionaryKind::Protocol, proto)?;
            return Some(SessionPageFilter {
                application_id: Some(self.unknown_or_zero_match(DictionaryKind::Application)),
                protocol_id: Some(SessionDictMatch::Exact(proto_id)),
                category_id: None,
            });
        }
        let category_id = match category {
            None => None,
            Some("unknown") => Some(self.unknown_or_zero_match(DictionaryKind::Category)),
            Some(cat) => Some(SessionDictMatch::Exact(
                self.backend.dictionary_id(DictionaryKind::Category, cat)?,
            )),
        };
        if id == "unknown" {
            return Some(SessionPageFilter {
                application_id: Some(self.unknown_or_zero_match(DictionaryKind::Application)),
                protocol_id: Some(self.unknown_or_zero_match(DictionaryKind::Protocol)),
                category_id,
            });
        }
        let app_id = self
            .backend
            .dictionary_id(DictionaryKind::Application, id)?;
        Some(SessionPageFilter {
            application_id: Some(SessionDictMatch::Exact(app_id)),
            protocol_id: None,
            category_id,
        })
    }

    fn application_detail_classification(
        &self,
        id: &str,
        category: &str,
        window: Option<(i64, i64)>,
    ) -> Result<(f64, String), ApiError> {
        let summary = self
            .backend
            .application_classification(id, Some(category))?;
        if let Some(entry) = summary.filter(|entry| {
            window.is_none_or(|(from, to)| {
                let ts = to_i64(entry.last_seen_at_ms);
                from <= ts && ts < to
            })
        }) {
            return Ok((entry.confidence, entry.reason));
        }
        if let Some((from, to)) = window
            && let Some(page_filter) = self.resolve_application_page_filter(id, Some(category))
            && let Some(latest) = self
                .backend
                .session_page_filtered(
                    &self.engine.session_scan_budget(),
                    Some((to_u64(from.max(0)), to_u64(to.max(0)))),
                    None,
                    true,
                    1,
                    page_filter,
                )?
                .into_iter()
                .next()
        {
            let reason = if latest.attribution.reason.is_empty() {
                "no matching rule".to_owned()
            } else {
                latest.attribution.reason
            };
            return Ok((latest.attribution.confidence, reason));
        }
        Ok((0.0, "no matching rule".to_owned()))
    }

    pub(crate) fn application_detail(
        &self,
        inner: &QueryContext<'_>,
        id: &str,
        category: Option<&str>,
        window: Option<(i64, i64)>,
    ) -> Response {
        let zero_payload = || {
            api_ok(json!({
                "application_id": id,
                "category_id": category.unwrap_or("unknown"),
                "upload_bytes": 0,
                "download_bytes": 0,
                "packets": 0,
                "flow_count": 0,
                "last_seen": 0,
                "client_count": 0,
                "domain_count": 0,
                "destination_count": 0,
                "confidence": 0.0,
                "classifier_reason": "no matching rule",
                "organization_id": "unknown",
                "name": null,
                "organization_name": null,
                "icon": null,
                "observed_protocols": [],
            }))
        };
        let result = (|| -> Result<Response, ApiError> {
            let Some((projection, _)) = self.resolve_application_filter(id, category)? else {
                return Ok(if window.is_some() {
                    zero_payload()
                } else {
                    api_error(
                        StatusCode::NOT_FOUND,
                        "not_found",
                        "application was not found",
                    )
                });
            };
            let rollup = self.rollup(
                window,
                Dimension::ApplicationProtocol,
                RollupProjection {
                    application_category: true,
                    chart_bucket_ms: None,
                    ..projection
                },
            )?;
            let mut grouped: HashMap<String, RollupRow> = HashMap::new();
            for row in rollup.rows {
                let (eff_app, proto_fallback) = self.application_id(row.traffic.key)?;
                if eff_app != id {
                    continue;
                }
                let eff_cat = if proto_fallback {
                    "unknown"
                } else {
                    self.resolve(DictionaryKind::Category, row.category.unwrap().0)?
                };
                if category.is_some_and(|c| eff_cat != c) {
                    continue;
                }
                match grouped.entry(eff_cat.to_owned()) {
                    std::collections::hash_map::Entry::Occupied(mut entry) => {
                        let prev = entry.get_mut();
                        add_metrics(&mut prev.traffic, &row.traffic)?;
                        prev.last_bucket_ms = prev.last_bucket_ms.max(row.last_bucket_ms);
                    }
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        entry.insert(row);
                    }
                }
            }
            let Some((matched_category, matched_row)) =
                grouped
                    .into_iter()
                    .max_by(|(cat_a, row_a), (cat_b, row_b)| {
                        bytes(&row_a.traffic)
                            .cmp(&bytes(&row_b.traffic))
                            .then_with(|| cat_b.cmp(cat_a))
                    })
            else {
                return Ok(if window.is_some() {
                    zero_payload()
                } else {
                    api_error(
                        StatusCode::NOT_FOUND,
                        "not_found",
                        "application was not found",
                    )
                });
            };

            let matched_projection = self
                .resolve_application_filter(id, Some(&matched_category))?
                .map_or(projection, |(proj, _)| proj);
            let totals_projection = RollupProjection {
                chart_bucket_ms: None,
                ..matched_projection.clone()
            };
            let device_rollup =
                self.rollup(window, Dimension::Device, totals_projection.clone())?;
            let client_count = device_rollup
                .rows
                .iter()
                .filter(|row| !matches!(row.traffic.key, FactKey::Device(DeviceId::UNIDENTIFIED)))
                .count() as u64;

            let domain_rollup =
                self.rollup(window, Dimension::Domain, totals_projection.clone())?;
            let mut domain_count = 0_u64;
            for row in &domain_rollup.rows {
                let FactKey::Domain(dom_id) = row.traffic.key else {
                    unreachable!("domain rollup returns domain keys");
                };
                if dom_id.0 != 0 {
                    let domain = self.resolve(DictionaryKind::Domain, dom_id.0)?;
                    if !domain.is_empty() && !is_ip_literal_domain(domain) {
                        domain_count += 1;
                    }
                }
            }

            let destination_rollup =
                self.rollup(window, Dimension::Destination, totals_projection.clone())?;
            let destination_count = destination_rollup.rows.len() as u64;

            let protocol_rollup = self.rollup(window, Dimension::Protocol, totals_projection)?;
            let mut protocol_counts: HashMap<&str, i64> = HashMap::new();
            for row in &protocol_rollup.rows {
                let FactKey::Protocol(proto_id) = row.traffic.key else {
                    unreachable!("protocol rollup returns protocol keys");
                };
                let proto = self.resolve(DictionaryKind::Protocol, proto_id.0)?;
                let proto = if proto.is_empty() { "unknown" } else { proto };
                *protocol_counts.entry(proto).or_default() += signed(row.traffic.flow_count)?;
            }
            let mut observed_protocols: Vec<_> = protocol_counts.into_iter().collect();
            observed_protocols.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
            let observed_protocols: Vec<_> = observed_protocols
                .into_iter()
                .map(|(proto, flows)| json!({ "id": proto, "flows": flows }))
                .collect();

            let is_special_unknown = matches!(id, "unknown" | "protocol-only")
                || id.starts_with(PROTOCOL_APPLICATION_PREFIX);
            let organization_id = if is_special_unknown {
                "unknown".to_owned()
            } else {
                let app_orgs = self.backend.application_organizations()?;
                self.backend
                    .dictionary_id(DictionaryKind::Application, id)
                    .and_then(|app_id| app_orgs.get(&ApplicationId(app_id)))
                    .and_then(|org_id| self.backend.resolve(DictionaryKind::Organization, org_id.0))
                    .filter(|org| !org.is_empty() && *org != "unknown")
                    .map(ToOwned::to_owned)
                    .or_else(|| {
                        inner
                            .classifier
                            .application_metadata(id)
                            .and_then(|meta| meta.organization_id)
                            .filter(|org| !org.is_empty() && org != "unknown")
                    })
                    .unwrap_or_else(|| "unknown".to_owned())
            };
            let application_metadata = inner.classifier.application_metadata(id);
            let organization_metadata = (organization_id != "unknown")
                .then(|| inner.classifier.organization_metadata(&organization_id))
                .flatten();
            let (confidence, classifier_reason) =
                self.application_detail_classification(id, &matched_category, window)?;

            let value = json!({
                "application_id": id,
                "category_id": matched_category,
                "upload_bytes": signed(matched_row.traffic.upload_bytes)?,
                "download_bytes": signed(matched_row.traffic.download_bytes)?,
                "packets": signed(matched_row.traffic.packets)?,
                "flow_count": signed(matched_row.traffic.flow_count)?,
                "last_seen": last_minute(matched_row.last_bucket_ms, &rollup.pruning),
                "name": application_metadata.as_ref().map(|m| m.name.clone()),
                "client_count": i64::try_from(client_count).unwrap_or(i64::MAX),
                "domain_count": i64::try_from(domain_count).unwrap_or(i64::MAX),
                "destination_count": i64::try_from(destination_count).unwrap_or(i64::MAX),
                "confidence": confidence,
                "classifier_reason": classifier_reason,
                "organization_id": organization_id,
                "organization_name": organization_metadata.as_ref().map(|m| m.name.clone()),
                "observed_protocols": observed_protocols,
                "icon": icon_json(application_metadata),
            });
            Ok(success(value, None, precision(&rollup.pruning, window)))
        })();
        respond(result)
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::query_api) fn application_related(
        &self,
        inner: &QueryContext<'_>,
        id: &str,
        category: Option<&str>,
        relation: &str,
        page: Page,
        window_u64: (u64, u64),
        include_all: bool,
    ) -> Response {
        if !matches!(
            relation,
            "traffic" | "clients" | "domains" | "destinations" | "flows"
        ) {
            return api_error(
                StatusCode::NOT_FOUND,
                "not_found",
                "application relation was not found",
            );
        }
        let (from, to) = window_u64;
        let window = (to_i64(from), to_i64(to));
        let result = (|| -> Result<Response, ApiError> {
            let Some((projection, _)) = self.resolve_application_filter(id, category)? else {
                if relation == "traffic" {
                    let bucket_ms = to
                        .saturating_sub(from)
                        .div_ceil(180)
                        .max(60_000)
                        .div_ceil(60_000)
                        * 60_000;
                    return Ok(api_ok(json!({ "bucket_ms": bucket_ms, "points": [] })));
                }
                return Ok(api_ok(json!([])));
            };
            match relation {
                "traffic" => {
                    let requested = to_i64(
                        to.saturating_sub(from)
                            .div_ceil(180)
                            .max(60_000)
                            .div_ceil(60_000)
                            * 60_000,
                    );
                    let rollup = self.rollup(
                        Some(window),
                        Dimension::Total,
                        RollupProjection {
                            chart_bucket_ms: Some(requested),
                            ..projection
                        },
                    )?;
                    let mut points = rollup.rows;
                    points.sort_unstable_by_key(|row| row.chart_start_ms);
                    let bucket_ms = chart_bucket_ms(requested, &rollup.pruning.tiers);
                    let points: Vec<_> = points
                        .into_iter()
                        .map(|row| {
                            let mut point = metrics(&row.traffic);
                            point["timestamp"] = json!(row.chart_start_ms);
                            point
                        })
                        .collect();
                    Ok(success(
                        json!({ "bucket_ms": bucket_ms, "points": points }),
                        None,
                        precision(&rollup.pruning, Some(window)),
                    ))
                }
                "clients" => {
                    let rollup = self.rollup(Some(window), Dimension::Device, projection)?;
                    let connection = inner.storage.connection();
                    let mut stmt = connection.prepare(
                        "SELECT d.id, d.mac, COALESCE(d.display_name, d.hostname, ''), d.vendor,
                                COALESCE(d.device_type_override, d.device_type), d.os_family, d.model, d.identity_confidence,
                                COALESCE((SELECT json_group_array(json_object(
                                    'source', e.source, 'field', e.field, 'value', e.value,
                                    'confidence', e.confidence, 'first_seen', e.first_seen,
                                    'last_seen', e.last_seen, 'hit_count', e.hit_count,
                                    'metadata_json', e.metadata_json))
                                  FROM device_evidence e WHERE e.gateway_id = d.gateway_id AND e.mac = d.mac), '[]'),
                                d.vendor_confidence, d.device_type_confidence, d.os_confidence,
                                d.model_confidence, d.private_mac, d.last_seen, d.device_type_override
                         FROM devices d WHERE d.gateway_id = ?1 AND d.mac = ?2",
                    )?;
                    let mut groups = Vec::new();
                    for row in rollup.rows {
                        let FactKey::Device(traffic_device_id) = row.traffic.key else {
                            unreachable!("device rollup returns device keys");
                        };
                        if traffic_device_id == DeviceId::UNIDENTIFIED {
                            continue;
                        }
                        let Some((gateway, mac)) = self.backend.device_identity(traffic_device_id)
                        else {
                            continue;
                        };
                        let Some((sqlite_id, item)) = stmt
                            .query_row(params![gateway, mac.as_slice()], |drow| {
                                let d_id: i64 = drow.get(0)?;
                                let d_mac: Vec<u8> = drow.get(1)?;
                                Ok((
                                    d_id,
                                    json!({
                                        "id": d_id,
                                        "mac": format_mac(&d_mac),
                                        "name": drow.get::<_, String>(2)?,
                                        "vendor": drow.get::<_, Option<String>>(3)?,
                                        "identity": device_identity_json(drow, 3)?,
                                        "last_seen": drow.get::<_, i64>(14)?,
                                        "upload_bytes": signed(row.traffic.upload_bytes).unwrap_or(0),
                                        "download_bytes": signed(row.traffic.download_bytes).unwrap_or(0),
                                        "flow_count": signed(row.traffic.flow_count).unwrap_or(0),
                                    }),
                                ))
                            })
                            .optional()?
                        else {
                            continue;
                        };
                        groups.push((bytes(&row.traffic), sqlite_id, item));
                    }
                    sort_groups(&mut groups);
                    let items: Vec<_> = groups
                        .into_iter()
                        .skip(page.offset as usize)
                        .take(page.limit as usize)
                        .map(|(_, _, item)| item)
                        .collect();
                    Ok(success(
                        json!(items),
                        None,
                        precision(&rollup.pruning, Some(window)),
                    ))
                }
                "domains" => {
                    let rollup = self.rollup(Some(window), Dimension::Domain, projection)?;
                    let mut groups = Vec::new();
                    for row in rollup.rows {
                        let FactKey::Domain(dom_id) = row.traffic.key else {
                            unreachable!("domain rollup returns domain keys");
                        };
                        if dom_id.0 == 0 {
                            continue;
                        }
                        let domain = self.resolve(DictionaryKind::Domain, dom_id.0)?;
                        if domain.is_empty() || domain == "unknown" || is_ip_literal_domain(domain)
                        {
                            continue;
                        }
                        let mut item = metrics(&row.traffic);
                        item["domain"] = json!(domain);
                        item["last_seen"] = json!(last_minute(row.last_bucket_ms, &rollup.pruning));
                        groups.push((bytes(&row.traffic), domain.to_owned(), item));
                    }
                    sort_groups(&mut groups);
                    let iter = groups.into_iter().skip(page.offset as usize);
                    let items: Vec<_> = if include_all {
                        iter.map(|(_, _, item)| item).collect()
                    } else {
                        iter.take(page.limit as usize)
                            .map(|(_, _, item)| item)
                            .collect()
                    };
                    Ok(success(
                        json!(items),
                        None,
                        precision(&rollup.pruning, Some(window)),
                    ))
                }
                "destinations" => {
                    let rollup = self.rollup(Some(window), Dimension::Destination, projection)?;
                    let mut groups = rollup
                        .rows
                        .into_iter()
                        .map(|row| {
                            let ip = self.remote_ip(row.traffic.key)?;
                            Ok((bytes(&row.traffic), ip_bytes(ip), (ip, row)))
                        })
                        .collect::<Result<Vec<_>, ApiError>>()?;
                    sort_groups(&mut groups);
                    let iter = groups.into_iter().skip(page.offset as usize);
                    let page_rows: Vec<_> = if include_all {
                        iter.map(|(_, _, pair)| pair).collect()
                    } else {
                        iter.take(page.limit as usize)
                            .map(|(_, _, pair)| pair)
                            .collect()
                    };
                    let ips: Vec<IpAddr> = page_rows.iter().map(|(ip, _)| *ip).collect();
                    let metadata_by_ip = self.backend.destination_metadata(&ips)?;
                    let items = page_rows
                        .into_iter()
                        .map(|(ip, row)| {
                            let domain =
                                metadata_by_ip.get(&ip).and_then(|meta| meta.domain.clone());
                            Ok(json!({
                                "remote_ip": ip.to_string(),
                                "domain": domain,
                                "upload_bytes": signed(row.traffic.upload_bytes)?,
                                "download_bytes": signed(row.traffic.download_bytes)?,
                                "packets": signed(row.traffic.packets)?,
                                "flow_count": signed(row.traffic.flow_count)?,
                                "last_seen": last_minute(row.last_bucket_ms, &rollup.pruning),
                            }))
                        })
                        .collect::<Result<Vec<_>, ApiError>>()?;
                    Ok(success(
                        json!(items),
                        None,
                        precision(&rollup.pruning, Some(window)),
                    ))
                }
                "flows" => {
                    let application_metadata = inner.classifier.application_metadata(id);
                    let application_name = application_metadata
                        .as_ref()
                        .map(|metadata| metadata.name.clone());
                    let application_icon = icon_json(application_metadata);
                    let page_end = (page.offset as usize).saturating_add(page.limit as usize);
                    if page.limit == 0 || page_end == 0 {
                        return Ok(api_ok(json!([])));
                    }
                    let Some(page_filter) = self.resolve_application_page_filter(id, category)
                    else {
                        return Ok(api_ok(json!([])));
                    };
                    let budget = self.engine.session_scan_budget();
                    let page_rows = self.backend.session_page_filtered(
                        &budget,
                        Some((from, to)),
                        None,
                        true,
                        page_end,
                        page_filter,
                    )?;
                    let mut items = Vec::with_capacity(page.limit as usize);
                    for owned in page_rows
                        .into_iter()
                        .skip(page.offset as usize)
                        .take(page.limit as usize)
                    {
                        let record = owned.as_record();
                        let fact = record.fact;
                        let gateway =
                            self.resolve(DictionaryKind::Gateway, fact.key.gateway_id.0)?;
                        let session_id = super::flows::session_id_string(&fact.key, gateway);
                        items.push(super::flows::application_flow_json(
                            &session_id,
                            record,
                            id,
                            &application_name,
                            &application_icon,
                        ));
                    }
                    budget.check_deadline()?;
                    Ok(api_ok(json!(items)))
                }
                _ => unreachable!("validated application relation"),
            }
        })();
        respond(result)
    }

    pub(crate) fn prepare_diagnostics(
        &self,
        inner: &QueryContext<'_>,
        topology: Option<crate::realtime::TopologySummarySnapshot>,
        sampling: Value,
        files: AuxiliaryFiles<'_>,
    ) -> Result<DiagnosticsPlan, Response> {
        let result = (|| -> Result<DiagnosticsPlan, ApiError> {
            let budget = self.engine.session_scan_budget();
            let counts = self.backend.session_counts_summary_with_budget(&budget)?;
            let cached = self
                .diagnostics_cache
                .borrow()
                .as_ref()
                .filter(|(at, _, _, _, _)| at.elapsed() < Duration::from_secs(50))
                .map(|(_, count, groups, truncated, coverage)| {
                    (*count, groups.clone(), *truncated, *coverage)
                });
            if let Some((session_records, groups, truncated, coverage_from)) = cached {
                let response = self.finish_diagnostics_inner(
                    inner,
                    files,
                    topology,
                    sampling,
                    counts,
                    &budget,
                    session_records,
                    groups,
                    truncated,
                    coverage_from,
                    true,
                    0,
                    0,
                );
                return Ok(DiagnosticsPlan::Ready(response));
            }
            let now = now_ms();
            let scan = self.backend.prepare_diagnostics_scan(
                TimeWindow {
                    from_ms: 0,
                    to_ms: i64::MAX,
                },
                TimeWindow {
                    from_ms: to_i64(now.saturating_sub(DAY_MS)),
                    to_ms: to_i64(now.saturating_add(1)),
                },
                &budget,
            )?;
            Ok(DiagnosticsPlan::Scan {
                counts,
                budget,
                scan,
            })
        })();
        result.map_err(|error| respond(Err(error)))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn finish_diagnostics(
        &self,
        inner: &QueryContext<'_>,
        files: AuxiliaryFiles<'_>,
        topology: Option<crate::realtime::TopologySummarySnapshot>,
        sampling: Value,
        counts: netqmon_storage::engine::SessionCountsSummary,
        budget: &netqmon_storage::query::SessionScanBudget,
        session_records: u64,
        summary: netqmon_storage::engine::RecognitionSessionSummary,
        unique_ms: u64,
        recognition_ms: u64,
    ) -> Response {
        self.finish_diagnostics_inner(
            inner,
            files,
            topology,
            sampling,
            counts,
            budget,
            session_records,
            summary.groups,
            summary.recognition_truncated,
            summary.coverage_from,
            false,
            unique_ms,
            recognition_ms,
        )
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn finish_diagnostics_inner(
        &self,
        inner: &QueryContext<'_>,
        files: AuxiliaryFiles<'_>,
        topology: Option<crate::realtime::TopologySummarySnapshot>,
        sampling: Value,
        counts: netqmon_storage::engine::SessionCountsSummary,
        budget: &netqmon_storage::query::SessionScanBudget,
        session_records: u64,
        recognition_groups: Vec<netqmon_storage::engine::RecognitionSessionGroup>,
        recognition_truncated: bool,
        coverage_from: u64,
        cache_hit: bool,
        unique_ms: u64,
        recognition_ms: u64,
    ) -> Response {
        let result = (|| -> Result<Value, ApiError> {
            tracing::debug!(
                phase = "diagnostics_scan",
                cache_hit,
                unique_ms,
                recognition_ms,
            );
            let active_flows = counts.hot_active;
            let now = now_ms();
            let since = now.saturating_sub(DAY_MS);
            let db_size = inner
                .storage
                .database_size_bytes()
                .map_err(io::Error::other)?;
            let retention = inner
                .storage
                .load_retention_policy()
                .map_err(io::Error::other)?;
            let connection = inner.storage.connection();

            let mut total_recent = 0_u64;
            let mut unknown_recent = 0_u64;
            let groups_to_cache = recognition_groups.clone();
            let assemble_started = Instant::now();
            let mut flow_rows = Vec::with_capacity(recognition_groups.len());
            for group in recognition_groups {
                budget.check_deadline()?;
                if group.count == 0 {
                    continue;
                }
                let app_id = if group.application_id.0 == 0 {
                    "unknown"
                } else {
                    self.resolve(DictionaryKind::Application, group.application_id.0)?
                };
                let proto_id = if group.protocol_id.0 == 0 {
                    "unknown"
                } else {
                    self.resolve(DictionaryKind::Protocol, group.protocol_id.0)?
                };
                let domain = (group.domain_id.0 != 0)
                    .then(|| self.resolve(DictionaryKind::Domain, group.domain_id.0))
                    .transpose()?
                    .filter(|domain| !is_ip_literal_domain(domain));
                total_recent += group.count;
                let (eff_app, _) = effective_application_id(app_id, proto_id);
                if eff_app == "unknown" {
                    unknown_recent += group.count;
                }
                let mut evidence_entries = Vec::new();
                if group.has_domain_application_evidence {
                    evidence_entries.push(json!({ "type": "domain_application" }));
                }
                if group.has_ndpi_application_evidence {
                    evidence_entries.push(json!({ "type": "ndpi_application" }));
                }
                for unmatched in group.unmatched_ndpi {
                    evidence_entries.push(json!({
                        "type": "unmatched_ndpi_application",
                        "value": unmatched,
                    }));
                }
                let evidence_json =
                    serde_json::to_string(&evidence_entries).unwrap_or_else(|_| "[]".to_owned());
                flow_rows.push(json!({
                    "application_id": app_id,
                    "protocol_id": proto_id,
                    "domain": domain,
                    "classification_evidence_json": evidence_json,
                    "count": group.count,
                }));
            }
            #[allow(clippy::cast_precision_loss)]
            let unknown_ratio = if total_recent == 0 {
                0.0
            } else {
                unknown_recent as f64 / total_recent as f64
            };
            let device_rows = crate::recognition_diagnostics::query_device_rows(connection)
                .map_err(io::Error::other)?;
            let mut recognition =
                crate::recognition_diagnostics::summarize(&device_rows, &flow_rows, since);
            recognition["traffic"]["recognition_truncated"] = json!(recognition_truncated);
            recognition["traffic"]["coverage_from"] = json!(coverage_from);
            tracing::debug!(
                phase = "diagnostics_assemble",
                assemble_ms = assemble_started.elapsed().as_millis() as u64
            );
            if !recognition_truncated && !cache_hit {
                *self.diagnostics_cache.borrow_mut() = Some((
                    Instant::now(),
                    session_records,
                    groups_to_cache,
                    false,
                    coverage_from,
                ));
            }

            let (sqlite, sqlite_bytes) = if inner.storage.backend_name() == "sqlite" {
                let (page_size, free_pages): (i64, i64) = connection
                    .query_row(
                        "SELECT (SELECT page_size FROM pragma_page_size), (SELECT freelist_count FROM pragma_freelist_count)",
                        [],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    ?;
                let file_sizes = connection
                    .path()
                    .filter(|p| !p.is_empty() && *p != ":memory:")
                    .map(|path| {
                        let mut wal_path = std::ffi::OsString::from(path);
                        wal_path.push("-wal");
                        let mut shm_path = std::ffi::OsString::from(path);
                        shm_path.push("-shm");
                        (
                            std::fs::metadata(path).ok().map(|m| m.len()),
                            std::fs::metadata(wal_path).ok().map(|m| m.len()),
                            std::fs::metadata(shm_path).ok().map(|m| m.len()),
                        )
                    });
                let fallback_sqlite = u64::try_from(db_size).unwrap_or(0);
                let total_sqlite = file_sizes.map_or(fallback_sqlite, |(db, wal, shm)| {
                    db.unwrap_or(fallback_sqlite)
                        .saturating_add(wal.unwrap_or(0))
                        .saturating_add(shm.unwrap_or(0))
                });
                (
                    Some(json!({
                        "page_size_bytes": page_size,
                        "freelist_pages": free_pages,
                        "database_file_bytes": file_sizes.and_then(|sizes| sizes.0),
                        "wal_file_bytes": file_sizes.and_then(|sizes| sizes.1),
                    })),
                    total_sqlite,
                )
            } else {
                (None, u64::try_from(db_size).unwrap_or(0))
            };
            let traffic_disk = self.backend.disk_usage()?;
            let parquet_bytes = traffic_disk.parquet_bytes();
            let (policy, quality) = files.sizes(connection.path().map(std::path::Path::new));
            let control_plane = sqlite_bytes;
            let sqlite_bytes = control_plane
                .saturating_add(policy.unwrap_or_default())
                .saturating_add(quality.unwrap_or_default());
            let storage_usage = json!({
                "control_plane_bytes": control_plane,
                "policy_bytes": policy,
                "quality_bytes": quality,
                "sqlite_bytes": sqlite_bytes,
                "parquet_bytes": parquet_bytes,
                "traffic_archive_bytes": traffic_disk.traffic_archive_bytes,
                "session_archive_bytes": traffic_disk.session_archive_bytes,
                "contrib_archive_bytes": traffic_disk.contrib_archive_bytes,
                "journal_bytes": traffic_disk.journal_bytes,
                "total_bytes": sqlite_bytes.saturating_add(traffic_disk.total_bytes()),
            });

            let gateway = connection
                .query_row(
                    "SELECT id, name, agent_version, kernel_version, openwrt_version, last_seen
                     FROM gateways ORDER BY created_at LIMIT 1",
                    [],
                    |row| {
                        Ok(json!({
                            "id": row.get::<_, String>(0)?,
                            "name": row.get::<_, String>(1)?,
                            "agent_version": row.get::<_, String>(2)?,
                            "kernel_version": row.get::<_, String>(3)?,
                            "openwrt_version": row.get::<_, String>(4)?,
                            "last_seen": row.get::<_, i64>(5)?,
                        }))
                    },
                )
                .optional()?;

            budget.check_deadline()?;
            Ok(json!({
                "collector_version": env!("CARGO_PKG_VERSION"),
                "db_backend": "local",
                "db_size_bytes": db_size,
                "storage_usage": storage_usage,
                "sqlite": sqlite,
                "gateway": gateway,
                "active_flows": active_flows,
                "session_records": session_records,
                "unknown_ratio": unknown_ratio,
                "retention": {
                    "flow_sessions_days": retention.flow_sessions_days,
                    "dns_days": retention.dns_days,
                    "minute_days": retention.minute_days,
                    "hour_days": retention.hour_days,
                    "day_days": retention.day_days,
                },
                "geo_enabled": inner.geo_provider.is_enabled(),
                "classification": inner.classifier.diagnostics(),
                "classifier_manager": classifier_manager_status(),
                "sampling": sampling,
                "recognition": recognition,
                "topology": topology,
            }))
        })();
        respond(result.map(api_ok))
    }

    pub(crate) fn policy_named_ids(
        &self,
        gateway_id: &str,
        kind: &str,
    ) -> Result<BTreeSet<String>, String> {
        let Some(gw_id) = self
            .backend
            .dictionary_id(DictionaryKind::Gateway, gateway_id)
            .map(GatewayId)
        else {
            return Ok(BTreeSet::new());
        };
        let rollup = self
            .rollup(
                None,
                Dimension::ApplicationProtocol,
                RollupProjection {
                    gateway_id: Some(gw_id),
                    application_category: true,
                    ..RollupProjection::default()
                },
            )
            .map_err(|error| match error {
                ApiError::Query(e) => e.to_string(),
                ApiError::Metadata(e) => e.to_string(),
            })?;
        let mut ids = BTreeSet::new();
        for row in rollup.rows {
            let (eff_app, proto_fallback) = self
                .application_id(row.traffic.key)
                .map_err(|error| format!("{error:?}"))?;
            let id = match kind {
                "applications" => {
                    if proto_fallback {
                        continue;
                    }
                    eff_app.into_owned()
                }
                "categories" => {
                    if proto_fallback {
                        continue;
                    }
                    self.resolve(DictionaryKind::Category, row.category.unwrap().0)
                        .map_err(|error| format!("{error:?}"))?
                        .to_owned()
                }
                _ => return Err("unsupported option kind".to_owned()),
            };
            if crate::policy::is_named_selector(&id) {
                ids.insert(id);
            }
        }
        Ok(ids)
    }

    pub(crate) fn policy_application_categories(
        &self,
        gateway_id: &str,
    ) -> Result<HashMap<String, HashSet<String>>, String> {
        let Some(gw_id) = self
            .backend
            .dictionary_id(DictionaryKind::Gateway, gateway_id)
            .map(GatewayId)
        else {
            return Ok(HashMap::new());
        };
        let rollup = self
            .rollup(
                None,
                Dimension::ApplicationProtocol,
                RollupProjection {
                    gateway_id: Some(gw_id),
                    application_category: true,
                    ..RollupProjection::default()
                },
            )
            .map_err(|error| match error {
                ApiError::Query(e) => e.to_string(),
                ApiError::Metadata(e) => e.to_string(),
            })?;
        let mut map = HashMap::<String, HashSet<String>>::new();
        for row in rollup.rows {
            let (eff_app, proto_fallback) = self
                .application_id(row.traffic.key)
                .map_err(|error| format!("{error:?}"))?;
            if proto_fallback || !crate::policy::is_named_selector(&eff_app) {
                continue;
            }
            let eff_cat = self
                .resolve(DictionaryKind::Category, row.category.unwrap().0)
                .map_err(|error| format!("{error:?}"))?;
            if crate::policy::is_named_selector(eff_cat) {
                map.entry(eff_app.into_owned())
                    .or_default()
                    .insert(eff_cat.to_owned());
            }
        }
        Ok(map)
    }

    pub(crate) fn policy_known_selectors(
        &self,
        gateway_id: &str,
        applications: &[String],
        categories: &[String],
    ) -> Result<(HashSet<String>, HashSet<String>), String> {
        let Some(gw_id) = self
            .backend
            .dictionary_id(DictionaryKind::Gateway, gateway_id)
            .map(GatewayId)
        else {
            return Ok((HashSet::new(), HashSet::new()));
        };
        if applications.is_empty() && categories.is_empty() {
            return Ok((HashSet::new(), HashSet::new()));
        }
        let wanted_apps: HashSet<&str> = applications.iter().map(String::as_str).collect();
        let wanted_cats: HashSet<&str> = categories.iter().map(String::as_str).collect();
        let rollup = self
            .rollup(
                None,
                Dimension::ApplicationProtocol,
                RollupProjection {
                    gateway_id: Some(gw_id),
                    application_category: true,
                    ..RollupProjection::default()
                },
            )
            .map_err(|error| format!("{error:?}"))?;
        let mut known_apps = HashSet::new();
        let mut known_cats = HashSet::new();
        for row in rollup.rows {
            let (eff_app, proto_fallback) = self
                .application_id(row.traffic.key)
                .map_err(|error| format!("{error:?}"))?;
            if !proto_fallback && wanted_apps.contains(eff_app.as_ref()) {
                known_apps.insert(eff_app.into_owned());
            }
            let eff_cat = if proto_fallback {
                "unknown"
            } else {
                self.resolve(DictionaryKind::Category, row.category.unwrap().0)
                    .map_err(|error| format!("{error:?}"))?
            };
            if wanted_cats.contains(eff_cat) {
                known_cats.insert(eff_cat.to_owned());
            }
        }
        Ok((known_apps, known_cats))
    }
}

pub(crate) enum DiagnosticsPlan {
    Ready(Response),
    Scan {
        counts: netqmon_storage::engine::SessionCountsSummary,
        budget: netqmon_storage::query::SessionScanBudget,
        scan: netqmon_storage::engine::DiagnosticsColdScan,
    },
}

pub(crate) fn serve_result<T, E: From<QueryError>>(
    queries: &Mutex<StoreQueries>,
    endpoint: impl FnOnce(&StoreQueries) -> Result<T, E>,
) -> Result<T, E> {
    let queries = lock_for_query(queries)?;
    endpoint(&queries)
}

#[cfg(test)]
mod coverage_tests {
    use netqmon_storage::engine::{SessionDetailLossView, SessionStorageHealth};

    use super::*;

    const DAY: u64 = 86_400_000;

    fn health() -> SessionStorageHealth {
        SessionStorageHealth::default()
    }

    #[test]
    fn retention_clips_the_requested_window_instead_of_claiming_complete_statistics() {
        let to = 7 * DAY;
        let requested = (0, to);
        let coverage = client_coverage_json(
            requested,
            i64::try_from(to - DAY).unwrap(),
            &health(),
            None,
            false,
            false,
        );
        assert_eq!(coverage["requested"]["from"], 0);
        assert_eq!(coverage["effective"]["from"], to - DAY);
        assert_eq!(coverage["retention_clipped"], true);
        assert_eq!(coverage["complete"], false);
        assert_eq!(coverage["history_unconfirmed"], true);
        assert_eq!(coverage["confirmed_from"], Value::Null);
        assert_eq!(coverage["detail_loss"]["known"], false);
    }

    #[test]
    fn detail_loss_overlap_and_partial_scan_are_distinct_reasons() {
        let requested = (DAY, 2 * DAY);
        let mut with_loss = health();
        with_loss.detail_loss = SessionDetailLossView {
            known: true,
            rows: 4,
            bytes: 512,
            first_ms: Some(i64::try_from(DAY + 10).unwrap()),
            last_ms: Some(i64::try_from(DAY + 20).unwrap()),
            since_ms: Some(i64::try_from(DAY).unwrap()),
        };
        let coverage = client_coverage_json(requested, 0, &with_loss, None, false, true);
        assert_eq!(coverage["detail_loss"]["known"], true);
        assert_eq!(coverage["detail_loss"]["overlaps_window"], true);
        assert_eq!(coverage["page_truncated"], true);
        assert_eq!(coverage["scan_partial"], false);
        assert_eq!(coverage["complete"], false);

        let mut clear = health();
        clear.detail_loss = SessionDetailLossView {
            known: true,
            since_ms: Some(i64::try_from(DAY).unwrap()),
            ..SessionDetailLossView::default()
        };
        let coverage = client_coverage_json(requested, 0, &clear, None, false, false);
        assert_eq!(coverage["history_unconfirmed"], false);
        assert_eq!(coverage["confirmed_from"], DAY);
        assert_eq!(coverage["complete"], true);

        let coverage = client_coverage_json(requested, 0, &clear, None, true, false);
        assert_eq!(coverage["scan_partial"], true);
        assert_eq!(coverage["complete"], false);
    }

    fn association(upload: u64, download: u64) -> ClientAssociation {
        ClientAssociation {
            upload_bytes: upload,
            download_bytes: download,
            packets: 1,
            flow_count: 1,
            first_seen: 1,
            last_seen: 2,
            ..ClientAssociation::default()
        }
    }

    #[test]
    fn paged_groups_conserve_bytes_between_items_and_other() {
        let mut groups = HashMap::new();
        groups.insert("a".to_owned(), association(10, 5));
        groups.insert("b".to_owned(), association(20, 10));
        groups.insert("c".to_owned(), association(30, 15));
        let (page, other, total_items) = page_association_groups(
            groups,
            Page {
                limit: 1,
                offset: 0,
            },
        )
        .unwrap();
        assert_eq!(total_items, 3);
        let page_bytes: u64 = page
            .iter()
            .map(|(_, group)| group.upload_bytes + group.download_bytes)
            .sum();
        assert_eq!(page_bytes + other.upload_bytes + other.download_bytes, 90);
        assert_eq!(other.flow_count, 2);
        let group = association_group_json(
            vec![json!({"upload_bytes": page_bytes})],
            &ClientAssociation::default(),
            &other,
            &association(60, 30),
            3,
            true,
            false,
            "session_lifetime",
            "coverage.session",
        )
        .unwrap();
        assert_eq!(group["truncated"], true);
        assert_eq!(group["total_items"], 3);
    }
}
