use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use netqmon_protocol::v1::FlowScope;
use netqmon_storage::engine::{
    ApplicationId, CategoryId, DeviceId, DictionaryKind, FlowSessionRecord, GatewayId, ProtocolId,
    SessionDictMatch, SessionPageFilter,
};
use netqmon_storage::query::{
    Dimension, FactKey, QueryError, RollupProjection, RollupRow, SessionScanBudget, TimeWindow,
    chart_bucket_ms,
};

use super::*;
use crate::QueryContext;
use crate::realtime::RealtimeSnapshot;

const CLIENT_SESSION_BATCH_SIZE: usize = 256;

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
    last_seen: u64,
    confidence_sum: f64,
    domain: Option<String>,
}

impl ClientAssociation {
    fn add(&mut self, record: FlowSessionRecord<'_>) -> Result<(), ApiError> {
        let fact = record.fact;
        self.upload_bytes = add(self.upload_bytes, fact.upload_bytes)?;
        self.download_bytes = add(self.download_bytes, fact.download_bytes)?;
        self.packets = add(self.packets, fact.packets)?;
        self.flow_count += 1;
        self.last_seen = self.last_seen.max(fact.last_seen_at_ms);
        self.confidence_sum += record.attribution.confidence;
        if record.attribution.domain.as_deref() > self.domain.as_deref() {
            self.domain.clone_from(&record.attribution.domain);
        }
        Ok(())
    }

    fn into_json(
        self,
        key: ClientAssociationKey,
        inner: &QueryContext<'_>,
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
                let metadata = inner.classifier.application_metadata(&app);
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

// The dashboard can reuse historical totals for up to this long within one generation.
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
                json!({
                    "id": gateway.0,
                    "name": gateway.1,
                    "status": gateway_status,
                    "last_seen": gateway.5,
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
                    .device_last_traffic_seen(None)?
                    .get(&traffic_device_id)
                    .copied();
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

        let mut statement = connection.prepare(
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

    fn traffic_device_id(
        &self,
        connection: &Connection,
        sqlite_id: i64,
    ) -> Result<Option<DeviceId>, ApiError> {
        let row = connection
            .query_row(
                "SELECT gateway_id, mac FROM devices WHERE id = ?1",
                [sqlite_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .optional()?;
        Ok(row.and_then(|(gateway_id, mac)| self.backend.device_id(&gateway_id, &mac)))
    }

    fn visit_session_pages(
        &self,
        budget: &SessionScanBudget,
        window: (u64, u64),
        descending: bool,
        initial_limit: usize,
        mut visit: impl FnMut(FlowSessionRecord<'_>) -> Result<bool, ApiError>,
    ) -> Result<(), ApiError> {
        let mut batch_limit = initial_limit.clamp(1, CLIENT_SESSION_BATCH_SIZE);
        let mut cursor: Option<(i64, String)> = None;
        loop {
            // At the row limit, distinguish exhaustion from an additional row.
            let limit = batch_limit.min(budget.remaining_rows().max(1));
            let rows = self.backend.session_page(
                budget,
                Some(window),
                cursor.as_ref().map(|(time, id)| (*time, id.as_str())),
                descending,
                limit,
            )?;
            for row in &rows {
                if visit(row.as_record())? {
                    return Ok(());
                }
            }
            if rows.len() < limit {
                return Ok(());
            }
            let fact = &rows.last().expect("positive session page limit").fact;
            let gateway = self.resolve(DictionaryKind::Gateway, fact.key.gateway_id.0)?;
            cursor = Some((
                to_i64(fact.last_seen_at_ms),
                super::flows::session_id_string(&fact.key, gateway),
            ));
            batch_limit = (batch_limit * 2).min(CLIENT_SESSION_BATCH_SIZE);
        }
    }

    pub(in crate::query_api) fn client_related(
        &self,
        inner: &QueryContext<'_>,
        id: i64,
        relation: &str,
        page: Page,
        window_u64: (u64, u64),
        scope: Option<i64>,
    ) -> Response {
        if !matches!(
            relation,
            "traffic" | "applications" | "domains" | "destinations" | "flows"
        ) {
            return api_error(
                StatusCode::NOT_FOUND,
                "not_found",
                "client relation was not found",
            );
        }
        let (from, to) = window_u64;
        let window = (to_i64(from), to_i64(to));
        let result = (|| -> Result<Response, ApiError> {
            let Some(traffic_device_id) = self.traffic_device_id(inner.storage.connection(), id)?
            else {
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
            let scope_enum = scope.map(|value| FlowScope::try_from(value as i32).unwrap());
            let matches_client = |record: FlowSessionRecord<'_>| {
                let fact = record.fact;
                fact.device_id == traffic_device_id
                    && (from..to).contains(&fact.last_seen_at_ms)
                    && scope_enum.is_none_or(|scope| fact.scope == scope)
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
                "applications" | "domains" | "destinations" => {
                    let budget = self.engine.session_scan_budget();
                    let mut groups = HashMap::<ClientAssociationKey, ClientAssociation>::new();
                    let scan = self.visit_session_pages(
                        &budget,
                        window_u64,
                        false,
                        CLIENT_SESSION_BATCH_SIZE,
                        |record| {
                            if !matches_client(record) {
                                return Ok(false);
                            }
                            let fact = record.fact;
                            let attr = record.attribution;
                            let key = match relation {
                                "applications" => {
                                    let (app, protocol_fallback) = effective_application_id(
                                        &attr.application_id,
                                        &attr.protocol_id,
                                    );
                                    let category =
                                        if protocol_fallback || attr.category_id.is_empty() {
                                            "unknown"
                                        } else {
                                            &attr.category_id
                                        };
                                    ClientAssociationKey::Application(
                                        app.into_owned(),
                                        category.into(),
                                    )
                                }
                                "domains" => {
                                    let Some(domain) =
                                        attr.domain.as_deref().filter(|d| !d.is_empty())
                                    else {
                                        return Ok(false);
                                    };
                                    ClientAssociationKey::Domain(domain.into())
                                }
                                _ => ClientAssociationKey::Destination(fact.key.remote_ip),
                            };
                            groups.entry(key).or_default().add(record)?;
                            Ok(false)
                        },
                    );
                    // A long window can exhaust the session scan deadline. Return
                    // the groups proven so far instead of failing the whole panel.
                    let truncated = match scan {
                        Ok(()) => false,
                        Err(ApiError::Query(QueryError::TimedOut | QueryError::Busy)) => true,
                        Err(error) => return Err(error),
                    };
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
                    let items = groups
                        .into_iter()
                        .skip(page.offset as usize)
                        .take(page.limit as usize)
                        .map(|(_, key, group)| group.into_json(key, inner))
                        .collect::<Result<Vec<_>, ApiError>>()?;
                    if !truncated {
                        budget.check_deadline()?;
                    }
                    Ok(api_ok(json!(items)))
                }
                "flows" => {
                    if page.limit == 0 {
                        return Ok(api_ok(json!([])));
                    }
                    let limit = page.limit as usize;
                    let mut skip = page.offset as usize;
                    let mut items = Vec::with_capacity(limit);
                    let budget = self.engine.session_scan_budget();
                    let scan = self.visit_session_pages(
                        &budget,
                        window_u64,
                        true,
                        skip + limit,
                        |record| {
                            if !matches_client(record) {
                                return Ok(false);
                            }
                            if skip > 0 {
                                skip -= 1;
                                return Ok(false);
                            }
                            let fact = record.fact;
                            let gateway =
                                self.resolve(DictionaryKind::Gateway, fact.key.gateway_id.0)?;
                            let session_id = super::flows::session_id_string(&fact.key, gateway);
                            items.push(super::flows::client_flow_json(
                                &session_id,
                                record,
                                &inner.classifier,
                            ));
                            Ok(items.len() == limit)
                        },
                    );
                    let truncated = match scan {
                        Ok(()) => false,
                        Err(ApiError::Query(QueryError::TimedOut | QueryError::Busy)) => true,
                        Err(error) => return Err(error),
                    };
                    if !truncated {
                        budget.check_deadline()?;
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
            // The detail summary only needs per-protocol totals. Keeping the
            // filter's chart bucket here multiplied groups by every bucket in
            // the window and exceeded the chart group budget on 24h+ windows.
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
            // Counts and protocol lists need one total per key, not a series
            // per chart bucket. Bucketing here multiplied the group count by
            // the window and tripped the chart group budget on 24h+ windows.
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
                if dom_id.0 != 0 && !self.resolve(DictionaryKind::Domain, dom_id.0)?.is_empty() {
                    domain_count += 1;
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
                        if domain.is_empty() || domain == "unknown" {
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

    pub(crate) fn diagnostics(
        &self,
        inner: &QueryContext<'_>,
        topology: Option<crate::realtime::TopologySummarySnapshot>,
        sampling: Value,
    ) -> Response {
        let result = (|| -> Result<Value, ApiError> {
            let budget = self.engine.session_scan_budget();
            let counts = self.backend.session_counts_summary_with_budget(&budget)?;
            let cache_started = Instant::now();
            let cached = self
                .diagnostics_cache
                .borrow()
                .as_ref()
                .filter(|(at, _, _, _, _)| at.elapsed() < Duration::from_secs(50))
                .map(|(_, count, groups, truncated, coverage)| {
                    (*count, groups.clone(), *truncated, *coverage)
                });
            let cache_hit = cached.is_some();
            let (
                session_records,
                recognition_groups,
                recognition_truncated,
                coverage_from,
                unique_ms,
                recognition_ms,
            ) = if let Some((count, groups, truncated, coverage)) = cached {
                (count, groups, truncated, coverage, 0, 0)
            } else {
                let unique_started = Instant::now();
                let count = self.backend.unique_session_count_with_budget(
                    TimeWindow {
                        from_ms: 0,
                        to_ms: i64::MAX,
                    },
                    &budget,
                )?;
                let unique_ms = unique_started.elapsed().as_millis() as u64;
                let recognition_started = Instant::now();
                let summary = self.backend.recognition_session_summary_with_budget(
                    TimeWindow {
                        from_ms: to_i64(now_ms().saturating_sub(DAY_MS)),
                        to_ms: to_i64(now_ms().saturating_add(1)),
                    },
                    &budget,
                )?;
                let recognition_ms = recognition_started.elapsed().as_millis() as u64;
                (
                    count,
                    summary.groups,
                    summary.recognition_truncated,
                    summary.coverage_from,
                    unique_ms,
                    recognition_ms,
                )
            };
            tracing::debug!(
                phase = "diagnostics_scan",
                cache_hit,
                unique_ms,
                recognition_ms,
                lock_wait_ms = cache_started.elapsed().as_millis() as u64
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
                    .transpose()?;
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

            let sqlite = if inner.storage.backend_name() == "sqlite" {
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
                        (
                            std::fs::metadata(path).ok().map(|m| m.len()),
                            std::fs::metadata(wal_path).ok().map(|m| m.len()),
                        )
                    });
                Some(json!({
                    "page_size_bytes": page_size,
                    "freelist_pages": free_pages,
                    "database_file_bytes": file_sizes.and_then(|sizes| sizes.0),
                    "wal_file_bytes": file_sizes.and_then(|sizes| sizes.1),
                }))
            } else {
                None
            };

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
                "db_backend": inner.storage.backend_name(),
                "db_size_bytes": db_size,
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

    pub(crate) fn policy_named_options(
        &self,
        gateway_id: &str,
        kind: &str,
        search: &str,
        page: u32,
        page_size: u32,
    ) -> Result<Value, String> {
        let offset = usize::try_from(i64::from(page.saturating_sub(1)) * i64::from(page_size))
            .unwrap_or(usize::MAX);
        let Some(gw_id) = self
            .backend
            .dictionary_id(DictionaryKind::Gateway, gateway_id)
            .map(GatewayId)
        else {
            return Ok(json!({
                "items": [],
                "page": page,
                "page_size": page_size,
                "total": 0,
            }));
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
        let search_lower = search.to_ascii_lowercase();
        let mut ids = BTreeSet::new();
        for row in rollup.rows {
            let (eff_app, proto_fallback) = self
                .application_id(row.traffic.key)
                .map_err(|error| format!("{error:?}"))?;
            let id = match kind {
                "applications" => eff_app.into_owned(),
                "categories" => {
                    if proto_fallback {
                        "unknown".to_owned()
                    } else {
                        self.resolve(DictionaryKind::Category, row.category.unwrap().0)
                            .map_err(|error| format!("{error:?}"))?
                            .to_owned()
                    }
                }
                _ => return Err("unsupported option kind".to_owned()),
            };
            if !crate::policy::is_named_selector(&id) {
                continue;
            }
            if !search_lower.is_empty() && !id.to_ascii_lowercase().contains(&search_lower) {
                continue;
            }
            ids.insert(id);
        }
        let total = u64::try_from(ids.len()).unwrap_or(u64::MAX);
        let items: Vec<_> = ids
            .into_iter()
            .skip(offset)
            .take(page_size as usize)
            .map(|id| json!({ "id": id, "name": id }))
            .collect();
        Ok(json!({
            "items": items,
            "page": page,
            "page_size": page_size,
            "total": total,
        }))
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
            if wanted_apps.contains(eff_app.as_ref()) {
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

pub(crate) fn serve_result<T, E: From<QueryError>>(
    queries: &Mutex<StoreQueries>,
    endpoint: impl FnOnce(&StoreQueries) -> Result<T, E>,
) -> Result<T, E> {
    let queries = lock_for_query(queries)?;
    endpoint(&queries)
}
