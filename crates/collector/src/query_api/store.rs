use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::io;
use std::path::Path;
use std::sync::Mutex;

use netqmon_protocol::v1::FlowScope;
#[cfg(test)]
use netqmon_storage::engine::SessionClientScanStats;
use netqmon_storage::engine::{
    ApplicationId, DeviceId, DictionaryKind, FlowGroupSessionStats, OrganizationId, ProtocolId,
    TrafficEngine, TrafficRetention,
};
use netqmon_storage::is_ip_literal_domain;
use netqmon_storage::query::{
    Dimension, FactKey, FactRow, MAX_PAGE_END, QueryEngine, QueryError, QueryLimits, QueryPlan,
    QueryPruning, RollupPage, RollupProjection, RollupResult, RollupRow, Tier, TimeWindow,
    chart_bucket_ms, lock_for_query,
};

use super::*;
use crate::QueryContext;

mod details;
mod flows;
mod insights;

pub(crate) use details::{DiagnosticsPlan, device_identity, serve_result};

pub(crate) struct StoreQueries {
    pub(crate) backend: TrafficEngine,
    engine: QueryEngine,
    overview_cache: RefCell<details::OverviewCache>,
    geo_cache: RefCell<geo_cache::GeoLookupCache>,
    /// Bounded-work statistics of the most recent client relations scan.
    #[cfg(test)]
    last_client_scan: std::cell::Cell<Option<SessionClientScanStats>>,
    diagnostics_cache: RefCell<
        Option<(
            std::time::Instant,
            u64,
            Vec<netqmon_storage::engine::RecognitionSessionGroup>,
            bool,
            u64,
        )>,
    >,
}

impl StoreQueries {
    pub(crate) fn open(dir: &Path) -> Result<Self, QueryError> {
        Ok(Self {
            backend: TrafficEngine::open(dir)?,
            engine: QueryEngine::new(QueryLimits::from_env())?,
            overview_cache: RefCell::default(),
            geo_cache: RefCell::default(),
            #[cfg(test)]
            last_client_scan: std::cell::Cell::new(None),
            diagnostics_cache: RefCell::new(None),
        })
    }

    pub(crate) fn apply_flow_sessions_retention(
        &mut self,
        now_ms: u64,
        policy: &netqmon_storage::RetentionPolicy,
    ) -> io::Result<()> {
        self.backend.maintain_retention(
            now_ms,
            TrafficRetention {
                minute_days: policy.minute_days,
                hour_days: policy.hour_days,
                day_days: policy.day_days,
            },
            policy.flow_sessions_days,
        )?;
        self.overview_cache.borrow_mut().entry = None;
        *self.diagnostics_cache.borrow_mut() = None;
        Ok(())
    }

    pub(super) fn rollup(
        &self,
        window: Option<(i64, i64)>,
        dimension: Dimension,
        projection: RollupProjection,
    ) -> Result<RollupResult, ApiError> {
        let (from_ms, to_ms) = window.unwrap_or((0, i64::MAX));
        Ok(self.engine.execute_rollup(
            &self.backend,
            QueryPlan {
                window: TimeWindow { from_ms, to_ms },
                tier: None,
                dimension,
                limit: MAX_PAGE_END,
                offset: 0,
            },
            projection,
        )?)
    }

    fn rollup_page(
        &self,
        window: Option<(i64, i64)>,
        dimension: Dimension,
        projection: RollupProjection,
        page: Page,
    ) -> Result<RollupPage, ApiError> {
        let (from_ms, to_ms) = window.unwrap_or((0, i64::MAX));
        Ok(self.engine.execute_rollup_page(
            &self.backend,
            QueryPlan {
                window: TimeWindow { from_ms, to_ms },
                tier: None,
                dimension,
                limit: page.limit,
                offset: u32::try_from(page.offset).map_err(io::Error::other)?,
            },
            projection,
        )?)
    }

    pub(super) fn lookup_geo_many(
        &self,
        provider: &dyn netqmon_geo::GeoProvider,
        ips: impl IntoIterator<Item = IpAddr>,
        lang: Option<&str>,
    ) -> HashMap<IpAddr, netqmon_geo::GeoRecord> {
        self.geo_cache.borrow_mut().lookup_many(provider, ips, lang)
    }

    pub(super) fn resolve(&self, kind: DictionaryKind, id: u64) -> Result<&str, ApiError> {
        self.backend.resolve(kind, id).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "missing traffic query dictionary reference",
            )
            .into()
        })
    }

    fn device(
        &self,
        connection: &Connection,
        id: DeviceId,
    ) -> Result<Option<(i64, String, Vec<u8>)>, ApiError> {
        if id == DeviceId::UNIDENTIFIED {
            return Ok(None);
        }
        let (gateway, mac) = self.backend.device_identity(id).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid traffic device identity",
            )
        })?;
        let row = connection
            .query_row(
                "SELECT id, COALESCE(display_name, hostname, ''), mac
             FROM devices WHERE gateway_id = ?1 AND mac = ?2",
                params![gateway, mac.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "traffic device missing from SQLite metadata",
                )
            })?;
        Ok(Some(row))
    }

    pub(super) fn remote_ip(&self, key: FactKey) -> Result<IpAddr, ApiError> {
        let FactKey::Destination(id) = key else {
            unreachable!("destination rollup returns destination keys");
        };
        Ok(self.resolve(DictionaryKind::RemoteIp, id.0)?.parse()?)
    }

    fn remote_address(&self, key: FactKey) -> Result<Vec<u8>, ApiError> {
        Ok(ip_bytes(self.remote_ip(key)?))
    }

    pub(super) fn application_id(&self, key: FactKey) -> Result<(Cow<'_, str>, bool), ApiError> {
        let FactKey::ApplicationProtocol(application, protocol) = key else {
            unreachable!("application rollup returns application/protocol keys");
        };
        let application = self.resolve(DictionaryKind::Application, application.0)?;
        let protocol = self.resolve(DictionaryKind::Protocol, protocol.0)?;
        Ok(effective_application_id(application, protocol))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn traffic(
        &self,
        inner: &QueryContext<'_>,
        window: (u64, u64),
        group_by: &str,
        page: Page,
        scope: Option<i64>,
        direction: Option<i64>,
        include_points: bool,
    ) -> Response {
        let (from, to) = window;
        let result = (|| {
            let window = Some((to_i64(from), to_i64(to)));
            let filter = RollupProjection {
                scope: scope.map(|value| FlowScope::try_from(value as i32).unwrap()),
                direction: direction
                    .map(|value| netqmon_protocol::v1::Direction::try_from(value as i32).unwrap()),
                ..RollupProjection::default()
            };
            let requested = to_i64((to - from).div_ceil(180).max(60_000).div_ceil(60_000) * 60_000);
            let (points, chart_pruning) = if include_points {
                let chart = self.rollup(
                    window,
                    Dimension::Total,
                    RollupProjection {
                        chart_bucket_ms: Some(requested),
                        ..filter
                    },
                )?;
                let mut rows = chart.rows;
                rows.sort_unstable_by_key(|row| row.chart_start_ms);
                (rows, Some(chart.pruning))
            } else {
                (Vec::new(), None)
            };
            let (breakdown, breakdown_pruning) = if group_by == "none" {
                if let Some(pruning) = chart_pruning.as_ref() {
                    (vec![total_breakdown(&points, pruning)?], None)
                } else {
                    let rollup = self.rollup(window, Dimension::Total, filter)?;
                    let breakdown = vec![total_breakdown(&rollup.rows, &rollup.pruning)?];
                    (breakdown, Some(rollup.pruning))
                }
            } else if group_by == "application" {
                let (items, pruning) = self.application_breakdown(inner, window, filter, page)?;
                (items, Some(pruning))
            } else {
                let dimension = match group_by {
                    "client" => Dimension::Device,
                    "category" => Dimension::Category,
                    "protocol_l7" => Dimension::Protocol,
                    "protocol_l4" => Dimension::TransportProtocol,
                    _ => unreachable!("validated traffic grouping"),
                };
                let rollup = self.rollup(window, dimension, filter)?;
                let mut groups = Vec::new();
                for row in &rollup.rows {
                    if let Some((id, item)) = self.breakdown_row(inner, row, &rollup.pruning)? {
                        groups.push((bytes(&row.traffic), id, item));
                    }
                }
                (page_items(groups, page).0, Some(rollup.pruning))
            };
            let pruning = chart_pruning
                .or(breakdown_pruning)
                .expect("traffic query always executes at least one rollup");
            let precision = precision(&pruning, window);
            let bucket_ms = chart_bucket_ms(requested, &pruning.tiers);
            let points: Vec<_> = points
                .into_iter()
                .map(|row| {
                    let mut point = metrics(&row.traffic);
                    point["timestamp"] = json!(row.chart_start_ms);
                    point
                })
                .collect();
            Ok(success(
                json!({
                    "from": from, "to": to, "bucket_ms": bucket_ms, "group_by": group_by,
                    "scope": query_scope_name(scope), "direction": query_direction_name(direction),
                    "points": points, "breakdown": breakdown,
                }),
                None,
                precision,
            ))
        })();
        respond(result)
    }

    fn application_breakdown(
        &self,
        inner: &QueryContext<'_>,
        window: Option<(i64, i64)>,
        filter: RollupProjection,
        page: Page,
    ) -> Result<(Vec<Value>, QueryPruning), ApiError> {
        let rollup = self.rollup(window, Dimension::ApplicationProtocol, filter)?;
        let mut applications: HashMap<_, RollupRow> = HashMap::new();
        for row in rollup.rows {
            let (id, _) = self.application_id(row.traffic.key)?;
            match applications.entry(id) {
                std::collections::hash_map::Entry::Occupied(mut entry) => {
                    let previous = entry.get_mut();
                    add_metrics(&mut previous.traffic, &row.traffic)?;
                    previous.last_bucket_ms = previous.last_bucket_ms.max(row.last_bucket_ms);
                }
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(row);
                }
            }
        }
        let mut groups: Vec<(u128, String, RollupRow)> = applications
            .into_iter()
            .map(|(id, row)| (bytes(&row.traffic), id.into_owned(), row))
            .collect();
        groups.sort_unstable_by(|left, right| {
            right.0.cmp(&left.0).then_with(|| left.1.cmp(&right.1))
        });
        let items = groups
            .into_iter()
            .skip(page.offset as usize)
            .take(page.limit as usize)
            .map(|(_, id, row)| {
                let metadata = inner.classifier.application_metadata(&id);
                let mut item = metrics(&row.traffic);
                item["id"] = json!(id);
                item["name"] = json!(metadata.as_ref().map(|value| &value.name));
                item["icon"] = icon_json(metadata);
                item["mac"] = Value::Null;
                item["last_seen"] = json!(last_minute(row.last_bucket_ms, &rollup.pruning));
                item
            })
            .collect();
        Ok((items, rollup.pruning))
    }

    fn breakdown_row(
        &self,
        inner: &QueryContext<'_>,
        row: &RollupRow,
        pruning: &QueryPruning,
    ) -> Result<Option<(String, Value)>, ApiError> {
        let mut item = metrics(&row.traffic);
        item["mac"] = Value::Null;
        item["last_seen"] = json!(last_minute(row.last_bucket_ms, pruning));
        let id = match row.traffic.key {
            FactKey::Device(id) => {
                let Some((id, name, mac)) = self.device(inner.storage.connection(), id)? else {
                    return Ok(None);
                };
                item["name"] = json!(name);
                item["mac"] = json!(format_mac(&mac));
                id.to_string()
            }
            FactKey::Category(id) => self.resolve(DictionaryKind::Category, id.0)?.to_owned(),
            FactKey::Protocol(id) => self.resolve(DictionaryKind::Protocol, id.0)?.to_owned(),
            FactKey::TransportProtocol(id) => {
                let (id, name) = match id {
                    6 => ("tcp".to_owned(), "TCP".to_owned()),
                    17 => ("udp".to_owned(), "UDP".to_owned()),
                    1 => ("icmp".to_owned(), "ICMP".to_owned()),
                    58 => ("icmpv6".to_owned(), "ICMPv6".to_owned()),
                    value => (value.to_string(), format!("IP {value}")),
                };
                item["name"] = json!(name);
                id
            }
            _ => unreachable!("validated traffic dimension"),
        };
        if item.get("name").is_none() {
            item["name"] = json!(id);
        }
        item["id"] = json!(id);
        Ok(Some((id, item)))
    }

    pub(super) fn clients(
        &self,
        inner: &QueryContext<'_>,
        page: Page,
        window: Option<(i64, i64)>,
    ) -> Response {
        respond((|| {
            let result = self.rollup(window, Dimension::Device, RollupProjection::default())?;
            let connection = inner.storage.connection();
            let time_window = window.map(|(from_ms, to_ms)| TimeWindow { from_ms, to_ms });
            let device_timestamps = self.backend.device_last_traffic_seen(time_window)?;
            let mut sqlite_devices = HashMap::new();
            let mut all_device_ids = Vec::new();
            {
                let mut statement =
                    connection.prepare_cached("SELECT gateway_id, mac, id FROM devices")?;
                let mut devices = statement.query([])?;
                while let Some(device) = devices.next()? {
                    let gateway: String = device.get(0)?;
                    let mac: Vec<u8> = device.get(1)?;
                    let sqlite_id: i64 = device.get(2)?;
                    all_device_ids.push(sqlite_id);
                    if let Some(id) = self.backend.device_id(&gateway, &mac) {
                        sqlite_devices.insert(id, sqlite_id);
                    }
                }
            }
            let lookup = |id| {
                sqlite_devices.get(&id).copied().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        if self.backend.device_identity(id).is_some() {
                            "traffic device missing from SQLite metadata"
                        } else {
                            "invalid traffic device identity"
                        },
                    )
                })
            };
            let mut traffic_by_device: HashMap<i64, (i64, i64, i64)> =
                HashMap::with_capacity(result.rows.len());
            for row in result.rows {
                let FactKey::Device(id) = row.traffic.key else {
                    unreachable!("client rollup returns device keys");
                };
                if id != DeviceId::UNIDENTIFIED {
                    let sqlite_id = lookup(id)?;
                    let up = signed(row.traffic.upload_bytes)?;
                    let down = signed(row.traffic.download_bytes)?;
                    let flows = signed(row.traffic.flow_count)?;
                    traffic_by_device
                        .entry(sqlite_id)
                        .and_modify(|totals| {
                            totals.0 = totals.0.saturating_add(up);
                            totals.1 = totals.1.saturating_add(down);
                            totals.2 = totals.2.saturating_add(flows);
                        })
                        .or_insert((up, down, flows));
                }
            }
            let mut last_traffic_seen = HashMap::new();
            for (traffic_device_id, ts) in device_timestamps {
                last_traffic_seen
                    .entry(lookup(traffic_device_id)?)
                    .and_modify(|current: &mut i64| *current = (*current).max(ts))
                    .or_insert(ts);
            }
            let total = all_device_ids.len() as u64;
            all_device_ids.sort_unstable_by(|left, right| {
                let left_bytes = traffic_by_device
                    .get(left)
                    .map_or(0_i128, |&(up, down, _)| i128::from(up) + i128::from(down));
                let right_bytes = traffic_by_device
                    .get(right)
                    .map_or(0_i128, |&(up, down, _)| i128::from(up) + i128::from(down));
                right_bytes.cmp(&left_bytes).then_with(|| left.cmp(right))
            });
            let page_rows: Vec<(i64, i64, i64, i64)> = all_device_ids
                .into_iter()
                .skip(page.offset as usize)
                .take(page.limit as usize)
                .map(|sqlite_id| {
                    let (up, down, flows) = traffic_by_device
                        .get(&sqlite_id)
                        .copied()
                        .unwrap_or((0, 0, 0));
                    (sqlite_id, up, down, flows)
                })
                .collect();
            let items = query_clients_page(connection, &page_rows, &last_traffic_seen)?;
            Ok(paged(items, page, total, &result.pruning, window))
        })())
    }

    pub(super) fn applications(
        &self,
        inner: &QueryContext<'_>,
        page: Page,
        window: Option<(i64, i64)>,
        summary: bool,
    ) -> Response {
        respond((|| {
            let result = self.rollup(
                window,
                Dimension::ApplicationProtocol,
                RollupProjection {
                    application_category: true,
                    ..RollupProjection::default()
                },
            )?;
            let mut grouped: HashMap<(String, String), RollupRow> = HashMap::new();
            for row in result.rows {
                let (application, protocol_fallback) = self.application_id(row.traffic.key)?;
                let category = if protocol_fallback {
                    "unknown"
                } else {
                    self.resolve(DictionaryKind::Category, row.category.unwrap().0)?
                };
                let key = (application.into_owned(), category.to_owned());
                match grouped.entry(key) {
                    std::collections::hash_map::Entry::Occupied(mut entry) => {
                        let previous = entry.get_mut();
                        add_metrics(&mut previous.traffic, &row.traffic)?;
                        previous.last_bucket_ms = previous.last_bucket_ms.max(row.last_bucket_ms);
                    }
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        entry.insert(row);
                    }
                }
            }
            let mut groups: Vec<_> = grouped
                .into_iter()
                .map(|(key, row)| (bytes(&row.traffic), key, row))
                .collect();
            sort_groups(&mut groups);
            let total = groups.len() as u64;
            let page_rows: Vec<_> = groups
                .into_iter()
                .skip(page.offset as usize)
                .take(page.limit as usize)
                .map(|(_, key, row)| (key, row))
                .collect();

            let (clients_by_app, app_orgs) = if !summary && !page_rows.is_empty() {
                let page_apps: HashSet<&str> = page_rows
                    .iter()
                    .map(|((app_id, _), _)| app_id.as_str())
                    .collect();
                let session_window = window.map(|(from_ms, to_ms)| TimeWindow { from_ms, to_ms });
                let mut clients: HashMap<&str, HashSet<DeviceId>> = HashMap::new();
                let mut resolved_apps = HashMap::new();
                self.backend.visit_application_clients(
                    session_window,
                    |application, protocol, device| {
                        let app = match resolved_apps.entry((application, protocol)) {
                            std::collections::hash_map::Entry::Occupied(entry) => *entry.get(),
                            std::collections::hash_map::Entry::Vacant(entry) => {
                                let (resolved, _) = self.application_id(
                                    FactKey::ApplicationProtocol(application, protocol),
                                )?;
                                *entry.insert(page_apps.get(resolved.as_ref()).copied())
                            }
                        };
                        if let Some(app) = app {
                            clients.entry(app).or_default().insert(device);
                        }
                        Ok::<_, ApiError>(())
                    },
                )?;
                let counts = clients
                    .into_iter()
                    .map(|(app, devices)| (app.to_owned(), devices.len() as u64))
                    .collect::<HashMap<_, _>>();
                (counts, self.backend.application_organizations()?)
            } else {
                (HashMap::new(), HashMap::new())
            };

            let items = page_rows
                .into_iter()
                .map(|((application_id, category_id), row)| {
                    let mut item = json!({
                        "application_id": application_id,
                        "category_id": category_id,
                        "upload_bytes": signed(row.traffic.upload_bytes)?,
                        "download_bytes": signed(row.traffic.download_bytes)?,
                        "packets": signed(row.traffic.packets)?,
                        "flow_count": signed(row.traffic.flow_count)?,
                        "last_seen": last_minute(row.last_bucket_ms, &result.pruning),
                    });
                    if summary {
                        let metadata = item["application_id"]
                            .as_str()
                            .and_then(|id| inner.classifier.application_metadata(id));
                        let object = item.as_object_mut().unwrap();
                        object.insert(
                            "name".into(),
                            json!(metadata.as_ref().map(|value| &value.name)),
                        );
                        object.insert("icon".into(), icon_json(metadata));
                    } else {
                        let persisted_organization_id =
                            if matches!(application_id.as_str(), "unknown" | "protocol-only")
                                || application_id.starts_with(PROTOCOL_APPLICATION_PREFIX)
                            {
                                None
                            } else {
                                self.backend
                                    .dictionary_id(DictionaryKind::Application, &application_id)
                                    .and_then(|id| app_orgs.get(&ApplicationId(id)))
                                    .and_then(|org_id| {
                                        self.backend.resolve(DictionaryKind::Organization, org_id.0)
                                    })
                                    .filter(|org| !org.is_empty() && *org != "unknown")
                                    .map(ToOwned::to_owned)
                            };
                        let client_count =
                            clients_by_app.get(&application_id).copied().unwrap_or(0);
                        let object = item.as_object_mut().unwrap();
                        object.insert(
                            "_persisted_organization_id".into(),
                            json!(persisted_organization_id),
                        );
                        object.insert("client_count".into(), json!(signed(client_count)?));
                        enrich_application_row(&mut item, inner);
                    }
                    Ok(item)
                })
                .collect::<Result<Vec<_>, ApiError>>()?;
            Ok(paged(items, page, total, &result.pruning, window))
        })())
    }

    pub(super) fn domains(&self, page: Page) -> Response {
        respond((|| {
            let result =
                self.rollup_page(None, Dimension::Domain, RollupProjection::default(), page)?;
            let RollupPage {
                rows,
                total,
                pruning,
            } = result;
            let items = rows
                .into_iter()
                .map(|row| {
                    let FactKey::Domain(id) = row.traffic.key else {
                        unreachable!("domain rollup returns domain keys");
                    };
                    let domain = if id.0 == 0 {
                        "unknown"
                    } else {
                        self.resolve(DictionaryKind::Domain, id.0)?
                    };
                    // Legacy rows may still hold an address in the Domain
                    // dictionary. Hide it from the UI list without rewriting
                    // or deleting the stored fact.
                    if is_ip_literal_domain(domain) {
                        return Ok(None);
                    }
                    let mut item = metrics(&row.traffic);
                    item["domain"] = json!(domain);
                    item["last_seen"] = json!(last_minute(row.last_bucket_ms, &pruning));
                    Ok(Some(item))
                })
                .collect::<Result<Vec<_>, ApiError>>()?
                .into_iter()
                .flatten()
                .collect::<Vec<_>>();
            Ok(paged(items, page, total, &pruning, None))
        })())
    }

    pub(super) fn flow_groups(
        &self,
        inner: &QueryContext<'_>,
        page: Page,
        organization: bool,
    ) -> Response {
        respond((|| {
            let dimension = if organization {
                Dimension::Organization
            } else {
                Dimension::Protocol
            };
            let result = self.rollup(None, dimension, RollupProjection::default())?;
            enum GroupStats {
                Organization(HashMap<OrganizationId, FlowGroupSessionStats>),
                Protocol(HashMap<ProtocolId, FlowGroupSessionStats>),
            }
            let stats = if organization {
                GroupStats::Organization(self.backend.organization_session_stats()?)
            } else {
                GroupStats::Protocol(self.backend.protocol_session_stats()?)
            };
            let mut groups = Vec::new();
            for row in result.rows {
                let (id, group_stats) = match (row.traffic.key, &stats) {
                    (FactKey::Organization(org_id), GroupStats::Organization(map)) => (
                        self.resolve(DictionaryKind::Organization, org_id.0)?,
                        map.get(&org_id).copied().unwrap_or_default(),
                    ),
                    (FactKey::Protocol(proto_id), GroupStats::Protocol(map)) => (
                        self.resolve(DictionaryKind::Protocol, proto_id.0)?,
                        map.get(&proto_id).copied().unwrap_or_default(),
                    ),
                    _ => unreachable!("flow grouping dimension"),
                };
                groups.push((bytes(&row.traffic), id, (row.traffic, group_stats)));
            }
            sort_groups(&mut groups);
            let total = groups.len() as u64;
            let mut items = Vec::new();
            for (_, id, (row, group_stats)) in groups
                .into_iter()
                .skip(page.offset as usize)
                .take(page.limit as usize)
            {
                let mut item = json!({
                    "id": id, "name": id, "upload_bytes": row.upload_bytes,
                    "download_bytes": row.download_bytes, "flows": group_stats.flows,
                    "last_seen": group_stats.last_seen_ms,
                });
                if organization {
                    let metadata = inner.classifier.organization_metadata(id);
                    item["name"] = json!(metadata_name(metadata.as_ref(), id));
                    item["icon"] = icon_json(metadata);
                    item["clients"] = json!(group_stats.clients);
                }
                items.push(item);
            }
            Ok(paged(items, page, total, &result.pruning, None))
        })())
    }

    fn internet_destinations(&self, window: Option<(i64, i64)>) -> Result<RollupResult, ApiError> {
        self.rollup(
            window,
            Dimension::Destination,
            RollupProjection {
                scope: Some(FlowScope::Internet),
                ..RollupProjection::default()
            },
        )
    }

    pub(super) fn destinations(
        &self,
        inner: &QueryContext<'_>,
        page: Page,
        window: Option<(i64, i64)>,
        lang: Option<&str>,
    ) -> Response {
        respond((|| {
            let result = self.rollup_page(
                window,
                Dimension::Destination,
                RollupProjection {
                    scope: Some(FlowScope::Internet),
                    ..RollupProjection::default()
                },
                page,
            )?;
            let page_rows = result
                .rows
                .into_iter()
                .map(|row| Ok((self.remote_ip(row.traffic.key)?, row)))
                .collect::<Result<Vec<_>, ApiError>>()?;
            let ips: Vec<_> = page_rows.iter().map(|(ip, _)| *ip).collect();
            let metadata_by_ip = self.backend.destination_metadata(&ips)?;
            let mut geo_by_ip = self.lookup_geo_many(inner.geo_provider.as_ref(), ips, lang);
            let items = page_rows
                .into_iter()
                .map(|(ip, row)| {
                    let meta = metadata_by_ip.get(&ip).cloned().unwrap_or_default();
                    let mut item = build_destination_row(
                        &ip_bytes(ip),
                        signed(row.traffic.upload_bytes)?,
                        signed(row.traffic.download_bytes)?,
                        signed(row.traffic.packets)?,
                        signed(row.traffic.flow_count)?,
                        row.last_bucket_ms,
                        meta.domain,
                        signed(meta.client_count)?,
                        meta.application,
                        geo_by_ip.remove(&ip).unwrap_or_default(),
                        inner,
                    );
                    item["last_seen"] = json!(last_minute(row.last_bucket_ms, &result.pruning));
                    Ok(item)
                })
                .collect::<Result<Vec<_>, ApiError>>()?;
            Ok(paged(items, page, result.total, &result.pruning, window))
        })())
    }

    pub(super) fn geo(
        &self,
        inner: &QueryContext<'_>,
        window: Option<(i64, i64)>,
        lang: Option<&str>,
    ) -> Response {
        respond((|| {
            let result = self.internet_destinations(window)?;
            let mut accumulator = geo_accumulator::GeoAccumulator::new();
            let mut geo_cache = self.geo_cache.borrow_mut();
            for row in result.rows {
                let address = self.remote_address(row.traffic.key)?;
                let total_bytes = row
                    .traffic
                    .upload_bytes
                    .saturating_add(row.traffic.download_bytes);
                let record = crate::decode_ip(&address)
                    .and_then(|ip| geo_cache.lookup(inner.geo_provider.as_ref(), ip, lang));
                accumulate_geo_record(&mut accumulator, record, total_bytes)?;
            }
            Ok(success(
                accumulator.finish()?,
                None,
                precision(&result.pruning, window),
            ))
        })())
    }
}

pub(super) fn metrics(row: &FactRow) -> Value {
    json!({
        "upload_bytes": row.upload_bytes, "download_bytes": row.download_bytes,
        "packets": row.packets, "flow_count": row.flow_count,
    })
}

fn total_breakdown(points: &[RollupRow], pruning: &QueryPruning) -> Result<Value, ApiError> {
    let mut total = FactRow {
        key: FactKey::Total,
        upload_bytes: 0,
        download_bytes: 0,
        packets: 0,
        flow_count: 0,
    };
    for point in points {
        add_metrics(&mut total, &point.traffic)?;
    }
    let mut value = metrics(&total);
    value["id"] = json!("total");
    value["name"] = json!("All traffic");
    value["mac"] = Value::Null;
    value["last_seen"] = json!(
        points
            .last()
            .and_then(|row| last_minute(row.last_bucket_ms, pruning))
    );
    Ok(value)
}

pub(super) fn add_metrics(total: &mut FactRow, row: &FactRow) -> Result<(), ApiError> {
    total.upload_bytes = add(total.upload_bytes, row.upload_bytes)?;
    total.download_bytes = add(total.download_bytes, row.download_bytes)?;
    total.packets = add(total.packets, row.packets)?;
    total.flow_count = add(total.flow_count, row.flow_count)?;
    Ok(())
}

pub(super) fn add(left: u64, right: u64) -> Result<u64, ApiError> {
    left.checked_add(right)
        .ok_or_else(|| io::Error::other("rollup counter overflow").into())
}

pub(super) fn signed(value: u64) -> Result<i64, ApiError> {
    i64::try_from(value).map_err(|error| io::Error::other(error).into())
}

pub(super) fn bytes(row: &FactRow) -> u128 {
    u128::from(row.upload_bytes) + u128::from(row.download_bytes)
}

pub(super) fn sort_groups<K: Ord, V>(groups: &mut [(u128, K, V)]) {
    groups.sort_unstable_by(|left, right| right.0.cmp(&left.0).then_with(|| left.1.cmp(&right.1)));
}

pub(super) fn page_items(mut groups: Vec<(u128, String, Value)>, page: Page) -> (Vec<Value>, u64) {
    sort_groups(&mut groups);
    let total = groups.len() as u64;
    let items = groups
        .into_iter()
        .skip(page.offset as usize)
        .take(page.limit as usize)
        .map(|(_, _, item)| item)
        .collect();
    (items, total)
}

pub(super) fn last_minute(timestamp: i64, pruning: &QueryPruning) -> Option<i64> {
    pruning
        .tiers
        .iter()
        .any(|slice| {
            slice.tier == Tier::Minute
                && slice.window.from_ms <= timestamp
                && timestamp < slice.window.to_ms
        })
        .then_some(timestamp)
}

fn tier_name(tier: Tier) -> &'static str {
    match tier {
        Tier::Minute => "minute",
        Tier::Hour => "hour",
        Tier::Day => "day",
    }
}

pub(super) fn precision(pruning: &QueryPruning, window: Option<(i64, i64)>) -> Option<Value> {
    let (from, to) = window.unwrap_or((0, i64::MAX));
    let (Some(first), Some(last)) = (pruning.tiers.first(), pruning.tiers.last()) else {
        return Some(json!({
            "tier": "unavailable", "bucket_ms": null, "effective_from": null,
            "effective_to": null, "slices": [],
        }));
    };
    if first.tier == Tier::Minute && first.window.from_ms == from && last.window.to_ms == to {
        return None;
    }
    let effective_to = |bound| (window.is_some() || bound != i64::MAX).then_some(bound);
    let slices: Vec<_> = pruning
        .tiers
        .iter()
        .map(|slice| {
            json!({
                "tier": tier_name(slice.tier), "bucket_ms": slice.tier.bucket_ms(),
                "from": slice.window.from_ms, "to": effective_to(slice.window.to_ms),
            })
        })
        .collect();
    let tier = if slices.len() == 1 {
        tier_name(first.tier)
    } else {
        "mixed"
    };
    Some(json!({
        "tier": tier, "bucket_ms": first.tier.bucket_ms(),
        "effective_from": first.window.from_ms,
        "effective_to": effective_to(last.window.to_ms),
        "slices": slices,
    }))
}

fn paged(
    items: Vec<Value>,
    page: Page,
    total: u64,
    pruning: &QueryPruning,
    window: Option<(i64, i64)>,
) -> Response {
    success(
        items,
        Some(pagination(page, total)),
        precision(pruning, window),
    )
}

#[derive(Debug)]
pub(crate) enum ApiError {
    Query(QueryError),
    Metadata(rusqlite::Error),
}

impl From<QueryError> for ApiError {
    fn from(error: QueryError) -> Self {
        Self::Query(error)
    }
}

impl From<io::Error> for ApiError {
    fn from(error: io::Error) -> Self {
        Self::Query(error.into())
    }
}

impl From<std::net::AddrParseError> for ApiError {
    fn from(error: std::net::AddrParseError) -> Self {
        io::Error::new(io::ErrorKind::InvalidData, error).into()
    }
}

impl From<rusqlite::Error> for ApiError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Metadata(error)
    }
}

pub(super) fn respond(result: Result<Response, ApiError>) -> Response {
    match result {
        Ok(response) => response,
        Err(ApiError::Query(QueryError::InvalidPlan(message))) => api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_query_precision",
            &message,
        ),
        Err(ApiError::Query(QueryError::ScanBudget(resource))) => {
            scan_budget_exceeded_response(resource)
        }
        Err(ApiError::Query(QueryError::Busy)) => with_retry_after(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "query_busy",
            "traffic query executor is busy",
        )),
        Err(ApiError::Query(QueryError::TimedOut)) => api_error(
            StatusCode::GATEWAY_TIMEOUT,
            "query_timeout",
            "traffic query timed out",
        ),
        Err(ApiError::Query(error)) => {
            tracing::warn!(%error, "traffic rollup failed");
            storage_error(error)
        }
        Err(ApiError::Metadata(error)) => {
            tracing::warn!(%error, "SQLite metadata query failed for traffic rollup");
            storage_error(error)
        }
    }
}

pub(crate) fn scan_budget_exceeded_response(resource: &str) -> Response {
    let limits = netqmon_storage::query::QueryLimits::from_env();
    let (resource_key, limit, env_var): (&str, Option<u64>, Option<&str>) = match resource {
        "Parquet parts" => (
            "parquet_parts",
            u64::try_from(limits.scan_parts).ok(),
            Some("NETQMON_QUERY_SCAN_PARTS"),
        ),
        "Parquet bytes" => (
            "parquet_bytes",
            Some(limits.scan_bytes),
            Some("NETQMON_QUERY_SCAN_BYTES"),
        ),
        "Parquet rows" => (
            "parquet_rows",
            Some(limits.scan_rows),
            Some("NETQMON_QUERY_SCAN_ROWS"),
        ),
        "hot projection rows" => (
            "hot_projection_rows",
            u64::try_from(limits.hot_scan_rows).ok(),
            Some("NETQMON_QUERY_HOT_SCAN_ROWS"),
        ),
        "session rows" => ("session_rows", None, Some("NETQMON_QUERY_SCAN_ROWS")),
        "session bytes" => ("session_bytes", None, Some("NETQMON_QUERY_SCAN_BYTES")),
        "API rollup groups" => ("rollup_groups", None, None),
        _ => ("other", None, None),
    };
    let mut details = serde_json::Map::new();
    details.insert("resource".to_owned(), serde_json::json!(resource_key));
    if let Some(limit) = limit {
        details.insert("limit".to_owned(), serde_json::json!(limit));
    }
    if let Some(env_var) = env_var {
        details.insert("env_var".to_owned(), serde_json::json!(env_var));
    }
    super::api_error_response(
        StatusCode::UNPROCESSABLE_ENTITY,
        &serde_json::json!({
            "code": "query_budget_exceeded",
            "message": resource,
            "details": details,
        }),
    )
}

pub(crate) fn with_retry_after(mut response: Response) -> Response {
    response.headers_mut().insert(
        axum::http::header::RETRY_AFTER,
        axum::http::HeaderValue::from_static("1"),
    );
    response
}

#[cfg(test)]
mod tests;

pub(super) fn respond_query_error(error: QueryError) -> Response {
    respond(Err(error.into()))
}

pub(super) fn serve_or_error<T>(
    queries: &Mutex<StoreQueries>,
    endpoint: impl FnOnce(&StoreQueries) -> Result<T, Response>,
) -> Result<T, Response> {
    match lock_for_query(queries) {
        Ok(queries) => endpoint(&queries),
        Err(error) => Err(respond(Err(error.into()))),
    }
}

pub(super) fn serve(
    queries: &Mutex<StoreQueries>,
    endpoint: impl FnOnce(&StoreQueries) -> Response,
) -> Response {
    match lock_for_query(queries) {
        Ok(queries) => endpoint(&queries),
        Err(error) => respond(Err(error.into())),
    }
}
