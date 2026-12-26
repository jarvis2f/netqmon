use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::{Duration, Instant};

use rusqlite::{Error, Result, params};
use serde_json::{Value, json};

use super::{
    HOUR, LEVELS, MINUTE, QualityStore,
    stats::{Stats, decode},
};

#[derive(Default, Ord, PartialOrd, Eq, PartialEq, Clone)]
struct Source {
    id: String,
    method: String,
    family: String,
    path: String,
}

#[derive(Default)]
struct Summary {
    stats: Stats,
    first: Option<Source>,
    mixed: bool,
    icmp: bool,
}

impl Summary {
    fn add(&mut self, source: &Source, stats: &Stats) -> Result<()> {
        if let Some(first) = &self.first {
            self.mixed |= first != source;
            self.icmp &= source.method == "icmp";
        } else {
            self.first = Some(source.clone());
            self.icmp = source.method == "icmp";
        }
        self.stats.merge(stats, false)
    }
}

#[derive(Default)]
struct Group {
    basic: Summary,
    deep: Summary,
    interfaces: Summary,
    availability: Summary,
    coverage: Summary,
}

impl Group {
    fn value(&self, filters: &HashMap<String, String>, interface_only: bool) -> Value {
        let primary = if self.basic.first.is_some() {
            &self.basic
        } else if interface_only {
            &self.interfaces
        } else if self.deep.first.is_some() {
            &self.deep
        } else {
            &self.coverage
        };
        let mut value = primary.stats.summary(!primary.mixed, primary.icmp);
        let measurements = filters.get("measurements").map(String::as_str);
        let displayed = if measurements == Some("wan") {
            &self.availability
        } else {
            primary
        };
        value["source_status"] = json!(if displayed.first.is_none() {
            "empty"
        } else if displayed.mixed {
            "mixed"
        } else {
            "single"
        });
        if measurements == Some("active") && primary.mixed {
            value["loss_pct"] = Value::Null;
        }
        if let Some(first) = primary.first.as_ref() {
            if !primary.mixed {
                value["source"] = json!(first.method);
            }
            if first.method == "passive_tcp" {
                value["syn_retries"] = json!(primary.stats.syn_retries);
                value["resets"] = json!(primary.stats.resets);
                value["incomplete"] = json!(primary.stats.incomplete);
            }
        }
        if self.coverage.first.is_some() && !std::ptr::eq(primary, &self.coverage) {
            value["capture"] = self.coverage.stats.summary(false, false);
        }
        if self.availability.first.is_some() {
            let epochs = &self.availability;
            value["availability_pct"] = json!((!epochs.mixed).then(|| super::stats::ratio(
                epochs.stats.successes,
                epochs.stats.attempts,
                100.0
            )));
            value["availability_epochs"] = json!(epochs.stats.results);
        }
        if self.deep.first.is_some() && !self.deep.mixed {
            let stats = &self.deep.stats;
            value["zero_windows"] = json!(stats.zero_windows);
            value["ecn_ce"] = json!(stats.ecn_ce);
            value["ece"] = json!(stats.ece);
            value["cwr"] = json!(stats.cwr);
            value["client_latency_ms"] = json!(super::stats::ratio(
                stats.client_latency_us,
                stats.client_latency_count,
                0.001
            ));
            if stats.segments > 0 {
                value["sampled_payload_bytes"] = json!(stats.segments);
                value["suspected_retransmitted_bytes"] = json!(stats.retransmitted);
            }
            value["retransmission_pct"] = json!(super::stats::ratio(
                stats.retransmitted,
                stats.segments,
                100.0
            ));
        }
        let interface = &self.interfaces;
        if !interface.mixed
            && interface.first.is_some()
            && primary.first.as_ref().is_none_or(|p| {
                !primary.mixed && interface.first.as_ref().is_some_and(|i| i.path == p.path)
            })
        {
            let mut metrics = interface.stats.summary(false, false);
            for k in ["rx_bps", "tx_bps", "drops", "backlog_bytes", "qlen"] {
                value[k] = metrics[k].take();
            }
        }
        let load = |rate: &str, capacity: &str| {
            let capacity = filters.get(capacity)?.parse::<f64>().ok()?;
            (capacity.is_finite() && capacity > 0.)
                .then_some(value[rate].as_f64()? * 100. / capacity)
        };
        value["utilization_pct"] = json!(
            load("rx_bps", "download_bps")
                .into_iter()
                .chain(load("tx_bps", "upload_bps"))
                .max_by(f64::total_cmp)
        );
        value
    }
}

impl QualityStore {
    // Passive source keys retain the original ifindex. Only attach a display
    // name when this gateway used a single name in the requested buckets.
    fn passive_names(
        &self,
        gateway: &str,
        width: u64,
        from: u64,
        to: u64,
        sources: &BTreeSet<Source>,
    ) -> Result<HashMap<String, String>> {
        let mut names = HashMap::new();
        let paths: BTreeSet<_> = sources
            .iter()
            .filter(|s| {
                matches!(s.method.as_str(), "passive_dns" | "passive_tcp")
                    && s.path.starts_with("if-")
            })
            .map(|s| s.path.as_str())
            .collect();
        if paths.is_empty() {
            return Ok(names);
        }
        let mut stmt = self.db.prepare_cached(
            "SELECT 'if-' || substr(id,1,instr(id,'-')-1) AS iface, min(path)
             FROM quality_bucket WHERE gateway_id=? AND dimension='interface' AND deep=0
             AND width_ms=? AND at_ms>=? AND at_ms<? AND path<>'' AND method='netlink'
             GROUP BY iface HAVING min(path)=max(path)",
        )?;
        let mut rows = stmt.query(params![gateway, width, from, to])?;
        while let Some(row) = rows.next()? {
            let path: String = row.get(0)?;
            if paths.contains(path.as_str()) {
                names.insert(path, row.get(1)?);
            }
        }
        Ok(names)
    }

    // When a single-outlet gateway captures passive TCP on an unmapped
    // interface (e.g. a bridge slave or LAN port recorded as `if-<ifindex>`),
    // allow falling back to that unique passive path for active series views
    // only when no exact-path passive data exists and the gateway has at most
    // one observed interface path in the window.
    fn fallback_passive_tcp_path(
        &self,
        gateway: &str,
        width: u64,
        from: u64,
        to: u64,
        family: &str,
    ) -> Result<Option<String>> {
        let mut iface_stmt = self.db.prepare_cached(
            "SELECT DISTINCT path FROM quality_bucket
             WHERE gateway_id=? AND dimension='interface' AND deep=0
             AND width_ms=? AND at_ms>=? AND at_ms<? AND path<>''
             LIMIT 2",
        )?;
        let iface_count = iface_stmt
            .query_map(params![gateway, width, from, to], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>>>()?
            .len();
        if iface_count > 1 {
            return Ok(None);
        }
        let mut passive_stmt = self.db.prepare_cached(
            "SELECT DISTINCT path FROM quality_bucket
             WHERE gateway_id=? AND dimension='gateway' AND deep=1
             AND width_ms=? AND at_ms>=? AND at_ms<?
             AND method='passive_tcp' AND (?5='' OR family=?5) AND path LIKE 'if-%'
             LIMIT 2",
        )?;
        let paths = passive_stmt
            .query_map(params![gateway, width, from, to, family], |r| {
                r.get::<_, String>(0)
            })?
            .collect::<Result<Vec<_>>>()?;
        if paths.len() == 1 {
            Ok(paths.into_iter().next())
        } else {
            Ok(None)
        }
    }

    pub fn query(
        &self,
        gateway: &str,
        resource: &str,
        filters: &HashMap<String, String>,
        pro: bool,
    ) -> Result<Value> {
        let start = Instant::now();
        self.db
            .progress_handler(2000, Some(move || start.elapsed() > Duration::from_secs(2)))?;
        let result = self.read_windows(gateway, resource, filters, pro);
        self.db.progress_handler(0, None::<fn() -> bool>)?;
        result
    }

    fn read_windows(
        &self,
        gateway: &str,
        resource: &str,
        f: &HashMap<String, String>,
        pro: bool,
    ) -> Result<Value> {
        let filter = |k: &str| f.get(k).map_or("", String::as_str);
        let number = |k: &str, default: u64| {
            f.get(k).map_or(Ok(default), |v| {
                v.parse::<u64>().map_err(|_| Error::InvalidQuery)
            })
        };
        let list = !matches!(resource, "overview" | "series");
        let (dimension, id) = match resource {
            "targets" => ("target", filter("target_id")),
            "interfaces" => ("interface", filter("interface_id")),
            "clients" => ("client", filter("client_id")),
            "applications" => ("application", filter("application_id")),
            "overview" | "series" if f.contains_key("application_id") => {
                ("application", filter("application_id"))
            }
            "overview" | "series" if f.contains_key("client_id") => ("client", filter("client_id")),
            "overview" | "series" if f.contains_key("target_id") => ("target", filter("target_id")),
            "overview" | "series" if f.contains_key("interface_id") => {
                ("interface", filter("interface_id"))
            }
            "overview" | "series" => ("", ""),
            _ => return Err(Error::InvalidQuery),
        };
        if !pro && (dimension == "application" || f.contains_key("application_id")) {
            return Err(Error::InvalidQuery);
        }
        let latest: u64 = self.db.query_row(
            "SELECT coalesce(max(ingested_at),0) FROM quality_streams WHERE gateway_id=?",
            [gateway],
            |r| r.get(0),
        )?;
        let to = number("to_ms", latest.saturating_add(1))?;
        let from = number("from_ms", to.saturating_sub(HOUR))?;
        let detailed = matches!(dimension, "client" | "application");
        let by_id = list && detailed && filter("group_by") == "id";
        let latest_target = resource == "targets" && filter("group_by") == "latest";
        let mut selected_targets = HashMap::<String, (u64, Source)>::new();
        let by_path = resource == "interfaces" && filter("group_by") == "path";
        let by_source = resource == "interfaces" && filter("group_by") == "source";
        let width = LEVELS
            .into_iter()
            .find(|&(width, base, detail)| {
                let ttl = if detailed { detail } else { base };
                ttl > 0
                    && latest.saturating_sub(from) <= ttl
                    && to.saturating_sub(from) / width <= 2400
            })
            .map_or(HOUR, |l| l.0);
        let point_limit = number("points", 720)?.clamp(1, 720);
        let stride = to
            .saturating_sub(from)
            .div_ceil(width)
            .div_ceil(point_limit)
            .max(1)
            * width;
        let mut points = BTreeMap::<u64, Group>::new();
        let mut items = BTreeMap::<Source, Group>::new();
        let mut overview = Group::default();
        let mut source_options = BTreeSet::new();
        const FILTER: &str = "gateway_id=?1 AND dimension=?2 AND deep IN (0,?3)
 AND width_ms=span_width AND at_ms>=span_start AND at_ms<span_end
 AND (?7='' OR id=?7) AND (?8='' OR method=?8) AND (?9='' OR family=?9)
 AND (?10 IS NULL OR path=?10)";
        // Interface IDs are ifindex-generation-kind-handle-parent. Select the
        // same logical keys for paging and aggregation, including historical
        // samples from before a link reset. Never page the raw rows first.
        let (keys, predicate) = if by_source {
            (
                "substr(ltrim(substr(id,instr(id,'-')+1),'0123456789'),2),method,family,path",
                format!("{FILTER} AND id NOT GLOB '*-noqueue-*'"),
            )
        } else {
            ("id,method,family,path", FILTER.to_owned())
        };
        let rollup = if list && (detailed || by_path || by_source) && width == MINUTE {
            15 * MINUTE
        } else if list && (detailed || by_path || by_source) && width == 15 * MINUTE {
            HOUR
        } else {
            width
        };
        let left = from.div_ceil(rollup).saturating_mul(rollup);
        let right = to / rollup * rollup;
        let spans = if rollup > width && left < right {
            "VALUES (?4,?5,?13), (?14,?13,?15), (?4,?15,?6)"
        } else {
            "VALUES (?4,?5,?6)"
        };
        let mut sql = format!(
            "WITH spans(span_width,span_start,span_end) AS ({spans})
             SELECT at_ms,{keys},deep,stats,latest_observed_at FROM spans CROSS JOIN quality_bucket WHERE {predicate}"
        );
        let limit = number("limit", 50)?.clamp(1, 100);
        let offset = (number("page", 1)?.clamp(1, 10000) - 1) * limit;
        if list {
            let page_key = if by_id || latest_target {
                "id"
            } else if by_path {
                "CASE WHEN path='' THEN id ELSE '' END,path"
            } else {
                keys
            };
            sql.push_str(&format!(
                " AND ({page_key}) IN (
                SELECT DISTINCT {page_key} FROM spans CROSS JOIN quality_bucket WHERE {predicate}
                ORDER BY {page_key} LIMIT ?11 OFFSET ?12)"
            ));
        }
        let mut stmt = self.db.prepare_cached(&sql)?;
        let parameter_count = stmt.parameter_count();
        let mut found_target = false;
        let measurements = filter("measurements");
        let scoped = !dimension.is_empty() || !filter("method").is_empty();
        for kind in ["target", "gateway", "client", "application", "interface"] {
            let extension = resource == "series"
                && (dimension.is_empty() || dimension == "target")
                && match measurements {
                    "passive" | "wan" => false,
                    _ => matches!(kind, "interface" | "gateway"),
                };
            let selected = if dimension.is_empty() {
                match measurements {
                    "active" => kind == "target",
                    "passive" | "wan" => kind == "gateway",
                    _ => matches!(kind, "target" | "gateway"),
                }
            } else {
                kind == dimension
            };
            if !extension && !selected {
                continue;
            }
            let bindings = params![
                gateway,
                kind,
                pro,
                width,
                from,
                to,
                if extension { "" } else { id },
                if measurements == "wan" {
                    "availability"
                } else if extension && (kind == "interface" || found_target) {
                    ""
                } else {
                    filter("method")
                },
                if kind == "interface" {
                    ""
                } else {
                    filter("family")
                },
                f.get("path").filter(|path| !path.is_empty()
                    || (kind == "target" && !id.is_empty() && measurements == "active")),
                limit + 1,
                offset,
                left,
                rollup,
                right
            ];
            let mut rows = stmt.query(&bindings[..parameter_count])?;
            while let Some(row) = rows.next()? {
                let deep: bool = row.get(5)?;
                let supplemental = kind == "gateway"
                    && (measurements == "active" || found_target || dimension == "target");
                let availability = kind == "gateway" && row.get_ref(2)?.as_str()? == "availability";
                if (availability
                    && (scoped || matches!(measurements, "active" | "passive"))
                    && measurements != "wan")
                    || (supplemental && !availability && (!deep || resource != "series"))
                {
                    continue;
                }
                found_target |= kind == "target";
                let mut source = Source {
                    id: if kind == "gateway" && row.get_ref(2)?.as_str()? == "passive_tcp" {
                        String::new()
                    } else {
                        row.get(1)?
                    },
                    method: row.get(2)?,
                    family: row.get(3)?,
                    path: row.get(4)?,
                };
                if kind == "interface" && extension {
                    if let Some((end, _)) = source.id.match_indices('-').nth(1) {
                        source.id.truncate(end);
                    }
                }
                if matches!(measurements, "passive" | "wan") && !list {
                    // Empty paths are distinct from named interfaces. Match the
                    // normalized ID so TCP directions stay together while DNS
                    // observations on the router and in transit stay separate.
                    if f.contains_key("id")
                        && (source.id != filter("id")
                            || source.path != filter("path")
                            || source.family != filter("family"))
                    {
                        continue;
                    }
                    if resource == "overview"
                        && source.method != "coverage"
                        && source_options.len() < 50
                    {
                        source_options.insert(source.clone());
                    }
                }
                if latest_target {
                    // Keep all buckets of the winning source, even if the route
                    // switched away and back.
                    let at = row.get::<_, u64>(7)?;
                    if selected_targets
                        .get(&source.id)
                        .is_none_or(|(time, key)| (at, &source) > (*time, key))
                    {
                        selected_targets.insert(source.id.clone(), (at, source.clone()));
                    }
                }
                if by_path {
                    let path = Source {
                        id: if source.path.is_empty() {
                            source.id.clone()
                        } else {
                            String::new()
                        },
                        path: source.path,
                        method: source.method,
                        ..Source::default()
                    };
                    let group = items.entry(path.clone()).or_default();
                    // Link rate samples and interval deltas are safe to combine
                    // after a counter reset. Queue stats
                    // stay in the source-specific detail list.
                    if source.id.ends_with("--0-0") {
                        let stats = decode(row.get_ref(6)?.as_str()?)?;
                        group.interfaces.add(&path, &stats)?;
                    }
                    continue;
                }
                let mut stats: Stats = decode(row.get_ref(6)?.as_str()?)?;
                if kind == "interface" && extension {
                    stats.results.clear();
                }
                let group = match resource {
                    "overview" => &mut overview,
                    "series" => {
                        let at: u64 = row.get(0)?;
                        let origin = from.div_ceil(width) * width;
                        let at = origin + at.saturating_sub(origin) / stride * stride;
                        if (supplemental && !availability)
                            || (kind == "interface" && extension && scoped)
                        {
                            let Some(group) = points.get_mut(&at) else {
                                continue;
                            };
                            if group.basic.mixed
                                || group
                                    .basic
                                    .first
                                    .as_ref()
                                    .is_none_or(|primary| primary.path != source.path)
                            {
                                continue;
                            }
                            group
                        } else {
                            points.entry(at).or_default()
                        }
                    }
                    _ => items.entry(source.clone()).or_default(),
                };
                let summary = if kind == "gateway" && source.method == "coverage" {
                    &mut group.coverage
                } else if availability {
                    &mut group.availability
                } else if kind == "interface" {
                    &mut group.interfaces
                } else if deep {
                    &mut group.deep
                } else {
                    &mut group.basic
                };
                summary.add(&source, &stats)?;
            }
            if kind == "gateway"
                && resource == "series"
                && pro
                && (measurements == "active" || found_target || dimension == "target")
                && !points.is_empty()
                && !points.values().any(|g| g.deep.first.is_some())
            {
                let mut primary_path: Option<&str> = None;
                let mut single_primary = true;
                for group in points.values() {
                    if group.basic.mixed {
                        single_primary = false;
                        break;
                    }
                    let Some(first) = group.basic.first.as_ref() else {
                        continue;
                    };
                    if first.path.is_empty() {
                        single_primary = false;
                        break;
                    }
                    if let Some(prev) = primary_path {
                        if prev != first.path {
                            single_primary = false;
                            break;
                        }
                    } else {
                        primary_path = Some(first.path.as_str());
                    }
                }
                if single_primary
                    && let Some(active_path) = primary_path
                    && let Some(fallback_path) =
                        self.fallback_passive_tcp_path(gateway, width, from, to, filter("family"))?
                    && fallback_path != active_path
                {
                    let mut fb_stmt = self.db.prepare_cached(
                        "SELECT at_ms,family,path,stats FROM quality_bucket
                         WHERE gateway_id=? AND dimension='gateway' AND deep=1
                         AND width_ms=? AND at_ms>=? AND at_ms<?
                         AND method='passive_tcp' AND (?5='' OR family=?5) AND path=?",
                    )?;
                    let mut fb_rows = fb_stmt.query(params![
                        gateway,
                        width,
                        from,
                        to,
                        filter("family"),
                        fallback_path
                    ])?;
                    let origin = from.div_ceil(width) * width;
                    while let Some(row) = fb_rows.next()? {
                        let at: u64 = row.get(0)?;
                        let at = origin + at.saturating_sub(origin) / stride * stride;
                        let Some(group) = points.get_mut(&at) else {
                            continue;
                        };
                        if group.basic.mixed || group.basic.first.is_none() {
                            continue;
                        }
                        let source = Source {
                            id: String::new(),
                            method: "passive_tcp".to_owned(),
                            family: row.get(1)?,
                            path: row.get(2)?,
                        };
                        let stats: Stats = decode(row.get_ref(3)?.as_str()?)?;
                        group.deep.add(&source, &stats)?;
                    }
                }
            }
        }
        if list {
            if latest_target {
                items.retain(|source, _| selected_targets[&source.id].1 == *source);
            }
            if by_id {
                let mut entities = BTreeMap::<Source, Group>::new();
                for (source, group) in items {
                    let entity = entities
                        .entry(Source {
                            id: source.id.clone(),
                            ..Source::default()
                        })
                        .or_default();
                    // Basic and deep observations can carry the same measurements.
                    // Select the primary stats per source before combining sources.
                    let primary = if group.basic.first.is_some() {
                        &group.basic
                    } else {
                        &group.deep
                    };
                    entity.basic.add(&source, &primary.stats)?;
                    if group.deep.first.is_some() {
                        entity.deep.add(&source, &group.deep.stats)?;
                    }
                }
                items = entities;
            }
            let page_size = usize::try_from(limit).map_err(|_| Error::InvalidQuery)?;
            let has_more = items.len() > page_size;
            let items = items
                .into_iter()
                .take(page_size)
                .map(|(key, group)| {
                    let source = if by_id && !group.basic.mixed {
                        group.basic.first.as_ref().unwrap_or(&key)
                    } else {
                        &key
                    };
                    let mut value = group.value(f, dimension == "interface");
                    let id = if by_path && !key.path.is_empty() {
                        &key.path
                    } else {
                        &key.id
                    };
                    value["id"] = json!(id);
                    value["label"] = json!(id);
                    if by_source {
                        let mut parts = id.rsplitn(3, '-');
                        let parent = parts.next().and_then(|s| s.parse::<u32>().ok());
                        let handle = parts.next().and_then(|s| s.parse::<u32>().ok());
                        if let (Some(kind), Some(handle), Some(parent)) =
                            (parts.next(), handle, parent)
                        {
                            if kind.is_empty() {
                                value["id"] = json!("link");
                                value["label"] = json!("link");
                            } else {
                                value["kind"] = json!(kind);
                                value["handle"] = json!(handle);
                                value["parent"] = json!(parent);
                            }
                        }
                    }
                    value["family"] = json!(source.family);
                    value["path"] = json!(source.path);
                    value["method"] = json!(source.method);
                    value
                })
                .collect::<Vec<_>>();
            let mut response = json!({"has_more":has_more});
            response["items"] = Value::Array(items);
            Ok(response)
        } else if resource == "series" {
            let points = points
                .into_iter()
                .map(|(at, group)| {
                    let mut value = group.value(f, dimension == "interface");
                    value["at_ms"] = json!(at);
                    value
                })
                .collect::<Vec<_>>();
            let mut response = json!({"step_ms":stride});
            response["points"] = Value::Array(points);
            Ok(response)
        } else {
            let mut value = overview.value(f, dimension == "interface");
            if value["source_status"] == "mixed" && !source_options.is_empty() {
                let names = self.passive_names(gateway, width, from, to, &source_options)?;
                value["source_options"] = Value::Array(source_options.into_iter().map(|source| {
                    let mut option = json!({"id":source.id,"method":source.method,"family":source.family,"path":source.path});
                    if let Some(name) = names.get(&source.path) {
                        option["interface_name"] = json!(name);
                    }
                    option
                }).collect());
            }
            Ok(value)
        }
    }
}
