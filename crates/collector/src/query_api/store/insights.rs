use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, Hasher};
use std::net::IpAddr;

use netqmon_storage::engine::{DeviceId, DictionaryKind, InsightRow};
use netqmon_storage::insight_minutes::MAX_INSIGHT_RETENTION_MS;
use netqmon_storage::query::{Dimension, FactKey, RollupProjection, RollupResult};
use serde_json::json;

use super::*;
use crate::QueryContext;
use crate::insights::{AffectedClient, Insight, InsightSeverity, InsightWindow};
use crate::realtime::RealtimeSnapshot;

const PT_CORRELATION_WINDOW_MS: u64 = 30 * 60 * 1000;
const INLINE_ID_CACHE_LIMIT: usize = 4096;

#[derive(Clone, Copy)]
struct FastBuildHasher(u64);

impl Default for FastBuildHasher {
    fn default() -> Self {
        Self(std::collections::hash_map::RandomState::new().hash_one(0_u64))
    }
}

impl BuildHasher for FastBuildHasher {
    type Hasher = FastHasher;

    fn build_hasher(&self) -> Self::Hasher {
        FastHasher(self.0)
    }
}

struct FastHasher(u64);

impl FastHasher {
    #[inline]
    fn mix(&mut self, word: u64) {
        self.0 = (self.0.rotate_left(5) ^ word).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
}

impl Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0 ^ (self.0 >> 32)
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut chunks = bytes.chunks_exact(8);
        for chunk in &mut chunks {
            self.mix(u64::from_ne_bytes(chunk.try_into().unwrap()));
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            let mut buf = [0_u8; 8];
            buf[..rem.len()].copy_from_slice(rem);
            self.mix(u64::from_ne_bytes(buf));
        }
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.mix(u64::from(i));
    }

    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.mix(u64::from(i));
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.mix(u64::from(i));
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.mix(i);
    }

    #[inline]
    fn write_u128(&mut self, i: u128) {
        self.mix(i as u64);
        self.mix((i >> 64) as u64);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.mix(i as u64);
    }
}

type FastHashMap<K, V> = HashMap<K, V, FastBuildHasher>;
type FastHashSet<K> = HashSet<K, FastBuildHasher>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProtoTag {
    None,
    Bittorrent,
    Ike,
    IpsecEsp,
    Pptp,
    Gre,
    L2tp,
}

#[derive(Clone, Copy)]
struct ProtoMeta {
    unknown: bool,
    tag: ProtoTag,
}

impl ProtoMeta {
    const EMPTY: Self = Self {
        unknown: true,
        tag: ProtoTag::None,
    };

    fn from_str(protocol: &str) -> Self {
        let (unknown, tag) = match protocol {
            "" | "unknown" => (true, ProtoTag::None),
            "bittorrent" => (false, ProtoTag::Bittorrent),
            "ike" => (false, ProtoTag::Ike),
            "ipsec_esp" => (false, ProtoTag::IpsecEsp),
            "pptp" => (false, ProtoTag::Pptp),
            "gre" => (false, ProtoTag::Gre),
            "l2tp" => (false, ProtoTag::L2tp),
            _ => (false, ProtoTag::None),
        };
        Self { unknown, tag }
    }
}

struct IdCache<T: Copy> {
    inline: Vec<Option<T>>,
    overflow: FastHashMap<u64, T>,
}

impl<T: Copy> Default for IdCache<T> {
    fn default() -> Self {
        Self {
            inline: Vec::new(),
            overflow: FastHashMap::default(),
        }
    }
}

impl<T: Copy> IdCache<T> {
    #[inline]
    fn get_or_init(
        &mut self,
        id: u64,
        zero_default: T,
        compute: impl FnOnce(u64) -> Result<T, ApiError>,
    ) -> Result<T, ApiError> {
        if id == 0 {
            return Ok(zero_default);
        }
        if id < INLINE_ID_CACHE_LIMIT as u64 {
            let idx = id as usize;
            if idx < self.inline.len() {
                if let Some(val) = self.inline[idx] {
                    return Ok(val);
                }
                let val = compute(id)?;
                self.inline[idx] = Some(val);
                return Ok(val);
            }
            self.inline.resize(idx + 1, None);
            let val = compute(id)?;
            self.inline[idx] = Some(val);
            return Ok(val);
        }
        if let Some(&val) = self.overflow.get(&id) {
            return Ok(val);
        }
        let val = compute(id)?;
        self.overflow.insert(id, val);
        Ok(val)
    }
}

struct DictResolvers<'a> {
    queries: &'a StoreQueries,
    app_unknown: IdCache<bool>,
    proto_meta: IdCache<ProtoMeta>,
    cat_p2p: IdCache<bool>,
}

impl<'a> DictResolvers<'a> {
    fn new(queries: &'a StoreQueries) -> Self {
        Self {
            queries,
            app_unknown: IdCache::default(),
            proto_meta: IdCache::default(),
            cat_p2p: IdCache::default(),
        }
    }

    #[inline]
    fn is_app_unknown(&mut self, id: u64) -> Result<bool, ApiError> {
        let queries = self.queries;
        self.app_unknown.get_or_init(id, true, |id| {
            let s = queries.resolve(DictionaryKind::Application, id)?;
            Ok(matches!(s, "" | "unknown"))
        })
    }

    #[inline]
    fn proto_meta(&mut self, id: u64) -> Result<ProtoMeta, ApiError> {
        let queries = self.queries;
        self.proto_meta.get_or_init(id, ProtoMeta::EMPTY, |id| {
            let s = queries.resolve(DictionaryKind::Protocol, id)?;
            Ok(ProtoMeta::from_str(s))
        })
    }

    #[inline]
    fn is_cat_p2p(&mut self, id: u64) -> Result<bool, ApiError> {
        let queries = self.queries;
        self.cat_p2p.get_or_init(id, false, |id| {
            let s = queries.resolve(DictionaryKind::Category, id)?;
            Ok(s == "p2p")
        })
    }
}

#[cfg(test)]
#[inline]
fn is_unknown_dict_value(value: &str) -> bool {
    matches!(value, "" | "unknown")
}

#[inline]
fn encrypted_dns_provider_ip(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => match v4.octets() {
            [1, 1, 1, 1] | [1, 0, 0, 1] => Some("Cloudflare"),
            [8, 8, 8, 8] | [8, 8, 4, 4] => Some("Google"),
            [9, 9, 9, 9] | [149, 112, 112, 112] => Some("Quad9"),
            _ => None,
        },
        IpAddr::V6(v6) => match v6.segments() {
            [0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111]
            | [0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1001] => Some("Cloudflare"),
            [0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888]
            | [0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8844] => Some("Google"),
            [0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x00fe] | [0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x0009] => {
                Some("Quad9")
            }
            _ => None,
        },
    }
}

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
            if let Some(traffic_device_id) = self.backend.device_id(&gateway_id, &mac) {
                map.insert(
                    traffic_device_id,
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
        let generation = match self.backend.query_generation() {
            Ok(generation) => generation,
            Err(error) => return respond(Err(error.into())),
        };
        super::super::execution::cached_insights(
            super::super::execution::InsightsCacheKey {
                generation,
                from: window.from,
                to: window.to,
                limit: window.limit,
                lag_threshold_ms,
                high_upload_threshold_bytes,
            },
            || {
                self.build_insights(
                    inner,
                    snapshot,
                    window,
                    lag_threshold_ms,
                    high_upload_threshold_bytes,
                )
                .map_err(|error| respond(Err(error)))
            },
        )
    }

    fn build_insights(
        &self,
        inner: &QueryContext<'_>,
        snapshot: &RealtimeSnapshot,
        window: InsightWindow,
        lag_threshold_ms: u64,
        high_upload_threshold_bytes: u64,
    ) -> Result<Vec<Insight>, ApiError> {
        // Aggregate rollup and SQLite analyses cover the whole requested window.
        // Minute-level heuristics (DNS, VPN pairing, trackers, protocol anomalies)
        // only have the in-memory minute history. A longer window, or one that
        // partially fell out of that history, must still answer: use the
        // retained tail and let the aggregate analyses cover the rest instead
        // of failing the whole request with a budget error.
        let retained_ms = u64::try_from(MAX_INSIGHT_RETENTION_MS).unwrap_or(0);
        let requested_ms = window.to.saturating_sub(window.from);
        let from = if requested_ms > retained_ms {
            window.from.max(window.to.saturating_sub(retained_ms))
        } else {
            window.from
        };
        let rows = if from < window.to {
            self.backend
                .insight_window(to_i64(from), to_i64(window.to))?
                .rows
        } else {
            Vec::new()
        };

        let connection = inner.storage.connection();
        let device_map = self.insight_device_map(connection)?;
        let mut items = crate::insights::device::query_new_device_insights(connection, window)?;

        let mut dict = DictResolvers::new(self);
        items.extend(Self::analyze_minute_rows(
            &rows,
            &device_map,
            window,
            &mut dict,
            |id| self.resolve(DictionaryKind::Protocol, u64::from(id)),
            |id| self.backend.insight_protocol_first_seen(id),
        )?);

        let time_window = Some((to_i64(window.from), to_i64(window.to)));
        let app_proto_current = self.rollup(
            time_window,
            Dimension::ApplicationProtocol,
            RollupProjection::default(),
        )?;
        if let Some(insight) =
            self.unknown_ratio_insight_from_rollup(&app_proto_current, window, &mut dict)?
        {
            items.push(insight);
        }
        items.extend(self.application_spike_insights_from_rollup(
            &app_proto_current,
            window,
            &mut dict,
        )?);

        if !device_map.is_empty() {
            let device_current =
                self.rollup(time_window, Dimension::Device, RollupProjection::default())?;
            items.extend(Self::high_upload_insights_from_rollup(
                &device_current,
                &device_map,
                window,
                high_upload_threshold_bytes,
            ));
            items.extend(self.client_spike_insights_from_rollup(
                &device_current,
                &device_map,
                window,
            )?);
        }

        items.extend(crate::insights::capture::query_capture_insights(
            connection,
            snapshot,
            window,
            lag_threshold_ms,
        )?);

        items.sort_by_key(|item| std::cmp::Reverse(item.time));
        items.truncate(window.limit as usize);
        Ok(items)
    }

    fn analyze_minute_rows<'a>(
        rows: &[InsightRow],
        device_map: &HashMap<DeviceId, DeviceInsightMeta>,
        window: InsightWindow,
        dict: &mut DictResolvers<'_>,
        resolve_proto_str: impl FnMut(u32) -> Result<&'a str, ApiError>,
        first_seen: impl Fn(u32) -> Option<u64>,
    ) -> Result<Vec<Insight>, ApiError> {
        let mut client_index: FastHashMap<(DeviceId, IpAddr), usize> = FastHashMap::default();
        let mut clients: Vec<ClientAgg> = Vec::new();
        let mut last_client: Option<((DeviceId, IpAddr), usize)> = None;

        let mut dns_candidates: Vec<(u64, usize, Option<&'static str>)> = Vec::new();

        let mut latest_proto_inline: Vec<u64> = Vec::new();
        let mut latest_proto_overflow: FastHashMap<u32, u64> = FastHashMap::default();
        let mut seen_proto_ids: Vec<u32> = Vec::new();

        let mut pt_by_client: FastHashMap<IpAddr, PairRows> = FastHashMap::default();
        let mut ike_esp_groups: FastHashMap<VpnPairKey, PairRows> = FastHashMap::default();
        let mut pptp_gre_groups: FastHashMap<VpnPairKey, PairRows> = FastHashMap::default();
        let mut l2tp_ipsec_groups: FastHashMap<VpnPairKey, PairRows> = FastHashMap::default();

        let collect_dns = window.limit > 0;

        for (row_idx, row) in rows.iter().enumerate() {
            let key = row.key;
            let total = insight_bytes(row);
            let last_seen_ms = row.counts.last_seen_ms;

            let app_unknown = dict.is_app_unknown(u64::from(key.application))?;
            let proto_meta = dict.proto_meta(u64::from(key.protocol))?;

            let client_key = (key.device, key.client_ip);
            let cidx = match last_client {
                Some((cached_key, cached_idx)) if cached_key == client_key => cached_idx,
                _ => {
                    let idx = match client_index.get(&client_key) {
                        Some(&idx) => idx,
                        None => {
                            let idx = clients.len();
                            clients.push(ClientAgg::new(key.device, key.client_ip));
                            client_index.insert(client_key, idx);
                            idx
                        }
                    };
                    last_client = Some((client_key, idx));
                    idx
                }
            };
            let agg = &mut clients[cidx];
            if app_unknown && proto_meta.unknown {
                agg.unknown_bytes = agg.unknown_bytes.saturating_add(total);
            }
            agg.total_bytes = agg.total_bytes.saturating_add(total);
            agg.last_seen_ms = agg.last_seen_ms.max(last_seen_ms);
            match key.remote_ip {
                IpAddr::V4(v4) => {
                    agg.remote_v4.insert(v4.to_bits());
                }
                IpAddr::V6(v6) => {
                    agg.remote_v6.insert(v6.to_bits());
                }
            }

            if collect_dns && matches!(key.remote_port, 443 | 853) {
                let provider = encrypted_dns_provider_ip(key.remote_ip);
                if key.remote_port == 853 || provider.is_some() {
                    dns_candidates.push((last_seen_ms, row_idx, provider));
                }
            }

            if key.protocol != 0 {
                let pidx = key.protocol as usize;
                if pidx < INLINE_ID_CACHE_LIMIT {
                    if pidx >= latest_proto_inline.len() {
                        latest_proto_inline.resize(pidx + 1, 0);
                    }
                    let slot = &mut latest_proto_inline[pidx];
                    if *slot == 0 {
                        seen_proto_ids.push(key.protocol);
                    }
                    *slot = (*slot).max(last_seen_ms);
                } else {
                    let entry = latest_proto_overflow.entry(key.protocol).or_insert(0);
                    *entry = (*entry).max(last_seen_ms);
                }
            }

            let is_tracker = key.traffic_role == 1 && dict.is_cat_p2p(u64::from(key.category))?;
            let ptag = proto_meta.tag;
            let is_bittorrent = ptag == ProtoTag::Bittorrent;
            if is_tracker || is_bittorrent {
                let group = pt_by_client.entry(key.client_ip).or_default();
                if is_tracker {
                    group.left.push((last_seen_ms, row_idx));
                }
                if is_bittorrent {
                    group.right.push((last_seen_ms, row_idx));
                }
            }

            let is_ike = ptag == ProtoTag::Ike;
            let is_esp = ptag == ProtoTag::IpsecEsp || key.transport == 50;
            let is_pptp = ptag == ProtoTag::Pptp || (key.transport == 6 && key.remote_port == 1723);
            let is_gre = ptag == ProtoTag::Gre || key.transport == 47;
            let is_l2tp =
                ptag == ProtoTag::L2tp || (key.transport == 17 && key.remote_port == 1701);

            if is_ike || is_esp {
                let group = ike_esp_groups
                    .entry((key.client_ip, key.remote_ip, key.device))
                    .or_default();
                if is_ike {
                    group.left.push((last_seen_ms, row_idx));
                }
                if is_esp {
                    group.right.push((last_seen_ms, row_idx));
                }
            }
            if is_pptp || is_gre {
                let group = pptp_gre_groups
                    .entry((key.client_ip, key.remote_ip, key.device))
                    .or_default();
                if is_pptp {
                    group.left.push((last_seen_ms, row_idx));
                }
                if is_gre {
                    group.right.push((last_seen_ms, row_idx));
                }
            }
            let is_ipsec = is_ike || is_esp;
            if is_l2tp || is_ipsec {
                let group = l2tp_ipsec_groups
                    .entry((key.client_ip, key.remote_ip, key.device))
                    .or_default();
                if is_l2tp {
                    group.left.push((last_seen_ms, row_idx));
                }
                if is_ipsec {
                    group.right.push((last_seen_ms, row_idx));
                }
            }
        }

        let mut items = Vec::new();
        items.extend(emit_client_unknown_ratio_insights(
            &clients, device_map, window,
        ));
        items.extend(emit_encrypted_dns_insights(
            rows,
            dns_candidates,
            device_map,
            window,
        ));
        items.extend(emit_pt_tracker_correlation_insights(
            rows,
            pt_by_client,
            device_map,
            window,
        ));
        items.extend(emit_ike_esp_correlation_insights(
            rows,
            ike_esp_groups,
            device_map,
            window,
        ));
        items.extend(emit_pptp_gre_correlation_insights(
            rows,
            pptp_gre_groups,
            device_map,
            window,
        ));
        items.extend(emit_l2tp_ipsec_correlation_insights(
            rows,
            l2tp_ipsec_groups,
            device_map,
            window,
            dict,
        )?);
        let proto_iter = seen_proto_ids
            .into_iter()
            .map(|id| (id, latest_proto_inline[id as usize]))
            .chain(latest_proto_overflow);
        items.extend(emit_new_protocol_insights(
            proto_iter,
            window,
            resolve_proto_str,
            first_seen,
        )?);
        items.extend(emit_fanout_spike_insights(&clients, device_map, window));
        Ok(items)
    }

    fn unknown_ratio_insight_from_rollup(
        &self,
        rollup: &RollupResult,
        window: InsightWindow,
        dict: &mut DictResolvers<'_>,
    ) -> Result<Option<Insight>, ApiError> {
        let mut unknown_bytes = 0_u64;
        let mut total_bytes = 0_u64;
        let mut observed_at: Option<i64> = None;
        for row in &rollup.rows {
            let row_bytes = row
                .traffic
                .upload_bytes
                .saturating_add(row.traffic.download_bytes);
            total_bytes = total_bytes.saturating_add(row_bytes);
            let FactKey::ApplicationProtocol(application, protocol) = row.traffic.key else {
                unreachable!("application rollup returns application/protocol keys");
            };
            if dict.is_app_unknown(application.0)? && dict.proto_meta(protocol.0)?.unknown {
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

    #[cfg(test)]
    fn client_unknown_ratio_insights<'a>(
        rows: &[InsightRow],
        device_map: &HashMap<DeviceId, DeviceInsightMeta>,
        window: InsightWindow,
        mut resolve: impl FnMut(DictionaryKind, u32) -> Result<&'a str, ApiError>,
    ) -> Result<Vec<Insight>, ApiError> {
        let mut client_index: FastHashMap<(DeviceId, IpAddr), usize> = FastHashMap::default();
        let mut clients: Vec<ClientAgg> = Vec::new();
        for row in rows {
            let total = insight_bytes(row);
            let app_unknown =
                is_unknown_dict_value(resolve(DictionaryKind::Application, row.key.application)?);
            let proto_unknown =
                is_unknown_dict_value(resolve(DictionaryKind::Protocol, row.key.protocol)?);
            let client_key = (row.key.device, row.key.client_ip);
            let idx = *client_index.entry(client_key).or_insert_with(|| {
                let idx = clients.len();
                clients.push(ClientAgg::new(row.key.device, row.key.client_ip));
                idx
            });
            let agg = &mut clients[idx];
            if app_unknown && proto_unknown {
                agg.unknown_bytes = agg.unknown_bytes.saturating_add(total);
            }
            agg.total_bytes = agg.total_bytes.saturating_add(total);
            agg.last_seen_ms = agg.last_seen_ms.max(row.counts.last_seen_ms);
        }
        Ok(emit_client_unknown_ratio_insights(
            &clients, device_map, window,
        ))
    }

    #[cfg(test)]
    fn encrypted_dns_insights(
        rows: &[InsightRow],
        device_map: &HashMap<DeviceId, DeviceInsightMeta>,
        window: InsightWindow,
    ) -> Vec<Insight> {
        if window.limit == 0 {
            return Vec::new();
        }
        let mut dns_candidates = Vec::new();
        for (row_idx, row) in rows.iter().enumerate() {
            let key = row.key;
            if !matches!(key.remote_port, 443 | 853) {
                continue;
            }
            let provider = encrypted_dns_provider_ip(key.remote_ip);
            if key.remote_port == 443 && provider.is_none() {
                continue;
            }
            dns_candidates.push((row.counts.last_seen_ms, row_idx, provider));
        }
        emit_encrypted_dns_insights(rows, dns_candidates, device_map, window)
    }

    fn high_upload_insights_from_rollup(
        rollup: &RollupResult,
        device_map: &HashMap<DeviceId, DeviceInsightMeta>,
        window: InsightWindow,
        threshold_bytes: u64,
    ) -> Vec<Insight> {
        let mut matched = Vec::new();
        for row in &rollup.rows {
            let FactKey::Device(traffic_device_id) = row.traffic.key else {
                unreachable!("device rollup returns device keys");
            };
            if traffic_device_id == DeviceId::UNIDENTIFIED
                || row.traffic.upload_bytes < threshold_bytes
            {
                continue;
            }
            let Some(meta) = device_map.get(&traffic_device_id) else {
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
        matched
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
            .collect()
    }

    fn client_spike_insights_from_rollup(
        &self,
        current: &RollupResult,
        device_map: &HashMap<DeviceId, DeviceInsightMeta>,
        window: InsightWindow,
    ) -> Result<Vec<Insight>, ApiError> {
        let mut candidates = Vec::new();
        for row in &current.rows {
            let FactKey::Device(traffic_device_id) = row.traffic.key else {
                continue;
            };
            if traffic_device_id == DeviceId::UNIDENTIFIED {
                continue;
            }
            let current_bytes = row
                .traffic
                .upload_bytes
                .saturating_add(row.traffic.download_bytes);
            if current_bytes < 10_485_760 {
                continue;
            }
            let Some(meta) = device_map.get(&traffic_device_id) else {
                continue;
            };
            candidates.push((traffic_device_id, current_bytes, row.last_bucket_ms, meta));
        }
        if candidates.is_empty() {
            return Ok(Vec::new());
        }
        let duration = window.to.saturating_sub(window.from);
        let baseline_from = window.from.saturating_sub(duration);
        let baseline = self.rollup(
            Some((to_i64(baseline_from), to_i64(window.from))),
            Dimension::Device,
            RollupProjection::default(),
        )?;
        let mut baseline_map = FastHashMap::default();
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
        for (traffic_device_id, current_bytes, last_bucket_ms, meta) in candidates {
            let base_bytes = baseline_map.get(&traffic_device_id).copied().unwrap_or(0);
            if base_bytes == 0 || current_bytes < base_bytes.saturating_mul(3) {
                continue;
            }
            matched.push((current_bytes, base_bytes, last_bucket_ms, meta));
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

    fn application_spike_insights_from_rollup(
        &self,
        current: &RollupResult,
        window: InsightWindow,
        dict: &mut DictResolvers<'_>,
    ) -> Result<Vec<Insight>, ApiError> {
        let mut current_map: FastHashMap<String, (u64, i64)> = FastHashMap::default();
        for row in &current.rows {
            let FactKey::ApplicationProtocol(application, protocol) = row.traffic.key else {
                unreachable!("application rollup returns application/protocol keys");
            };
            if dict.is_app_unknown(application.0)? && dict.proto_meta(protocol.0)?.unknown {
                continue;
            }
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
        if !current_map.values().any(|(bytes, _)| *bytes >= 10_485_760) {
            return Ok(Vec::new());
        }
        let duration = window.to.saturating_sub(window.from);
        let baseline_from = window.from.saturating_sub(duration);
        let baseline = self.rollup(
            Some((to_i64(baseline_from), to_i64(window.from))),
            Dimension::ApplicationProtocol,
            RollupProjection::default(),
        )?;
        let mut baseline_map: FastHashMap<String, u64> = FastHashMap::default();
        for row in baseline.rows {
            let FactKey::ApplicationProtocol(application, protocol) = row.traffic.key else {
                unreachable!("application rollup returns application/protocol keys");
            };
            if dict.is_app_unknown(application.0)? && dict.proto_meta(protocol.0)?.unknown {
                continue;
            }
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

struct ClientAgg {
    device_id: DeviceId,
    client_ip: IpAddr,
    unknown_bytes: u64,
    total_bytes: u64,
    last_seen_ms: u64,
    remote_v4: FastHashSet<u32>,
    remote_v6: FastHashSet<u128>,
}

impl ClientAgg {
    fn new(device_id: DeviceId, client_ip: IpAddr) -> Self {
        Self {
            device_id,
            client_ip,
            unknown_bytes: 0,
            total_bytes: 0,
            last_seen_ms: 0,
            remote_v4: FastHashSet::default(),
            remote_v6: FastHashSet::default(),
        }
    }

    fn distinct_remote_count(&self) -> u64 {
        (self.remote_v4.len() + self.remote_v6.len()) as u64
    }
}

fn emit_client_unknown_ratio_insights(
    clients: &[ClientAgg],
    device_map: &HashMap<DeviceId, DeviceInsightMeta>,
    window: InsightWindow,
) -> Vec<Insight> {
    let mut matched: Vec<_> = clients
        .iter()
        .filter(|agg| {
            agg.total_bytes >= 1_048_576 && agg.unknown_bytes.saturating_mul(2) >= agg.total_bytes
        })
        .collect();
    matched.sort_unstable_by(|a, b| b.unknown_bytes.cmp(&a.unknown_bytes));
    matched
        .into_iter()
        .take(window.limit as usize)
        .map(|agg| {
            let meta = (agg.device_id != DeviceId::UNIDENTIFIED)
                .then(|| device_map.get(&agg.device_id))
                .flatten();
            let name = meta.map_or_else(|| "Unknown client".to_owned(), |m| m.name.clone());
            let client_ip_text = agg.client_ip.to_string();
            let ratio = (agg.unknown_bytes as f64) / (agg.total_bytes as f64);
            let percent = ratio * 100.0;
            let time = to_i64(agg.last_seen_ms);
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
                    "unknown_bytes": to_i64(agg.unknown_bytes),
                    "total_bytes": to_i64(agg.total_bytes),
                    "ratio": ratio,
                    "percent": format!("{percent:.1}"),
                }),
                evidence: json!({
                    "client_ip": client_ip_text,
                    "unknown_bytes": to_i64(agg.unknown_bytes),
                    "total_bytes": to_i64(agg.total_bytes),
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
        })
        .collect()
}

fn format_encrypted_dns_id(row: &InsightRow) -> String {
    let key = row.key;
    format!(
        "encrypted-dns-{}-{}-{}-{}-{}-{}-{}-{}-{}-{}-{}-{}",
        key.client_ip,
        key.remote_ip,
        key.remote_port,
        row.minute_start_ms,
        key.device.0,
        key.transport,
        key.application,
        key.category,
        key.protocol,
        key.domain,
        key.organization,
        key.traffic_role,
    )
}

fn emit_encrypted_dns_insights(
    rows: &[InsightRow],
    mut candidates: Vec<(u64, usize, Option<&'static str>)>,
    device_map: &HashMap<DeviceId, DeviceInsightMeta>,
    window: InsightWindow,
) -> Vec<Insight> {
    let limit = window.limit as usize;
    if limit == 0 || candidates.is_empty() {
        return Vec::new();
    }
    if candidates.len() > limit {
        candidates.select_nth_unstable_by(limit - 1, |a, b| b.0.cmp(&a.0));
        let cutoff = candidates[limit - 1].0;
        candidates.retain(|c| c.0 >= cutoff);
    }
    let mut formatted: Vec<_> = candidates
        .into_iter()
        .map(|(last_seen, row_idx, provider)| {
            let row = &rows[row_idx];
            (last_seen, format_encrypted_dns_id(row), row, provider)
        })
        .collect();
    formatted.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    formatted
        .into_iter()
        .take(limit)
        .map(|(last_seen, id, row, provider)| {
            let port = i64::from(row.key.remote_port);
            let rule = if port == 853 {
                "dot_port_853"
            } else {
                "known_doh_provider"
            };
            let protocol = if port == 853 { "DoT" } else { "DoH" };
            let provider_name = provider.unwrap_or(protocol);
            let remote_ip = row.key.remote_ip.to_string();
            let meta = (row.key.device != DeviceId::UNIDENTIFIED)
                .then(|| device_map.get(&row.key.device))
                .flatten();
            let name = meta.map_or_else(|| "Unknown client".to_owned(), |m| m.name.clone());
            let time = to_i64(last_seen);
            let bytes = to_i64(insight_bytes(row));
            Insight {
                id,
                category: "dns".to_owned(),
                code: "dns.encrypted_dns_detected".to_owned(),
                severity: InsightSeverity::Notice,
                time,
                source: "flow-rules".to_owned(),
                affected_client: Some(AffectedClient {
                    id: meta.map(|m| m.sqlite_id),
                    name: name.clone(),
                    mac: meta.map(|m| m.mac.clone()),
                    ip: Some(row.key.client_ip.to_string()),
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
        .collect()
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

fn insight_bytes(row: &InsightRow) -> u64 {
    row.counts.upload as u64 + row.counts.download as u64
}

fn emit_fanout_spike_insights(
    clients: &[ClientAgg],
    device_map: &HashMap<DeviceId, DeviceInsightMeta>,
    window: InsightWindow,
) -> Vec<Insight> {
    let mut matched: Vec<_> = clients
        .iter()
        .filter_map(|agg| {
            let count = agg.distinct_remote_count();
            (count >= 50).then_some((count, agg.device_id, agg.client_ip, agg.last_seen_ms))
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

#[cfg(test)]
fn fanout_spike_insights(
    rows: &[InsightRow],
    device_map: &HashMap<DeviceId, DeviceInsightMeta>,
    window: InsightWindow,
) -> Vec<Insight> {
    let mut client_index: FastHashMap<(DeviceId, IpAddr), usize> = FastHashMap::default();
    let mut clients: Vec<ClientAgg> = Vec::new();
    for row in rows {
        let key = row.key;
        let idx = *client_index
            .entry((key.device, key.client_ip))
            .or_insert_with(|| {
                let idx = clients.len();
                clients.push(ClientAgg::new(key.device, key.client_ip));
                idx
            });
        let agg = &mut clients[idx];
        match key.remote_ip {
            IpAddr::V4(v4) => {
                agg.remote_v4.insert(v4.to_bits());
            }
            IpAddr::V6(v6) => {
                agg.remote_v6.insert(v6.to_bits());
            }
        }
        agg.last_seen_ms = agg.last_seen_ms.max(row.counts.last_seen_ms);
    }
    emit_fanout_spike_insights(&clients, device_map, window)
}

fn emit_new_protocol_insights<'a>(
    latest_by_protocol: impl Iterator<Item = (u32, u64)>,
    window: InsightWindow,
    mut resolve_proto_str: impl FnMut(u32) -> Result<&'a str, ApiError>,
    first_seen: impl Fn(u32) -> Option<u64>,
) -> Result<Vec<Insight>, ApiError> {
    let mut matched = Vec::new();
    for (id, latest) in latest_by_protocol {
        if !first_seen(id).is_some_and(|first| (window.from..window.to).contains(&first)) {
            continue;
        }
        let protocol = resolve_proto_str(id)?;
        if !matches!(protocol, "" | "unknown") {
            matched.push((protocol, latest));
        }
    }
    matched.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    Ok(matched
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
        .collect())
}

#[cfg(test)]
fn new_protocol_insights<'a>(
    rows: &[InsightRow],
    window: InsightWindow,
    mut resolve: impl FnMut(DictionaryKind, u32) -> Result<&'a str, ApiError>,
    first_seen: impl Fn(u32) -> Option<u64>,
) -> Result<Vec<Insight>, ApiError> {
    let mut latest_by_protocol = FastHashMap::default();
    for row in rows {
        if row.key.protocol != 0 {
            let latest = latest_by_protocol.entry(row.key.protocol).or_insert(0);
            *latest = (*latest).max(row.counts.last_seen_ms);
        }
    }
    emit_new_protocol_insights(
        latest_by_protocol.into_iter(),
        window,
        |id| resolve(DictionaryKind::Protocol, id),
        first_seen,
    )
}

#[derive(Default)]
struct PairRows {
    left: Vec<(u64, usize)>,
    right: Vec<(u64, usize)>,
}

#[derive(Default)]
struct MatchedRows {
    left: Vec<usize>,
    right: Vec<usize>,
    time: u64,
    add_calls: u32,
}

impl MatchedRows {
    // Both sides are ordered by observation time. Check each row once per
    // side, so several partners do not multiply its flow or byte counts.
    fn add_pairs(&mut self, left: &[(u64, usize)], right: &[(u64, usize)]) {
        self.add_calls = self.add_calls.saturating_add(1);
        self.time = self.time.max(Self::match_side(left, right, &mut self.left));
        self.time = self
            .time
            .max(Self::match_side(right, left, &mut self.right));
    }

    fn match_side(
        candidates: &[(u64, usize)],
        partners: &[(u64, usize)],
        matched: &mut Vec<usize>,
    ) -> u64 {
        let mut first = 0;
        let mut latest = 0;
        for &(observed, index) in candidates {
            let oldest = observed.saturating_sub(PT_CORRELATION_WINDOW_MS);
            while first < partners.len() && partners[first].0 < oldest {
                first += 1;
            }
            // An aggregate row with both labels cannot provide its own evidence.
            let partner = first + usize::from(partners.get(first).is_some_and(|p| p.1 == index));
            if partners.get(partner).is_some_and(|&(other_ts, _)| {
                observed.abs_diff(other_ts) <= PT_CORRELATION_WINDOW_MS
            }) {
                matched.push(index);
                latest = observed;
            }
        }
        latest
    }

    fn deduplicate(&mut self) {
        if self.add_calls > 1 {
            self.left.sort_unstable();
            self.left.dedup();
            self.right.sort_unstable();
            self.right.dedup();
        }
    }

    fn is_empty(&self) -> bool {
        self.left.is_empty()
    }
}

fn flow_sum(
    indices: &[usize],
    rows: &[InsightRow],
    mut include: impl FnMut(&InsightRow) -> Result<bool, ApiError>,
) -> Result<u64, ApiError> {
    let mut sum = 0_u64;
    for &index in indices {
        let row = &rows[index];
        if include(row)? {
            sum = sum.saturating_add(row.counts.flows as u64);
        }
    }
    Ok(sum)
}

fn byte_sum(indices: &[usize], rows: &[InsightRow]) -> u64 {
    indices.iter().fold(0, |sum, &index| {
        sum.saturating_add(insight_bytes(&rows[index]))
    })
}

fn emit_pt_tracker_correlation_insights(
    rows: &[InsightRow],
    by_client: FastHashMap<IpAddr, PairRows>,
    device_map: &HashMap<DeviceId, DeviceInsightMeta>,
    window: InsightWindow,
) -> Vec<Insight> {
    let mut grouped = FastHashMap::<(IpAddr, DeviceId), MatchedRows>::default();
    for (client, mut pair) in by_client {
        if pair.left.is_empty() || pair.right.is_empty() {
            continue;
        }
        pair.left.sort_unstable_by_key(|x| x.0);
        pair.right.sort_unstable_by_key(|x| x.0);
        let mut trackers_by_device = FastHashMap::<DeviceId, Vec<(u64, usize)>>::default();
        for item in pair.left {
            trackers_by_device
                .entry(rows[item.1].key.device)
                .or_default()
                .push(item);
        }

        // Use the tracker device when present, otherwise use the peer device.
        let unidentified = trackers_by_device.remove(&DeviceId::UNIDENTIFIED);
        for (device, trackers) in trackers_by_device {
            grouped
                .entry((client, device))
                .or_default()
                .add_pairs(&trackers, &pair.right);
        }
        if let Some(trackers) = unidentified {
            let mut peers_by_device = FastHashMap::<DeviceId, Vec<(u64, usize)>>::default();
            for item in pair.right {
                peers_by_device
                    .entry(rows[item.1].key.device)
                    .or_default()
                    .push(item);
            }
            for (device, peers) in peers_by_device {
                grouped
                    .entry((client, device))
                    .or_default()
                    .add_pairs(&trackers, &peers);
            }
        }
    }
    let mut matched_groups: Vec<_> = grouped
        .into_iter()
        .filter(|(_, matched)| !matched.is_empty())
        .collect();
    matched_groups.sort_unstable_by(|a, b| b.1.time.cmp(&a.1.time).then_with(|| a.0.cmp(&b.0)));
    matched_groups
        .into_iter()
        .take(window.limit as usize)
        .map(|((client_ip, device_id), mut matched)| {
            matched.deduplicate();
            let tracker_bytes = byte_sum(&matched.left, rows);
            let peer_bytes = byte_sum(&matched.right, rows);
            let tracker_flows = matched.left.iter().fold(0_u64, |sum, &idx| {
                sum.saturating_add(rows[idx].counts.flows as u64)
            });
            let peer_flows = matched.right.iter().fold(0_u64, |sum, &idx| {
                sum.saturating_add(rows[idx].counts.flows as u64)
            });
            let time = matched.time;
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
                    "tracker_flows": tracker_flows,
                    "peer_flows": peer_flows,
                }),
                evidence: json!({
                    "tracker_role": "tracker_service",
                    "tracker_class": "p2p",
                    "peer_protocol": "bittorrent",
                    "tracker_flows": tracker_flows,
                    "peer_flows": peer_flows,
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
        .collect()
}

type VpnPairKey = (IpAddr, IpAddr, DeviceId);

fn finish_pair_correlation_groups(
    groups: FastHashMap<VpnPairKey, PairRows>,
    window: InsightWindow,
) -> Vec<(VpnPairKey, MatchedRows)> {
    let mut matched = Vec::new();
    for (key, mut pair) in groups {
        if pair.left.is_empty() || pair.right.is_empty() {
            continue;
        }
        pair.left.sort_unstable_by_key(|x| x.0);
        pair.right.sort_unstable_by_key(|x| x.0);
        let mut evidence = MatchedRows::default();
        evidence.add_pairs(&pair.left, &pair.right);
        if !evidence.is_empty() {
            matched.push((key, evidence));
        }
    }
    matched.sort_unstable_by(|a, b| b.1.time.cmp(&a.1.time).then_with(|| a.0.cmp(&b.0)));
    matched.truncate(window.limit as usize);
    matched
}

fn emit_ike_esp_correlation_insights(
    rows: &[InsightRow],
    groups: FastHashMap<VpnPairKey, PairRows>,
    device_map: &HashMap<DeviceId, DeviceInsightMeta>,
    window: InsightWindow,
) -> Vec<Insight> {
    finish_pair_correlation_groups(groups, window)
        .into_iter()
        .map(|((client_ip, remote_ip, device_id), matched)| {
            let ike_bytes = byte_sum(&matched.left, rows);
            let esp_bytes = byte_sum(&matched.right, rows);
            let ike_flows = matched.left.iter().fold(0_u64, |sum, &idx| {
                sum.saturating_add(rows[idx].counts.flows as u64)
            });
            let esp_flows = matched.right.iter().fold(0_u64, |sum, &idx| {
                sum.saturating_add(rows[idx].counts.flows as u64)
            });
            let time = matched.time;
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
                    "ike_flows": ike_flows,
                    "esp_flows": esp_flows,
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
        .collect()
}

fn emit_pptp_gre_correlation_insights(
    rows: &[InsightRow],
    groups: FastHashMap<VpnPairKey, PairRows>,
    device_map: &HashMap<DeviceId, DeviceInsightMeta>,
    window: InsightWindow,
) -> Vec<Insight> {
    finish_pair_correlation_groups(groups, window)
        .into_iter()
        .map(|((client_ip, remote_ip, device_id), matched)| {
            let pptp_bytes = byte_sum(&matched.left, rows);
            let gre_bytes = byte_sum(&matched.right, rows);
            let pptp_flows = matched.left.iter().fold(0_u64, |sum, &idx| {
                sum.saturating_add(rows[idx].counts.flows as u64)
            });
            let gre_flows = matched.right.iter().fold(0_u64, |sum, &idx| {
                sum.saturating_add(rows[idx].counts.flows as u64)
            });
            let time = matched.time;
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
                    "pptp_flows": pptp_flows,
                    "gre_flows": gre_flows,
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
        .collect()
}

fn emit_l2tp_ipsec_correlation_insights(
    rows: &[InsightRow],
    groups: FastHashMap<VpnPairKey, PairRows>,
    device_map: &HashMap<DeviceId, DeviceInsightMeta>,
    window: InsightWindow,
    dict: &mut DictResolvers<'_>,
) -> Result<Vec<Insight>, ApiError> {
    finish_pair_correlation_groups(groups, window)
        .into_iter()
        .map(|((client_ip, remote_ip, device_id), matched)| {
            let l2tp_bytes = byte_sum(&matched.left, rows);
            let ipsec_bytes = byte_sum(&matched.right, rows);
            let l2tp_flows = matched.left.iter().fold(0_u64, |sum, &idx| {
                sum.saturating_add(rows[idx].counts.flows as u64)
            });
            let ike_flows = flow_sum(&matched.right, rows, |row| {
                Ok(dict.proto_meta(u64::from(row.key.protocol))?.tag == ProtoTag::Ike)
            })?;
            let esp_flows = flow_sum(&matched.right, rows, |row| {
                Ok(row.key.transport == 50
                    || dict.proto_meta(u64::from(row.key.protocol))?.tag == ProtoTag::IpsecEsp)
            })?;
            let time = matched.time;
            let (affected_client, name) =
                device_client(device_id, client_ip, device_map, "Unknown client");
            let time = to_i64(time);
            Ok(Insight {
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
                    "l2tp_flows": l2tp_flows,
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
            })
        })
        .collect()
}

#[cfg(test)]
struct CorrelationRow<'a> {
    row: &'a InsightRow,
    protocol: &'a str,
    tracker: bool,
}

#[cfg(test)]
fn resolve_correlation_rows<'a>(
    rows: &'a [InsightRow],
    mut resolve: impl FnMut(DictionaryKind, u32) -> Result<&'a str, ApiError>,
) -> Result<Vec<CorrelationRow<'a>>, ApiError> {
    rows.iter()
        .map(|row| {
            Ok(CorrelationRow {
                row,
                protocol: resolve(DictionaryKind::Protocol, row.key.protocol)?,
                tracker: row.key.traffic_role == 1
                    && resolve(DictionaryKind::Category, row.key.category)? == "p2p",
            })
        })
        .collect()
}

#[cfg(test)]
fn pt_tracker_correlation_insights(
    candidates: &[CorrelationRow<'_>],
    device_map: &HashMap<DeviceId, DeviceInsightMeta>,
    window: InsightWindow,
) -> Vec<Insight> {
    let mut rows = Vec::with_capacity(candidates.len());
    let mut by_client = FastHashMap::<IpAddr, PairRows>::default();
    for (index, candidate) in candidates.iter().enumerate() {
        rows.push(*candidate.row);
        let peer = candidate.protocol == "bittorrent";
        if candidate.tracker || peer {
            let group = by_client.entry(candidate.row.key.client_ip).or_default();
            let item = (candidate.row.counts.last_seen_ms, index);
            if candidate.tracker {
                group.left.push(item);
            }
            if peer {
                group.right.push(item);
            }
        }
    }
    emit_pt_tracker_correlation_insights(&rows, by_client, device_map, window)
}

#[cfg(test)]
fn ike_esp_correlation_insights(
    candidates: &[CorrelationRow<'_>],
    device_map: &HashMap<DeviceId, DeviceInsightMeta>,
    window: InsightWindow,
) -> Vec<Insight> {
    let mut rows = Vec::with_capacity(candidates.len());
    let mut groups = FastHashMap::<VpnPairKey, PairRows>::default();
    for (index, candidate) in candidates.iter().enumerate() {
        rows.push(*candidate.row);
        let left = candidate.protocol == "ike";
        let right = candidate.protocol == "ipsec_esp" || candidate.row.key.transport == 50;
        if left || right {
            let key = candidate.row.key;
            let group = groups
                .entry((key.client_ip, key.remote_ip, key.device))
                .or_default();
            let item = (candidate.row.counts.last_seen_ms, index);
            if left {
                group.left.push(item);
            }
            if right {
                group.right.push(item);
            }
        }
    }
    emit_ike_esp_correlation_insights(&rows, groups, device_map, window)
}

#[cfg(test)]
mod tests {
    use super::*;
    use netqmon_storage::insight_minutes::{InsightCounts, InsightKey};

    const WINDOW: InsightWindow = InsightWindow {
        from: 60_000,
        to: 180_000,
        limit: 20,
    };

    fn row() -> InsightRow {
        InsightRow {
            key: InsightKey {
                client_ip: "192.0.2.1".parse().unwrap(),
                remote_ip: "198.51.100.1".parse().unwrap(),
                remote_port: 443,
                transport: 6,
                device: DeviceId(1),
                application: 0,
                category: 0,
                protocol: 0,
                domain: 0,
                organization: 0,
                traffic_role: 0,
            },
            counts: InsightCounts {
                upload: 800_000,
                download: 248_576,
                flows: 1,
                first_seen_ms: 60_001,
                last_seen_ms: 60_001,
                ..Default::default()
            },
            minute_start_ms: 60_000,
        }
    }

    const CORRELATION_WINDOW: InsightWindow = InsightWindow {
        from: 60_000,
        to: 3_600_000,
        limit: 20,
    };

    #[test]
    fn pt_correlation_sums_each_matching_row_once_across_destinations() {
        let mut tracker = row();
        tracker.key.traffic_role = 1;
        tracker.key.category = 1;
        tracker.counts.flows = 3;
        let mut peer = row();
        peer.key.remote_ip = IpAddr::from([198, 51, 100, 2]);
        peer.key.protocol = 1;
        peer.counts.flows = 4;
        peer.minute_start_ms += PT_CORRELATION_WINDOW_MS as i64;
        peer.counts.last_seen_ms += PT_CORRELATION_WINDOW_MS;
        let mut nearby_peer = peer;
        nearby_peer.key.remote_ip = IpAddr::from([198, 51, 100, 3]);
        nearby_peer.counts.flows = 2;
        let mut distant_peer = peer;
        distant_peer.key.remote_ip = IpAddr::from([198, 51, 100, 4]);
        distant_peer.counts.last_seen_ms += 1;
        let rows = [tracker, peer, nearby_peer, distant_peer];
        let candidates = resolve_correlation_rows(&rows, |kind, id| {
            Ok(match (kind, id) {
                (DictionaryKind::Category, 1) => "p2p",
                (DictionaryKind::Protocol, 1) => "bittorrent",
                (_, 0) => "",
                _ => unreachable!(),
            })
        })
        .unwrap();

        let items =
            pt_tracker_correlation_insights(&candidates, &HashMap::new(), CORRELATION_WINDOW);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].code, "protocol.p2p_tracker_correlation");
        assert_eq!(items[0].params["tracker_flows"], 3);
        assert_eq!(items[0].params["peer_flows"], 6);
        assert_eq!(items[0].evidence["peer_bytes"], 2_097_152);
        assert_eq!(items[0].time, 1_860_001);
    }

    #[test]
    fn ike_esp_correlation_sums_flows_for_the_same_endpoint_and_device() {
        let mut ike = row();
        ike.key.protocol = 1;
        ike.counts.flows = 2;
        let mut esp = row();
        esp.key.transport = 50;
        esp.minute_start_ms = 120_000;
        esp.counts.last_seen_ms = 120_001;
        esp.counts.flows = 5;
        let mut other_device = esp;
        other_device.key.device = DeviceId(2);
        let mut other_remote = esp;
        other_remote.key.remote_ip = IpAddr::from([198, 51, 100, 2]);
        let rows = [ike, esp, other_device, other_remote];
        let candidates =
            resolve_correlation_rows(&rows, |_, id| Ok(if id == 1 { "ike" } else { "" })).unwrap();

        let items = ike_esp_correlation_insights(&candidates, &HashMap::new(), CORRELATION_WINDOW);
        assert_eq!(items.len(), 1);
        let item = &items[0];
        assert_eq!(
            item.id,
            "ike-esp-correlation-192.0.2.1-198.51.100.1-60000-3600000"
        );
        assert!(matches!(item.severity, InsightSeverity::Notice));
        assert_eq!(item.evidence["ike_flows"], 2);
        assert_eq!(item.evidence["esp_flows"], 5);
        assert_eq!(item.evidence["esp_bytes"], 1_048_576);
        assert_eq!(item.time, 120_001);
    }

    #[test]
    fn client_unknown_ratio_counts_both_directions_and_excludes_protocol_only_bytes() {
        let unknown = row();
        let mut recognized = row();
        recognized.key.protocol = 1;
        recognized.minute_start_ms = 120_000;
        recognized.counts.last_seen_ms = 120_001;
        let items = StoreQueries::client_unknown_ratio_insights(
            &[unknown, recognized],
            &HashMap::new(),
            WINDOW,
            |kind, id| {
                Ok(match (kind, id) {
                    (DictionaryKind::Protocol, 1) => "quic",
                    (_, 0) => "",
                    _ => unreachable!(),
                })
            },
        )
        .unwrap();
        assert_eq!(items.len(), 1);
        let item = &items[0];
        assert!(matches!(item.severity, InsightSeverity::Notice));
        assert_eq!(item.params["unknown_bytes"], 1_048_576);
        assert_eq!(item.params["total_bytes"], 2_097_152);
        assert_eq!(item.params["ratio"], 0.5);
        assert_eq!(item.time, 120_001);
    }

    #[test]
    fn encrypted_dns_emits_each_minute_row_with_provider_or_port_evidence() {
        let ordinary_https = row();
        let mut dot = row();
        dot.key.remote_port = 853;
        let mut doh = row();
        doh.key.remote_ip = "1.1.1.1".parse().unwrap();
        let mut later = doh;
        later.minute_start_ms = 120_000;
        later.counts.last_seen_ms = 120_001;
        let items = StoreQueries::encrypted_dns_insights(
            &[ordinary_https, dot, doh, later],
            &HashMap::new(),
            WINDOW,
        );
        assert_eq!(items.len(), 3);
        assert!(
            items[0]
                .id
                .starts_with("encrypted-dns-192.0.2.1-1.1.1.1-443-120000-")
        );
        assert_eq!(items[0].params["rule"], "known_doh_provider");
        assert_eq!(items[0].evidence["observed_bytes"], 1_048_576);
        assert!(items[0].evidence["domain"].is_null());
        assert!(
            items
                .iter()
                .any(|item| item.params["rule"] == "dot_port_853")
        );
    }

    #[test]
    fn new_protocol_uses_first_seen_and_latest_row_time() {
        let rows: Vec<_> = [0, 1, 2, 2, 3, 4]
            .into_iter()
            .enumerate()
            .map(|(index, protocol)| {
                let mut row = row();
                row.key.protocol = protocol;
                row.counts.last_seen_ms += index as u64;
                row
            })
            .collect();
        let items = new_protocol_insights(
            &rows,
            WINDOW,
            |_, id| Ok(["", "tls", "quic", "unknown", "ssh"][id as usize]),
            |id| {
                [
                    None,
                    Some(59_999),
                    Some(60_000),
                    Some(60_001),
                    Some(180_000),
                ][id as usize]
            },
        )
        .unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "new-protocol-quic-60004");
        assert_eq!(items[0].evidence["protocol_id"], "quic");
    }

    #[test]
    fn fanout_counts_distinct_destinations_at_threshold_across_minutes() {
        let mut rows: Vec<_> = (1..=49)
            .map(|host| {
                let mut row = row();
                row.key.remote_ip = IpAddr::from([198, 51, 100, host]);
                row
            })
            .collect();
        let mut repeated = rows[0];
        repeated.minute_start_ms = 120_000;
        repeated.counts.last_seen_ms = 120_001;
        rows.push(repeated);
        assert!(fanout_spike_insights(&rows, &HashMap::new(), WINDOW).is_empty());

        let mut distinct = repeated;
        distinct.key.remote_ip = IpAddr::from([198, 51, 100, 50]);
        rows.push(distinct);
        let items = fanout_spike_insights(&rows, &HashMap::new(), WINDOW);
        assert_eq!(items.len(), 1);
        assert!(matches!(items[0].severity, InsightSeverity::Notice));
        assert_eq!(items[0].evidence["destination_count"], 50);
        assert_eq!(items[0].time, 120_001);
    }

    #[test]
    fn encrypted_dns_provider_ip_matches_dns_helper() {
        for ip_str in [
            "1.1.1.1",
            "1.0.0.1",
            "2606:4700:4700::1111",
            "2606:4700:4700::1001",
            "8.8.8.8",
            "8.8.4.4",
            "2001:4860:4860::8888",
            "2001:4860:4860::8844",
            "9.9.9.9",
            "149.112.112.112",
            "2620:fe::fe",
            "2620:fe::9",
            "198.51.100.1",
            "2001:db8::1",
        ] {
            let ip: IpAddr = ip_str.parse().unwrap();
            assert_eq!(
                encrypted_dns_provider_ip(ip),
                crate::insights::dns::encrypted_dns_provider(ip_str),
                "{ip_str}"
            );
        }
    }

    #[test]
    fn encrypted_dns_top_k_preserves_id_tie_breaking() {
        let mut rows = Vec::new();
        for host in 1..=5_u8 {
            let mut r = row();
            r.key.remote_ip = "1.1.1.1".parse().unwrap();
            r.key.client_ip = IpAddr::from([192, 0, 2, host]);
            r.counts.last_seen_ms = 100_000;
            rows.push(r);
        }
        let mut newer = row();
        newer.key.remote_ip = "8.8.8.8".parse().unwrap();
        newer.counts.last_seen_ms = 120_000;
        rows.push(newer);

        let window = InsightWindow {
            from: 60_000,
            to: 180_000,
            limit: 3,
        };
        let items = StoreQueries::encrypted_dns_insights(&rows, &HashMap::new(), window);
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].time, 120_000);
        // Remaining 2 tie at 100_000 and must pick highest IDs lexicographically ("192.0.2.5", "192.0.2.4").
        assert!(items[1].id.starts_with("encrypted-dns-192.0.2.5-"));
        assert!(items[2].id.starts_with("encrypted-dns-192.0.2.4-"));
    }
}
