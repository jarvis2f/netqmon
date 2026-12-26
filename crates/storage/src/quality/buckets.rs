use super::stats::{Stats, decode, encode};
use super::{DETAIL_LIMIT, HOUR, IngestError, LEVELS, MINUTE, QualityStore, check_growth};
use netqmon_protocol::v1::{QualityBatch, QualityObservation, quality_observation::Detail};
use rusqlite::{Connection, Error, OptionalExtension, Result, params};
use serde::{Deserialize, Serialize};

const UNKNOWN: &str = "unattributed";
const OTHER: &str = "other";

#[derive(Serialize, Deserialize)]
struct Contribution {
    method: String,
    family: String,
    path: String,
    deep: bool,
    stats: Stats,
}

struct Window<'a> {
    gateway: &'a str,
    observed: u64,
    now: u64,
    delta: &'a Contribution,
}

impl Window<'_> {
    fn bounded_id(&self, db: &Connection, dimension: &str, id: &str) -> Result<String> {
        if id.is_empty() || id == UNKNOWN {
            return Ok(UNKNOWN.into());
        }
        let at = self.observed / MINUTE * MINUTE;
        let mut stmt = db.prepare_cached(
            "SELECT DISTINCT dimension,id FROM quality_bucket
 WHERE gateway_id=? AND dimension IN ('client','application') AND deep IN (0,1) AND width_ms=60000
 AND at_ms=? AND id NOT IN ('other','unattributed') LIMIT 64",
        )?;
        let mut rows = stmt.query(params![self.gateway, at])?;
        let mut count = 0;
        while let Some(row) = rows.next()? {
            if row.get_ref(0)?.as_str()? == dimension && row.get_ref(1)?.as_str()? == id {
                return Ok(id.into());
            }
            count += 1;
        }
        Ok(if count >= 64 { OTHER } else { id }.into())
    }

    fn project(&self, db: &Connection, dimension: &str, id: &str, old: Option<&str>) -> Result<()> {
        if old == Some(id) {
            return Ok(());
        }
        for (width, base, detail) in LEVELS {
            let ttl = if matches!(dimension, "client" | "application") {
                detail
            } else {
                base
            };
            let at = self.observed / width * width;
            if ttl == 0 || at.saturating_add(width) <= self.now.saturating_sub(ttl) {
                continue;
            }
            if let Some(previous) = old {
                if !self.apply(db, dimension, previous, width, at, true)? {
                    continue;
                }
            }
            self.apply(db, dimension, id, width, at, false)?;
        }
        Ok(())
    }

    fn apply(
        &self,
        db: &Connection,
        dimension: &str,
        id: &str,
        width: u64,
        at: u64,
        subtract: bool,
    ) -> Result<bool> {
        let d = self.delta;
        let key = params![
            self.gateway,
            dimension,
            d.deep,
            width,
            at,
            id,
            d.method,
            d.family,
            d.path,
        ];
        let mut read = db.prepare_cached(
            "SELECT stats FROM quality_bucket
             WHERE gateway_id=? AND dimension=? AND deep=? AND width_ms=? AND at_ms=?
             AND id=? AND method=? AND family=? AND path=?",
        )?;
        let current = read.query_row(key, |r| r.get::<_, String>(0)).optional()?;
        if current.is_none() && subtract {
            return Ok(false);
        }
        let mut stats: Stats = current
            .as_deref()
            .map(decode)
            .transpose()?
            .unwrap_or_default();
        stats.merge(&d.stats, subtract)?;
        if stats.windows == 0 {
            db.prepare_cached(
                "DELETE FROM quality_bucket
                 WHERE gateway_id=? AND dimension=? AND deep=? AND width_ms=? AND at_ms=?
                 AND id=? AND method=? AND family=? AND path=?",
            )?
            .execute(key)?;
        } else {
            let mut upsert = db.prepare_cached(
                "INSERT INTO quality_bucket VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                 ON CONFLICT DO UPDATE SET stats=excluded.stats,
                 latest_observed_at=max(latest_observed_at,excluded.latest_observed_at),
                 ingested_at=excluded.ingested_at",
            )?;
            upsert.execute(params![
                self.gateway,
                dimension,
                d.deep,
                width,
                at,
                id,
                d.method,
                d.family,
                d.path,
                encode(&stats)?,
                self.observed,
                self.now
            ])?;
        }
        Ok(true)
    }
}

pub(super) fn record(
    db: &Connection,
    batch: &QualityBatch,
    index: usize,
    obs: &QualityObservation,
    now: u64,
    details: bool,
) -> Result<()> {
    let gateway = &batch.gateway_id;
    let stream = &batch.stream_id;
    let flow = &obs.quality_flow_id;
    let observed = obs.observed_at_ms;
    let (dimension, id, method, deep) = match obs.detail.as_ref() {
        Some(Detail::Active(a)) => ("target", a.target_id.clone(), a.method.as_str(), false),
        Some(Detail::Interface(i)) => (
            "interface",
            format!(
                "{}-{}-{}-{}-{}",
                i.ifindex, i.generation, i.kind, i.handle, i.parent
            ),
            "netlink",
            false,
        ),
        Some(Detail::Tcp(t)) => ("gateway", t.direction.clone(), "passive_tcp", t.deep),
        Some(Detail::Dns(dns)) => (
            "gateway",
            dns.scope.clone(),
            "passive_dns",
            !obs.grant_id.is_empty(),
        ),
        Some(Detail::Coverage(c))
            if c.reasons.iter().any(|r| {
                matches!(
                    r.as_str(),
                    "wan_available" | "wan_unavailable" | "wan_unknown"
                )
            }) =>
        {
            ("gateway", String::new(), "availability", false)
        }
        Some(Detail::Coverage(_)) => ("gateway", String::new(), "coverage", false),
        Some(Detail::Attribution(a)) => {
            if details
                && !flow.is_empty()
                && !obs.grant_id.is_empty()
                && observed > now.saturating_sub(6 * HOUR)
            {
                const FLOW_LINKS_MAX_ENTRIES: usize = 16_384;
                const EVICT_BATCH: usize = 16;
                let count: usize =
                    db.query_row("SELECT count(*) FROM quality_flow_links", [], |r| r.get(0))?;
                if count >= FLOW_LINKS_MAX_ENTRIES {
                    let exists: bool = db.query_row(
                        "SELECT EXISTS(SELECT 1 FROM quality_flow_links WHERE gateway_id=? AND stream_id=? AND quality_flow_id=?)",
                        params![gateway, stream, flow],
                        |r| r.get(0),
                    )?;
                    if !exists {
                        db.execute(
                            "DELETE FROM quality_flow_links WHERE (gateway_id,stream_id,quality_flow_id) IN (
                                SELECT gateway_id,stream_id,quality_flow_id FROM quality_flow_links
                                ORDER BY observed_at LIMIT ?
                            )",
                            params![EVICT_BATCH],
                        )?;
                    }
                }
                db.execute(
                    "INSERT OR IGNORE INTO quality_flow_links SELECT ?,?,?,?,?,?,?
                     WHERE (SELECT count(*) FROM quality_flow_links)<?",
                    params![
                        gateway,
                        stream,
                        flow,
                        a.flow_key,
                        a.first_seen_ns.to_be_bytes(),
                        a.generation.to_be_bytes(),
                        observed,
                        FLOW_LINKS_MAX_ENTRIES
                    ],
                )?;
            }
            return Ok(());
        }
        None => return Err(Error::InvalidQuery),
    };
    let delta = Contribution {
        method: method.into(),
        family: obs.family.clone(),
        path: obs.path.clone(),
        deep,
        stats: Stats::from_observation(obs)?,
    };
    let window = Window {
        gateway,
        observed,
        now,
        delta: &delta,
    };
    window.project(db, dimension, &id, None)?;
    if !details || dimension != "gateway" || matches!(method, "coverage" | "availability") {
        return Ok(());
    }
    let client = window.bounded_id(db, "client", &obs.client_id)?;
    window.project(db, "client", &client, None)?;
    if !deep {
        return Ok(());
    }
    window.project(db, "application", UNKNOWN, None)?;
    if flow.is_empty() || observed <= now.saturating_sub(6 * HOUR) {
        return Ok(());
    }
    let payload = encode(&delta)?;
    let bytes = payload.len() + gateway.len() + stream.len() + flow.len() + 512;
    const PENDING_MAX_ENTRIES: usize = 16_384;
    const PENDING_MAX_BYTES: usize = 8_388_608;
    const EVICT_BATCH: usize = 16;
    if bytes <= PENDING_MAX_BYTES {
        for _ in 0..8 {
            let (entries, used): (usize, usize) = db.query_row(
                "SELECT entries, bytes FROM quality_pending_budget WHERE singleton=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            if entries < PENDING_MAX_ENTRIES && used.saturating_add(bytes) <= PENDING_MAX_BYTES {
                break;
            }
            let deleted = db.execute(
                "DELETE FROM quality_attribution_pending WHERE rowid IN (
                    SELECT rowid FROM quality_attribution_pending
                    ORDER BY observed_at, rowid LIMIT ?
                )",
                params![EVICT_BATCH],
            )?;
            if deleted == 0 {
                break;
            }
        }
        db.execute(
            "INSERT INTO quality_attribution_pending SELECT ?,?,?,?,?,?,?,?,?,?,?
             FROM quality_pending_budget WHERE entries<? AND bytes+?<=?",
            params![
                gateway,
                stream,
                flow,
                batch.sequence.to_be_bytes(),
                index,
                observed,
                0u64.to_be_bytes(),
                client,
                UNKNOWN,
                payload,
                bytes,
                PENDING_MAX_ENTRIES,
                bytes,
                PENDING_MAX_BYTES
            ],
        )?;
    }
    Ok(())
}

impl QualityStore {
    /// Call only with the current deep-feature entitlement. A missing ID keeps that projection.
    #[allow(clippy::too_many_arguments)]
    pub fn correct_attribution(
        &mut self,
        gateway: &str,
        stream: &str,
        flow: &str,
        evidence_order: u64,
        client_id: Option<&str>,
        application_id: Option<&str>,
        now_ms: u64,
        deep_enabled: bool,
    ) -> Result<usize> {
        if !deep_enabled || self.physical_bytes()? >= DETAIL_LIMIT {
            return Ok(0);
        }
        if client_id
            .into_iter()
            .chain(application_id)
            .any(|id| id.len() > 192)
        {
            return Err(Error::InvalidQuery);
        }
        let tx = self.db.transaction()?;
        let order_bytes = evidence_order.to_be_bytes();
        let mut count = 0;
        {
            let mut stmt=tx.prepare("SELECT rowid,observed_at,client_id,application_id,contribution FROM quality_attribution_pending
 WHERE gateway_id=? AND stream_id=? AND quality_flow_id=? AND evidence_order<? AND observed_at>? ORDER BY rowid")?;
            let mut rows = stmt.query(params![
                gateway,
                stream,
                flow,
                order_bytes,
                now_ms.saturating_sub(6 * HOUR)
            ])?;
            while let Some(row) = rows.next()? {
                let old_client: String = row.get(2)?;
                let old_app: String = row.get(3)?;
                let delta: Contribution = decode(&row.get::<_, String>(4)?)?;
                let window = Window {
                    gateway,
                    observed: row.get(1)?,
                    now: now_ms,
                    delta: &delta,
                };
                let client = window.bounded_id(&tx, "client", client_id.unwrap_or(&old_client))?;
                let app =
                    window.bounded_id(&tx, "application", application_id.unwrap_or(&old_app))?;
                window.project(&tx, "client", &client, Some(&old_client))?;
                window.project(&tx, "application", &app, Some(&old_app))?;
                tx.execute(
                    "UPDATE quality_attribution_pending SET evidence_order=?,client_id=?,application_id=? WHERE rowid=?",
                    params![order_bytes,client,app,row.get::<_,i64>(0)?],
                )?;
                count += 1;
                if count % 16 == 0 {
                    check_growth(&tx, self.path.as_deref()).map_err(|e| match e {
                        IngestError::Database(err) => err,
                        _ => Error::InvalidQuery,
                    })?;
                }
            }
        }
        tx.commit()?;
        Ok(count)
    }
}
