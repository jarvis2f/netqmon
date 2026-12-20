use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use netqmon_classifier_client::{
    ClassifierClientError, QualityResult, QualityStream, QualityWindow,
};
use netqmon_protocol::v1::{QualityBatch, QualitySettings, quality_observation::Detail};
use netqmon_storage::engine::{DictionaryKind, GatewayId};
use netqmon_storage::query::{
    Dimension, FactKey, MAX_PAGE_END, QueryEngine, QueryLimits, QueryPlan, RollupProjection,
    TimeWindow,
};
use rusqlite::{Connection, OptionalExtension, Result, params};
use serde_json::{Value, json};
use tokio::sync::Semaphore;

use crate::CollectorState;

const DAY: i64 = 86_400;
const LATE: i64 = 300;
const STEP: i64 = 10;

pub(super) fn init(db: &Connection) -> Result<()> {
    db.execute_batch(
        "
    CREATE TABLE IF NOT EXISTS congestion_input(
      n INTEGER PRIMARY KEY AUTOINCREMENT, gateway TEXT NOT NULL, stream TEXT NOT NULL,
      seq TEXT NOT NULL, ordinal INTEGER NOT NULL, bucket INTEGER NOT NULL, path TEXT NOT NULL,
      family TEXT NOT NULL, target TEXT, latency REAL, samples REAL, tx INTEGER, rx INTEGER,
      drops INTEGER, up_retries INTEGER, down_retries INTEGER, gap INTEGER, route INTEGER,
      pending INTEGER NOT NULL DEFAULT 1, UNIQUE(gateway,stream,seq,ordinal));
    DELETE FROM congestion_input WHERE target IS NOT NULL
      AND (length(target)<>16 OR target GLOB '*[^0-9a-f]*');
    CREATE INDEX IF NOT EXISTS congestion_work ON congestion_input(gateway,pending,bucket,path);
    CREATE INDEX IF NOT EXISTS congestion_groups ON congestion_input(gateway,bucket,path);
    CREATE TABLE IF NOT EXISTS congestion_cutover(
      gateway TEXT PRIMARY KEY, through_n INTEGER NOT NULL, reset_pending INTEGER NOT NULL);
    CREATE VIEW IF NOT EXISTS current_congestion_input AS
      SELECT i.* FROM congestion_input i
      WHERE i.n>COALESCE((SELECT through_n FROM congestion_cutover c WHERE c.gateway=i.gateway),0);
    CREATE TABLE IF NOT EXISTS congestion_checkpoint(
      gateway TEXT, path TEXT, family TEXT, direction TEXT, token TEXT, updated INTEGER,
      PRIMARY KEY(gateway,path,family,direction));
    CREATE TABLE IF NOT EXISTS congestion_event(
      gateway TEXT, id TEXT, path TEXT, family TEXT, direction TEXT, kind TEXT, state TEXT,
      started INTEGER, updated INTEGER, confidence INTEGER, evidence TEXT,
      contributors TEXT, refreshed INTEGER DEFAULT 0, PRIMARY KEY(gateway,id));
    CREATE INDEX IF NOT EXISTS congestion_timeline ON congestion_event(gateway,started DESC,id);
    CREATE INDEX IF NOT EXISTS congestion_age ON congestion_event(gateway,updated DESC);
    CREATE TABLE IF NOT EXISTS congestion_status(gateway TEXT PRIMARY KEY, reason TEXT);
    ",
    )
}

pub(super) fn record(db: &Connection, batch: &QualityBatch, allowed: &[bool]) -> Result<()> {
    let settings = super::effective_config(db, &batch.gateway_id)?;
    if !enabled(&settings) {
        return Ok(());
    }
    let revision = super::config::snapshot(db, &batch.gateway_id)?.revision;
    let mut insert = db.prepare_cached(
        "INSERT OR IGNORE INTO congestion_input
        (gateway,stream,seq,ordinal,bucket,path,family,target,latency,samples,tx,rx,drops,
         up_retries,down_retries,gap,route) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
    )?;
    let seq = batch.sequence.to_string();
    let mut changed = false;
    for (i, (o, ok)) in batch.observations.iter().zip(allowed).enumerate() {
        if !ok
            || o.config_revision != revision
            || o.path.is_empty()
            || o.path.len() > 128
            || o.family.len() > 16
        {
            continue;
        }
        let bucket = (o.observed_at_ms / 10_000).cast_signed() * STEP;
        let mut target = None;
        let (mut tx, mut rx, mut drops) = (None, None, None);
        let (mut up, mut down) = (0, 0);
        let mut gap = o.metrics.as_ref().is_some_and(|m| m.dropped > 0);
        let mut route = false;
        let mut family = o.family.as_str();
        match &o.detail {
            Some(Detail::Active(probe)) if probe.method == "icmp" && probe.outcome == "success" => {
                use sha2::{Digest, Sha256};
                let Ok(address) = probe.address.parse::<std::net::IpAddr>() else {
                    continue;
                };
                if !settings.targets.iter().any(|t| {
                    t.enabled
                        && t.confirmed
                        && t.id == probe.target_id
                        && t.method == probe.method
                        && t.family == family
                        && (t.path.is_empty() || t.path == o.path)
                }) || !o
                    .metrics
                    .as_ref()
                    .is_some_and(|m| m.latency_count > 0 && m.latency_max_us <= 120_000_000)
                {
                    continue;
                }
                let mut hash = Sha256::new();
                hash.update(batch.gateway_id.as_bytes());
                hash.update([0]);
                hash.update(address.to_canonical().to_string().as_bytes());
                let digest = hash.finalize();
                let mut key = [0; 8];
                key.copy_from_slice(&digest[..8]);
                target = Some(format!("{:016x}", u64::from_be_bytes(key)));
            }
            Some(Detail::Interface(link)) => {
                family = "";
                tx = link.tx_bps;
                rx = link.rx_bps;
                if link.parent == u32::MAX {
                    drops = link.qdisc_drops;
                }
            }
            Some(Detail::Tcp(tcp)) if tcp.deep => match tcp.direction.as_str() {
                "upload" | "up" | "egress" => up = tcp.retransmitted,
                "download" | "down" | "ingress" => down = tcp.retransmitted,
                _ => continue,
            },
            Some(Detail::Coverage(c)) => {
                route = c.reasons.iter().any(|r| {
                    matches!(
                        r.as_str(),
                        "route_change" | "route_changed" | "interface_reset"
                    )
                });
                gap |= c.reasons.iter().any(|r| !r.starts_with("wan_"));
            }
            _ => continue,
        }
        let metrics = o.metrics.as_ref().filter(|_| target.is_some());
        let clamp = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
        changed |= insert.execute(params![
            batch.gateway_id,
            batch.stream_id,
            seq,
            i64::try_from(i).map_err(|_| rusqlite::Error::InvalidQuery)?,
            bucket,
            o.path,
            family,
            target,
            metrics.map(|m| clamp(m.latency_sum_us)),
            metrics.map(|m| clamp(m.latency_count)),
            tx.map(clamp),
            rx.map(clamp),
            drops.map(clamp),
            clamp(up),
            clamp(down),
            gap,
            route
        ])? > 0;
    }
    if changed {
        db.execute(
            "DELETE FROM congestion_input WHERE n <=
            (SELECT n FROM congestion_input ORDER BY n DESC LIMIT 1 OFFSET 32768)",
            [],
        )?;
    }
    Ok(())
}

struct Work {
    streams: Vec<QualityStream>,
    groups: Vec<(i64, String, i64)>,
}

fn utilization(rate: Option<i64>, capacity: u64) -> Option<u16> {
    let scale = u128::from(capacity);
    let value = (u128::from(rate?.unsigned_abs()) * 1000 + scale / 2).checked_div(scale)?;
    u16::try_from(value.min(1000)).ok()
}

fn prepare(db: &Connection, gateway: &str, settings: &QualitySettings, now: i64) -> Result<Work> {
    let deadline = Instant::now() + Duration::from_millis(20);
    let mut pending = db.prepare_cached(
        "SELECT bucket,path,max(n) FROM current_congestion_input
        WHERE gateway=? AND pending=1 AND bucket>=? AND bucket<? GROUP BY bucket,path
        ORDER BY bucket,path LIMIT 50",
    )?;
    let mut rows = pending.query(params![gateway, now - LATE, now / STEP * STEP])?;
    let mut aggregate = db.prepare_cached("WITH families AS (
        SELECT DISTINCT family FROM current_congestion_input WHERE gateway=?1 AND bucket=?2 AND path=?3 AND family<>'' ORDER BY family LIMIT 2)
        SELECT f.family,cast(round(avg(tx)) AS INTEGER),cast(round(avg(rx)) AS INTEGER),
        cast(round(total(latency)/nullif(total(samples),0)/1000) AS INTEGER),
        count(DISTINCT target),cast(total(drops) AS INTEGER),cast(total(up_retries) AS INTEGER),
        cast(total(down_retries) AS INTEGER),max(gap),max(route)
        FROM current_congestion_input i JOIN families f ON i.family='' OR i.family=f.family
        WHERE gateway=?1 AND bucket=?2 AND path=?3 GROUP BY f.family")?;
    let mut probes = db.prepare_cached(
        "SELECT target, CAST(round(total(latency)/total(samples)/1000) AS INTEGER)
         FROM current_congestion_input WHERE gateway=? AND bucket=? AND path=? AND family=?
         AND target IS NOT NULL AND samples>0 GROUP BY target ORDER BY target LIMIT 8",
    )?;
    let mut checkpoint = db.prepare_cached(
        "SELECT token FROM congestion_checkpoint
        WHERE gateway=? AND path=? AND family=? AND direction=?",
    )?;
    let mut streams = BTreeMap::new();
    let mut groups = Vec::new();
    let mut count = 0;
    let mut checkpoint_bytes = 0;
    while let Some(row) = rows.next()? {
        if Instant::now() >= deadline || checkpoint_bytes >= 384 * 1024 {
            break;
        }
        let (bucket, path, n) = (
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, i64>(2)?,
        );
        let mut values = aggregate.query(params![gateway, bucket, path])?;
        let mut windows = Vec::new();
        while let Some(v) = values.next()? {
            let family: String = v.get(0)?;
            let target_rtts = probes
                .query_map(params![gateway, bucket, path, family], |r| {
                    let key = u64::from_str_radix(r.get_ref(0)?.as_str()?, 16)
                        .map_err(|_| rusqlite::Error::InvalidQuery)?;
                    Ok((key, r.get::<_, u32>(1)?))
                })?
                .collect::<Result<Vec<_>>>()?;
            for (direction, rate, capacity, retries) in [
                ("upload", 1, settings.upload_bps, 6),
                ("download", 2, settings.download_bps, 7),
            ] {
                let utilization_permille = utilization(v.get(rate)?, capacity);
                windows.push((
                    family.clone(),
                    direction,
                    QualityWindow {
                        bucket_start: bucket,
                        utilization_permille,
                        rtt_ms: v
                            .get::<_, Option<i64>>(3)?
                            .map(|r| u32::try_from(r).unwrap_or(u32::MAX)),
                        target_count: v.get(4)?,
                        elevated_targets: 0,
                        target_rtts: target_rtts.clone(),
                        qdisc_drops: if direction == "upload" {
                            v.get::<_, i64>(5)?.unsigned_abs()
                        } else {
                            0
                        },
                        retransmits: v.get::<_, i64>(retries)?.unsigned_abs(),
                        gap: v.get(8)?,
                        route_changed: v.get(9)?,
                    },
                ));
            }
        }
        if count + windows.len() > 100 {
            break;
        }
        count += windows.len();
        for (family, direction, window) in windows {
            let key = (path.clone(), family.clone(), direction);
            let entry = match streams.entry(key) {
                std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::btree_map::Entry::Vacant(e) => {
                    let token: Option<String> = checkpoint
                        .query_row(params![gateway, path, family, direction], |r| r.get(0))
                        .optional()?;
                    checkpoint_bytes += token.as_ref().map_or(0, String::len);
                    e.insert(QualityStream {
                        gateway_id: gateway.into(),
                        path_id: path.clone(),
                        family,
                        direction: direction.into(),
                        checkpoint: token,
                        windows: Vec::new(),
                    })
                }
            };
            entry.windows.push(window);
        }
        groups.push((bucket, path, n));
    }
    Ok(Work {
        streams: streams.into_values().collect(),
        groups,
    })
}

fn persist(
    db: &Connection,
    gateway: &str,
    work: Work,
    results: Vec<QualityResult>,
    now: i64,
) -> Result<()> {
    let tx = db.unchecked_transaction()?;
    for (s, result) in work.streams.into_iter().zip(results) {
        if result.checkpoint.len() > 32 * 1024
            || result.events.len() + result.removed_event_ids.len() > 512
        {
            return Err(rusqlite::Error::InvalidQuery);
        }
        tx.execute(
            "INSERT OR REPLACE INTO congestion_checkpoint VALUES(?,?,?,?,?,?)",
            params![
                gateway,
                s.path_id,
                s.family,
                s.direction,
                result.checkpoint,
                now
            ],
        )?;
        for id in result.removed_event_ids {
            tx.execute("DELETE FROM congestion_event WHERE gateway=? AND id=? AND path=? AND family=? AND direction=?",
                params![gateway,id,s.path_id,s.family,s.direction])?;
        }
        for e in result.events {
            let evidence = json!(e.evidence).to_string();
            if e.event_id.is_empty()
                || e.event_id.len() > 256
                || e.kind.len() > 128
                || evidence.len() > 4096
                || !matches!(e.status.as_str(), "open" | "closed" | "uncertain")
                || e.updated_at < e.started_at
                || e.started_at < 0
                || e.updated_at > now + STEP
            {
                return Err(rusqlite::Error::InvalidQuery);
            }
            tx.execute("INSERT INTO congestion_event(gateway,id,path,family,direction,kind,state,started,updated,confidence,evidence)
                VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(gateway,id) DO UPDATE SET
                kind=excluded.kind,state=excluded.state,started=excluded.started,updated=excluded.updated,
                confidence=excluded.confidence,evidence=excluded.evidence,
                contributors=CASE WHEN started=excluded.started AND updated=excluded.updated
                AND state=excluded.state THEN contributors ELSE NULL END",
                params![gateway,e.event_id,s.path_id,s.family,s.direction,e.kind,e.status,e.started_at,e.updated_at,e.confidence,evidence])?;
        }
    }
    for (bucket, path, n) in work.groups {
        tx.execute("UPDATE congestion_input SET pending=0 WHERE gateway=? AND bucket=? AND path=? AND n<=? AND pending=1",
            params![gateway,bucket,path,n])?;
    }
    tx.execute(
        "DELETE FROM congestion_event WHERE rowid IN (SELECT rowid FROM congestion_event
        WHERE gateway=? ORDER BY updated DESC LIMIT -1 OFFSET 10000)",
        [gateway],
    )?;
    tx.execute(
        "DELETE FROM congestion_checkpoint WHERE rowid IN (SELECT rowid FROM congestion_checkpoint
        WHERE gateway=? ORDER BY updated DESC LIMIT -1 OFFSET 128)",
        [gateway],
    )?;
    tx.commit()
}

fn with_db<T>(state: &CollectorState, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
    let guard = state
        .quality
        .store
        .lock()
        .map_err(|_| rusqlite::Error::InvalidQuery)?;
    let store = guard.as_ref().ok_or(rusqlite::Error::InvalidQuery)?;
    if !store.metric_write_available()? {
        return Err(rusqlite::Error::InvalidQuery);
    }
    f(store.connection())
}

fn enabled(settings: &QualitySettings) -> bool {
    settings.enabled
        && settings.congestion_enabled
        && settings.active_enabled
        && settings.targets.iter().any(|t| t.enabled && t.confirmed)
}

pub(super) fn status(db: &Connection, gateway: &str) -> Result<Option<String>> {
    db.query_row(
        "SELECT reason FROM congestion_status WHERE gateway=?",
        [gateway],
        |r| r.get(0),
    )
    .optional()
}

// The daemon rejects the entire batch without identifying the bad token.
// Narrow the failed batch with read-only evaluations, then confirm the single
// stream before retiring anything. At most eight extra requests for 100 windows.
fn rejected_stream(
    mut streams: &[QualityStream],
    mut evaluate: impl FnMut(&[QualityStream]) -> Result<(), ClassifierClientError>,
) -> Result<Option<QualityStream>, ClassifierClientError> {
    while streams.len() > 1 {
        let (left, right) = streams.split_at(streams.len() / 2);
        streams = match evaluate(left) {
            Ok(()) => right,
            Err(ClassifierClientError::Server { code, .. })
                if code == "invalid_quality_checkpoint" =>
            {
                left
            }
            Err(error) => return Err(error),
        };
    }
    let [stream] = streams else { return Ok(None) };
    if stream.checkpoint.is_none() {
        return Ok(None);
    }
    match evaluate(streams) {
        Err(ClassifierClientError::Server { code, .. }) if code == "invalid_quality_checkpoint" => {
            Ok(Some(stream.clone()))
        }
        Err(error) => Err(error),
        Ok(()) => Ok(None),
    }
}

fn retire_checkpoint(db: &Connection, stream: &QualityStream) -> Result<()> {
    let tx = db.unchecked_transaction()?;
    let changed = tx.execute(
        "DELETE FROM congestion_checkpoint WHERE gateway=? AND path=? AND family=? AND direction=? AND token=?",
        params![stream.gateway_id, stream.path_id, stream.family, stream.direction, stream.checkpoint],
    )?;
    if changed == 1 {
        tx.execute(
            "UPDATE congestion_event SET state='uncertain' WHERE gateway=? AND path=? AND family=? AND direction=? AND state='open'",
            params![stream.gateway_id, stream.path_id, stream.family, stream.direction],
        )?;
    }
    tx.commit()
}

pub(super) fn cutover(db: &Connection, gateway: &str) -> Result<()> {
    db.execute(
        "INSERT OR REPLACE INTO congestion_cutover VALUES(?,COALESCE((SELECT max(n) FROM congestion_input),0),1)",
        [gateway],
    )?;
    db.execute("DELETE FROM congestion_status WHERE gateway=?", [gateway])?;
    Ok(())
}

fn reset_baseline(db: &Connection, gateway: &str) -> Result<bool> {
    if !db
        .prepare_cached("SELECT 1 FROM congestion_cutover WHERE gateway=? AND reset_pending=1")?
        .exists([gateway])?
    {
        return Ok(true);
    }
    let tx = db.unchecked_transaction()?;
    let retired = tx.execute(
        "DELETE FROM congestion_checkpoint WHERE rowid IN
         (SELECT rowid FROM congestion_checkpoint WHERE gateway=? LIMIT 16)",
        [gateway],
    )?;
    let interrupted = tx.execute(
        "UPDATE congestion_event SET state='uncertain' WHERE rowid IN
         (SELECT rowid FROM congestion_event WHERE gateway=? AND state='open' LIMIT 64)",
        [gateway],
    )?;
    let ready = retired < 16 && interrupted < 64;
    if ready {
        tx.execute(
            "UPDATE congestion_cutover SET reset_pending=0 WHERE gateway=?",
            [gateway],
        )?;
    }
    tx.commit()?;
    Ok(ready)
}

fn tick(state: &CollectorState) -> Result<()> {
    let Some(gateway) = super::gateway(state) else {
        return Ok(());
    };
    let now = Utc::now().timestamp();
    with_db(state, |db| {
        db.execute(
            "DELETE FROM congestion_input WHERE n IN (SELECT n FROM congestion_input WHERE gateway=? AND bucket<? ORDER BY bucket LIMIT 256)",
            params![gateway, now - LATE],
        )?;
        db.execute(
            "DELETE FROM congestion_event WHERE rowid IN (SELECT rowid FROM congestion_event WHERE gateway=? AND updated<? ORDER BY updated LIMIT 100)",
            params![gateway, now - 90 * DAY],
        )?;
        db.execute("UPDATE congestion_event SET contributors=NULL WHERE rowid IN (SELECT rowid FROM congestion_event WHERE gateway=? AND updated<? AND contributors IS NOT NULL LIMIT 100)",params![gateway,now-30*DAY])?;
        db.execute(
            "DELETE FROM congestion_checkpoint WHERE rowid IN (SELECT rowid FROM congestion_checkpoint WHERE gateway=? AND updated<? LIMIT 32)",
            params![gateway, now - 90 * DAY],
        )?;
        Ok(())
    })?;
    let Some(access) = state.license.quality_access() else {
        return Ok(());
    };
    let Some((settings, revision, work)) = with_db(state, |db| {
        if !reset_baseline(db, &gateway)? {
            return Ok(None);
        }
        let settings = super::effective_config(db, &gateway)?;
        if !enabled(&settings) {
            return Ok(None);
        }
        let revision = super::config::snapshot(db, &gateway)?.revision;
        let work = prepare(db, &gateway, &settings, now)?;
        Ok(Some((settings, revision, work)))
    })?
    else {
        return Ok(());
    };
    if access.2 <= now {
        return Ok(());
    }

    let mut rejected = None;
    let response = state.query_classifier.quality_client().and_then(|client| {
        if work.streams.is_empty() {
            client.health()?;
            if !client.supports_quality_pro() {
                return Err(ClassifierClientError::Server {
                    code: "classifier_upgrade_required".into(),
                    message: String::new(),
                });
            }
            Ok(vec![])
        } else {
            let evaluate = |streams: &[QualityStream]| {
                client.evaluate_quality_congestion(access.0.to_string(), streams.to_vec())
            };
            let response = evaluate(&work.streams);
            if matches!(&response, Err(ClassifierClientError::Server { code, .. }) if code == "invalid_quality_checkpoint") {
                rejected = rejected_stream(&work.streams, |streams| evaluate(streams).map(drop))?;
            }
            response
        }
    });
    if super::gateway(state).as_ref() != Some(&gateway)
        || state.license.quality_access() != Some(access)
        || Utc::now().timestamp() >= access.2
    {
        return Ok(());
    }
    with_db(state, |db| {
        if super::config::snapshot(db, &gateway)?.revision != revision
            || super::effective_config(db, &gateway)? != settings
        {
            return Ok(());
        }
        let reason = match response {
            Ok(results) => {
                persist(db, &gateway, work, results, now)?;
                "ready"
            }
            Err(ClassifierClientError::Server { code, .. })
                if code == "classifier_upgrade_required" =>
            {
                "classifier_upgrade_required"
            }
            Err(ClassifierClientError::Server { code, .. }) if code == "quality_pro_required" => {
                "quality_pro_required"
            }
            Err(ClassifierClientError::Server { code, .. })
                if code == "invalid_quality_checkpoint" =>
            {
                if let Some(stream) = rejected {
                    retire_checkpoint(db, &stream)?;
                }
                "invalid_quality_checkpoint"
            }
            Err(_) => "classifier_unavailable",
        };
        db.execute(
            "INSERT OR REPLACE INTO congestion_status VALUES(?,?)",
            params![gateway, reason],
        )?;
        Ok(())
    })
}

pub(super) fn spawn(state: CollectorState) {
    tokio::spawn(async move {
        let mut timer = tokio::time::interval(Duration::from_secs(10));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let permits = Arc::new(Semaphore::new(1));
        loop {
            timer.tick().await;
            let worker = state.clone();
            if !matches!(
                tokio::task::spawn_blocking(move || tick(&worker)).await,
                Ok(Ok(()))
            ) {
                tracing::warn!("quality congestion evaluation deferred");
                continue;
            }
            if let Ok(permit) = permits.clone().try_acquire_owned() {
                let worker = state.clone();
                tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    if refresh(&worker).is_err() {
                        tracing::debug!("quality contributor refresh deferred");
                    }
                });
            }
        }
    });
}

fn refresh(state: &CollectorState) -> Result<()> {
    let Some(access) = state.license.quality_access() else {
        return Ok(());
    };
    let Some(gateway) = super::gateway(state) else {
        return Ok(());
    };
    let now = Utc::now().timestamp();
    let candidate = with_db(state, |db| {
        if !enabled(&super::effective_config(db, &gateway)?)
            || status(db, &gateway)?.as_deref() != Some("ready")
        {
            return Ok(None);
        }
        db.query_row("UPDATE congestion_event SET refreshed=?1 WHERE rowid=(
            SELECT rowid FROM congestion_event WHERE gateway=?2 AND updated>=?3
            AND state IN ('open','closed') AND refreshed<=?4 AND (contributors IS NULL OR updated>refreshed)
            ORDER BY refreshed,updated DESC LIMIT 1) RETURNING id,started,updated",params![now,gateway,now-30*DAY,now-60],
            |r|Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?,r.get::<_,i64>(2)?))).optional()
    })?;
    let Some((id, start, end)) = candidate else {
        return Ok(());
    };
    let Some(data) = contributors(state, &gateway, start, end) else {
        return Ok(());
    };
    if state.license.quality_access() != Some(access)
        || super::gateway(state).as_ref() != Some(&gateway)
    {
        return Ok(());
    }
    with_db(state, |db| {
        if enabled(&super::effective_config(db, &gateway)?) {
            db.execute("UPDATE congestion_event SET contributors=?,refreshed=? WHERE gateway=? AND id=? AND started=? AND updated=?",
                params![data.to_string(),now,gateway,id,start,end])?;
        }
        Ok(())
    })
}

fn contributors(state: &CollectorState, gateway: &str, start: i64, end: i64) -> Option<Value> {
    let store = state.traffic_queries.as_ref()?.try_lock().ok()?;
    let backend = &store.backend;
    let gateway_id = GatewayId(backend.dictionary_id(DictionaryKind::Gateway, gateway)?);
    let mut limits = QueryLimits::from_env();
    limits.timeout = limits.timeout.min(Duration::from_millis(100));
    limits.scan_rows = limits.scan_rows.min(100_000);
    limits.hot_scan_rows = limits.hot_scan_rows.min(100_000);
    limits.memory_limit_bytes = limits.memory_limit_bytes.min(8 * 1024 * 1024);
    let engine = QueryEngine::new(limits).ok()?;
    let top = |dimension| -> Option<Vec<Value>> {
        let rows = engine
            .execute_rollup(
                backend,
                QueryPlan {
                    window: TimeWindow {
                        from_ms: start / 60 * 60_000,
                        to_ms: ((end + STEP + 59) / 60) * 60_000,
                    },
                    tier: None,
                    dimension,
                    limit: MAX_PAGE_END,
                    offset: 0,
                },
                RollupProjection {
                    gateway_id: Some(gateway_id),
                    ..Default::default()
                },
            )
            .ok()?
            .rows;
        let mut sums = BTreeMap::<String, u64>::new();
        for row in rows {
            let t = row.traffic;
            let key = match t.key {
                FactKey::Device(id) => {
                    let Some((_, mac)) = backend.device_identity(id) else {
                        continue;
                    };
                    crate::query_api::format_mac(&mac)
                }
                FactKey::ApplicationProtocol(app, proto) => {
                    crate::query_api::effective_application_id(
                        backend.resolve(DictionaryKind::Application, app.0)?,
                        backend.resolve(DictionaryKind::Protocol, proto.0)?,
                    )
                    .0
                    .into_owned()
                }
                _ => continue,
            };
            let total = sums.entry(key).or_default();
            *total = total
                .saturating_add(t.upload_bytes)
                .saturating_add(t.download_bytes);
        }
        let mut ranked: Vec<_> = sums.into_iter().collect();
        ranked.sort_by_key(|(_, bytes)| std::cmp::Reverse(*bytes));
        Some(
            ranked
                .into_iter()
                .take(5)
                .map(|(id, bytes)| json!({"id":id,"bytes":bytes}))
                .collect(),
        )
    };
    Some(
        json!({"clients":top(Dimension::Device)?,"applications":top(Dimension::ApplicationProtocol)?}),
    )
}

pub(super) fn events(
    db: &Connection,
    gateway: &str,
    filters: &HashMap<String, String>,
) -> Result<Value> {
    let get = |key: &str| filters.get(key).map(String::as_str);
    let number = |key: &str, default: i64| -> Result<i64> {
        get(key).map_or(Ok(default), |s| {
            s.parse().map_err(|_| rusqlite::Error::InvalidQuery)
        })
    };
    let limit = u16::try_from(number("limit", 50)?.clamp(1, 100))
        .map_err(|_| rusqlite::Error::InvalidQuery)?;
    let (cursor, id) = match get("cursor") {
        Some(s) => {
            let (t, id) = s.split_once(':').ok_or(rusqlite::Error::InvalidQuery)?;
            (
                t.parse::<i64>()
                    .map_err(|_| rusqlite::Error::InvalidQuery)?,
                id,
            )
        }
        None => (i64::MAX, ""),
    };
    let now = Utc::now().timestamp();
    let mut stmt = db.prepare_cached("SELECT id,kind,state,started,updated,confidence,evidence,contributors,path,family,direction
        FROM congestion_event WHERE gateway=?1 AND updated>=?2 AND started*1000<?3 AND (state='open' OR updated*1000>=?4)
        AND (?5 IS NULL OR id=?5) AND (?6 IS NULL OR kind=?6) AND (?7 IS NULL OR state=?7)
        AND (?8 IS NULL OR path=?8) AND (?9 IS NULL OR family=?9) AND (?10 IS NULL OR direction=?10)
        AND (started<?11 OR (started=?11 AND id>?12)) ORDER BY started DESC,id LIMIT ?13")?;
    let mut rows = stmt.query(params![
        gateway,
        now - 90 * DAY,
        number("to_ms", i64::MAX)?,
        number("from_ms", 0)?,
        get("id"),
        get("kind"),
        get("state"),
        get("path"),
        get("family"),
        get("direction"),
        cursor,
        id,
        limit + 1
    ])?;
    let mut items = Vec::new();
    let mut next = None;
    let mut last = String::new();
    while let Some(r) = rows.next()? {
        if items.len() == usize::from(limit) {
            next = Some(last);
            break;
        }
        let id: String = r.get(0)?;
        let state: String = r.get(2)?;
        let start: i64 = r.get(3)?;
        let end: i64 = r.get(4)?;
        last = format!("{start}:{id}");
        let parse = |i: usize| -> Result<Value> {
            Ok(r.get::<_, Option<String>>(i)?
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or(Value::Null))
        };
        items.push(json!({"id":id,"kind":r.get::<_,String>(1)?,"state":state,"started_at_ms":start*1000,
            "updated_at_ms":end*1000,"ended_at_ms":(state=="closed").then_some(end*1000),
            "confidence":r.get::<_,u8>(5)?,"evidence":parse(6)?,
            "contributors":if end>=now-30*DAY{parse(7)?}else{Value::Null},"contributor_scope":"gateway_wide",
            "path":r.get::<_,String>(8)?,"family":r.get::<_,String>(9)?,"direction":r.get::<_,String>(10)?}));
    }
    Ok(json!({"items":items,"next_cursor":next,"status":status(db,gateway)?}))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GATEWAY: &str = "gateway-a";

    fn stream(path: &str, checkpoint: Option<&str>) -> QualityStream {
        QualityStream {
            gateway_id: GATEWAY.to_owned(),
            path_id: path.to_owned(),
            family: "ipv4".to_owned(),
            direction: "upload".to_owned(),
            checkpoint: checkpoint.map(str::to_owned),
            windows: vec![QualityWindow {
                bucket_start: 1_800_000_000,
                utilization_permille: None,
                rtt_ms: None,
                target_count: 0,
                elevated_targets: 0,
                target_rtts: Vec::new(),
                qdisc_drops: 0,
                retransmits: 0,
                gap: false,
                route_changed: false,
            }],
        }
    }

    fn invalid_checkpoint() -> ClassifierClientError {
        ClassifierClientError::Server {
            code: "invalid_quality_checkpoint".to_owned(),
            message: "bad checkpoint".to_owned(),
        }
    }

    fn insert_checkpoint(
        db: &Connection,
        gateway: &str,
        path: &str,
        family: &str,
        direction: &str,
        token: &str,
    ) {
        db.execute(
            "INSERT INTO congestion_checkpoint VALUES(?,?,?,?,?,?)",
            params![gateway, path, family, direction, token, 100],
        )
        .unwrap();
    }

    fn insert_event(
        db: &Connection,
        gateway: &str,
        id: &str,
        path: &str,
        family: &str,
        direction: &str,
        state: &str,
    ) {
        db.execute(
            "INSERT INTO congestion_event(gateway,id,path,family,direction,kind,state,started,updated,confidence,evidence)
             VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            params![
                gateway,
                id,
                path,
                family,
                direction,
                "congestion",
                state,
                100,
                110,
                80,
                "[]"
            ],
        )
        .unwrap();
    }

    fn insert_input(db: &Connection, gateway: &str, stream: &str, path: &str, pending: i64) {
        db.execute(
            "INSERT INTO congestion_input(gateway,stream,seq,ordinal,bucket,path,family,pending,gap,route)
             VALUES(?,?,?,?,?,?,?,?,0,0)",
            params![
                gateway,
                stream,
                "1",
                0,
                1_800_000_000,
                path,
                "ipv4",
                pending
            ],
        )
        .unwrap();
    }

    #[test]
    fn rejected_stream_bisects_to_unique_invalid_checkpoint() {
        let streams: Vec<QualityStream> = (0..8)
            .map(|i| stream(&format!("path-{i}"), Some(&format!("cp-{i}"))))
            .collect();
        let mut calls = 0;
        let rejected = rejected_stream(&streams, |subset| {
            calls += 1;
            if subset.iter().any(|candidate| candidate.path_id == "path-5") {
                Err(invalid_checkpoint())
            } else {
                Ok(())
            }
        })
        .unwrap();

        assert_eq!(rejected, Some(streams[5].clone()));
        assert!(calls <= 8, "used {calls} requests");
    }

    #[test]
    fn rejected_stream_handles_only_one_stream_when_multiple_checkpoints_fail() {
        let streams = vec![
            stream("path-0", Some("ok-0")),
            stream("path-1", Some("bad-1")),
            stream("path-2", Some("bad-2")),
            stream("path-3", Some("ok-3")),
        ];
        let rejected = rejected_stream(&streams, |subset| {
            if subset
                .iter()
                .any(|candidate| matches!(candidate.path_id.as_str(), "path-1" | "path-2"))
            {
                Err(invalid_checkpoint())
            } else {
                Ok(())
            }
        })
        .unwrap()
        .expect("one rejected stream");
        assert_eq!(rejected.path_id, "path-1");

        let db = Connection::open_in_memory().unwrap();
        init(&db).unwrap();
        insert_checkpoint(&db, GATEWAY, "path-1", "ipv4", "upload", "bad-1");
        insert_checkpoint(&db, GATEWAY, "path-2", "ipv4", "upload", "bad-2");
        retire_checkpoint(&db, &rejected).unwrap();
        let remaining: Vec<String> = {
            let mut statement = db
                .prepare("SELECT path FROM congestion_checkpoint ORDER BY path")
                .unwrap();
            statement
                .query_map([], |row| row.get(0))
                .unwrap()
                .collect::<Result<_>>()
                .unwrap()
        };
        assert_eq!(remaining, vec!["path-2"]);
    }

    #[test]
    fn rejected_stream_uses_at_most_eight_checks_for_hundred_streams() {
        let streams: Vec<QualityStream> = (0..100)
            .map(|i| stream(&format!("path-{i:03}"), Some(&format!("cp-{i:03}"))))
            .collect();
        let mut max_calls = 0;
        for (bad, bad_stream) in streams.iter().enumerate() {
            let mut calls = 0;
            let rejected = rejected_stream(&streams, |subset| {
                calls += 1;
                if subset
                    .iter()
                    .any(|candidate| candidate.path_id == bad_stream.path_id)
                {
                    Err(invalid_checkpoint())
                } else {
                    Ok(())
                }
            })
            .unwrap();

            assert_eq!(rejected.as_ref(), Some(bad_stream), "bad index {bad}");
            max_calls = max_calls.max(calls);
            assert!(calls <= 8, "bad index {bad} used {calls} requests");
        }
        assert_eq!(max_calls, 8);
    }

    #[test]
    fn rejected_stream_propagates_other_errors_and_ignores_transient_recovery() {
        let streams: Vec<QualityStream> = (0..4)
            .map(|i| stream(&format!("path-{i}"), Some(&format!("cp-{i}"))))
            .collect();

        let mut calls = 0;
        let error = rejected_stream(&streams, |_| {
            calls += 1;
            Err(ClassifierClientError::Server {
                code: "classifier_upgrade_required".to_owned(),
                message: "upgrade".to_owned(),
            })
        })
        .unwrap_err();
        assert!(
            matches!(error, ClassifierClientError::Server { ref code, .. } if code == "classifier_upgrade_required")
        );
        assert_eq!(calls, 1);

        let mut calls = 0;
        let recovered = rejected_stream(&streams, |subset| {
            calls += 1;
            if subset.len() > 1 && subset.iter().any(|candidate| candidate.path_id == "path-1") {
                Err(invalid_checkpoint())
            } else {
                Ok(())
            }
        })
        .unwrap();
        assert_eq!(recovered, None);
        assert_eq!(calls, 3);

        let mut calls = 0;
        let checkpointless = rejected_stream(&[stream("path-none", None)], |_| {
            calls += 1;
            Err(invalid_checkpoint())
        })
        .unwrap();
        assert_eq!(checkpointless, None);
        assert_eq!(calls, 0);
    }

    #[test]
    fn retire_checkpoint_matches_only_same_token_and_scope() {
        let db = Connection::open_in_memory().unwrap();
        init(&db).unwrap();
        insert_checkpoint(&db, GATEWAY, "wan", "ipv4", "upload", "bad-token");
        insert_checkpoint(&db, GATEWAY, "wan", "ipv4", "download", "bad-token");
        insert_checkpoint(&db, GATEWAY, "wan", "ipv6", "upload", "bad-token");
        insert_checkpoint(&db, GATEWAY, "lan", "ipv4", "upload", "bad-token");
        insert_checkpoint(&db, "gateway-b", "wan", "ipv4", "upload", "bad-token");

        insert_event(&db, GATEWAY, "open-same", "wan", "ipv4", "upload", "open");
        insert_event(
            &db,
            GATEWAY,
            "closed-same",
            "wan",
            "ipv4",
            "upload",
            "closed",
        );
        insert_event(
            &db,
            GATEWAY,
            "uncertain-same",
            "wan",
            "ipv4",
            "upload",
            "uncertain",
        );
        insert_event(
            &db,
            GATEWAY,
            "open-download",
            "wan",
            "ipv4",
            "download",
            "open",
        );
        insert_event(&db, GATEWAY, "open-ipv6", "wan", "ipv6", "upload", "open");
        insert_event(&db, GATEWAY, "open-lan", "lan", "ipv4", "upload", "open");
        insert_event(
            &db,
            "gateway-b",
            "open-other-gateway",
            "wan",
            "ipv4",
            "upload",
            "open",
        );

        insert_input(&db, GATEWAY, "stream-1", "wan", 1);
        insert_input(&db, GATEWAY, "stream-2", "lan", 1);
        insert_input(&db, GATEWAY, "stream-3", "wan", 0);

        let input_snapshot = || -> Vec<(String, String, String, i64, i64)> {
            let mut statement = db
                .prepare(
                    "SELECT gateway,stream,path,bucket,pending FROM congestion_input ORDER BY n",
                )
                .unwrap();
            statement
                .query_map([], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                })
                .unwrap()
                .collect::<Result<_>>()
                .unwrap()
        };
        let inputs_before = input_snapshot();
        let state_of = |gateway: &str, id: &str| -> String {
            db.query_row(
                "SELECT state FROM congestion_event WHERE gateway=? AND id=?",
                params![gateway, id],
                |row| row.get(0),
            )
            .unwrap()
        };
        let checkpoint_count = || -> i64 {
            db.query_row("SELECT count(*) FROM congestion_checkpoint", [], |row| {
                row.get(0)
            })
            .unwrap()
        };

        retire_checkpoint(&db, &stream("wan", Some("fresh-token"))).unwrap();
        assert_eq!(checkpoint_count(), 5);
        assert_eq!(state_of(GATEWAY, "open-same"), "open");

        retire_checkpoint(&db, &stream("wan", Some("bad-token"))).unwrap();
        let remaining: Vec<(String, String, String, String, String)> = {
            let mut statement = db
                .prepare(
                    "SELECT gateway,path,family,direction,token FROM congestion_checkpoint
                     ORDER BY gateway,path,family,direction",
                )
                .unwrap();
            statement
                .query_map([], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                })
                .unwrap()
                .collect::<Result<_>>()
                .unwrap()
        };
        assert_eq!(
            remaining,
            vec![
                (
                    GATEWAY.to_owned(),
                    "lan".to_owned(),
                    "ipv4".to_owned(),
                    "upload".to_owned(),
                    "bad-token".to_owned()
                ),
                (
                    GATEWAY.to_owned(),
                    "wan".to_owned(),
                    "ipv4".to_owned(),
                    "download".to_owned(),
                    "bad-token".to_owned()
                ),
                (
                    GATEWAY.to_owned(),
                    "wan".to_owned(),
                    "ipv6".to_owned(),
                    "upload".to_owned(),
                    "bad-token".to_owned()
                ),
                (
                    "gateway-b".to_owned(),
                    "wan".to_owned(),
                    "ipv4".to_owned(),
                    "upload".to_owned(),
                    "bad-token".to_owned()
                ),
            ]
        );
        assert_eq!(state_of(GATEWAY, "open-same"), "uncertain");
        assert_eq!(state_of(GATEWAY, "closed-same"), "closed");
        assert_eq!(state_of(GATEWAY, "uncertain-same"), "uncertain");
        assert_eq!(state_of(GATEWAY, "open-download"), "open");
        assert_eq!(state_of(GATEWAY, "open-ipv6"), "open");
        assert_eq!(state_of(GATEWAY, "open-lan"), "open");
        assert_eq!(state_of("gateway-b", "open-other-gateway"), "open");
        assert_eq!(input_snapshot(), inputs_before);
    }

    const BUCKET: i64 = 1_800_000_000;
    const NOW: i64 = BUCKET + 10;

    fn prepare_settings() -> QualitySettings {
        let mut settings = netqmon_protocol::quality::defaults();
        settings.enabled = true;
        settings.congestion_enabled = true;
        settings.active_enabled = true;
        settings.upload_bps = 10_000_000;
        settings.download_bps = 10_000_000;
        settings
    }

    fn input_n(db: &Connection, gateway: &str, stream: &str) -> i64 {
        db.query_row(
            "SELECT n FROM congestion_input WHERE gateway=? AND stream=?",
            params![gateway, stream],
            |row| row.get(0),
        )
        .unwrap()
    }

    fn input_count(db: &Connection, gateway: &str) -> i64 {
        db.query_row(
            "SELECT count(*) FROM congestion_input WHERE gateway=?",
            [gateway],
            |row| row.get(0),
        )
        .unwrap()
    }

    fn visible_count(db: &Connection, gateway: &str) -> i64 {
        db.query_row(
            "SELECT count(*) FROM current_congestion_input WHERE gateway=?",
            [gateway],
            |row| row.get(0),
        )
        .unwrap()
    }

    fn checkpoint_count(db: &Connection, gateway: &str) -> i64 {
        db.query_row(
            "SELECT count(*) FROM congestion_checkpoint WHERE gateway=?",
            [gateway],
            |row| row.get(0),
        )
        .unwrap()
    }

    fn event_state(db: &Connection, gateway: &str, id: &str) -> String {
        db.query_row(
            "SELECT state FROM congestion_event WHERE gateway=? AND id=?",
            params![gateway, id],
            |row| row.get(0),
        )
        .unwrap()
    }

    fn event_count(db: &Connection, gateway: &str, state: &str) -> i64 {
        db.query_row(
            "SELECT count(*) FROM congestion_event WHERE gateway=? AND state=?",
            params![gateway, state],
            |row| row.get(0),
        )
        .unwrap()
    }

    fn reset_pending(db: &Connection, gateway: &str) -> i64 {
        db.query_row(
            "SELECT reset_pending FROM congestion_cutover WHERE gateway=?",
            [gateway],
            |row| row.get(0),
        )
        .unwrap()
    }

    fn stream_by_direction<'a>(work: &'a Work, direction: &str) -> &'a QualityStream {
        work.streams
            .iter()
            .find(|stream| stream.direction == direction)
            .expect("stream for direction")
    }

    #[test]
    fn cutover_isolates_same_bucket_inputs_and_keeps_other_gateways() {
        let db = Connection::open_in_memory().unwrap();
        init(&db).unwrap();
        let settings = prepare_settings();
        insert_input(&db, GATEWAY, "old-stream", "wan", 1);
        db.execute(
            "UPDATE congestion_input SET tx=? WHERE gateway=? AND stream=?",
            params![9_000_000i64, GATEWAY, "old-stream"],
        )
        .unwrap();
        insert_checkpoint(&db, GATEWAY, "wan", "ipv4", "upload", "old-checkpoint");
        insert_input(&db, "gateway-b", "other-stream", "wan", 1);
        insert_checkpoint(
            &db,
            "gateway-b",
            "wan",
            "ipv4",
            "upload",
            "other-checkpoint",
        );
        let old_n = input_n(&db, GATEWAY, "old-stream");
        let other_n = input_n(&db, "gateway-b", "other-stream");

        cutover(&db, GATEWAY).unwrap();
        assert_eq!(input_count(&db, GATEWAY), 1);
        assert_eq!(visible_count(&db, GATEWAY), 0);
        assert_eq!(visible_count(&db, "gateway-b"), 1);
        let hidden = prepare(&db, GATEWAY, &settings, NOW).unwrap();
        assert!(hidden.groups.is_empty());
        assert!(hidden.streams.is_empty());
        let other = prepare(&db, "gateway-b", &settings, NOW).unwrap();
        assert_eq!(other.groups, vec![(BUCKET, "wan".to_owned(), other_n)]);
        assert_eq!(
            stream_by_direction(&other, "upload").checkpoint.as_deref(),
            Some("other-checkpoint")
        );

        assert!(reset_baseline(&db, GATEWAY).unwrap());
        assert_eq!(reset_pending(&db, GATEWAY), 0);
        assert_eq!(checkpoint_count(&db, GATEWAY), 0);
        assert_eq!(checkpoint_count(&db, "gateway-b"), 1);

        insert_input(&db, GATEWAY, "new-stream", "wan", 1);
        db.execute(
            "UPDATE congestion_input SET tx=? WHERE gateway=? AND stream=?",
            params![5_000_000i64, GATEWAY, "new-stream"],
        )
        .unwrap();
        let new_n = input_n(&db, GATEWAY, "new-stream");
        assert!(new_n > old_n);
        let visible: Vec<String> = {
            let mut statement = db
                .prepare(
                    "SELECT stream FROM current_congestion_input
                     WHERE gateway=? ORDER BY n",
                )
                .unwrap();
            statement
                .query_map([GATEWAY], |row| row.get(0))
                .unwrap()
                .collect::<Result<_>>()
                .unwrap()
        };
        assert_eq!(visible, vec!["new-stream"]);

        let work = prepare(&db, GATEWAY, &settings, NOW).unwrap();
        assert_eq!(work.groups, vec![(BUCKET, "wan".to_owned(), new_n)]);
        assert_eq!(work.streams.len(), 2);
        let upload = stream_by_direction(&work, "upload");
        assert_eq!(upload.checkpoint, None);
        assert_eq!(upload.windows.len(), 1);
        assert_eq!(upload.windows[0].bucket_start, BUCKET);
        assert_eq!(upload.windows[0].utilization_permille, Some(500));

        let other_after = prepare(&db, "gateway-b", &settings, NOW).unwrap();
        assert_eq!(
            other_after.groups,
            vec![(BUCKET, "wan".to_owned(), other_n)]
        );
        assert_eq!(
            stream_by_direction(&other_after, "upload")
                .checkpoint
                .as_deref(),
            Some("other-checkpoint")
        );
    }

    #[test]
    fn cutover_rolls_back_with_configuration_transaction() {
        let db = Connection::open_in_memory().unwrap();
        init(&db).unwrap();
        let settings = prepare_settings();
        insert_input(&db, GATEWAY, "old-stream", "wan", 1);
        insert_checkpoint(&db, GATEWAY, "wan", "ipv4", "upload", "old-checkpoint");
        insert_event(&db, GATEWAY, "open-1", "wan", "ipv4", "upload", "open");
        insert_input(&db, "gateway-b", "other-stream", "wan", 1);
        let old_n = input_n(&db, GATEWAY, "old-stream");

        let tx = db.unchecked_transaction().unwrap();
        cutover(&tx, GATEWAY).unwrap();
        assert_eq!(visible_count(&tx, GATEWAY), 0);
        tx.rollback().unwrap();

        assert_eq!(visible_count(&db, GATEWAY), 1);
        let cutovers: i64 = db
            .query_row("SELECT count(*) FROM congestion_cutover", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(cutovers, 0);
        assert_eq!(checkpoint_count(&db, GATEWAY), 1);
        assert_eq!(event_state(&db, GATEWAY, "open-1"), "open");
        let work = prepare(&db, GATEWAY, &settings, NOW).unwrap();
        assert_eq!(work.groups, vec![(BUCKET, "wan".to_owned(), old_n)]);
        assert_eq!(
            stream_by_direction(&work, "upload").checkpoint.as_deref(),
            Some("old-checkpoint")
        );
        assert_eq!(visible_count(&db, "gateway-b"), 1);
    }

    #[test]
    fn reset_baseline_batches_checkpoint_retirement_per_gateway() {
        let db = Connection::open_in_memory().unwrap();
        init(&db).unwrap();
        for index in 0..20 {
            insert_checkpoint(
                &db,
                GATEWAY,
                &format!("wan-{index:02}"),
                "ipv4",
                "upload",
                "token",
            );
        }
        insert_checkpoint(&db, "gateway-b", "wan", "ipv4", "upload", "other-token");
        cutover(&db, GATEWAY).unwrap();

        assert!(!reset_baseline(&db, GATEWAY).unwrap());
        assert_eq!(checkpoint_count(&db, GATEWAY), 4);
        assert_eq!(checkpoint_count(&db, "gateway-b"), 1);
        assert_eq!(reset_pending(&db, GATEWAY), 1);

        assert!(reset_baseline(&db, GATEWAY).unwrap());
        assert_eq!(checkpoint_count(&db, GATEWAY), 0);
        assert_eq!(checkpoint_count(&db, "gateway-b"), 1);
        assert_eq!(reset_pending(&db, GATEWAY), 0);

        assert!(reset_baseline(&db, GATEWAY).unwrap());
        assert_eq!(checkpoint_count(&db, GATEWAY), 0);
        assert_eq!(checkpoint_count(&db, "gateway-b"), 1);
    }

    #[test]
    fn reset_baseline_marks_open_uncertain_and_preserves_closed_history() {
        let db = Connection::open_in_memory().unwrap();
        init(&db).unwrap();
        for index in 0..65 {
            insert_event(
                &db,
                GATEWAY,
                &format!("open-{index:02}"),
                "wan",
                "ipv4",
                "upload",
                "open",
            );
        }
        insert_event(&db, GATEWAY, "closed-1", "wan", "ipv4", "upload", "closed");
        insert_event(&db, GATEWAY, "closed-2", "lan", "ipv4", "upload", "closed");
        insert_event(
            &db,
            GATEWAY,
            "uncertain-1",
            "wan",
            "ipv4",
            "upload",
            "uncertain",
        );
        insert_event(
            &db,
            "gateway-b",
            "open-other",
            "wan",
            "ipv4",
            "upload",
            "open",
        );
        cutover(&db, GATEWAY).unwrap();

        assert!(!reset_baseline(&db, GATEWAY).unwrap());
        assert_eq!(event_count(&db, GATEWAY, "open"), 1);
        assert_eq!(event_count(&db, GATEWAY, "uncertain"), 65);
        assert_eq!(event_count(&db, GATEWAY, "closed"), 2);
        assert_eq!(event_count(&db, "gateway-b", "open"), 1);
        assert_eq!(reset_pending(&db, GATEWAY), 1);

        assert!(reset_baseline(&db, GATEWAY).unwrap());
        assert_eq!(event_count(&db, GATEWAY, "open"), 0);
        assert_eq!(event_count(&db, GATEWAY, "uncertain"), 66);
        assert_eq!(event_count(&db, GATEWAY, "closed"), 2);
        assert_eq!(event_state(&db, GATEWAY, "closed-1"), "closed");
        assert_eq!(event_state(&db, GATEWAY, "closed-2"), "closed");
        assert_eq!(event_state(&db, "gateway-b", "open-other"), "open");
        assert_eq!(reset_pending(&db, GATEWAY), 0);
    }

    #[test]
    fn reset_baseline_rolls_back_checkpoint_retirement_when_event_update_fails() {
        let db = Connection::open_in_memory().unwrap();
        init(&db).unwrap();
        insert_checkpoint(&db, GATEWAY, "wan-a", "ipv4", "upload", "token");
        insert_checkpoint(&db, GATEWAY, "wan-b", "ipv4", "upload", "token");
        insert_event(&db, GATEWAY, "open-1", "wan", "ipv4", "upload", "open");
        cutover(&db, GATEWAY).unwrap();
        db.execute_batch(
            "CREATE TRIGGER fail_event_update BEFORE UPDATE ON congestion_event
             BEGIN SELECT RAISE(ABORT, 'forced update failure'); END;",
        )
        .unwrap();

        let error = reset_baseline(&db, GATEWAY).unwrap_err();
        assert!(error.to_string().contains("forced update failure"));
        assert_eq!(checkpoint_count(&db, GATEWAY), 2);
        assert_eq!(event_state(&db, GATEWAY, "open-1"), "open");
        assert_eq!(reset_pending(&db, GATEWAY), 1);
        assert_eq!(visible_count(&db, GATEWAY), 0);
    }

    #[test]
    fn retire_checkpoint_rolls_back_when_event_update_fails() {
        let db = Connection::open_in_memory().unwrap();
        init(&db).unwrap();
        insert_checkpoint(&db, GATEWAY, "wan", "ipv4", "upload", "bad-token");
        insert_event(&db, GATEWAY, "open-same", "wan", "ipv4", "upload", "open");
        insert_input(&db, GATEWAY, "stream-1", "wan", 1);
        db.execute_batch(
            "CREATE TRIGGER fail_event_update BEFORE UPDATE ON congestion_event
             BEGIN SELECT RAISE(ABORT, 'forced update failure'); END;",
        )
        .unwrap();

        let error = retire_checkpoint(&db, &stream("wan", Some("bad-token"))).unwrap_err();
        assert!(error.to_string().contains("forced update failure"));
        let checkpoints: i64 = db
            .query_row("SELECT count(*) FROM congestion_checkpoint", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(checkpoints, 1);
        let state: String = db
            .query_row(
                "SELECT state FROM congestion_event WHERE id='open-same'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(state, "open");
        let pending: i64 = db
            .query_row("SELECT pending FROM congestion_input", [], |row| row.get(0))
            .unwrap();
        assert_eq!(pending, 1);
    }
}
