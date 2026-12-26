use super::{CollectorState, QualityStore, effective_config, unix_time_ms};
use crate::{
    license::LicenseCoordinator,
    sample_ingest::{
        QualityAttributionHandoff, QualityAttributionUpdate as Update, merge_attribution_value,
    },
};
use netqmon_protocol::v1::QualityBatch;
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::{HashMap, VecDeque};

const TTL: u64 = 6 * 60 * 60 * 1000;
const UNKNOWN: &str = "unattributed";
const BATCH_SIZE: usize = 256;
const MAC_CACHE_CAPACITY: usize = 4096;
const MAC_CACHE_HIT_TTL_MS: u64 = 5 * 60 * 1000;
const MAC_CACHE_MISS_TTL_MS: u64 = 15 * 1000;

pub(super) fn init(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE INDEX IF NOT EXISTS quality_unattributed ON quality_attribution_pending(gateway_id)
         WHERE application_id='unattributed';
         CREATE TRIGGER IF NOT EXISTS quality_link_conflict
         BEFORE INSERT ON quality_flow_links BEGIN
           UPDATE quality_flow_links SET flow_key=x''
           WHERE gateway_id=new.gateway_id AND stream_id=new.stream_id
             AND quality_flow_id=new.quality_flow_id
             AND (flow_key<>new.flow_key OR first_seen_ns<>new.first_seen_ns
                  OR generation<>new.generation);
         END;",
    )
}

fn query_device_id(
    storage: &netqmon_storage::Storage,
    gateway: &str,
    mac: &[u8],
) -> (Option<String>, bool) {
    let Some(db) = storage.sqlite_connection() else {
        return (
            Some(netqmon_storage::clickhouse::behavior_device_id(mac).to_string()),
            false,
        );
    };
    let id = (|| {
        let mut stmt = db
            .prepare_cached("SELECT id FROM devices WHERE gateway_id=? AND mac=?")
            .ok()?;
        stmt.query_row(params![gateway, mac], |row| row.get::<_, i64>(0))
            .ok()
            .map(|id| id.to_string())
    })();
    (id, true)
}

fn release_reader_snapshot(storage: &netqmon_storage::Storage) {
    let Some(db) = storage.sqlite_connection() else {
        return;
    };
    // `query_reader()` opens `BEGIN DEFERRED` for snapshot consistency. End
    // that read transaction after each lookup batch so this long-lived worker
    // does not pin a SQLite WAL snapshot and block WAL truncation.
    if let Err(error) = db.execute_batch("COMMIT; BEGIN DEFERRED") {
        tracing::warn!(%error, "quality attribution reader snapshot reset failed");
    }
}

#[cfg(test)]
fn lookup_client(storage: &netqmon_storage::Storage, gateway: &str, mac: &[u8]) -> Option<String> {
    let (id, queried_sqlite) = query_device_id(storage, gateway, mac);
    if queried_sqlite {
        release_reader_snapshot(storage);
    }
    id
}

#[derive(Default)]
struct MacCache {
    entries: HashMap<(String, [u8; 6]), (u64, Option<String>)>,
    order: VecDeque<(String, [u8; 6])>,
}

impl MacCache {
    fn resolve(
        &mut self,
        storage: &netqmon_storage::Storage,
        gateway: &str,
        mac: [u8; 6],
        now: u64,
        queried_sqlite: &mut bool,
    ) -> Option<String> {
        let key = (gateway.to_owned(), mac);
        if let Some((expires_at, cached)) = self.entries.get(&key) {
            if *expires_at > now {
                return cached.clone();
            }
        }
        let (resolved, hit_sqlite) = query_device_id(storage, gateway, &mac);
        *queried_sqlite |= hit_sqlite;
        let ttl = if resolved.is_some() {
            MAC_CACHE_HIT_TTL_MS
        } else {
            MAC_CACHE_MISS_TTL_MS
        };
        if !self.entries.contains_key(&key) {
            if self.entries.len() >= MAC_CACHE_CAPACITY {
                if let Some(oldest) = self.order.pop_front() {
                    self.entries.remove(&oldest);
                }
            }
            self.order.push_back(key.clone());
        }
        self.entries
            .insert(key, (now.saturating_add(ttl), resolved.clone()));
        resolved
    }
}

fn parse_mac_bytes(text: &str) -> Option<[u8; 6]> {
    let decoded = hex::decode(text.replace(':', "")).ok()?;
    decoded.try_into().ok()
}

pub(super) fn spawn(state: CollectorState) {
    let handoff = std::sync::Arc::new(QualityAttributionHandoff::new());
    let worker_handoff = handoff.clone();
    let quality = std::sync::Arc::downgrade(&state.quality);
    let license = state.license;
    let reader = state
        .query_storage
        .as_ref()
        .and_then(|source| source.lock().ok()?.query_reader().ok().flatten());
    let worker = std::thread::Builder::new()
        .name("quality-attribution".into())
        .spawn(move || {
            let mut cache = Cache::default();
            let mut mac_cache = MacCache::default();
            while let Some(mut batch) = worker_handoff.drain_batch(BATCH_SIZE) {
                let now = unix_time_ms();
                let mut queried_sqlite = false;
                if let Some(storage) = reader.as_ref() {
                    for update in &mut batch {
                        if let Update::Traffic {
                            gateway, client, ..
                        } = update
                        {
                            *client = client.as_deref().and_then(|raw| {
                                if raw == UNKNOWN {
                                    return Some(UNKNOWN.to_owned());
                                }
                                let mac = parse_mac_bytes(raw)?;
                                mac_cache.resolve(storage, gateway, mac, now, &mut queried_sqlite)
                            });
                        }
                    }
                    if queried_sqlite {
                        release_reader_snapshot(storage);
                    }
                } else {
                    for update in &mut batch {
                        if let Update::Traffic { client, .. } = update {
                            *client = None;
                        }
                    }
                }
                let Some(service) = quality.upgrade() else {
                    break;
                };
                let Ok(mut slot) = service.store.lock() else {
                    break;
                };
                let Some(store) = slot.as_mut() else { continue };
                let mut deep_enabled_by_gateway = HashMap::<String, bool>::new();
                for update in batch {
                    if let Err(error) =
                        cache.apply(store, &license, update, &mut deep_enabled_by_gateway)
                    {
                        tracing::warn!(%error, "quality attribution correction failed");
                    }
                }
            }
        });
    if let Err(error) = worker {
        tracing::warn!(%error, "quality attribution worker unavailable");
        return;
    }
    if state.quality.attribution.set(handoff.clone()).is_ok() {
        state
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .quality_attribution = Some(handoff);
    }
}

pub(super) fn on_quality_batch(state: &CollectorState, batch: &QualityBatch, allowed: &[bool]) {
    let Some(handoff) = state.quality.attribution.get() else {
        return;
    };
    let flows = batch
        .observations
        .iter()
        .zip(allowed)
        .filter(|(obs, accepted)| {
            **accepted && !obs.quality_flow_id.is_empty() && !obs.grant_id.is_empty()
        })
        .map(|(obs, _)| &obs.quality_flow_id)
        .collect::<std::collections::BTreeSet<_>>();
    for flow in flows {
        if !handoff.enqueue_quality(&batch.gateway_id, &batch.stream_id, flow) {
            break;
        }
    }
}

type Key = (String, Vec<u8>);

#[derive(Default)]
struct Cache {
    entries: HashMap<Key, Evidence>,
    expiry: VecDeque<(u64, Key)>,
    evidence_order: u64,
}

#[derive(Default)]
struct Evidence {
    client: Option<String>,
    application: Option<String>,
    evidence_order: u64,
}

impl Cache {
    fn apply(
        &mut self,
        store: &mut QualityStore,
        license: &LicenseCoordinator,
        update: Update,
        deep_enabled_by_gateway: &mut HashMap<String, bool>,
    ) -> rusqlite::Result<()> {
        let now = unix_time_ms();
        while self.expiry.front().is_some_and(|(until, _)| *until <= now) {
            if let Some((_, key)) = self.expiry.pop_front() {
                self.entries.remove(&key);
            }
        }
        let gateway = match &update {
            Update::Traffic { gateway, .. } | Update::Quality { gateway, .. } => gateway,
        };
        if license.quality_access().is_none() {
            self.entries.clear();
            self.expiry.clear();
            return Ok(());
        }
        let db = store.connection();
        let deep_enabled = match deep_enabled_by_gateway.get(gateway) {
            Some(&enabled) => enabled,
            None => {
                let config = effective_config(db, gateway)?;
                let enabled = config.enabled && config.deep_enabled;
                deep_enabled_by_gateway.insert(gateway.clone(), enabled);
                enabled
            }
        };
        if !deep_enabled {
            return Ok(());
        }
        let since = now.saturating_sub(TTL);
        match update {
            Update::Traffic {
                gateway,
                key,
                client,
                application,
            } => {
                let id = (gateway, key);
                if !self.entries.contains_key(&id) {
                    if self.entries.len() >= 8192 {
                        if let Some((_, oldest)) = self.expiry.pop_front() {
                            self.entries.remove(&oldest);
                        }
                    }
                    self.expiry.push_back((now + TTL, id.clone()));
                }
                let evidence = self.entries.entry(id.clone()).or_default();
                let changed_client = merge_attribution_value(&mut evidence.client, client);
                let changed_app = merge_attribution_value(&mut evidence.application, application);
                if !changed_client && !changed_app {
                    return Ok(());
                }
                self.evidence_order = (now * 1_000_000).max(self.evidence_order + 1);
                evidence.evidence_order = self.evidence_order;
                let (gateway, key) = id;
                let links = {
                    let mut stmt = db.prepare_cached(
                        "SELECT stream_id,quality_flow_id FROM quality_flow_links INDEXED BY quality_link_match
                         WHERE gateway_id=? AND flow_key=? AND observed_at>?",
                    )?;
                    stmt.query_map(params![gateway, key, since], |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?
                };
                for (stream, flow) in links {
                    evidence.correct(store, license, &gateway, &stream, &flow, now)?;
                }
            }
            Update::Quality {
                gateway,
                stream,
                flow,
            } => {
                let key = db
                    .query_row(
                        "SELECT flow_key FROM quality_flow_links
                     WHERE gateway_id=? AND stream_id=? AND quality_flow_id=? AND observed_at>?",
                        params![gateway, stream, flow, since],
                        |r| r.get::<_, Vec<u8>>(0),
                    )
                    .optional()?;
                let Some(key) = key else { return Ok(()) };
                if key.is_empty() {
                    Evidence {
                        evidence_order: u64::MAX,
                        client: Some(UNKNOWN.into()),
                        application: Some(UNKNOWN.into()),
                    }
                    .correct(store, license, &gateway, &stream, &flow, now)?;
                } else if let Some(evidence) = self.entries.get(&(gateway.clone(), key)) {
                    evidence.correct(store, license, &gateway, &stream, &flow, now)?;
                }
            }
        }
        Ok(())
    }
}

impl Evidence {
    fn correct(
        &self,
        store: &mut QualityStore,
        license: &LicenseCoordinator,
        gateway: &str,
        stream: &str,
        flow: &str,
        now: u64,
    ) -> rusqlite::Result<()> {
        if license.quality_access().is_some() {
            store.correct_attribution(
                gateway,
                stream,
                flow,
                self.evidence_order,
                self.client.as_deref(),
                self.application.as_deref(),
                now,
                true,
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netqmon_storage::{SqliteStorage, Storage};

    #[test]
    fn device_lookup_releases_wal_snapshot_and_sees_new_devices() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory
            .path()
            .canonicalize()
            .unwrap()
            .join("attribution-wal.db");
        let writer = SqliteStorage::open_control_plane(&path).unwrap();
        writer
            .connection()
            .pragma_update(None, "wal_autocheckpoint", 0)
            .unwrap();
        writer
            .connection()
            .execute_batch(
                "INSERT INTO sites(id, name, created_at) VALUES ('site', 'test', 0);
                 INSERT INTO gateways(
                     id, site_id, name, agent_token_hash, agent_version, status, last_seen, created_at
                 ) VALUES ('gateway', 'site', 'router', zeroblob(32), 'test', 'online', 0, 0);",
            )
            .unwrap();
        let query_source = Storage::sqlite(SqliteStorage::open_control_plane(&path).unwrap());
        let reader = query_source.query_reader().unwrap().unwrap();
        let mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        assert_eq!(lookup_client(&reader, "gateway", &mac), None);

        writer
            .connection()
            .execute(
                "INSERT INTO devices(gateway_id, mac, first_seen, last_seen)
                 VALUES (?1, ?2, 0, 0)",
                params!["gateway", &mac[..]],
            )
            .unwrap();
        let id: i64 = writer
            .connection()
            .query_row(
                "SELECT id FROM devices WHERE gateway_id='gateway' AND mac=?1",
                params![&mac[..]],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            lookup_client(&reader, "gateway", &mac),
            Some(id.to_string()),
            "a long-lived reader must refresh its snapshot between lookups"
        );
        let checkpoint = SqliteStorage::checkpoint_wal_if_larger_than(&path, 1)
            .unwrap()
            .expect("inserts must leave WAL frames");
        assert_eq!(
            checkpoint.busy, 0,
            "idle attribution reader must not pin the WAL snapshot: {checkpoint:?}"
        );
    }

    #[test]
    fn staging_coalesces_duplicate_traffic_and_preserves_quality_priority() {
        let handoff = QualityAttributionHandoff::new();
        // Repeated deltas for the same flow coalesce into a single staging entry.
        for _ in 0..(crate::sample_ingest::ATTRIBUTION_TRAFFIC_CAPACITY + 50) {
            assert!(handoff.enqueue_traffic_raw(
                "gw".into(),
                vec![1, 2, 3],
                Some("aa:bb:cc:dd:ee:01".into()),
                Some("protocol:https".into()),
            ));
        }
        // Upgrading protocol -> concrete application merges in-place.
        assert!(handoff.enqueue_traffic_raw(
            "gw".into(),
            vec![1, 2, 3],
            Some("aa:bb:cc:dd:ee:01".into()),
            Some("github".into()),
        ));
        // Duplicate quality notifications deduplicate into one entry.
        assert!(handoff.enqueue_quality("gw", "stream-1", "flow-1"));
        assert!(handoff.enqueue_quality("gw", "stream-1", "flow-1"));
        assert_eq!(
            handoff.dropped.load(std::sync::atomic::Ordering::Relaxed),
            0
        );

        handoff.close();
        let batch = handoff.drain_batch(16).expect("non-empty batch");
        assert_eq!(batch.len(), 2);
        assert!(matches!(
            &batch[0],
            Update::Quality { gateway, stream, flow }
                if gateway == "gw" && stream == "stream-1" && flow == "flow-1"
        ));
        assert!(matches!(
            &batch[1],
            Update::Traffic { gateway, key, client, application }
                if gateway == "gw"
                    && key == &[1, 2, 3]
                    && client.as_deref() == Some("aa:bb:cc:dd:ee:01")
                    && application.as_deref() == Some("github")
        ));
        assert!(handoff.drain_batch(16).is_none());
    }

    #[test]
    fn handoff_drop_window_recovers_after_ten_minutes() {
        let handoff = QualityAttributionHandoff::new();
        assert!(!handoff.has_recent_drop(1_000_000));
        handoff.record_drop_at(1_000_000);
        assert_eq!(
            handoff.dropped.load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        assert!(handoff.has_recent_drop(1_000_000));
        assert!(
            handoff
                .has_recent_drop(1_000_000 + crate::sample_ingest::ATTRIBUTION_DROP_WINDOW_MS - 1)
        );
        assert!(
            !handoff.has_recent_drop(1_000_000 + crate::sample_ingest::ATTRIBUTION_DROP_WINDOW_MS)
        );
        // Cumulative drop count remains intact for diagnostics.
        assert_eq!(
            handoff.dropped.load(std::sync::atomic::Ordering::Relaxed),
            1
        );
    }

    #[test]
    fn mac_cache_hits_avoid_repeated_sqlite_lookups() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory
            .path()
            .canonicalize()
            .unwrap()
            .join("attribution-mac-cache.db");
        let writer = SqliteStorage::open_control_plane(&path).unwrap();
        let mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
        writer
            .connection()
            .execute_batch(
                "INSERT INTO sites(id, name, created_at) VALUES ('site', 'test', 0);
                 INSERT INTO gateways(
                     id, site_id, name, agent_token_hash, agent_version, status, last_seen, created_at
                 ) VALUES ('gateway', 'site', 'router', zeroblob(32), 'test', 'online', 0, 0);",
            )
            .unwrap();
        writer
            .connection()
            .execute(
                "INSERT INTO devices(gateway_id, mac, first_seen, last_seen)
                 VALUES ('gateway', ?1, 0, 0)",
                params![&mac[..]],
            )
            .unwrap();
        let query_source = Storage::sqlite(SqliteStorage::open_control_plane(&path).unwrap());
        let reader = query_source.query_reader().unwrap().unwrap();

        let mut cache = MacCache::default();
        let mut queried = false;
        let first = cache.resolve(&reader, "gateway", mac, 10_000, &mut queried);
        assert!(first.is_some());
        assert!(queried);

        let mut queried_again = false;
        let second = cache.resolve(&reader, "gateway", mac, 10_001, &mut queried_again);
        assert_eq!(second, first);
        assert!(!queried_again, "cache hit must avoid querying SQLite");
    }

    #[test]
    fn handoff_concurrent_enqueue_and_drain_does_not_drop_below_capacity() {
        let handoff = std::sync::Arc::new(QualityAttributionHandoff::new());
        let consumer_handoff = handoff.clone();
        let consumer = std::thread::spawn(move || {
            let mut drained = 0usize;
            while let Some(batch) = consumer_handoff.drain_batch(BATCH_SIZE) {
                drained += batch.len();
            }
            drained
        });

        // Enqueue far below the 8192/2048 staging caps while the consumer
        // actively drains; mutex contention must not cause false drops.
        for round in 0..200u32 {
            for i in 0..16u32 {
                let key = (round * 16 + i).to_be_bytes().to_vec();
                assert!(handoff.enqueue_traffic_raw(
                    "gw".to_owned(),
                    key,
                    Some("02:00:00:00:00:01".to_owned()),
                    Some("youtube".to_owned()),
                ));
            }
            assert!(handoff.enqueue_quality("gw", "stream-1", &format!("flow-{round}")));
        }
        handoff.close();
        let drained = consumer.join().unwrap();
        assert!(drained > 0);
        assert_eq!(
            handoff.dropped.load(std::sync::atomic::Ordering::Relaxed),
            0,
            "lock contention below staging capacity must not drop attribution updates"
        );
    }
}
