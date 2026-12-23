use super::{CollectorState, QualityStore, effective_config, unix_time_ms};
use crate::{
    license::LicenseCoordinator,
    sample_ingest::{QualityAttributionHandoff, QualityAttributionUpdate as Update},
};
use netqmon_protocol::v1::QualityBatch;
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::{HashMap, VecDeque};

const TTL: u64 = 6 * 60 * 60 * 1000;
const UNKNOWN: &str = "unattributed";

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

fn lookup_client(storage: &netqmon_storage::Storage, gateway: &str, mac: &[u8]) -> Option<String> {
    let Some(db) = storage.sqlite_connection() else {
        return Some(netqmon_storage::clickhouse::behavior_device_id(mac).to_string());
    };
    let id = (|| {
        let mut stmt = db
            .prepare_cached("SELECT id FROM devices WHERE gateway_id=? AND mac=?")
            .ok()?;
        stmt.query_row(params![gateway, mac], |row| row.get::<_, i64>(0))
            .ok()
            .map(|id| id.to_string())
    })();
    // `query_reader()` opens `BEGIN DEFERRED` for snapshot consistency. End
    // that read transaction after each lookup so this long-lived worker does
    // not pin a SQLite WAL snapshot and block WAL truncation.
    if let Err(error) = db.execute_batch("COMMIT; BEGIN DEFERRED") {
        tracing::warn!(%error, "quality attribution reader snapshot reset failed");
    }
    id
}

pub(super) fn spawn(state: CollectorState) {
    let (sender, mut receiver) = tokio::sync::mpsc::channel(2048);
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
            while let Some(mut update) = receiver.blocking_recv() {
                if let Update::Traffic {
                    gateway, client, ..
                } = &mut update
                {
                    *client = client.as_deref().and_then(|mac| {
                        let mac = hex::decode(mac.replace(':', "")).ok()?;
                        let storage = reader.as_ref()?;
                        lookup_client(storage, gateway, &mac)
                    });
                }
                let Some(service) = quality.upgrade() else {
                    break;
                };
                let Ok(mut slot) = service.store.lock() else {
                    break;
                };
                let Some(store) = slot.as_mut() else { continue };
                if let Err(error) = cache.apply(store, &license, update) {
                    tracing::warn!(%error, "quality attribution correction failed");
                }
            }
        });
    if let Err(error) = worker {
        tracing::warn!(%error, "quality attribution worker unavailable");
        return;
    }
    let handoff = std::sync::Arc::new(QualityAttributionHandoff {
        sender,
        dropped: std::sync::atomic::AtomicU64::new(0),
        enabled_until: std::sync::atomic::AtomicU64::new(0),
    });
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
        let Ok(slot) = handoff.sender.try_reserve() else {
            handoff.record_drop();
            break;
        };
        slot.send(Update::Quality {
            gateway: batch.gateway_id.clone(),
            stream: batch.stream_id.clone(),
            flow: flow.clone(),
        });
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

fn merge(current: &mut Option<String>, incoming: Option<String>) -> bool {
    let Some(value) = incoming else { return false };
    if let Some(old) = current {
        if *old == value || old == UNKNOWN {
            return false;
        }
        match (old.starts_with("protocol:"), value.starts_with("protocol:")) {
            (false, true) => return false,
            (true, false) => *old = value,
            _ => *old = UNKNOWN.into(),
        }
    } else {
        *current = Some(value);
    }
    true
}

impl Cache {
    fn apply(
        &mut self,
        store: &mut QualityStore,
        license: &LicenseCoordinator,
        update: Update,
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
        let config = effective_config(db, gateway)?;
        if !config.enabled || !config.deep_enabled {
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
                let changed_client = merge(&mut evidence.client, client);
                let changed_app = merge(&mut evidence.application, application);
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
}
