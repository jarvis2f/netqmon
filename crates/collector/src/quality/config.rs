use super::*;
use crate::AgentIdentity;
use axum::{body::Bytes, extract::State, http::HeaderMap};
use netqmon_protocol::{quality as protocol, v1::*};
use rusqlite::{Connection, OptionalExtension, params};
use uuid::Uuid;

pub(super) fn init(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "
    CREATE TABLE IF NOT EXISTS quality_agent_health(
       gateway TEXT PRIMARY KEY, stream TEXT NOT NULL, seen INTEGER NOT NULL, health BLOB NOT NULL);
    CREATE TABLE IF NOT EXISTS quality_config_desired(
       gateway TEXT PRIMARY KEY, settings BLOB NOT NULL);
    CREATE TABLE IF NOT EXISTS quality_grant_generation(
       gateway TEXT PRIMARY KEY, generation INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS quality_config_ack(
       gateway TEXT PRIMARY KEY, stream TEXT NOT NULL, ack BLOB NOT NULL, seen INTEGER NOT NULL);
    ",
    )
}

pub(super) fn snapshot(db: &Connection, gateway: &str) -> rusqlite::Result<QualityConfigSnapshot> {
    let bytes = db
        .query_row(
            "SELECT settings FROM quality_config_desired WHERE gateway=?1",
            [gateway],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .optional()?;
    let desired = if let Some(bytes) = bytes {
        QualitySettings::decode(&*bytes).map_err(|_| rusqlite::Error::InvalidQuery)?
    } else {
        let desired = protocol::defaults();
        db.execute(
            "INSERT INTO quality_config_desired VALUES(?1,?2)",
            params![gateway, desired.encode_to_vec()],
        )?;
        desired
    };
    Ok(QualityConfigSnapshot {
        hash: protocol::settings_hash(&desired),
        desired: Some(desired),
    })
}

pub(super) fn ack(
    db: &Connection,
    gateway: &str,
) -> rusqlite::Result<Option<(QualityConfigAck, u64)>> {
    db.query_row(
        "SELECT ack,seen FROM quality_config_ack WHERE gateway=?1",
        [gateway],
        |r| {
            let bytes: Vec<u8> = r.get(0)?;
            Ok((
                QualityConfigAck::decode(&*bytes).map_err(|_| rusqlite::Error::InvalidQuery)?,
                r.get(1)?,
            ))
        },
    )
    .optional()
}

pub(super) fn effective_config(
    db: &Connection,
    gateway: &str,
) -> rusqlite::Result<QualitySettings> {
    current_settings(db, gateway).map(|(_, effective)| effective)
}

pub(super) fn current_settings(
    db: &Connection,
    gateway: &str,
) -> rusqlite::Result<(QualitySettings, QualitySettings)> {
    let current = snapshot(db, gateway)?;
    let effective = ack(db, gateway)?
        .filter(|(a, seen)| {
            a.hash == current.hash
                && matches!(a.status.as_str(), "applied" | "partial" | "local_disabled")
                && unix_time_ms().saturating_sub(*seen) < 120000
        })
        .and_then(|(a, _)| a.effective)
        .unwrap_or_default();
    Ok((current.desired.unwrap_or_default(), effective))
}

pub(super) const GRANT_OBSERVATION_SKEW_MS: u64 = 60_000;

pub(super) struct Grant {
    pub gateway: String,
    pub stream: String,
    pub credential: [u8; 32],
    pub valid_from: u64,
    pub until: u64,
    pub license_generation: u64,
    pub token: QualityFeatureGrant,
}

fn grant(
    db: &Connection,
    state: &CollectorState,
    req: &QualityConfigSyncRequest,
    snapshot: &QualityConfigSnapshot,
) -> Option<QualityFeatureGrant> {
    let (_, generation, end) = state.license.quality_access()?;
    let desired = snapshot.desired.as_ref()?;
    let credential = state.gateway_auth.read().ok()?.as_ref()?.agent_token_hash;
    let issued = unix_time_ms();
    let ttl_ms = u64::try_from(end)
        .ok()?
        .saturating_mul(1000)
        .saturating_sub(issued)
        .min(300000);
    let supports = |name: &str| req.capabilities.iter().any(|c| c == name);
    let remote_disabled = req
        .ack
        .as_ref()
        .is_some_and(|ack| ack.status == "local_disabled");
    let requested = |field: &str, intent: &str, remote: bool| {
        if req.locked_fields.iter().any(|f| f == field) {
            supports(intent)
        } else {
            !remote_disabled && remote
        }
    };
    let enabled = if remote_disabled {
        true
    } else {
        requested("enabled", "local_enabled", desired.enabled)
    };
    if ttl_ms == 0 || !enabled {
        return None;
    }
    let deep = requested("deep_enabled", "local_deep", desired.deep_enabled) && supports("deep");
    let features = [
        ("deep", deep),
        (
            "retransmission",
            deep && supports("retransmission")
                && requested(
                    "retransmission_enabled",
                    "local_retransmission",
                    desired.retransmission_enabled,
                ),
        ),
        (
            "congestion",
            requested(
                "congestion_enabled",
                "local_congestion",
                desired.congestion_enabled,
            ),
        ),
    ];
    let allowed_features: Vec<_> = features
        .into_iter()
        .filter(|(_, yes)| *yes)
        .map(|(name, _)| name.to_owned())
        .collect();
    if allowed_features.is_empty() {
        return None;
    }
    let mut token = QualityFeatureGrant {
        grant_id: Uuid::new_v4().to_string(),
        generation,
        ttl_ms,
        allowed_features,
    };
    let mut ledger = state.quality.grants.lock().ok()?;
    ledger.retain(|g| {
        g.until.saturating_add(GRANT_OBSERVATION_SKEW_MS) > issued
            && g.license_generation == generation
            && g.credential == credential
    });
    if let Some(existing) = ledger
        .iter()
        .rev()
        .find(|g| g.gateway == req.gateway_id && g.stream == req.stream_id)
        .filter(|g| {
            g.token.allowed_features == token.allowed_features
                && g.until > issued + 60000
                && g.until <= issued + ttl_ms
        })
    {
        return Some(QualityFeatureGrant {
            ttl_ms: existing.until - issued,
            ..existing.token.clone()
        });
    }
    let valid_from = ledger
        .iter()
        .rev()
        .find(|g| {
            g.gateway == req.gateway_id
                && g.stream == req.stream_id
                && g.until > issued
                && token
                    .allowed_features
                    .iter()
                    .all(|f| g.token.allowed_features.iter().any(|prev| prev == f))
        })
        .map_or(issued.saturating_sub(GRANT_OBSERVATION_SKEW_MS), |prev| {
            prev.valid_from.max(issued.saturating_sub(300_000))
        });
    token.generation = db
        .query_row(
            "INSERT INTO quality_grant_generation(gateway,generation) VALUES(?1,?2)
         ON CONFLICT(gateway) DO UPDATE SET generation=max(generation+1,excluded.generation)
         RETURNING generation",
            params![req.gateway_id, generation],
            |row| row.get(0),
        )
        .map_err(|error| tracing::warn!(%error, "quality grant generation unavailable"))
        .ok()?;
    while ledger.len() >= 128 {
        ledger.pop_front();
    }
    ledger.push_back(Grant {
        gateway: req.gateway_id.clone(),
        stream: req.stream_id.clone(),
        credential,
        valid_from,
        until: issued + ttl_ms,
        license_generation: generation,
        token: token.clone(),
    });
    Some(token)
}

pub(crate) async fn sync(
    State(state): State<CollectorState>,
    identity: AgentIdentity,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !accepts(&headers) {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    if body.len() > protocol::CONFIG_LIMIT {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let Ok(req) = QualityConfigSyncRequest::decode(body) else {
        return invalid();
    };
    if req.gateway_id != identity.gateway_id {
        return StatusCode::FORBIDDEN.into_response();
    }
    if req.quality_protocol_version != protocol::VERSION {
        return StatusCode::UNPROCESSABLE_ENTITY.into_response();
    }
    if !protocol::valid_stream(&req.stream_id)
        || req.capabilities.len() > 64
        || req.locked_fields.len() > 64
    {
        return invalid();
    }
    let Ok(permit) = state.quality.control.clone().try_acquire_owned() else {
        return unavailable();
    };
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let Ok(slot) = state.quality.store.lock() else {
            return unavailable();
        };
        let Some(store) = slot.as_ref() else {
            return unavailable();
        };
        if !store.control_write_available().unwrap_or(false) {
            return pressure();
        }
        let db = store.connection();
        let Ok(snapshot) = snapshot(db, &req.gateway_id) else {
            return unavailable();
        };
        let ack = req.ack.clone().unwrap_or_default();
        if ack.reasons.len() > 32
            || ack.reasons.iter().any(|s| s.len() > 128)
            || ack
                .effective
                .as_ref()
                .is_some_and(|s| protocol::validate_settings(s).is_err())
            || !matches!(
                ack.status.as_str(),
                "" | "pending"
                    | "applied"
                    | "partial"
                    | "rejected"
                    | "unsupported"
                    | "offline"
                    | "local_disabled"
            )
        {
            return invalid();
        }
        if db
            .execute(
                "INSERT OR REPLACE INTO quality_config_ack VALUES(?1,?2,?3,?4)",
                params![
                    req.gateway_id,
                    req.stream_id,
                    ack.encode_to_vec(),
                    unix_time_ms()
                ],
            )
            .is_err()
        {
            return unavailable();
        }
        let grant = grant(db, &state, &req, &snapshot);
        if let Some(handoff) = state.quality.attribution.get() {
            let ttl = grant
                .as_ref()
                .filter(|g| g.allowed_features.iter().any(|f| f == "deep"))
                .filter(|_| ack.effective.as_ref().is_some_and(|s| s.deep_enabled))
                .map_or(0, |g| g.ttl_ms.min(120_000));
            handoff
                .enabled_until
                .store(unix_time_ms() + ttl, std::sync::atomic::Ordering::Relaxed);
        }
        wire(&QualityConfigSyncResponse {
            gateway_id: req.gateway_id,
            stream_id: req.stream_id,
            quality_protocol_version: protocol::VERSION,
            snapshot: Some(snapshot),
            grant,
        })
    })
    .await
    .unwrap_or_else(|_| unavailable())
}
