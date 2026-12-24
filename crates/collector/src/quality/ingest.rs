use super::*;
use crate::AgentIdentity;
use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, HeaderValue, header},
};
use netqmon_protocol::{
    ContentEncoding, DecodeError, quality as protocol,
    v1::{quality_observation::Detail, *},
};
use netqmon_storage::quality::IngestError;
use sha2::{Digest, Sha256};

fn valid_metrics(m: &QualityMetrics) -> bool {
    if m.successes
        .checked_add(m.timeouts)
        .is_none_or(|n| n > m.attempts)
        || m.observed > m.eligible
        || m.latency_count > m.attempts
        || m.jitter_count > m.latency_count
        || m.latency_max_us > 86400000000
        || m.latency_min_us > m.latency_max_us
        || m.attempts > 1_000_000_000
        || m.jitter_sum_us > m.jitter_count.saturating_mul(86400000000)
    {
        return false;
    }
    if m.latency_count == 0 {
        return m.latency_sum_us == 0
            && m.latency_max_us == 0
            && (m.histogram.is_empty()
                || (m.histogram_schema == 1
                    && m.histogram.len() == 20
                    && m.histogram.iter().all(|n| *n == 0)));
    }
    if m.histogram_schema != 1
        || m.histogram.len() != 20
        || m.histogram.iter().try_fold(0_u64, |a, b| a.checked_add(*b)) != Some(m.latency_count)
    {
        return false;
    }
    let sum = u128::from(m.latency_sum_us);
    let count = u128::from(m.latency_count);
    let bucket = |value| protocol::LATENCY_BOUNDS_US.partition_point(|&bound| bound < value);
    sum >= count * u128::from(m.latency_min_us)
        && sum <= count * u128::from(m.latency_max_us)
        && m.histogram.iter().position(|&n| n != 0) == Some(bucket(m.latency_min_us))
        && m.histogram.iter().rposition(|&n| n != 0) == Some(bucket(m.latency_max_us))
}

fn valid(o: &QualityObservation, now: u64) -> bool {
    if o.observed_at_ms < now.saturating_sub(86400000)
        || o.observed_at_ms > now + 300000
        || !matches!(o.family.as_str(), "" | "ipv4" | "ipv6")
        || (!o.path.is_empty() && !protocol::valid_id(&o.path))
        || o.quality_flow_id.len() > 128
        || o.client_id.len() > 128
        || o.grant_id.len() > 64
        || o.metrics.as_ref().is_some_and(|m| !valid_metrics(m))
    {
        return false;
    }
    match &o.detail {
        Some(Detail::Active(a)) => {
            o.metrics.is_some()
                && protocol::valid_id(&a.target_id)
                && matches!(a.method.as_str(), "icmp" | "tcp" | "https" | "dns")
                && matches!(
                    a.outcome.as_str(),
                    "success"
                        | "timeout"
                        | "refused"
                        | "unreachable"
                        | "invalid_response"
                        | "local_error"
                        | "skipped_budget"
                        | "socket_error"
                        | "cancelled"
                )
                && a.status_code.is_none_or(|code| match a.method.as_str() {
                    "dns" => code <= 4095,
                    "https" => (100..=599).contains(&code),
                    _ => false,
                })
                && (a.address.is_empty() || a.address.parse::<std::net::IpAddr>().is_ok())
                && [a.dns_us, a.connect_us, a.tls_us, a.ttfb_us, a.total_us]
                    .into_iter()
                    .flatten()
                    .all(|n| n <= 60000000)
        }
        Some(Detail::Tcp(t)) => t.retransmitted <= t.segments && t.direction.len() <= 32,
        Some(Detail::Dns(d)) => d.rcode <= 4095 && d.scope.len() <= 32,
        Some(Detail::Interface(i)) => i.ifindex > 0 && i.kind.len() <= 64,
        Some(Detail::Coverage(c)) => {
            let drops = c
                .drop_counts()
                .iter()
                .map(|&(_, n)| u128::from(n))
                .sum::<u128>();
            c.reasons.len() <= 32
                && c.reasons.iter().all(|s| protocol::valid_id(s))
                && (drops == 0
                    || o.metrics
                        .as_ref()
                        .is_some_and(|m| drops == u128::from(m.dropped)))
        }
        Some(Detail::Attribution(a)) => {
            !o.quality_flow_id.is_empty() && a.first_seen_ns > 0 && a.flow_key.len() == 32
        }
        None => false,
    }
}

fn authorized(state: &CollectorState, batch: &QualityBatch, now: u64) -> Vec<bool> {
    let license = state.license.quality_access();
    let credential = state
        .gateway_auth
        .read()
        .ok()
        .and_then(|g| g.as_ref().map(|g| g.agent_token_hash));
    let grants = state.quality.grants.lock().ok();
    batch
        .observations
        .iter()
        .map(|o| {
            let (deep, retransmission) = match &o.detail {
                Some(Detail::Tcp(t)) => (
                    t.deep
                        || t.zero_windows != 0
                        || t.ecn_ce != 0
                        || t.ece != 0
                        || t.cwr != 0
                        || t.client_latency_count != 0,
                    t.retransmitted != 0 || t.segments != 0,
                ),
                Some(Detail::Attribution(_)) => (true, false),
                Some(Detail::Dns(_)) => (!o.grant_id.is_empty(), false),
                _ => (false, false),
            };
            if !deep && !retransmission && o.grant_id.is_empty() {
                return true;
            }
            let Some((_, generation, _)) = license else {
                return false;
            };
            grants.as_ref().is_some_and(|ledger| {
                ledger.iter().any(|g| {
                    let has = |name: &str| g.token.allowed_features.iter().any(|s| s == name);
                    let valid_until = g.until.saturating_add(config::GRANT_OBSERVATION_SKEW_MS);
                    g.gateway == batch.gateway_id
                        && g.stream == batch.stream_id
                        && Some(g.credential) == credential
                        && g.license_generation == generation
                        && g.token.grant_id == o.grant_id
                        && now < valid_until
                        && o.observed_at_ms >= g.valid_from
                        && o.observed_at_ms < valid_until
                        && (!deep || has("deep"))
                        && (!retransmission || has("retransmission"))
                })
            })
        })
        .collect()
}

pub(crate) async fn ingest(
    State(state): State<CollectorState>,
    identity: AgentIdentity,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !accepts(&headers) {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    let Ok(encoding) = ContentEncoding::from_http_value(
        headers
            .get(header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok()),
    ) else {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    };
    if !state.quality.admit() {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let Ok(permit) = state.quality.ingest.clone().try_acquire_owned() else {
        return unavailable();
    };
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let mut batch = match protocol::decode_batch(&body, encoding) {
            Ok(b) => b,
            Err(DecodeError::TooLarge) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
            Err(_) => return invalid(),
        };
        if batch.gateway_id != identity.gateway_id {
            return StatusCode::FORBIDDEN.into_response();
        }
        if batch.quality_protocol_version != protocol::VERSION {
            return StatusCode::UNPROCESSABLE_ENTITY.into_response();
        }
        let now = unix_time_ms();
        if !protocol::valid_stream(&batch.stream_id)
            || batch.sequence == 0
            || batch.sequence > i64::MAX as u64
            || batch.boot_id.is_empty()
            || batch.boot_id.len() > 128
            || batch.sent_at_unix_ms > now + 300000
            || batch.sent_at_unix_ms < now.saturating_sub(86400000)
            || batch.observations.len() > 512
            || batch.observations.iter().any(|o| !valid(o, now))
            || batch.health.as_ref().is_some_and(|h| {
                h.sampling_level.is_some_and(|level| level > 6)
                    || h.reasons.len() > 32
                    || h.reasons.iter().any(|s| s.len() > 128)
            })
        {
            return invalid();
        }
        let digest = Sha256::digest(batch.encode_to_vec());
        let Ok(mut guard) = state.quality.store.lock() else {
            return unavailable();
        };
        let Some(store) = guard.as_mut() else {
            return unavailable();
        };
        // Keep the original digest for retries, but never project queued probes
        // for targets removed since collection. The writer lock also covers PUT
        // and sync, so this target set stays current through commit.
        let settings = config::current_settings(store.connection(), &batch.gateway_id);
        if settings.is_err()
            && batch
                .observations
                .iter()
                .any(|o| matches!(o.detail, Some(Detail::Active(_))))
        {
            return unavailable();
        }
        let (desired, config) = settings.unwrap_or_default();
        batch.observations.retain(|observation| {
            let Some(Detail::Active(probe)) = &observation.detail else {
                return true;
            };
            desired
                .targets
                .iter()
                .chain(&config.targets)
                .any(|target| target.id == probe.target_id)
        });
        let allowed = authorized(&state, &batch, unix_time_ms());
        let evaluate = state.license.quality_access().is_some()
            && config.enabled
            && config.active_enabled
            && config.congestion_enabled
            && config.targets.iter().any(|t| t.enabled && t.confirmed);
        let mut applied = false;
        match store.ingest_with(&batch, &digest, &allowed, now, |db| {
            applied = true;
            if let Some(health) = &batch.health {
                db.execute(
                    "INSERT INTO quality_agent_health(gateway,stream,seen,health)
                     VALUES(?1,?2,?3,?4) ON CONFLICT(gateway) DO UPDATE SET
                     stream=excluded.stream,seen=excluded.seen,health=excluded.health
                     WHERE quality_agent_health.stream=excluded.stream OR NOT EXISTS (
                       SELECT 1 FROM quality_config_ack WHERE gateway=?1 AND stream<>?2
                       AND seen>=?5)",
                    rusqlite::params![
                        batch.gateway_id,
                        batch.stream_id,
                        now,
                        health.encode_to_vec(),
                        now.saturating_sub(120_000)
                    ],
                )?;
            }
            if evaluate {
                congestion::record(db, &batch, &allowed)?;
            }
            Ok(())
        }) {
            Ok(ack) => {
                drop(guard);
                if applied {
                    attribution::on_quality_batch(&state, &batch, &allowed);
                }
                let mut response = wire(&ack);
                response
                    .headers_mut()
                    .insert("x-netqmon-quality-ack", HeaderValue::from_static("1"));
                response
            }
            Err(IngestError::Conflict) => {
                failure(StatusCode::CONFLICT, "quality_sequence_conflict")
            }
            Err(IngestError::Pressure) => pressure(),
            Err(IngestError::Database(e)) => {
                tracing::warn!(%e,"quality transaction failed");
                unavailable()
            }
        }
    })
    .await
    .unwrap_or_else(|_| unavailable())
}
