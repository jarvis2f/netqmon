//! ClickHouse adapter for accepted V2 facts and cumulative session snapshots.

use std::collections::HashMap;
use std::io;

use netqmon_protocol::v1::{Direction, FlowScope};
use serde_json::{Value, json};

pub use crate::fact::{
    ApplicationId, BootId, CategoryId, DeviceId, DomainId, FlowSessionFact, FlowSessionKey,
    GatewayId, IpVersion, OrganizationId, PolicyFlowId, PolicyFlowRef, ProtocolId, RemoteIpId,
    TrafficFact,
};
use crate::query::{MAX_PAGE_END, MAX_PAGE_ROWS};
pub use crate::query::{QueryPlan, Tier};
use crate::store::has_traffic;
pub use crate::store::{FactDimension, FactKey, FactRow, StoreError, TimeWindow, TrafficStore};

/// Apply these statements in order to provision the adapter's tables in a ClickHouse database.
pub const SCHEMA: [&str; 2] = [
    "CREATE TABLE IF NOT EXISTS netqmon_v2_traffic_facts (
        bucket_start_ms Int64, bucket_ms Int32, gateway_id UInt64,
        scope UInt8, direction UInt8, protocol UInt8, ip_version UInt8,
        device_id UInt64, application_id UInt64, category_id UInt64,
        organization_id UInt64, protocol_id UInt64, domain_id UInt64, remote_ip_id UInt64,
        upload_bytes UInt64, download_bytes UInt64, packets UInt64, flow_count UInt64
    ) ENGINE = MergeTree ORDER BY (bucket_start_ms, gateway_id)
    SETTINGS fsync_after_insert = 1, fsync_part_directory = 1",
    "CREATE TABLE IF NOT EXISTS netqmon_v2_flow_sessions (
        session_key String, started_at_ms UInt64, gateway_id UInt64,
        ip_version UInt8, protocol UInt8, client_ip String, client_port UInt16,
        remote_ip String, remote_port UInt16, direction UInt8,
        policy_boot_id Nullable(UInt64), policy_flow_id Nullable(UInt64), scope UInt8,
        last_seen_at_ms UInt64, ended_at_ms Nullable(UInt64), lifecycle UInt8,
        device_id UInt64, application_id UInt64, category_id UInt64,
        organization_id UInt64, protocol_id UInt64, domain_id UInt64,
        upload_bytes UInt64, download_bytes UInt64, packets UInt64, revision UInt64
    ) ENGINE = ReplacingMergeTree(revision) ORDER BY session_key
    SETTINGS fsync_after_insert = 1, fsync_part_directory = 1",
];

const INSERT_FACTS: &str = "INSERT INTO netqmon_v2_traffic_facts
    SETTINGS async_insert = 0, insert_deduplicate = 0 FORMAT JSONEachRow";
const INSERT_SESSIONS: &str = "INSERT INTO netqmon_v2_flow_sessions
    SETTINGS async_insert = 0 FORMAT JSONEachRow";
const READ_REVISIONS: &str = "SELECT session_key, max(revision) AS latest_revision
    FROM netqmon_v2_flow_sessions
    WHERE session_key IN (SELECT arrayJoin({keys:Array(String)}))
    GROUP BY session_key FORMAT JSONEachRow";
const COUNT_SESSIONS: &str = "SELECT count() AS session_count FROM (
    SELECT argMax(tuple(last_seen_at_ms, upload_bytes, download_bytes, packets), revision) AS snapshot
    FROM netqmon_v2_flow_sessions
    WHERE started_at_ms < {to_ms:UInt64}
    GROUP BY session_key
    HAVING snapshot.1 >= {from_ms:UInt64}
       AND (snapshot.2 > 0 OR snapshot.3 > 0 OR snapshot.4 > 0)
) FORMAT JSONEachRow";
const CHECK_TIER: &str = "SELECT count() AS incompatible FROM netqmon_v2_traffic_facts
    WHERE bucket_start_ms < {to_ms:Int64}
      AND bucket_start_ms >= {earliest_start_ms:Int64}
      AND toInt128(bucket_start_ms) + bucket_ms > {from_ms:Int64}
      AND (
        bucket_ms NOT IN ({minute_ms:Int32}, {hour_ms:Int32}, {day_ms:Int32})
        OR bucket_ms > {max_width_ms:Int32}
        OR (bucket_ms != {minute_ms:Int32} AND (
             bucket_start_ms < {from_ms:Int64} OR toInt128(bucket_start_ms) + bucket_ms > {to_ms:Int64}
        ))
      ) FORMAT JSONEachRow";

pub type ExecutionError = Box<dyn std::error::Error + Send + Sync>;

/// ClickHouse transport for a single database. SELECT results are decoded JSONEachRow objects.
pub trait ClickHouseExecutor {
    /// Bind each named value with ClickHouse query parameters using the SQL-declared type.
    /// Arrays use ClickHouse's typed parameter encoding, including single-quoted String elements.
    fn query(&self, sql: &str, parameters: &[(&str, Value)]) -> Result<Vec<Value>, ExecutionError>;

    /// Send rows as JSONEachRow input and wait for the synchronous INSERT to complete.
    fn insert(&self, sql: &str, rows: &[Value]) -> Result<(), ExecutionError>;
}

/// An adapter over the two tables provisioned by [`SCHEMA`].
///
/// Use a single writer for these tables, including across executor instances. The
/// session revision check and insert are separate statements. Run tier-checked
/// pages through the same store as writes so its two reads see stable input.
/// The upstream ingest path owns the dictionary and batch deduplication.
pub struct ClickHouseStore<E> {
    executor: E,
}

impl<E: ClickHouseExecutor> ClickHouseStore<E> {
    #[must_use]
    pub fn new(executor: E) -> Self {
        Self { executor }
    }

    /// Execute a bounded page over the caller's disjoint bucket contributions.
    /// Tier and alignment checks apply to the buckets present in the window.
    /// Bucket promotion and retention remain the caller's responsibility.
    pub fn query_plan(&self, plan: QueryPlan) -> Result<Vec<FactRow>, StoreError> {
        if plan.limit > MAX_PAGE_ROWS || plan.offset.saturating_add(plan.limit) > MAX_PAGE_END {
            return Err(invalid(
                io::ErrorKind::InvalidInput,
                "page exceeds query bounds",
            ));
        }
        if plan.limit == 0 || plan.window.from_ms >= plan.window.to_ms {
            return Ok(Vec::new());
        }

        let [from, to] = bounds(plan.window);
        // Any earlier bucket ends at or before the window's lower bound.
        let earliest = plan.window.from_ms.saturating_sub(i64::from(i32::MAX) - 1);
        let rows = self.query(
            CHECK_TIER,
            &[
                from,
                to,
                (
                    "max_width_ms",
                    json!(plan.tier.unwrap_or(Tier::Day).bucket_ms()),
                ),
                ("minute_ms", json!(Tier::Minute.bucket_ms())),
                ("hour_ms", json!(Tier::Hour.bucket_ms())),
                ("day_ms", json!(Tier::Day.bucket_ms())),
                ("earliest_start_ms", json!(earliest)),
            ],
        )?;
        if scalar(&rows, "incompatible")? > 0 {
            return Err(invalid(
                io::ErrorKind::InvalidInput,
                "window contains partial buckets or exceeds the allowed tier",
            ));
        }
        self.read_facts(plan.window, plan.dimension, Some((plan.limit, plan.offset)))
    }

    fn read_facts(
        &self,
        window: TimeWindow,
        dimension: FactDimension,
        page: Option<(u32, u32)>,
    ) -> Result<Vec<FactRow>, StoreError> {
        if window.from_ms >= window.to_ms {
            return Ok(Vec::new());
        }
        let (key, sub) = dimension_columns(dimension);
        // Send wide sums as strings so conversion can detect u64 overflow without JSON rounding.
        let mut sql = format!(
            "SELECT key_id, sub_id, toString(up) AS upload_bytes, toString(down) AS download_bytes,
                    toString(packet_count) AS packets, toString(delta_count) AS flow_count
             FROM (
                SELECT {key} AS key_id, {sub} AS sub_id,
                sum(toUInt128(upload_bytes)) AS up, sum(toUInt128(download_bytes)) AS down,
                sum(toUInt128(packets)) AS packet_count, sum(toUInt128(flow_count)) AS delta_count
                FROM netqmon_v2_traffic_facts
                WHERE bucket_start_ms >= {{from_ms:Int64}} AND bucket_start_ms < {{to_ms:Int64}}
                GROUP BY key_id, sub_id HAVING count() > 0
             ) ORDER BY up + down DESC, key_id, sub_id"
        );
        let mut parameters = Vec::from(bounds(window));
        if let Some((limit, offset)) = page {
            sql.push_str(" LIMIT {page_limit:UInt32} OFFSET {page_offset:UInt32}");
            parameters.extend([("page_limit", json!(limit)), ("page_offset", json!(offset))]);
        }
        sql.push_str(" FORMAT JSONEachRow");
        self.query(&sql, &parameters)?
            .iter()
            .map(|row| decode_fact(dimension, row))
            .collect()
    }

    fn query(&self, sql: &str, parameters: &[(&str, Value)]) -> Result<Vec<Value>, StoreError> {
        self.executor
            .query(sql, parameters)
            .map_err(StoreError::Backend)
    }

    fn insert(&self, sql: &str, rows: &[Value]) -> Result<(), StoreError> {
        if rows.is_empty() {
            return Ok(());
        }
        self.executor.insert(sql, rows).map_err(StoreError::Backend)
    }
}

impl<E: ClickHouseExecutor> TrafficStore for ClickHouseStore<E> {
    fn append_facts(&mut self, facts: &[TrafficFact]) -> Result<(), StoreError> {
        for fact in facts {
            let width = i64::from(fact.bucket_ms);
            if width <= 0
                || fact.bucket_start_ms % width != 0
                || fact.bucket_start_ms.checked_add(width).is_none()
            {
                return Err(StoreError::InvalidBucket {
                    start_ms: fact.bucket_start_ms,
                    width_ms: fact.bucket_ms,
                });
            }
        }
        let rows: Vec<_> = facts
            .iter()
            .filter(|fact| has_traffic(fact.upload_bytes, fact.download_bytes, fact.packets))
            .map(fact_json)
            .collect();
        self.insert(INSERT_FACTS, &rows)
    }

    fn append_sessions(&mut self, sessions: &[FlowSessionFact]) -> Result<(), StoreError> {
        let mut candidates = HashMap::new();
        for session in sessions {
            let latest = candidates.entry(session.key).or_insert(session);
            if session.revision > latest.revision {
                *latest = session;
            }
        }
        if candidates.is_empty() {
            return Ok(());
        }
        let candidates: Vec<_> = candidates
            .into_values()
            .map(|session| (session_key(session.key), session))
            .collect();
        let keys: Vec<_> = candidates.iter().map(|(key, _)| key.as_str()).collect();
        let rows = self.query(READ_REVISIONS, &[("keys", json!(keys))])?;
        let latest = rows
            .iter()
            .map(|row| Ok((string(row, "session_key")?, number(row, "latest_revision")?)))
            .collect::<Result<HashMap<_, _>, StoreError>>()?;
        let rows: Vec<_> = candidates
            .into_iter()
            .filter(|(key, session)| {
                latest
                    .get(key.as_str())
                    .is_none_or(|&rev| rev < session.revision)
            })
            .map(|(key, session)| session_json(key, session))
            .collect();
        self.insert(INSERT_SESSIONS, &rows)
    }

    fn query_facts(
        &self,
        window: TimeWindow,
        dim: FactDimension,
    ) -> Result<Vec<FactRow>, StoreError> {
        self.read_facts(window, dim, None)
    }

    fn unique_session_count(&self, window: TimeWindow) -> Result<u64, StoreError> {
        if window.from_ms >= window.to_ms || window.to_ms <= 0 {
            return Ok(0);
        }
        // Session timestamps are unsigned. Every start is at least zero, and a
        // negative lower bound includes every last-seen timestamp.
        let from = u64::try_from(window.from_ms).unwrap_or(0);
        let to = window.to_ms.unsigned_abs();
        let rows = self.query(
            COUNT_SESSIONS,
            &[("from_ms", json!(from)), ("to_ms", json!(to))],
        )?;
        scalar(&rows, "session_count")
    }

    fn flush(&mut self) -> Result<(), StoreError> {
        // Appends wait for the insert with part syncing enabled by SCHEMA.
        Ok(())
    }
}

fn fact_json(fact: &TrafficFact) -> Value {
    json!({
        "bucket_start_ms": fact.bucket_start_ms, "bucket_ms": fact.bucket_ms, "gateway_id": fact.gateway_id.0,
        "scope": fact.scope as u8, "direction": fact.direction as u8, "protocol": fact.protocol,
        "ip_version": fact.ip_version as u8, "device_id": fact.device_id.0,
        "application_id": fact.application_id.0, "category_id": fact.category_id.0,
        "organization_id": fact.organization_id.0, "protocol_id": fact.protocol_id.0,
        "domain_id": fact.domain_id.0, "remote_ip_id": fact.remote_ip_id.0,
        "upload_bytes": fact.upload_bytes, "download_bytes": fact.download_bytes,
        "packets": fact.packets, "flow_count": fact.flow_count,
    })
}

fn session_key(key: FlowSessionKey) -> String {
    // '/' is outside the alphabet of both numeric fields and canonical IPs.
    format!(
        "{}/{}/{}/{}/{}/{}/{}/{}/{}",
        key.gateway_id.0,
        key.ip_version as u8,
        key.protocol,
        key.client_ip,
        key.client_port,
        key.remote_ip,
        key.remote_port,
        key.direction as u8,
        key.started_at_ms
    )
}

fn session_json(key: String, session: &FlowSessionFact) -> Value {
    json!({
        "session_key": key, "started_at_ms": session.key.started_at_ms,
        "gateway_id": session.key.gateway_id.0, "ip_version": session.key.ip_version as u8,
        "protocol": session.key.protocol, "client_ip": session.key.client_ip.to_string(),
        "client_port": session.key.client_port, "remote_ip": session.key.remote_ip.to_string(),
        "remote_port": session.key.remote_port, "direction": session.key.direction as u8,
        "policy_boot_id": session.policy_flow.map(|reference| reference.boot_id.0),
        "policy_flow_id": session.policy_flow.map(|reference| reference.flow_id.0),
        "scope": session.scope as u8, "last_seen_at_ms": session.last_seen_at_ms,
        "ended_at_ms": session.ended_at_ms, "lifecycle": session.lifecycle as u8,
        "device_id": session.device_id.0, "application_id": session.application_id.0,
        "category_id": session.category_id.0, "organization_id": session.organization_id.0,
        "protocol_id": session.protocol_id.0, "domain_id": session.domain_id.0,
        "upload_bytes": session.upload_bytes, "download_bytes": session.download_bytes,
        "packets": session.packets, "revision": session.revision,
    })
}

fn bounds(window: TimeWindow) -> [(&'static str, Value); 2] {
    [
        ("from_ms", json!(window.from_ms)),
        ("to_ms", json!(window.to_ms)),
    ]
}

fn dimension_columns(dimension: FactDimension) -> (&'static str, &'static str) {
    let key = match dimension {
        FactDimension::Total => "toUInt64(0)",
        FactDimension::Gateway => "gateway_id",
        FactDimension::Scope => "scope",
        FactDimension::Direction => "direction",
        FactDimension::TransportProtocol => "protocol",
        FactDimension::IpVersion => "ip_version",
        FactDimension::Device => "device_id",
        FactDimension::Application => "application_id",
        FactDimension::Category => "category_id",
        FactDimension::Organization => "organization_id",
        FactDimension::Protocol => "protocol_id",
        FactDimension::ApplicationProtocol => return ("application_id", "protocol_id"),
        FactDimension::Domain => "domain_id",
        FactDimension::Destination => "remote_ip_id",
    };
    (key, "toUInt64(0)")
}

fn decode_fact(dimension: FactDimension, row: &Value) -> Result<FactRow, StoreError> {
    let id = number(row, "key_id")?;
    let sub = number(row, "sub_id")?;
    let invalid_key = || {
        invalid(
            io::ErrorKind::InvalidData,
            "invalid ClickHouse dimension key",
        )
    };
    let key = match dimension {
        FactDimension::Total => FactKey::Total,
        FactDimension::Gateway => FactKey::Gateway(GatewayId(id)),
        FactDimension::Scope => FactKey::Scope(
            i32::try_from(id)
                .ok()
                .and_then(|id| FlowScope::try_from(id).ok())
                .ok_or_else(invalid_key)?,
        ),
        FactDimension::Direction => FactKey::Direction(
            i32::try_from(id)
                .ok()
                .and_then(|id| Direction::try_from(id).ok())
                .ok_or_else(invalid_key)?,
        ),
        FactDimension::TransportProtocol => {
            FactKey::TransportProtocol(u8::try_from(id).map_err(|_| invalid_key())?)
        }
        FactDimension::IpVersion => FactKey::IpVersion(match id {
            4 => IpVersion::V4,
            6 => IpVersion::V6,
            _ => return Err(invalid_key()),
        }),
        FactDimension::Device => FactKey::Device(DeviceId(id)),
        FactDimension::Application => FactKey::Application(ApplicationId(id)),
        FactDimension::Category => FactKey::Category(CategoryId(id)),
        FactDimension::Organization => FactKey::Organization(OrganizationId(id)),
        FactDimension::Protocol => FactKey::Protocol(ProtocolId(id)),
        FactDimension::ApplicationProtocol => {
            FactKey::ApplicationProtocol(ApplicationId(id), ProtocolId(sub))
        }
        FactDimension::Domain => FactKey::Domain(DomainId(id)),
        FactDimension::Destination => FactKey::Destination(RemoteIpId(id)),
    };
    Ok(FactRow {
        key,
        upload_bytes: number(row, "upload_bytes")?,
        download_bytes: number(row, "download_bytes")?,
        packets: number(row, "packets")?,
        flow_count: number(row, "flow_count")?,
    })
}

fn number(row: &Value, column: &str) -> Result<u64, StoreError> {
    if let Some(number) = row[column].as_u64() {
        return Ok(number);
    }
    let wide = string(row, column)?.parse::<u128>().map_err(|_| {
        invalid(
            io::ErrorKind::InvalidData,
            format!("invalid integer in {column}"),
        )
    })?;
    u64::try_from(wide).map_err(|_| StoreError::CounterOverflow)
}

fn string<'a>(row: &'a Value, column: &str) -> Result<&'a str, StoreError> {
    row[column].as_str().ok_or_else(|| {
        invalid(
            io::ErrorKind::InvalidData,
            format!("invalid or missing {column}"),
        )
    })
}

fn scalar(rows: &[Value], column: &str) -> Result<u64, StoreError> {
    let [row] = rows else {
        return Err(invalid(
            io::ErrorKind::InvalidData,
            format!("expected one row for {column}"),
        ));
    };
    number(row, column)
}

fn invalid(kind: io::ErrorKind, message: impl Into<String>) -> StoreError {
    StoreError::Backend(io::Error::new(kind, message.into()).into())
}

#[cfg(test)]
mod tests;
