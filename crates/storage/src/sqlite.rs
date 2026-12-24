use super::*;

const CONTROL_PLANE_INITIAL_MIGRATION: &str =
    include_str!("../../../migrations/sqlite/control_plane/0001_initial.sql");
const CONTROL_PLANE_PUBLIC_ADDRESSES_MIGRATION: &str =
    include_str!("../../../migrations/sqlite/control_plane/0002_gateway_public_addresses.sql");
const CONTROL_PLANE_BEHAVIOR_EPISODES_MIGRATION: &str =
    include_str!("../../../migrations/sqlite/control_plane/0003_behavior_episodes.sql");
const CONTROL_PLANE_MIGRATIONS: [(i64, &str); 3] = [
    (1, CONTROL_PLANE_INITIAL_MIGRATION),
    (2, CONTROL_PLANE_PUBLIC_ADDRESSES_MIGRATION),
    (3, CONTROL_PLANE_BEHAVIOR_EPISODES_MIGRATION),
];

pub(crate) fn control_plane_migrate(connection: &Connection) -> rusqlite::Result<()> {
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS control_plane_schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at INTEGER NOT NULL
        );",
    )?;
    for (version, sql) in CONTROL_PLANE_MIGRATIONS {
        let applied = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM control_plane_schema_migrations WHERE version = ?1)",
            [version],
            |row| row.get::<_, bool>(0),
        )?;
        if applied {
            continue;
        }
        let transaction = connection.unchecked_transaction()?;
        transaction.execute_batch(sql)?;
        transaction.execute(
            "INSERT INTO control_plane_schema_migrations(version, applied_at)
             VALUES (?1, CAST(unixepoch('subsec') * 1000 AS INTEGER))",
            [version],
        )?;
        transaction.commit()?;
    }
    Ok(())
}

pub(crate) const SAME_DEVICE_DNS_QUERY: &str =
    "SELECT dns.domain FROM device_addresses client
     JOIN devices d ON d.id=client.device_id
     JOIN device_addresses source ON source.device_id=d.id
     JOIN dns_observations dns ON dns.gateway_id=d.gateway_id AND dns.client_ip=source.ip
     WHERE d.gateway_id=?1 AND client.ip=?2 AND dns.answer_ip = ?3
       AND dns.observed_at <= ?4 AND dns.expires_at > ?4
       AND client.first_seen<=?4 AND client.last_seen>=?4-300000
           AND source.first_seen<=dns.observed_at AND source.last_seen>=dns.observed_at-300000
           AND NOT EXISTS (
             SELECT 1 FROM device_addresses other JOIN devices od ON od.id=other.device_id
             WHERE od.gateway_id=?1 AND other.device_id!=d.id AND (
               (other.ip=?2 AND other.first_seen<=?4 AND other.last_seen>=?4-300000) OR
               (other.ip=dns.client_ip AND other.first_seen<=dns.observed_at AND other.last_seen>=dns.observed_at-300000)
             )
           )
     ORDER BY dns.observed_at DESC, dns.id DESC LIMIT 1";
const MINUTE_MS: i64 = 60 * 1_000;
const HOUR_MS: i64 = 60 * MINUTE_MS;
const DAY_MS: i64 = 24 * HOUR_MS;
// One gateway plus four parameters per lookup stays below SQLite's legacy
// 999-variable default: 1 + 4 * 249 = 997.
const DNS_RECENT_LOOKUP_CHUNK_SIZE: usize = 249;

/// A SQLite control-plane connection.
#[derive(Debug)]
pub struct SqliteStorage {
    connection: Connection,
    pub(crate) endpoint_cleanup_last_run: Option<Instant>,
}

/// Result of an optional threshold-triggered WAL truncate checkpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalCheckpointStats {
    pub wal_bytes_before: u64,
    pub wal_bytes_after: u64,
    pub elapsed_us: u64,
    pub busy: i64,
    pub log_frames: i64,
    pub checkpointed_frames: i64,
}

impl SqliteStorage {
    pub(crate) fn independent_connection(&self, read_only: bool) -> StorageResult<Option<Self>> {
        let Some(path) = self
            .connection
            .path()
            .filter(|path| !path.is_empty() && *path != ":memory:")
        else {
            return Ok(None);
        };
        let flags = if read_only {
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
        } else {
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
        };
        let mut connection =
            Connection::open_with_flags(path, flags | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
        connection.busy_timeout(if read_only {
            Duration::from_secs(5)
        } else {
            Duration::from_millis(50)
        })?;
        connection.pragma_update(None, "foreign_keys", "ON")?;
        connection.pragma_update(None, "query_only", read_only)?;
        // Bound SQLite's per-connection page cache. Leave mmap unchanged: mmap
        // affects the read path and its accounting differs from SQLite's cache;
        // changing it risks performance and is not needed for correctness or
        // bounded SQLite-managed memory.
        connection.pragma_update(None, "cache_size", -4096)?;
        if read_only {
            connection.execute_batch("BEGIN DEFERRED")?;
        }
        if !read_only {
            connection.pragma_update(None, "synchronous", "NORMAL")?;
            connection.set_transaction_behavior(rusqlite::TransactionBehavior::Immediate);
        }
        connection.set_prepared_statement_cache_capacity(64);
        Ok(Some(Self {
            connection,
            endpoint_cleanup_last_run: None,
        }))
    }

    /// Opens or creates the SQLite control-plane database and runs control-plane migrations.
    ///
    /// # Errors
    ///
    /// Returns `StorageError::Sqlite` if the database cannot be opened or migrated.
    pub fn open_control_plane(path: impl AsRef<Path>) -> StorageResult<Self> {
        Ok(Self::from_control_plane_connection(
            Connection::open_with_flags(
                path.as_ref(),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                    | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
                    | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
                    | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )?,
        )?)
    }

    /// Creates an in-memory control-plane-only SQLite store.
    ///
    /// # Errors
    ///
    /// Returns an error when SQLite cannot initialize or migrate the control-plane schema.
    pub fn open_control_plane_in_memory() -> rusqlite::Result<Self> {
        Self::from_control_plane_connection(Connection::open_in_memory()?)
    }

    fn from_control_plane_connection(mut connection: Connection) -> rusqlite::Result<Self> {
        connection.busy_timeout(Duration::from_secs(5))?;
        connection.set_transaction_behavior(rusqlite::TransactionBehavior::Immediate);
        connection.pragma_update(None, "foreign_keys", "ON")?;
        connection.pragma_update(None, "journal_mode", "WAL")?;
        connection.pragma_update(None, "synchronous", "NORMAL")?;
        connection.pragma_update(None, "cache_size", -4096)?;
        connection.set_prepared_statement_cache_capacity(64);
        control_plane_migrate(&connection)?;
        Ok(Self {
            connection,
            endpoint_cleanup_last_run: None,
        })
    }

    /// Loads the single enrolled Gateway.
    ///
    /// # Errors
    ///
    /// Returns an error when SQLite cannot execute or decode the query.
    pub fn gateway(&self) -> rusqlite::Result<Option<GatewayRecord>> {
        self.connection
            .prepare_cached(
                "SELECT id, agent_token_hash, last_seen FROM gateways ORDER BY created_at LIMIT 1",
            )?
            .query_row([], |row| {
                let token_hash: Vec<u8> = row.get(1)?;
                let agent_token_hash = token_hash.try_into().map_err(|_| {
                    rusqlite::Error::FromSqlConversionFailure(
                        1,
                        Type::Blob,
                        Box::new(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "agent token hash must contain 32 bytes",
                        )),
                    )
                })?;
                let last_seen = row.get::<_, i64>(2)?;
                let last_seen_ms = u64::try_from(last_seen).map_err(|_| {
                    rusqlite::Error::FromSqlConversionFailure(
                        2,
                        Type::Integer,
                        Box::new(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "gateway last_seen must be non-negative",
                        )),
                    )
                })?;
                Ok(GatewayRecord {
                    id: row.get(0)?,
                    agent_token_hash,
                    last_seen_ms,
                })
            })
            .optional()
    }

    /// Creates the Gateway if none is enrolled.
    ///
    /// # Errors
    ///
    /// Returns an error when SQLite cannot execute the insert.
    pub fn save_gateway(
        &mut self,
        gateway_id: &str,
        name: &str,
        agent_version: &str,
        agent_token_hash: &[u8],
        now_ms: u64,
    ) -> rusqlite::Result<bool> {
        let count: i64 = self
            .connection
            .query_row("SELECT COUNT(*) FROM gateways", [], |row| row.get(0))?;
        if count != 0 {
            return Ok(false);
        }
        self.connection.execute(
            "INSERT INTO gateways(
                id, site_id, name, agent_token_hash, agent_version, status, last_seen, created_at
             ) VALUES (?1, 'default', ?2, ?3, ?4, 'online', ?5, ?5)",
            params![
                gateway_id,
                name,
                agent_token_hash,
                agent_version,
                to_i64(now_ms)
            ],
        )?;
        Ok(true)
    }

    /// Rotates credentials when the persisted Gateway has been stale long
    /// enough, preserving the Gateway ID and all child history.
    ///
    /// # Errors
    ///
    /// Returns an error when SQLite cannot execute the conditional update.
    pub fn replace_stale_gateway(
        &mut self,
        gateway_id: &str,
        name: &str,
        agent_version: &str,
        agent_token_hash: &[u8],
        stale_before_ms: u64,
        now_ms: u64,
    ) -> rusqlite::Result<bool> {
        let updated = self.connection.execute(
            "UPDATE gateways SET name = ?2, agent_token_hash = ?3,
                agent_version = ?4, status = 'online', last_seen = ?5
             WHERE id = ?1 AND last_seen <= ?6",
            params![
                gateway_id,
                name,
                agent_token_hash,
                agent_version,
                to_i64(now_ms),
                to_i64(stale_before_ms),
            ],
        )?;
        Ok(updated == 1)
    }

    /// Returns whether the first local administrator has been created.
    ///
    /// # Errors
    ///
    /// Returns an error if the administrator lookup cannot be executed.
    pub fn admin_exists(&self) -> rusqlite::Result<bool> {
        self.connection
            .query_row("SELECT EXISTS(SELECT 1 FROM users)", [], |row| row.get(0))
    }

    /// Atomically creates the only local administrator.
    ///
    /// # Errors
    ///
    /// Returns an error if the transaction cannot be started, queried, committed, or rolled
    /// back, or if the administrator record cannot be inserted.
    pub fn create_admin(
        &mut self,
        id: &str,
        username: &str,
        password_hash: &str,
        now_ms: u64,
    ) -> rusqlite::Result<bool> {
        let transaction = self.connection.transaction()?;
        let exists = transaction.query_row("SELECT EXISTS(SELECT 1 FROM users)", [], |row| {
            row.get::<_, bool>(0)
        })?;
        if exists {
            transaction.rollback()?;
            return Ok(false);
        }
        transaction.execute(
            "INSERT INTO users(id, username, password_hash, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![id, username, password_hash, to_i64(now_ms)],
        )?;
        transaction.commit()?;
        Ok(true)
    }

    /// Loads a local administrator by username.
    ///
    /// # Errors
    ///
    /// Returns an error if the administrator lookup cannot be executed or decoded.
    pub fn user_by_username(&self, username: &str) -> rusqlite::Result<Option<UserRecord>> {
        self.connection
            .query_row(
                "SELECT id, username, password_hash FROM users WHERE username = ?1",
                [username],
                |row| {
                    Ok(UserRecord {
                        id: row.get(0)?,
                        username: row.get(1)?,
                        password_hash: row.get(2)?,
                    })
                },
            )
            .optional()
    }

    /// Updates client editable attributes (display_name, device_type).
    ///
    /// # Errors
    ///
    /// Returns an error if the update query fails.
    pub fn update_client(
        &self,
        id: i64,
        display_name: Option<Option<&str>>,
        device_type: Option<Option<&str>>,
    ) -> rusqlite::Result<bool> {
        let count: i64 = self.connection.query_row(
            "SELECT COUNT(*) FROM devices WHERE id = ?1",
            [id],
            |row| row.get(0),
        )?;
        if count == 0 {
            return Ok(false);
        }
        if display_name.is_none() && device_type.is_none() {
            return Ok(true);
        }
        let mut sets = Vec::new();
        let mut params: Vec<rusqlite::types::Value> = Vec::new();

        if let Some(name_opt) = display_name {
            sets.push(format!("display_name = ?{}", params.len() + 1));
            match name_opt {
                Some(name) if !name.trim().is_empty() => {
                    params.push(rusqlite::types::Value::Text(name.trim().to_owned()));
                }
                _ => {
                    params.push(rusqlite::types::Value::Null);
                }
            }
        }

        if let Some(type_opt) = device_type {
            sets.push(format!("device_type_override = ?{}", params.len() + 1));
            match type_opt {
                Some(dtype) if !dtype.trim().is_empty() => {
                    params.push(rusqlite::types::Value::Text(dtype.trim().to_owned()));
                }
                _ => {
                    params.push(rusqlite::types::Value::Null);
                }
            }
        }

        let id_param_idx = params.len() + 1;
        params.push(rusqlite::types::Value::Integer(id));

        let sql = format!(
            "UPDATE devices SET {} WHERE id = ?{}",
            sets.join(", "),
            id_param_idx
        );
        self.connection
            .execute(&sql, rusqlite::params_from_iter(params))?;
        Ok(true)
    }

    /// Replaces expired sessions and stores a new hashed session token.
    ///
    /// # Errors
    ///
    /// Returns an error if the transaction cannot be started or committed, expired sessions
    /// cannot be removed, or the new session cannot be inserted.
    pub fn create_session(
        &mut self,
        user_id: &str,
        token_hash: &[u8],
        now_ms: u64,
        expires_at_ms: u64,
    ) -> rusqlite::Result<()> {
        let transaction = self.connection.transaction()?;
        transaction.execute(
            "DELETE FROM auth_sessions WHERE expires_at <= ?1",
            [to_i64(now_ms)],
        )?;
        transaction.execute(
            "INSERT INTO auth_sessions(token_hash, user_id, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![token_hash, user_id, to_i64(now_ms), to_i64(expires_at_ms)],
        )?;
        transaction.commit()
    }

    /// Resolves an unexpired session from a hashed token.
    ///
    /// # Errors
    ///
    /// Returns an error if the session lookup cannot be executed or decoded.
    pub fn session(
        &self,
        token_hash: &[u8],
        now_ms: u64,
    ) -> rusqlite::Result<Option<SessionRecord>> {
        self.connection
            .query_row(
                "SELECT users.id, users.username, auth_sessions.expires_at
                 FROM auth_sessions JOIN users ON users.id = auth_sessions.user_id
                 WHERE auth_sessions.token_hash = ?1 AND auth_sessions.expires_at > ?2",
                params![token_hash, to_i64(now_ms)],
                |row| {
                    let expires_at: i64 = row.get(2)?;
                    Ok(SessionRecord {
                        user_id: row.get(0)?,
                        username: row.get(1)?,
                        expires_at: u64::try_from(expires_at).unwrap_or(0),
                    })
                },
            )
            .optional()
    }

    /// Revokes a session by its hashed token.
    ///
    /// # Errors
    ///
    /// Returns an error if the session deletion cannot be executed.
    pub fn delete_session(&mut self, token_hash: &[u8]) -> rusqlite::Result<bool> {
        Ok(self.connection.execute(
            "DELETE FROM auth_sessions WHERE token_hash = ?1",
            [token_hash],
        )? != 0)
    }

    #[cfg(test)]
    pub(crate) fn persist_control_plane_batch(
        &mut self,
        batch: &TelemetryBatch,
        attributions: &[FlowAttribution],
        device_identities: &[DeviceIdentityUpdate],
        received_at_ms: u64,
    ) -> rusqlite::Result<PersistDisposition> {
        let received_at = to_i64(received_at_ms);
        let cleanup = self.endpoint_cleanup_delay().is_zero().then(Instant::now);
        let transaction = self.connection.transaction()?;
        let sequence = i64::from_ne_bytes(batch.sequence.to_ne_bytes());
        if !record_ingest_batch(&transaction, batch, sequence, received_at)? {
            transaction.rollback()?;
            return Ok(PersistDisposition::Duplicate);
        }
        persist_batch_metadata(
            &transaction,
            batch,
            attributions,
            device_identities,
            received_at,
            cleanup.is_some(),
        )?;
        transaction.commit()?;
        if cleanup.is_some() {
            self.endpoint_cleanup_last_run = cleanup;
        }
        Ok(PersistDisposition::Accepted)
    }

    /// Persist traffic and its SQLite metadata before acknowledging the batch.
    /// If SQLite commit fails after the journal is durable, a retry can commit
    /// the metadata without projecting traffic twice.
    ///
    /// # Errors
    ///
    /// Returns any SQLite or traffic storage write error to the caller.
    pub fn persist_traffic_batch(
        &mut self,
        backend: &mut engine::TrafficEngine,
        batch: &TelemetryBatch,
        attributions: &[FlowAttribution],
        device_identities: &[DeviceIdentityUpdate],
        received_at_ms: u64,
    ) -> StorageResult<PersistDisposition> {
        let received_at = to_i64(received_at_ms);
        let cleanup = self.endpoint_cleanup_delay().is_zero().then(Instant::now);
        let tx = self.connection.transaction()?;
        // SQLite INTEGER is signed. Preserve every bit of the wire sequence
        // so the metadata receipt remains unique even past i64::MAX.
        let sequence = i64::from_ne_bytes(batch.sequence.to_ne_bytes());
        let metadata_new = record_ingest_batch(&tx, batch, sequence, received_at)?;
        if metadata_new {
            persist_batch_metadata(
                &tx,
                batch,
                attributions,
                device_identities,
                received_at,
                cleanup.is_some(),
            )?;
        }
        let disposition = backend
            .append_agent_batch(batch, attributions, received_at_ms)
            .map_err(StorageError::Traffic)?;
        tx.commit()?;
        if metadata_new && cleanup.is_some() {
            self.endpoint_cleanup_last_run = cleanup;
        }
        Ok(if metadata_new {
            PersistDisposition::Accepted
        } else {
            disposition
        })
    }

    fn endpoint_cleanup_delay(&self) -> Duration {
        self.endpoint_cleanup_last_run
            .map_or(Duration::ZERO, |last_run| {
                Duration::from_secs(30).saturating_sub(last_run.elapsed())
            })
    }

    /// Run the shared endpoint expiration sweep when due and return the delay
    /// until the next sweep. Called by the collector even when ingest is idle.
    pub fn maintain_endpoint_evidence(&mut self, now_ms: u64) -> rusqlite::Result<Duration> {
        let delay = self.endpoint_cleanup_delay();
        if !delay.is_zero() {
            return Ok(delay);
        }
        let started = Instant::now();
        let tx = self.connection.transaction()?;
        expire_endpoint_evidence(&tx, to_i64(now_ms))?;
        tx.commit()?;
        self.endpoint_cleanup_last_run = Some(started);
        Ok(self.endpoint_cleanup_delay())
    }

    /// Reclaim a bounded batch of DNS observations used for classification.
    ///
    /// TTL expiry and the optional `dns_days` age sweep share one batch budget
    /// but keep separate index-backed queries so neither can starve the other.
    /// Returns the number of deleted rows and whether the batch was not full.
    ///
    /// # Errors
    ///
    /// Returns an error if the delete fails.
    pub fn prune_dns_observations(
        &mut self,
        now_ms: u64,
        dns_days: u32,
        max_rows: usize,
    ) -> rusqlite::Result<(usize, bool)> {
        let now = to_i64(now_ms);
        let budget = DnsPruneBudget::new(dns_days, max_rows);
        let ttl_deleted = self.connection.execute(
            "DELETE FROM dns_observations WHERE rowid IN (
                SELECT rowid FROM dns_observations
                WHERE expires_at < ?1 ORDER BY expires_at LIMIT ?2
            )",
            params![now, budget.ttl],
        )?;
        let age_limit = budget.age_limit(ttl_deleted);
        let age_deleted = if dns_days == 0 || age_limit <= 0 {
            0
        } else {
            let cutoff = now.saturating_sub(i64::from(dns_days) * DAY_MS);
            self.connection.execute(
                "DELETE FROM dns_observations WHERE rowid IN (
                    SELECT rowid FROM dns_observations
                    WHERE observed_at < ?1 ORDER BY observed_at LIMIT ?2
                )",
                params![cutoff, age_limit],
            )?
        };
        let total = ttl_deleted + age_deleted;
        let complete = budget.is_complete(dns_days, ttl_deleted, age_deleted);
        Ok((total, complete))
    }

    /// Loads the accumulated identity evidence for one device.
    ///
    /// # Errors
    ///
    /// Returns an error when SQLite cannot execute or decode the query.
    pub fn device_evidence(
        &self,
        gateway_id: &str,
        mac: &[u8],
    ) -> rusqlite::Result<Vec<DeviceEvidenceRecord>> {
        let mut statement = self.connection.prepare_cached(
            "SELECT gateway_id, mac, source, field, value, confidence,
                    first_seen, last_seen, hit_count, metadata_json
             FROM device_evidence
             WHERE gateway_id = ?1 AND mac = ?2
             ORDER BY field, source, value",
        )?;
        statement
            .query_map(params![gateway_id, mac], |row| {
                Ok(DeviceEvidenceRecord {
                    gateway_id: row.get(0)?,
                    mac: row.get(1)?,
                    source: row.get(2)?,
                    field: row.get(3)?,
                    value: row.get(4)?,
                    confidence: row.get(5)?,
                    first_seen: u64::try_from(row.get::<_, i64>(6)?).unwrap_or(0),
                    last_seen: u64::try_from(row.get::<_, i64>(7)?).unwrap_or(0),
                    hit_count: u64::try_from(row.get::<_, i64>(8)?).unwrap_or(0),
                    metadata_json: row.get(9)?,
                })
            })?
            .collect()
    }

    /// Resolves the latest DNS answer scoped by Gateway and client, provided
    /// Returns true if any DNS observation has `expires_at > min_at_ms`.
    pub fn has_live_dns_observations(&self, min_at_ms: u64) -> rusqlite::Result<bool> {
        self.connection
            .prepare_cached("SELECT 1 FROM dns_observations WHERE expires_at>?1 LIMIT 1")?
            .query_row(params![to_i64(min_at_ms)], |_| Ok(()))
            .optional()
            .map(|row| row.is_some())
    }

    /// the observation was already present and has not exceeded its TTL.
    ///
    /// # Errors
    ///
    /// Returns an error when SQLite cannot execute or decode the query.
    pub fn resolve_domain(
        &self,
        gateway_id: &str,
        client_ip: &[u8],
        answer_ip: &[u8],
        at_ms: u64,
    ) -> rusqlite::Result<Option<String>> {
        let exact = self.connection
            .prepare_cached(
                "SELECT domain FROM dns_observations WHERE gateway_id=?1 AND client_ip=?2 AND answer_ip=?3
                 AND observed_at<=?4 AND expires_at>?4 ORDER BY observed_at DESC,id DESC LIMIT 1",
            )?
            .query_row(params![gateway_id, client_ip, answer_ip, to_i64(at_ms)], |row| row.get(0))
            .optional()?;
        if exact.is_some() {
            return Ok(exact);
        }
        self.connection
            .prepare_cached(SAME_DEVICE_DNS_QUERY)?
            .query_row(
                params![gateway_id, client_ip, answer_ip, to_i64(at_ms)],
                |row| row.get(0),
            )
            .optional()
    }

    /// Resolves the latest client-scoped DNS observation in a caller-bounded
    /// history window, even when its DNS TTL has elapsed.
    pub fn resolve_recent_domain(
        &self,
        gateway_id: &str,
        client_ip: &[u8],
        answer_ip: &[u8],
        at_ms: u64,
        not_before_ms: u64,
    ) -> rusqlite::Result<Option<(String, u64)>> {
        self.connection
            .prepare_cached(
                "SELECT domain, observed_at FROM dns_observations
                 WHERE gateway_id=?1 AND client_ip=?2 AND answer_ip=?3
                   AND observed_at>=?4 AND observed_at<=?5
                 ORDER BY observed_at DESC, id DESC LIMIT 1",
            )?
            .query_row(
                params![
                    gateway_id,
                    client_ip,
                    answer_ip,
                    to_i64(not_before_ms),
                    to_i64(at_ms)
                ],
                |row| Ok((row.get(0)?, row.get::<_, i64>(1)?.max(0) as u64)),
            )
            .optional()
    }

    /// Resolves recent DNS history for several client/answer pairs using
    /// bounded SQL chunks. Each lookup still uses the existing DNS index.
    pub fn resolve_recent_domains(
        &self,
        gateway_id: &str,
        lookups: &[RecentDomainLookup<'_>],
    ) -> rusqlite::Result<Vec<Option<(String, u64)>>> {
        let mut results = vec![None; lookups.len()];
        for (chunk_number, chunk) in lookups.chunks(DNS_RECENT_LOOKUP_CHUNK_SIZE).enumerate() {
            let chunk_start = chunk_number * DNS_RECENT_LOOKUP_CHUNK_SIZE;
            let mut values = Vec::with_capacity(1 + chunk.len() * 4);
            values.push(Value::Text(gateway_id.to_owned()));
            let mut rows = Vec::with_capacity(chunk.len());
            for (local_index, lookup) in chunk.iter().enumerate() {
                let first_parameter = 2 + local_index * 4;
                rows.push(format!(
                    "({local_index},?{first_parameter},?{},?{},?{})",
                    first_parameter + 1,
                    first_parameter + 2,
                    first_parameter + 3
                ));
                values.push(Value::Blob(lookup.client_ip.to_vec()));
                values.push(Value::Blob(lookup.answer_ip.to_vec()));
                values.push(Value::Integer(to_i64(lookup.at_ms)));
                values.push(Value::Integer(to_i64(lookup.not_before_ms)));
            }
            let sql = format!(
                "WITH lookups(lookup_id,client_ip,answer_ip,at_ms,not_before_ms) AS (
                    VALUES {}
                 )
                 SELECT q.lookup_id,d.domain,d.observed_at
                 FROM lookups q
                 LEFT JOIN dns_observations d ON d.id=(
                    SELECT id FROM dns_observations
                    WHERE gateway_id=?1 AND client_ip=q.client_ip AND answer_ip=q.answer_ip
                      AND observed_at>=q.not_before_ms AND observed_at<=q.at_ms
                    ORDER BY observed_at DESC,id DESC LIMIT 1
                 )",
                rows.join(",")
            );
            let mut statement = self.connection.prepare(&sql)?;
            let resolved = statement.query_map(params_from_iter(values), |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<i64>>(2)?,
                ))
            })?;
            for row in resolved {
                let (lookup_id, domain, observed_at) = row?;
                if let (Some(domain), Some(observed_at)) = (domain, observed_at) {
                    if let Ok(lookup_id) = usize::try_from(lookup_id)
                        && let Some(result) =
                            results[chunk_start..][..chunk.len()].get_mut(lookup_id)
                    {
                        *result = Some((domain, observed_at.max(0) as u64));
                    }
                }
            }
        }
        Ok(results)
    }

    pub fn connection(&self) -> &Connection {
        &self.connection
    }

    /// Returns the path for a file-backed database.
    pub fn database_file_path(&self) -> Option<PathBuf> {
        self.connection
            .path()
            .filter(|path| !path.is_empty() && *path != ":memory:")
            .map(PathBuf::from)
    }

    /// Truncates a file-backed WAL only when its sidecar reaches `threshold_bytes`.
    ///
    /// This opens a short-lived independent connection so callers can run the
    /// checkpoint after releasing the Collector's state lock. A zero threshold
    /// disables the operation.
    pub fn checkpoint_wal_if_larger_than(
        path: impl AsRef<Path>,
        threshold_bytes: u64,
    ) -> rusqlite::Result<Option<WalCheckpointStats>> {
        if threshold_bytes == 0 {
            return Ok(None);
        }
        let path = path.as_ref();
        let wal_path = wal_sidecar_path(path);
        let wal_bytes_before = std::fs::metadata(&wal_path)
            .map(|metadata| metadata.len())
            .unwrap_or(0);
        if wal_bytes_before < threshold_bytes {
            return Ok(None);
        }

        let connection = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        connection.busy_timeout(Duration::from_millis(50))?;
        let started = std::time::Instant::now();
        let (busy, log_frames, checkpointed_frames) =
            connection.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?;
        let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        let wal_bytes_after = std::fs::metadata(&wal_path)
            .map(|metadata| metadata.len())
            .unwrap_or(0);
        // Do not open/close the main database file here: closing any descriptor
        // for the same inode can release this process's POSIX advisory locks and
        // let another process corrupt an active SQLite database. Reclaiming file
        // pages is left to the kernel (memory.high/max) instead.
        Ok(Some(WalCheckpointStats {
            wal_bytes_before,
            wal_bytes_after,
            elapsed_us,
            busy,
            log_frames,
            checkpointed_frames,
        }))
    }

    pub fn load_setting(&self, key: &str) -> rusqlite::Result<Option<String>> {
        self.connection
            .query_row("SELECT value FROM settings WHERE key = ?1", [key], |row| {
                row.get(0)
            })
            .optional()
    }

    pub fn save_setting(&mut self, key: &str, value: &str, now_ms: u64) -> rusqlite::Result<()> {
        self.connection.execute("INSERT INTO settings(key, value, updated_at) VALUES (?1, ?2, ?3) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at", params![key, value, to_i64(now_ms)])?;
        Ok(())
    }

    /// Loads the persisted retention policy or returns the default.
    ///
    /// # Errors
    ///
    /// Returns an error when SQLite cannot execute or decode the query.
    pub fn load_retention_policy(&self) -> rusqlite::Result<RetentionPolicy> {
        let json: Option<String> = self
            .connection
            .query_row(
                "SELECT value FROM settings WHERE key = 'retention'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        Ok(json
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default())
    }

    /// Persists the retention policy.
    ///
    /// # Errors
    ///
    /// Returns an error when SQLite cannot execute the upsert.
    pub fn save_retention_policy(
        &mut self,
        policy: &RetentionPolicy,
        now_ms: u64,
    ) -> rusqlite::Result<()> {
        let json = serde_json::to_string(policy).unwrap_or_else(|_| "null".to_owned());
        self.connection.execute(
            "INSERT INTO settings(key, value, updated_at) VALUES ('retention', ?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            params![json, to_i64(now_ms)],
        )?;
        Ok(())
    }

    /// Returns the database file size in bytes.
    ///
    /// # Errors
    ///
    /// Returns an error when SQLite cannot execute the PRAGMA queries.
    pub fn database_size_bytes(&self) -> rusqlite::Result<i64> {
        let page_count: i64 =
            self.connection
                .query_row("SELECT page_count FROM pragma_page_count", [], |row| {
                    row.get(0)
                })?;
        let page_size: i64 =
            self.connection
                .query_row("SELECT page_size FROM pragma_page_size", [], |row| {
                    row.get(0)
                })?;
        Ok(page_count * page_size)
    }
}

pub(crate) fn wal_sidecar_path(database_path: &Path) -> PathBuf {
    let mut path = database_path.as_os_str().to_os_string();
    path.push("-wal");
    PathBuf::from(path)
}

pub(crate) fn sqlite_traffic_removed_error(operation: &str) -> StorageError {
    StorageError::Other(format!(
        "SQLite traffic {operation} has been removed; use local traffic storage or ClickHouse"
    ))
}

impl StorageBackend for SqliteStorage {
    fn load_setting(&self, key: &str) -> StorageResult<Option<String>> {
        Self::load_setting(self, key).map_err(Into::into)
    }

    fn save_setting(&mut self, key: &str, value: &str, now_ms: u64) -> StorageResult<()> {
        Self::save_setting(self, key, value, now_ms).map_err(Into::into)
    }
    fn gateway(&self) -> StorageResult<Option<GatewayRecord>> {
        Self::gateway(self).map_err(Into::into)
    }

    fn record_gateway_public_address(
        &mut self,
        gateway_id: &str,
        address: &str,
        now_ms: u64,
    ) -> StorageResult<bool> {
        const MAX_ROWS_PER_GATEWAY: i64 = 256;
        const RETENTION_MS: i64 = 365 * 24 * 60 * 60 * 1_000;
        const REFRESH_INTERVAL_MS: u64 = 60 * 60 * 1_000;
        let transaction = self.connection.transaction()?;
        let latest: Option<(i64, String, u64)> = transaction
            .query_row(
                "SELECT seq, address, updated_at FROM gateway_public_addresses
                 WHERE gateway_id = ?1 ORDER BY seq DESC LIMIT 1",
                [gateway_id],
                |row| {
                    let updated_at: i64 = row.get(2)?;
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        u64::try_from(updated_at).unwrap_or(0),
                    ))
                },
            )
            .optional()?;
        if let Some((seq, latest_address, latest_updated_at)) = &latest
            && latest_address == address
        {
            if now_ms.saturating_sub(*latest_updated_at) >= REFRESH_INTERVAL_MS {
                transaction.execute(
                    "UPDATE gateway_public_addresses
                     SET updated_at = ?1
                     WHERE gateway_id = ?2 AND seq = ?3",
                    params![to_i64(now_ms), gateway_id, seq],
                )?;
                transaction.commit()?;
            }
            return Ok(false);
        }
        let seq = latest.map_or(1, |(seq, _, _)| seq.saturating_add(1));
        transaction.execute(
            "INSERT INTO gateway_public_addresses(gateway_id, seq, address, updated_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![gateway_id, seq, address, to_i64(now_ms)],
        )?;
        // Bound both the number of changes and the retained history window
        // while always preserving the newest row.
        transaction.execute(
            "DELETE FROM gateway_public_addresses
             WHERE gateway_id = ?1 AND seq < ?2
               AND (seq <= ?3 OR updated_at < ?4)",
            params![
                gateway_id,
                seq,
                seq - MAX_ROWS_PER_GATEWAY,
                to_i64(now_ms) - RETENTION_MS,
            ],
        )?;
        transaction.commit()?;
        Ok(true)
    }

    fn gateway_public_address(
        &self,
        gateway_id: &str,
    ) -> StorageResult<Option<GatewayPublicAddressRecord>> {
        Ok(self
            .connection
            .query_row(
                "SELECT address, updated_at FROM gateway_public_addresses
                 WHERE gateway_id = ?1 ORDER BY seq DESC LIMIT 1",
                [gateway_id],
                |row| {
                    let updated_at: i64 = row.get(1)?;
                    Ok(GatewayPublicAddressRecord {
                        address: row.get(0)?,
                        updated_at: u64::try_from(updated_at)
                            .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(1, updated_at))?,
                    })
                },
            )
            .optional()?)
    }

    fn upsert_behavior_episode(&mut self, record: &BehaviorEpisodeRecord) -> StorageResult<()> {
        self.connection.execute(
            "INSERT INTO behavior_episodes(
                gateway_id, device_mac, behavior_id, stable_group_id, rule_version,
                active_since_window_end_ms, group_kind, client_ip, protocol, client_port,
                state, started_at_ms, ended_at_ms, last_evaluated_window_end_ms,
                peak_consecutive_hits, peak_window_from_ms, peak_window_to_ms,
                peak_evidence_json, updated_at_ms
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5,
                ?6, ?7, ?8, ?9, ?10,
                ?11, ?12, ?13, ?14,
                ?15, ?16, ?17,
                ?18, ?19
             )
             ON CONFLICT(
                gateway_id, device_mac, behavior_id, stable_group_id,
                rule_version, active_since_window_end_ms
             ) DO UPDATE SET
                state = excluded.state,
                started_at_ms = excluded.started_at_ms,
                ended_at_ms = excluded.ended_at_ms,
                last_evaluated_window_end_ms = excluded.last_evaluated_window_end_ms,
                peak_consecutive_hits = excluded.peak_consecutive_hits,
                peak_window_from_ms = excluded.peak_window_from_ms,
                peak_window_to_ms = excluded.peak_window_to_ms,
                peak_evidence_json = excluded.peak_evidence_json,
                updated_at_ms = excluded.updated_at_ms
             WHERE excluded.updated_at_ms >= behavior_episodes.updated_at_ms",
            params![
                record.gateway_id,
                record.device_mac,
                record.behavior_id,
                record.stable_group_id,
                record.rule_version,
                record.active_since_window_end_ms,
                record.group_kind,
                record.client_ip,
                record.protocol.map(i64::from),
                record.client_port.map(i64::from),
                record.state,
                record.started_at_ms,
                record.ended_at_ms,
                record.last_evaluated_window_end_ms,
                i64::try_from(record.peak_consecutive_hits).unwrap_or(i64::MAX),
                record.peak_window_from_ms,
                record.peak_window_to_ms,
                record.peak_evidence_json,
                record.updated_at_ms,
            ],
        )?;
        Ok(())
    }

    fn retract_behavior_episode(
        &mut self,
        gateway_id: &str,
        device_mac: &[u8],
        behavior_id: &str,
        stable_group_id: &str,
        rule_version: &str,
        active_since_window_end_ms: i64,
        _updated_at_ms: i64,
    ) -> StorageResult<()> {
        self.connection.execute(
            "DELETE FROM behavior_episodes
             WHERE gateway_id = ?1 AND device_mac = ?2 AND behavior_id = ?3
               AND stable_group_id = ?4 AND rule_version = ?5
               AND active_since_window_end_ms = ?6",
            params![
                gateway_id,
                device_mac,
                behavior_id,
                stable_group_id,
                rule_version,
                active_since_window_end_ms,
            ],
        )?;
        Ok(())
    }

    fn query_behavior_episodes(
        &self,
        query: &BehaviorEpisodeQuery,
    ) -> StorageResult<Vec<BehaviorEpisodeRecord>> {
        let limit = i64::try_from(query.limit.clamp(1, 200)).unwrap_or(200);
        let mut stmt = self.connection.prepare(
            "SELECT gateway_id, device_mac, behavior_id, stable_group_id, rule_version,
                    active_since_window_end_ms, group_kind, client_ip, protocol, client_port,
                    state, started_at_ms, ended_at_ms, last_evaluated_window_end_ms,
                    peak_consecutive_hits, peak_window_from_ms, peak_window_to_ms,
                    peak_evidence_json, updated_at_ms
             FROM behavior_episodes
             WHERE last_evaluated_window_end_ms >= ?1
               AND started_at_ms < ?2
               AND (?3 IS NULL OR gateway_id = ?3)
               AND (?4 IS NULL OR device_mac = ?4)
               AND (?5 IS NULL OR behavior_id = ?5)
             ORDER BY last_evaluated_window_end_ms DESC, started_at_ms DESC,
                      gateway_id ASC, device_mac ASC, behavior_id ASC, stable_group_id ASC
             LIMIT ?6",
        )?;
        let rows = stmt.query_map(
            params![
                query.from_ms,
                query.to_ms,
                query.gateway_id.as_deref(),
                query.device_mac.as_deref(),
                query.behavior_id.as_deref(),
                limit,
            ],
            |row| {
                let protocol: Option<i64> = row.get(8)?;
                let client_port: Option<i64> = row.get(9)?;
                let peak_hits: i64 = row.get(14)?;
                Ok(BehaviorEpisodeRecord {
                    gateway_id: row.get(0)?,
                    device_mac: row.get(1)?,
                    behavior_id: row.get(2)?,
                    stable_group_id: row.get(3)?,
                    rule_version: row.get(4)?,
                    active_since_window_end_ms: row.get(5)?,
                    group_kind: row.get(6)?,
                    client_ip: row.get(7)?,
                    protocol: protocol.and_then(|v| u8::try_from(v).ok()),
                    client_port: client_port.and_then(|v| u16::try_from(v).ok()),
                    state: row.get(10)?,
                    started_at_ms: row.get(11)?,
                    ended_at_ms: row.get(12)?,
                    last_evaluated_window_end_ms: row.get(13)?,
                    peak_consecutive_hits: u64::try_from(peak_hits).unwrap_or(0),
                    peak_window_from_ms: row.get(15)?,
                    peak_window_to_ms: row.get(16)?,
                    peak_evidence_json: row.get(17)?,
                    updated_at_ms: row.get(18)?,
                })
            },
        )?;
        let mut records = Vec::new();
        for row in rows {
            records.push(row?);
        }
        Ok(records)
    }

    fn prune_behavior_episodes(&mut self, cutoff_ms: i64) -> StorageResult<u64> {
        let deleted = self.connection.execute(
            "DELETE FROM behavior_episodes WHERE last_evaluated_window_end_ms < ?1",
            params![cutoff_ms],
        )?;
        Ok(u64::try_from(deleted).unwrap_or(0))
    }

    fn save_gateway(
        &mut self,
        gateway_id: &str,
        name: &str,
        agent_version: &str,
        agent_token_hash: &[u8],
        now_ms: u64,
    ) -> StorageResult<bool> {
        Self::save_gateway(
            self,
            gateway_id,
            name,
            agent_version,
            agent_token_hash,
            now_ms,
        )
        .map_err(Into::into)
    }

    fn replace_stale_gateway(
        &mut self,
        gateway_id: &str,
        name: &str,
        agent_version: &str,
        agent_token_hash: &[u8],
        stale_before_ms: u64,
        now_ms: u64,
    ) -> StorageResult<bool> {
        Self::replace_stale_gateway(
            self,
            gateway_id,
            name,
            agent_version,
            agent_token_hash,
            stale_before_ms,
            now_ms,
        )
        .map_err(Into::into)
    }

    fn admin_exists(&self) -> StorageResult<bool> {
        Self::admin_exists(self).map_err(Into::into)
    }

    fn create_admin(
        &mut self,
        id: &str,
        username: &str,
        password_hash: &str,
        now_ms: u64,
    ) -> StorageResult<bool> {
        Self::create_admin(self, id, username, password_hash, now_ms).map_err(Into::into)
    }

    fn user_by_username(&self, username: &str) -> StorageResult<Option<UserRecord>> {
        Self::user_by_username(self, username).map_err(Into::into)
    }

    fn create_session(
        &mut self,
        user_id: &str,
        token_hash: &[u8],
        now_ms: u64,
        expires_at: u64,
    ) -> StorageResult<()> {
        Self::create_session(self, user_id, token_hash, now_ms, expires_at).map_err(Into::into)
    }

    fn session(&self, token_hash: &[u8], now_ms: u64) -> StorageResult<Option<SessionRecord>> {
        Self::session(self, token_hash, now_ms).map_err(Into::into)
    }

    fn delete_session(&mut self, token_hash: &[u8]) -> StorageResult<bool> {
        Self::delete_session(self, token_hash).map_err(Into::into)
    }

    fn persist_batch(
        &mut self,
        _batch: &TelemetryBatch,
        _received_at_ms: u64,
    ) -> StorageResult<PersistDisposition> {
        Err(sqlite_traffic_removed_error("persist_batch"))
    }

    fn persist_classified_batch(
        &mut self,
        _batch: &TelemetryBatch,
        _attributions: &[FlowAttribution],
        _device_identities: &[DeviceIdentityUpdate],
        _received_at_ms: u64,
    ) -> StorageResult<PersistDisposition> {
        Err(sqlite_traffic_removed_error("persist_classified_batch"))
    }

    fn device_evidence(
        &self,
        gateway_id: &str,
        mac: &[u8],
    ) -> StorageResult<Vec<DeviceEvidenceRecord>> {
        Self::device_evidence(self, gateway_id, mac).map_err(Into::into)
    }

    fn has_live_dns_observations(&self, min_at_ms: u64) -> StorageResult<bool> {
        Self::has_live_dns_observations(self, min_at_ms).map_err(Into::into)
    }

    fn resolve_domain(
        &self,
        gateway_id: &str,
        client_ip: &[u8],
        answer_ip: &[u8],
        at_ms: u64,
    ) -> StorageResult<Option<String>> {
        Self::resolve_domain(self, gateway_id, client_ip, answer_ip, at_ms).map_err(Into::into)
    }

    fn resolve_recent_domain(
        &self,
        gateway_id: &str,
        client_ip: &[u8],
        answer_ip: &[u8],
        at_ms: u64,
        not_before_ms: u64,
    ) -> StorageResult<Option<(String, u64)>> {
        Self::resolve_recent_domain(self, gateway_id, client_ip, answer_ip, at_ms, not_before_ms)
            .map_err(Into::into)
    }

    fn resolve_recent_domains(
        &self,
        gateway_id: &str,
        lookups: &[RecentDomainLookup<'_>],
    ) -> StorageResult<Vec<Option<(String, u64)>>> {
        Self::resolve_recent_domains(self, gateway_id, lookups).map_err(Into::into)
    }

    fn query_total_traffic(&self, _from_ms: u64, _to_ms: u64) -> StorageResult<Vec<TrafficTotal>> {
        Err(sqlite_traffic_removed_error("query_total_traffic"))
    }

    fn roll_up_hour_and_day(&mut self, _now_ms: u64) -> StorageResult<()> {
        Err(sqlite_traffic_removed_error("roll_up_hour_and_day"))
    }

    fn run_retention(&mut self, _now_ms: u64, _policy: RetentionPolicy) -> StorageResult<()> {
        Err(sqlite_traffic_removed_error("run_retention"))
    }

    fn active_flow_count(&self) -> StorageResult<i64> {
        Err(sqlite_traffic_removed_error("active_flow_count"))
    }

    fn unknown_ratio(&self, _since_ms: u64) -> StorageResult<f64> {
        Err(sqlite_traffic_removed_error("unknown_ratio"))
    }

    fn database_size_bytes(&self) -> StorageResult<i64> {
        Self::database_size_bytes(self).map_err(Into::into)
    }

    fn backend_name(&self) -> &'static str {
        "sqlite"
    }
}

fn record_ingest_batch(
    tx: &Transaction<'_>,
    batch: &TelemetryBatch,
    sequence: i64,
    received_at: i64,
) -> rusqlite::Result<bool> {
    Ok(tx
        .prepare_cached(
            "INSERT OR IGNORE INTO ingest_batches(gateway_id, boot_id, sequence, received_at)
         VALUES (?1, ?2, ?3, ?4)",
        )?
        .execute(params![
            batch.gateway_id,
            batch.boot_id,
            sequence,
            received_at
        ])?
        != 0)
}

fn persist_batch_metadata(
    tx: &Transaction<'_>,
    batch: &TelemetryBatch,
    attributions: &[FlowAttribution],
    device_identities: &[DeviceIdentityUpdate],
    received_at: i64,
    cleanup_due: bool,
) -> rusqlite::Result<()> {
    update_gateway(tx, batch, received_at)?;
    persist_devices(tx, batch, device_identities)?;
    if cleanup_due {
        expire_endpoint_evidence(tx, received_at)?;
    }
    persist_self_host_endpoint_evidence(tx, batch, attributions)?;
    persist_dns(tx, batch)
}

fn update_gateway(tx: &Transaction<'_>, batch: &TelemetryBatch, now: i64) -> rusqlite::Result<()> {
    const GATEWAY_HEARTBEAT_INTERVAL_MS: i64 = 5_000;
    let health = batch.health.as_ref();
    tx.prepare_cached(
        "UPDATE gateways SET agent_version = ?2, kernel_version = ?3,
            openwrt_version = ?4, status = 'online', last_seen = ?5 WHERE id = ?1
         AND (status IS NOT 'online' OR agent_version IS NOT ?2
              OR kernel_version IS NOT ?3 OR openwrt_version IS NOT ?4
              OR last_seen <= ?5 - ?6)",
    )?
    .execute(params![
        batch.gateway_id,
        batch.agent_version,
        health.map_or("", |value| value.kernel_version.as_str()),
        health.map_or("", |value| value.openwrt_version.as_str()),
        now,
        GATEWAY_HEARTBEAT_INTERVAL_MS,
    ])?;
    Ok(())
}

fn persist_devices(
    tx: &Transaction<'_>,
    batch: &TelemetryBatch,
    identities: &[DeviceIdentityUpdate],
) -> rusqlite::Result<()> {
    let mut identities_by_mac = HashMap::with_capacity(identities.len());
    for identity in identities {
        identities_by_mac
            .entry(identity.mac.as_slice())
            .or_insert(identity);
    }
    for device in &batch.device_observations {
        let seen = to_i64(device.last_seen_unix_ms);
        let identity = identities_by_mac.get(device.mac.as_slice()).copied();
        tx.prepare_cached(
            "INSERT INTO devices(
                gateway_id, mac, hostname, vendor, device_type, os_family, model,
                identity_confidence, vendor_confidence, device_type_confidence,
                os_confidence, model_confidence, private_mac,
                identity_evidence_json, first_seen, last_seen
             )
             VALUES (?1, ?2, NULLIF(?3, ''), ?4, ?5, ?6, ?7, COALESCE(?8, 'unknown'),
                     ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?15)
             ON CONFLICT(gateway_id, mac) DO UPDATE SET
               hostname = COALESCE(NULLIF(excluded.hostname, ''), devices.hostname),
               vendor = COALESCE(excluded.vendor, devices.vendor),
               device_type = COALESCE(excluded.device_type, devices.device_type),
               os_family = COALESCE(excluded.os_family, devices.os_family),
               model = COALESCE(excluded.model, devices.model),
               identity_confidence = excluded.identity_confidence,
               vendor_confidence = excluded.vendor_confidence,
               device_type_confidence = excluded.device_type_confidence,
               os_confidence = excluded.os_confidence,
               model_confidence = excluded.model_confidence,
               private_mac = excluded.private_mac,
               identity_evidence_json = excluded.identity_evidence_json,
               last_seen = MAX(devices.last_seen, excluded.last_seen)",
        )?
        .execute(params![
            batch.gateway_id,
            device.mac,
            device.hostname,
            identity.and_then(|value| value.vendor.as_deref()),
            identity.and_then(|value| value.device_type.as_deref()),
            identity.and_then(|value| value.os_family.as_deref()),
            identity.and_then(|value| value.model.as_deref()),
            identity.and_then(|value| value.confidence.as_deref()),
            identity.map_or(0.0, |value| value.vendor_confidence),
            identity.map_or(0.0, |value| value.device_type_confidence),
            identity.map_or(0.0, |value| value.os_confidence),
            identity.map_or(0.0, |value| value.model_confidence),
            identity.is_some_and(|value| value.private_mac),
            identity.map_or("[]", |value| value.evidence_json.as_str()),
            seen,
        ])?;
        let device_id: i64 = tx
            .prepare_cached("SELECT id FROM devices WHERE gateway_id = ?1 AND mac = ?2")?
            .query_row(params![batch.gateway_id, device.mac], |row| row.get(0))?;
        if let Some(ip_version) = ip_version(&device.ip) {
            tx.prepare_cached(
                "INSERT INTO device_addresses(device_id, ip, ip_version, first_seen, last_seen)
                 VALUES (?1, ?2, ?3, ?4, ?4)
                 ON CONFLICT(device_id, ip) DO UPDATE SET
                   last_seen = MAX(device_addresses.last_seen, excluded.last_seen)",
            )?
            .execute(params![device_id, device.ip, ip_version, seen])?;
        }
    }
    for identity in identities {
        persist_device_evidence(tx, &batch.gateway_id, &identity.mac, &identity.evidence)?;
    }
    Ok(())
}

fn expire_endpoint_evidence(tx: &Transaction<'_>, now: i64) -> rusqlite::Result<()> {
    tx.prepare_cached("DELETE FROM self_host_endpoint_evidence WHERE expires_at <= ?1")?
        .execute([now])?;
    tx.prepare_cached(
        "UPDATE device_addresses SET application_id=NULL, application_confidence=0,
            application_source=NULL, application_last_seen=NULL
         WHERE application_id IS NOT NULL
           AND NOT EXISTS (
             SELECT 1 FROM devices d JOIN self_host_endpoint_evidence e
               ON e.gateway_id=d.gateway_id AND e.ip=device_addresses.ip
             WHERE d.id=device_addresses.device_id)",
    )?
    .execute([])?;
    Ok(())
}

fn persist_self_host_endpoint_evidence(
    tx: &Transaction<'_>,
    batch: &TelemetryBatch,
    attributions: &[FlowAttribution],
) -> rusqlite::Result<()> {
    const EVIDENCE_TTL_MS: i64 = 24 * 60 * 60 * 1_000;
    let newest = batch
        .flows
        .iter()
        .map(|flow| to_i64(flow.last_seen_unix_ms))
        .max()
        .unwrap_or_else(|| to_i64(batch.sent_at));
    let mut affected = HashSet::<Vec<u8>>::new();
    for (index, flow) in batch.flows.iter().enumerate() {
        let Some(attribution) = attributions.get(index) else {
            continue;
        };
        if attribution_evidence_type(attribution, "self_host_shared_ip") {
            tx.prepare_cached(
                "DELETE FROM self_host_endpoint_evidence WHERE gateway_id=?1 AND ip=?2",
            )?
            .execute(params![batch.gateway_id, flow.remote_ip])?;
            affected.insert(flow.remote_ip.clone());
            continue;
        }
        if attribution.application_id == "unknown"
            || attribution.application_confidence < 0.9
            || matches!(flow.remote_port, 80 | 443)
            || !attribution_evidence_type(attribution, "self_host_application")
        {
            continue;
        }
        let observed_at = to_i64(flow.last_seen_unix_ms.max(batch.sent_at));
        let source = if attribution_evidence_type(attribution, "service_binding") {
            "service_binding"
        } else {
            "classifier"
        };
        tx.prepare_cached(
            "INSERT INTO self_host_endpoint_evidence(
                gateway_id, ip, protocol, port, application_id, confidence,
                source, last_seen, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(gateway_id, ip, protocol, port, application_id) DO UPDATE SET
               confidence = MAX(self_host_endpoint_evidence.confidence, excluded.confidence),
               source = excluded.source,
               last_seen = MAX(self_host_endpoint_evidence.last_seen, excluded.last_seen),
               expires_at = MAX(self_host_endpoint_evidence.expires_at, excluded.expires_at)",
        )?
        .execute(params![
            batch.gateway_id,
            flow.remote_ip,
            flow.protocol,
            flow.remote_port,
            attribution.application_id,
            attribution.application_confidence,
            source,
            observed_at,
            observed_at.saturating_add(EVIDENCE_TTL_MS),
        ])?;
        affected.insert(flow.remote_ip.clone());
    }
    refresh_self_host_addresses(tx, &batch.gateway_id, newest, affected)
}

fn refresh_self_host_addresses(
    tx: &Transaction<'_>,
    gateway_id: &str,
    newest: i64,
    affected: HashSet<Vec<u8>>,
) -> rusqlite::Result<()> {
    for ip in affected {
        let application_count: i64 = tx
            .prepare_cached(
                "SELECT COUNT(DISTINCT application_id) FROM self_host_endpoint_evidence
             WHERE gateway_id = ?1 AND ip = ?2 AND expires_at > ?3",
            )?
            .query_row(params![gateway_id, ip, newest], |row| row.get(0))?;
        if application_count == 1 {
            let (application_id, confidence, source, last_seen): (String, f64, String, i64) = tx
                .prepare_cached(
                    "SELECT application_id, MAX(confidence), MIN(source), MAX(last_seen)
                     FROM self_host_endpoint_evidence
                     WHERE gateway_id = ?1 AND ip = ?2 AND expires_at > ?3
                     GROUP BY application_id",
                )?
                .query_row(params![gateway_id, ip, newest], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                })?;
            tx.prepare_cached(
                "UPDATE device_addresses SET application_id=?1, application_confidence=?2,
                    application_source=?3, application_last_seen=?4
                 WHERE ip=?5 AND device_id IN (SELECT id FROM devices WHERE gateway_id=?6)",
            )?
            .execute(params![
                application_id,
                confidence,
                source,
                last_seen,
                ip,
                gateway_id
            ])?;
        } else {
            tx.prepare_cached(
                "UPDATE device_addresses SET application_id=NULL, application_confidence=0,
                    application_source=NULL, application_last_seen=NULL
                 WHERE ip=?1 AND device_id IN (SELECT id FROM devices WHERE gateway_id=?2)",
            )?
            .execute(params![ip, gateway_id])?;
        }
    }
    Ok(())
}

pub(crate) fn attribution_evidence_type(
    attribution: &FlowAttribution,
    evidence_type: &str,
) -> bool {
    if !attribution.evidence_json.contains(evidence_type) {
        return false;
    }
    serde_json::from_str::<serde_json::Value>(&attribution.evidence_json)
        .ok()
        .and_then(|value| value.as_array().cloned())
        .is_some_and(|items| {
            items.iter().any(|item| {
                item.get("type").and_then(serde_json::Value::as_str) == Some(evidence_type)
            })
        })
}

fn persist_device_evidence(
    tx: &Transaction<'_>,
    gateway_id: &str,
    mac: &[u8],
    evidence: &[DeviceEvidenceUpdate],
) -> rusqlite::Result<()> {
    for item in evidence {
        let observed_at = to_i64(item.observed_at);
        tx.prepare_cached(
            "INSERT INTO device_evidence(
                gateway_id, mac, source, field, value, confidence,
                first_seen, last_seen, hit_count, metadata_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, 1, ?8)
             ON CONFLICT(gateway_id, mac, source, field, value) DO UPDATE SET
               confidence = MAX(device_evidence.confidence, excluded.confidence),
               first_seen = MIN(device_evidence.first_seen, excluded.first_seen),
               last_seen = MAX(device_evidence.last_seen, excluded.last_seen),
               hit_count = device_evidence.hit_count + 1,
               metadata_json = CASE
                 WHEN excluded.metadata_json <> '{}' THEN excluded.metadata_json
                 ELSE device_evidence.metadata_json
               END",
        )?
        .execute(params![
            gateway_id,
            mac,
            item.source,
            item.field,
            item.value,
            item.confidence.clamp(0.0, 1.0),
            observed_at,
            item.metadata_json,
        ])?;
    }
    Ok(())
}

fn persist_dns(tx: &Transaction<'_>, batch: &TelemetryBatch) -> rusqlite::Result<()> {
    if batch.dns_observations.is_empty() {
        return Ok(());
    }
    let mut insert = tx.prepare_cached(
        "INSERT INTO dns_observations(
            gateway_id, client_ip, domain, answer_ip, record_type, ttl,
            observed_at, expires_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )?;
    for observation in &batch.dns_observations {
        let observed_at = to_i64(observation.observed_at_unix_ms);
        let ttl_ms = i64::from(observation.ttl_seconds).saturating_mul(1_000);
        insert.execute(params![
            batch.gateway_id,
            observation.client_ip,
            observation.domain,
            observation.answer_ip,
            observation.record_type,
            observation.ttl_seconds,
            observed_at,
            observed_at.saturating_add(ttl_ms),
        ])?;
    }
    Ok(())
}

fn ip_version(ip: &[u8]) -> Option<i64> {
    match ip.len() {
        4 => Some(4),
        16 => Some(6),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct DnsPruneBudget {
    total: i64,
    ttl: i64,
}

impl DnsPruneBudget {
    fn new(dns_days: u32, max_rows: usize) -> Self {
        let clamped = max_rows.max(if dns_days == 0 { 1 } else { 2 });
        let total = i64::try_from(clamped).unwrap_or(i64::MAX);
        let ttl = if dns_days == 0 {
            total
        } else {
            i64::try_from((clamped / 2).max(1)).unwrap_or(total)
        };
        Self { total, ttl }
    }

    fn age_limit(self, ttl_deleted: usize) -> i64 {
        self.total.saturating_sub(ttl_deleted as i64)
    }

    fn is_complete(self, dns_days: u32, ttl_deleted: usize, age_deleted: usize) -> bool {
        let ttl_complete = (ttl_deleted as i64) < self.ttl;
        let age_complete = dns_days == 0 || (age_deleted as i64) < self.age_limit(ttl_deleted);
        ttl_complete && age_complete
    }
}

#[cfg(test)]
mod dns_prune_budget_tests {
    use super::DnsPruneBudget;

    #[test]
    fn half_budget_ttl_exhaustion_is_never_reported_complete() {
        let budget = DnsPruneBudget::new(7, 10);
        assert_eq!(budget, DnsPruneBudget { total: 10, ttl: 5 });
        assert_eq!(budget.age_limit(5), 5);
        assert!(!budget.is_complete(7, 5, 0));
        assert!(budget.is_complete(7, 4, 5));
        assert!(!budget.is_complete(7, 4, 6));

        let ttl_only = DnsPruneBudget::new(0, 10);
        assert_eq!(ttl_only, DnsPruneBudget { total: 10, ttl: 10 });
        assert!(!ttl_only.is_complete(0, 10, 0));
        assert!(ttl_only.is_complete(0, 9, 0));
    }
}
