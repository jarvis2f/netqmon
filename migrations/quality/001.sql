CREATE TABLE IF NOT EXISTS quality_schema_migrations(version INTEGER PRIMARY KEY);
CREATE TABLE quality_streams(
 gateway_id TEXT NOT NULL, stream_id TEXT NOT NULL, highwater BLOB NOT NULL,
 ingested_at INTEGER NOT NULL, PRIMARY KEY(gateway_id,stream_id)
) WITHOUT ROWID;
CREATE TABLE quality_receipts(
 gateway_id TEXT NOT NULL, stream_id TEXT NOT NULL, sequence BLOB NOT NULL,
 digest BLOB NOT NULL, license_filtered INTEGER NOT NULL, ingested_at INTEGER NOT NULL,
 PRIMARY KEY(gateway_id,stream_id,sequence)
) WITHOUT ROWID;
CREATE INDEX quality_receipt_age ON quality_receipts(ingested_at);

CREATE TABLE quality_bucket(
 gateway_id TEXT NOT NULL, dimension TEXT NOT NULL, deep INTEGER NOT NULL,
 width_ms INTEGER NOT NULL, at_ms INTEGER NOT NULL,
 id TEXT NOT NULL, method TEXT NOT NULL, family TEXT NOT NULL, path TEXT NOT NULL,
 config_revision TEXT NOT NULL, stats TEXT NOT NULL, latest_observed_at INTEGER NOT NULL,
 ingested_at INTEGER NOT NULL,
 PRIMARY KEY(gateway_id,dimension,deep,width_ms,at_ms,id,method,family,path,config_revision)
) WITHOUT ROWID;
CREATE INDEX quality_age ON quality_bucket(dimension,width_ms,at_ms);
CREATE VIEW quality_windows_10s AS SELECT *,
 json_extract(stats,'$.attempts') attempts, json_extract(stats,'$.successes') successes,
 json_extract(stats,'$.timeouts') timeouts, json_extract(stats,'$.latency_sum_us') latency_sum_us,
 json_extract(stats,'$.latency_count') latency_count, json_extract(stats,'$.histogram') histogram,
 json_extract(stats,'$.rx_sum') / (1.0 * json_extract(stats,'$.rx_count')) rx_bps,
 json_extract(stats,'$.tx_sum') / (1.0 * json_extract(stats,'$.tx_count')) tx_bps,
 json_extract(stats,'$.drops') drops, json_extract(stats,'$.backlog_bytes') backlog_bytes
 FROM quality_bucket WHERE width_ms=10000;

CREATE TABLE quality_attribution_pending(
 gateway_id TEXT NOT NULL, stream_id TEXT NOT NULL, quality_flow_id TEXT NOT NULL,
 sequence BLOB NOT NULL, ordinal INTEGER NOT NULL, observed_at INTEGER NOT NULL,
 revision BLOB NOT NULL, client_id TEXT NOT NULL, application_id TEXT NOT NULL,
 contribution TEXT NOT NULL, size_bytes INTEGER NOT NULL,
 UNIQUE(gateway_id,stream_id,quality_flow_id,sequence,ordinal)
);
CREATE INDEX quality_pending_age ON quality_attribution_pending(observed_at);
CREATE TABLE quality_pending_budget(
 singleton INTEGER PRIMARY KEY CHECK(singleton=1), entries INTEGER NOT NULL, bytes INTEGER NOT NULL
);
INSERT INTO quality_pending_budget VALUES(1,0,0);
CREATE TRIGGER quality_pending_add AFTER INSERT ON quality_attribution_pending BEGIN
 UPDATE quality_pending_budget SET entries=entries+1, bytes=bytes+new.size_bytes;
END;
CREATE TRIGGER quality_pending_remove AFTER DELETE ON quality_attribution_pending BEGIN
 UPDATE quality_pending_budget SET entries=entries-1, bytes=bytes-old.size_bytes;
END;
INSERT INTO quality_schema_migrations VALUES(1);
CREATE TABLE quality_flow_links(
 gateway_id TEXT NOT NULL, stream_id TEXT NOT NULL, quality_flow_id TEXT NOT NULL,
 flow_key BLOB NOT NULL, first_seen_ns BLOB NOT NULL, generation BLOB NOT NULL,
 observed_at INTEGER NOT NULL, PRIMARY KEY(gateway_id,stream_id,quality_flow_id)
) WITHOUT ROWID;
CREATE INDEX quality_link_match ON quality_flow_links(gateway_id,flow_key,first_seen_ns,generation);
CREATE INDEX quality_link_age ON quality_flow_links(observed_at);

CREATE VIEW quality_targets AS
 SELECT gateway_id,id AS target_id,method,family,path,config_revision,
        max(latest_observed_at) AS latest_observed_at
 FROM quality_bucket WHERE dimension='target' AND width_ms=3600000
 GROUP BY gateway_id,id,method,family,path,config_revision;
