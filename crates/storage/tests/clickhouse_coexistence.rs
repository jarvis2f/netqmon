use netqmon_protocol::v1::TelemetryBatch;
use netqmon_storage::{
    ClickHouseClient, ClickHouseConfig, ClickHouseStorage, PersistDisposition, Storage,
    StorageBackend, StorageResult, TrafficTotal,
};

#[test]
fn clickhouse_public_api_surface_is_unchanged() {
    let _: fn(ClickHouseConfig) -> StorageResult<ClickHouseStorage> = ClickHouseStorage::open;
    let _: fn(&ClickHouseStorage) -> &ClickHouseClient = ClickHouseStorage::client;
    let _: fn(ClickHouseStorage) -> Storage = Storage::ClickHouse;
    let _: fn(ClickHouseStorage) -> Storage = Storage::clickhouse;
    let _: fn(&Storage) -> Option<&ClickHouseStorage> = Storage::clickhouse_storage;
    let _: fn(&mut Storage) -> Option<&mut ClickHouseStorage> = Storage::clickhouse_storage_mut;

    let _: fn(&mut ClickHouseStorage, &TelemetryBatch, u64) -> StorageResult<PersistDisposition> =
        <ClickHouseStorage as StorageBackend>::persist_batch;
    let _: fn(&ClickHouseStorage, u64, u64) -> StorageResult<Vec<TrafficTotal>> =
        <ClickHouseStorage as StorageBackend>::query_total_traffic;
    let _: fn(&mut ClickHouseStorage, u64) -> StorageResult<()> =
        <ClickHouseStorage as StorageBackend>::roll_up_hour_and_day;

    let config = ClickHouseConfig::default();
    assert_eq!(config.url, "http://127.0.0.1:8123");
    assert_eq!(config.database, "default");
}
