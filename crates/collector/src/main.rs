use mimalloc::MiMalloc;

/// The controller churns multi-megabyte buffers (checkpoint JSON, Parquet
/// parts, archive compaction) on worker threads. glibc keeps the high-water
/// mark of those freed buffers in per-thread arenas, so RSS grows with
/// allocation history instead of live data. mimalloc decommits freed segments
/// promptly, keeping RSS close to live memory.
#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Pin the glibc thresholds for the C libraries that still use malloc
    // (SQLite, libndpi) before any worker thread starts.
    netqmon_collector::tune_allocator();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(async_main())
}

async fn async_main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();
    netqmon_collector::run_from_env().await
}
