use mimalloc::MiMalloc;

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(feature = "memory-sim")]
    eprintln!(
        "WARNING: netqmon-collector built with memory-sim: storage fsync barriers are disabled; not for production"
    );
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
