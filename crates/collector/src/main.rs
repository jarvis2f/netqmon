use mimalloc::MiMalloc;

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() == Some(std::ffi::OsStr::new("quality-backup")) {
        let (Some(source), Some(destination), None) = (args.next(), args.next(), args.next())
        else {
            return Err("usage: netqmon-collector quality-backup SOURCE DESTINATION".into());
        };
        netqmon_storage::quality::QualityStore::backup_existing(
            std::path::Path::new(&source),
            std::path::Path::new(&destination),
        )?;
        return Ok(());
    }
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
