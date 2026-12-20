#![forbid(unsafe_code)]

use anyhow::{Result, ensure};
use rusqlite::{Connection, backup::Backup, params};
use serde_json::json;
use std::{
    fs,
    path::Path,
    time::{Duration, Instant},
};

const MIB: u64 = 1 << 20;
const LIMIT: u64 = 256 * MIB;

fn sizes(dir: &Path) -> Result<[u64; 3]> {
    let len =
        |suffix: &str| fs::metadata(dir.join(format!("quality.sqlite3{suffix}"))).map(|m| m.len());
    let files = [len("")?, len("-wal")?, len("-shm")?];
    ensure!(
        files.iter().sum::<u64>() <= LIMIT,
        "physical budget exceeded: {files:?}"
    );
    Ok(files)
}

fn checkpoint(db: &Connection, sql: &str) -> Result<[i64; 3]> {
    Ok(db.query_row(sql, [], |r| Ok([r.get(0)?, r.get(1)?, r.get(2)?]))?)
}

fn totals(db: &Connection) -> Result<[i64; 3]> {
    Ok(db.query_row(
        "SELECT count(*), sum(samples), sum(series > 0) FROM buckets",
        [],
        |r| Ok([r.get(0)?, r.get(1)?, r.get(2)?]),
    )?)
}

fn main() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let path = dir.join("quality.sqlite3");
    let db = Connection::open(&path)?;
    db.busy_timeout(Duration::ZERO)?;
    db.execute_batch(
        "
        PRAGMA page_size=4096;
        PRAGMA auto_vacuum=INCREMENTAL;
        PRAGMA journal_mode=WAL;
        PRAGMA wal_autocheckpoint=0;
        CREATE TABLE buckets (
            width_s INTEGER, start_s INTEGER, series INTEGER, samples INTEGER, histogram BLOB,
            PRIMARY KEY(width_s,start_s,series)
        ) WITHOUT ROWID;
        CREATE TABLE health (generation INTEGER);
        INSERT INTO health VALUES (0);",
    )?;

    let mut rows = 0;
    for (width, days, first, last) in [
        (10, 1, 0, 0),
        (60, 7, 0, 0),
        (900, 30, 0, 0),
        (3600, 90, 0, 0),
        (60, 1, 1, 64),
        (900, 7, 1, 64),
        (3600, 30, 1, 64),
    ] {
        let periods = days * 86400 / width;
        rows += db.execute(
            "
            WITH RECURSIVE
              times(t) AS (VALUES(0) UNION ALL SELECT t+1 FROM times WHERE t+1 < ?1),
              keys(k) AS (VALUES(?2) UNION ALL SELECT k+1 FROM keys WHERE k < ?3)
            INSERT INTO buckets SELECT ?4,-t*?4,k,0,zeroblob(160) FROM times CROSS JOIN keys",
            params![periods, first, last, width],
        )?;
        sizes(dir)?;
        ensure!(checkpoint(&db, "PRAGMA wal_checkpoint(TRUNCATE)")?[0] == 0);
    }
    let initial = sizes(dir)?;
    let logical: i64 = db.query_row(
        "SELECT page_count * page_size FROM pragma_page_count, pragma_page_size",
        [],
        |r| r.get(0),
    )?;
    ensure!(u64::try_from(logical)? == initial[0]);
    let reader = Connection::open(&path)?;
    reader.execute_batch("BEGIN")?;
    let before = totals(&reader)?;
    ensure!(before[0] == rows as i64);

    // Revisit existing pages so the pinned WAL grows without increasing the main DB.
    let mut events = Vec::new();
    let mut evicted = 0;
    let mut restricted = false;
    let mut updates = 0;
    let mut detail_at_cutoff = None;
    let detail_samples = || {
        db.query_row("SELECT sum(samples) FROM buckets WHERE series>0", [], |r| {
            r.get::<_, i64>(0)
        })
    };
    for _ in 0..1024 {
        let files = sizes(dir)?;
        let bytes = files.iter().sum::<u64>();
        if bytes >= 248 * MIB {
            events.push(json!({"state":"stop_metrics","files":files}));
            break;
        }
        if bytes >= 232 * MIB && !restricted {
            let restart = checkpoint(&db, "PRAGMA wal_checkpoint(RESTART)")?;
            ensure!(restart[0] == 1, "expected a pinned reader");
            events.push(json!({"state":"basic_only","files":files,"restart":restart}));
            detail_at_cutoff = Some(detail_samples()?);
            restricted = true;
            continue;
        }
        if bytes >= 192 * MIB && evicted == 0 {
            let start = Instant::now();
            evicted = db.execute(
                "DELETE FROM buckets WHERE (width_s,start_s,series) IN
                (SELECT width_s,start_s,series FROM buckets WHERE width_s=60 AND series>0
                 ORDER BY start_s,series LIMIT 500)",
                [],
            )?;
            let elapsed = start.elapsed();
            ensure!(evicted == 500);
            ensure!(
                elapsed <= Duration::from_millis(20),
                "eviction over budget: {elapsed:?}"
            );
            sizes(dir)?;
            db.execute_batch("PRAGMA incremental_vacuum(256)")?;
            let passive = checkpoint(&db, "PRAGMA wal_checkpoint(PASSIVE)")?;
            events.push(json!({"state":"evict","files":files,"passive":passive,
                "delete_us":elapsed.as_micros(),"within_20ms":elapsed <= Duration::from_millis(20)}));
            continue;
        }
        updates += db.execute(
            "UPDATE buckets SET samples=samples+1
            WHERE width_s=10 OR (?1 AND width_s=60 AND start_s>=-600 AND series>0)",
            [!restricted],
        )?;
    }
    ensure!(
        events.len() == 3 && restricted && evicted == 500,
        "pressure sequence incomplete"
    );
    ensure!(
        Some(detail_samples()?) == detail_at_cutoff,
        "detail writes continued"
    );
    db.execute("UPDATE health SET generation=1", [])?;
    let after_health = sizes(dir)?;
    ensure!(totals(&reader)? == before);
    let expected = totals(&db)?;
    ensure!(expected == [before[0] - 500, updates as i64, before[2] - 500]);

    let backup_path = dir.join("backup.sqlite3");
    {
        let mut dest = Connection::open(&backup_path)?;
        Backup::new(&db, &mut dest)?.run_to_completion(256, Duration::from_millis(1), None)?;
    }
    reader.execute_batch("ROLLBACK")?;
    ensure!(checkpoint(&db, "PRAGMA wal_checkpoint(TRUNCATE)")?[0] == 0);
    let recovered = sizes(dir)?;
    ensure!(recovered[1] == 0 && recovered.iter().sum::<u64>() < 192 * MIB);
    drop(reader);
    drop(db);
    for file in [path, backup_path] {
        let reopened = Connection::open(file)?;
        let check: String = reopened.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
        ensure!(check == "ok" && totals(&reopened)? == expected);
        ensure!(
            reopened.query_row("SELECT generation FROM health", [], |r| r.get::<_, i64>(0))? == 1
        );
    }
    println!(
        "{}",
        json!({"sqlite":rusqlite::version(),"rows":rows,"logical_bytes":logical,
        "file_order":["main","wal","shm"],"initial":initial,"events":events,"after_health":after_health,
        "recovered":recovered,"backup_reopened":true,"totals":expected})
    );
    Ok(())
}
