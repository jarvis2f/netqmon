use super::*;

use fs2::FileExt;
use std::fs::{File, OpenOptions};

fn archive_with_snapshot() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    manifest::commit(dir.path(), &Manifest::new(1, vec![])).unwrap();
    dir
}

fn hold_archive_lock(dir: &Path) -> File {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(".archive.lock"))
        .unwrap();
    file.try_lock_exclusive().unwrap();
    file
}

#[test]
fn pin_query_snapshot_waits_for_brief_archive_lock_contention() {
    let dir = archive_with_snapshot();
    let held = hold_archive_lock(dir.path());
    let releaser = thread::spawn(move || {
        thread::sleep(Duration::from_millis(20));
        drop(held);
    });

    let snapshot = pin_query_snapshot(dir.path(), Instant::now() + Duration::from_secs(2))
        .expect("brief archive lock contention should clear within the contention window");
    releaser.join().unwrap();
    assert_eq!(snapshot.unwrap().manifest.generation, 1);
}

#[test]
fn pin_query_snapshot_reports_busy_when_archive_lock_outlasts_contention_window() {
    let dir = archive_with_snapshot();
    let _held = hold_archive_lock(dir.path());
    let started = Instant::now();
    let result = pin_query_snapshot(dir.path(), Instant::now() + Duration::from_secs(2));
    let waited = started.elapsed();
    assert!(
        matches!(result, Err(QueryError::Busy)),
        "expected Busy while the archive lock stays held"
    );
    assert!(
        waited >= Duration::from_millis(40),
        "Busy returned before the contention window elapsed: {waited:?}"
    );
    assert!(
        waited < Duration::from_secs(1),
        "Busy should not wait for the full query deadline: {waited:?}"
    );
}

#[test]
fn pin_query_snapshot_reports_timed_out_for_shorter_query_deadline() {
    let dir = archive_with_snapshot();
    let _held = hold_archive_lock(dir.path());
    let result = pin_query_snapshot(dir.path(), Instant::now() + Duration::from_millis(10));
    assert!(
        matches!(result, Err(QueryError::TimedOut)),
        "expected TimedOut when the existing query deadline is shorter than contention"
    );
}

#[test]
fn pin_query_snapshot_preserves_non_contention_io_errors() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing-archive");
    let result = pin_query_snapshot(&missing, Instant::now() + Duration::from_secs(2));
    let Err(error) = result else {
        panic!("missing archive directory must fail");
    };
    match error {
        QueryError::Io(error) => assert_eq!(error.kind(), std::io::ErrorKind::NotFound),
        other => panic!("expected preserved Io error, got {other:?}"),
    }
}

#[test]
fn pin_query_snapshot_is_reusable_after_archive_lock_release() {
    let dir = archive_with_snapshot();
    let held = hold_archive_lock(dir.path());
    let busy = pin_query_snapshot(dir.path(), Instant::now() + Duration::from_secs(2));
    assert!(
        matches!(busy, Err(QueryError::Busy)),
        "expected Busy while the archive lock is held"
    );
    drop(held);

    let first = pin_query_snapshot(dir.path(), Instant::now() + Duration::from_secs(2))
        .expect("pin should succeed after releasing the archive lock")
        .unwrap();
    let second = pin_query_snapshot(dir.path(), Instant::now() + Duration::from_secs(2))
        .expect("pin should remain reusable after releasing the archive lock")
        .unwrap();
    assert_eq!(first.manifest.generation, 1);
    assert_eq!(second.manifest.generation, 1);
}

#[test]
fn query_engine_recovers_after_archive_lock_release() {
    let (_dir, mut backend) = setup();
    append(&mut backend, 1, DAY, 40);
    let archive = backend.query_state().unwrap().0.to_path_buf();
    let held = hold_archive_lock(&archive);
    let engine = QueryEngine::new(QueryLimits::default()).unwrap();
    let request = plan(DAY, DAY + HOUR);

    let error = engine.execute(&backend, request).unwrap_err();
    assert!(
        matches!(error, QueryError::Busy),
        "expected Busy while the archive lock is held"
    );
    drop(held);

    let result = engine.execute(&backend, request).unwrap();
    assert_eq!(result.rows[0].upload_bytes, 40);
}
