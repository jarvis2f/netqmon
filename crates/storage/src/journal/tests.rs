use super::*;
use tempfile::tempdir;

fn record(seq: u64) -> JournalRecord {
    JournalRecord {
        seq,
        ts_ms: -1_234_567,
        payload: vec![0, 255, 1],
    }
}

fn drain(reader: &mut JournalReader) -> Vec<JournalRecord> {
    std::iter::from_fn(|| reader.read_next().unwrap()).collect()
}

#[test]
fn append_and_read_roundtrip_preserves_seq_and_payload() {
    let dir = tempdir().unwrap();
    let next_segment = tempdir().unwrap();
    let records = [
        record(9),
        JournalRecord {
            seq: 10,
            ts_ms: 1_700_000_000_000,
            payload: Vec::new(),
        },
        record(11),
    ];
    assert_eq!(crc32(&[b"1234", b"56789"]), 0xCBF4_3926);

    let mut writer = JournalWriter::open(dir.path(), 9).unwrap();
    writer.append(records[0].clone()).unwrap();
    assert_eq!(writer.sealed_len(), 0);
    writer.sync().unwrap();
    assert_eq!(writer.sealed_len(), 27);
    drop(writer);

    // Supply a second segment so that lexical ordering would replay seq 10 first.
    let mut writer = JournalWriter::open(next_segment.path(), 10).unwrap();
    writer.append(records[1].clone()).unwrap();
    drop(writer);
    fs::rename(
        next_segment.path().join("journal-10.log"),
        dir.path().join("journal-10.log"),
    )
    .unwrap();
    let mut writer = JournalWriter::open(dir.path(), 11).unwrap();
    writer.append(records[2].clone()).unwrap();
    assert_eq!(writer.sealed_len(), 0);
    writer.sync().unwrap();
    assert_eq!(writer.sealed_len(), 51);
    drop(writer);

    let mut reader = JournalReader::open(dir.path()).unwrap();
    assert_eq!(drain(&mut reader), records);
    assert_eq!(reader.valid_len(), 51);
    assert_eq!(
        *reader.report(),
        RecoveryReport {
            records_read: 3,
            last_seq: Some(11),
            truncated_bytes: 0,
        }
    );
}

#[test]
fn torn_tail_is_truncated_and_reported() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("journal-20.log");
    for partial_len in [4, 26] {
        let mut writer = JournalWriter::open(dir.path(), 20).unwrap();
        writer.append(record(20)).unwrap();
        writer.sync().unwrap();
        let sealed_len = writer.sealed_len();
        writer.append(record(21)).unwrap();
        drop(writer);
        let torn_len = sealed_len + partial_len;
        OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(torn_len)
            .unwrap();

        let mut reader = JournalReader::open(dir.path()).unwrap();
        assert_eq!(drain(&mut reader), [record(20)]);
        assert_eq!(reader.valid_len(), sealed_len);
        assert_eq!(
            *reader.report(),
            RecoveryReport {
                records_read: 1,
                last_seq: Some(20),
                truncated_bytes: partial_len,
            }
        );
        assert_eq!(fs::metadata(&path).unwrap().len(), torn_len);
        drop(reader);

        assert!(JournalWriter::open(dir.path(), 22).is_err());
        assert_eq!(fs::metadata(&path).unwrap().len(), torn_len);
        let mut writer = JournalWriter::open(dir.path(), 21).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), sealed_len);
        writer.append(record(21)).unwrap();
        writer.sync().unwrap();
        drop(writer);
        let mut reader = JournalReader::open(dir.path()).unwrap();
        assert_eq!(drain(&mut reader), [record(20), record(21)]);
        assert_eq!(reader.report().truncated_bytes, 0);
        drop(reader);
        fs::remove_file(&path).unwrap();
    }
}

#[test]
fn corrupted_middle_frame_stops_reading_without_panic() {
    let dir = tempdir().unwrap();
    let mut writer = JournalWriter::open(dir.path(), 30).unwrap();
    writer.append(record(30)).unwrap();
    writer.sync().unwrap();
    let first_len = writer.sealed_len();
    writer.append(record(31)).unwrap();
    writer.append(record(32)).unwrap();
    writer.sync().unwrap();
    let original_len = writer.sealed_len();
    drop(writer);

    let path = dir.path().join("journal-30.log");
    let mut file = OpenOptions::new().write(true).open(&path).unwrap();
    // Modify a payload byte without touching framing or the following record.
    file.seek(SeekFrom::Start(
        first_len + HEADER_LEN + u64::from(RECORD_PREFIX_LEN),
    ))
    .unwrap();
    file.write_all(&[1]).unwrap();
    drop(file);

    let mut reader = JournalReader::open(dir.path()).unwrap();
    assert_eq!(drain(&mut reader), [record(30)]);
    assert_eq!(reader.read_next().unwrap(), None);
    assert_eq!(reader.valid_len(), first_len);
    assert_eq!(
        *reader.report(),
        RecoveryReport {
            records_read: 1,
            last_seq: Some(30),
            truncated_bytes: original_len - first_len,
        }
    );
    assert_eq!(
        JournalWriter::open(dir.path(), 31).err().unwrap().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(fs::metadata(path).unwrap().len(), original_len);
}

#[cfg(unix)]
#[test]
fn sync_survives_sigkill() {
    use std::io::BufRead;
    use std::os::unix::process::ExitStatusExt;
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    const CHILD_DIR: &str = "NETQMON_JOURNAL_SIGKILL_CHILD_DIR";
    const READY: &str = "netqmon journal sync complete";

    let records = [record(42), record(43)];
    if let Some(path) = std::env::var_os(CHILD_DIR) {
        let mut writer = JournalWriter::open(Path::new(&path), 42).unwrap();
        for entry in &records {
            writer.append(entry.clone()).unwrap();
        }
        writer.sync().unwrap();
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "\n{READY}").unwrap();
        stdout.flush().unwrap();
        drop(stdout);
        // The parent holds the other end open until SIGKILL. If it exits early,
        // EOF releases this reader without leaving a hung child.
        let _ = io::stdin().read_exact(&mut [0]);
        return;
    }

    let dir = tempdir().unwrap();
    let test = format!(
        "{}::sync_survives_sigkill",
        module_path!().split_once("::").unwrap().1
    );
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &test, "--nocapture"])
        .env(CHILD_DIR, dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (sender, receiver) = mpsc::channel();
    let output = thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            if line.is_ok_and(|line| line == READY) {
                let _ = sender.send(());
                break;
            }
        }
    });
    let ready = receiver.recv_timeout(Duration::from_secs(10));
    let killed = child.kill();
    let status = child.wait().unwrap();
    output.join().unwrap();
    ready.expect("journal child did not signal sync completion");
    killed.unwrap();
    assert_eq!(status.signal(), Some(9));

    let mut reader = JournalReader::open(dir.path()).unwrap();
    assert_eq!(drain(&mut reader), records);
    assert_eq!(
        *reader.report(),
        RecoveryReport {
            records_read: 2,
            last_seq: Some(43),
            truncated_bytes: 0,
        }
    );
}

#[test]
fn non_contiguous_seq_is_rejected() {
    let dir = tempdir().unwrap();
    let mut writer = JournalWriter::open(dir.path(), u64::MAX - 1).unwrap();
    for unexpected in [u64::MAX, 0] {
        assert_eq!(
            writer.append(record(unexpected)).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
    writer.append(record(u64::MAX - 1)).unwrap();
    assert!(writer.append(record(u64::MAX - 1)).is_err());
    writer.append(record(u64::MAX)).unwrap();
    assert!(writer.append(record(0)).is_err());
    writer.sync().unwrap();
    drop(writer);
    assert!(JournalWriter::open(dir.path(), 0).is_err());

    let mut reader = JournalReader::open(dir.path()).unwrap();
    assert_eq!(drain(&mut reader), [record(u64::MAX - 1), record(u64::MAX)]);
    assert_eq!(reader.report().truncated_bytes, 0);
}

fn compressible_record(seq: u64) -> JournalRecord {
    JournalRecord {
        payload: br#"{"traffic":"example"}"#.repeat(512),
        ..record(seq)
    }
}

#[test]
fn compressed_frame_recovers_and_repairs_incomplete_tail() {
    let dir = tempdir().unwrap();
    let first = compressible_record(0);
    let mut writer = JournalWriter::open(dir.path(), 0).unwrap();
    writer.append(&first).unwrap();
    writer.sync().unwrap();
    let prefix = writer.sealed_len();
    assert!(prefix < first.payload.len() as u64);
    writer.append(compressible_record(1)).unwrap();
    drop(writer);

    let path = dir.path().join("journal-0.log");
    let bytes = fs::read(&path).unwrap();
    assert_eq!(&bytes[..4], &COMPRESSED_MARKER);
    assert_eq!(
        drain(&mut JournalReader::open(dir.path()).unwrap()),
        [first.clone(), compressible_record(1)]
    );
    for truncated_len in [prefix + 9, bytes.len() as u64 - 1] {
        fs::write(&path, &bytes[..truncated_len as usize]).unwrap();
        let mut reader = JournalReader::open(dir.path()).unwrap();
        assert_eq!(drain(&mut reader), [first.clone()]);
        assert_eq!(reader.report().truncated_bytes, truncated_len - prefix);
        assert_eq!(
            JournalWriter::open(dir.path(), 1).unwrap().written_len(),
            prefix
        );
        assert_eq!(fs::metadata(&path).unwrap().len(), prefix);
    }
}

#[test]
fn compressed_frame_crc_detects_corruption() {
    let dir = tempdir().unwrap();
    let mut writer = JournalWriter::open(dir.path(), 0).unwrap();
    writer.append(compressible_record(0)).unwrap();
    writer.sync().unwrap();
    drop(writer);

    let path = dir.path().join("journal-0.log");
    let mut bytes = fs::read(&path).unwrap();
    // Change the timestamp while leaving the Zstd frame intact.
    bytes[20] ^= 1;
    fs::write(path, &bytes).unwrap();
    let mut reader = JournalReader::open(dir.path()).unwrap();
    assert!(drain(&mut reader).is_empty());
    assert_eq!(reader.report().truncated_bytes, bytes.len() as u64);
    assert_eq!(
        JournalWriter::open(dir.path(), 0).err().unwrap().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn legacy_and_compressed_frames_replay_in_the_same_segment() {
    let dir = tempdir().unwrap();
    let records = [record(0), compressible_record(1), record(2)];
    // Hand-built original-format fixture, independent of the current writer.
    let mut legacy = vec![19, 0, 0, 0];
    let mut body = 0u64.to_le_bytes().to_vec();
    body.extend_from_slice(&(-1_234_567i64).to_le_bytes());
    body.extend_from_slice(&[0, 255, 1]);
    legacy.extend_from_slice(&crc32(&[&body]).to_le_bytes());
    legacy.extend_from_slice(&body);
    let legacy_len = legacy.len();
    fs::write(dir.path().join("journal-0.log"), legacy).unwrap();

    let mut writer = JournalWriter::open(dir.path(), 1).unwrap();
    writer.append(&records[1]).unwrap();
    writer.sync().unwrap();
    drop(writer);

    let mut writer = JournalWriter::open(dir.path(), 2).unwrap();
    writer.append(&records[2]).unwrap();
    writer.sync().unwrap();
    let bytes = fs::read(dir.path().join("journal-0.log")).unwrap();
    assert_eq!(&bytes[legacy_len..legacy_len + 4], &COMPRESSED_MARKER);
    assert_eq!(
        drain(&mut JournalReader::open(dir.path()).unwrap()),
        records
    );
}

#[test]
fn compressed_frame_rejects_invalid_zstd_even_with_valid_crc() {
    let dir = tempdir().unwrap();
    let mut writer = JournalWriter::open(dir.path(), 0).unwrap();
    writer.append(compressible_record(0)).unwrap();
    writer.sync().unwrap();
    drop(writer);

    let path = dir.path().join("journal-0.log");
    let mut bytes = fs::read(&path).unwrap();
    bytes[28] ^= 1; // Zstd magic
    let crc = crc32(&[&bytes[..4], &bytes[8..]]);
    bytes[4..8].copy_from_slice(&crc.to_le_bytes());
    fs::write(path, &bytes).unwrap();
    let mut reader = JournalReader::open(dir.path()).unwrap();
    assert!(drain(&mut reader).is_empty());
    assert!(reader.damage == Some(Damage::Corrupt));
}

#[test]
fn compression_keeps_ineligible_or_incompressible_records_in_original_format() {
    for payload in [
        vec![b'x'; 63],
        (0..64).collect(),
        vec![b'x'; MAX_COMPRESSED_INPUT + 1],
    ] {
        let dir = tempdir().unwrap();
        let mut writer = JournalWriter::open(dir.path(), 0).unwrap();
        let record = JournalRecord {
            payload,
            ..record(0)
        };
        writer.append(&record).unwrap();
        writer.sync().unwrap();
        let bytes = fs::read(dir.path().join("journal-0.log")).unwrap();
        assert_eq!(
            &bytes[..4],
            &(16 + record.payload.len() as u32).to_le_bytes()
        );
        assert_eq!(writer.sealed_len(), 24 + record.payload.len() as u64);
        assert_eq!(
            drain(&mut JournalReader::open(dir.path()).unwrap()),
            [record]
        );
    }
}
