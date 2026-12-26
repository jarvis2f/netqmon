//! Append-only journal for a single writer. Recovery requires a stable directory
//! and segment contents. The caller owns segment rotation and retention.
//!
//! Each frame is `[body length: u32 LE][CRC-32: u32 LE][body]`.
//! A zero length marks a compressed frame. Its CRC is followed by the actual
//! body length (u32 LE), then the body with a Zstd frame as its payload.
//! For compressed frames the CRC also covers the zero marker and actual length.
//! The body is `[seq: u64 LE][ts_ms: i64 LE][payload bytes]` and the CRC covers it all.

use std::borrow::Borrow;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const HEADER_LEN: u64 = 8;
const RECORD_PREFIX_LEN: u32 = 16;
const MAX_COMPRESSED_INPUT: usize = 1024 * 1024;
const COMPRESSED_MARKER: [u8; 4] = [0; 4];

struct Compression {
    compressor: zstd::bulk::Compressor<'static>,
    buffer: Vec<u8>,
}

impl Compression {
    fn new() -> io::Result<Self> {
        Ok(Self {
            compressor: zstd::bulk::Compressor::new(1)?,
            buffer: Vec::new(),
        })
    }

    fn encode<'a>(&'a mut self, raw: &'a [u8]) -> io::Result<(&'a [u8], bool)> {
        if !(64..=MAX_COMPRESSED_INPUT).contains(&raw.len()) {
            return Ok((raw, false));
        }
        self.buffer.clear();
        self.buffer
            .reserve(zstd::zstd_safe::compress_bound(raw.len()));
        self.compressor.compress_to_buffer(raw, &mut self.buffer)?;
        if self.buffer.len() + 4 < raw.len() {
            Ok((&self.buffer, true))
        } else {
            Ok((raw, false))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalRecord {
    pub seq: u64,
    pub ts_ms: i64,
    pub payload: Vec<u8>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    pub records_read: u64,
    pub last_seq: Option<u64>,
    /// Bytes outside the valid prefix, including any later segments.
    pub truncated_bytes: u64,
}

pub struct JournalWriter {
    file: File,
    directory: File,
    next_seq: Option<u64>,
    written_len: u64,
    sealed_len: u64,
    io_failed: bool,
    compression: Compression,
}

impl JournalWriter {
    /// Create the first segment or resume the last segment at `next_seq`.
    /// The journal directory must already exist and have a durable parent entry.
    #[cfg(test)]
    pub fn open(dir: &Path, next_seq: u64) -> io::Result<Self> {
        let compression = Compression::new()?;
        let directory = File::open(dir)?;
        let mut reader = JournalReader::open(dir)?;
        while reader.read_next()?.is_some() {}

        let (file, written_len) = if let Some(segment) = reader.segments.last() {
            let can_repair = reader.damage == Some(Damage::Incomplete)
                && reader.segment_index + 1 == reader.segments.len()
                && segment.last_seq.is_none();
            if reader.damage.is_some() && !can_repair {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "journal contains damage outside a repairable incomplete tail",
                ));
            }

            let expected = match reader.report.last_seq {
                Some(seq) => seq.checked_add(1),
                None => Some(segment.first_seq),
            };
            check_seq(expected, next_seq)?;
            if segment.last_seq.is_some() {
                let file = OpenOptions::new()
                    .append(true)
                    .create_new(true)
                    .open(dir.join(format!("journal-{next_seq}.log")))?;
                return Ok(Self {
                    file,
                    directory,
                    next_seq: Some(next_seq),
                    written_len: 0,
                    sealed_len: 0,
                    io_failed: false,
                    compression,
                });
            }
            let file = OpenOptions::new().append(true).open(&segment.path)?;
            if can_repair {
                file.set_len(reader.valid_len())?;
            }
            (file, reader.valid_len())
        } else {
            let file = OpenOptions::new()
                .append(true)
                .create_new(true)
                .open(dir.join(format!("journal-{next_seq}.log")))?;
            (file, 0)
        };

        Ok(Self {
            file,
            directory,
            next_seq: Some(next_seq),
            written_len,
            sealed_len: 0,
            io_failed: false,
            compression,
        })
    }

    pub fn append(&mut self, record: impl Borrow<JournalRecord>) -> io::Result<()> {
        self.check_write_status()?;
        let JournalRecord {
            seq,
            ts_ms,
            payload,
        } = record.borrow();
        check_seq(self.next_seq, *seq)?;
        let (payload, compressed) = self.compression.encode(payload)?;
        let len = u32::try_from(payload.len())
            .ok()
            .and_then(|len| len.checked_add(RECORD_PREFIX_LEN))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "journal record too large")
            })?;

        let seq_bytes = seq.to_le_bytes();
        let ts_ms_bytes = ts_ms.to_le_bytes();
        let len_bytes = len.to_le_bytes();
        let mut header = [0; 28];
        let (body_offset, crc) = if compressed {
            header[8..12].copy_from_slice(&len_bytes);
            (
                12,
                crc32(&[
                    &COMPRESSED_MARKER,
                    &len_bytes,
                    &seq_bytes,
                    &ts_ms_bytes,
                    payload,
                ]),
            )
        } else {
            header[0..4].copy_from_slice(&len_bytes);
            (8, crc32(&[&seq_bytes, &ts_ms_bytes, payload]))
        };
        header[4..8].copy_from_slice(&crc.to_le_bytes());
        header[body_offset..body_offset + 8].copy_from_slice(&seq_bytes);
        header[body_offset + 8..body_offset + 16].copy_from_slice(&ts_ms_bytes);

        let header_len = body_offset + 16;
        let result = if payload.len() <= 4096 - header_len {
            let mut combined = [0u8; 4096];
            combined[..header_len].copy_from_slice(&header[..header_len]);
            combined[header_len..header_len + payload.len()].copy_from_slice(payload);
            self.file.write_all(&combined[..header_len + payload.len()])
        } else {
            self.file
                .write_all(&header[..header_len])
                .and_then(|()| self.file.write_all(payload))
        };
        if let Err(err) = result {
            self.io_failed = true;
            return Err(err);
        }
        self.written_len += body_offset as u64 + u64::from(len);
        self.next_seq = seq.checked_add(1);
        Ok(())
    }

    /// Resume a single segment after the caller has validated its committed prefix.
    pub(crate) fn resume_segment(
        path: &Path,
        directory: &Path,
        len: u64,
        next_seq: Option<u64>,
    ) -> io::Result<Self> {
        let compression = Compression::new()?;
        let directory = File::open(directory)?;
        let file = OpenOptions::new()
            .append(true)
            .create(len == 0)
            .open(path)?;
        let actual_len = file.metadata()?.len();
        if actual_len < len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing committed journal bytes",
            ));
        }
        if actual_len > len {
            file.set_len(len)?;
        }
        Ok(Self {
            file,
            directory,
            next_seq,
            written_len: len,
            sealed_len: 0,
            io_failed: false,
            compression,
        })
    }

    pub(crate) fn written_len(&self) -> u64 {
        self.written_len
    }

    pub(crate) fn next_seq(&self) -> Option<u64> {
        self.next_seq
    }

    /// Seal the active segment through the last successful append. Linux uses
    /// `fsync` for both handles. Rust on macOS uses `F_FULLFSYNC` for `sync_all`.
    /// Filesystems that reject directory synchronization return an error.
    #[cfg(test)]
    pub fn sync(&mut self) -> io::Result<()> {
        self.sync_inner(true)
    }

    /// Synchronize a segment whose directory entry was already made durable.
    pub(crate) fn sync_linked_segment(&mut self) -> io::Result<()> {
        self.sync_inner(false)
    }

    fn sync_inner(&mut self, sync_directory: bool) -> io::Result<()> {
        self.check_write_status()?;
        let data_result = if sync_directory {
            crate::sync_all(&self.file).and_then(|()| crate::sync_all(&self.directory))
        } else {
            crate::sync_data(&self.file)
        };
        if let Err(err) = data_result {
            // A writeback error can be reported only once by the OS.
            self.io_failed = true;
            return Err(err);
        }
        self.sealed_len = self.written_len;
        Ok(())
    }

    /// Active segment length at this writer's last successful `sync`, or zero
    /// before the first sync. Recovery alone cannot reconstruct the sync boundary.
    #[cfg(any(test, feature = "test-support"))]
    pub fn sealed_len(&self) -> u64 {
        self.sealed_len
    }

    pub(crate) fn is_io_failed(&self) -> bool {
        self.io_failed
    }

    fn check_write_status(&self) -> io::Result<()> {
        if self.io_failed {
            return Err(io::Error::other("journal I/O failed; reopen for recovery"));
        }
        Ok(())
    }
}

struct Segment {
    first_seq: u64,
    last_seq: Option<u64>,
    path: PathBuf,
    len: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Damage {
    Incomplete,
    Corrupt,
}

pub struct JournalReader {
    segments: Vec<Segment>,
    segment_index: usize,
    file: Option<BufReader<File>>,
    valid_len: u64,
    damage: Option<Damage>,
    report: RecoveryReport,
}

impl JournalReader {
    pub(crate) fn segment_prefix(path: &Path, first_seq: u64, len: u64) -> io::Result<Self> {
        let mut segments = Vec::new();
        if len > 0 {
            let metadata = fs::metadata(path)?;
            if !metadata.is_file() || metadata.len() < len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "missing committed journal bytes",
                ));
            }
            segments.push(Segment {
                first_seq,
                last_seq: None,
                path: path.to_owned(),
                len,
            });
        }
        Ok(Self::from_segments(segments))
    }

    #[cfg(test)]
    pub fn open(dir: &Path) -> io::Result<Self> {
        let mut segments = Vec::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(seq) = name
                .to_str()
                .and_then(|name| name.strip_prefix("journal-"))
                .and_then(|name| name.strip_suffix(".log"))
            else {
                continue;
            };
            let parse_sequence = |text: &str| {
                text.parse::<u64>()
                    .ok()
                    .filter(|value| value.to_string() == text)
            };
            let (first, end) = seq
                .split_once('-')
                .map_or((seq, None), |(first, end)| (first, Some(end)));
            let first_seq = parse_sequence(first).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid segment start")
            })?;
            let last_seq = end
                .map(|end| {
                    parse_sequence(end)
                        .filter(|last| *last >= first_seq)
                        .ok_or_else(|| {
                            io::Error::new(io::ErrorKind::InvalidData, "invalid segment end")
                        })
                })
                .transpose()?;
            let metadata = entry.metadata()?;
            if !metadata.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "journal segment must be a regular file",
                ));
            }
            segments.push(Segment {
                first_seq,
                last_seq,
                path: entry.path(),
                len: metadata.len(),
            });
        }
        segments.sort_unstable_by_key(|segment| {
            (segment.first_seq, std::cmp::Reverse(segment.last_seq))
        });
        segments.dedup_by(|next, previous| {
            next.first_seq == previous.first_seq
                && next.last_seq.is_none()
                && previous.last_seq.is_some()
        });

        Ok(Self::from_segments(segments))
    }

    fn from_segments(segments: Vec<Segment>) -> Self {
        Self {
            segments,
            segment_index: 0,
            file: None,
            valid_len: 0,
            damage: None,
            report: RecoveryReport::default(),
        }
    }

    /// Return the next valid record, stopping at the first damaged frame or
    /// sequence gap. Check `report` and `valid_len` after draining the reader.
    pub fn read_next(&mut self) -> io::Result<Option<JournalRecord>> {
        if self.damage.is_some() {
            return Ok(None);
        }
        while let Some(segment) = self.segments.get(self.segment_index) {
            let last_segment = self.segment_index + 1 == self.segments.len();
            let expected = self
                .report
                .last_seq
                .map_or(Some(segment.first_seq), |seq| seq.checked_add(1));
            if self.valid_len == 0
                && (expected != Some(segment.first_seq) || (segment.len == 0 && !last_segment))
            {
                self.stop_at(Damage::Corrupt);
                return Ok(None);
            }
            if self.valid_len == segment.len {
                if segment.last_seq.is_some() && segment.last_seq != self.report.last_seq {
                    self.stop_at(Damage::Corrupt);
                    return Ok(None);
                }
                if last_segment {
                    return Ok(None);
                }
                self.segment_index += 1;
                self.valid_len = 0;
                self.file = None;
                continue;
            }

            let file = match &mut self.file {
                Some(file) => file,
                slot => {
                    let mut file = File::open(&segment.path)?;
                    if self.valid_len != 0 {
                        file.seek(SeekFrom::Start(self.valid_len))?;
                    }
                    slot.insert(BufReader::new(file))
                }
            };
            if segment.last_seq.is_some() && expected > segment.last_seq {
                self.stop_at(Damage::Corrupt);
                return Ok(None);
            }
            match read_frame(file, segment.len - self.valid_len, expected) {
                Ok(Ok((record, frame_len))) => {
                    self.valid_len += frame_len;
                    self.report.records_read += 1;
                    self.report.last_seq = Some(record.seq);
                    return Ok(Some(record));
                }
                Ok(Err(damage)) => self.stop_at(damage),
                Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
                    self.stop_at(Damage::Incomplete);
                }
                Err(err) => {
                    self.file = None;
                    return Err(err);
                }
            }
            return Ok(None);
        }
        Ok(None)
    }

    pub fn report(&self) -> &RecoveryReport {
        &self.report
    }

    /// Verified byte offset in the current segment, or zero for an empty journal.
    /// After scanning, this is the offset in the damaged or last segment.
    pub fn valid_len(&self) -> u64 {
        self.valid_len
    }

    fn stop_at(&mut self, damage: Damage) {
        let current = &self.segments[self.segment_index];
        self.report.truncated_bytes = self.segments[self.segment_index + 1..]
            .iter()
            .fold(current.len - self.valid_len, |bytes, segment| {
                bytes.saturating_add(segment.len)
            });
        self.damage = Some(damage);
    }
}

fn read_frame(
    file: &mut impl Read,
    remaining: u64,
    expected_seq: Option<u64>,
) -> io::Result<Result<(JournalRecord, u64), Damage>> {
    if remaining < HEADER_LEN {
        return Ok(Err(Damage::Incomplete));
    }
    let mut len = [0; 4];
    let mut crc = [0; 4];
    file.read_exact(&mut len)?;
    file.read_exact(&mut crc)?;
    let compressed = len == COMPRESSED_MARKER;
    if compressed {
        if remaining < HEADER_LEN + 4 {
            return Ok(Err(Damage::Incomplete));
        }
        file.read_exact(&mut len)?;
    }
    let len_bytes = len;
    let len = u32::from_le_bytes(len);
    let Some(payload_len) = len.checked_sub(RECORD_PREFIX_LEN) else {
        return Ok(Err(Damage::Corrupt));
    };
    if compressed && payload_len as usize >= MAX_COMPRESSED_INPUT {
        return Ok(Err(Damage::Corrupt));
    }
    let frame_len = HEADER_LEN + u64::from(len) + if compressed { 4 } else { 0 };
    if frame_len > remaining {
        return Ok(Err(Damage::Incomplete));
    }

    let mut seq = [0; 8];
    let mut ts_ms = [0; 8];
    file.read_exact(&mut seq)?;
    file.read_exact(&mut ts_ms)?;
    if expected_seq != Some(u64::from_le_bytes(seq)) {
        return Ok(Err(Damage::Corrupt));
    }
    let mut payload = Vec::new();
    let mut body = file.take(u64::from(payload_len));
    body.read_to_end(&mut payload)?;
    if body.limit() != 0 {
        return Ok(Err(Damage::Incomplete));
    }
    let actual_crc = if compressed {
        crc32(&[&COMPRESSED_MARKER, &len_bytes, &seq, &ts_ms, &payload])
    } else {
        crc32(&[&seq, &ts_ms, &payload])
    };
    if actual_crc != u32::from_le_bytes(crc) {
        return Ok(Err(Damage::Corrupt));
    }

    if compressed {
        let Ok(Some(size)) = zstd::zstd_safe::get_frame_content_size(&payload) else {
            return Ok(Err(Damage::Corrupt));
        };
        if size > MAX_COMPRESSED_INPUT as u64 {
            return Ok(Err(Damage::Corrupt));
        }
        match zstd::bulk::decompress(&payload, size as usize) {
            Ok(decoded) if decoded.len() as u64 == size => payload = decoded,
            _ => return Ok(Err(Damage::Corrupt)),
        }
    }

    let record = JournalRecord {
        seq: u64::from_le_bytes(seq),
        ts_ms: i64::from_le_bytes(ts_ms),
        payload,
    };
    Ok(Ok((record, frame_len)))
}

fn check_seq(expected: Option<u64>, actual: u64) -> io::Result<()> {
    match expected {
        Some(seq) if seq == actual => Ok(()),
        Some(seq) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("expected journal sequence {seq}, got {actual}"),
        )),
        None => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "journal sequence space is exhausted",
        )),
    }
}

// IEEE CRC-32 (reflected polynomial 0xEDB88320).
const CRC32_TABLE: [u32; 256] = {
    let mut table = [0; 256];
    let mut byte = 0u32;
    while byte < 256 {
        let mut remainder = byte;
        let mut bit = 0;
        while bit < 8 {
            remainder = (remainder >> 1) ^ (0xEDB8_8320 * (remainder & 1));
            bit += 1;
        }
        table[byte as usize] = remainder;
        byte += 1;
    }
    table
};

fn crc32(parts: &[&[u8]]) -> u32 {
    let mut crc = !0u32;
    for &byte in parts.iter().flat_map(|part| part.iter()) {
        let index = usize::from(crc.to_le_bytes()[0] ^ byte);
        crc = (crc >> 8) ^ CRC32_TABLE[index];
    }
    !crc
}

#[cfg(test)]
#[path = "journal/tests.rs"]
mod tests;
