use super::*;

pub(super) fn write_sidx_temp(
    temp_path: &Path,
    rows: &[ColdSessionRow],
    rg_sizes: &[usize],
    hasher: impl Fn(&str) -> u64,
    reserve: &mut (impl FnMut(u64) -> io::Result<()> + Send),
) -> io::Result<()> {
    struct TempEntry<'a> {
        hash: u64,
        session_id: &'a str,
        row_group: u32,
        row_offset: u32,
    }

    let mut entries = Vec::with_capacity(rows.len());
    let mut row_idx = 0usize;
    for (rg_idx, &rg_len) in rg_sizes.iter().enumerate() {
        let row_group = u32::try_from(rg_idx).map_err(invalid_data)?;
        for offset in 0..rg_len {
            let row = &rows[row_idx];
            row_idx += 1;
            entries.push(TempEntry {
                hash: hasher(&row.session_id),
                session_id: &row.session_id,
                row_group,
                row_offset: u32::try_from(offset).map_err(invalid_data)?,
            });
        }
    }

    entries.sort_by(|a, b| {
        a.hash
            .cmp(&b.hash)
            .then_with(|| a.session_id.cmp(b.session_id))
    });
    for pair in entries.windows(2) {
        if pair[0].session_id == pair[1].session_id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("duplicate session_id in part: {}", pair[0].session_id),
            ));
        }
    }

    let entry_hashes: Vec<u64> = entries.iter().map(|e| e.hash).collect();
    let bloom = BloomFilter::build(&entry_hashes);
    let entry_count = u32::try_from(entries.len()).map_err(invalid_data)?;
    let bloom_bytes = u32::try_from(bloom.bits.len()).map_err(invalid_data)?;

    let mut pool = Vec::new();
    let mut encoded_entries = Vec::with_capacity(entries.len() * SIDX_ENTRY_BYTES);
    for e in entries {
        let id_bytes = e.session_id.as_bytes();
        let id_offset = u32::try_from(pool.len()).map_err(invalid_data)?;
        let id_len = u16::try_from(id_bytes.len()).map_err(invalid_data)?;
        pool.extend_from_slice(id_bytes);
        encoded_entries.extend_from_slice(&e.hash.to_le_bytes());
        encoded_entries.extend_from_slice(&e.row_group.to_le_bytes());
        encoded_entries.extend_from_slice(&e.row_offset.to_le_bytes());
        encoded_entries.extend_from_slice(&id_offset.to_le_bytes());
        encoded_entries.extend_from_slice(&id_len.to_le_bytes());
    }
    let pool_bytes = u32::try_from(pool.len()).map_err(invalid_data)?;

    reserve((SIDX_HEADER_BYTES + bloom.bits.len() + encoded_entries.len() + pool.len()) as u64)?;
    let file = File::create(temp_path)?;
    {
        let mut writer = BufWriter::new(&file);
        writer.write_all(&SIDX_MAGIC)?;
        writer.write_all(&SIDX_VERSION.to_le_bytes())?;
        writer.write_all(&entry_count.to_le_bytes())?;
        writer.write_all(&bloom_bytes.to_le_bytes())?;
        writer.write_all(&bloom.k.to_le_bytes())?;
        writer.write_all(&pool_bytes.to_le_bytes())?;
        writer.write_all(&bloom.bits)?;
        writer.write_all(&encoded_entries)?;
        writer.write_all(&pool)?;
        writer.flush()?;
    }
    crate::sync_all(&file)
}

pub(super) struct SidxHeader {
    pub(super) entry_count: u32,
    pub(super) bloom_bytes: u32,
    pub(super) bloom_k: u32,
    pub(super) pool_bytes: u32,
}

pub(super) fn read_sidx_header(
    file: &mut (impl Read + Seek),
    file_len: u64,
) -> io::Result<SidxHeader> {
    if file_len < SIDX_HEADER_BYTES as u64 {
        return Err(invalid_data("truncated sidx header"));
    }
    let mut hdr = [0u8; SIDX_HEADER_BYTES];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut hdr)?;
    if hdr[0..4] != SIDX_MAGIC {
        return Err(invalid_data("invalid sidx magic"));
    }
    let version = u32::from_le_bytes(hdr[4..8].try_into().expect("4 bytes"));
    if version != SIDX_VERSION {
        return Err(invalid_data(format!("unsupported sidx version: {version}")));
    }
    let entry_count = u32::from_le_bytes(hdr[8..12].try_into().expect("4 bytes"));
    let bloom_bytes = u32::from_le_bytes(hdr[12..16].try_into().expect("4 bytes"));
    let bloom_k = u32::from_le_bytes(hdr[16..20].try_into().expect("4 bytes"));
    let pool_bytes = u32::from_le_bytes(hdr[20..24].try_into().expect("4 bytes"));

    let expected_len = (SIDX_HEADER_BYTES as u64)
        .checked_add(u64::from(bloom_bytes))
        .and_then(|v| v.checked_add(u64::from(entry_count) * (SIDX_ENTRY_BYTES as u64)))
        .and_then(|v| v.checked_add(u64::from(pool_bytes)))
        .ok_or_else(|| invalid_data("sidx size overflow"))?;
    if file_len != expected_len {
        return Err(invalid_data(format!(
            "sidx length mismatch: expected {expected_len}, got {file_len}"
        )));
    }
    Ok(SidxHeader {
        entry_count,
        bloom_bytes,
        bloom_k,
        pool_bytes,
    })
}

pub(super) fn decode_sidx_entry(buf: &[u8; SIDX_ENTRY_BYTES]) -> (u64, u32, u32, u32, u16) {
    let hash = u64::from_le_bytes(buf[0..8].try_into().expect("8"));
    let row_group = u32::from_le_bytes(buf[8..12].try_into().expect("4"));
    let row_offset = u32::from_le_bytes(buf[12..16].try_into().expect("4"));
    let id_offset = u32::from_le_bytes(buf[16..20].try_into().expect("4"));
    let id_len = u16::from_le_bytes(buf[20..22].try_into().expect("2"));
    (hash, row_group, row_offset, id_offset, id_len)
}

pub(crate) fn validate_sidx_file(path: &Path, entry: &ColdPartEntry) -> io::Result<()> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let hdr = read_sidx_header(&mut file, len)?;
    if u64::from(hdr.entry_count) != entry.row_count {
        return Err(invalid_data(format!(
            "sidx entry_count {} != manifest row_count {}",
            hdr.entry_count, entry.row_count
        )));
    }
    let entries_offset = (SIDX_HEADER_BYTES as u64) + u64::from(hdr.bloom_bytes);
    file.seek(SeekFrom::Start(entries_offset))?;
    let mut raw_entries = vec![0u8; (hdr.entry_count as usize) * SIDX_ENTRY_BYTES];
    file.read_exact(&mut raw_entries)?;
    let mut pool = vec![0u8; hdr.pool_bytes as usize];
    file.read_exact(&mut pool)?;

    let mut prev: Option<(u64, &str)> = None;
    for chunk in raw_entries.chunks_exact(SIDX_ENTRY_BYTES) {
        let buf: &[u8; SIDX_ENTRY_BYTES] = chunk.try_into().expect("22 bytes");
        let (hash, _, _, id_offset, id_len) = decode_sidx_entry(buf);
        let start = id_offset as usize;
        let end = start.saturating_add(usize::from(id_len));
        let id_bytes = pool
            .get(start..end)
            .ok_or_else(|| invalid_data("sidx string pool out of bounds"))?;
        let id_str = std::str::from_utf8(id_bytes)
            .map_err(|_| invalid_data("sidx session_id is not valid UTF-8"))?;
        if let Some((prev_hash, prev_id)) = prev
            && (prev_hash, prev_id) >= (hash, id_str)
        {
            return Err(invalid_data("sidx entries are not strictly sorted"));
        }
        prev = Some((hash, id_str));
    }
    crate::page_cache::completed_read(path, len);
    Ok(())
}

/// Binary searches `.sidx` on disk for `(target_hash, target_session_id)` in O(log N) seeks.
pub(crate) fn lookup_in_sidx(
    path: &Path,
    target_hash: u64,
    target_session_id: &str,
) -> io::Result<Option<(usize, usize)>> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let hdr = read_sidx_header(&mut file, len)?;
    let bloom = read_sidx_bloom(&mut file, &hdr)?;
    let result = lookup_sidx_entry(&mut file, &hdr, &bloom, target_hash, target_session_id);
    crate::page_cache::completed_read(path, len);
    result
}

/// Opens `.sidx` once, loads its header and bloom filter once, and returns all
/// candidate session IDs present in this part.
pub(super) fn lookup_matching_ids_in_sidx<'a>(
    path: &Path,
    candidates: &[(u64, &'a str)],
) -> io::Result<Vec<&'a str>> {
    if candidates.is_empty() {
        return Ok(Vec::new());
    }
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let hdr = read_sidx_header(&mut file, len)?;
    let bloom = read_sidx_bloom(&mut file, &hdr)?;
    let mut hits = Vec::new();
    let result = (|| -> io::Result<()> {
        for &(hash, id) in candidates {
            if lookup_sidx_entry(&mut file, &hdr, &bloom, hash, id)?.is_some() {
                hits.push(id);
            }
        }
        Ok(())
    })();
    crate::page_cache::completed_read(path, len);
    result?;
    Ok(hits)
}

pub(super) struct IndexReader<'a> {
    pub(super) file: File,
    pub(super) budget: Option<&'a SessionScanBudget>,
}

impl Read for IndexReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(budget) = self.budget {
            budget
                .charge_bytes(buf.len() as u64)
                .map_err(io::Error::other)?;
        }
        self.file.read(buf)
    }
}

impl Seek for IndexReader<'_> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.file.seek(pos)
    }
}

pub(super) fn index_query_error(error: io::Error) -> QueryError {
    if error.get_ref().is_some_and(|err| err.is::<QueryError>()) {
        *error
            .into_inner()
            .expect("budget error")
            .downcast::<QueryError>()
            .expect("budget error")
    } else {
        error.into()
    }
}

pub(super) fn lookup_page_sidx(
    path: &Path,
    target_hash: u64,
    id: &str,
    budget: &SessionScanBudget,
) -> Result<Option<(usize, usize)>, QueryError> {
    let file = File::open(path)?;
    let len = file.metadata()?.len();
    let mut reader = IndexReader {
        file,
        budget: Some(budget),
    };
    let result = (|| {
        let hdr = read_sidx_header(&mut reader, len)?;
        let bloom = read_sidx_bloom(&mut reader, &hdr)?;
        lookup_sidx_entry(&mut reader, &hdr, &bloom, target_hash, id)
    })();
    result.map_err(index_query_error)
}

pub(super) fn lookup_sidx_positions<'a>(
    path: &Path,
    ids: impl IntoIterator<Item = &'a str>,
    budget: Option<&SessionScanBudget>,
) -> Result<Vec<(usize, usize)>, QueryError> {
    let file = File::open(path)?;
    let len = file.metadata()?.len();
    let mut reader = IndexReader { file, budget };
    let result = (|| {
        let hdr = read_sidx_header(&mut reader, len)?;
        let bloom = read_sidx_bloom(&mut reader, &hdr)?;
        let mut positions = Vec::new();
        for id in ids {
            if let Some(pos) =
                lookup_sidx_entry(&mut reader, &hdr, &bloom, xxh3_64(id.as_bytes()), id)?
            {
                positions.push(pos);
            }
        }
        Ok(positions)
    })();
    result.map_err(index_query_error)
}

pub(super) fn read_sidx_bloom(file: &mut impl Read, hdr: &SidxHeader) -> io::Result<Vec<u8>> {
    let mut bloom = vec![0u8; hdr.bloom_bytes as usize];
    file.read_exact(&mut bloom)?;
    Ok(bloom)
}

pub(super) fn lookup_sidx_entry<R: Read + Seek>(
    file: &mut R,
    hdr: &SidxHeader,
    bloom: &[u8],
    target_hash: u64,
    target_session_id: &str,
) -> io::Result<Option<(usize, usize)>> {
    if hdr.entry_count == 0 {
        return Ok(None);
    }

    if !bloom.is_empty() && !BloomFilter::may_contain(bloom, hdr.bloom_k, target_hash) {
        return Ok(None);
    }

    let entries_start = (SIDX_HEADER_BYTES as u64) + u64::from(hdr.bloom_bytes);
    let pool_start = entries_start + u64::from(hdr.entry_count) * (SIDX_ENTRY_BYTES as u64);

    let read_entry = |f: &mut R, idx: u32| -> io::Result<(u64, u32, u32, u32, u16)> {
        let pos = entries_start + u64::from(idx) * (SIDX_ENTRY_BYTES as u64);
        f.seek(SeekFrom::Start(pos))?;
        let mut buf = [0u8; SIDX_ENTRY_BYTES];
        f.read_exact(&mut buf)?;
        Ok(decode_sidx_entry(&buf))
    };

    let mut lo = 0u32;
    let mut hi = hdr.entry_count;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let (h, _, _, _, _) = read_entry(file, mid)?;
        if h < target_hash {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }

    let target_bytes = target_session_id.as_bytes();
    let mut idx = lo;
    let mut id_buf = Vec::new();
    while idx < hdr.entry_count {
        let (h, row_group, row_offset, id_offset, id_len) = read_entry(file, idx)?;
        if h != target_hash {
            break;
        }
        let end = u64::from(id_offset) + u64::from(id_len);
        if end > u64::from(hdr.pool_bytes) {
            return Err(invalid_data("sidx id_offset out of bounds"));
        }
        file.seek(SeekFrom::Start(pool_start + u64::from(id_offset)))?;
        id_buf.resize(usize::from(id_len), 0);
        file.read_exact(&mut id_buf)?;
        match id_buf.as_slice().cmp(target_bytes) {
            std::cmp::Ordering::Equal => {
                return Ok(Some((row_group as usize, row_offset as usize)));
            }
            std::cmp::Ordering::Greater => break,
            std::cmp::Ordering::Less => {}
        }
        idx += 1;
    }
    Ok(None)
}

#[must_use]
pub(super) fn parse_started_at_from_session_id(session_id: &str) -> Option<i64> {
    let (_, tail) = session_id.rsplit_once(':')?;
    let val = tail.parse::<u64>().ok()?;
    i64::try_from(val).ok()
}
