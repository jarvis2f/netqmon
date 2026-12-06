//! Best-effort hints for dropping one-shot file I/O from the page cache.
use std::collections::HashMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

const DEFAULT_BUDGET_BYTES: u64 = 32 * 1024 * 1024;
static SWEEP: OnceLock<Mutex<(u64, HashMap<PathBuf, u64>)>> = OnceLock::new();

/// Whether best-effort cache advice is enabled. Defaults on; set
/// `NETQMON_PAGE_CACHE_BUDGET=0` to disable it. Keep container `memory.high`
/// around 450 MB (and `memory.max` at least 500 MB) to leave kernel headroom.
pub(crate) fn enabled() -> bool {
    std::env::var("NETQMON_PAGE_CACHE_BUDGET")
        .map(|value| {
            value != "0"
                && !value.eq_ignore_ascii_case("false")
                && !value.eq_ignore_ascii_case("off")
        })
        .unwrap_or(true)
}

fn budget_bytes() -> u64 {
    std::env::var("NETQMON_PAGE_CACHE_BUDGET_MB")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .map(|mb| mb.saturating_mul(1024 * 1024))
        .unwrap_or(DEFAULT_BUDGET_BYTES)
}

/// Account for a completed cold-file read. Once the sweep exceeds its budget,
/// all completed files in that sweep become eviction candidates.
pub(crate) fn completed_read(path: &Path, bytes: u64) {
    if !enabled() {
        return;
    }
    let sweep = SWEEP.get_or_init(|| Mutex::new((0, HashMap::new())));
    let Ok(mut state) = sweep.lock() else {
        return;
    };
    let key = path.to_path_buf();
    if state.1.contains_key(&key) {
        return;
    }
    state.0 = state.0.saturating_add(bytes);
    state.1.insert(key, bytes);
    if state.0 < budget_bytes() {
        return;
    }
    let paths = std::mem::take(&mut state.1);
    state.0 = 0;
    drop(state);
    for (path, _) in paths {
        if let Ok(file) = File::open(path) {
            dontneed(&file);
        }
    }
}

pub(crate) fn dontneed(file: &File) {
    if !enabled() {
        return;
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        #[allow(unsafe_code)]
        unsafe {
            let _ = libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED);
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = file;
}

#[cfg(test)]
mod tests {
    use super::dontneed;
    use std::io::{Read, Seek, Write};

    #[test]
    fn advisory_does_not_change_file_contents() {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(b"durable payload").unwrap();
        file.sync_all().unwrap();
        dontneed(&file);
        file.rewind().unwrap();
        let mut contents = Vec::new();
        file.read_to_end(&mut contents).unwrap();
        assert_eq!(contents, b"durable payload");
    }
}
