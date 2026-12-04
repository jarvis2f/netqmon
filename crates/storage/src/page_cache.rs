//! Best-effort hints for dropping one-shot file I/O from the page cache.
use std::fs::File;

pub(crate) fn dontneed(file: &File) {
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
