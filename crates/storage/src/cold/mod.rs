//! Cold immutable Parquet storage, sorted point-lookup indexes (`.sidx`/`.cidx`),
//! and copy-on-write (COW) manifest primitives for P2-5 sessions and P2-2 contributions.

pub(crate) mod contrib;
pub(crate) mod manifest;
pub(crate) mod session;
#[cfg(test)]
mod tests;
pub(crate) mod xxh3;

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub(crate) fn ip_to_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

pub(crate) fn bytes_to_ip(ip_version: u8, bytes: &[u8]) -> io::Result<IpAddr> {
    match ip_version {
        4 => {
            let octets: [u8; 4] = bytes.try_into().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid IPv4 byte length")
            })?;
            Ok(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        6 => {
            let octets: [u8; 16] = bytes.try_into().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid IPv6 byte length")
            })?;
            Ok(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid ip_version: {other}"),
        )),
    }
}

/// Bloom filter helper shared by `.sidx` and `.cidx`.
/// Uses double-hashing over a 64-bit hash so queries can skip non-matching partitions in O(1).
pub(crate) struct BloomFilter {
    pub k: u32,
    pub bits: Vec<u8>,
}

impl BloomFilter {
    #[must_use]
    pub(crate) fn build(hashes: &[u64]) -> Self {
        if hashes.is_empty() {
            return Self {
                k: 0,
                bits: Vec::new(),
            };
        }
        // ~16 bits per entry (min 64 bytes) with k=10 yields <0.05% false positives.
        let byte_len = (hashes.len().saturating_mul(2)).clamp(64, 256 * 1024);
        let bit_len = (byte_len * 8) as u64;
        let k = 10u32;
        let mut bits = vec![0u8; byte_len];
        for &h in hashes {
            let (h1, h2) = split_hash(h);
            for i in 0..u64::from(k) {
                let idx = usize::try_from(h1.wrapping_add(i.wrapping_mul(h2)) % bit_len)
                    .expect("bloom bit_len fits in usize");
                bits[idx / 8] |= 1u8 << (idx % 8);
            }
        }
        Self { k, bits }
    }

    #[must_use]
    pub(crate) fn may_contain(bits: &[u8], k: u32, hash: u64) -> bool {
        if bits.is_empty() || k == 0 {
            return true;
        }
        let bit_len = (bits.len() * 8) as u64;
        let (h1, h2) = split_hash(hash);
        for i in 0..u64::from(k) {
            let idx = usize::try_from(h1.wrapping_add(i.wrapping_mul(h2)) % bit_len)
                .expect("bloom bit_len fits in usize");
            if (bits[idx / 8] & (1u8 << (idx % 8))) == 0 {
                return false;
            }
        }
        true
    }
}

#[inline]
fn split_hash(h: u64) -> (u64, u64) {
    let h1 = h;
    let h2 = h.rotate_left(31) ^ 0x9E37_79B9_7F4A_7C15;
    (h1, h2 | 1)
}
