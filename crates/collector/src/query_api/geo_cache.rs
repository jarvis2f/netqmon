use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use netqmon_geo::{GeoProvider, GeoRecord};

/// Bounded, query-side cache for destination enrichment.
///
/// The controller may render hundreds of destination rows per request and the
/// same addresses recur across windows. The cache is deliberately small and
/// process-local: it never persists, and a miss simply re-reads the MMDB.
const MAX_ENTRIES: usize = 2_048;
/// Bounded staleness so a successfully replaced MMDB is visible without a
/// restart, while repeated page renders still avoid re-reading it.
const ENTRY_TTL: Duration = Duration::from_secs(300);

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct CacheKey {
    ip: IpAddr,
    lang: Option<String>,
}

struct CacheEntry {
    record: Option<GeoRecord>,
    inserted: Instant,
}

#[derive(Default)]
pub(super) struct GeoLookupCache {
    entries: HashMap<CacheKey, CacheEntry>,
    order: VecDeque<CacheKey>,
}

impl GeoLookupCache {
    /// Look up one address, reusing a cached record for the same language.
    ///
    /// Provider errors are reported and retried next time instead of cached so
    /// a transient read failure does not pin an address to "unknown" for the
    /// rest of the process lifetime.
    pub(super) fn lookup(
        &mut self,
        provider: &dyn GeoProvider,
        ip: IpAddr,
        lang: Option<&str>,
    ) -> Option<GeoRecord> {
        if !provider.is_enabled() {
            return None;
        }
        let key = CacheKey {
            ip,
            lang: lang.map(ToOwned::to_owned),
        };
        if let Some(entry) = self.entries.get(&key) {
            if entry.inserted.elapsed() < ENTRY_TTL {
                return entry.record.clone();
            }
            self.entries.remove(&key);
            self.order.retain(|candidate| candidate != &key);
        }
        match provider.lookup_with_lang(ip, lang) {
            Ok(record) => {
                self.insert(key, record.clone());
                record
            }
            Err(error) => {
                tracing::warn!(%ip, %error, "Geo lookup failed");
                None
            }
        }
    }

    /// Look up several addresses, deduplicating before touching the provider.
    pub(super) fn lookup_many(
        &mut self,
        provider: &dyn GeoProvider,
        ips: impl IntoIterator<Item = IpAddr>,
        lang: Option<&str>,
    ) -> HashMap<IpAddr, GeoRecord> {
        let unique: HashSet<IpAddr> = ips.into_iter().collect();
        let mut records = HashMap::with_capacity(unique.len());
        for ip in unique {
            if let Some(record) = self.lookup(provider, ip, lang) {
                records.insert(ip, record);
            }
        }
        records
    }

    fn insert(&mut self, key: CacheKey, record: Option<GeoRecord>) {
        if self.entries.len() >= MAX_ENTRIES {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            }
        }
        if self
            .entries
            .insert(
                key.clone(),
                CacheEntry {
                    record,
                    inserted: Instant::now(),
                },
            )
            .is_none()
        {
            self.order.push_back(key);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use netqmon_geo::GeoError;

    use super::*;

    #[derive(Default)]
    struct CountingProvider {
        calls: AtomicUsize,
    }

    impl GeoProvider for CountingProvider {
        fn lookup_with_lang(
            &self,
            ip: IpAddr,
            _lang: Option<&str>,
        ) -> Result<Option<GeoRecord>, GeoError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(Some(GeoRecord {
                asn: Some(u32::from(ip.is_ipv4())),
                organization: Some("cached".to_owned()),
                ..GeoRecord::default()
            }))
        }

        fn is_enabled(&self) -> bool {
            true
        }
    }

    #[test]
    fn repeated_addresses_hit_the_cache_and_batch_dedups() {
        let provider = CountingProvider::default();
        let mut cache = GeoLookupCache::default();
        let ips = [
            "198.51.100.1".parse().unwrap(),
            "198.51.100.1".parse().unwrap(),
            "198.51.100.2".parse().unwrap(),
        ];
        let first = cache.lookup_many(&provider, ips, None);
        assert_eq!(first.len(), 2);
        assert_eq!(provider.calls.load(Ordering::Relaxed), 2);
        let second = cache.lookup_many(&provider, ips, None);
        assert_eq!(second, first);
        assert_eq!(provider.calls.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn expired_entries_are_refreshed() {
        let provider = CountingProvider::default();
        let mut cache = GeoLookupCache::default();
        let ip = "198.51.100.1".parse().unwrap();
        assert!(cache.lookup(&provider, ip, None).is_some());
        assert_eq!(provider.calls.load(Ordering::Relaxed), 1);
        let key = CacheKey { ip, lang: None };
        cache.entries.get_mut(&key).unwrap().inserted =
            Instant::now() - ENTRY_TTL - Duration::from_secs(1);
        assert!(cache.lookup(&provider, ip, None).is_some());
        assert_eq!(provider.calls.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn language_variants_are_cached_separately_and_entries_stay_bounded() {
        let provider = CountingProvider::default();
        let mut cache = GeoLookupCache::default();
        let ip = "198.51.100.1".parse().unwrap();
        assert!(cache.lookup(&provider, ip, Some("en")).is_some());
        assert!(cache.lookup(&provider, ip, Some("zh-CN")).is_some());
        assert_eq!(provider.calls.load(Ordering::Relaxed), 2);
        for index in 0..(MAX_ENTRIES + 10) {
            let ip = IpAddr::from([
                203,
                0,
                u8::try_from(index / 256).unwrap(),
                u8::try_from(index % 256).unwrap(),
            ]);
            let _ = cache.lookup(&provider, ip, None);
        }
        assert!(cache.entries.len() <= MAX_ENTRIES);
        assert_eq!(cache.entries.len(), cache.order.len());
    }
}
