use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::classifier::ClassifierHandle;
use axum::body::Bytes;

use super::cache::IconCache;
use super::provider::{RemoteIcon, RemoteIconProvider};
use super::resolver::application_candidates;
use super::{CachedIcon, IconCacheConfig, IconCacheStats, IconService};

#[derive(Default)]
struct MockProvider {
    counts: Mutex<HashMap<String, usize>>,
    responses: Mutex<HashMap<String, Option<RemoteIcon>>>,
    delay: Duration,
}

impl MockProvider {
    fn hit(&self, hostname: &str, bytes: &'static [u8]) {
        self.responses.lock().unwrap().insert(
            hostname.to_owned(),
            Some(RemoteIcon {
                bytes: Bytes::from_static(bytes),
                content_type: "image/png".to_owned(),
            }),
        );
    }

    fn miss(&self, hostname: &str) {
        self.responses
            .lock()
            .unwrap()
            .insert(hostname.to_owned(), None);
    }

    fn count(&self, hostname: &str) -> usize {
        *self.counts.lock().unwrap().get(hostname).unwrap_or(&0)
    }
}

impl RemoteIconProvider for MockProvider {
    fn fetch<'a>(
        &'a self,
        hostname: &'a str,
        _max_object_bytes: usize,
    ) -> Pin<Box<dyn Future<Output = Option<RemoteIcon>> + Send + 'a>> {
        Box::pin(async move {
            {
                let mut counts = self.counts.lock().unwrap();
                *counts.entry(hostname.to_owned()).or_default() += 1;
            }
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            self.responses
                .lock()
                .unwrap()
                .get(hostname)
                .cloned()
                .unwrap_or(None)
        })
    }
}

#[tokio::test]
async fn first_request_fetches_and_second_request_uses_cache() {
    let provider = Arc::new(MockProvider::default());
    provider.hit("discord.com", b"icon");
    let cache = IconCache::new(IconCacheConfig::default());

    let first = cache
        .get_or_fetch("favicon-im", "discord.com", provider.clone())
        .await;
    assert!(matches!(first, CachedIcon::Hit { .. }));
    let second = cache
        .get_or_fetch("favicon-im", "discord.com", provider.clone())
        .await;
    assert!(matches!(second, CachedIcon::Hit { .. }));
    assert_eq!(provider.count("discord.com"), 1);
    assert_eq!(cache.stats().await.entry_count, 1);
}

#[tokio::test]
async fn fallback_chain_negative_caches_failed_domains() {
    let provider = Arc::new(MockProvider::default());
    provider.miss("a.example");
    provider.hit("b.example", b"icon");
    let service = IconService::with_provider(IconCacheConfig::default(), provider.clone());

    let icon = service
        .fetch_first(vec!["a.example".to_owned(), "b.example".to_owned()])
        .await
        .expect("fallback icon returned");
    assert_eq!(icon.hostname, "b.example");
    assert_eq!(provider.count("a.example"), 1);
    assert_eq!(provider.count("b.example"), 1);

    let icon = service
        .fetch_first(vec!["a.example".to_owned(), "b.example".to_owned()])
        .await
        .expect("fallback icon returned from cache");
    assert_eq!(icon.hostname, "b.example");
    assert_eq!(provider.count("a.example"), 1);
    assert_eq!(provider.count("b.example"), 1);
}

#[tokio::test]
async fn concurrent_requests_are_deduplicated() {
    let provider = Arc::new(MockProvider {
        delay: Duration::from_millis(25),
        ..MockProvider::default()
    });
    provider.hit("discord.com", b"icon");
    let cache = Arc::new(IconCache::new(IconCacheConfig::default()));
    let tasks = (0..20)
        .map(|_| {
            let cache = cache.clone();
            let provider = provider.clone();
            tokio::spawn(async move {
                cache
                    .get_or_fetch("favicon-im", "discord.com", provider)
                    .await
            })
        })
        .collect::<Vec<_>>();
    for task in tasks {
        assert!(matches!(task.await.unwrap(), CachedIcon::Hit { .. }));
    }
    assert_eq!(provider.count("discord.com"), 1);
}

#[tokio::test]
async fn clear_cache_invalidates_entries() {
    let provider = Arc::new(MockProvider::default());
    provider.hit("a.example", b"a");
    provider.hit("b.example", b"b");
    provider.hit("c.example", b"c");
    let cache = IconCache::new(IconCacheConfig::default());
    for hostname in ["a.example", "b.example", "c.example"] {
        cache
            .get_or_fetch("favicon-im", hostname, provider.clone())
            .await;
    }
    assert_eq!(cache.stats().await.entry_count, 3);
    assert_eq!(cache.clear().await.entry_count, 0);
    cache
        .get_or_fetch("favicon-im", "a.example", provider.clone())
        .await;
    assert_eq!(provider.count("a.example"), 2);
}

#[tokio::test]
async fn weighted_lru_evicts_least_recently_used_entry() {
    let provider = Arc::new(MockProvider::default());
    provider.hit("a.example", b"aaaa");
    provider.hit("b.example", b"bbbb");
    provider.hit("c.example", b"cccc");
    let cache = IconCache::new(IconCacheConfig {
        max_bytes: 8,
        ..IconCacheConfig::default()
    });

    cache
        .get_or_fetch("favicon-im", "a.example", provider.clone())
        .await;
    cache
        .get_or_fetch("favicon-im", "b.example", provider.clone())
        .await;
    cache.stats().await;
    cache
        .get_or_fetch("favicon-im", "a.example", provider.clone())
        .await;
    cache.touch("favicon-im:a.example").await;
    cache
        .get_or_fetch("favicon-im", "c.example", provider.clone())
        .await;
    cache.stats().await;

    assert!(cache.contains_key("favicon-im:a.example").await);
    assert!(!cache.contains_key("favicon-im:b.example").await);
    assert!(cache.contains_key("favicon-im:c.example").await);
}

#[test]
fn repository_xiaohongshu_icon_metadata_keeps_remote_candidate() {
    let application = ClassifierHandle::test_default()
        .application_metadata("xiaohongshu")
        .expect("xiaohongshu application metadata");
    let organization = ClassifierHandle::test_default()
        .organization_metadata("xingyin")
        .expect("xingyin organization metadata");

    assert_eq!(
        application.icon.local_fallback.as_deref(),
        Some("xiaohongshu")
    );
    assert_eq!(
        application_candidates(&application, Some(&organization)),
        vec!["xiaohongshu.com".to_owned()]
    );
}

#[tokio::test]
async fn disk_cache_persists_hits_and_misses_across_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("nested").join("icon-cache.db");

    {
        let provider = Arc::new(MockProvider::default());
        provider.hit("discord.com", b"icon-bytes");
        provider.miss("missing.example");
        let cache = IconCache::new(IconCacheConfig {
            db_path: Some(db_path.clone()),
            ..IconCacheConfig::default()
        });
        assert!(cache.is_disk_backed());

        let hit = cache
            .get_or_fetch("favicon-im", "discord.com", provider.clone())
            .await;
        assert!(matches!(
            hit,
            CachedIcon::Hit { ref bytes, ref content_type }
                if bytes.as_ref() == b"icon-bytes" && content_type == "image/png"
        ));
        let miss = cache
            .get_or_fetch("favicon-im", "missing.example", provider.clone())
            .await;
        assert!(matches!(miss, CachedIcon::Miss));
        assert_eq!(provider.count("discord.com"), 1);
        assert_eq!(provider.count("missing.example"), 1);
    }

    assert!(db_path.is_file());

    let reopened_provider = Arc::new(MockProvider::default());
    reopened_provider.hit("discord.com", b"different-bytes");
    reopened_provider.hit("missing.example", b"now-present");
    let reopened = IconCache::new(IconCacheConfig {
        db_path: Some(db_path),
        ..IconCacheConfig::default()
    });
    assert!(reopened.is_disk_backed());

    let stats = reopened.stats().await;
    assert_eq!(stats.entry_count, 2);
    assert_eq!(stats.weighted_size_bytes, (b"icon-bytes".len() + 1) as u64);

    let hit = reopened
        .get_or_fetch("favicon-im", "discord.com", reopened_provider.clone())
        .await;
    assert!(matches!(
        hit,
        CachedIcon::Hit { ref bytes, ref content_type }
            if bytes.as_ref() == b"icon-bytes" && content_type == "image/png"
    ));
    let miss = reopened
        .get_or_fetch("favicon-im", "missing.example", reopened_provider.clone())
        .await;
    assert!(matches!(miss, CachedIcon::Miss));
    assert_eq!(reopened_provider.count("discord.com"), 0);
    assert_eq!(reopened_provider.count("missing.example"), 0);
}

#[tokio::test]
async fn disk_cache_clear_persists_across_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("icon-cache.db");

    {
        let provider = Arc::new(MockProvider::default());
        provider.hit("a.example", b"aaaa");
        let cache = IconCache::new(IconCacheConfig {
            db_path: Some(db_path.clone()),
            ..IconCacheConfig::default()
        });
        let _ = cache
            .get_or_fetch("favicon-im", "a.example", provider.clone())
            .await;
        assert_eq!(cache.stats().await.entry_count, 1);
        let cleared = cache.clear().await;
        assert_eq!(cleared.entry_count, 0);
        assert_eq!(cleared.weighted_size_bytes, 0);
    }

    let provider = Arc::new(MockProvider::default());
    provider.hit("a.example", b"bbbb");
    let reopened = IconCache::new(IconCacheConfig {
        db_path: Some(db_path),
        ..IconCacheConfig::default()
    });
    assert_eq!(reopened.stats().await.entry_count, 0);
    let icon = reopened
        .get_or_fetch("favicon-im", "a.example", provider.clone())
        .await;
    assert!(matches!(
        icon,
        CachedIcon::Hit { ref bytes, .. } if bytes.as_ref() == b"bbbb"
    ));
    assert_eq!(provider.count("a.example"), 1);
}

#[tokio::test]
async fn disk_cache_enforces_lower_capacity_on_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("icon-cache.db");

    {
        let provider = Arc::new(MockProvider::default());
        provider.hit("a.example", b"aaaa");
        provider.hit("b.example", b"bbbb");
        provider.hit("c.example", b"cccc");
        let cache = IconCache::new(IconCacheConfig {
            db_path: Some(db_path.clone()),
            max_bytes: 12,
            ..IconCacheConfig::default()
        });
        for host in ["a.example", "b.example", "c.example"] {
            let _ = cache
                .get_or_fetch("favicon-im", host, provider.clone())
                .await;
        }
        cache.touch("favicon-im:a.example").await;
        cache.touch("favicon-im:c.example").await;
    }

    let reopened = IconCache::new(IconCacheConfig {
        db_path: Some(db_path),
        max_bytes: 8,
        ..IconCacheConfig::default()
    });
    let stats = reopened.stats().await;
    assert_eq!(stats.entry_count, 2);
    assert_eq!(stats.weighted_size_bytes, 8);
    assert!(reopened.contains_key("favicon-im:a.example").await);
    assert!(!reopened.contains_key("favicon-im:b.example").await);
    assert!(reopened.contains_key("favicon-im:c.example").await);
}

#[tokio::test]
async fn disk_cache_recovers_from_corrupt_database_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("icon-cache.db");
    std::fs::write(&db_path, b"not a valid sqlite database").expect("seed corrupt file");

    let provider = Arc::new(MockProvider::default());
    provider.hit("recovered.example", b"ok");

    {
        let cache = IconCache::new(IconCacheConfig {
            db_path: Some(db_path.clone()),
            ..IconCacheConfig::default()
        });
        assert!(cache.is_disk_backed());
        let icon = cache
            .get_or_fetch("favicon-im", "recovered.example", provider.clone())
            .await;
        assert!(matches!(icon, CachedIcon::Hit { .. }));
    }

    let reopened_provider = Arc::new(MockProvider::default());
    let reopened = IconCache::new(IconCacheConfig {
        db_path: Some(db_path),
        ..IconCacheConfig::default()
    });
    assert!(reopened.is_disk_backed());
    let icon = reopened
        .get_or_fetch("favicon-im", "recovered.example", reopened_provider.clone())
        .await;
    assert!(matches!(icon, CachedIcon::Hit { .. }));
    assert_eq!(reopened_provider.count("recovered.example"), 0);
}

#[tokio::test]
async fn disk_cache_falls_back_to_memory_when_path_is_directory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cache = IconCache::new(IconCacheConfig {
        db_path: Some(dir.path().to_path_buf()),
        ..IconCacheConfig::default()
    });
    assert!(!cache.is_disk_backed());

    let provider = Arc::new(MockProvider::default());
    provider.hit("fallback.example", b"mem");
    let _ = cache
        .get_or_fetch("favicon-im", "fallback.example", provider.clone())
        .await;
    let _ = cache
        .get_or_fetch("favicon-im", "fallback.example", provider.clone())
        .await;
    assert_eq!(provider.count("fallback.example"), 1);
}

#[tokio::test]
async fn disk_cache_expires_entries_past_ttl_across_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("icon-cache.db");

    {
        let provider = Arc::new(MockProvider::default());
        provider.hit("short.example", b"v1");
        let cache = IconCache::new(IconCacheConfig {
            db_path: Some(db_path.clone()),
            positive_ttl: Duration::from_millis(20),
            ..IconCacheConfig::default()
        });
        let _ = cache
            .get_or_fetch("favicon-im", "short.example", provider.clone())
            .await;
        assert_eq!(provider.count("short.example"), 1);
    }

    tokio::time::sleep(Duration::from_millis(40)).await;

    let provider = Arc::new(MockProvider::default());
    provider.hit("short.example", b"v2");
    let reopened = IconCache::new(IconCacheConfig {
        db_path: Some(db_path),
        positive_ttl: Duration::from_secs(60),
        ..IconCacheConfig::default()
    });
    assert_eq!(reopened.stats().await.entry_count, 0);
    let icon = reopened
        .get_or_fetch("favicon-im", "short.example", provider.clone())
        .await;
    assert!(matches!(
        icon,
        CachedIcon::Hit { ref bytes, .. } if bytes.as_ref() == b"v2"
    ));
    assert_eq!(provider.count("short.example"), 1);
}

#[test]
fn config_from_env_resolves_default_custom_and_memory_paths() {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    let db_path = Path::new("/data/netqmon.db");
    let default_cfg = IconCacheConfig::from_env_with(&mut |_| None, db_path);
    assert_eq!(
        default_cfg.db_path,
        Some(PathBuf::from("/data/icon-cache.db"))
    );

    let custom_cfg = IconCacheConfig::from_env_with(
        &mut |key| {
            (key == "NETQMON_ICON_CACHE_PATH").then(|| OsString::from("/var/cache/icons.db"))
        },
        db_path,
    );
    assert_eq!(
        custom_cfg.db_path,
        Some(PathBuf::from("/var/cache/icons.db"))
    );

    for value in ["memory", "MEMORY", ":memory:"] {
        let mem_cfg = IconCacheConfig::from_env_with(
            &mut |key| (key == "NETQMON_ICON_CACHE_PATH").then(|| OsString::from(value)),
            db_path,
        );
        assert_eq!(mem_cfg.db_path, None, "expected None for {value}");
    }
}

#[tokio::test]
#[ignore = "manual p2a-4 measurement"]
async fn p2a4_measure_icon_cache() {
    use std::mem::size_of;
    eprintln!(
        "ICON_SIZES config={}B cached_icon={}B stats={}B",
        size_of::<IconCacheConfig>(),
        size_of::<CachedIcon>(),
        size_of::<IconCacheStats>()
    );

    let provider = Arc::new(MockProvider::default());
    let payload = Box::leak(vec![0xABu8; 8192].into_boxed_slice());
    for i in 0..100 {
        provider.hit(&format!("hit-{i:04}.example"), payload);
    }
    for i in 0..1000 {
        provider.miss(&format!("miss-{i:04}.example"));
    }
    let cache = IconCache::new(IconCacheConfig::default());
    let mut est_heap = 0usize;
    for i in 0..100 {
        let host = format!("hit-{i:04}.example");
        let _ = cache
            .get_or_fetch("favicon-im", &host, provider.clone())
            .await;
        est_heap += ("favicon-im:".len() + host.len())
            + "image/png".len()
            + 8192
            + size_of::<String>() * 2
            + size_of::<CachedIcon>();
    }
    let stats_hits = cache.stats().await;
    for i in 0..1000 {
        let host = format!("miss-{i:04}.example");
        let _ = cache
            .get_or_fetch("favicon-im", &host, provider.clone())
            .await;
        est_heap +=
            ("favicon-im:".len() + host.len()) + size_of::<String>() + size_of::<CachedIcon>();
    }
    let stats_all = cache.stats().await;
    eprintln!(
        "ICON_MIXED hits_only=(entries={}, weighted={}B, cap={}B) with_1000_misses=(entries={}, weighted={}B, est_heap={}B, overhead_unweighed={}B)",
        stats_hits.entry_count,
        stats_hits.weighted_size_bytes,
        stats_hits.capacity_bytes,
        stats_all.entry_count,
        stats_all.weighted_size_bytes,
        est_heap,
        est_heap.saturating_sub(stats_all.weighted_size_bytes as usize)
    );

    let icon_16k = Box::leak(vec![0xCDu8; 16384].into_boxed_slice());
    let ws_provider = Arc::new(MockProvider::default());
    for i in 0..500 {
        ws_provider.hit(&format!("app-{i:04}.example"), icon_16k);
    }
    for cap_mib in [2u64, 4, 8, 16, 32] {
        let c = IconCache::new(IconCacheConfig {
            max_bytes: cap_mib * 1024 * 1024,
            ..IconCacheConfig::default()
        });
        let p = Arc::new(MockProvider::default());
        for i in 0..500 {
            p.hit(&format!("app-{i:04}.example"), icon_16k);
        }
        let mut total_reqs = 0usize;
        for step in 0..2000usize {
            let idx = if step % 5 != 0 {
                (step * 37) % 100
            } else {
                100 + ((step * 73) % 400)
            };
            let host = format!("app-{idx:04}.example");
            let _ = c.get_or_fetch("favicon-im", &host, p.clone()).await;
            total_reqs += 1;
        }
        let st = c.stats().await;
        let misses: usize = (0..500)
            .map(|i| p.count(&format!("app-{i:04}.example")))
            .sum();
        let hits = total_reqs - misses;
        eprintln!(
            "ICON_CAP_{cap_mib}MiB reqs={total_reqs} hits={hits} misses={misses} hit_rate={:.2}% entries={} weighted={}B",
            (hits as f64 / total_reqs as f64) * 100.0,
            st.entry_count,
            st.weighted_size_bytes
        );
    }
}
