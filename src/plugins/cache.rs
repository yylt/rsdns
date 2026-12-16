//! `cache` stage — cache-first query cache (core `DnsCache` + pipeline
//! stage).
//!
//! Fresh entries answer before rules. Retained positive entries can only
//! answer after a failed forward; neither kind of hit renews expiry.

use ahash::RandomState;
use hickory_proto::rr::rdata::svcb::SVCB;
use hickory_proto::rr::RecordType;
use log::warn;
use moka::future::Cache as MokaCache;
use moka::Expiry;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::config::{CacheConfig, Config};
use crate::metrics::{Counter, Gauge, MetricsRegistry};
use crate::plugins::util::{build_response_from_cache, build_servfail, cache_upstream_response};
use crate::query::{QueryContext, ResponseSource, Step};

// ---------------------------------------------------------------------------
// Cache core
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub name: String,
    pub qtype: RecordType,
}

impl CacheKey {
    pub fn new(name: impl Into<String>, qtype: RecordType) -> Self {
        Self {
            name: name.into(),
            qtype,
        }
    }
}

#[derive(Debug, Clone)]
pub enum CacheRecord {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(String),
    Mx {
        preference: u16,
        exchange: String,
    },
    Txt(Vec<String>),
    Https(SVCB),
    NxDomain,
    /// Empty NOERROR answer for a query type that has no records (NoData).
    NoData,
}

#[derive(Debug, Clone)]
pub struct CacheEntry {
    pub records: Arc<[CacheRecord]>,
    pub created_at: Instant,
    pub ttl: u32,
    /// Zero for entries ineligible for fallback, including negative answers.
    pub stale_secs: u32,
}

impl CacheEntry {
    fn lifetime(&self) -> Duration {
        Duration::from_secs(u64::from(self.ttl) + u64::from(self.stale_secs))
    }

    fn classify(self, now: Instant) -> CacheResult {
        let age = now.saturating_duration_since(self.created_at);
        if age < Duration::from_secs(self.ttl.into()) {
            CacheResult::Fresh(self)
        } else if age < self.lifetime() {
            CacheResult::Stale(self)
        } else {
            CacheResult::Miss
        }
    }

    pub fn action_name(&self) -> &'static str {
        if self.records.is_empty() {
            return "forward-cache-fail";
        }
        match &self.records[0] {
            CacheRecord::NxDomain => "forward-cache-nxdomain",
            CacheRecord::NoData => "forward-cache-nodata",
            _ => "forward-cache",
        }
    }

    pub fn remaining_ttl(&self, keep_ttl: bool) -> u32 {
        if keep_ttl {
            return self.ttl;
        }
        Duration::from_secs(self.ttl.into())
            .saturating_sub(self.created_at.elapsed())
            .as_secs() as u32
    }
}

/// Replacements start a new lifetime rather than inheriting the old deadline.
struct TtlExpiry;

impl Expiry<CacheKey, CacheEntry> for TtlExpiry {
    fn expire_after_create(&self, _key: &CacheKey, value: &CacheEntry, _created_at: Instant) -> Option<Duration> {
        Some(value.lifetime())
    }

    fn expire_after_update(
        &self,
        _key: &CacheKey,
        value: &CacheEntry,
        _updated_at: Instant,
        _duration_until_expiry: Option<Duration>,
    ) -> Option<Duration> {
        Some(value.lifetime())
    }
}

pub enum CacheResult {
    Fresh(CacheEntry),
    Stale(CacheEntry),
    Miss,
}

/// Per-operation cache metrics.  Created by the cache stage; attached to
/// the [`DnsCache`] via [`DnsCache::attach_metrics`].
#[derive(Clone, Default)]
pub struct CacheMetrics {
    pub lookup_total: Option<Counter>,
    pub entries: Option<Gauge>,
    pub stale_served: Option<Counter>,
}

impl CacheMetrics {
    /// Registers all cache metrics on `registry`.
    pub fn register(registry: &MetricsRegistry) -> Self {
        Self {
            lookup_total: Some(registry.counter("rsdns_cache_lookup_total", "Cache lookups", &["result"])),
            stale_served: Some(registry.counter(
                "rsdns_cache_stale_served_total",
                "Stale answers served after upstream failure",
                &[],
            )),
            entries: Some(registry.gauge("rsdns_cache_entries", "Current cache entries", &[])),
        }
    }
}

#[derive(Clone)]
pub struct DnsCache {
    inner: MokaCache<CacheKey, CacheEntry, RandomState>,
    min_ttl: u32,
    max_ttl: u32,
    keep_ttl: bool,
    stale: u32,
    metrics: Arc<std::sync::OnceLock<CacheMetrics>>,
}

impl DnsCache {
    /// Builds a cache with a shared metrics slot (filled in by the cache
    /// stage's `register_metrics`).
    pub fn new_metric(size: usize, min_ttl: u32, max_ttl: u32, keep_ttl: bool) -> Self {
        let metrics: Arc<std::sync::OnceLock<CacheMetrics>> = Arc::new(std::sync::OnceLock::new());
        let cache = MokaCache::builder()
            .max_capacity(size as u64)
            .expire_after(TtlExpiry)
            .build_with_hasher(RandomState::new());
        Self {
            inner: cache,
            min_ttl,
            max_ttl,
            keep_ttl,
            stale: 0,
            metrics,
        }
    }

    /// Attaches the metrics collected by the cache stage.
    pub fn attach_metrics(&self, metrics: CacheMetrics) {
        let _ = self.metrics.set(metrics);
        if let Some(m) = self.metrics.get() {
            if let Some(g) = &m.entries {
                g.set(self.inner.entry_count());
            }
        }
    }

    pub async fn get_cached(&self, key: &CacheKey) -> CacheResult {
        let result = match self.inner.get(key).await {
            Some(entry) => entry.classify(Instant::now()),
            None => CacheResult::Miss,
        };

        if let Some(m) = self.metrics.get() {
            let label = match &result {
                CacheResult::Fresh(_) => "fresh",
                CacheResult::Stale(_) => "stale",
                CacheResult::Miss => "miss",
            };
            if let Some(c) = &m.lookup_total {
                c.with_label_values(&[label]).inc();
            }
        }
        result
    }

    pub async fn put(&self, key: CacheKey, records: Vec<CacheRecord>, ttl: u32, allow_stale: bool) {
        let ttl = if self.keep_ttl {
            ttl
        } else {
            ttl.clamp(self.min_ttl, self.max_ttl)
        };
        let positive = !matches!(records.first(), None | Some(CacheRecord::NxDomain | CacheRecord::NoData));
        let stale_secs = if allow_stale && positive && ttl > 0 {
            self.stale
        } else {
            0
        };
        let entry = CacheEntry {
            records: records.into(),
            created_at: Instant::now(),
            ttl,
            stale_secs,
        };
        self.inner.insert(key, entry).await;
        if let Some(m) = self.metrics.get() {
            if let Some(g) = &m.entries {
                g.set(self.inner.entry_count());
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Stage
// ---------------------------------------------------------------------------

/// Builds the cache stage from the `cache:` config section (or the default).
pub fn init(config: &Config, registry: &MetricsRegistry) -> std::io::Result<Cache> {
    let cfg: CacheConfig = config
        .plugin_sections
        .get("cache")
        .cloned()
        .map(serde_yaml::from_value)
        .transpose()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("cache: {e}")))?
        .unwrap_or_default();
    let min = cfg.min_ttl.unwrap_or(60);
    let max = cfg.max_ttl.unwrap_or(3600);
    let keep = cfg.keep_ttl.unwrap_or(false);
    if !keep && min > max {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "cache.min_ttl exceeds max_ttl",
        ));
    }
    let mut cache = DnsCache::new_metric(cfg.size.unwrap_or(4096), min, max, keep);
    cache.stale = cfg.stale;
    cache.attach_metrics(CacheMetrics::register(registry));
    Ok(Cache { cache })
}

/// The cache stage.
pub struct Cache {
    cache: DnsCache,
}

impl Cache {
    /// Re-read after a group failure: the old answer may have expired or been refreshed.
    pub async fn lookup(&self, ctx: &mut QueryContext) -> Step {
        let fallback = ctx.source == ResponseSource::ForwardError;
        if ctx.skip_cache || (fallback && (self.cache.stale == 0 || ctx.dnssec_requested())) {
            return Step::Continue;
        }
        let (entry, source) = match self.cache.get_cached(&ctx.key).await {
            CacheResult::Fresh(entry) => (entry, ResponseSource::Cache),
            CacheResult::Stale(entry) if fallback => (entry, ResponseSource::Stale),
            _ => return Step::Continue,
        };
        let stale = source == ResponseSource::Stale;
        match build_response_from_cache(&ctx.msg, &entry, self.cache.keep_ttl && !stale) {
            Ok(resp) => {
                ctx.response = Some(resp);
                ctx.source = source;
                ctx.action = if stale { "cache-stale" } else { entry.action_name() }.into();
                if stale {
                    if let Some(counter) = self.cache.metrics.get().and_then(|m| m.stale_served.as_ref()) {
                        counter.inc();
                    }
                }
            }
            Err(e) => {
                warn!("building cache response for {} failed: {}", ctx.name(), e);
                ctx.response = Some(build_servfail(&ctx.msg));
            }
        }
        Step::Respond
    }

    pub async fn write_back(&self, ctx: &QueryContext) {
        if ctx.skip_cache || ctx.source != ResponseSource::Forward {
            return;
        }
        if let Some(response) = ctx.response.as_ref() {
            cache_upstream_response(&self.cache, &ctx.key, response, !ctx.dnssec_requested()).await;
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;
    use std::time::Duration;

    #[test]
    fn stale_config_requires_unsigned_seconds() {
        for value in ["-1", "1.5", "'300'", "5m", "4294967296"] {
            let config = Config::from_yaml_str(&format!("cache: {{stale: {value}}}")).unwrap();
            assert!(init(&config, &MetricsRegistry::new()).is_err(), "{value}");
        }
        let config = Config::from_yaml_str(r#"{"cache":{"stale":300}}"#).unwrap();
        assert_eq!(init(&config, &MetricsRegistry::new()).unwrap().cache.stale, 300);
    }

    #[test]
    fn stale_defaults_to_ten_minutes() {
        let partial: CacheConfig = serde_yaml::from_str("size: 100").unwrap();
        assert_eq!(partial.stale, 600);
        assert_eq!(init(&Config::default(), &MetricsRegistry::new()).unwrap().cache.stale, 600);
    }

    #[test]
    fn explicit_zero_disables_stale() {
        let config = Config::from_yaml_str("cache: {stale: 0}").unwrap();
        assert_eq!(init(&config, &MetricsRegistry::new()).unwrap().cache.stale, 0);
    }

    #[tokio::test]
    async fn only_complete_positive_forward_answers_can_be_retained() {
        use hickory_proto::op::ResponseCode;
        let config = Config::from_yaml_str("cache: {stale: 60}").unwrap();
        let stage = init(&config, &MetricsRegistry::new()).unwrap();
        let key = CacheKey::new("test.example", RecordType::A);
        let msg = crate::plugins::util::make_query_msg(&key.name, key.qtype).unwrap();
        let mut response =
            crate::plugins::util::build_hosts_response(&msg, &key.name, key.qtype, &[Ipv4Addr::LOCALHOST.into()])
                .unwrap();
        let mut ctx = QueryContext::new(msg, key.clone(), "127.0.0.1:1".parse().unwrap(), "udp", Instant::now(), 0);
        ctx.source = ResponseSource::Forward;
        for (rcode, truncated) in [(ResponseCode::FormErr, false), (ResponseCode::NoError, true)] {
            response.metadata.response_code = rcode;
            response.metadata.truncation = truncated;
            ctx.response = Some(response.clone());
            stage.write_back(&ctx).await;
            assert!(stage.cache.inner.get(&key).await.is_none());
        }
        response.metadata.truncation = false;
        ctx.response = Some(response);
        for (cd, dnssec_ok, expected) in [(true, false, 0), (false, true, 0), (false, false, 60)] {
            ctx.msg.metadata.checking_disabled = cd;
            ctx.msg.edns.get_or_insert_default().set_dnssec_ok(dnssec_ok);
            stage.write_back(&ctx).await;
            assert_eq!(stage.cache.inner.get(&key).await.unwrap().stale_secs, expected);
        }
    }

    #[tokio::test]
    async fn stale_boundaries_follow_effective_ttl() {
        let key = CacheKey::new("ttl.test", RecordType::A);
        let ip = CacheRecord::A(Ipv4Addr::LOCALHOST);
        for (keep, ttl, effective) in [(false, 1, 5), (false, 20, 10), (true, 20, 20)] {
            let mut cache = DnsCache::new_metric(10, 5, 10, keep);
            cache.stale = 3;
            for (record, eligible) in [
                (ip.clone(), true),
                (CacheRecord::NxDomain, false),
                (CacheRecord::NoData, false),
            ] {
                cache.put(key.clone(), vec![record], ttl, true).await;
                let entry = cache.inner.get(&key).await.unwrap();
                let end = entry.created_at + Duration::from_secs(effective);
                assert!(matches!(
                    entry.clone().classify(end - Duration::from_nanos(1)),
                    CacheResult::Fresh(_)
                ));
                assert_eq!(matches!(entry.clone().classify(end), CacheResult::Stale(_)), eligible);
                assert!(matches!(entry.classify(end + Duration::from_secs(3)), CacheResult::Miss));
            }
        }
        let mut cache = DnsCache::new_metric(10, 0, 10, false);
        cache.stale = 3;
        cache.put(key.clone(), vec![ip], 0, true).await;
        assert!(matches!(cache.get_cached(&key).await, CacheResult::Miss));
    }

    #[tokio::test]
    async fn stale_fallback_rechecks_entry_and_never_renews_it() {
        let metrics = MetricsRegistry::new();
        let config = Config::from_yaml_str("cache: {keep_ttl: true, stale: 60}").unwrap();
        let stage = init(&config, &metrics).unwrap();
        let key = CacheKey::new("stale.test", RecordType::A);
        let msg = crate::plugins::util::make_query_msg(&key.name, key.qtype).unwrap();
        let mut ctx = QueryContext::new(msg, key.clone(), "127.0.0.1:1".parse().unwrap(), "udp", Instant::now(), 0);
        let created_at = Instant::now() - Duration::from_secs(2);
        stage
            .cache
            .inner
            .insert(
                key.clone(),
                CacheEntry {
                    records: vec![CacheRecord::A(Ipv4Addr::LOCALHOST)].into(),
                    created_at,
                    ttl: 1,
                    stale_secs: 60,
                },
            )
            .await;
        assert_eq!(stage.lookup(&mut ctx).await, Step::Continue);
        ctx.source = ResponseSource::ForwardError;
        ctx.skip_cache = true;
        assert_eq!(stage.lookup(&mut ctx).await, Step::Continue);
        ctx.skip_cache = false;
        ctx.msg.metadata.checking_disabled = true;
        assert_eq!(stage.lookup(&mut ctx).await, Step::Continue);
        ctx.msg.metadata.checking_disabled = false;
        ctx.msg.edns.get_or_insert_default().set_dnssec_ok(true);
        assert_eq!(stage.lookup(&mut ctx).await, Step::Continue);
        ctx.msg.edns = None;
        assert_eq!(stage.lookup(&mut ctx).await, Step::Respond);
        assert_eq!(ctx.action, "cache-stale");
        assert_eq!(ctx.response.as_ref().unwrap().answers[0].ttl, 0);
        stage.write_back(&ctx).await;
        assert_eq!(stage.cache.inner.get(&key).await.unwrap().created_at, created_at);
        let text = metrics.encode_text();
        assert!(text.contains("rsdns_cache_stale_served_total 1"));
        assert!(text.contains("rsdns_cache_lookup_total{result=\"stale\"} 2"));

        ctx.source = ResponseSource::ForwardError;
        stage
            .cache
            .put(key, vec![CacheRecord::A(Ipv4Addr::LOCALHOST)], 30, true)
            .await;
        assert_eq!(stage.lookup(&mut ctx).await, Step::Respond);
        assert_eq!(ctx.source, ResponseSource::Cache);
        assert_eq!(ctx.response.unwrap().answers[0].ttl, 30);
    }

    #[tokio::test]
    async fn test_cache_fresh() {
        let cache = DnsCache::new_metric(10, 60, 3600, false);
        let key = CacheKey::new("example.com", RecordType::A);
        let records = vec![CacheRecord::A(Ipv4Addr::new(1, 2, 3, 4))];
        cache.put(key.clone(), records.clone(), 300, true).await;

        let result = cache.get_cached(&key).await;
        assert!(matches!(result, CacheResult::Fresh(_)));
    }

    #[tokio::test]
    async fn test_cache_auto_expire() {
        // 每条目 TTL 由 moka 自动过期：短 TTL 写入后，超过 TTL 即 miss。
        let cache = DnsCache::new_metric(10, 0, 1, false);
        let key = CacheKey::new("expire.com", RecordType::A);
        cache
            .put(key.clone(), vec![CacheRecord::A(Ipv4Addr::new(1, 2, 3, 4))], 1, true)
            .await;

        let result = cache.get_cached(&key).await;
        assert!(matches!(result, CacheResult::Fresh(_)));
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let result = cache.get_cached(&key).await;
        assert!(matches!(result, CacheResult::Miss));
    }

    #[tokio::test]
    async fn test_cache_put_resets_ttl() {
        // 同 key 重新 put 后 TTL 从新值重新计时（expire_after_update 覆盖生效）。
        let cache = DnsCache::new_metric(10, 0, 3600, false);
        let key = CacheKey::new("refresh.com", RecordType::A);
        cache
            .put(key.clone(), vec![CacheRecord::A(Ipv4Addr::new(1, 2, 3, 4))], 1, true)
            .await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        cache
            .put(key.clone(), vec![CacheRecord::A(Ipv4Addr::new(1, 2, 3, 4))], 1, true)
            .await;
        // 重新插入后仍应命中，且剩余 TTL 接近 1s（而非只剩 0.5s）。
        tokio::time::sleep(Duration::from_millis(600)).await;
        if let CacheResult::Fresh(entry) = cache.get_cached(&key).await {
            assert_eq!(entry.remaining_ttl(false), 0, "remaining TTL after 600ms of 1s TTL");
        } else {
            panic!("expected Fresh after re-insert");
        }
    }

    #[tokio::test]
    async fn test_cache_miss() {
        let cache = DnsCache::new_metric(10, 60, 3600, false);
        let key = CacheKey::new("miss.com", RecordType::A);
        let result = cache.get_cached(&key).await;
        assert!(matches!(result, CacheResult::Miss));
    }

    #[tokio::test]
    async fn test_cache_empty_entry() {
        let cache = DnsCache::new_metric(10, 60, 3600, false);
        let key = CacheKey::new("block.test", RecordType::A);
        cache.put(key.clone(), vec![], 300, true).await;
        let result = cache.get_cached(&key).await;
        assert!(matches!(result, CacheResult::Fresh(_)));
    }

    #[tokio::test]
    async fn test_cache_nodata_action_name() {
        let cache = DnsCache::new_metric(10, 60, 3600, false);
        let key = CacheKey::new("nodata.test", RecordType::A);
        cache.put(key.clone(), vec![CacheRecord::NoData], 300, true).await;
        if let CacheResult::Fresh(entry) = cache.get_cached(&key).await {
            assert_eq!(entry.action_name(), "forward-cache-nodata");
        } else {
            panic!("expected Fresh");
        }
    }

    #[tokio::test]
    async fn test_remaining_ttl_decrement() {
        let cache = DnsCache::new_metric(10, 0, 3600, false);
        let key = CacheKey::new("ttl.test", RecordType::A);
        let records = vec![CacheRecord::A(Ipv4Addr::new(1, 2, 3, 4))];
        cache.put(key.clone(), records, 5, true).await;
        tokio::time::sleep(Duration::from_millis(1100)).await;

        if let CacheResult::Fresh(entry) = cache.get_cached(&key).await {
            let remaining = entry.remaining_ttl(false);
            assert!(remaining < 5, "remaining_ttl should decrement: {}", remaining);
        } else {
            panic!("expected Fresh");
        }
    }

    #[tokio::test]
    async fn test_remaining_ttl_keepttl() {
        let cache = DnsCache::new_metric(10, 0, 3600, true);
        let key = CacheKey::new("keepttl.test", RecordType::A);
        let records = vec![CacheRecord::A(Ipv4Addr::new(1, 2, 3, 4))];
        cache.put(key.clone(), records, 5, true).await;
        tokio::time::sleep(Duration::from_millis(1100)).await;

        if let CacheResult::Fresh(entry) = cache.get_cached(&key).await {
            let remaining = entry.remaining_ttl(true);
            assert_eq!(remaining, 5, "keep_ttl should return original TTL");
        } else {
            panic!("expected Fresh");
        }
    }

    #[tokio::test]
    async fn test_cache_hits_do_not_reset_expiry() {
        for keep_ttl in [false, true] {
            for record in [
                CacheRecord::A(Ipv4Addr::new(1, 2, 3, 4)),
                CacheRecord::NxDomain,
                CacheRecord::NoData,
            ] {
                let stage = Cache {
                    cache: DnsCache::new_metric(10, 120, 3600, keep_ttl),
                };
                let key = CacheKey::new("hit.test", RecordType::A);
                stage.cache.put(key.clone(), vec![record], 300, true).await;
                let CacheResult::Fresh(original) = stage.cache.get_cached(&key).await else {
                    panic!("expected initial cache entry");
                };
                let mut ctx = QueryContext::new(
                    crate::plugins::util::make_query_msg("hit.test", RecordType::A).unwrap(),
                    key.clone(),
                    std::net::SocketAddr::from_str("127.0.0.1:5353").unwrap(),
                    "udp",
                    Instant::now(),
                    0,
                );
                for _ in 0..3 {
                    assert!(stage.lookup(&mut ctx).await.is_respond());
                    stage.write_back(&ctx).await;
                    let CacheResult::Fresh(entry) = stage.cache.get_cached(&key).await else {
                        panic!("expected cache entry after hit");
                    };
                    assert_eq!(entry.created_at, original.created_at, "cache hit must not restart expiry");
                    assert_eq!(entry.ttl, original.ttl, "cache hit must not rewrite TTL");
                }
            }
        }
    }

    #[tokio::test]
    async fn test_cache_preserves_group_flags() {
        let stage = Cache {
            cache: DnsCache::new_metric(10, 0, 3600, false),
        };
        let key = CacheKey::new("hit.test", RecordType::A);
        stage
            .cache
            .put(key.clone(), vec![CacheRecord::A(Ipv4Addr::new(1, 2, 3, 4))], 300, true)
            .await;
        for skip_balance in [false, true] {
            let mut ctx = QueryContext::new(
                crate::plugins::util::make_query_msg("hit.test", RecordType::A).unwrap(),
                key.clone(),
                std::net::SocketAddr::from_str("127.0.0.1:5353").unwrap(),
                "udp",
                Instant::now(),
                0,
            );
            ctx.skip_balance = skip_balance;
            assert!(stage.lookup(&mut ctx).await.is_respond());
            assert_eq!(ctx.skip_balance, skip_balance);
            ctx.response = None;
            ctx.skip_cache = true;
            assert!(!stage.lookup(&mut ctx).await.is_respond());
            assert!(ctx.response.is_none());
            ctx.source = ResponseSource::Forward;
            ctx.key = CacheKey::new(format!("uncached-{skip_balance}.test"), RecordType::A);
            ctx.response = Some(
                crate::plugins::util::build_hosts_response(
                    &ctx.msg,
                    &ctx.key.name,
                    RecordType::A,
                    &[Ipv4Addr::new(1, 2, 3, 4).into()],
                )
                .unwrap(),
            );
            stage.write_back(&ctx).await;
            assert!(matches!(stage.cache.get_cached(&ctx.key).await, CacheResult::Miss));
            ctx.skip_cache = false;
            stage.write_back(&ctx).await;
            assert!(matches!(stage.cache.get_cached(&ctx.key).await, CacheResult::Fresh(_)));
        }
    }
}
