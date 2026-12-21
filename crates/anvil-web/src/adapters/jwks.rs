//! Remote JWK Sets with a per-URI cache and a throttled forced refresh: the one implementation
//! behind upstream identity providers' `jwks_uri` ([`super::upstream`]) and clients registered
//! with a `jwks_uri` ([`ClientJwksHttp`], RFC 7591 §2). Every fetch goes through the single
//! SSRF-guarded [`OutboundClient`] (private, loopback and link-local destinations blocked unless
//! allow-listed, plain http only in development mode, no redirects, no proxies, timeouts).
//!
//! - An entry is fresh for the response's `Cache-Control: max-age`, clamped to the policy's
//!   [min, max] ([`JwksCachePolicy::default_ttl`] when absent; `no-store` / `no-cache` count as the
//!   minimum).
//! - `force_refresh` (a token or assertion with an unknown `kid`) refetches at most once per
//!   [`JwksCachePolicy::refresh_throttle`] per URI; a throttled request returns the cached set
//!   (or fetches when nothing is cached), so a flood of tokens with random `kid`s cannot turn
//!   into a flood of requests to the key server.
//! - The body is capped ([`JwksCachePolicy::body_limit`]) while streaming, the request has the
//!   policy's total timeout, the `Content-Type` is not checked (servers label JWK Sets
//!   `application/json`, `application/jwk-set+json` or worse), and a document that is not a JWK
//!   Set, or carries private key members (`d`, `p`, `k`, ...), is rejected.
//! - Failures depend on the policy. [`JwksCachePolicy::UPSTREAM`] fails closed: a failed fetch
//!   is an error, never a stale or empty set, and nothing about the failure is remembered.
//!   [`JwksCachePolicy::CLIENT`] keeps serving the last good set for
//!   [`JwksCachePolicy::stale_grace`] after it went stale when a refetch fails, and after a
//!   failure does not fetch the URI again for [`JwksCachePolicy::failure_cooldown`] (a client
//!   whose key server is down cannot make every token request a new outbound request).
//!
//! The cache lives in process memory: with several AnvilID instances each one fetches and caches
//! on its own (a key rotation is seen by each instance after its own refresh).

use std::sync::Arc;
use std::time::{Duration, Instant};

use anvil_core::ports::{ClientJwksSource, UpstreamError};
use anvil_jose::Jwks;
use moka::Expiry;
use moka::sync::Cache;
use reqwest::header::{ACCEPT, CACHE_CONTROL, HeaderValue};

use crate::adapters::outbound::{LIMIT_DOCUMENT, OutboundClient, read_capped};

/// Lower bound of the cache lifetime.
pub const MIN_TTL: Duration = Duration::from_secs(300);
/// Upper bound of the cache lifetime.
pub const MAX_TTL: Duration = Duration::from_secs(86_400);
/// Lifetime when the response has no usable `max-age`.
pub const DEFAULT_TTL: Duration = Duration::from_secs(3600);
/// At most one forced refresh per URI within this window.
pub const REFRESH_THROTTLE: Duration = Duration::from_secs(60);
/// Body limit of a client's JWK Set (dozens of keys; a set is a few KiB).
pub const LIMIT_CLIENT_JWKS: usize = 64 * 1024;
/// Total timeout of a client JWK Set fetch (the token request waits for it).
pub const CLIENT_FETCH_TIMEOUT: Duration = Duration::from_secs(5);
/// How long after going stale a client's last good set is served while its URI fails.
pub const CLIENT_STALE_GRACE: Duration = Duration::from_secs(3600);
/// After a failed client JWK Set fetch, the URI is not fetched again for this long.
pub const CLIENT_FAILURE_COOLDOWN: Duration = Duration::from_secs(30);
const MAX_ENTRIES: u64 = 10_000;

/// How a [`JwksCache`] caches, bounds and fails (module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JwksCachePolicy {
    pub min_ttl: Duration,
    pub max_ttl: Duration,
    pub default_ttl: Duration,
    pub refresh_throttle: Duration,
    /// Streaming body limit of one fetch.
    pub body_limit: usize,
    /// Total timeout of one fetch; `None` = the outbound client's default.
    pub timeout: Option<Duration>,
    /// How long a stale set is still served when its refetch fails; zero = fail closed.
    pub stale_grace: Duration,
    /// How long after a failed fetch the URI is not fetched again; zero = always retry.
    pub failure_cooldown: Duration,
}

impl JwksCachePolicy {
    /// Upstream identity providers: fail closed.
    pub const UPSTREAM: Self = Self {
        min_ttl: MIN_TTL,
        max_ttl: MAX_TTL,
        default_ttl: DEFAULT_TTL,
        refresh_throttle: REFRESH_THROTTLE,
        body_limit: LIMIT_DOCUMENT,
        timeout: None,
        stale_grace: Duration::ZERO,
        failure_cooldown: Duration::ZERO,
    };

    /// Clients registered with a `jwks_uri`: smaller body, shorter timeout, bounded stale
    /// serving and a failure cooldown.
    pub const CLIENT: Self = Self {
        min_ttl: MIN_TTL,
        max_ttl: MAX_TTL,
        default_ttl: DEFAULT_TTL,
        refresh_throttle: REFRESH_THROTTLE,
        body_limit: LIMIT_CLIENT_JWKS,
        timeout: Some(CLIENT_FETCH_TIMEOUT),
        stale_grace: CLIENT_STALE_GRACE,
        failure_cooldown: CLIENT_FAILURE_COOLDOWN,
    };

    /// The freshness lifetime for a response with this `Cache-Control` value.
    pub fn ttl(&self, cache_control: Option<&str>) -> Duration {
        let Some(value) = cache_control else {
            return self.default_ttl;
        };
        let mut max_age = None;
        for directive in value.split(',') {
            let lower = directive.trim().to_ascii_lowercase();
            if lower == "no-store" || lower == "no-cache" {
                return self.min_ttl;
            }
            if let Some(v) = lower.strip_prefix("max-age=") {
                match v.trim_matches('"').parse::<u64>() {
                    Ok(secs) => max_age = Some(Duration::from_secs(secs)),
                    // An unparsable (e.g. overflowing) value: fall back to the default.
                    Err(_) => return self.default_ttl,
                }
            }
        }
        max_age.map_or(self.default_ttl, |ttl| {
            ttl.clamp(self.min_ttl, self.max_ttl)
        })
    }
}

/// The cache lifetime of an upstream JWK Set for this `Cache-Control` value
/// ([`JwksCachePolicy::UPSTREAM`]).
pub fn ttl_from_cache_control(value: Option<&str>) -> Duration {
    JwksCachePolicy::UPSTREAM.ttl(value)
}

#[derive(Clone)]
struct Entry {
    jwks: Arc<Jwks>,
    /// Fresh until then; served stale after it only within the grace period.
    fresh_until: Instant,
    /// How long moka keeps the entry: freshness plus the stale grace.
    keep: Duration,
}

struct PerEntryTtl;

impl Expiry<String, Entry> for PerEntryTtl {
    fn expire_after_create(
        &self,
        _key: &String,
        value: &Entry,
        _created_at: Instant,
    ) -> Option<Duration> {
        Some(value.keep)
    }

    fn expire_after_update(
        &self,
        _key: &String,
        value: &Entry,
        _updated_at: Instant,
        _duration_until_expiry: Option<Duration>,
    ) -> Option<Duration> {
        Some(value.keep)
    }
}

/// JWK Sets keyed by URI, the forced-refresh throttle and (with a failure cooldown) the recent
/// failures.
#[derive(Clone)]
pub struct JwksCache {
    policy: JwksCachePolicy,
    sets: Cache<String, Entry>,
    forced: Cache<String, ()>,
    failures: Option<Cache<String, UpstreamError>>,
}

impl Default for JwksCache {
    fn default() -> Self {
        Self::new()
    }
}

impl JwksCache {
    /// The upstream cache ([`JwksCachePolicy::UPSTREAM`]).
    pub fn new() -> Self {
        Self::with_policy(JwksCachePolicy::UPSTREAM)
    }

    pub fn with_policy(policy: JwksCachePolicy) -> Self {
        Self {
            policy,
            sets: Cache::builder()
                .max_capacity(MAX_ENTRIES)
                .expire_after(PerEntryTtl)
                .build(),
            forced: Cache::builder()
                .max_capacity(MAX_ENTRIES)
                .time_to_live(policy.refresh_throttle)
                .build(),
            failures: (!policy.failure_cooldown.is_zero()).then(|| {
                Cache::builder()
                    .max_capacity(MAX_ENTRIES)
                    .time_to_live(policy.failure_cooldown)
                    .build()
            }),
        }
    }

    pub fn policy(&self) -> &JwksCachePolicy {
        &self.policy
    }

    /// The JWK Set at `uri`; see the module docs for caching, `force_refresh` and failures.
    pub async fn get(
        &self,
        outbound: &OutboundClient,
        uri: &str,
        force_refresh: bool,
    ) -> Result<Arc<Jwks>, UpstreamError> {
        let cached = self.sets.get(uri);
        let fresh = cached
            .as_ref()
            .is_some_and(|e| Instant::now() < e.fresh_until);
        let refetch = match (&cached, fresh, force_refresh) {
            (None, _, _) | (Some(_), false, _) => true,
            (Some(_), true, false) => false,
            // Atomic: only the first forced request within the window wins.
            (Some(_), true, true) => self.forced.entry_by_ref(uri).or_insert(()).is_fresh(),
        };
        if !refetch && let Some(entry) = cached {
            return Ok(entry.jwks);
        }
        // A recent failure: no new request. Serve what is still cached, else the failure.
        if let Some(err) = self.failures.as_ref().and_then(|f| f.get(uri)) {
            return match cached {
                Some(entry) if fresh || !self.policy.stale_grace.is_zero() => Ok(entry.jwks),
                _ => Err(err),
            };
        }
        match fetch(outbound, uri, &self.policy).await {
            Ok(entry) => {
                let jwks = Arc::clone(&entry.jwks);
                self.sets.insert(uri.to_owned(), entry);
                Ok(jwks)
            }
            Err(err) => {
                if let Some(failures) = &self.failures {
                    failures.insert(uri.to_owned(), err.clone());
                }
                tracing::debug!(
                    host = %super::upstream::log_host(uri),
                    error = %err,
                    stale_served = cached.is_some() && !self.policy.stale_grace.is_zero(),
                    "JWKS fetch failed"
                );
                // Only a policy with a grace period serves the last good set (moka keeps an
                // entry for its freshness plus the grace, so a present entry is within it).
                match cached {
                    Some(entry) if !self.policy.stale_grace.is_zero() => Ok(entry.jwks),
                    _ => Err(err),
                }
            }
        }
    }
}

async fn fetch(
    outbound: &OutboundClient,
    uri: &str,
    policy: &JwksCachePolicy,
) -> Result<Entry, UpstreamError> {
    tracing::debug!(host = %super::upstream::log_host(uri), "fetching JWKS");
    let mut request = outbound.get(uri)?.header(
        ACCEPT,
        HeaderValue::from_static("application/jwk-set+json, application/json"),
    );
    if let Some(timeout) = policy.timeout {
        request = request.timeout(timeout);
    }
    let resp = request.send().await?;
    let ttl = policy.ttl(
        resp.headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
    );
    let body = read_capped(resp, policy.body_limit).await?;
    let text =
        std::str::from_utf8(&body).map_err(|_| UpstreamError::InvalidResponse("malformed JWKS"))?;
    let jwks = Jwks::parse(text).map_err(|_| UpstreamError::InvalidResponse("malformed JWKS"))?;
    Ok(Entry {
        jwks: Arc::new(jwks),
        fresh_until: Instant::now() + ttl,
        keep: ttl + policy.stale_grace,
    })
}

/// The [`ClientJwksSource`] of the application: the JWK Sets of clients registered with a
/// `jwks_uri`, in their own [`JwksCache`] ([`JwksCachePolicy::CLIENT`]) on the guarded outbound
/// client. Cheap to clone; clones share the cache.
#[derive(Clone)]
pub struct ClientJwksHttp {
    outbound: Arc<OutboundClient>,
    cache: JwksCache,
}

impl std::fmt::Debug for ClientJwksHttp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientJwksHttp")
            .field("policy", self.cache.policy())
            .finish_non_exhaustive()
    }
}

impl ClientJwksHttp {
    pub fn new(outbound: Arc<OutboundClient>) -> Self {
        Self::with_policy(outbound, JwksCachePolicy::CLIENT)
    }

    pub fn with_policy(outbound: Arc<OutboundClient>, policy: JwksCachePolicy) -> Self {
        Self {
            outbound,
            cache: JwksCache::with_policy(policy),
        }
    }
}

#[async_trait::async_trait]
impl ClientJwksSource for ClientJwksHttp {
    async fn client_jwks(
        &self,
        jwks_uri: &str,
        force_refresh: bool,
    ) -> Result<Jwks, UpstreamError> {
        self.cache
            .get(&self.outbound, jwks_uri, force_refresh)
            .await
            .map(|set| (*set).clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ttl_is_clamped_and_defaulted() {
        let s = Duration::from_secs;
        assert_eq!(ttl_from_cache_control(None), DEFAULT_TTL);
        assert_eq!(ttl_from_cache_control(Some("public")), DEFAULT_TTL);
        assert_eq!(ttl_from_cache_control(Some("max-age=1")), MIN_TTL);
        assert_eq!(ttl_from_cache_control(Some("max-age=0")), MIN_TTL);
        assert_eq!(
            ttl_from_cache_control(Some("public, max-age=7200, must-revalidate")),
            s(7200)
        );
        assert_eq!(ttl_from_cache_control(Some("MAX-AGE=999999")), MAX_TTL);
        assert_eq!(ttl_from_cache_control(Some("no-store")), MIN_TTL);
        assert_eq!(ttl_from_cache_control(Some("max-age=abc")), DEFAULT_TTL);
        assert_eq!(
            ttl_from_cache_control(Some("max-age=99999999999999999999999")),
            DEFAULT_TTL
        );
    }

    #[test]
    fn client_policy_bounds() {
        let p = JwksCachePolicy::CLIENT;
        assert_eq!(p.ttl(Some("max-age=1")), MIN_TTL);
        assert_eq!(p.ttl(Some("max-age=604800")), MAX_TTL);
        assert_eq!(p.ttl(None), DEFAULT_TTL);
        assert!(p.body_limit < LIMIT_DOCUMENT);
        assert!(!p.stale_grace.is_zero() && p.stale_grace <= MAX_TTL);
        assert!(!p.failure_cooldown.is_zero());
        assert!(
            p.timeout
                .is_some_and(|t| t < crate::adapters::outbound::TOTAL_TIMEOUT)
        );
        let u = JwksCachePolicy::UPSTREAM;
        assert!(u.stale_grace.is_zero() && u.failure_cooldown.is_zero());
    }
}
