//! Request telemetry (OPS-08): the one request span/log/metrics layer, the metric names and
//! their descriptions, and the `/metrics` route.
//!
//! # Redaction by construction
//!
//! The layer never reads the URI into telemetry. Spans and the access log carry the **matched
//! route template** (`/authorize`, `/api/admin/v1/users/{id}`, or `unmatched`), the resolved
//! tenant slug, the status and the latency. Query strings (`login_hint`, `code`, `state`), raw
//! paths, client IPs, client ids and user identifiers never appear. Metrics are labelled only
//! with bounded classes: `route_class` (`auth`, `token`, `admin`, `default`, `health`,
//! `metrics`, `console`, `assets`) and `status_class` (`2xx` …); never a tenant or client.
//!
//! # How the pieces fit
//!
//! - `observe` wraps the whole router (outermost after the request id). It opens span
//!   `http.request`, runs the request inside it and, when the response is back, records the
//!   fields, writes the access log line and updates the HTTP metrics.
//! - `record_route` is a route layer on the inner (tenant-relative) and outer routers. Only
//!   there is axum's `MatchedPath` known; it hands the template back on the response.
//! - `tenant_context` runs right after tenant resolution: it records the tenant slug on the
//!   current span and hands the tenant-relative route class back on the response.
//! - Incoming trace context (`traceparent`) is continued only when the TCP peer is a trusted
//!   proxy ([`AppConfig::trusted_proxies`](crate::AppConfig)) and the binary installed a
//!   [`TraceContextHook`] (OTLP export configured). Anyone else cannot choose our trace ids.
//!
//! # Metric owners
//!
//! Each metric is incremented in exactly one place:
//!
//! | Metric | Labels | Owner |
//! | ------ | ------ | ----- |
//! | [`HTTP_REQUESTS_TOTAL`], [`HTTP_REQUEST_DURATION_SECONDS`] | `route_class`, `status_class` / `route_class` | `observe` |
//! | [`RATELIMIT_REJECTIONS_TOTAL`] | `route_class` | `layers::ratelimit` (layer and `guard_attempt`) |
//! | [`AUTH_ATTEMPTS_TOTAL`] | `method`, `outcome` | `layers::ratelimit::record_attempt` |
//! | [`JOBS_RUNS_TOTAL`] | `job`, `outcome` | the binary's lease runner (`anvilid` jobs) |
//! | [`TOKENS_ISSUED_TOTAL`], [`REFRESH_REUSE_TOTAL`] | `grant` / none | the token endpoint (05-12) |
//! | [`WEBHOOK_DELIVERIES_TOTAL`], [`WEBHOOK_DELIVERY_DURATION_SECONDS`] | `outcome` | `record_webhook_delivery` (the webhook worker, 05-14) |
//! | [`RATELIMIT_BACKEND_ERRORS_TOTAL`] | `operation`, `reason` | the shared limiter backend (05-08) |
//! | [`BUILD_INFO`] | `version` | [`record_build_info`] (the binary, once the recorder is installed) |
//! | [`EMAILS_SENT_TOTAL`] | `kind`, `outcome` | [`record_email`] (the outbox worker's delivery hook) |
//! | [`DB_POOL_CONNECTIONS`], [`DB_POOL_MAX_CONNECTIONS`] | `state` / none | [`sample_db_pool`] (a task of the binary) |
//! | [`SESSIONS_CREATED_TOTAL`] | `kind` | `CookiePolicy::new_session_cookie` (every new sign-in session's cookie) |
//! | [`UPSTREAM_REQUESTS_TOTAL`] | `operation`, `outcome` | the upstream adapter (`adapters::upstream::UpstreamHttp`) |
//!
//! Label values come from closed enums: `method` is an [`AuthMethod`](anvil_core::model::AuthMethod) (the audit log's sign-in
//! methods), session `kind` a [`SessionAuth`], email `kind` an [`EmailKind`] (or `other`).
//! Second-factor checks (TOTP and recovery codes) are attempts with `method` `totp` or
//! `recovery_code`; there is no separate MFA metric.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anvil_cache::limiter::RouteClass;
use anvil_core::flow::engine::SessionAuth;
use anvil_core::model::EmailKind;
use anvil_core::ports::{PoolStats, Storage, UpstreamError};
use axum::Router;
use axum::extract::{ConnectInfo, MatchedPath, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use tracing::Instrument as _;
use tracing::field::Empty;

use crate::layers::ratelimit::classify;
use crate::state::AppState;
use crate::tenant::ResolvedTenant;

/// Requests served, by `route_class` and `status_class`.
pub const HTTP_REQUESTS_TOTAL: &str = "anvil_http_requests_total";
/// Request latency in seconds (histogram), by `route_class`.
pub const HTTP_REQUEST_DURATION_SECONDS: &str = "anvil_http_request_duration_seconds";
/// Requests rejected by the rate limiter, by `route_class`.
pub const RATELIMIT_REJECTIONS_TOTAL: &str = "anvil_ratelimit_rejections_total";
/// Interactive authentication attempts, by `method` ([`AuthMethod`](anvil_core::model::AuthMethod)) and `outcome` (`success`,
/// `failure`).
pub const AUTH_ATTEMPTS_TOTAL: &str = "anvil_auth_attempts_total";
/// Leased periodic job runs, by `job` and `outcome` (`ran`, `lease_held`, `lease_error`).
pub const JOBS_RUNS_TOTAL: &str = "anvil_jobs_runs_total";
/// Access tokens issued, by `grant`.
pub const TOKENS_ISSUED_TOTAL: &str = "anvil_tokens_issued_total";
/// Refresh-token reuse detections (the token family is revoked).
pub const REFRESH_REUSE_TOTAL: &str = "anvil_refresh_reuse_total";
/// Webhook delivery attempts, by `outcome`.
pub const WEBHOOK_DELIVERIES_TOTAL: &str = "anvil_webhook_deliveries_total";
/// Errors talking to the shared rate-limit backend.
pub const RATELIMIT_BACKEND_ERRORS_TOTAL: &str = "anvil_ratelimit_backend_errors_total";
/// Constant 1, labelled with the running `version`.
pub const BUILD_INFO: &str = "anvil_build_info";
/// Outbox delivery attempts, by email `kind` and `outcome` (`sent`, `failed`; a failed attempt
/// is retried with backoff).
pub const EMAILS_SENT_TOTAL: &str = "anvil_emails_sent_total";
/// Open database connections, by `state` (`idle`, `in_use`), sampled every
/// [`POOL_SAMPLE_INTERVAL`].
pub const DB_POOL_CONNECTIONS: &str = "anvil_db_pool_connections";
/// The most database connections the storage backend may open.
pub const DB_POOL_MAX_CONNECTIONS: &str = "anvil_db_pool_max_connections";
/// Browser sessions created by a sign-in, by `kind` ([`SessionAuth`]).
pub const SESSIONS_CREATED_TOTAL: &str = "anvil_sessions_created_total";
/// Calls to upstream identity providers, by `operation` (`discovery`, `jwks`, `token`, `api`)
/// and `outcome`. Discovery and JWKS calls may be answered from the cache.
pub const UPSTREAM_REQUESTS_TOTAL: &str = "anvil_upstream_requests_total";
/// Duration of a webhook POST in seconds (histogram), by the attempt's `outcome` (the labels of
/// [`WEBHOOK_DELIVERIES_TOTAL`]). Attempts that were never sent are not observed.
pub const WEBHOOK_DELIVERY_DURATION_SECONDS: &str = "anvil_webhook_delivery_duration_seconds";

/// Every metric name, for tests and the exporter configuration.
pub const METRIC_NAMES: &[&str] = &[
    HTTP_REQUESTS_TOTAL,
    HTTP_REQUEST_DURATION_SECONDS,
    RATELIMIT_REJECTIONS_TOTAL,
    AUTH_ATTEMPTS_TOTAL,
    JOBS_RUNS_TOTAL,
    TOKENS_ISSUED_TOTAL,
    REFRESH_REUSE_TOTAL,
    WEBHOOK_DELIVERIES_TOTAL,
    RATELIMIT_BACKEND_ERRORS_TOTAL,
    BUILD_INFO,
    EMAILS_SENT_TOTAL,
    DB_POOL_CONNECTIONS,
    DB_POOL_MAX_CONNECTIONS,
    SESSIONS_CREATED_TOTAL,
    UPSTREAM_REQUESTS_TOTAL,
    WEBHOOK_DELIVERY_DURATION_SECONDS,
];

/// How often [`sample_db_pool`] reads the pool occupancy.
pub const POOL_SAMPLE_INTERVAL: Duration = Duration::from_secs(5);

/// Histogram buckets of [`HTTP_REQUEST_DURATION_SECONDS`] (1 ms to 5 s). Set explicitly in the
/// exporter; without them it would render a summary.
pub const DURATION_BUCKETS: &[f64] = &[
    0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
];

/// Route template recorded for requests no route matched.
pub const UNMATCHED: &str = "unmatched";

/// Target of the access log line.
pub const ACCESS_LOG_TARGET: &str = "anvil_web::access";

/// Registers the description of every metric with the installed recorder.
pub fn describe_metrics() {
    metrics::describe_counter!(
        HTTP_REQUESTS_TOTAL,
        metrics::Unit::Count,
        "HTTP requests served, by route class and status class"
    );
    metrics::describe_histogram!(
        HTTP_REQUEST_DURATION_SECONDS,
        metrics::Unit::Seconds,
        "HTTP request latency, by route class"
    );
    metrics::describe_counter!(
        RATELIMIT_REJECTIONS_TOTAL,
        metrics::Unit::Count,
        "Requests rejected by the rate limiter, by route class"
    );
    metrics::describe_counter!(
        AUTH_ATTEMPTS_TOTAL,
        metrics::Unit::Count,
        "Interactive authentication attempts, by sign-in method and outcome"
    );
    metrics::describe_counter!(
        JOBS_RUNS_TOTAL,
        metrics::Unit::Count,
        "Leased background job runs, by job and outcome"
    );
    metrics::describe_counter!(
        TOKENS_ISSUED_TOTAL,
        metrics::Unit::Count,
        "Access tokens issued, by grant type"
    );
    metrics::describe_counter!(
        REFRESH_REUSE_TOTAL,
        metrics::Unit::Count,
        "Refresh token reuse detections"
    );
    metrics::describe_counter!(
        WEBHOOK_DELIVERIES_TOTAL,
        metrics::Unit::Count,
        "Webhook delivery attempts, by outcome"
    );
    metrics::describe_histogram!(
        WEBHOOK_DELIVERY_DURATION_SECONDS,
        metrics::Unit::Seconds,
        "Webhook POST duration, by outcome"
    );
    metrics::describe_counter!(
        RATELIMIT_BACKEND_ERRORS_TOTAL,
        metrics::Unit::Count,
        "Errors reaching the shared rate-limit backend"
    );
    metrics::describe_gauge!(
        BUILD_INFO,
        metrics::Unit::Count,
        "Constant 1, labelled with the running version"
    );
    metrics::describe_counter!(
        EMAILS_SENT_TOTAL,
        metrics::Unit::Count,
        "Outbox email delivery attempts, by email kind and outcome"
    );
    metrics::describe_gauge!(
        DB_POOL_CONNECTIONS,
        metrics::Unit::Count,
        "Open database connections, by state (idle, in_use)"
    );
    metrics::describe_gauge!(
        DB_POOL_MAX_CONNECTIONS,
        metrics::Unit::Count,
        "Most database connections the storage backend may open"
    );
    metrics::describe_counter!(
        SESSIONS_CREATED_TOTAL,
        metrics::Unit::Count,
        "Browser sessions created by a sign-in, by kind"
    );
    metrics::describe_counter!(
        UPSTREAM_REQUESTS_TOTAL,
        metrics::Unit::Count,
        "Calls to upstream identity providers, by operation and outcome"
    );
}

/// Sets [`BUILD_INFO`] to 1 for `version` (the binary's package version). Call once after the
/// recorder is installed.
pub fn record_build_info(version: &'static str) {
    metrics::gauge!(BUILD_INFO, "version" => version).set(1.0);
}

/// Counts one outbox delivery attempt in [`EMAILS_SENT_TOTAL`] (the worker's
/// [`DeliveryHook`](anvil_mail::DeliveryHook)). A template that is no [`EmailKind`] is `other`.
pub fn record_email(kind: Option<EmailKind>, sent: bool) {
    metrics::counter!(
        EMAILS_SENT_TOTAL,
        "kind" => kind.map_or("other", |k| k.as_str()),
        "outcome" => if sent { "sent" } else { "failed" },
    )
    .increment(1);
}

/// Counts one recorded webhook attempt (`outcome`: `delivered`, `retry`, `failed`, `disabled`)
/// and, when the POST was sent, its duration.
pub(crate) fn record_webhook_delivery(outcome: &'static str, post: Option<Duration>) {
    metrics::counter!(WEBHOOK_DELIVERIES_TOTAL, "outcome" => outcome).increment(1);
    if let Some(took) = post {
        metrics::histogram!(WEBHOOK_DELIVERY_DURATION_SECONDS, "outcome" => outcome)
            .record(took.as_secs_f64());
    }
}

/// Sets the pool gauges from one snapshot.
pub fn record_pool_stats(stats: PoolStats) {
    metrics::gauge!(DB_POOL_CONNECTIONS, "state" => "idle").set(f64::from(stats.idle));
    metrics::gauge!(DB_POOL_CONNECTIONS, "state" => "in_use").set(f64::from(stats.in_use));
    metrics::gauge!(DB_POOL_MAX_CONNECTIONS).set(f64::from(stats.max_connections));
}

/// Samples [`Storage::pool_stats`] into the pool gauges every [`POOL_SAMPLE_INTERVAL`] (first at
/// once) until `shutdown` turns true. The binary runs it while metrics are collected.
pub async fn sample_db_pool(
    storage: Arc<dyn Storage>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let mut ticks = tokio::time::interval(POOL_SAMPLE_INTERVAL);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = shutdown.wait_for(|stop| *stop) => break,
            _ = ticks.tick() => record_pool_stats(storage.pool_stats()),
        }
    }
}

/// Counts one new sign-in session in [`SESSIONS_CREATED_TOTAL`].
pub(crate) fn record_session_created(auth: SessionAuth) {
    metrics::counter!(SESSIONS_CREATED_TOTAL, "kind" => auth.as_str()).increment(1);
}

/// Operations of [`UPSTREAM_REQUESTS_TOTAL`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UpstreamOperation {
    Discovery,
    Jwks,
    Token,
    Api,
}

impl UpstreamOperation {
    fn as_str(self) -> &'static str {
        match self {
            Self::Discovery => "discovery",
            Self::Jwks => "jwks",
            Self::Token => "token",
            Self::Api => "api",
        }
    }
}

/// The `outcome` label of an upstream call.
fn upstream_outcome<T>(result: &Result<T, UpstreamError>) -> &'static str {
    match result {
        Ok(_) => "ok",
        Err(UpstreamError::Blocked) => "blocked",
        Err(UpstreamError::Network) => "network",
        Err(UpstreamError::Timeout) => "timeout",
        Err(UpstreamError::Status(_)) => "status",
        Err(UpstreamError::TooLarge) => "too_large",
        Err(UpstreamError::InvalidResponse(_)) => "invalid_response",
    }
}

/// Counts one upstream call in [`UPSTREAM_REQUESTS_TOTAL`] and hands its result back.
pub(crate) fn record_upstream<T>(
    operation: UpstreamOperation,
    result: Result<T, UpstreamError>,
) -> Result<T, UpstreamError> {
    metrics::counter!(
        UPSTREAM_REQUESTS_TOTAL,
        "operation" => operation.as_str(),
        "outcome" => upstream_outcome(&result),
    )
    .increment(1);
    result
}

/// The `route_class` label of a limiter class.
pub fn class_label(class: RouteClass) -> &'static str {
    match class {
        RouteClass::Auth => "auth",
        RouteClass::Token => "token",
        RouteClass::Admin => "admin",
        RouteClass::Default => "default",
    }
}

/// `2xx`, `4xx`, … (`other` outside 100..=599).
pub fn status_class(status: u16) -> &'static str {
    match status {
        100..=199 => "1xx",
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        500..=599 => "5xx",
        _ => "other",
    }
}

fn under(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// The route class of a tenant-relative request: the limiter class, or `health` / `metrics` /
/// `assets` for paths the limiter never sees.
pub fn route_class(method: &Method, path: &str) -> &'static str {
    match classify(method, path) {
        Some(class) => class_label(class),
        None if under(path, "/assets") => "assets",
        None if path == "/metrics" => "metrics",
        None => "health",
    }
}

/// The route class of a request answered outside tenant routing (console, probes, metrics) or
/// rejected before it (unknown tenant).
fn outer_route_class(path: &str) -> &'static str {
    if path == "/metrics" {
        "metrics"
    } else if under(path, "/health") || path == "/healthz" || path == "/readyz" {
        "health"
    } else if under(path, "/console") {
        "console"
    } else {
        "default"
    }
}

/// Records one served request in the HTTP metrics.
pub fn record_request(route_class: &'static str, status: u16, latency: Duration) {
    metrics::counter!(
        HTTP_REQUESTS_TOTAL,
        "route_class" => route_class,
        "status_class" => status_class(status),
    )
    .increment(1);
    metrics::histogram!(HTTP_REQUEST_DURATION_SECONDS, "route_class" => route_class)
        .record(latency.as_secs_f64());
}

/// The matched route template, handed from [`record_route`] to [`observe`] on the response.
#[derive(Clone)]
struct MatchedRoute(MatchedPath);

/// The resolved tenant and tenant-relative route class, handed from [`tenant_context`] to
/// [`observe`] on the response.
#[derive(Clone)]
struct TenantLabels {
    tenant: Option<String>,
    class: &'static str,
}

/// A request id worth recording: the generated UUID, or a client-sent id made only of id
/// characters (anything else is dropped rather than copied into telemetry).
fn request_id(req: &Request) -> Option<String> {
    let id = req.headers().get("x-request-id")?.to_str().ok()?;
    let ok = !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    ok.then(|| id.to_owned())
}

/// Continues an incoming trace on the request span (the binary extracts W3C trace context from
/// the headers). Called only for requests from trusted proxies.
#[derive(Clone)]
pub struct TraceContextHook(Arc<TraceContextFn>);

/// The function behind a [`TraceContextHook`].
type TraceContextFn = dyn Fn(&HeaderMap, &tracing::Span) + Send + Sync;

impl TraceContextHook {
    pub fn new(hook: impl Fn(&HeaderMap, &tracing::Span) + Send + Sync + 'static) -> Self {
        Self(Arc::new(hook))
    }

    /// Applies the hook to `span`.
    pub fn call(&self, headers: &HeaderMap, span: &tracing::Span) {
        (self.0)(headers, span);
    }
}

impl std::fmt::Debug for TraceContextHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TraceContextHook")
    }
}

/// The root span of one background job run: `job.run` with the job's stable name (a code
/// constant) and an empty `claimed` field the job may record. `parent: None`: a run is never a
/// child of whatever span happened to be current when it was scheduled. The binary's leased
/// periodic jobs and the webhook and back-channel delivery workers open it; the outbox worker
/// (`anvil_mail`, which does not depend on this crate) opens the same shape itself.
pub fn job_span(job: &'static str) -> tracing::Span {
    tracing::info_span!(
        parent: None,
        "job.run",
        otel.kind = "internal",
        job,
        claimed = Empty,
        outcome = Empty,
    )
}

/// The request span/log/metrics layer (`axum::middleware::from_fn_with_state`, around the
/// whole router).
pub(crate) async fn observe(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let start = Instant::now();
    let fallback_class = outer_route_class(req.uri().path());
    let span = tracing::info_span!(
        "http.request",
        otel.kind = "server",
        method = %req.method(),
        route = Empty,
        tenant = Empty,
        status = Empty,
        latency_ms = Empty,
        request_id = Empty,
    );
    if let Some(id) = request_id(&req) {
        span.record("request_id", id.as_str());
    }
    if let Some(hook) = &state.config().trace_context {
        let trusted_peer = req
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .is_some_and(|ConnectInfo(peer)| state.config().trusted_proxies.is_trusted(peer.ip()));
        if trusted_peer {
            hook.call(req.headers(), &span);
        }
    }
    let resp = next.run(req).instrument(span.clone()).await;

    let status = resp.status().as_u16();
    let latency = start.elapsed();
    let latency_ms = u64::try_from(latency.as_millis()).unwrap_or(u64::MAX);
    let route = resp
        .extensions()
        .get::<MatchedRoute>()
        .map_or(UNMATCHED, |r| r.0.as_str());
    let labels = resp.extensions().get::<TenantLabels>();
    let tenant = labels.and_then(|l| l.tenant.as_deref());
    let class = labels.map_or(fallback_class, |l| l.class);
    span.record("route", route);
    if let Some(slug) = tenant {
        span.record("tenant", slug);
    }
    span.record("status", status);
    span.record("latency_ms", latency_ms);
    span.in_scope(|| {
        tracing::info!(
            target: ACCESS_LOG_TARGET,
            route,
            tenant,
            status,
            latency_ms,
            "request"
        );
    });
    record_request(class, status, latency);
    resp
}

/// Route layer: hands the matched route template back to [`observe`].
pub(crate) async fn record_route(req: Request, next: Next) -> Response {
    let matched = req.extensions().get::<MatchedPath>().cloned();
    let mut resp = next.run(req).await;
    if let Some(m) = matched {
        resp.extensions_mut().insert(MatchedRoute(m));
    }
    resp
}

/// Runs right after tenant resolution: records the tenant slug on the request span and hands
/// the tenant-relative route class back to [`observe`].
pub(crate) async fn tenant_context(req: Request, next: Next) -> Response {
    let class = route_class(req.method(), req.uri().path());
    let tenant = req
        .extensions()
        .get::<ResolvedTenant>()
        .map(|t| t.tenant.slug.clone());
    if let Some(slug) = &tenant {
        tracing::Span::current().record("tenant", slug.as_str());
    }
    let mut resp = next.run(req).await;
    resp.extensions_mut().insert(TenantLabels { tenant, class });
    resp
}

/// Renders the Prometheus exposition text (the binary wraps its exporter handle).
#[derive(Clone)]
pub struct MetricsEndpoint(Arc<dyn Fn() -> String + Send + Sync>);

impl MetricsEndpoint {
    pub fn new(render: impl Fn() -> String + Send + Sync + 'static) -> Self {
        Self(Arc::new(render))
    }

    pub fn render(&self) -> String {
        (self.0)()
    }
}

impl std::fmt::Debug for MetricsEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MetricsEndpoint")
    }
}

/// `GET /metrics` and nothing else: the separate metrics listener serves this router as is;
/// with `metrics_on_main_port` the main router merges it outside tenant resolution and rate
/// limiting.
pub fn metrics_router(endpoint: MetricsEndpoint) -> Router {
    Router::new().route(
        "/metrics",
        get(move || {
            let endpoint = endpoint.clone();
            async move {
                let mut resp = (StatusCode::OK, endpoint.render()).into_response();
                resp.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
                );
                resp
            }
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observability_status_classes() {
        assert_eq!(status_class(101), "1xx");
        assert_eq!(status_class(200), "2xx");
        assert_eq!(status_class(303), "3xx");
        assert_eq!(status_class(429), "4xx");
        assert_eq!(status_class(503), "5xx");
        assert_eq!(status_class(42), "other");
    }

    #[test]
    fn observability_route_classes_are_bounded() {
        let get = Method::GET;
        let post = Method::POST;
        assert_eq!(route_class(&post, "/token"), "token");
        assert_eq!(route_class(&post, "/ui/login"), "auth");
        assert_eq!(route_class(&get, "/ui/login"), "default");
        assert_eq!(route_class(&get, "/api/admin/v1/users"), "admin");
        assert_eq!(route_class(&get, "/assets/anvil.css"), "assets");
        assert_eq!(route_class(&get, "/metrics"), "metrics");
        assert_eq!(route_class(&get, "/readyz"), "health");
        assert_eq!(outer_route_class("/console/tenants"), "console");
        assert_eq!(outer_route_class("/health/ready"), "health");
        assert_eq!(outer_route_class("/t/acme/authorize"), "default");
        let allowed = [
            "auth", "token", "admin", "default", "health", "metrics", "console", "assets",
        ];
        for path in ["/x", "/t/a/b", "/assets", "/console", "/metrics", "/readyz"] {
            assert!(allowed.contains(&route_class(&get, path)), "{path}");
            assert!(allowed.contains(&outer_route_class(path)), "{path}");
        }
    }

    #[test]
    fn observability_request_ids_are_filtered() {
        let req = |v: &str| {
            Request::get("/")
                .header("x-request-id", v)
                .body(axum::body::Body::empty())
                .expect("request")
        };
        assert_eq!(
            request_id(&req("0192f0c4-7a1b-7c3d-8e9f-0123456789ab")).as_deref(),
            Some("0192f0c4-7a1b-7c3d-8e9f-0123456789ab")
        );
        assert_eq!(request_id(&req("alice@example.com")), None);
        assert_eq!(request_id(&req(&"a".repeat(65))), None);
    }

    #[test]
    fn observability_metric_names_are_unique_and_prefixed() {
        let mut names = METRIC_NAMES.to_vec();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), METRIC_NAMES.len());
        assert!(names.iter().all(|n| n.starts_with("anvil_")));
        // The pool gauges were added after 1.5.0 (sampled by `sample_db_pool`); 0.4 shipped without.
        for name in [
            BUILD_INFO,
            EMAILS_SENT_TOTAL,
            DB_POOL_CONNECTIONS,
            DB_POOL_MAX_CONNECTIONS,
            SESSIONS_CREATED_TOTAL,
            UPSTREAM_REQUESTS_TOTAL,
            WEBHOOK_DELIVERY_DURATION_SECONDS,
        ] {
            assert!(names.contains(&name), "{name}");
        }
    }

    #[test]
    fn observability_webhook_attempts_count_and_time_only_sent_posts() {
        let capture = capture::Capture::default();
        metrics::with_local_recorder(&capture, || {
            record_webhook_delivery("delivered", Some(Duration::from_millis(12)));
            // Never sent (the payload could not be prepared): counted, not timed.
            record_webhook_delivery("retry", None);
        });
        assert_eq!(
            capture.keys(),
            [
                "anvil_webhook_deliveries_total{outcome=\"delivered\"}",
                "anvil_webhook_deliveries_total{outcome=\"retry\"}",
                "anvil_webhook_delivery_duration_seconds{outcome=\"delivered\"}",
            ]
        );
    }

    /// A local recorder (test code only): every series as `name{k="v",…}` with its last value
    /// (counters add up, gauges keep the last `set`).
    mod capture {
        use std::collections::BTreeMap;
        use std::sync::{Arc, Mutex};

        use metrics::{
            Counter, CounterFn, Gauge, GaugeFn, Histogram, HistogramFn, Key, KeyName, Metadata,
            Recorder, SharedString, Unit,
        };

        #[derive(Default)]
        pub struct Series(Mutex<f64>);

        impl CounterFn for Series {
            fn increment(&self, value: u64) {
                #[expect(clippy::cast_precision_loss, reason = "test counts are tiny")]
                let v = value as f64;
                *self.0.lock().expect("series") += v;
            }
            fn absolute(&self, value: u64) {
                #[expect(clippy::cast_precision_loss, reason = "test counts are tiny")]
                let v = value as f64;
                *self.0.lock().expect("series") = v;
            }
        }

        impl GaugeFn for Series {
            fn increment(&self, value: f64) {
                *self.0.lock().expect("series") += value;
            }
            fn decrement(&self, value: f64) {
                *self.0.lock().expect("series") -= value;
            }
            fn set(&self, value: f64) {
                *self.0.lock().expect("series") = value;
            }
        }

        impl HistogramFn for Series {
            fn record(&self, _: f64) {
                *self.0.lock().expect("series") += 1.0;
            }
        }

        #[derive(Default, Clone)]
        pub struct Capture(Arc<Mutex<BTreeMap<String, Arc<Series>>>>);

        impl Capture {
            fn series(&self, key: &Key) -> Arc<Series> {
                let labels: Vec<String> = key
                    .labels()
                    .map(|l| format!("{}=\"{}\"", l.key(), l.value()))
                    .collect();
                let rendered = format!("{}{{{}}}", key.name(), labels.join(","));
                Arc::clone(self.0.lock().expect("series").entry(rendered).or_default())
            }

            /// The value of the series rendered as `key` (0 when absent).
            pub fn value(&self, key: &str) -> f64 {
                self.0
                    .lock()
                    .expect("series")
                    .get(key)
                    .map_or(0.0, |s| *s.0.lock().expect("series"))
            }

            /// Every rendered series key.
            pub fn keys(&self) -> Vec<String> {
                self.0.lock().expect("series").keys().cloned().collect()
            }
        }

        impl Recorder for Capture {
            fn describe_counter(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
            fn describe_gauge(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
            fn describe_histogram(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
            fn register_counter(&self, key: &Key, _: &Metadata<'_>) -> Counter {
                Counter::from_arc(self.series(key))
            }
            fn register_gauge(&self, key: &Key, _: &Metadata<'_>) -> Gauge {
                Gauge::from_arc(self.series(key))
            }
            fn register_histogram(&self, key: &Key, _: &Metadata<'_>) -> Histogram {
                Histogram::from_arc(self.series(key))
            }
        }
    }

    #[test]
    fn observability_build_info_is_one_with_the_version_only() {
        let capture = capture::Capture::default();
        metrics::with_local_recorder(&capture, || record_build_info("1.2.3"));
        assert_eq!(capture.keys(), ["anvil_build_info{version=\"1.2.3\"}"]);
        assert!((capture.value("anvil_build_info{version=\"1.2.3\"}") - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn observability_emails_are_counted_by_kind_and_outcome() {
        let capture = capture::Capture::default();
        metrics::with_local_recorder(&capture, || {
            record_email(Some(EmailKind::LoginCode), true);
            record_email(Some(EmailKind::LoginCode), true);
            record_email(Some(EmailKind::Verification), false);
            record_email(None, false);
        });
        let v = |k: &str| capture.value(k);
        assert!(
            (v("anvil_emails_sent_total{kind=\"login_code\",outcome=\"sent\"}") - 2.0).abs() < 1e-9
        );
        assert!(
            (v("anvil_emails_sent_total{kind=\"verification\",outcome=\"failed\"}") - 1.0).abs()
                < 1e-9
        );
        assert!(
            (v("anvil_emails_sent_total{kind=\"other\",outcome=\"failed\"}") - 1.0).abs() < 1e-9
        );
        assert_eq!(capture.keys().len(), 3, "{:?}", capture.keys());
    }

    #[test]
    fn observability_pool_gauges_follow_the_snapshot() {
        let capture = capture::Capture::default();
        metrics::with_local_recorder(&capture, || {
            record_pool_stats(PoolStats {
                idle: 3,
                in_use: 2,
                max_connections: 10,
            });
            record_pool_stats(PoolStats {
                idle: 4,
                in_use: 1,
                max_connections: 10,
            });
        });
        let v = |k: &str| capture.value(k);
        assert!((v("anvil_db_pool_connections{state=\"idle\"}") - 4.0).abs() < 1e-9);
        assert!((v("anvil_db_pool_connections{state=\"in_use\"}") - 1.0).abs() < 1e-9);
        assert!((v("anvil_db_pool_max_connections{}") - 10.0).abs() < 1e-9);
        assert_eq!(capture.keys().len(), 3, "{:?}", capture.keys());
    }

    #[test]
    fn observability_sessions_are_counted_by_kind() {
        let capture = capture::Capture::default();
        metrics::with_local_recorder(&capture, || {
            for auth in SessionAuth::ALL {
                record_session_created(*auth);
            }
        });
        let keys = capture.keys();
        assert_eq!(keys.len(), SessionAuth::ALL.len(), "{keys:?}");
        for auth in SessionAuth::ALL {
            let key = format!("anvil_sessions_created_total{{kind=\"{}\"}}", auth.as_str());
            assert!((capture.value(&key) - 1.0).abs() < 1e-9, "{key}");
        }
    }

    #[test]
    fn observability_upstream_calls_are_counted_by_operation_and_outcome() {
        let capture = capture::Capture::default();
        metrics::with_local_recorder(&capture, || {
            let _ = record_upstream(UpstreamOperation::Token, Ok(()));
            let _ = record_upstream::<()>(UpstreamOperation::Api, Err(UpstreamError::Status(503)));
            let _ = record_upstream::<()>(
                UpstreamOperation::Discovery,
                Err(UpstreamError::InvalidResponse("issuer")),
            );
            let _ = record_upstream::<()>(UpstreamOperation::Jwks, Err(UpstreamError::Timeout));
        });
        assert_eq!(
            capture.keys(),
            [
                "anvil_upstream_requests_total{operation=\"api\",outcome=\"status\"}",
                "anvil_upstream_requests_total{operation=\"discovery\",outcome=\"invalid_response\"}",
                "anvil_upstream_requests_total{operation=\"jwks\",outcome=\"timeout\"}",
                "anvil_upstream_requests_total{operation=\"token\",outcome=\"ok\"}",
            ]
        );
        // The status code and the validation reason stay out of the labels.
        assert!(
            capture
                .keys()
                .iter()
                .all(|k| !k.contains("503") && !k.contains("issuer"))
        );
    }

    #[tokio::test]
    async fn observability_pool_sampler_reads_the_storage_until_shutdown() {
        let storage = anvil_storage_sqlite::SqliteStorage::connect("sqlite::memory:")
            .await
            .expect("sqlite");
        let storage: Arc<dyn Storage> = Arc::new(storage);
        let capture = capture::Capture::default();
        // A current-thread test: the sampler runs on this thread, under this recorder.
        let _recorder = metrics::set_default_local_recorder(&capture);
        let (tx, rx) = tokio::sync::watch::channel(false);
        let sampler = sample_db_pool(storage, rx);
        tokio::pin!(sampler);
        // The first tick fires at once; the sampler keeps running until told to stop.
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut sampler)
                .await
                .is_err()
        );
        let v = |k: &str| capture.value(k);
        // `sqlite::memory:` is one connection, held open and idle between queries.
        assert!((v("anvil_db_pool_max_connections{}") - 1.0).abs() < 1e-9);
        assert!(
            (v("anvil_db_pool_connections{state=\"idle\"}")
                + v("anvil_db_pool_connections{state=\"in_use\"}")
                - 1.0)
                .abs()
                < 1e-9
        );
        tx.send(true).expect("stop");
        sampler.await;
    }
}
