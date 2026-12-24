//! Telemetry installation (OPS-08): logs, the audit stream, OpenTelemetry traces, logs and
//! metrics, and the Prometheus recorder behind `/metrics`.
//!
//! # Sinks
//!
//! - [`init_tracing`] always installs the stderr log (`log_format`) and the audit stream on
//!   stdout. Audit events are `info` events on target [`AUDIT_TARGET`]; they never reach the
//!   stderr log or span events.
//! - When `otel_endpoint` is set it adds OTLP/HTTP (protobuf) exporters, each on its own batch
//!   processor or periodic reader and its own blocking HTTP client, with the resource
//!   `service.name` = `otel_service_name` and `service.version`:
//!   - **traces** (`/v1/traces`), always;
//!   - **logs** (`/v1/logs`, `otel_logs`, default on): the operational log through
//!     `opentelemetry-appender-tracing`, with the same `RUST_LOG` filter as stderr, plus one record
//!     per audit event in instrumentation scope [`AUDIT_SCOPE`] with attribute
//!     `event.domain = "audit"` and the audit JSON as the body. Audit export ignores `RUST_LOG`,
//!     like the stdout stream;
//!   - **metrics** (`/v1/metrics`, `otel_metrics`, default on): every `metrics` facade metric,
//!     pushed every `otel_metrics_interval`.
//!
//!   The exporters are operator infrastructure (like SMTP and Postgres): they use their own
//!   blocking HTTP clients, not the SSRF-guarded outbound client. The exporter stack's own events
//!   (`opentelemetry*`, `reqwest`, `hyper`, `hyper_util`, `h2`, `rustls` targets) are never
//!   exported as logs or spans, so an export cannot log about itself into the next export (they
//!   still reach stderr). [`TelemetryGuard::shutdown`] flushes metrics, spans and logs on exit.
//! - Incoming `traceparent` is honoured only from trusted proxies and only while traces are
//!   exported ([`TelemetryGuard::trace_context_hook`] → `AppConfig::trace_context`).
//!
//! # Trace ids in the JSON log
//!
//! The tracing → OpenTelemetry layer is installed **always**. Without an endpoint its provider
//! has no exporter and samples nothing (`AlwaysOff`): spans still get W3C trace and span ids,
//! but are never recorded or exported. The JSON stderr formatter prefixes every line written
//! inside a span with `"trace_id"` and `"span_id"`, so access and operational lines correlate
//! with each other and, when traces are exported, with the exported spans. Cost per span: two
//! random ids and the layer's span bookkeeping; per JSON line inside a span: one extra buffer.
//! The pretty format is unchanged.
//!
//! # Metrics: one facade, two sinks
//!
//! Call sites use the `metrics` crate macros (0.24) and never change. The process-wide recorder
//! is installed once ([`TelemetryGuard::install_metrics`]) when at least one sink wants it:
//! Prometheus when `/metrics` is exposed (`metrics_listen` or `metrics_on_main_port`), OTLP when
//! metrics are pushed. With both, `metrics_util::layers::Fanout` forwards every handle to both.
//! With neither, no recorder is installed and the macros are no-ops. `/metrics` exists only
//! when it is configured: pushing over OTLP never adds the route.
//!
//! The OTLP sink is [`OtlpRecorder`], written here rather than taken from a bridge crate: the
//! bridges on crates.io are single-maintainer crates pinned to other `opentelemetry` releases,
//! while the mapping is small (counter → `Counter<u64>`, gauge → `Gauge<f64>`, histogram →
//! `Histogram<f64>`) and must keep our bucket rule. Instruments are created lazily under the
//! metric name and labels the call site uses, with the unit and description registered by
//! `describe_metrics`; nothing here lists metric names, so a metric added to
//! `anvil_web::observability` (`METRIC_NAMES`, `describe_metrics`) is exported by both sinks
//! as is. Histograms whose name ends in `_seconds` use `DURATION_BUCKETS` in both sinks
//! ([`histogram_buckets`]).

use std::collections::HashMap;
use std::io::IsTerminal as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use anvil_web::observability::{
    DURATION_BUCKETS, MetricsEndpoint, TraceContextHook, describe_metrics,
};
use anyhow::Context as _;
use axum::http::HeaderMap;
use metrics::{
    Counter, CounterFn, Gauge, GaugeFn, Histogram, HistogramFn, Key, KeyName, Metadata, Recorder,
    SharedString, Unit,
};
use metrics_exporter_prometheus::{Matcher, PrometheusBuilder, PrometheusHandle};
use metrics_util::layers::FanoutBuilder;
use metrics_util::registry::{Registry as MetricRegistry, Storage};
use opentelemetry::logs::{AnyValue, LogRecord as _, Logger as _, LoggerProvider as _, Severity};
use opentelemetry::metrics::{Meter, MeterProvider as _};
use opentelemetry::propagation::{Extractor, TextMapPropagator as _};
use opentelemetry::trace::{TraceContextExt as _, TracerProvider as _};
use opentelemetry::{InstrumentationScope, KeyValue};
use opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge;
use opentelemetry_otlp::{Protocol, WithExportConfig as _};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::logs::{LogExporter, SdkLogger, SdkLoggerProvider};
use opentelemetry_sdk::metrics::exporter::PushMetricExporter;
use opentelemetry_sdk::metrics::{PeriodicReader, SdkMeterProvider};
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::{Sampler, SdkTracerProvider, SpanExporter};
use tokio::sync::watch;
use tracing_opentelemetry::OpenTelemetrySpanExt as _;
use tracing_subscriber::filter::{FilterExt as _, LevelFilter, Targets, filter_fn};
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::layer::{Context as LayerContext, SubscriberExt as _};
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt as _;
use tracing_subscriber::{EnvFilter, Layer, Registry};

use crate::config::{Config, LogFormat};

/// Tracing target of the audit stream (ADM-04).
pub const AUDIT_TARGET: &str = "audit";
/// Instrumentation scope of the exported audit log records.
pub const AUDIT_SCOPE: &str = "anvilid.audit";
/// Attribute marking exported audit log records (value [`AUDIT_DOMAIN`]).
pub const AUDIT_DOMAIN_KEY: &str = "event.domain";
/// Value of [`AUDIT_DOMAIN_KEY`] on audit log records.
pub const AUDIT_DOMAIN: &str = "audit";
/// OTLP/HTTP path of the traces signal.
pub const OTLP_TRACES_PATH: &str = "/v1/traces";
/// OTLP/HTTP path of the logs signal.
pub const OTLP_LOGS_PATH: &str = "/v1/logs";
/// OTLP/HTTP path of the metrics signal.
pub const OTLP_METRICS_PATH: &str = "/v1/metrics";
/// Instrumentation scope of our spans and metrics.
const SCOPE_NAME: &str = "anvilid";
/// Crates whose events and spans belong to the exporter stack (or may run inside it): never
/// exported, which would feed each export into the next one.
const EXPORTER_CRATES: &[&str] = &["reqwest", "hyper", "hyper_util", "h2", "rustls"];

/// The audit mirror of this binary: every recorded audit event becomes an `info` event on the
/// `audit` target, which [`AuditStdout`] prints and [`AuditOtlp`] exports.
struct TracingMirror;

impl anvil_core::ports::AuditMirror for TracingMirror {
    fn emit(&self, event_json: &str) {
        tracing::info!(target: AUDIT_TARGET, event = %event_json);
    }
}

/// The `event` field of an `audit`-target event. The JSON comes from
/// `anvil_core::service::audit::event_json`, which holds only typed, secret-free fields.
fn audit_json(event: &tracing::Event<'_>) -> Option<String> {
    struct EventField(Option<String>);
    impl tracing::field::Visit for EventField {
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            if field.name() == "event" {
                self.0 = Some(value.to_owned());
            }
        }
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            if field.name() == "event" {
                self.0 = Some(format!("{value:?}"));
            }
        }
    }
    if event.metadata().target() != AUDIT_TARGET {
        return None;
    }
    let mut field = EventField(None);
    event.record(&mut field);
    field.0
}

/// Prints every audit event as one raw JSON line on stdout.
struct AuditStdout;

impl<S: tracing::Subscriber> Layer<S> for AuditStdout {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: LayerContext<'_, S>) {
        if let Some(json) = audit_json(event) {
            use std::io::Write as _;
            let mut out = std::io::stdout().lock();
            let _ = writeln!(out, "{json}");
            let _ = out.flush();
        }
    }
}

/// Exports every audit event as one OTLP log record: scope [`AUDIT_SCOPE`], attribute
/// `event.domain = "audit"`, the audit JSON as the body, and the trace context of the current
/// span (filled in by the SDK logger).
struct AuditOtlp {
    logger: SdkLogger,
}

impl AuditOtlp {
    fn new(provider: &SdkLoggerProvider) -> Self {
        let scope = InstrumentationScope::builder(AUDIT_SCOPE)
            .with_version(env!("CARGO_PKG_VERSION"))
            .build();
        Self {
            logger: provider.logger_with_scope(scope),
        }
    }
}

impl<S: tracing::Subscriber> Layer<S> for AuditOtlp {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: LayerContext<'_, S>) {
        let Some(json) = audit_json(event) else {
            return;
        };
        let mut record = self.logger.create_log_record();
        record.set_timestamp(SystemTime::now());
        // No target: the OTLP encoder would put it in place of the scope name.
        record.set_event_name(AUDIT_SCOPE);
        record.set_severity_number(Severity::Info);
        record.set_severity_text("INFO");
        record.set_body(AnyValue::String(json.into()));
        record.add_attribute(AUDIT_DOMAIN_KEY, AUDIT_DOMAIN);
        self.logger.emit(record);
    }
}

/// Metrics push settings.
pub struct OtelMetrics {
    /// Full OTLP/HTTP metrics URL (`…/v1/metrics`).
    pub url: String,
    pub interval: Duration,
}

/// OTLP export settings (from `otel_endpoint`, `otel_service_name`, `otel_logs`,
/// `otel_metrics` and `otel_metrics_interval`).
pub struct OtelConfig {
    /// Full OTLP/HTTP traces URL (`…/v1/traces`).
    pub traces_url: String,
    /// Full OTLP/HTTP logs URL (`…/v1/logs`); `None` = no log export.
    pub logs_url: Option<String>,
    /// `None` = no metrics push.
    pub metrics: Option<OtelMetrics>,
    pub service_name: String,
    /// Userinfo of `otel_endpoint` (raw and decoded), scrubbed from exporter errors we log.
    pub credentials: Vec<String>,
}

impl OtelConfig {
    /// The export settings of `cfg`, or `None` when `otel_endpoint` is unset.
    pub fn from_config(cfg: &Config) -> Option<Self> {
        cfg.otel_endpoint.as_ref().map(|endpoint| Self {
            traces_url: signal_url(&endpoint.0, OTLP_TRACES_PATH),
            logs_url: cfg
                .otel_logs
                .then(|| signal_url(&endpoint.0, OTLP_LOGS_PATH)),
            metrics: cfg.otel_metrics.then(|| OtelMetrics {
                url: signal_url(&endpoint.0, OTLP_METRICS_PATH),
                interval: cfg.otel_metrics_interval,
            }),
            service_name: cfg.otel_service_name.clone(),
            credentials: credentials(&endpoint.0),
        })
    }
}

/// The non-empty user name and password of `url`, as written and percent-decoded.
fn credentials(url: &url::Url) -> Vec<String> {
    let mut out = Vec::new();
    for part in [url.username(), url.password().unwrap_or_default()] {
        if part.is_empty() {
            continue;
        }
        out.push(part.to_owned());
        let decoded = url::form_urlencoded::parse(format!("x={part}").as_bytes())
            .next()
            .map(|(_, v)| v.into_owned())
            .unwrap_or_default();
        if !decoded.is_empty() && decoded != part {
            out.push(decoded);
        }
    }
    out
}

/// `error` as text with every credential replaced (an HTTP client error may quote the URL).
fn scrubbed(error: &dyn std::fmt::Display, credentials: &[String]) -> String {
    credentials.iter().fold(error.to_string(), |text, secret| {
        text.replace(secret.as_str(), "***")
    })
}

/// `otel_endpoint` is a base URL (like `OTEL_EXPORTER_OTLP_ENDPOINT`): the signal path is
/// appended. A base that already ends in a signal path (`…/v1/traces`, accepted since 0.4) has
/// that path replaced, so every signal goes to its own path.
pub fn signal_url(endpoint: &url::Url, signal: &str) -> String {
    let mut url = endpoint.clone();
    let mut path = url.path().trim_end_matches('/');
    for known in [OTLP_TRACES_PATH, OTLP_LOGS_PATH, OTLP_METRICS_PATH] {
        if let Some(base) = path.strip_suffix(known) {
            path = base;
            break;
        }
    }
    let path = format!("{path}{signal}");
    url.set_path(&path);
    url.to_string()
}

/// The resource of every exported span, log record and metric: `service.name`,
/// `service.version` and the SDK defaults.
fn resource(service_name: &str) -> Resource {
    Resource::builder()
        .with_service_name(service_name.to_owned())
        .with_attribute(KeyValue::new("service.version", env!("CARGO_PKG_VERSION")))
        .build()
}

/// A batch tracer provider over `exporter`.
pub fn tracer_provider(
    exporter: impl SpanExporter + 'static,
    service_name: &str,
) -> SdkTracerProvider {
    SdkTracerProvider::builder()
        .with_batch_exporter(exporter)
        .with_resource(resource(service_name))
        .build()
}

/// The provider when nothing is exported: ids only (see the module docs).
pub fn local_tracer_provider() -> SdkTracerProvider {
    SdkTracerProvider::builder()
        .with_sampler(Sampler::AlwaysOff)
        .build()
}

/// A batch logger provider over `exporter`.
pub fn logger_provider(
    exporter: impl LogExporter + 'static,
    service_name: &str,
) -> SdkLoggerProvider {
    SdkLoggerProvider::builder()
        .with_batch_exporter(exporter)
        .with_resource(resource(service_name))
        .build()
}

/// A meter provider pushing to `exporter` every `interval`.
pub fn meter_provider(
    exporter: impl PushMetricExporter,
    interval: Duration,
    service_name: &str,
) -> SdkMeterProvider {
    SdkMeterProvider::builder()
        .with_reader(
            PeriodicReader::builder(exporter)
                .with_interval(interval)
                .build(),
        )
        .with_resource(resource(service_name))
        .build()
}

/// `RUST_LOG`, default `info`: the one operational filter of every log sink.
pub fn env_filter() -> EnvFilter {
    EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"))
}

/// Whether `target` belongs to the exporter stack ([`EXPORTER_CRATES`] or `opentelemetry*`).
fn is_exporter_internal(target: &str) -> bool {
    let krate = target.split("::").next().unwrap_or(target);
    krate.starts_with("opentelemetry") || EXPORTER_CRATES.contains(&krate)
}

/// What OpenTelemetry sinks other than the audit exporter accept: `filter`, never the audit
/// stream, never the exporter stack.
fn exportable(filter: EnvFilter) -> impl tracing_subscriber::layer::Filter<Registry> {
    filter.and(filter_fn(|meta| {
        meta.target() != AUDIT_TARGET && !is_exporter_internal(meta.target())
    }))
}

/// The tracing → OpenTelemetry span layer over `provider`, filtered by `filter`.
pub fn otel_layer(
    provider: &SdkTracerProvider,
    filter: EnvFilter,
) -> Box<dyn Layer<Registry> + Send + Sync> {
    tracing_opentelemetry::layer()
        .with_tracer(provider.tracer(SCOPE_NAME))
        .with_filter(exportable(filter))
        .boxed()
}

/// The OTLP log layers over `provider`: the operational log (filtered by `filter`) and the
/// audit stream (always at `info`).
pub fn log_layers(
    provider: &SdkLoggerProvider,
    filter: EnvFilter,
) -> Vec<Box<dyn Layer<Registry> + Send + Sync>> {
    vec![
        OpenTelemetryTracingBridge::new(provider)
            .with_filter(exportable(filter))
            .boxed(),
        AuditOtlp::new(provider)
            .with_filter(Targets::new().with_target(AUDIT_TARGET, LevelFilter::INFO))
            .boxed(),
    ]
}

/// The JSON event format with `trace_id` and `span_id` of the current span first.
struct WithTraceIds<F>(F);

/// The trace and span id of the active OpenTelemetry context, when it carries a valid span.
fn current_ids() -> Option<(String, String)> {
    opentelemetry::Context::map_current(|cx| {
        let sc = cx.span().span_context().clone();
        sc.is_valid()
            .then(|| (sc.trace_id().to_string(), sc.span_id().to_string()))
    })
}

impl<S, N, F> FormatEvent<S, N> for WithTraceIds<F>
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
    F: FormatEvent<S, N>,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &tracing::Event<'_>,
    ) -> std::fmt::Result {
        let Some((trace_id, span_id)) = current_ids() else {
            return self.0.format_event(ctx, writer, event);
        };
        let mut line = String::new();
        self.0.format_event(ctx, Writer::new(&mut line), event)?;
        // The ids are hex: no escaping needed.
        match line.strip_prefix('{') {
            Some(rest) => write!(
                writer,
                "{{\"trace_id\":\"{trace_id}\",\"span_id\":\"{span_id}\",{rest}"
            ),
            None => writer.write_str(&line),
        }
    }
}

/// The stderr log layer in `format`, filtered by `filter` and never the audit stream.
pub fn stderr_layer<W>(
    format: LogFormat,
    writer: W,
    ansi: bool,
    filter: EnvFilter,
) -> Box<dyn Layer<Registry> + Send + Sync>
where
    W: for<'w> tracing_subscriber::fmt::MakeWriter<'w> + Send + Sync + 'static,
{
    let general = tracing_subscriber::fmt::layer().with_writer(writer);
    let general = match format {
        LogFormat::Json => {
            let json = tracing_subscriber::fmt::format().json();
            general.json().event_format(WithTraceIds(json)).boxed()
        }
        LogFormat::Pretty => general.with_ansi(ansi).boxed(),
    };
    general
        .with_filter(filter.and(filter_fn(|meta| meta.target() != AUDIT_TARGET)))
        .boxed()
}

/// Reads W3C trace-context headers.
struct HeaderExtractor<'a>(&'a HeaderMap);

impl Extractor for HeaderExtractor<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|v| v.to_str().ok())
    }

    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(axum::http::HeaderName::as_str).collect()
    }
}

/// Continues the trace of a trusted proxy's `traceparent` on the request span.
pub fn trace_context_hook() -> TraceContextHook {
    TraceContextHook::new(|headers, span| {
        let parent = TraceContextPropagator::new().extract(&HeaderExtractor(headers));
        // Fails only when no OpenTelemetry layer is installed; then there is nothing to continue.
        let _ = span.set_parent(parent);
    })
}

/// Keeps the providers alive; [`Self::shutdown`] flushes them.
pub struct TelemetryGuard {
    tracer: SdkTracerProvider,
    /// Spans are exported (`otel_endpoint` set).
    exporting_traces: bool,
    logger: Option<SdkLoggerProvider>,
    meter: Option<SdkMeterProvider>,
    credentials: Vec<String>,
}

impl TelemetryGuard {
    /// The trusted-proxy trace-context hook when traces are exported.
    pub fn trace_context_hook(&self) -> Option<TraceContextHook> {
        self.exporting_traces.then(trace_context_hook)
    }

    /// Installs the process-wide metrics recorder when a sink wants it: Prometheus when
    /// `expose_prometheus` (`/metrics` configured), OTLP when metrics are pushed. Returns the
    /// Prometheus handle only for the former. Call once.
    pub fn install_metrics(
        &self,
        expose_prometheus: bool,
    ) -> anyhow::Result<Option<PrometheusHandle>> {
        let otlp = self.meter.as_ref().map(OtlpRecorder::new);
        let prometheus = if expose_prometheus {
            Some(metrics_builder()?.build_recorder())
        } else {
            None
        };
        let handle = prometheus.as_ref().map(|r| r.handle());
        let installed = match (prometheus, otlp) {
            (None, None) => return Ok(None),
            (Some(prom), None) => metrics::set_global_recorder(prom).map_err(drop),
            (None, Some(otlp)) => metrics::set_global_recorder(otlp).map_err(drop),
            (Some(prom), Some(otlp)) => metrics::set_global_recorder(
                FanoutBuilder::default()
                    .add_recorder(prom)
                    .add_recorder(otlp)
                    .build(),
            )
            .map_err(drop),
        };
        installed.map_err(|()| anyhow::anyhow!("failed to install the metrics recorder"))?;
        describe_metrics();
        Ok(handle)
    }

    /// Flushes and stops the exporters: metrics (a final push), spans, then logs, so a failure
    /// of the first two is still logged (blocking: run it off the async workers).
    pub fn shutdown(self) {
        if let Some(meter) = self.meter
            && let Err(e) = meter.shutdown()
        {
            let error = scrubbed(&e, &self.credentials);
            tracing::warn!(%error, "flushing metrics on shutdown failed");
        }
        if let Err(e) = self.tracer.shutdown()
            && self.exporting_traces
        {
            let error = scrubbed(&e, &self.credentials);
            tracing::warn!(%error, "flushing traces on shutdown failed");
        }
        if let Some(logger) = self.logger
            && let Err(e) = logger.shutdown()
        {
            let error = scrubbed(&e, &self.credentials);
            tracing::warn!(%error, "flushing logs on shutdown failed");
        }
    }
}

/// The exporter build error may quote the endpoint, which may carry credentials.
fn build_error<E>(_: E) -> anyhow::Error {
    anyhow::anyhow!("otel_endpoint: failed to build the OTLP exporter")
}

/// Logs go to stderr, filtered by `RUST_LOG` (default `info`). Audit events go to stdout as JSON
/// lines through a separate layer that is always enabled at `info` for the `audit` target,
/// independent of `RUST_LOG`, and are excluded from the stderr log. Stdout otherwise carries only
/// command output (`config show`, `admin setup-url`, `keys rotate`). With `otel`, spans, logs
/// and metrics are exported over OTLP/HTTP as well (see the module docs).
pub fn init_tracing(format: LogFormat, otel: Option<OtelConfig>) -> anyhow::Result<TelemetryGuard> {
    let mut layers = vec![
        stderr_layer(
            format,
            std::io::stderr,
            std::io::stderr().is_terminal(),
            env_filter(),
        ),
        AuditStdout
            .with_filter(Targets::new().with_target(AUDIT_TARGET, LevelFilter::INFO))
            .boxed(),
    ];
    let (tracer, logger, meter) = match &otel {
        Some(otel) => {
            let spans = opentelemetry_otlp::SpanExporter::builder()
                .with_http()
                .with_protocol(Protocol::HttpBinary)
                .with_endpoint(otel.traces_url.clone())
                .build()
                .map_err(build_error)?;
            let logger = otel
                .logs_url
                .as_ref()
                .map(|url| {
                    opentelemetry_otlp::LogExporter::builder()
                        .with_http()
                        .with_protocol(Protocol::HttpBinary)
                        .with_endpoint(url.clone())
                        .build()
                        .map(|e| logger_provider(e, &otel.service_name))
                        .map_err(build_error)
                })
                .transpose()?;
            let meter = otel
                .metrics
                .as_ref()
                .map(|m| {
                    opentelemetry_otlp::MetricExporter::builder()
                        .with_http()
                        .with_protocol(Protocol::HttpBinary)
                        .with_endpoint(m.url.clone())
                        .build()
                        .map(|e| meter_provider(e, m.interval, &otel.service_name))
                        .map_err(build_error)
                })
                .transpose()?;
            // Outbound requests carry `traceparent` (anvil_web::adapters::outbound) only from
            // sampled spans; without export the global propagator stays the no-op one.
            opentelemetry::global::set_text_map_propagator(TraceContextPropagator::new());
            (tracer_provider(spans, &otel.service_name), logger, meter)
        }
        None => (local_tracer_provider(), None, None),
    };
    layers.push(otel_layer(&tracer, env_filter()));
    if let Some(logger) = &logger {
        layers.extend(log_layers(logger, env_filter()));
    }
    tracing_subscriber::registry().with(layers).init();
    anvil_core::service::audit::install_mirror(Box::new(TracingMirror));
    if otel.is_some() {
        let on = |b: bool| if b { "on" } else { "off" };
        tracing::info!(
            logs = on(logger.is_some()),
            metrics = on(meter.is_some()),
            "exporting traces over OTLP/HTTP"
        );
    }
    Ok(TelemetryGuard {
        tracer,
        exporting_traces: otel.is_some(),
        logger,
        meter,
        credentials: otel.map(|o| o.credentials).unwrap_or_default(),
    })
}

/// How often [`upkeep`] runs.
pub const UPKEEP_INTERVAL: Duration = Duration::from_secs(5);

/// Suffix of the metric names whose histograms use [`DURATION_BUCKETS`].
const SECONDS_SUFFIX: &str = "_seconds";

/// The explicit bucket boundaries of histogram `name`, the one rule of both sinks:
/// [`DURATION_BUCKETS`] for `…_seconds` metrics, the sink's default otherwise.
pub fn histogram_buckets(name: &str) -> Option<&'static [f64]> {
    name.ends_with(SECONDS_SUFFIX).then_some(DURATION_BUCKETS)
}

/// The Prometheus exporter configuration: explicit latency buckets ([`histogram_buckets`]), so
/// durations render as real histograms instead of summaries.
pub fn metrics_builder() -> anyhow::Result<PrometheusBuilder> {
    PrometheusBuilder::new()
        .set_buckets_for_metric(Matcher::Suffix(SECONDS_SUFFIX.to_owned()), DURATION_BUCKETS)
        .context("invalid metrics buckets")
}

/// The `/metrics` renderer over an exporter handle.
pub fn endpoint(handle: PrometheusHandle) -> MetricsEndpoint {
    MetricsEndpoint::new(move || handle.render())
}

/// Runs the exporter maintenance (histogram rollover, idle cleanup) every
/// [`UPKEEP_INTERVAL`] until shutdown.
pub async fn upkeep(handle: PrometheusHandle, mut shutdown: watch::Receiver<bool>) {
    let mut ticks = tokio::time::interval(UPKEEP_INTERVAL);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = shutdown.wait_for(|stop| *stop) => break,
            _ = ticks.tick() => handle.run_upkeep(),
        }
    }
}

/// The UCUM unit of a `metrics` unit (`None` for plain counts).
fn otel_unit(unit: Unit) -> Option<&'static str> {
    Some(match unit {
        Unit::Count => return None,
        Unit::Percent => "%",
        Unit::Seconds => "s",
        Unit::Milliseconds => "ms",
        Unit::Microseconds => "us",
        Unit::Nanoseconds => "ns",
        Unit::Tebibytes => "TiBy",
        Unit::Gibibytes => "GiBy",
        Unit::Mebibytes => "MiBy",
        Unit::Kibibytes => "KiBy",
        Unit::Bytes => "By",
        Unit::TerabitsPerSecond => "Tbit/s",
        Unit::GigabitsPerSecond => "Gbit/s",
        Unit::MegabitsPerSecond => "Mbit/s",
        Unit::KilobitsPerSecond => "kbit/s",
        Unit::BitsPerSecond => "bit/s",
        Unit::CountPerSecond => "{count}/s",
    })
}

/// A unit and description registered through `describe_*`.
#[derive(Clone, Default)]
struct Description {
    unit: Option<Unit>,
    text: String,
}

/// Creates the OpenTelemetry instruments (one per metric name) and the per-label-set handles.
struct OtlpStorage {
    meter: Meter,
    descriptions: Mutex<HashMap<String, Description>>,
    counters: Mutex<HashMap<String, opentelemetry::metrics::Counter<u64>>>,
    gauges: Mutex<HashMap<String, opentelemetry::metrics::Gauge<f64>>>,
    histograms: Mutex<HashMap<String, opentelemetry::metrics::Histogram<f64>>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl OtlpStorage {
    fn describe(&self, name: &str) -> Description {
        lock(&self.descriptions)
            .get(name)
            .cloned()
            .unwrap_or_default()
    }

    /// The metric's labels as attributes, unchanged.
    fn attributes(key: &Key) -> Vec<KeyValue> {
        key.labels()
            .map(|l| KeyValue::new(l.key().to_owned(), l.value().to_owned()))
            .collect()
    }
}

/// Applies the registered unit and description to an instrument builder.
macro_rules! described {
    ($builder:expr, $desc:expr) => {{
        let desc: Description = $desc;
        let mut builder = $builder.with_description(desc.text);
        if let Some(unit) = desc.unit.and_then(otel_unit) {
            builder = builder.with_unit(unit);
        }
        builder
    }};
}

impl Storage<Key> for OtlpStorage {
    type Counter = Arc<OtlpCounter>;
    type Gauge = Arc<OtlpGauge>;
    type Histogram = Arc<OtlpHistogram>;

    fn counter(&self, key: &Key) -> Self::Counter {
        let name = key.name().to_owned();
        let instrument = lock(&self.counters)
            .entry(name.clone())
            .or_insert_with(|| {
                described!(self.meter.u64_counter(name.clone()), self.describe(&name)).build()
            })
            .clone();
        Arc::new(OtlpCounter {
            instrument,
            attributes: Self::attributes(key),
            absolute: AtomicU64::new(0),
        })
    }

    fn gauge(&self, key: &Key) -> Self::Gauge {
        let name = key.name().to_owned();
        let instrument = lock(&self.gauges)
            .entry(name.clone())
            .or_insert_with(|| {
                described!(self.meter.f64_gauge(name.clone()), self.describe(&name)).build()
            })
            .clone();
        Arc::new(OtlpGauge {
            instrument,
            attributes: Self::attributes(key),
            value: AtomicU64::new(0f64.to_bits()),
        })
    }

    fn histogram(&self, key: &Key) -> Self::Histogram {
        let name = key.name().to_owned();
        let instrument = lock(&self.histograms)
            .entry(name.clone())
            .or_insert_with(|| {
                let mut builder =
                    described!(self.meter.f64_histogram(name.clone()), self.describe(&name));
                if let Some(bounds) = histogram_buckets(&name) {
                    builder = builder.with_boundaries(bounds.to_vec());
                }
                builder.build()
            })
            .clone();
        Arc::new(OtlpHistogram {
            instrument,
            attributes: Self::attributes(key),
        })
    }
}

/// One counter series. OpenTelemetry counters only add: `absolute` adds the increase over the
/// highest value seen.
struct OtlpCounter {
    instrument: opentelemetry::metrics::Counter<u64>,
    attributes: Vec<KeyValue>,
    absolute: AtomicU64,
}

impl CounterFn for OtlpCounter {
    fn increment(&self, value: u64) {
        self.instrument.add(value, &self.attributes);
    }

    fn absolute(&self, value: u64) {
        let previous = self.absolute.fetch_max(value, Ordering::AcqRel);
        if value > previous {
            self.instrument.add(value - previous, &self.attributes);
        }
    }
}

/// One gauge series: the current value is kept here, every change records it.
struct OtlpGauge {
    instrument: opentelemetry::metrics::Gauge<f64>,
    attributes: Vec<KeyValue>,
    value: AtomicU64,
}

impl OtlpGauge {
    fn update(&self, f: impl Fn(f64) -> f64) {
        let mut current = self.value.load(Ordering::Acquire);
        loop {
            let next = f(f64::from_bits(current));
            match self.value.compare_exchange_weak(
                current,
                next.to_bits(),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.instrument.record(next, &self.attributes);
                    return;
                }
                Err(actual) => current = actual,
            }
        }
    }
}

impl GaugeFn for OtlpGauge {
    fn increment(&self, value: f64) {
        self.update(|v| v + value);
    }

    fn decrement(&self, value: f64) {
        self.update(|v| v - value);
    }

    fn set(&self, value: f64) {
        self.update(|_| value);
    }
}

/// One histogram series.
struct OtlpHistogram {
    instrument: opentelemetry::metrics::Histogram<f64>,
    attributes: Vec<KeyValue>,
}

impl HistogramFn for OtlpHistogram {
    fn record(&self, value: f64) {
        self.instrument.record(value, &self.attributes);
    }
}

/// The OTLP sink behind the `metrics` facade (see the module docs): every series under its own
/// name and labels, handles cached per key.
pub struct OtlpRecorder {
    storage: Arc<OtlpStorage>,
    registry: MetricRegistry<Key, Arc<OtlpStorage>>,
}

impl OtlpRecorder {
    pub fn new(provider: &SdkMeterProvider) -> Self {
        let scope = InstrumentationScope::builder(SCOPE_NAME)
            .with_version(env!("CARGO_PKG_VERSION"))
            .build();
        let storage = Arc::new(OtlpStorage {
            meter: provider.meter_with_scope(scope),
            descriptions: Mutex::default(),
            counters: Mutex::default(),
            gauges: Mutex::default(),
            histograms: Mutex::default(),
        });
        Self {
            registry: MetricRegistry::new(Arc::clone(&storage)),
            storage,
        }
    }

    fn describe(&self, key: &KeyName, unit: Option<Unit>, description: &SharedString) {
        lock(&self.storage.descriptions).insert(
            key.as_str().to_owned(),
            Description {
                unit,
                text: description.to_string(),
            },
        );
    }
}

impl Recorder for OtlpRecorder {
    fn describe_counter(&self, key: KeyName, unit: Option<Unit>, description: SharedString) {
        self.describe(&key, unit, &description);
    }

    fn describe_gauge(&self, key: KeyName, unit: Option<Unit>, description: SharedString) {
        self.describe(&key, unit, &description);
    }

    fn describe_histogram(&self, key: KeyName, unit: Option<Unit>, description: SharedString) {
        self.describe(&key, unit, &description);
    }

    fn register_counter(&self, key: &Key, _metadata: &Metadata<'_>) -> Counter {
        self.registry
            .get_or_create_counter(key, |c| Counter::from_arc(Arc::clone(c)))
    }

    fn register_gauge(&self, key: &Key, _metadata: &Metadata<'_>) -> Gauge {
        self.registry
            .get_or_create_gauge(key, |g| Gauge::from_arc(Arc::clone(g)))
    }

    fn register_histogram(&self, key: &Key, _metadata: &Metadata<'_>) -> Histogram {
        self.registry
            .get_or_create_histogram(key, |h| Histogram::from_arc(Arc::clone(h)))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use anvil_core::clock::SystemClock;
    use anvil_core::ports::{Clock, Storage};
    use anvil_web::observability::{
        HTTP_REQUEST_DURATION_SECONDS, HTTP_REQUESTS_TOTAL, JOBS_RUNS_TOTAL, METRIC_NAMES,
        record_request,
    };
    use opentelemetry_sdk::logs::InMemoryLogExporter;
    use opentelemetry_sdk::metrics::InMemoryMetricExporter;
    use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};

    use super::*;
    use crate::jobs::{LeaseRunner, PeriodicJob};

    fn local_handle() -> (
        metrics_exporter_prometheus::PrometheusRecorder,
        PrometheusHandle,
    ) {
        let recorder = metrics_builder().expect("builder").build_recorder();
        let handle = recorder.handle();
        (recorder, handle)
    }

    fn info() -> EnvFilter {
        EnvFilter::new("info")
    }

    /// Records spans in memory and keeps the resource the provider hands to the exporter.
    #[derive(Debug, Default)]
    struct Recording {
        spans: opentelemetry_sdk::trace::InMemorySpanExporter,
        resource: Arc<std::sync::Mutex<Option<Resource>>>,
    }

    impl SpanExporter for Recording {
        fn export(
            &self,
            batch: Vec<opentelemetry_sdk::trace::SpanData>,
        ) -> impl std::future::Future<Output = opentelemetry_sdk::error::OTelSdkResult> + Send
        {
            self.spans.export(batch)
        }

        fn set_resource(&mut self, resource: &Resource) {
            *self.resource.lock().expect("resource") = Some(resource.clone());
        }
    }

    fn recording_provider(
        service: &str,
    ) -> (
        SdkTracerProvider,
        opentelemetry_sdk::trace::InMemorySpanExporter,
        Arc<std::sync::Mutex<Option<Resource>>>,
    ) {
        let exporter = Recording::default();
        let spans = exporter.spans.clone();
        let resource = Arc::clone(&exporter.resource);
        (tracer_provider(exporter, service), spans, resource)
    }

    /// A `MakeWriter` over a shared buffer.
    #[derive(Clone, Default)]
    struct Buffer(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Buffer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("buffer").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Buffer {
        type Writer = Self;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    impl Buffer {
        fn lines(&self) -> Vec<serde_json::Value> {
            String::from_utf8(self.0.lock().expect("buffer").clone())
                .expect("utf-8")
                .lines()
                .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l}")))
                .collect()
        }
    }

    fn is_hex(s: &str, len: usize) -> bool {
        s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit()) && s.bytes().any(|b| b != b'0')
    }

    #[test]
    fn telemetry_spans_are_exported_with_the_service_name_and_without_audit_events() {
        let (provider, spans, resource) = recording_provider("anvilid-test");
        let subscriber = tracing_subscriber::registry().with(otel_layer(&provider, info()));
        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!("http.request", route = "/token");
            span.in_scope(|| {
                tracing::info!(target: AUDIT_TARGET, event = "audit-only-payload");
                tracing::info!(route = "/token", "request");
                tracing::info!(target: "hyper_util::client", "exporter-internal-event");
            });
        });
        provider.force_flush().expect("flush");
        let finished = spans.get_finished_spans().expect("spans");
        let span = finished
            .iter()
            .find(|s| s.name == "http.request")
            .expect("exported span");
        assert!(
            span.attributes
                .iter()
                .any(|kv| kv.key.as_str() == "route" && kv.value.as_str() == "/token"),
            "{:?}",
            span.attributes
        );
        let events = format!("{:?}", span.events);
        assert!(events.contains("request"), "{events}");
        assert!(!events.contains("audit-only-payload"), "{events}");
        assert!(!events.contains("exporter-internal-event"), "{events}");
        let resource = resource
            .lock()
            .expect("resource")
            .clone()
            .expect("resource set");
        assert_eq!(
            resource
                .get(&opentelemetry::Key::new("service.name"))
                .map(|v| v.as_str().into_owned()),
            Some("anvilid-test".to_owned())
        );
        assert_eq!(
            resource
                .get(&opentelemetry::Key::new("service.version"))
                .map(|v| v.as_str().into_owned()),
            Some(env!("CARGO_PKG_VERSION").to_owned())
        );
        provider.shutdown().expect("shutdown");
    }

    #[test]
    fn telemetry_trace_context_hook_continues_the_incoming_trace() {
        let (provider, spans, _) = recording_provider("anvilid");
        let subscriber = tracing_subscriber::registry().with(otel_layer(&provider, info()));
        let mut headers = HeaderMap::new();
        headers.insert(
            "traceparent",
            "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
                .parse()
                .expect("header"),
        );
        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!("http.request");
            trace_context_hook().call(&headers, &span);
            span.in_scope(|| {});
        });
        provider.force_flush().expect("flush");
        let finished = spans.get_finished_spans().expect("spans");
        let span = finished.first().expect("exported span");
        assert_eq!(
            span.span_context.trace_id().to_string(),
            "0af7651916cd43dd8448eb211c80319c"
        );
        assert_eq!(span.parent_span_id.to_string(), "b7ad6b7169203331");
        provider.shutdown().expect("shutdown");
    }

    #[test]
    fn telemetry_signal_urls_append_the_signal_path_once() {
        for (base, signal, want) in [
            (
                "http://127.0.0.1:4318",
                OTLP_TRACES_PATH,
                "http://127.0.0.1:4318/v1/traces",
            ),
            (
                "http://127.0.0.1:4318/",
                OTLP_LOGS_PATH,
                "http://127.0.0.1:4318/v1/logs",
            ),
            (
                "https://otel.example.test/otlp",
                OTLP_METRICS_PATH,
                "https://otel.example.test/otlp/v1/metrics",
            ),
            (
                "https://otel.example.test/v1/traces",
                OTLP_TRACES_PATH,
                "https://otel.example.test/v1/traces",
            ),
            // A traces URL given as the base (accepted since 0.4): the other signals get their
            // own path, not `/v1/traces/v1/logs`.
            (
                "https://otel.example.test/otlp/v1/traces",
                OTLP_LOGS_PATH,
                "https://otel.example.test/otlp/v1/logs",
            ),
            (
                "https://otel.example.test/v1/traces/",
                OTLP_METRICS_PATH,
                "https://otel.example.test/v1/metrics",
            ),
        ] {
            assert_eq!(
                signal_url(&url::Url::parse(base).expect("url"), signal),
                want,
                "{base} {signal}"
            );
        }
    }

    #[test]
    fn telemetry_json_lines_carry_the_trace_and_span_ids_of_the_current_span() {
        // No exporter: the local provider still generates ids.
        let buffer = Buffer::default();
        let provider = local_tracer_provider();
        let subscriber = tracing_subscriber::registry().with(vec![
            stderr_layer(LogFormat::Json, buffer.clone(), false, info()),
            otel_layer(&provider, info()),
        ]);
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("outside");
            let span = tracing::info_span!("http.request");
            span.in_scope(|| {
                tracing::info!(target: "anvil_web::access", status = 200, "request");
                tracing::info_span!("child").in_scope(|| tracing::info!("nested"));
            });
        });
        let lines = buffer.lines();
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert!(lines[0].get("trace_id").is_none(), "{}", lines[0]);
        assert!(lines[0].get("span_id").is_none(), "{}", lines[0]);
        let trace = lines[1]["trace_id"].as_str().expect("trace id");
        let span = lines[1]["span_id"].as_str().expect("span id");
        assert!(is_hex(trace, 32), "{trace}");
        assert!(is_hex(span, 16), "{span}");
        assert_eq!(lines[1]["fields"]["status"], 200, "{}", lines[1]);
        assert_eq!(lines[1]["target"], "anvil_web::access");
        // The child span shares the trace and has its own span id.
        assert_eq!(lines[2]["trace_id"].as_str(), Some(trace));
        let child = lines[2]["span_id"].as_str().expect("child span id");
        assert!(is_hex(child, 16) && child != span, "{child}");
        provider.shutdown().expect("shutdown");
    }

    #[test]
    fn telemetry_json_trace_ids_match_the_exported_span() {
        let buffer = Buffer::default();
        let (provider, spans, _) = recording_provider("anvilid");
        let subscriber = tracing_subscriber::registry().with(vec![
            stderr_layer(LogFormat::Json, buffer.clone(), false, info()),
            otel_layer(&provider, info()),
        ]);
        tracing::subscriber::with_default(subscriber, || {
            tracing::info_span!("http.request").in_scope(|| tracing::info!("request"));
        });
        provider.force_flush().expect("flush");
        let finished = spans.get_finished_spans().expect("spans");
        let exported = finished.first().expect("span");
        let line = &buffer.lines()[0];
        assert_eq!(
            line["trace_id"].as_str(),
            Some(exported.span_context.trace_id().to_string().as_str())
        );
        assert_eq!(
            line["span_id"].as_str(),
            Some(exported.span_context.span_id().to_string().as_str())
        );
        provider.shutdown().expect("shutdown");
    }

    /// The span layer and the operational and audit log layers over an in-memory exporter,
    /// all filtered by `filter` (the audit layer ignores it).
    fn log_subscriber(
        filter: &str,
    ) -> (
        impl tracing::Subscriber + Send + Sync,
        SdkLoggerProvider,
        InMemoryLogExporter,
        SdkTracerProvider,
    ) {
        let exporter = InMemoryLogExporter::default();
        let logger = logger_provider(exporter.clone(), "anvilid-test");
        let tracer = local_tracer_provider();
        let mut layers = vec![otel_layer(&tracer, EnvFilter::new(filter))];
        layers.extend(log_layers(&logger, EnvFilter::new(filter)));
        let subscriber = tracing_subscriber::registry().with(layers);
        (subscriber, logger, exporter, tracer)
    }

    fn attribute(record: &opentelemetry_sdk::logs::SdkLogRecord, key: &str) -> Option<String> {
        record
            .attributes_iter()
            .find(|(k, _)| k.as_str() == key)
            .map(|(_, v)| match v {
                AnyValue::String(s) => s.as_str().to_owned(),
                other => format!("{other:?}"),
            })
    }

    fn body(log: &opentelemetry_sdk::logs::in_memory_exporter::LogDataWithResource) -> String {
        format!("{:?}", log.record.body())
    }

    #[test]
    fn telemetry_logs_are_exported_with_trace_ids_and_the_audit_marker() {
        let (subscriber, logger, exporter, tracer) = log_subscriber("info");
        let audit_json = r#"{"kind":"user_login","outcome":"success"}"#;
        let ids = tracing::subscriber::with_default(subscriber, || {
            tracing::warn!("outside-span-warning");
            tracing::debug!("debug-filtered");
            tracing::info_span!("http.request").in_scope(|| {
                tracing::debug!("operational-debug-filtered");
                tracing::warn!(status = 503, "operational-warning");
                tracing::info!(target: AUDIT_TARGET, event = %audit_json);
                // The exporter stack's own events never become records.
                tracing::warn!(target: "reqwest::connect", "exporter-reqwest");
                tracing::warn!(target: "hyper_util::client::legacy", "exporter-hyper");
                tracing::warn!(target: "opentelemetry_sdk", "exporter-sdk");
                current_ids().expect("ids in the span")
            })
        });
        logger.force_flush().expect("flush");
        let logs = exporter.get_emitted_logs().expect("logs");
        let bodies: Vec<String> = logs.iter().map(body).collect();
        for absent in [
            "debug-filtered",
            "exporter-reqwest",
            "exporter-hyper",
            "exporter-sdk",
        ] {
            assert!(
                !bodies.iter().any(|b| b.contains(absent)),
                "{absent} exported: {bodies:?}"
            );
        }
        assert_eq!(logs.len(), 3, "{bodies:?}");

        let outside = logs
            .iter()
            .find(|l| body(l).contains("outside-span-warning"))
            .expect("warning outside a span");
        assert!(outside.record.trace_context().is_none());

        let warning = logs
            .iter()
            .find(|l| body(l).contains("operational-warning"))
            .expect("operational warning");
        assert_eq!(
            attribute(&warning.record, "status").as_deref(),
            Some("Int(503)")
        );
        assert!(attribute(&warning.record, AUDIT_DOMAIN_KEY).is_none());
        assert_ne!(warning.instrumentation.name(), AUDIT_SCOPE);
        let cx = warning.record.trace_context().expect("trace context");
        assert_eq!(cx.trace_id.to_string(), ids.0);
        assert_eq!(cx.span_id.to_string(), ids.1);
        assert_eq!(
            warning
                .resource
                .get(&opentelemetry::Key::new("service.name"))
                .map(|v| v.as_str().into_owned()),
            Some("anvilid-test".to_owned())
        );

        let audit = logs
            .iter()
            .find(|l| l.instrumentation.name() == AUDIT_SCOPE)
            .expect("audit record");
        assert_eq!(
            audit.record.body(),
            Some(&AnyValue::String(audit_json.to_owned().into()))
        );
        assert_eq!(
            attribute(&audit.record, AUDIT_DOMAIN_KEY).as_deref(),
            Some(AUDIT_DOMAIN)
        );
        assert_eq!(audit.record.severity_number(), Some(Severity::Info));
        // No target, which OTLP would encode in place of the scope name.
        assert!(audit.record.target().is_none());
        let cx = audit.record.trace_context().expect("audit trace context");
        assert_eq!(cx.trace_id.to_string(), ids.0);
        assert_eq!(cx.span_id.to_string(), ids.1);
        // The JSON body and the marker only: no `event` attribute duplicating the payload.
        assert_eq!(audit.record.attributes_iter().count(), 1);
        logger.shutdown().expect("shutdown");
        tracer.shutdown().expect("shutdown");
    }

    #[test]
    fn telemetry_audit_export_ignores_rust_log() {
        let (subscriber, logger, exporter, tracer) = log_subscriber("off");
        tracing::subscriber::with_default(subscriber, || {
            tracing::error!("operational-error");
            tracing::info!(target: AUDIT_TARGET, event = "{\"kind\":\"probe\"}");
        });
        logger.force_flush().expect("flush");
        let logs = exporter.get_emitted_logs().expect("logs");
        assert_eq!(
            logs.len(),
            1,
            "{:?}",
            logs.iter().map(body).collect::<Vec<_>>()
        );
        assert_eq!(logs[0].instrumentation.name(), AUDIT_SCOPE);
        logger.shutdown().expect("shutdown");
        tracer.shutdown().expect("shutdown");
    }

    fn sorted(kvs: Vec<&KeyValue>) -> Vec<(String, String)> {
        let mut v: Vec<(String, String)> = kvs
            .into_iter()
            .map(|kv| (kv.key.to_string(), kv.value.to_string()))
            .collect();
        v.sort();
        v
    }

    #[test]
    fn telemetry_metrics_are_pushed_with_the_prometheus_names_labels_and_buckets() {
        let exporter = InMemoryMetricExporter::default();
        let provider = meter_provider(exporter.clone(), Duration::from_secs(3600), "anvilid-test");
        let recorder = OtlpRecorder::new(&provider);
        metrics::with_local_recorder(&recorder, || {
            describe_metrics();
            record_request("token", 200, Duration::from_millis(3));
            record_request("token", 200, Duration::from_millis(30));
            record_request("auth", 429, Duration::from_millis(40));
            metrics::counter!(JOBS_RUNS_TOTAL, "job" => "probe", "outcome" => "ran").absolute(5);
            metrics::counter!(JOBS_RUNS_TOTAL, "job" => "probe", "outcome" => "ran").absolute(7);
            let gauge = metrics::gauge!("anvil_test_inflight");
            gauge.set(4.0);
            gauge.increment(2.0);
            gauge.decrement(1.0);
            metrics::histogram!("anvil_test_payload_bytes").record(512.0);
        });
        // Every described metric reaches the sink without per-metric code here.
        {
            let described = lock(&recorder.storage.descriptions);
            for name in METRIC_NAMES {
                assert!(described.contains_key(*name), "{name} not described");
            }
        }
        provider.force_flush().expect("flush");
        let batches = exporter.get_finished_metrics().expect("metrics");
        let metrics: Vec<_> = batches
            .iter()
            .flat_map(|rm| rm.scope_metrics())
            .inspect(|sm| assert_eq!(sm.scope().name(), SCOPE_NAME))
            .flat_map(|sm| sm.metrics())
            .collect();
        let find = |name: &str| {
            *metrics
                .iter()
                .find(|m| m.name() == name)
                .unwrap_or_else(|| panic!("{name} not pushed"))
        };

        let requests = find(HTTP_REQUESTS_TOTAL);
        assert!(!requests.description().is_empty());
        let AggregatedMetrics::U64(MetricData::Sum(sum)) = requests.data() else {
            panic!("{requests:?}");
        };
        assert!(sum.is_monotonic());
        let mut points: Vec<_> = sum
            .data_points()
            .map(|p| (sorted(p.attributes().collect()), p.value()))
            .collect();
        points.sort();
        let pair = |k: &str, v: &str| (k.to_owned(), v.to_owned());
        assert_eq!(
            points,
            vec![
                (
                    vec![pair("route_class", "auth"), pair("status_class", "4xx")],
                    1
                ),
                (
                    vec![pair("route_class", "token"), pair("status_class", "2xx")],
                    2
                ),
            ]
        );

        let duration = find(HTTP_REQUEST_DURATION_SECONDS);
        assert_eq!(duration.unit(), "s");
        let AggregatedMetrics::F64(MetricData::Histogram(hist)) = duration.data() else {
            panic!("{duration:?}");
        };
        for point in hist.data_points() {
            assert_eq!(point.bounds().collect::<Vec<_>>(), DURATION_BUCKETS);
            let labels = sorted(point.attributes().collect());
            assert_eq!(labels.len(), 1, "{labels:?}");
            assert_eq!(labels[0].0, "route_class");
        }
        assert_eq!(hist.data_points().map(|p| p.count()).sum::<u64>(), 3);

        let jobs = find(JOBS_RUNS_TOTAL);
        let AggregatedMetrics::U64(MetricData::Sum(sum)) = jobs.data() else {
            panic!("{jobs:?}");
        };
        assert_eq!(sum.data_points().map(|p| p.value()).sum::<u64>(), 7);

        let gauge = find("anvil_test_inflight");
        let AggregatedMetrics::F64(MetricData::Gauge(g)) = gauge.data() else {
            panic!("{gauge:?}");
        };
        assert_eq!(
            g.data_points().map(|p| p.value()).collect::<Vec<_>>(),
            [5.0]
        );

        // Not a `_seconds` metric: the SDK's default boundaries, not the latency buckets.
        let bytes = find("anvil_test_payload_bytes");
        let AggregatedMetrics::F64(MetricData::Histogram(hist)) = bytes.data() else {
            panic!("{bytes:?}");
        };
        assert!(
            hist.data_points()
                .all(|p| p.bounds().collect::<Vec<_>>() != DURATION_BUCKETS)
        );
        provider.shutdown().expect("shutdown");
    }

    #[test]
    fn telemetry_fanout_feeds_prometheus_and_otlp_from_one_call_site() {
        let exporter = InMemoryMetricExporter::default();
        let provider = meter_provider(exporter.clone(), Duration::from_secs(3600), "anvilid");
        let (prometheus, handle) = local_handle();
        let fanout = FanoutBuilder::default()
            .add_recorder(prometheus)
            .add_recorder(OtlpRecorder::new(&provider))
            .build();
        metrics::with_local_recorder(&fanout, || {
            describe_metrics();
            record_request("admin", 204, Duration::from_millis(2));
        });
        let text = handle.render();
        assert!(
            text.contains(
                "anvil_http_requests_total{route_class=\"admin\",status_class=\"2xx\"} 1"
            ),
            "{text}"
        );
        provider.force_flush().expect("flush");
        let batches = exporter.get_finished_metrics().expect("metrics");
        let names: Vec<String> = batches
            .iter()
            .flat_map(|rm| rm.scope_metrics())
            .flat_map(|sm| sm.metrics())
            .map(|m| m.name().to_owned())
            .collect();
        assert!(names.iter().any(|n| n == HTTP_REQUESTS_TOTAL), "{names:?}");
        assert!(
            names.iter().any(|n| n == HTTP_REQUEST_DURATION_SECONDS),
            "{names:?}"
        );
        provider.shutdown().expect("shutdown");
    }

    #[test]
    fn telemetry_exporter_errors_never_echo_endpoint_credentials() {
        let url = url::Url::parse("https://otel-user:p%40ss-w0rd@otel.example.test/").expect("url");
        let creds = credentials(&url);
        let error = "error sending request for url (https://otel-user:p%40ss-w0rd@otel.example.test/v1/logs): p@ss-w0rd";
        let text = scrubbed(&error, &creds);
        for secret in ["otel-user", "p%40ss-w0rd", "p@ss-w0rd"] {
            assert!(!text.contains(secret), "{text}");
        }
        assert!(text.contains("otel.example.test/v1/logs"), "{text}");
        let plain = url::Url::parse("http://127.0.0.1:4318").expect("url");
        assert!(credentials(&plain).is_empty());
        assert_eq!(scrubbed(&"timed out", &[]), "timed out");
    }

    #[test]
    fn telemetry_histogram_bucket_rule_and_exporter_targets() {
        assert_eq!(
            histogram_buckets(HTTP_REQUEST_DURATION_SECONDS),
            Some(DURATION_BUCKETS)
        );
        assert_eq!(
            histogram_buckets("anvil_outbound_duration_seconds"),
            Some(DURATION_BUCKETS)
        );
        assert_eq!(histogram_buckets("anvil_payload_bytes"), None);
        assert!(is_exporter_internal("opentelemetry_otlp::exporter"));
        assert!(is_exporter_internal("hyper_util::client::legacy::pool"));
        assert!(is_exporter_internal("reqwest"));
        assert!(!is_exporter_internal("anvil_web::access"));
        assert!(!is_exporter_internal("hyperion"));
    }

    #[test]
    fn telemetry_duration_renders_as_histogram_with_class_labels_only() {
        let (recorder, handle) = local_handle();
        metrics::with_local_recorder(&recorder, || {
            describe_metrics();
            record_request("token", 200, Duration::from_millis(3));
            record_request("auth", 429, Duration::from_millis(40));
        });
        let text = handle.render();
        assert!(
            text.contains(
                "anvil_http_request_duration_seconds_bucket{route_class=\"token\",le=\"0.005\"} 1"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "anvil_http_requests_total{route_class=\"token\",status_class=\"2xx\"} 1"
            ),
            "{text}"
        );
        assert!(
            text.contains("anvil_http_requests_total{route_class=\"auth\",status_class=\"4xx\"} 1"),
            "{text}"
        );
        assert!(text.contains("# HELP anvil_http_requests_total"), "{text}");
        // Only class labels (plus the histogram's `le`).
        for line in text.lines().filter(|l| !l.starts_with('#')) {
            let Some(labels) = line.split_once('{').map(|(_, rest)| rest) else {
                continue;
            };
            let labels = labels.split('}').next().unwrap_or_default();
            for pair in labels.split(',') {
                let name = pair.split('=').next().unwrap_or_default();
                assert!(
                    matches!(name, "route_class" | "status_class" | "le"),
                    "unexpected label {name} in {line}"
                );
            }
        }
        assert!(METRIC_NAMES.contains(&HTTP_REQUEST_DURATION_SECONDS));
    }

    struct NoopJob;

    impl PeriodicJob for NoopJob {
        fn name(&self) -> &'static str {
            "telemetry_test_job"
        }

        fn run(&self) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
            Box::pin(async {})
        }
    }

    #[test]
    fn telemetry_job_runs_are_counted() {
        let (recorder, handle) = local_handle();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        metrics::with_local_recorder(&recorder, || {
            rt.block_on(async {
                let storage = anvil_storage_sqlite::SqliteStorage::connect("sqlite::memory:")
                    .await
                    .expect("sqlite");
                storage.migrate().await.expect("migrate");
                let storage: Arc<dyn Storage> = Arc::new(storage);
                let clock: Arc<dyn Clock> = Arc::new(SystemClock);
                let runner = LeaseRunner::new(storage, clock);
                assert!(runner.run_once(&NoopJob).await);
            });
        });
        let text = handle.render();
        assert!(
            text.contains(&format!(
                "{JOBS_RUNS_TOTAL}{{job=\"telemetry_test_job\",outcome=\"ran\"}} 1"
            )),
            "{text}"
        );
    }

    #[tokio::test]
    async fn telemetry_metrics_listener_serves_only_metrics() {
        let (recorder, handle) = local_handle();
        metrics::with_local_recorder(&recorder, || {
            record_request("token", 200, Duration::from_millis(1));
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (tx, rx) = watch::channel(false);
        let server = tokio::spawn(crate::server::run_metrics(listener, endpoint(handle), rx));
        let resp = reqwest::get(format!("http://{addr}/metrics"))
            .await
            .expect("metrics");
        assert_eq!(resp.status(), 200);
        assert!(
            resp.headers()["content-type"]
                .to_str()
                .expect("ascii")
                .starts_with("text/plain")
        );
        let body = resp.text().await.expect("body");
        assert!(body.contains("anvil_http_requests_total"), "{body}");
        for path in [
            "/",
            "/healthz",
            "/authorize",
            "/.well-known/openid-configuration",
        ] {
            let status = reqwest::get(format!("http://{addr}{path}"))
                .await
                .expect("request")
                .status();
            assert_eq!(status, 404, "{path}");
        }
        tx.send(true).expect("stop");
        server.await.expect("join").expect("clean stop");
    }
}
