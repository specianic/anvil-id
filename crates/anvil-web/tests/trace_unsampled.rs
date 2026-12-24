//! Outbound trace context without trace export (OPS-08): the binary may install the
//! OpenTelemetry layer with an always-off sampler even when no `otel_endpoint` is set (so logs
//! can carry trace ids). Every span then has a valid but unsampled context. Even with the
//! W3C propagator installed globally, a webhook receiver must get no `traceparent` (nor
//! `tracestate` or baggage): no trace is exported, so a third party learns nothing.
//!
//! Its own test binary: the subscriber and the propagator are process-global.

mod support;
mod webhook_support;

use anvil_core::model::{
    AuditAction, AuditActor, AuditDetails, AuditOutcome, RequestContext, WebhookEventType,
};
use opentelemetry::trace::TracerProvider as _;
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::{InMemorySpanExporter, Sampler, SdkTracerProvider};
use tracing_subscriber::layer::SubscriberExt as _;

#[tokio::test]
async fn unsampled_traces_send_no_trace_context_to_third_parties() {
    let app = webhook_support::dev_app().await;
    let exporter = InMemorySpanExporter::default();
    let provider = SdkTracerProvider::builder()
        .with_sampler(Sampler::AlwaysOff)
        .with_simple_exporter(exporter.clone())
        .build();
    opentelemetry::global::set_text_map_propagator(TraceContextPropagator::new());
    let subscriber = tracing_subscriber::registry()
        .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("anvil-web-test")));
    tracing::subscriber::set_global_default(subscriber).expect("the only subscriber");

    let sink = webhook_support::sink(200).await;
    webhook_support::create(
        &webhook_support::dev_service(app),
        app,
        "unsampled-sink",
        &webhook_support::hook_url(&sink),
        &[WebhookEventType::UserCreated],
    )
    .await;
    anvil_core::service::audit::AuditService {
        storage: app.storage_arc(),
        clock: std::sync::Arc::new(webhook_support::AppClock(app)),
    }
    .record(
        webhook_support::tenant(app),
        AuditActor::admin("0192f0c2-7d6a-7b1e-9a40-5f2d1c3b4a99"),
        AuditAction::UserCreated,
        Some("0192f0c2-7d6a-7b1e-9a40-5f2d1c3b4a50".to_owned()),
        AuditOutcome::Success,
        &RequestContext::system(),
        AuditDetails::empty(),
    )
    .await
    .expect("audit record");

    // The delivery runs inside a span with a valid, unsampled OpenTelemetry context.
    let report = webhook_support::dev_worker(app)
        .run_once()
        .await
        .expect("worker");
    assert_eq!(report.delivered, 1, "{report:?}");

    let received = webhook_support::received(&sink).await;
    assert_eq!(received.len(), 1);
    for name in ["traceparent", "tracestate", "baggage"] {
        assert!(
            !received[0].headers.contains_key(name),
            "{name} sent to a receiver without trace export"
        );
    }
    provider.force_flush().expect("flush");
    assert!(
        exporter.get_finished_spans().expect("spans").is_empty(),
        "nothing is exported with the always-off sampler"
    );
}
