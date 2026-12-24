//! Trace structure (OPS-08) on the selected backend (`ANVILID_TEST_DB`), recorded with the
//! OpenTelemetry SDK's in-memory exporter behind `tracing-opentelemetry`, the same pipeline the
//! binary installs for OTLP export:
//!
//! - a sign-in and a token request each produce child spans under their `http.request` span:
//!   `db.<entity>.<op>` (from the storage decorator), `password.hash` / `password.verify`,
//!   `token.sign`;
//! - a webhook delivery runs in a root `job.run` span, its POST in an `http.client` child, and
//!   the receiver gets a `traceparent` naming that trace and that span, and nothing else
//!   (`tracestate`, baggage);
//! - no span attribute or event carries the email, the password, the client secret, a query
//!   string or the peer IP.
//!
//! The subscriber and the propagator are process-global (as in the binary), so everything runs
//! in one test.

mod support;
mod token_support;
mod ui_helpers;
mod webhook_support;

use std::collections::HashMap;

use anvil_core::model::{
    AuditAction, AuditActor, AuditDetails, AuditOutcome, ClientAuthMethod, NewAuthorizationRequest,
    RequestContext, WebhookEventType,
};
use anvil_core::ports::Clock as _;
use anvil_core::service::audit::AuditService;
use opentelemetry::trace::TracerProvider as _;
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider, SpanData};
use support::{Backend, DEFAULT_PEER};
use tracing_subscriber::Layer as _;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::layer::SubscriberExt as _;

const EMAIL: &str = "trace-sentinel@example.test";
const PASSWORD: &str = "Trace-Sentinel-Pass-91c4e7";

fn recorder() -> (SdkTracerProvider, InMemorySpanExporter) {
    let exporter = InMemorySpanExporter::default();
    let provider = SdkTracerProvider::builder()
        .with_simple_exporter(exporter.clone())
        .build();
    (provider, exporter)
}

fn attr<'a>(span: &'a SpanData, key: &str) -> Option<std::borrow::Cow<'a, str>> {
    span.attributes
        .iter()
        .find(|kv| kv.key.as_str() == key)
        .map(|kv| kv.value.as_str())
}

/// `true` if `span` is `ancestor` or below it (same trace, parent chain).
fn under(spans: &HashMap<u64, &SpanData>, span: &SpanData, ancestor: &SpanData) -> bool {
    let trace = ancestor.span_context.trace_id();
    let mut current = span;
    loop {
        if current.span_context.trace_id() != trace {
            return false;
        }
        if current.span_context.span_id() == ancestor.span_context.span_id() {
            return true;
        }
        let parent = u64::from_be_bytes(current.parent_span_id.to_bytes());
        match spans.get(&parent) {
            Some(p) => current = p,
            None => return false,
        }
    }
}

fn by_id(spans: &[SpanData]) -> HashMap<u64, &SpanData> {
    spans
        .iter()
        .map(|s| (u64::from_be_bytes(s.span_context.span_id().to_bytes()), s))
        .collect()
}

/// The children (any depth) of `root` named `name`.
fn below<'a>(spans: &'a [SpanData], root: &SpanData, name: &str) -> Vec<&'a SpanData> {
    let index = by_id(spans);
    spans
        .iter()
        .filter(|s| s.name == name || (name.ends_with('.') && s.name.starts_with(name)))
        .filter(|s| s.span_context.span_id() != root.span_context.span_id())
        .filter(|s| under(&index, s, root))
        .collect()
}

/// The `http.request` span whose `route` is `route` (the last one, if several).
fn request<'a>(spans: &'a [SpanData], route: &str) -> &'a SpanData {
    spans
        .iter()
        .rev()
        .find(|s| s.name == "http.request" && attr(s, "route").as_deref() == Some(route))
        .unwrap_or_else(|| {
            let names: Vec<_> = spans.iter().map(|s| (&s.name, &s.attributes)).collect();
            panic!("no http.request span for {route}: {names:#?}")
        })
}

#[tokio::test]
async fn traces_have_child_spans_and_outbound_traceparent_without_personal_data() {
    let app = webhook_support::dev_app().await;
    let tenant = ui_helpers::default_tenant(app).id;
    let db_system = match app.backend {
        Backend::Sqlite => "sqlite",
        Backend::Postgres => "postgresql",
    };
    let (provider, exporter) = recorder();
    opentelemetry::global::set_text_map_propagator(TraceContextPropagator::new());
    // `info`, the binary's default `RUST_LOG` for the OTLP layer (sqlx statement logging is
    // `debug`). Global, like the binary's: sqlx's SQLite worker thread enters the caller's span,
    // and a thread-local default would leave spans entered there unclosed.
    let subscriber = tracing_subscriber::registry().with(
        tracing_opentelemetry::layer()
            .with_tracer(provider.tracer("anvil-web-test"))
            .with_filter(LevelFilter::INFO),
    );
    tracing::subscriber::set_global_default(subscriber).expect("the only subscriber");

    // --- Sign-in: registration (password.hash), then the login form (password.verify).
    ui_helpers::register(app, "", EMAIL, PASSWORD).await;
    let rp = token_support::register(
        app,
        tenant,
        token_support::web_input(ClientAuthMethod::ClientSecretBasic),
    )
    .await;
    let id = anvil_core::model::AuthRequestId(uuid::Uuid::now_v7());
    let now = app.clock().now();
    app.storage()
        .grants()
        .create_authorization_request(
            tenant,
            &NewAuthorizationRequest {
                id,
                client_id: rp.id().to_owned(),
                params: token_support::params("openid", Some(token_support::CHALLENGE)),
                created_at: now,
                expires_at: now + time::Duration::minutes(15),
            },
        )
        .await
        .expect("request stored");
    let resp = ui_helpers::submit_form(
        app,
        &format!("/ui/login?request={}&login_hint={EMAIL}", id.0),
        &[("identifier", EMAIL), ("password", PASSWORD)],
    )
    .await;
    assert_eq!(resp.status, 303, "{}", resp.text());

    // --- Token: a code exchange (db spans and token.sign under the /token request).
    let flow = token_support::code_flow(app, ClientAuthMethod::ClientSecretBasic, "openid").await;
    let resp = token_support::exchange(app, &flow.rp, &flow.code).await;
    assert_eq!(resp.status, 200, "{}", resp.text());

    // --- Webhook delivery through the guarded outbound client.
    let sink = webhook_support::sink(200).await;
    webhook_support::create(
        &webhook_support::dev_service(app),
        app,
        "trace-sink",
        &webhook_support::hook_url(&sink),
        &[WebhookEventType::UserCreated],
    )
    .await;
    AuditService {
        storage: app.storage_arc(),
        clock: std::sync::Arc::new(webhook_support::AppClock(app)),
    }
    .record(
        tenant,
        AuditActor::admin("0192f0c2-7d6a-7b1e-9a40-5f2d1c3b4a99"),
        AuditAction::UserCreated,
        Some("0192f0c2-7d6a-7b1e-9a40-5f2d1c3b4a50".to_owned()),
        AuditOutcome::Success,
        &RequestContext::system(),
        AuditDetails::empty(),
    )
    .await
    .expect("audit record");
    let report = webhook_support::dev_worker(app)
        .run_once()
        .await
        .expect("worker");
    assert_eq!(report.delivered, 1, "{report:?}");
    // An idle poll opens no span at all.
    assert_eq!(
        webhook_support::dev_worker(app)
            .run_once()
            .await
            .expect("idle")
            .claimed,
        0
    );

    provider.force_flush().expect("flush");
    let spans = exporter.get_finished_spans().expect("spans");

    // Sign-in: the login POST has db and password.verify children.
    let logins: Vec<&SpanData> = spans
        .iter()
        .filter(|s| s.name == "http.request" && attr(s, "route").as_deref() == Some("/ui/login"))
        .collect();
    let login = logins
        .iter()
        .find(|r| !below(&spans, r, "password.verify").is_empty())
        .expect("a /ui/login request span with a password.verify child");
    let db = below(&spans, login, "db.");
    assert!(
        db.iter().any(|s| s.name == "db.user.get_by_email"),
        "{:?}",
        db.iter().map(|s| &s.name).collect::<Vec<_>>()
    );
    for s in &db {
        assert_eq!(
            attr(s, "db.system").as_deref(),
            Some(db_system),
            "{}",
            s.name
        );
        assert_eq!(
            attr(s, "db.operation").as_deref(),
            s.name.rsplit('.').next(),
            "{}",
            s.name
        );
    }
    assert!(
        spans.iter().any(|s| s.name == "http.request"
            && attr(s, "route").as_deref() == Some("/ui/registration")
            && !below(&spans, s, "password.hash").is_empty()),
        "registration hashes the password inside its request span: {:#?}",
        spans
            .iter()
            .map(|s| (&s.name, attr(s, "route"), s.parent_span_id))
            .collect::<Vec<_>>()
    );

    // Token: the /token request has db and token.sign children.
    let token = request(&spans, "/token");
    assert!(
        !below(&spans, token, "db.").is_empty(),
        "db spans under /token"
    );
    let signs = below(&spans, token, "token.sign");
    assert!(!signs.is_empty(), "token.sign under /token");
    assert!(
        signs
            .iter()
            .all(|s| attr(s, "token.alg").is_some_and(|a| !a.is_empty())),
        "{signs:?}"
    );

    // Webhook: root job.run → http.client, and the receiver got exactly that span's traceparent.
    let job = spans
        .iter()
        .find(|s| s.name == "job.run" && attr(s, "job").as_deref() == Some("webhook_delivery"))
        .unwrap_or_else(|| {
            panic!(
                "job.run span of the delivery batch: {:#?}",
                spans
                    .iter()
                    .filter(|s| !s.name.starts_with("db."))
                    .map(|s| (&s.name, &s.attributes))
                    .collect::<Vec<_>>()
            )
        });
    assert_eq!(
        job.parent_span_id,
        opentelemetry::trace::SpanId::INVALID,
        "a job run is a root span"
    );
    assert_eq!(
        spans
            .iter()
            .filter(|s| s.name == "job.run" && attr(s, "job").as_deref() == Some("webhook_delivery"))
            .count(),
        1,
        "the idle poll exported no job span"
    );
    let client = below(&spans, job, "http.client");
    assert_eq!(client.len(), 1, "{client:?}");
    let client = client[0];
    assert_eq!(attr(client, "http.request.method").as_deref(), Some("POST"));
    assert_eq!(attr(client, "server.address").as_deref(), Some("127.0.0.1"));
    assert_eq!(
        client
            .attributes
            .iter()
            .find(|kv| kv.key.as_str() == "http.response.status_code")
            .map(|kv| kv.value.clone()),
        Some(opentelemetry::Value::I64(200))
    );
    assert!(
        !below(&spans, job, "db.").is_empty(),
        "db spans under the job"
    );
    let received = webhook_support::received(&sink).await;
    assert_eq!(received.len(), 1);
    let traceparent = webhook_support::header(&received[0], "traceparent");
    assert_eq!(
        traceparent,
        format!(
            "00-{}-{}-01",
            client.span_context.trace_id(),
            client.span_context.span_id()
        ),
        "the receiver continues the delivery trace from the http.client span"
    );
    for name in ["tracestate", "baggage"] {
        assert!(
            !received[0].headers.contains_key(name),
            "{name} is never sent to a receiver"
        );
    }

    // Redaction: nothing personal or secret in any attribute or event of any span.
    let secret = rp.secret().to_owned();
    let peer_ip = DEFAULT_PEER.ip().to_string();
    let sentinels = [
        ("email", EMAIL),
        ("email (urlencoded)", "trace-sentinel%40example.test"),
        ("password", PASSWORD),
        ("client secret", secret.as_str()),
        ("code", flow.code.as_str()),
        ("login_hint", "login_hint"),
    ];
    let mut leaks = Vec::new();
    for span in &spans {
        let mut texts: Vec<String> = span
            .attributes
            .iter()
            .map(|kv| format!("{}={}", kv.key, kv.value.as_str()))
            .collect();
        texts.extend(span.events.iter().map(|e| format!("{e:?}")));
        texts.push(span.name.to_string());
        for text in &texts {
            for (what, value) in &sentinels {
                if text.contains(value) {
                    leaks.push(format!("{what} in {}: {text}", span.name));
                }
            }
            if text.contains('?') {
                leaks.push(format!("query string in {}: {text}", span.name));
            }
            if text.contains(&peer_ip) {
                leaks.push(format!("peer IP in {}: {text}", span.name));
            }
        }
    }
    assert!(leaks.is_empty(), "span leaks: {leaks:#?}");
    provider.shutdown().expect("shutdown");
}
