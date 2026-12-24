//! End-to-end tests for `anvilid serve`: storage selection, migrations on start, the discovery
//! document of the full router, the TLS listener and graceful shutdown.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_anvilid");
const STARTUP_TIMEOUT: Duration = Duration::from_secs(60);

/// Picks a free local port (bind to :0, read it, release it).
fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

/// Kills the child on drop so a failing assertion never leaks a server process.
struct Server {
    child: Child,
    port: u16,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Server {
    /// Sends SIGTERM without waiting.
    fn send_term(&self) {
        let status = Command::new("kill")
            .arg("-TERM")
            .arg(self.child.id().to_string())
            .status()
            .expect("run kill");
        assert!(status.success(), "kill -TERM failed");
    }

    /// Sends SIGTERM and waits for the exit status.
    fn terminate(&mut self) -> ExitStatus {
        self.send_term();
        self.wait_exit()
    }

    /// Waits (at most 20 s) for the process to exit.
    fn wait_exit(&mut self) -> ExitStatus {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(status) = self.child.try_wait().expect("try_wait") {
                return status;
            }
            assert!(Instant::now() < deadline, "anvilid did not stop on SIGTERM");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn stderr(&mut self) -> String {
        let mut err = String::new();
        if let Some(mut stderr) = self.child.stderr.take() {
            let _ = stderr.read_to_string(&mut err);
        }
        err
    }
}

/// `anvilid serve` on `port` with a loopback public URL, the data dir `data_dir`, an optional
/// database URL and extra arguments. Only PATH is inherited from the environment.
fn spawn(data_dir: &Path, database_url: Option<&str>, port: u16, extra: &[&str]) -> Child {
    let mut cmd = Command::new(BIN);
    cmd.arg("serve")
        .arg("--listen")
        .arg(format!("127.0.0.1:{port}"))
        .arg("--public-url")
        .arg(format!("http://127.0.0.1:{port}"))
        .arg("--data-dir")
        .arg(data_dir)
        .arg("--breach-check")
        .arg("off")
        .args(extra)
        .current_dir(data_dir)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    if let Some(path) = std::env::var_os("PATH") {
        cmd.env("PATH", path);
    }
    if let Some(url) = database_url {
        cmd.arg("--database-url").arg(url);
    }
    cmd.spawn().expect("spawn anvilid")
}

/// Minimal HTTP/1.1 GET returning (status line, body).
fn http_get(port: u16, path: &str) -> std::io::Result<(String, String)> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    )?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw)?;
    let status = raw.lines().next().unwrap_or_default().to_owned();
    let body = raw
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_owned())
        .unwrap_or_default();
    Ok((status, body))
}

/// Waits until `ready` returns true; panics (with stderr) if the server exits first.
fn wait_ready(server: &mut Server, mut ready: impl FnMut(u16) -> bool) {
    let deadline = Instant::now() + STARTUP_TIMEOUT;
    loop {
        if let Some(status) = server.child.try_wait().expect("try_wait") {
            let err = server.stderr();
            panic!("anvilid exited early with {status}: {err}");
        }
        if ready(server.port) {
            return;
        }
        assert!(Instant::now() < deadline, "anvilid did not become ready");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn healthy(port: u16) -> bool {
    http_get(port, "/healthz").is_ok_and(|(status, _)| status.contains(" 200 "))
}

/// Starts the server and waits until /healthz answers 200.
fn start(data_dir: &Path, database_url: Option<&str>) -> Server {
    let port = free_port();
    let mut server = Server {
        child: spawn(data_dir, database_url, port, &[]),
        port,
    };
    wait_ready(&mut server, healthy);
    server
}

fn assert_discovery(port: u16) {
    let (status, body) = http_get(port, "/.well-known/openid-configuration").expect("discovery");
    assert!(status.contains(" 200 "), "discovery status: {status}");
    let doc: serde_json::Value = serde_json::from_str(&body).expect("discovery JSON");
    assert_eq!(doc["issuer"], format!("http://127.0.0.1:{port}"), "{body}");
    assert_eq!(
        doc["id_token_signing_alg_values_supported"],
        serde_json::json!(["RS256"]),
        "{body}"
    );
    assert_eq!(
        doc["userinfo_endpoint"],
        format!("http://127.0.0.1:{port}/userinfo"),
        "{body}"
    );
    let (status, body) = http_get(port, "/jwks").expect("jwks");
    assert!(status.contains(" 200 "), "jwks status: {status}");
    let jwks: serde_json::Value = serde_json::from_str(&body).expect("jwks JSON");
    assert!(
        jwks["keys"].as_array().is_some_and(|k| !k.is_empty()),
        "{body}"
    );
}

fn file_len(path: &Path) -> u64 {
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

#[test]
fn defaults_to_data_dir_sqlite() {
    let dir = tempfile::tempdir().expect("tempdir");
    let server = start(dir.path(), None);
    assert_discovery(server.port);
    let db = dir.path().join("anvilid.db");
    assert!(db.exists(), "default database file was not created");
    assert!(dir.path().join("kek").exists(), "KEK file was not created");
}

#[test]
fn sqlite_file_is_created_migrated_and_restart_is_clean() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("anvil.db");
    let url = format!("sqlite://{}?mode=rwc", db.display());

    let first = start(dir.path(), Some(&url));
    assert_discovery(first.port);
    assert!(db.exists(), "database file was not created");
    assert!(file_len(&db) > 0, "database file is empty (no migrations?)");
    drop(first);

    // Same file again: migrations already applied must not break startup.
    let second = start(dir.path(), Some(&url));
    assert_discovery(second.port);
}

#[test]
fn sqlite_memory_serves_discovery() {
    let dir = tempfile::tempdir().expect("tempdir");
    let server = start(dir.path(), Some("sqlite::memory:"));
    assert_discovery(server.port);
}

#[test]
fn rejects_unsupported_scheme() {
    let dir = tempfile::tempdir().expect("tempdir");
    let out = Command::new(BIN)
        .args([
            "serve",
            "--database-url",
            "mysql://user:pw-secret@localhost/anvil",
        ])
        .current_dir(dir.path())
        .env_clear()
        .output()
        .expect("run anvilid");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unsupported database URL scheme"),
        "stderr: {stderr}"
    );
    assert!(!stderr.contains("pw-secret"), "stderr: {stderr}");
}

#[test]
fn sigterm_shuts_down_gracefully_with_exit_code_zero() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut server = start(dir.path(), None);
    let status = server.terminate();
    let stderr = server.stderr();
    assert!(status.success(), "exit status {status}: {stderr}");
    assert!(stderr.contains("shut down cleanly"), "{stderr}");
}

#[test]
fn sigterm_turns_readiness_503_serves_during_the_drain_then_exits_zero() {
    const DRAIN: Duration = Duration::from_secs(2);
    let dir = tempfile::tempdir().expect("tempdir");
    let port = free_port();
    let mut server = Server {
        child: spawn(dir.path(), None, port, &["--shutdown-drain", "2s"]),
        port,
    };
    wait_ready(&mut server, healthy);
    for path in ["/readyz", "/health/ready"] {
        let (status, _) = http_get(port, path).expect("ready");
        assert!(status.contains(" 200 "), "{path}: {status}");
    }

    let signalled = Instant::now();
    server.send_term();
    // Readiness flips at once (well within the drain delay).
    loop {
        let (status, body) = http_get(port, "/readyz").expect("readyz during drain");
        if status.contains(" 503 ") {
            assert_eq!(body, "draining");
            break;
        }
        assert!(
            signalled.elapsed() < DRAIN / 2,
            "readiness did not turn 503 promptly: {status}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let (status, _) = http_get(port, "/health/ready").expect("health/ready during drain");
    assert!(status.contains(" 503 "), "{status}");
    // New connections are still served while draining: liveness and real endpoints.
    let (status, _) = http_get(port, "/healthz").expect("healthz during drain");
    assert!(status.contains(" 200 "), "{status}");
    assert_discovery(port);
    assert!(
        signalled.elapsed() < DRAIN,
        "the checks above ran past the drain"
    );

    let status = server.wait_exit();
    let elapsed = signalled.elapsed();
    let stderr = server.stderr();
    assert!(status.success(), "exit status {status}: {stderr}");
    assert!(
        elapsed >= DRAIN,
        "exited after {elapsed:?}, before the drain"
    );
    assert!(stderr.contains("draining before shutdown"), "{stderr}");
    assert!(stderr.contains("shut down cleanly"), "{stderr}");
}

#[test]
fn metrics_listen_serves_only_metrics_and_the_main_port_has_none() {
    let dir = tempfile::tempdir().expect("tempdir");
    let port = free_port();
    let metrics_port = free_port();
    let mut server = Server {
        child: spawn(
            dir.path(),
            None,
            port,
            &["--metrics-listen", &format!("127.0.0.1:{metrics_port}")],
        ),
        port,
    };
    wait_ready(&mut server, healthy);
    assert_discovery(port);
    let (status, body) = http_get(metrics_port, "/metrics").expect("metrics");
    assert!(status.contains(" 200 "), "{status}");
    assert!(
        body.contains("anvil_http_requests_total{route_class=\"default\",status_class=\"2xx\"}"),
        "{body}"
    );
    assert!(
        body.contains("anvil_http_request_duration_seconds_bucket{route_class="),
        "{body}"
    );
    assert!(
        !body.contains("127.0.0.1"),
        "an address leaked into metrics: {body}"
    );
    let (status, _) = http_get(metrics_port, "/healthz").expect("metrics listener");
    assert!(status.contains(" 404 "), "only /metrics there: {status}");
    let (status, _) = http_get(port, "/metrics").expect("main listener");
    assert!(
        status.contains(" 404 "),
        "no /metrics on the main port: {status}"
    );
}

#[test]
fn metrics_on_main_port_serves_metrics_there() {
    let dir = tempfile::tempdir().expect("tempdir");
    let port = free_port();
    let mut server = Server {
        child: spawn(dir.path(), None, port, &["--metrics-on-main-port"]),
        port,
    };
    wait_ready(&mut server, healthy);
    let (status, body) = http_get(port, "/metrics").expect("metrics");
    assert!(status.contains(" 200 "), "{status}");
    assert!(
        body.contains("anvil_http_requests_total{route_class=\"health\",status_class=\"2xx\"}"),
        "{body}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn otel_endpoint_receives_protobuf_spans_flushed_on_shutdown() {
    let collector = collector().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let port = free_port();
    let endpoint = collector.uri();
    let mut server = Server {
        child: spawn(
            dir.path(),
            None,
            port,
            &[
                "--otel-endpoint",
                &endpoint,
                "--otel-service-name",
                "anvilid-serve-test",
            ],
        ),
        port,
    };
    wait_ready(&mut server, healthy);
    let (status, _) =
        http_get(port, "/authorize?login_hint=otel-probe%40example.com").expect("authorize");
    assert!(!status.is_empty());
    // Metrics are collected for the OTLP push, but /metrics exists only when configured.
    let (status, _) = http_get(port, "/metrics").expect("metrics");
    assert!(status.contains(" 404 "), "{status}");
    // The batch exporters would wait up to 5 s (60 s for metrics); shutdown must flush them.
    let status = server.terminate();
    let stderr = server.stderr();
    assert!(status.success(), "exit status {status}: {stderr}");

    let requests = collector.received_requests().await.expect("recording on");
    let traces: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path() == "/v1/traces")
        .collect();
    assert!(!traces.is_empty(), "no OTLP export received: {stderr}");
    let body: Vec<u8> = traces.iter().flat_map(|r| r.body.clone()).collect();
    assert!(
        traces.iter().all(|r| r
            .headers
            .get("content-type")
            .is_some_and(|v| v.to_str().is_ok_and(|v| v == "application/x-protobuf"))),
        "OTLP/HTTP protobuf expected"
    );
    let contains = |needle: &str| body.windows(needle.len()).any(|w| w == needle.as_bytes());
    assert!(contains("service.name"), "resource attribute missing");
    assert!(contains("anvilid-serve-test"), "service name missing");
    assert!(contains("http.request"), "request span missing");
    assert!(contains("/authorize"), "route template missing");
    for leaked in ["otel-probe", "login_hint", "127.0.0.1"] {
        assert!(!contains(leaked), "{leaked} exported in a span");
    }

    // Logs and metrics flow too, to their own paths, as protobuf.
    for signal in ["/v1/logs", "/v1/metrics"] {
        let bodies = signal_bodies(&requests, signal);
        assert!(!bodies.is_empty(), "no {signal} export: {stderr}");
        let body: Vec<u8> = bodies.concat();
        let contains = |needle: &str| body.windows(needle.len()).any(|w| w == needle.as_bytes());
        assert!(
            contains("anvilid-serve-test"),
            "{signal}: service name missing"
        );
        // Not the loopback address: the startup log names the listen address and public URL.
        // Client IPs are covered by telemetry_redaction.rs (a non-loopback forwarded IP).
        for leaked in ["otel-probe", "login_hint"] {
            assert!(!contains(leaked), "{leaked} exported in {signal}");
        }
    }
    let logs = signal_bodies(&requests, "/v1/logs").concat();
    let has = |needle: &str| logs.windows(needle.len()).any(|w| w == needle.as_bytes());
    assert!(has("anvil_web::access"), "access log not exported");
    let metrics = signal_bodies(&requests, "/v1/metrics").concat();
    let has = |needle: &str| {
        metrics
            .windows(needle.len())
            .any(|w| w == needle.as_bytes())
    };
    assert!(
        has("anvil_http_requests_total"),
        "request counter not pushed"
    );
}

/// A local OTLP/HTTP collector accepting every signal.
async fn collector() -> wiremock::MockServer {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let collector = MockServer::start().await;
    for signal in ["/v1/traces", "/v1/logs", "/v1/metrics"] {
        Mock::given(method("POST"))
            .and(path(signal))
            .respond_with(ResponseTemplate::new(200))
            .mount(&collector)
            .await;
    }
    collector
}

/// The protobuf bodies received on `signal`.
fn signal_bodies(requests: &[wiremock::Request], signal: &str) -> Vec<Vec<u8>> {
    requests
        .iter()
        .filter(|r| r.url.path() == signal)
        .map(|r| r.body.clone())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn otel_logs_and_metrics_switches_keep_only_traces() {
    let collector = collector().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let port = free_port();
    let endpoint = collector.uri();
    let mut server = Server {
        child: spawn(
            dir.path(),
            None,
            port,
            &[
                "--otel-endpoint",
                &endpoint,
                "--otel-logs",
                "false",
                "--otel-metrics",
                "false",
                "--otel-metrics-interval",
                "1",
            ],
        ),
        port,
    };
    wait_ready(&mut server, healthy);
    http_get(port, "/.well-known/openid-configuration").expect("discovery");
    // Longer than the push interval: a metrics reader, had one been installed, would have pushed.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let status = server.terminate();
    let stderr = server.stderr();
    assert!(status.success(), "exit status {status}: {stderr}");
    let requests = collector.received_requests().await.expect("recording on");
    assert!(
        !signal_bodies(&requests, "/v1/traces").is_empty(),
        "traces stay on: {stderr}"
    );
    let paths: Vec<&str> = requests.iter().map(|r| r.url.path()).collect();
    assert!(
        paths.iter().all(|p| *p == "/v1/traces"),
        "only traces expected: {paths:?}"
    );
}

#[test]
fn json_log_lines_carry_trace_ids_without_an_otel_endpoint() {
    let dir = tempfile::tempdir().expect("tempdir");
    let port = free_port();
    let mut server = Server {
        child: spawn(dir.path(), None, port, &["--log-format", "json"]),
        port,
    };
    wait_ready(&mut server, healthy);
    http_get(port, "/.well-known/openid-configuration").expect("discovery");
    let status = server.terminate();
    let stderr = server.stderr();
    assert!(status.success(), "exit status {status}: {stderr}");
    let access: Vec<serde_json::Value> = stderr
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v["target"] == "anvil_web::access")
        .collect();
    assert!(!access.is_empty(), "no access log line: {stderr}");
    for line in &access {
        let trace = line["trace_id"].as_str().unwrap_or_default();
        let span = line["span_id"].as_str().unwrap_or_default();
        assert!(
            trace.len() == 32 && trace.bytes().all(|b| b.is_ascii_hexdigit()),
            "{line}"
        );
        assert!(
            span.len() == 16 && span.bytes().all(|b| b.is_ascii_hexdigit()),
            "{line}"
        );
    }
    // Every request is its own trace.
    let mut traces: Vec<&str> = access
        .iter()
        .filter_map(|l| l["trace_id"].as_str())
        .collect();
    let total = traces.len();
    traces.sort_unstable();
    traces.dedup();
    assert_eq!(traces.len(), total, "{access:?}");
    // Lines outside a request span carry no ids.
    assert!(
        stderr
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .any(|v| v.get("trace_id").is_none()),
        "{stderr}"
    );
}

/// Generates a self-signed P-256 certificate for localhost with openssl, or returns `None` (and
/// says why) when openssl is not available.
fn self_signed_cert(dir: &Path) -> Option<(std::path::PathBuf, std::path::PathBuf)> {
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    let status = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
        ])
        .args(["-nodes", "-days", "1", "-subj", "/CN=localhost"])
        .arg("-keyout")
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    match status {
        Ok(s) if s.success() => Some((cert, key)),
        Ok(s) => panic!("openssl failed to create a test certificate: {s}"),
        Err(e) => {
            eprintln!("SKIPPED: openssl is not on PATH ({e}); TLS listener test not run");
            None
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn tls_listener_serves_discovery_over_https() {
    let dir = tempfile::tempdir().expect("tempdir");
    let Some((cert, key)) = self_signed_cert(dir.path()) else {
        return;
    };
    let port = free_port();
    let child = spawn(
        dir.path(),
        None,
        port,
        &[
            "--tls-cert",
            cert.to_str().expect("utf-8 path"),
            "--tls-key",
            key.to_str().expect("utf-8 path"),
        ],
    );
    let mut server = Server { child, port };
    let client = reqwest::Client::builder()
        // The certificate is self-signed: this test proves the listener speaks TLS, not PKI.
        .tls_danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(5))
        .build()
        .expect("client");
    let url = format!("https://127.0.0.1:{port}/.well-known/openid-configuration");
    let deadline = Instant::now() + STARTUP_TIMEOUT;
    let body = loop {
        if let Some(status) = server.child.try_wait().expect("try_wait") {
            let err = server.stderr();
            panic!("anvilid exited early with {status}: {err}");
        }
        if let Ok(resp) = client.get(&url).send().await
            && resp.status().is_success()
        {
            break resp.text().await.expect("body");
        }
        assert!(Instant::now() < deadline, "TLS listener did not answer");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let doc: serde_json::Value = serde_json::from_str(&body).expect("discovery JSON");
    assert_eq!(doc["issuer"], format!("http://127.0.0.1:{port}"));

    // Plain http on the TLS port must not be served.
    assert!(
        http_get(port, "/healthz").map_or(true, |(status, _)| !status.contains(" 200 ")),
        "plain http answered on the TLS listener"
    );
    let status = server.terminate();
    assert!(status.success(), "exit status {status}");
}
