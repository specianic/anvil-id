//! The one Phase 9 (developer experience) integration binary: seed, admin client, dev mailbox,
//! `anvilid dev`. Every test spawns the real `anvilid` binary in a temporary directory.
//!
//! Helper API (shared by later Phase 9 tests in this file):
//! - [`Launch`]: builder for one `anvilid` process (`Launch::serve(dir)` adds `serve` plus
//!   listen/public-url/data-dir flags on a free port; `.env(k, v)`, `.arg(a)`).
//! - [`Launch::start`] waits for `/health/ready` and returns a [`Server`] (killed on drop);
//!   [`Launch::start_expect_failure`] waits for the process to exit and returns [`Failed`].
//! - [`Server::output`] is stdout+stderr collected so far; [`Server::base`] the base URL;
//!   [`Server::stop`] kills and waits.
//! - [`run_cli`] runs a one-shot command (e.g. `config show`) with the same env and returns
//!   (success, stdout+stderr).
//! - [`secret`] returns a fresh random-looking 64-character test secret.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use reqwest::blocking::Client;

const BIN: &str = env!("CARGO_BIN_EXE_anvilid");
const STARTUP_TIMEOUT: Duration = Duration::from_secs(60);
const ADMIN_SCOPE: &str = "admin:read admin:write";

// ---------------------------------------------------------------------------------------------
// Process helpers
// ---------------------------------------------------------------------------------------------

/// A free TCP port on 127.0.0.1.
fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

/// A fresh 64-character test secret (hex of time, process id and a counter): unique per call,
/// never a real credential.
fn secret() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mixed = u128::from(std::process::id()) << 64 | u128::from(n);
    format!(
        "{nanos:032x}{:032x}",
        mixed ^ 0x5a5a_5a5a_5a5a_5a5a_5a5a_5a5a_5a5a_5a5a
    )
}

/// One `anvilid` invocation: arguments plus a cleared environment (only PATH and what the test
/// sets are passed).
struct Launch {
    cwd: PathBuf,
    port: u16,
    args: Vec<String>,
    env: BTreeMap<String, String>,
}

impl Launch {
    /// `anvilid serve` on a free port with an explicit dev public URL and data directory in `dir`.
    fn serve(dir: &Path) -> Self {
        let port = free_port();
        let mut launch = Self {
            cwd: dir.to_owned(),
            port,
            args: vec!["serve".into()],
            env: BTreeMap::new(),
        };
        launch
            .env_mut("ANVILID_LISTEN", &format!("127.0.0.1:{port}"))
            .env_mut("ANVILID_PUBLIC_URL", &format!("http://127.0.0.1:{port}"))
            .env_mut("ANVILID_DATA_DIR", &dir.join("data").display().to_string())
            .env_mut("ANVILID_BREACH_CHECK", "off");
        launch
    }

    fn env_mut(&mut self, key: &str, value: &str) -> &mut Self {
        self.env.insert(key.to_owned(), value.to_owned());
        self
    }

    fn env(mut self, key: &str, value: &str) -> Self {
        self.env_mut(key, value);
        self
    }

    #[allow(dead_code, reason = "used by later Phase 9 tests in this binary")]
    fn arg(mut self, arg: &str) -> Self {
        self.args.push(arg.to_owned());
        self
    }

    fn command(&self, args: &[String]) -> Command {
        let mut cmd = Command::new(BIN);
        cmd.args(args)
            .current_dir(&self.cwd)
            .env_clear()
            .envs(&self.env)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(path) = std::env::var_os("PATH") {
            cmd.env("PATH", path);
        }
        cmd
    }

    fn spawn(&self) -> Server {
        let mut child = self.command(&self.args).spawn().expect("spawn anvilid");
        let output = Arc::new(Mutex::new(String::new()));
        collect(child.stdout.take().expect("stdout"), Arc::clone(&output));
        collect(child.stderr.take().expect("stderr"), Arc::clone(&output));
        Server {
            child,
            port: self.port,
            output,
        }
    }

    /// Spawns and waits until `/health/ready` answers 200; panics if the process exits first.
    fn start(&self) -> Server {
        let mut server = self.spawn();
        let deadline = Instant::now() + STARTUP_TIMEOUT;
        loop {
            if let Some(status) = server.child.try_wait().expect("try_wait") {
                std::thread::sleep(Duration::from_millis(200));
                panic!("anvilid exited early with {status}: {}", server.output());
            }
            if http_status(server.port, "/health/ready").is_some_and(|s| s.contains(" 200 ")) {
                // Let the collector threads drain the startup lines.
                std::thread::sleep(Duration::from_millis(200));
                return server;
            }
            assert!(
                Instant::now() < deadline,
                "anvilid did not become ready: {}",
                server.output()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Spawns and waits for the process to exit (startup refusal). Panics if it becomes ready.
    fn start_expect_failure(&self) -> Failed {
        let mut server = self.spawn();
        let deadline = Instant::now() + STARTUP_TIMEOUT;
        let mut port_opened = false;
        let status = loop {
            if let Some(status) = server.child.try_wait().expect("try_wait") {
                break status;
            }
            if http_status(server.port, "/health/ready").is_some() {
                port_opened = true;
            }
            assert!(Instant::now() < deadline, "anvilid did not exit");
            std::thread::sleep(Duration::from_millis(20));
        };
        std::thread::sleep(Duration::from_millis(200));
        Failed {
            status,
            port_opened,
            output: server.output(),
        }
    }
}

/// Runs a one-shot command (`config show`, ...) with `launch`'s environment.
fn run_cli(launch: &Launch, args: &[&str]) -> (bool, String) {
    let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
    let out = launch.command(&args).output().expect("run anvilid");
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success(), text)
}

/// A startup that ended before becoming ready.
struct Failed {
    status: ExitStatus,
    port_opened: bool,
    output: String,
}

/// A running server; killed on drop. stdout and stderr are collected in the background.
struct Server {
    child: Child,
    port: u16,
    output: Arc<Mutex<String>>,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Server {
    fn output(&self) -> String {
        self.output.lock().expect("output lock").clone()
    }

    fn base(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn stop(mut self) -> String {
        let _ = self.child.kill();
        let _ = self.child.wait();
        std::thread::sleep(Duration::from_millis(100));
        self.output()
    }
}

fn collect(stream: impl Read + Send + 'static, sink: Arc<Mutex<String>>) {
    std::thread::spawn(move || {
        for line in BufReader::new(stream).lines() {
            let Ok(line) = line else { break };
            let mut out = sink.lock().expect("output lock");
            out.push_str(&line);
            out.push('\n');
        }
    });
}

/// The status line of a plain GET, or `None` when nothing listens.
fn http_status(port: u16, path: &str) -> Option<String> {
    use std::io::Write as _;
    let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw).ok()?;
    Some(raw.lines().next().unwrap_or_default().to_owned())
}

/// `application/x-www-form-urlencoded` (also valid as a query string).
fn encode_pairs(pairs: &[(&str, &str)]) -> String {
    fn enc(s: &str) -> String {
        s.bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                    char::from(b).to_string()
                }
                _ => format!("%{b:02X}"),
            })
            .collect()
    }
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", enc(k), enc(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn http() -> Client {
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .expect("http client")
}

// ---------------------------------------------------------------------------------------------
// Admin client (DX-02)
// ---------------------------------------------------------------------------------------------

/// `serve` with the admin client configured inline through the environment.
fn with_admin(dir: &Path, id: &str, secret: &str) -> Launch {
    Launch::serve(dir)
        .env("ANVILID_ADMIN_CLIENT_ID", id)
        .env("ANVILID_ADMIN_CLIENT_SECRET", secret)
}

/// `POST /t/system/token` with client_credentials: (status, JSON body).
fn token(server: &Server, id: &str, secret: &str) -> (u16, serde_json::Value) {
    token_form(
        server,
        id,
        secret,
        &[("grant_type", "client_credentials"), ("scope", ADMIN_SCOPE)],
    )
}

fn token_form(
    server: &Server,
    id: &str,
    secret: &str,
    form: &[(&str, &str)],
) -> (u16, serde_json::Value) {
    let resp = http()
        .post(format!("{}/t/system/token", server.base()))
        .basic_auth(id, Some(secret))
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(encode_pairs(form))
        .send()
        .expect("token request");
    let status = resp.status().as_u16();
    let body = resp.json().unwrap_or(serde_json::Value::Null);
    (status, body)
}

fn access_token(server: &Server, id: &str, secret: &str) -> String {
    let (status, body) = token(server, id, secret);
    assert_eq!(status, 200, "token: {body}");
    body["access_token"]
        .as_str()
        .expect("access_token")
        .to_owned()
}

fn admin_get(server: &Server, at: &str, path: &str) -> (u16, String) {
    let resp = http()
        .get(format!("{}/api/admin/v1{path}", server.base()))
        .bearer_auth(at)
        .send()
        .expect("admin request");
    let status = resp.status().as_u16();
    (status, resp.text().unwrap_or_default())
}

#[test]
fn admin_client_from_env_reaches_admin_api() {
    let dir = tempfile::tempdir().expect("tempdir");
    let secret = secret();
    let server = with_admin(dir.path(), "ci-admin", &secret).start();
    // No setup step was taken: the env client alone reaches the admin API.
    let at = access_token(&server, "ci-admin", &secret);
    let (status, body) = admin_get(&server, &at, "/tenants");
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("system"), "{body}");
    assert!(
        server.output().contains("admin client ci-admin: created"),
        "{}",
        server.output()
    );
}

#[test]
fn admin_client_secret_file_works() {
    let dir = tempfile::tempdir().expect("tempdir");
    let secret = secret();
    let file = dir.path().join("admin-secret");
    std::fs::write(&file, format!("{secret}\n")).expect("write secret file");
    let server = Launch::serve(dir.path())
        .env("ANVILID_ADMIN_CLIENT_ID", "ci-file")
        .env(
            "ANVILID_ADMIN_CLIENT_SECRET_FILE",
            &file.display().to_string(),
        )
        .start();
    let at = access_token(&server, "ci-file", &secret);
    assert_eq!(admin_get(&server, &at, "/tenants").0, 200);
}

#[test]
fn admin_client_rotation_on_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let old = secret();
    let new = secret();
    let first = with_admin(dir.path(), "ci-rotate", &old).start();
    access_token(&first, "ci-rotate", &old);
    first.stop();

    let second = with_admin(dir.path(), "ci-rotate", &new).start();
    assert!(
        second
            .output()
            .contains("admin client ci-rotate: secret rotated"),
        "{}",
        second.output()
    );
    let (status, body) = token(&second, "ci-rotate", &old);
    assert_eq!(status, 401, "old secret must be rejected: {body}");
    assert_eq!(body["error"], "invalid_client");
    let at = access_token(&second, "ci-rotate", &new);
    let (status, audit) = admin_get(&second, &at, "/tenants/system/audit-events");
    assert_eq!(status, 200, "{audit}");
    assert!(audit.contains("client_secret_rotated"), "{audit}");
}

#[test]
fn admin_client_rejects_short_secret() {
    let dir = tempfile::tempdir().expect("tempdir");
    let short: String = secret().chars().take(31).collect();
    let failed = with_admin(dir.path(), "ci-short", &short).start_expect_failure();
    assert!(!failed.status.success(), "{}", failed.output);
    assert!(!failed.port_opened, "the listener must never bind");
    assert!(
        failed.output.contains("admin_client_secret"),
        "{}",
        failed.output
    );
    assert!(
        !failed.output.contains(&short),
        "secret leaked: {}",
        failed.output
    );
}

#[test]
fn admin_client_rejects_console_id() {
    let dir = tempfile::tempdir().expect("tempdir");
    let secret = secret();
    let failed = with_admin(dir.path(), "anvil-console", &secret).start_expect_failure();
    assert!(!failed.status.success(), "{}", failed.output);
    assert!(!failed.port_opened, "the listener must never bind");
    assert!(
        failed.output.contains("admin_client_id"),
        "{}",
        failed.output
    );
    assert!(!failed.output.contains(&secret), "secret leaked");
}

#[test]
fn admin_client_rejects_wrong_secret() {
    let dir = tempfile::tempdir().expect("tempdir");
    let secret = secret();
    let server = with_admin(dir.path(), "ci-wrong", &secret).start();
    let (status, body) = token(&server, "ci-wrong", &self::secret());
    assert_eq!(status, 401, "{body}");
    assert_eq!(body["error"], "invalid_client", "{body}");
}

#[test]
fn admin_client_rejects_other_grants() {
    let dir = tempfile::tempdir().expect("tempdir");
    let secret = secret();
    let server = with_admin(dir.path(), "ci-grants", &secret).start();
    let refused = ["unauthorized_client", "unsupported_grant_type"];
    for form in [
        vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", "not-a-real-refresh-token"),
        ],
        vec![
            ("grant_type", "password"),
            ("username", "someone@example.com"),
            ("password", "not-a-real-password"),
        ],
        vec![
            ("grant_type", "authorization_code"),
            ("code", "not-a-real-code"),
            ("redirect_uri", "https://rp.example.com/cb"),
        ],
    ] {
        let (status, body) = token_form(&server, "ci-grants", &secret, &form);
        assert!(status >= 400, "{form:?}: {status} {body}");
        let error = body["error"].as_str().unwrap_or_default();
        assert!(refused.contains(&error), "{form:?}: {body}");
    }

    // /authorize never redirects to a URI for this client (it has none registered).
    let resp = http()
        .get(format!(
            "{}/t/system/authorize?{}",
            server.base(),
            encode_pairs(&[
                ("client_id", "ci-grants"),
                ("response_type", "code"),
                ("scope", "openid"),
                ("redirect_uri", "https://rp.example.com/cb"),
                ("state", "s"),
                (
                    "code_challenge",
                    "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                ),
                ("code_challenge_method", "S256"),
            ])
        ))
        .send()
        .expect("authorize request");
    let location = resp
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    assert!(
        !location.contains("rp.example.com"),
        "redirected to an unregistered URI: {location}"
    );
    assert!(
        resp.status().is_client_error(),
        "expected an error page, got {} {location}",
        resp.status()
    );
}

#[test]
fn admin_client_secret_never_logged() {
    let dir = tempfile::tempdir().expect("tempdir");
    let secret = secret();
    let launch = with_admin(dir.path(), "ci-quiet", &secret);
    let server = launch.start();
    access_token(&server, "ci-quiet", &secret);
    let output = server.stop();
    assert!(output.contains("ci-quiet"), "{output}");
    assert!(
        !output.contains(&secret),
        "secret in server output: {output}"
    );

    let (ok, shown) = run_cli(&launch, &["config", "show"]);
    assert!(ok, "{shown}");
    assert!(shown.contains("admin_client_secret"), "{shown}");
    assert!(!shown.contains(&secret), "secret in config show: {shown}");
}
