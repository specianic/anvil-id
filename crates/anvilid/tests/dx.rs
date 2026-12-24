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

use std::collections::{BTreeMap, BTreeSet};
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
/// A free port that no other test in this binary was given. The tests run in parallel and the
/// listener is dropped before `anvilid` binds the port, so the OS can hand the same port to a
/// second test in between; that test's server then fails to bind while its readiness probe
/// reaches the first test's server (a `404` for a tenant only the other server has).
fn free_port() -> u16 {
    static GIVEN: Mutex<BTreeSet<u16>> = Mutex::new(BTreeSet::new());
    let mut given = GIVEN.lock().expect("port registry");
    loop {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let port = listener.local_addr().expect("local addr").port();
        if given.insert(port) {
            return port;
        }
    }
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
    // The environment owns this client: the admin API refuses to delete it (ADM-13), even
    // with its own admin:write token, and the client keeps working.
    let resp = http()
        .delete(format!(
            "{}/api/admin/v1/tenants/system/clients/ci-admin",
            server.base()
        ))
        .bearer_auth(&at)
        .send()
        .expect("admin request");
    let status = resp.status().as_u16();
    let body = resp.text().unwrap_or_default();
    assert_eq!(status, 409, "{body}");
    assert!(body.contains("ANVILID_ADMIN_CLIENT_ID"), "{body}");
    // The client view marks it as managed by the environment.
    let (status, body) = admin_get(&server, &at, "/tenants/system/clients/ci-admin");
    assert_eq!(status, 200, "{body}");
    let view: serde_json::Value = serde_json::from_str(&body).expect("client view");
    assert_eq!(view["managed_by"], "environment", "{body}");
    access_token(&server, "ci-admin", &secret);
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

// ---------------------------------------------------------------------------------------------
// Seed on start (DX-01) and the development mailbox (DX-04)
// ---------------------------------------------------------------------------------------------

/// The repository's shared example seed (examples/seed).
fn examples_seed() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/seed")
}

/// Writes a seed directory `<dir>/seed` with the given files; returns its path.
fn write_seed(dir: &Path, files: &[(&str, &str)]) -> PathBuf {
    let seed = dir.join("seed");
    std::fs::create_dir_all(&seed).expect("seed dir");
    for (name, text) in files {
        std::fs::write(seed.join(name), text).expect("write seed file");
    }
    seed
}

fn seeded(dir: &Path, seed: &Path) -> Launch {
    Launch::serve(dir).env("ANVILID_SEED", &seed.display().to_string())
}

/// `serve` with the example seed, its client secret and an admin client.
fn with_examples(dir: &Path, admin_secret: &str) -> Launch {
    with_admin(dir, "ci-admin", admin_secret)
        .env("ANVILID_SEED", &examples_seed().display().to_string())
        .env("EXAMPLE_CLIENT_SECRET", &secret())
}

/// The `items` of an admin list endpoint.
fn admin_items(server: &Server, at: &str, path: &str) -> Vec<serde_json::Value> {
    let (status, body) = admin_get(server, at, path);
    assert_eq!(status, 200, "{path}: {body}");
    let v: serde_json::Value = serde_json::from_str(&body).expect("JSON list");
    v["items"].as_array().cloned().unwrap_or_default()
}

fn example_client_ids(server: &Server, at: &str) -> Vec<String> {
    let mut ids: Vec<String> = admin_items(server, at, "/tenants/default/clients")
        .iter()
        .filter_map(|c| c["client_id"].as_str())
        .filter(|id| id.starts_with("example-"))
        .map(str::to_owned)
        .collect();
    ids.sort();
    ids
}

fn user_emails(server: &Server, at: &str) -> Vec<String> {
    admin_items(server, at, "/tenants/default/users")
        .iter()
        .filter_map(|u| u["email"].as_str().map(str::to_owned))
        .collect()
}

/// Asserts a startup refusal: non-zero exit, the port never opened.
fn assert_refused(failed: &Failed) {
    assert!(!failed.status.success(), "{}", failed.output);
    assert!(!failed.port_opened, "the listener must never bind");
}

const DEFAULT_DOC: &str = "version: 1\nkind: TenantConfig\ntenant:\n  slug: default\n  \
                           display_name: Default\n";

#[test]
fn seed_examples_dir_applies() {
    let dir = tempfile::tempdir().expect("tempdir");
    let admin = secret();
    let server = with_examples(dir.path(), &admin).start();
    let at = access_token(&server, "ci-admin", &admin);
    assert_eq!(
        example_client_ids(&server, &at),
        [
            "example-express",
            "example-fastapi",
            "example-go",
            "example-nextjs",
            "example-rust",
            "example-spring"
        ]
    );
    assert!(
        user_emails(&server, &at).contains(&"alice@example.com".to_owned()),
        "seeded user missing"
    );
    assert!(
        server.output().contains(
            "seed: 1 documents (6 changes), 1 users (1 created, 0 unchanged, 0 conflict)"
        ),
        "{}",
        server.output()
    );
}

#[test]
fn seed_is_idempotent() {
    let dir = tempfile::tempdir().expect("tempdir");
    let admin = secret();
    let launch = with_examples(dir.path(), &admin);
    let first = launch.start();
    let at = access_token(&first, "ci-admin", &admin);
    let clients = example_client_ids(&first, &at);
    let users = user_emails(&first, &at);
    first.stop();

    let second = launch.start();
    assert!(
        second.output().contains(
            "seed: 1 documents (0 changes), 1 users (0 created, 1 unchanged, 0 conflict)"
        ),
        "{}",
        second.output()
    );
    let at = access_token(&second, "ci-admin", &admin);
    assert_eq!(example_client_ids(&second, &at), clients);
    assert_eq!(user_emails(&second, &at), users);
}

#[test]
fn seed_failure_invalid_document() {
    let dir = tempfile::tempdir().expect("tempdir");
    let seed = write_seed(dir.path(), &[("broken.yaml", "version: [unclosed\n")]);
    let failed = seeded(dir.path(), &seed).start_expect_failure();
    assert_refused(&failed);
    assert!(failed.output.contains("seed failed"), "{}", failed.output);
    assert!(failed.output.contains("broken.yaml"), "{}", failed.output);
}

#[test]
fn seed_failure_rejected_user() {
    let dir = tempfile::tempdir().expect("tempdir");
    let marker = "zebra-record-contents";
    let users = format!(
        "{{\"email\": \"bob@example.com\", \"email_verified\": true}}\n\
         {{\"email\": \"{marker}\", \"email_verified\": true}}\n"
    );
    let seed = write_seed(dir.path(), &[("default.ndjson", &users)]);
    let failed = seeded(dir.path(), &seed).start_expect_failure();
    assert_refused(&failed);
    assert!(
        failed.output.contains("line 2: invalid_email"),
        "{}",
        failed.output
    );
    assert!(
        failed.output.contains("default.ndjson"),
        "{}",
        failed.output
    );
    assert!(
        !failed.output.contains(marker),
        "record contents in the output: {}",
        failed.output
    );
}

#[test]
fn seed_failure_unknown_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let seed = write_seed(
        dir.path(),
        &[("default.yaml", DEFAULT_DOC), ("notes.txt", "x")],
    );
    let failed = seeded(dir.path(), &seed).start_expect_failure();
    assert_refused(&failed);
    assert!(failed.output.contains("notes.txt"), "{}", failed.output);
}

#[test]
fn seed_rejects_confidential_client_without_secret() {
    let dir = tempfile::tempdir().expect("tempdir");
    let doc = format!(
        "{DEFAULT_DOC}clients:\n  - client_id: no-secret-app\n    name: App\n    client_type: \
         confidential\n    application_type: web\n    auth_method: client_secret_basic\n    \
         redirect_uris: [http://localhost:3000/callback]\n    grant_types: [authorization_code]\n    \
         scopes: [openid]\n"
    );
    let seed = write_seed(dir.path(), &[("default.yaml", &doc)]);
    let failed = seeded(dir.path(), &seed).start_expect_failure();
    assert_refused(&failed);
    assert!(
        failed
            .output
            .contains("seeded confidential clients need a secret")
            && failed.output.contains("no-secret-app"),
        "{}",
        failed.output
    );
    // Nothing was generated or printed in its place.
    assert!(!failed.output.contains("Generated"), "{}", failed.output);
}

#[test]
fn seed_plaintext_refused_outside_dev_url() {
    let dir = tempfile::tempdir().expect("tempdir");
    let seed = write_seed(
        dir.path(),
        &[(
            "default.ndjson",
            "{\"email\": \"alice@example.com\", \"email_verified\": true, \"password\": \
             {\"scheme\": \"plaintext\", \"password\": \"alice-example-password\"}}\n",
        )],
    );
    let failed = seeded(dir.path(), &seed)
        .env("ANVILID_PUBLIC_URL", "http://op.test")
        .env("ANVILID_INSECURE_HTTP", "true")
        .start_expect_failure();
    assert_refused(&failed);
    assert!(
        failed.output.contains("line 1: plaintext_not_allowed"),
        "{}",
        failed.output
    );
    assert!(
        !failed.output.contains("alice-example-password"),
        "{}",
        failed.output
    );
}

#[test]
fn seed_new_tenant_has_all_signing_keys() {
    let dir = tempfile::tempdir().expect("tempdir");
    let doc = "version: 1\nkind: TenantConfig\ntenant:\n  slug: acme\n  display_name: Acme\n  \
               settings:\n    signing_algs: [RS256, ES256, Ed25519]\n";
    let seed = write_seed(dir.path(), &[("acme.yaml", doc)]);
    let server = seeded(dir.path(), &seed).start();
    let resp = http()
        .get(format!("{}/t/acme/jwks", server.base()))
        .send()
        .expect("jwks");
    assert_eq!(resp.status().as_u16(), 200);
    let jwks: serde_json::Value = resp.json().expect("jwks JSON");
    let mut algs: Vec<String> = jwks["keys"]
        .as_array()
        .expect("keys")
        .iter()
        .filter_map(|k| k["alg"].as_str().map(str::to_owned))
        .collect();
    algs.sort();
    algs.dedup();
    assert_eq!(algs, ["ES256", "Ed25519", "RS256"], "{jwks}");
}

#[test]
fn dev_mailbox_refused_outside_dev_url() {
    let dir = tempfile::tempdir().expect("tempdir");
    let failed = Launch::serve(dir.path())
        .env("ANVILID_DEV_MAILBOX", "true")
        .env("ANVILID_PUBLIC_URL", "http://op.test")
        .env("ANVILID_INSECURE_HTTP", "true")
        .start_expect_failure();
    assert_refused(&failed);
    assert!(failed.output.contains("dev_mailbox"), "{}", failed.output);
}

/// The `name=value` pairs of every `Set-Cookie` header, as one `Cookie` header value.
fn cookies(resp: &reqwest::blocking::Response) -> String {
    resp.headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|v| v.split(';').next())
        .collect::<Vec<_>>()
        .join("; ")
}

#[test]
fn dev_mailbox_captures_mail_end_to_end() {
    let dir = tempfile::tempdir().expect("tempdir");
    let doc = format!("{DEFAULT_DOC}  settings:\n    email_otp: true\n");
    let seed = write_seed(
        dir.path(),
        &[
            ("default.yaml", &doc),
            (
                "default.ndjson",
                "{\"email\": \"alice@example.com\", \"email_verified\": true}\n",
            ),
        ],
    );
    // No SMTP anywhere: the mailbox is the installation mail that lets the seed enable codes.
    let server = seeded(dir.path(), &seed)
        .env("ANVILID_DEV_MAILBOX", "true")
        .start();
    assert!(
        server.output().contains("dev mailbox enabled at"),
        "{}",
        server.output()
    );

    // Headless flow API (no browser signal): start a login, request an email code.
    let api = format!("{}/api/flows/v1/login", server.base());
    let resp = http()
        .post(&api)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body("{}")
        .send()
        .expect("start login");
    assert_eq!(resp.status().as_u16(), 200);
    let cookie = cookies(&resp);
    let v: serde_json::Value = resp.json().expect("flow JSON");
    let flow = v["flow"]["id"].as_str().expect("flow id").to_owned();
    let csrf = v["csrf_token"].as_str().expect("csrf_token").to_owned();
    let resp = http()
        .post(format!("{api}/{flow}"))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::COOKIE, &cookie)
        .header("x-csrf-token", &csrf)
        .body(
            serde_json::json!({
                "method": "email_code_request",
                "values": {"email": "alice@example.com"}
            })
            .to_string(),
        )
        .send()
        .expect("request code");
    let status = resp.status().as_u16();
    let v: serde_json::Value = resp.json().unwrap_or(serde_json::Value::Null);
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["form"]["id"], "email-code", "{v}");

    let latest = format!(
        "{}/dev/mailbox/api/messages/latest?{}",
        server.base(),
        encode_pairs(&[("to", "alice@example.com")])
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    let mail = loop {
        let resp = http().get(&latest).send().expect("mailbox");
        if resp.status().as_u16() == 200 {
            let m: serde_json::Value = resp.json().expect("mail JSON");
            if m["template"] == "login_code" {
                break m;
            }
        }
        assert!(
            Instant::now() < deadline,
            "no login code captured: {}",
            server.output()
        );
        std::thread::sleep(Duration::from_millis(200));
    };
    let code = mail["codes"][0].as_str().unwrap_or_default();
    assert!(
        code.len() >= 6 && code.chars().all(|c| c.is_ascii_digit()),
        "{mail}"
    );
}

// ---------------------------------------------------------------------------------------------
// anvilid dev (DX-03)
// ---------------------------------------------------------------------------------------------

/// `anvilid dev --port <free>` with the breach check off (offline tests); temporary data lands
/// under `dir` (TMPDIR).
fn dev(dir: &Path) -> Launch {
    let port = free_port();
    Launch {
        cwd: dir.to_owned(),
        port,
        args: vec![
            "dev".into(),
            "--port".into(),
            port.to_string(),
            "--breach-check".into(),
            "off".into(),
        ],
        env: BTreeMap::new(),
    }
    .env("TMPDIR", &dir.display().to_string())
}

/// The printed `Key: value` block, once the `Listening:` line is there.
fn dev_details(server: &Server) -> BTreeMap<String, String> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let out = server.output();
        if let Some(start) = out.find("AnvilID development instance is ready")
            && out[start..].contains("\nListening: ")
        {
            return out[start..]
                .lines()
                .skip(1)
                .take_while(|l| !l.is_empty())
                .filter_map(|l| l.split_once(": "))
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect();
        }
        assert!(Instant::now() < deadline, "no details printed: {out}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Sends SIGTERM and waits for the exit status.
fn terminate(server: &mut Server) -> ExitStatus {
    let pid = server.child.id().to_string();
    let killed = Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .expect("kill");
    assert!(killed.success());
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(status) = server.child.try_wait().expect("try_wait") {
            std::thread::sleep(Duration::from_millis(200));
            return status;
        }
        assert!(Instant::now() < deadline, "anvilid dev did not stop");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The printed data directory path (without the `(deleted on exit)` / `(kept)` suffix).
fn data_dir_of(details: &BTreeMap<String, String>) -> PathBuf {
    let value = &details["Data directory"];
    let path = value
        .rsplit_once(" (")
        .map_or(value.as_str(), |(path, _)| path);
    PathBuf::from(path)
}

/// Merges the `Set-Cookie` pairs of `resp` into `jar` (name -> value).
fn keep_cookies(jar: &mut BTreeMap<String, String>, resp: &reqwest::blocking::Response) {
    for pair in cookies(resp).split("; ").filter(|p| !p.is_empty()) {
        if let Some((name, value)) = pair.split_once('=') {
            jar.insert(name.to_owned(), value.to_owned());
        }
    }
}

fn cookie_header(jar: &BTreeMap<String, String>) -> String {
    jar.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ")
}

fn location(resp: &reqwest::blocking::Response) -> String {
    resp.headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

fn query_param(url: &url::Url, name: &str) -> Option<String> {
    url.query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

/// Signs the printed user in to the printed app: authorization request (PKCE S256), the headless
/// login flow bound to it, the authorization code at the redirect URI, then the token request
/// with the printed client secret. Returns the token response.
fn dev_sign_in(details: &BTreeMap<String, String>) -> serde_json::Value {
    let issuer = &details["Issuer"];
    let client_id = &details["Client ID"];
    let redirect_uri = details["Redirect URIs"]
        .split(' ')
        .next()
        .expect("a redirect URI")
        .to_owned();
    let discovery: serde_json::Value = http()
        .get(&details["Discovery"])
        .send()
        .expect("discovery")
        .json()
        .expect("discovery JSON");

    let verifier = format!("{}{}", secret(), secret());
    let challenge =
        anvil_jose::encoding::b64url(&anvil_jose::encoding::sha256(verifier.as_bytes()));
    let state = secret();
    let authorize = format!(
        "{}?{}",
        discovery["authorization_endpoint"].as_str().expect("authz"),
        encode_pairs(&[
            ("response_type", "code"),
            ("client_id", client_id),
            ("redirect_uri", &redirect_uri),
            ("scope", "openid email profile"),
            ("state", &state),
            ("nonce", "dev-nonce"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ])
    );
    let mut jar = BTreeMap::new();
    let resp = http().get(&authorize).send().expect("authorize");
    assert!(
        resp.status().is_redirection(),
        "authorize: {}",
        resp.status()
    );
    keep_cookies(&mut jar, &resp);
    let login = url::Url::parse(&location(&resp))
        .or_else(|_| url::Url::parse(issuer).and_then(|b| b.join(&location(&resp))))
        .expect("login URL");
    let request = query_param(&login, "request").expect("request id in the sign-in redirect");

    let api = format!("{issuer}/api/flows/v1/login");
    let resp = http()
        .post(&api)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::COOKIE, cookie_header(&jar))
        .body(serde_json::json!({ "request": request }).to_string())
        .send()
        .expect("start login");
    assert_eq!(resp.status().as_u16(), 200);
    keep_cookies(&mut jar, &resp);
    let v: serde_json::Value = resp.json().expect("flow JSON");
    let flow = v["flow"]["id"].as_str().expect("flow id").to_owned();
    let csrf = v["csrf_token"].as_str().expect("csrf_token").to_owned();
    let resp = http()
        .post(format!("{api}/{flow}"))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::COOKIE, cookie_header(&jar))
        .header("x-csrf-token", &csrf)
        .body(
            serde_json::json!({
                "method": "password",
                "values": {
                    "identifier": details["User email"],
                    "password": details["User password"],
                }
            })
            .to_string(),
        )
        .send()
        .expect("password");
    let status = resp.status().as_u16();
    keep_cookies(&mut jar, &resp);
    let v: serde_json::Value = resp.json().unwrap_or(serde_json::Value::Null);
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["step"], "completed", "{v}");
    let continue_to = v["result"]["continue_to"]
        .as_str()
        .expect("continue_to")
        .to_owned();

    let resp = http()
        .get(&continue_to)
        .header(reqwest::header::COOKIE, cookie_header(&jar))
        .send()
        .expect("continue");
    assert!(
        resp.status().is_redirection(),
        "continue: {}",
        resp.status()
    );
    let back = url::Url::parse(&location(&resp)).expect("redirect back");
    assert!(
        back.as_str().starts_with(&redirect_uri),
        "redirected to {back}"
    );
    assert_eq!(query_param(&back, "state").as_deref(), Some(state.as_str()));
    let code = query_param(&back, "code").expect("authorization code");

    let resp = http()
        .post(
            discovery["token_endpoint"]
                .as_str()
                .expect("token endpoint"),
        )
        .basic_auth(client_id, Some(&details["Client secret"]))
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(encode_pairs(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", &redirect_uri),
            ("code_verifier", &verifier),
        ]))
        .send()
        .expect("token");
    let status = resp.status().as_u16();
    let body: serde_json::Value = resp.json().unwrap_or(serde_json::Value::Null);
    assert_eq!(status, 200, "token: {body}");
    body
}

#[test]
fn dev_prints_working_details() {
    let dir = tempfile::tempdir().expect("tempdir");
    let launch = dev(dir.path());
    let server = launch.start();
    let details = dev_details(&server);
    let issuer = format!("http://localhost:{}", launch.port);
    assert_eq!(details["Issuer"], issuer);
    assert_eq!(details["Client ID"], "dev-app");
    assert_eq!(details["User email"], "dev@example.com");
    assert_eq!(details["Admin client ID"], "dev-admin");
    assert_eq!(details["Mailbox"], format!("{issuer}/dev/mailbox"));
    assert!(details["Data directory"].ends_with("(deleted on exit)"));

    // Discovery at the printed URL names the printed issuer.
    let discovery: serde_json::Value = http()
        .get(&details["Discovery"])
        .send()
        .expect("discovery")
        .json()
        .expect("discovery JSON");
    assert_eq!(discovery["issuer"], details["Issuer"].as_str());

    // The printed admin client gets an admin token.
    let at = access_token(
        &server,
        &details["Admin client ID"],
        &details["Admin client secret"],
    );
    let (status, body) = admin_get(&server, &at, "/tenants");
    assert_eq!(status, 200, "{body}");

    // The printed user signs in to the printed app and receives an ID token.
    let tokens = dev_sign_in(&details);
    let id_token = tokens["id_token"].as_str().expect("id_token");
    assert_eq!(id_token.split('.').count(), 3, "{tokens}");
    assert!(tokens["access_token"].is_string(), "{tokens}");

    // Secrets appear only in the printed block, never in the log (stderr) lines.
    let out = server.stop();
    for key in ["Client secret", "User password", "Admin client secret"] {
        assert_eq!(
            out.matches(details[key].as_str()).count(),
            1,
            "{key} must appear once (the printed block): {out}"
        );
    }
}

#[test]
fn dev_secrets_are_random_per_run() {
    let dir_a = tempfile::tempdir().expect("tempdir");
    let dir_b = tempfile::tempdir().expect("tempdir");
    let a = dev(dir_a.path()).start();
    let b = dev(dir_b.path()).start();
    let (da, db) = (dev_details(&a), dev_details(&b));
    for key in ["Client secret", "User password", "Admin client secret"] {
        assert!(da[key].len() >= 32, "{key}: {}", da[key]);
        assert_ne!(da[key], db[key], "{key} must differ between runs");
    }
    assert_ne!(data_dir_of(&da), data_dir_of(&db));
}

#[test]
fn dev_removes_temp_dir_on_exit() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut server = dev(dir.path()).start();
    let details = dev_details(&server);
    let data = data_dir_of(&details);
    assert!(data.starts_with(dir.path()), "{}", data.display());
    assert!(data.join("anvilid.db").exists(), "{}", data.display());
    let status = terminate(&mut server);
    assert!(status.success(), "{status}: {}", server.output());
    assert!(!data.exists(), "{} must be removed", data.display());

    // With --data the directory stays, and a second run prints credentials that still work.
    let keep = dir.path().join("keep");
    let keep_arg = keep.display().to_string();
    let mut first = dev(dir.path()).arg("--data").arg(&keep_arg).start();
    let d1 = dev_details(&first);
    assert!(d1["Data directory"].ends_with("(kept)"), "{d1:?}");
    let status = terminate(&mut first);
    assert!(status.success(), "{status}: {}", first.output());
    assert!(keep.join("anvilid.db").exists());

    let second = dev(dir.path()).arg("--data").arg(&keep_arg).start();
    let d2 = dev_details(&second);
    assert_eq!(d1["User password"], d2["User password"]);
    assert_eq!(d1["Client secret"], d2["Client secret"]);
    let tokens = dev_sign_in(&d2);
    assert!(tokens["id_token"].is_string(), "{tokens}");
    drop(second);
    assert!(keep.exists());
}

#[test]
fn dev_refuses_non_dev_public_url() {
    let dir = tempfile::tempdir().expect("tempdir");
    for url in ["https://id.example.com", "http://op.test"] {
        let failed = dev(dir.path())
            .arg("--public-url")
            .arg(url)
            .start_expect_failure();
        assert!(!failed.status.success(), "{url}: {}", failed.output);
        assert!(!failed.port_opened, "{url}: the port must never open");
        assert!(
            failed.output.contains("development URL"),
            "{url}: {}",
            failed.output
        );
    }
    // Nothing was created under the temporary directory.
    let leftovers: Vec<_> = std::fs::read_dir(dir.path())
        .expect("read dir")
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with("anvilid-dev-"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[test]
fn dev_mailbox_url_answers() {
    let dir = tempfile::tempdir().expect("tempdir");
    let server = dev(dir.path()).start();
    let details = dev_details(&server);
    let resp = http()
        .get(format!("{}/api/messages", details["Mailbox"]))
        .send()
        .expect("mailbox");
    assert_eq!(resp.status().as_u16(), 200);
    let v: serde_json::Value = resp.json().expect("mailbox JSON");
    assert!(v.is_array() || v.is_object(), "{v}");
}

// ---------------------------------------------------------------------------------------------
// Testcontainers recipe (Rust). Quoted by examples/testcontainers/README.md: keep it readable.
// Needs Docker and an image: `ANVILID_IMAGE=anvilid:ci cargo test -p anvilid --test dx
// testcontainers -- --include-ignored`.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
#[ignore = "needs ANVILID_IMAGE (e.g. anvilid:ci) and Docker"]
async fn testcontainers_rust_recipe() {
    use testcontainers_modules::testcontainers::core::IntoContainerPort;
    use testcontainers_modules::testcontainers::runners::AsyncRunner;
    use testcontainers_modules::testcontainers::{GenericImage, ImageExt};

    let image = std::env::var("ANVILID_IMAGE")
        .expect("set ANVILID_IMAGE, for example anvilid:ci or ghcr.io/specianic/anvil-id:1.6.0");
    let (name, tag) = image.rsplit_once(':').expect("ANVILID_IMAGE is name:tag");
    let seed = examples_seed();
    let read = |file: &str| std::fs::read(seed.join(file)).expect("read example seed file");

    // The issuer must be known before start, so pick a free host port and map it to 8080
    // (a random mapped port cannot work).
    let port = free_port();
    let issuer = format!("http://localhost:{port}");
    let _container = GenericImage::new(name, tag)
        .with_exposed_port(8080.tcp())
        .with_mapped_port(port, 8080.tcp())
        .with_env_var("ANVILID_PUBLIC_URL", issuer.as_str())
        .with_env_var("ANVILID_SEED", "/seed")
        .with_env_var("ANVILID_DEV_MAILBOX", "true")
        .with_env_var("EXAMPLE_CLIENT_SECRET", secret())
        .with_copy_to("/seed/default.yaml", read("default.yaml"))
        .with_copy_to("/seed/default.ndjson", read("default.ndjson"))
        .start()
        .await
        .expect("start AnvilID container (Docker)");

    // Readiness: poll /health/ready (no http_wait feature needed).
    let http = reqwest::Client::new();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let ready = http.get(format!("{issuer}/health/ready")).send().await;
        if ready.is_ok_and(|r| r.status().is_success()) {
            break;
        }
        assert!(Instant::now() < deadline, "AnvilID not ready within 60 s");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    let discovery: serde_json::Value = http
        .get(format!("{issuer}/.well-known/openid-configuration"))
        .send()
        .await
        .expect("discovery request")
        .json()
        .await
        .expect("discovery JSON");
    assert_eq!(discovery["issuer"], issuer.as_str());
    // The container is removed when `_container` is dropped.
}
