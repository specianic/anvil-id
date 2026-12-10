//! `anvilid dev` (DX-03): one command for a throwaway, fully provisioned local instance.
//!
//! It synthesizes a development configuration (public URL `http://localhost:<port>`, listener
//! `127.0.0.1:<port>`, a fresh data directory under the system temp directory, the development
//! mailbox, a raised login rate limit) and runs the normal `serve` with it. There is no second
//! server and no second seed path: the app, the test user and the admin client are provisioned
//! through the same startup seed (`seed::apply` with in-memory [`SeedItem`]s) and the same
//! environment admin-client code as `anvilid serve`.
//!
//! Secrets and the password are random per run unless given. With `--data <DIR>` the directory
//! is kept, and the generated values are remembered in `<DIR>/dev-credentials.json` (mode 0600)
//! so a later run against the same directory prints values that still work. They appear only in
//! the printed block, never in the log.

use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anvil_core::model::PublicUrl;
use anyhow::{Context, bail};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};

use crate::config::{AdminClientSource, CliOverrides, Config, Layers, Source};
use crate::seed::SeedItem;

/// The login rate limit (requests per minute and client IP) `anvilid dev` sets unless one is
/// configured: generous enough for test suites signing in repeatedly from one address.
const DEV_AUTH_PER_MINUTE: u32 = 1200;
/// The tenant `anvilid dev` provisions.
const DEV_TENANT: &str = "default";
/// The admin client id unless `--admin-client-id` is given.
const DEFAULT_ADMIN_CLIENT_ID: &str = "dev-admin";
/// Remembered credentials of a kept data directory.
const CREDENTIALS_FILE: &str = "dev-credentials.json";
/// Redirect URIs of `dev-app` unless `--redirect-uri` is given (exact match): the common dev
/// ports of the framework examples.
const DEFAULT_REDIRECT_URIS: &[&str] = &[
    "http://localhost:3000/callback",
    "http://localhost:3000/api/auth/callback/anvilid",
    "http://localhost:5173/callback",
    "http://localhost:8000/callback",
    "http://localhost:8081/login/oauth2/code/anvilid",
    "http://localhost:8082/callback",
    "http://localhost:8083/callback",
];

/// `anvilid dev` options. Every `serve` configuration flag is accepted as well; `--public-url`
/// must be a development URL (http on localhost, 127.0.0.1 or [::1]).
///
/// In a container, pass `--listen 0.0.0.0:8080` and publish the port on the host's loopback
/// only (`-p 127.0.0.1:8080:8080`).
#[derive(Debug, clap::Args)]
pub struct DevArgs {
    #[command(flatten)]
    pub config: CliOverrides,

    /// Port of the public URL (http://localhost:<port>) and of the listener (127.0.0.1:<port>,
    /// unless --listen is given).
    #[arg(long, value_name = "PORT", default_value_t = 8080)]
    pub port: u16,

    /// Keep the data in this directory instead of a fresh temporary directory that is deleted
    /// on exit (same as --data-dir).
    #[arg(long, value_name = "DIR")]
    pub data: Option<PathBuf>,

    /// Redirect URI of the app (repeatable; replaces the default localhost callbacks).
    #[arg(long = "redirect-uri", value_name = "URI")]
    pub redirect_uris: Vec<String>,

    /// Client id of the app.
    #[arg(long, value_name = "ID", default_value = "dev-app")]
    pub client_id: String,

    /// Client secret of the app [default: random per run].
    #[arg(long, value_name = "SECRET")]
    pub client_secret: Option<String>,

    /// Email of the verified test user.
    #[arg(long, value_name = "EMAIL", default_value = "dev@example.com")]
    pub user_email: String,

    /// Password of the test user [default: random per run].
    #[arg(long, value_name = "PASSWORD")]
    pub user_password: Option<String>,
}

/// Values remembered in a kept data directory.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Remembered {
    client_secret: Option<String>,
    user_email: Option<String>,
    user_password: Option<String>,
    admin_client_secret: Option<String>,
}

/// Removes the temporary data directory when dropped (graceful exit or error; a panic with
/// `panic = "abort"` leaves it, and its path was printed at start).
struct TempData(PathBuf);

impl Drop for TempData {
    fn drop(&mut self) {
        match std::fs::remove_dir_all(&self.0) {
            Ok(()) => eprintln!("anvilid dev: removed {}", self.0.display()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => eprintln!(
                "anvilid dev: failed to remove {}: {}",
                self.0.display(),
                e.kind()
            ),
        }
    }
}

/// What the printed block shows.
struct Details {
    issuer: String,
    client_id: String,
    client_secret: String,
    redirect_uris: Vec<String>,
    user_email: String,
    user_password: String,
    admin_client_id: String,
    admin_client_secret: String,
    data_dir: PathBuf,
    keep: bool,
    raised_rate_limit: bool,
    breach_check_online: bool,
}

impl Details {
    /// The block printed once the listener is bound: stable `Key: value` lines.
    fn block(&self, addr: SocketAddr) -> String {
        let issuer = &self.issuer;
        let mut lines = vec![
            String::new(),
            "AnvilID development instance is ready".to_owned(),
            format!("Issuer: {issuer}"),
            format!("Discovery: {issuer}/.well-known/openid-configuration"),
            format!("Client ID: {}", self.client_id),
            format!("Client secret: {}", self.client_secret),
            format!("Redirect URIs: {}", self.redirect_uris.join(" ")),
            format!("User email: {}", self.user_email),
            format!("User password: {}", self.user_password),
            format!("Admin client ID: {}", self.admin_client_id),
            format!("Admin client secret: {}", self.admin_client_secret),
            format!("Admin token endpoint: {issuer}/t/system/token"),
            format!("Mailbox: {issuer}/dev/mailbox"),
            format!(
                "Data directory: {} ({})",
                self.data_dir.display(),
                if self.keep { "kept" } else { "deleted on exit" }
            ),
            format!("Listening: {addr}"),
        ];
        if self.raised_rate_limit {
            lines.push(format!(
                "Note: login rate limit raised to {DEV_AUTH_PER_MINUTE} requests per minute for \
                 development"
            ));
        }
        if self.breach_check_online {
            lines.push(
                "Note: passwords are checked against the HIBP range API; pass --breach-check off \
                 to work offline"
                    .to_owned(),
            );
        }
        if addr.ip().is_unspecified() {
            lines.push(
                "Note: listening on all interfaces; publish the port on 127.0.0.1 only".to_owned(),
            );
        }
        lines.push(String::new());
        lines.join("\n") + "\n"
    }
}

/// `anvilid dev`.
pub fn run(args: DevArgs) -> anyhow::Result<()> {
    let DevArgs {
        config: mut overrides,
        port,
        data,
        redirect_uris,
        client_id,
        client_secret,
        user_email,
        user_password,
    } = args;
    if port == 0 {
        bail!("--port must be between 1 and 65535");
    }
    // `anvilid dev` owns these: the admin client is built below, the data directory is a fresh
    // temporary directory unless --data / --data-dir is given.
    let admin_id = overrides.admin_client_id.take();
    let admin_file = overrides.admin_client_secret_file.take();
    let data = data.or_else(|| overrides.data_dir.take());

    let public_url = match overrides.public_url.take() {
        Some(raw) => {
            let parsed = PublicUrl::parse(raw.trim())
                .map_err(|e| anyhow::anyhow!("invalid --public-url: {e}"))?;
            if !parsed.is_dev_mode() {
                bail!(
                    "anvilid dev only runs on a development URL (http on localhost, 127.0.0.1 or \
                     [::1]); {raw} is not one. Use `anvilid serve` for anything else"
                );
            }
            raw
        }
        None => format!("http://localhost:{port}"),
    };
    overrides.public_url = Some(public_url);
    if overrides.listen.is_none() {
        overrides.listen = Some(format!("127.0.0.1:{port}"));
    }
    overrides.dev_mailbox = true;

    let probe = Layers::from_process(&overrides)?;
    if probe.source("database_url") != Source::Default {
        bail!(
            "anvilid dev uses its own SQLite database in the data directory; unset database_url \
             (it is set by {})",
            probe.source("database_url")
        );
    }
    let raised_rate_limit = probe.source("rate_limit_auth_per_minute") == Source::Default;
    if raised_rate_limit {
        overrides.rate_limit_auth_per_minute = Some(DEV_AUTH_PER_MINUTE);
    }

    let (data_dir, keep) = match data {
        Some(dir) => (dir, true),
        None => (
            std::env::temp_dir().join(format!("anvilid-dev-{}", uuid::Uuid::new_v4())),
            false,
        ),
    };
    overrides.data_dir = Some(data_dir.clone());
    let mut cfg = Config::resolve(Layers::from_process(&overrides)?.raw()?)?;
    if !cfg.public_url.is_dev_mode() || !cfg.dev_mailbox {
        bail!("anvilid dev only runs on a development URL");
    }

    // The directory exists from here on; the guard removes a temporary one on every return.
    let _guard = if keep {
        None
    } else {
        create_private_dir(&data_dir)?;
        eprintln!(
            "anvilid dev: data directory {} (deleted on exit)",
            data_dir.display()
        );
        Some(TempData(data_dir.clone()))
    };

    let remembered = if keep {
        read_remembered(&data_dir)?
    } else {
        Remembered::default()
    };
    let client_secret = client_secret
        .or(remembered.client_secret)
        .unwrap_or_else(anvil_jose::encoding::random_token);
    let user_password = match (
        user_password,
        remembered
            .user_password
            .filter(|_| remembered.user_email.as_deref() == Some(user_email.as_str())),
    ) {
        (Some(given), Some(earlier)) if given != earlier => bail!(
            "the test user {user_email} already exists in {} with the password of an earlier \
             run; drop --user-password or use another --data directory",
            data_dir.display()
        ),
        (Some(given), _) => given,
        (None, Some(earlier)) => earlier,
        (None, None) => anvil_jose::encoding::random_token(),
    };
    let generated_admin = remembered
        .admin_client_secret
        .unwrap_or_else(anvil_jose::encoding::random_token);
    let admin = match (admin_id, admin_file) {
        (id, Some(path)) => AdminClientSource::File {
            id: id.unwrap_or_else(|| DEFAULT_ADMIN_CLIENT_ID.to_owned()),
            path,
        },
        (Some(id), None) => AdminClientSource::Inline {
            id,
            secret: SecretString::from(generated_admin.clone()),
        },
        (None, None) => cfg
            .admin_client
            .take()
            .unwrap_or_else(|| AdminClientSource::Inline {
                id: DEFAULT_ADMIN_CLIENT_ID.to_owned(),
                secret: SecretString::from(generated_admin.clone()),
            }),
    };
    let admin_client_secret = match &admin {
        AdminClientSource::Inline { secret, .. } => secret.expose_secret().to_owned(),
        AdminClientSource::File { path, .. } => format!("(from {})", path.display()),
    };
    if keep {
        let admin_generated = matches!(&admin, AdminClientSource::Inline { secret, .. }
            if secret.expose_secret() == generated_admin);
        write_remembered(
            &data_dir,
            &Remembered {
                client_secret: Some(client_secret.clone()),
                user_email: Some(user_email.clone()),
                user_password: Some(user_password.clone()),
                admin_client_secret: admin_generated.then(|| generated_admin.clone()),
            },
        )?;
    }
    let admin_client_id = admin.id().to_owned();
    cfg.admin_client = Some(admin);

    let redirect_uris = if redirect_uris.is_empty() {
        DEFAULT_REDIRECT_URIS
            .iter()
            .map(|u| (*u).to_owned())
            .collect()
    } else {
        redirect_uris
    };
    let seed = seed_items(
        &client_id,
        &client_secret,
        &redirect_uris,
        &user_email,
        &user_password,
    )?;

    let details = Details {
        issuer: cfg.public_url.as_str().trim_end_matches('/').to_owned(),
        client_id,
        client_secret,
        redirect_uris,
        user_email,
        user_password,
        admin_client_id,
        admin_client_secret,
        data_dir,
        keep,
        raised_rate_limit,
        breach_check_online: !matches!(cfg.breach_check, anvil_web::adapters::BreachCheckMode::Off),
    };
    crate::serve(
        &cfg,
        crate::ServeExtras {
            seed,
            on_listening: Some(Box::new(move |addr| {
                let block = details.block(addr);
                let mut out = std::io::stdout().lock();
                let _ = out.write_all(block.as_bytes());
                let _ = out.flush();
            })),
        },
    )
}

/// The in-memory seed: the `default` tenant document with the app, and the test user.
fn seed_items(
    client_id: &str,
    client_secret: &str,
    redirect_uris: &[String],
    user_email: &str,
    user_password: &str,
) -> anyhow::Result<Vec<SeedItem>> {
    let document = serde_json::json!({
        "version": 1,
        "kind": "TenantConfig",
        "tenant": { "slug": DEV_TENANT, "display_name": "Default" },
        "clients": [{
            "client_id": client_id,
            "name": "Development app",
            "client_type": "confidential",
            "application_type": "web",
            "auth_method": "client_secret_basic",
            "secret": { "value": client_secret },
            "redirect_uris": redirect_uris,
            "post_logout_redirect_uris": post_logout_uris(redirect_uris),
            "grant_types": ["authorization_code", "refresh_token"],
            "scopes": ["openid", "profile", "email", "offline_access"],
            "require_pkce": true,
            "consent_mode": "skip_first_party",
        }],
    });
    let document = serde_json::from_value(document)
        .context("anvilid dev: the app document does not match the TenantConfig schema")?;
    let user = serde_json::json!({
        "email": user_email,
        "email_verified": true,
        "claims": { "name": "Dev User" },
        "password": { "scheme": "plaintext", "password": user_password },
    });
    let mut ndjson = serde_json::to_vec(&user).context("anvilid dev: user record")?;
    ndjson.push(b'\n');
    Ok(vec![
        SeedItem::Config {
            origin: "anvilid dev (app)".to_owned(),
            document: Box::new(document),
        },
        SeedItem::Users {
            origin: "anvilid dev (test user)".to_owned(),
            tenant: DEV_TENANT.to_owned(),
            ndjson,
        },
    ])
}

/// The root (`scheme://host[:port]/`) of every http(s) redirect URI, deduplicated, as the app's
/// post-logout redirect URIs.
fn post_logout_uris(redirect_uris: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for uri in redirect_uris {
        let Ok(url) = url::Url::parse(uri) else {
            continue;
        };
        if !matches!(url.scheme(), "http" | "https") {
            continue;
        }
        let root = format!("{}/", url.origin().ascii_serialization());
        if !out.contains(&root) {
            out.push(root);
        }
    }
    out
}

/// Creates a new directory readable by the owner only; fails if it exists.
fn create_private_dir(path: &Path) -> anyhow::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder
        .create(path)
        .with_context(|| format!("failed to create the data directory {}", path.display()))
}

fn read_remembered(dir: &Path) -> anyhow::Result<Remembered> {
    let file = dir.join(CREDENTIALS_FILE);
    match std::fs::read(&file) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .with_context(|| format!("{} is not valid; delete it", file.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Remembered::default()),
        Err(e) => Err(e).with_context(|| format!("failed to read {}", file.display())),
    }
}

fn write_remembered(dir: &Path, values: &Remembered) -> anyhow::Result<()> {
    crate::datadir::ensure_dir(dir)?;
    let file = dir.join(CREDENTIALS_FILE);
    let bytes = serde_json::to_vec_pretty(values).context("dev credentials")?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut f = options
        .open(&file)
        .with_context(|| format!("failed to write {}", file.display()))?;
    f.write_all(&bytes)
        .with_context(|| format!("failed to write {}", file.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn post_logout_uris_are_deduplicated_roots() {
        let uris: Vec<String> = DEFAULT_REDIRECT_URIS
            .iter()
            .map(|u| (*u).to_owned())
            .chain(["com.example.app:/cb".to_owned()])
            .collect();
        assert_eq!(
            post_logout_uris(&uris),
            [
                "http://localhost:3000/",
                "http://localhost:5173/",
                "http://localhost:8000/",
                "http://localhost:8081/",
                "http://localhost:8082/",
                "http://localhost:8083/",
            ]
        );
    }

    #[test]
    fn seed_items_carry_the_given_secret_and_password() {
        let uris = vec!["http://localhost:3000/callback".to_owned()];
        let items =
            seed_items("dev-app", "s3cret-value", &uris, "dev@example.com", "pw").expect("items");
        let [
            SeedItem::Config { document, .. },
            SeedItem::Users { tenant, ndjson, .. },
        ] = items.as_slice()
        else {
            panic!("expected a document and a user file");
        };
        assert_eq!(document.tenant.slug, "default");
        let client = &document.clients[0];
        assert_eq!(client.client_id, "dev-app");
        assert!(client.require_pkce);
        assert!(matches!(
            &client.secret,
            Some(anvil_core::model::SecretInput::Inline { .. })
        ));
        assert_eq!(tenant, "default");
        let user: serde_json::Value = serde_json::from_slice(ndjson).expect("json");
        assert_eq!(user["password"]["password"], "pw");
        assert_eq!(user["email_verified"], true);
    }
}
