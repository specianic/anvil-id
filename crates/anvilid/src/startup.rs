//! Server startup: data directory, serve lock and KEK → storage → production adapters →
//! bootstrap (first start prints the one-time setup URL) → reconciliation (console client,
//! environment admin client, seed, signing keys for every tenant's enabled algorithms) → the
//! full router.

use std::sync::Arc;

use anvil_core::clock::SystemClock;
use anvil_core::model::PageRequest;
use anvil_core::policy::PasswordPolicy;
use anvil_core::ports::{Clock, PasswordHasher, Storage};
use anvil_core::service::bootstrap::{BootstrapService, InstallResult};
use anvil_core::service::key_rotation::KeyRotationService;
use anvil_jose::Kek;
use anvil_mail::DevMailbox;
use anvil_mail::mailbox::DEFAULT_CAPACITY;
use anvil_web::adapters::backchannel::LogoutDeliveryWorker;
use anvil_web::adapters::dns_txt::HickoryTxtLookup;
use anvil_web::adapters::webhook::WebhookDeliveryWorker;
use anvil_web::adapters::{Argon2Pool, OutboundClient, PasswordDispatcher, breach_checker_with};
use anvil_web::observability::{MetricsEndpoint, TraceContextHook};
use anvil_web::{AppConfig, AppDeps, AppState};
use anyhow::{Context, bail};
use axum::Router;
use secrecy::{ExposeSecret, SecretString};

use crate::config::{Config, LogFormat};
use crate::datadir::{self, KekOrigin, OnMissing, ServeLock};
use crate::jobs::{BackgroundWorker, BoxFuture};
use crate::limiter;
use crate::storage::{self, Backend};

/// Everything `serve` runs on after startup.
pub struct Started {
    pub app: Router,
    pub storage: Arc<dyn Storage>,
    pub clock: Arc<dyn Clock>,
    /// The one KEK shared by the web layer (flows, users, keys) and the outbox worker. A second
    /// KEK would make every outbox payload undecryptable.
    pub kek: Arc<Kek>,
    /// Held for the server's lifetime (SQLite only).
    pub lock: Option<ServeLock>,
    /// The application state behind `app` (readiness is cleared on it at shutdown).
    pub state: AppState,
    /// Continuous workers spawned on every node by `jobs::spawn_workers`: the back-channel
    /// logout worker (wired to `AppState::logout_wake` and the state's outbound client), the
    /// webhook delivery worker (same outbound client), and later workers pushed here.
    pub workers: Vec<Box<dyn BackgroundWorker>>,
    /// The development mailbox (only with `dev_mailbox`): the same instance the web layer
    /// reads; `serve` hands it to the outbox worker as its transport.
    pub dev_mailbox: Option<Arc<DevMailbox>>,
}

impl BackgroundWorker for WebhookDeliveryWorker {
    fn name(&self) -> &'static str {
        "webhook_delivery"
    }

    fn run(self: Box<Self>, stop: BoxFuture) -> BoxFuture {
        Box::pin(WebhookDeliveryWorker::run(*self, stop))
    }
}

/// Data directory, serve lock and KEK, in that order: the lock is taken before a KEK could be
/// generated, so two concurrent first starts cannot write two KEKs.
pub fn prepare_data_dir(
    cfg: &Config,
    backend: Backend,
) -> anyhow::Result<(Option<ServeLock>, Kek)> {
    let (lock, on_missing) = match backend {
        Backend::Sqlite => {
            datadir::ensure_dir(&cfg.data_dir)?;
            (Some(datadir::lock(&cfg.data_dir)?), OnMissing::Generate)
        }
        // Postgres: no data directory is needed (the KEK comes from the environment or an
        // existing file), and several nodes may share the database.
        Backend::Postgres => (None, OnMissing::RefuseSharedDatabase),
    };
    let (kek, origin) = datadir::load_kek(cfg.kek.as_ref(), &cfg.kek_file, on_missing)?;
    match origin {
        KekOrigin::Configured => tracing::info!("using the configured KEK"),
        KekOrigin::File(path) => tracing::info!(path = %path.display(), "using the KEK file"),
        KekOrigin::Generated(path) => tracing::warn!(
            path = %path.display(),
            "generated a new KEK; back up {}: losing it makes signing keys unrecoverable",
            path.display()
        ),
    }
    Ok((lock, kek))
}

/// Opens storage (no migrations) and the KEK for a CLI command that runs next to a running
/// server (`admin setup-url`, `keys rotate`): no serve lock is taken, nothing is installed, and
/// a missing database or KEK is an error.
pub async fn open_for_cli(cfg: &Config) -> anyhow::Result<(Arc<dyn Storage>, Kek)> {
    let url = cfg.database_url.expose_secret();
    if Backend::from_url(url)? == Backend::Sqlite {
        match storage::sqlite_file(url) {
            Some(file) if !file.exists() => bail!(
                "database {} does not exist; start `anvilid serve` once to install",
                file.display()
            ),
            Some(_) => {}
            None => bail!("an in-memory database cannot be reached from another process"),
        }
    }
    let (kek, _) = datadir::load_kek(
        cfg.kek.as_ref(),
        &cfg.kek_file,
        OnMissing::RefuseNotInstalled,
    )?;
    // No migrations and no serve.lock: this runs next to a running server (Pitfall P10).
    let storage =
        storage::open_storage(url, storage::Migrations::Skip, cfg.database_max_connections).await?;
    Ok((storage, kek))
}

/// Tenants are reconciled in pages of this size.
const TENANT_PAGE: u32 = 100;

/// Generates an active signing key for every enabled algorithm of every tenant that has none.
/// A tenant that fails is logged and does not stop the others or the start.
pub async fn ensure_signing_keys(rotation: &KeyRotationService) -> anyhow::Result<u32> {
    let mut generated = 0;
    let mut after = None;
    loop {
        let page = rotation
            .storage
            .tenants()
            .list(PageRequest {
                after,
                limit: TENANT_PAGE,
            })
            .await
            .context("failed to list tenants")?;
        for tenant in &page.items {
            match rotation.ensure_tenant(tenant).await {
                Ok(n) => generated += n,
                Err(e) => tracing::error!(
                    tenant = %tenant.slug,
                    error = %e,
                    "failed to ensure signing keys"
                ),
            }
        }
        match page.next_cursor {
            Some(c) => after = Some(c),
            None => break,
        }
    }
    Ok(generated)
}

/// Argon2 concurrency: one hashing slot per available CPU.
fn argon2_permits() -> usize {
    std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get)
}

/// The one PasswordHasher: Argon2id plus the imported legacy schemes, all in one bounded pool.
/// The single construction site for the server and the CLI commands that hash (`users import`).
pub(crate) fn password_hasher() -> anyhow::Result<Arc<dyn PasswordHasher>> {
    Ok(Arc::new(PasswordDispatcher::new(Argon2Pool::new(
        Argon2Pool::owasp_params(),
        argon2_permits(),
    )?)))
}

/// What telemetry hands to the web layer.
#[derive(Default)]
pub struct Observability {
    /// The installed exporter's renderer (when metrics are exposed); the main router serves it
    /// only with `metrics_on_main_port`.
    pub metrics: Option<MetricsEndpoint>,
    /// Continues trusted proxies' trace context (when traces are exported).
    pub trace_context: Option<TraceContextHook>,
}

/// Runs startup up to (not including) binding the listener. `extra_seed` holds in-memory seed
/// items (`anvilid dev`) applied before the items of `cfg.seed`, in the same single seed run.
pub async fn start(
    cfg: &Config,
    observability: Observability,
    extra_seed: Vec<crate::seed::SeedItem>,
) -> anyhow::Result<Started> {
    let url = cfg.database_url.expose_secret();
    let backend = Backend::from_url(url)?;
    let (lock, kek) = prepare_data_dir(cfg, backend)?;
    let kek = Arc::new(kek);
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    // The one limiter construction site; an unsupported backend fails before the database opens.
    let limiter = limiter::build_limiter(cfg, Arc::clone(&clock), &kek).await?;
    let storage =
        storage::open_storage(url, cfg.migrations(), cfg.database_max_connections).await?;
    let hasher = password_hasher()?;
    let policy = PasswordPolicy::default();

    // The one development mailbox (DX-04): the outbox worker delivers into it (instead of SMTP)
    // and the tenant routes `/dev/mailbox` read it. The configuration refuses it outside a
    // development public URL.
    let dev_mailbox = cfg
        .dev_mailbox
        .then(|| Arc::new(DevMailbox::new(DEFAULT_CAPACITY, Arc::clone(&clock))));
    if dev_mailbox.is_some() {
        tracing::warn!(
            "dev mailbox enabled at {}/dev/mailbox: outgoing email is captured, not sent",
            cfg.public_url.as_str().trim_end_matches('/')
        );
    }

    // `AppConfig::new` supplies defaults for the fields not set here. Built before seeding so
    // the seed's services use the same outbound client as the server (no second client).
    let mut app_config = AppConfig::new(cfg.public_url.clone());
    app_config.theme_dir = cfg.theme_dir.clone();
    app_config.password_policy = policy;
    app_config.insecure_http = cfg.insecure_http;
    // SMTP or the dev mailbox: the one installation-mail rule (email codes need it).
    app_config.installation_smtp = cfg.installation_mail();
    app_config.dev_mailbox = dev_mailbox.clone();
    app_config.trusted_proxies = cfg.trusted_proxies.clone();
    app_config.rate_limits = cfg.rate_limits.clone();
    app_config.metrics = observability.metrics.filter(|_| cfg.metrics_on_main_port);
    app_config.trace_context = observability.trace_context;
    app_config.saml_experimental = cfg.saml_experimental;
    app_config.domain_verification_resolvers = cfg.domain_verification_resolvers.clone();
    // Shown to console administrators only (`GET /api/admin/v1/system/info`).
    app_config.server_version = Some(env!("CARGO_PKG_VERSION").to_owned());
    // The environment admin client is read-only through the admin API (ADM-13).
    app_config.environment_admin_client_id = cfg.admin_client.as_ref().map(|s| s.id().to_owned());
    let outbound = outbound_client(cfg, &mut app_config)?;

    let bootstrap = BootstrapService {
        storage: Arc::clone(&storage),
        clock: Arc::clone(&clock),
        kek: Arc::clone(&kek),
        hasher: Arc::clone(&hasher),
        policy,
        public_url: cfg.public_url.clone(),
    };
    match bootstrap
        .ensure_installed()
        .await
        .context("failed to install")?
    {
        InstallResult::Installed { setup_url } => announce_setup_url(&setup_url, cfg.log_format),
        InstallResult::AlreadyInstalled => tracing::info!("installation found"),
    }
    // The console client follows the public URL (created or updated, audited).
    bootstrap
        .ensure_console_client(&cfg.public_url)
        .await
        .context("failed to reconcile the console client")?;
    // The environment-provided admin client (DX-02): created, reconciled or rotated before the
    // listener binds; a refusal stops startup. Without it the setup link is the only way in.
    if let Some(source) = &cfg.admin_client {
        crate::admin_client::ensure(&bootstrap, source).await?;
    }
    // Seed on start (DX-01): before the signing keys, so seeded tenants get a key for every
    // enabled algorithm below; any failure stops startup before the listener binds.
    let mut items = extra_seed;
    if let Some(path) = &cfg.seed {
        items.extend(crate::seed::load(path).context("seed failed")?);
    }
    if !items.is_empty() {
        run_seed(cfg, &storage, &kek, &clock, &outbound, &hasher, items).await?;
    }
    let rotation = KeyRotationService {
        storage: Arc::clone(&storage),
        kek: Arc::clone(&kek),
        clock: Arc::clone(&clock),
        policy: cfg.rotation,
    };
    let generated = ensure_signing_keys(&rotation).await?;
    if generated > 0 {
        tracing::info!(keys = generated, "generated missing signing keys");
    }

    let domain_txt = HickoryTxtLookup::new(&cfg.domain_verification_resolvers)
        .context("invalid configuration: domain_verification_resolvers")?;
    let deps = AppDeps {
        storage: Arc::clone(&storage),
        clock: Arc::clone(&clock),
        hasher,
        breach: breach_checker_with(cfg.breach_check.clone(), outbound),
        kek: Arc::clone(&kek),
        domain_txt: Arc::new(domain_txt),
    };
    let public_url = app_config.public_url.clone();
    let state = AppState::new_with_limiter(app_config, deps, limiter)
        .context("failed to build the application")?;
    // Logouts wake the worker through the state's Notify; deliveries go through the state's
    // outbound client (no second client).
    let logout_worker = LogoutDeliveryWorker::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
        Arc::clone(&kek),
        public_url,
        state.outbound_arc(),
        state.logout_wake(),
    );
    // Webhook deliveries: leased claims (no double delivery across nodes), sent through the
    // state's single outbound client.
    let webhook_worker = WebhookDeliveryWorker::new(
        Arc::clone(&storage),
        Arc::clone(&clock),
        Arc::clone(&kek),
        state.outbound_arc(),
    );
    let workers: Vec<Box<dyn BackgroundWorker>> =
        vec![Box::new(logout_worker), Box::new(webhook_worker)];
    let app = anvil_web::router(state.clone());
    Ok(Started {
        app,
        storage,
        clock,
        kek,
        lock,
        state,
        workers,
        dev_mailbox,
    })
}

/// Applies seed items on the server's opened storage with its KEK, clock, outbound client and
/// password hasher (the CLI's `ConfigService` builder and import service; no second wiring).
/// Logs one summary line. Errors carry the context "seed failed".
pub(crate) async fn run_seed(
    cfg: &Config,
    storage: &Arc<dyn Storage>,
    kek: &Arc<Kek>,
    clock: &Arc<dyn Clock>,
    outbound: &Arc<OutboundClient>,
    hasher: &Arc<dyn PasswordHasher>,
    items: Vec<crate::seed::SeedItem>,
) -> anyhow::Result<()> {
    let config_service = crate::tenant_config::config_service(
        cfg,
        Arc::clone(storage),
        Arc::clone(kek),
        Arc::clone(clock),
        Arc::clone(outbound),
    )
    .context("seed failed")?;
    let importer = crate::users_import::import_service(
        cfg,
        Arc::clone(storage),
        Arc::clone(hasher),
        Arc::clone(clock),
    );
    let node_id = format!("node-{}", uuid::Uuid::now_v7().simple());
    let ctx = crate::seed::SeedContext {
        config_service: &config_service,
        importer: &importer,
        storage: storage.as_ref(),
        clock: clock.as_ref(),
        node_id: &node_id,
    };
    let report = crate::seed::apply(&ctx, items)
        .await
        .context("seed failed")?;
    tracing::info!("{report}");
    Ok(())
}

/// The SSRF-guarded outbound client from the installation config: the one place that turns
/// `outbound_*` settings into an [`OutboundClient`] (`serve` and the `tenant` CLI both call it).
///
/// `app_config.insecure_http` must already be set: `dev_mode()` reads it. An explicit
/// `outbound_allow_cidrs` list (even an empty one) replaces the dev-mode loopback default; plain
/// http (to allow-listed destinations only) follows development mode, including
/// `insecure_http` setups. The resulting policy is left in `app_config.outbound`.
pub(crate) fn outbound_client(
    cfg: &Config,
    app_config: &mut AppConfig,
) -> anyhow::Result<Arc<OutboundClient>> {
    if let Some(cidrs) = &cfg.outbound_allow_cidrs {
        app_config.outbound.allow_cidrs = cidrs.clone();
    }
    app_config.outbound.extra_ca_pem = cfg.outbound_ca_pem.clone();
    app_config.outbound.allow_http = app_config.dev_mode();
    Ok(Arc::new(
        OutboundClient::new(&app_config.outbound)
            .context("failed to build the outbound HTTP client")?,
    ))
}

/// The one deliberate place a setup token is logged: the operator needs it to create the first
/// administrator. With JSON logs it is also printed as a plain line on stdout, so scripts can
/// grep `Setup URL:` from either stream.
fn announce_setup_url(url: &SecretString, format: LogFormat) {
    tracing::info!("installed; open the setup URL within 1 hour to create the first administrator");
    tracing::info!("Setup URL: {}", url.expose_secret());
    if format == LogFormat::Json {
        println!("Setup URL: {}", url.expose_secret());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CliOverrides, Layers};
    use figment::value::{Dict, Value};

    fn config(env: &[(&str, &str)]) -> Config {
        let env: Dict = env
            .iter()
            .map(|(k, v)| ((*k).to_owned(), Value::from((*v).to_owned())))
            .collect();
        let layers = Layers::new(&CliOverrides::default(), env, None).expect("layers");
        Config::resolve(layers.raw().expect("raw")).expect("config")
    }

    fn app_config(cfg: &Config) -> AppConfig {
        let mut app_config = AppConfig::new(cfg.public_url.clone());
        app_config.insecure_http = cfg.insecure_http;
        app_config
    }

    #[test]
    fn outbound_client_in_dev_mode_uses_the_explicit_allow_list_and_plain_http() {
        let cfg = config(&[
            ("public_url", "http://localhost:8080"),
            ("outbound_allow_cidrs", "10.1.0.0/16"),
        ]);
        let mut app = app_config(&cfg);
        assert!(app.dev_mode());
        let client = outbound_client(&cfg, &mut app);
        assert!(client.is_ok());
        assert_eq!(
            app.outbound.allow_cidrs,
            vec!["10.1.0.0/16".parse::<ipnet::IpNet>().expect("cidr")],
            "an explicit list replaces the loopback default"
        );
        assert!(app.outbound.allow_http);
    }

    #[test]
    fn outbound_client_in_production_keeps_https_only_and_no_allow_list() {
        let cfg = config(&[("public_url", "https://id.example.com")]);
        let mut app = app_config(&cfg);
        assert!(!app.dev_mode());
        let client = outbound_client(&cfg, &mut app);
        assert!(client.is_ok());
        assert!(app.outbound.allow_cidrs.is_empty());
        assert!(!app.outbound.allow_http);
        assert!(app.outbound.extra_ca_pem.is_none());
    }
}
