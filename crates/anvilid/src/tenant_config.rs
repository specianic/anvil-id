//! `anvilid tenant export|plan|apply`: declarative tenant configuration as YAML (ADM-06, ADM-07).
//!
//! The commands open the database with the server's configuration (next to a running server, no
//! migrations, like `keys rotate`) and call the same `ConfigService` as the admin API; there is
//! no HTTP involved. YAML is converted to and from the JSON document with serde-saphyr.
//!
//! The same [`config_service`] builder and [`apply_document`] call serve startup seeding, which
//! applies documents on the server's already opened storage. There is one implementation of the
//! service wiring, the document reading and the apply call.
//!
//! Secret fields accept, besides `{configured: true|false}` and `{value: "…"}`, references that
//! are resolved by the operator side (this CLI and startup seeding, from the operator's
//! environment and files) before the document reaches the service; they are never resolved over
//! the admin API:
//!
//! - `{env: NAME}`: the value of the environment variable `NAME` (must be set and non-empty);
//! - `{file: path}`: the contents of the file, without one trailing newline; a relative path is
//!   relative to the document's directory.
//!
//! Logos (`branding[].logo`, `organizations[].branding.logo`) accept `{file: path}` as well: the
//! image file (relative to the document's directory, at most 256 KiB, checked before it is read)
//! is inlined as `{data: <base64>}`; the server then checks it like an upload.
//!
//! `apply` prints the plan first and applies only with `--yes` or after an interactive
//! confirmation (refused when stdin is not a terminal). Deletions need `--prune`. Secrets the
//! server generates (new clients and webhooks without a secret) are printed once.

use std::io::{BufRead as _, IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anvil_core::clock::SystemClock;
use anvil_core::model::{AuditActor, RequestContext, Scope, TenantConfigDocument};
use anvil_core::oauth::redirect::validate_redirect_uri;
use anvil_core::policy::branding::MAX_LOGO_BYTES;
use anvil_core::ports::{Clock, Storage};
use anvil_core::service::admin_scope::ADMIN_WRITE;
use anvil_core::service::attribute::AttributeService;
use anvil_core::service::branding::BrandingService;
use anvil_core::service::client::ClientService;
use anvil_core::service::config::{ApplyOutcome, ApplyRequest, ConfigError, ConfigService, render};
use anvil_core::service::connection::ConnectionService;
use anvil_core::service::mail_settings::MailSettingsService;
use anvil_core::service::org_domain::OrgDomainService;
use anvil_core::service::organization::OrgService;
use anvil_core::service::role::RoleService;
use anvil_core::service::tenant::TenantService;
use anvil_core::service::webhook::WebhookService;
use anvil_jose::Kek;
use anvil_jose::encoding::b64std;
use anvil_web::adapters::OutboundClient;
use anvil_web::adapters::attribute_schema::JsonSchemaCheck;
use anvil_web::adapters::dns_txt::HickoryTxtLookup;
use anvil_web::adapters::upstream::UpstreamHttp;
use anvil_web::config::AppConfig;
use anyhow::{Context, bail};
use secrecy::ExposeSecret as _;
use serde_json::Value;

use crate::config::{CliOverrides, Config};
use crate::startup;

/// `tenant export` arguments.
#[derive(Debug, clap::Args)]
pub struct ExportArgs {
    #[command(flatten)]
    pub config: CliOverrides,

    /// Slug of the tenant to export.
    #[arg(value_name = "SLUG")]
    pub slug: String,

    /// Write the YAML document to this file instead of stdout.
    #[arg(short = 'o', long, value_name = "FILE")]
    pub output: Option<PathBuf>,
}

/// `tenant plan` arguments.
#[derive(Debug, clap::Args)]
pub struct PlanArgs {
    #[command(flatten)]
    pub config: CliOverrides,

    /// The YAML document (`-` for stdin).
    #[arg(short = 'f', long = "file", value_name = "FILE")]
    pub file: PathBuf,
}

/// `tenant apply` arguments.
#[derive(Debug, clap::Args)]
pub struct ApplyArgs {
    #[command(flatten)]
    pub config: CliOverrides,

    /// The YAML document (`-` for stdin; then --yes is required).
    #[arg(short = 'f', long = "file", value_name = "FILE")]
    pub file: PathBuf,

    /// Also delete what the document no longer lists (clients, connections, roles, ...).
    #[arg(long)]
    pub prune: bool,

    /// Apply without asking for confirmation.
    #[arg(long)]
    pub yes: bool,
}

/// The services the admin API uses, on the CLI's storage and KEK.
async fn service(cfg: &Config) -> anyhow::Result<ConfigService> {
    let (storage, kek) = startup::open_for_cli(cfg).await?;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    // The webhook URL policy of the server: the same outbound settings as `serve`.
    let mut app_config = AppConfig::new(cfg.public_url.clone());
    // `insecure_http` first: `outbound_client` reads development mode from it.
    app_config.insecure_http = cfg.insecure_http;
    let outbound = startup::outbound_client(cfg, &mut app_config)?;
    config_service(cfg, storage, Arc::new(kek), clock, outbound)
}

/// The one `ConfigService` builder, used by the CLI (`tenant export|plan|apply`) and by startup
/// seeding on the server's already opened storage, KEK, clock and outbound client. The mail rule
/// is [`Config::installation_mail`] (an SMTP URL or the development mailbox).
pub(crate) fn config_service(
    cfg: &Config,
    storage: Arc<dyn Storage>,
    kek: Arc<Kek>,
    clock: Arc<dyn Clock>,
    outbound: Arc<OutboundClient>,
) -> anyhow::Result<ConfigService> {
    let mut app_config = AppConfig::new(cfg.public_url.clone());
    app_config.insecure_http = cfg.insecure_http;
    Ok(ConfigService {
        tenants: TenantService {
            storage: Arc::clone(&storage),
            clock: Arc::clone(&clock),
            kek: Arc::clone(&kek),
        },
        clients: ClientService {
            storage: Arc::clone(&storage),
            clock: Arc::clone(&clock),
            redirect_validator: validate_redirect_uri,
            // A document never writes the environment admin client (ADM-13).
            environment_client_id: cfg.admin_client.as_ref().map(|s| s.id().to_owned()),
        },
        connections: ConnectionService {
            storage: Arc::clone(&storage),
            clock: Arc::clone(&clock),
            kek: Arc::clone(&kek),
            // SAML organization connections follow the operator flag, as in the admin API.
            saml_enabled: cfg.saml_experimental,
            saml_xml: None,
            // Enabling a generic OIDC connection checks its issuer like the admin API does.
            upstream: Some(Arc::new(UpstreamHttp::new(Arc::clone(&outbound)))),
        },
        branding: BrandingService {
            storage: Arc::clone(&storage),
            clock: Arc::clone(&clock),
        },
        roles: RoleService {
            storage: Arc::clone(&storage),
            clock: Arc::clone(&clock),
        },
        attributes: AttributeService {
            storage: Arc::clone(&storage),
            clock: Arc::clone(&clock),
            check: Arc::new(JsonSchemaCheck::new()),
        },
        webhooks: WebhookService {
            storage: Arc::clone(&storage),
            kek: Arc::clone(&kek),
            clock: Arc::clone(&clock),
            url_check: outbound,
        },
        orgs: OrgService {
            storage: Arc::clone(&storage),
            clock: Arc::clone(&clock),
        },
        // Domain claims only (a document never verifies a domain): the server's DNS resolvers.
        domains: OrgDomainService {
            storage: Arc::clone(&storage),
            clock: Arc::clone(&clock),
            lookup: Arc::new(
                HickoryTxtLookup::new(&cfg.domain_verification_resolvers)
                    .context("invalid configuration: domain_verification_resolvers")?,
            ),
        },
        mail: MailSettingsService {
            storage,
            clock,
            kek,
            checker: Arc::new(anvil_mail::TemplateChecker),
            tester: Arc::new(anvil_mail::LettreSmtpTester::default()),
        },
        installation_smtp: cfg.installation_mail(),
        dev_mode: app_config.dev_mode(),
    })
}

/// The header of an exported file.
fn header(slug: &str) -> String {
    format!(
        "# AnvilID tenant configuration (kind TenantConfig, version 1) of tenant `{slug}`.\n\
         # Generated by anvilid {}. Secrets are not exported: `{{configured: true}}` keeps the\n\
         # stored value. To set a secret write `{{value: ...}}`, `{{env: NAME}}` or\n\
         # `{{file: path}}` (references are resolved by the CLI and startup seeding). See\n\
         # docs/CONFIG-YAML.md.\n",
        env!("CARGO_PKG_VERSION")
    )
}

/// `anvilid tenant export`.
pub async fn export(cfg: &Config, args: &ExportArgs) -> anyhow::Result<()> {
    let service = service(cfg).await?;
    let doc = match service.export(&args.slug).await {
        Ok(doc) => doc,
        Err(anvil_core::error::CoreError::NotFound) => {
            bail!("tenant `{}` does not exist", args.slug)
        }
        Err(e) => return Err(e).context("export failed"),
    };
    let yaml = serde_saphyr::to_string(&doc).context("failed to write the YAML document")?;
    let text = format!("{}{yaml}", header(&args.slug));
    match &args.output {
        Some(path) => {
            std::fs::write(path, text)
                .with_context(|| format!("failed to write {}", path.display()))?;
            eprintln!("wrote tenant `{}` to {}", args.slug, path.display());
        }
        None => print!("{text}"),
    }
    Ok(())
}

/// A secret position of the document (the only places references are allowed).
fn secret_slots(doc: &mut Value) -> Vec<(String, &mut Value)> {
    let mut out = Vec::new();
    let Value::Object(map) = doc else {
        return out;
    };
    for (section, items) in map.iter_mut() {
        match (section.as_str(), items) {
            ("clients" | "connections" | "webhooks", Value::Array(items)) => {
                for (i, item) in items.iter_mut().enumerate() {
                    if let Some(slot) = item.get_mut("secret") {
                        out.push((format!("{section}[{i}].secret"), slot));
                    }
                }
            }
            ("organizations", Value::Array(orgs)) => {
                for (i, org) in orgs.iter_mut().enumerate() {
                    let Some(Value::Array(items)) = org.get_mut("connections") else {
                        continue;
                    };
                    for (j, item) in items.iter_mut().enumerate() {
                        if let Some(slot) = item.get_mut("secret") {
                            out.push((format!("organizations[{i}].connections[{j}].secret"), slot));
                        }
                    }
                }
            }
            ("smtp", smtp) => {
                if let Some(slot) = smtp.get_mut("password") {
                    out.push(("smtp.password".to_owned(), slot));
                }
            }
            _ => {}
        }
    }
    out
}

/// The logo positions of the document (the only places a logo `{file}` reference is resolved).
fn logo_slots(doc: &mut Value) -> Vec<(String, &mut Value)> {
    let mut out = Vec::new();
    let Value::Object(map) = doc else {
        return out;
    };
    for (section, items) in map.iter_mut() {
        match (section.as_str(), items) {
            ("branding", Value::Array(items)) => {
                for (i, item) in items.iter_mut().enumerate() {
                    if let Some(slot) = item.get_mut("logo") {
                        out.push((format!("branding[{i}].logo"), slot));
                    }
                }
            }
            ("organizations", Value::Array(orgs)) => {
                for (i, org) in orgs.iter_mut().enumerate() {
                    if let Some(slot) = org.get_mut("branding").and_then(|b| b.get_mut("logo")) {
                        out.push((format!("organizations[{i}].branding.logo"), slot));
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// Replaces `logo: {file: path}` by `{data: <base64>}`. The file size is checked before the file
/// is read (the server checks the image type and size again).
fn resolve_logo_files(doc: &mut Value, base: &Path) -> anyhow::Result<()> {
    for (path, slot) in logo_slots(doc) {
        let Some(file) = slot.as_object().and_then(|o| o.get("file")) else {
            continue;
        };
        if slot.as_object().is_some_and(|o| o.len() != 1) {
            bail!("{path}: a file reference has no other keys");
        }
        let file = file
            .as_str()
            .with_context(|| format!("{path}: file must be a path"))?;
        let full = base.join(file);
        let size = std::fs::metadata(&full)
            .with_context(|| format!("{path}: failed to read {}", full.display()))?
            .len();
        if size > MAX_LOGO_BYTES as u64 {
            bail!(
                "{path}: {} is larger than 256 KiB (the logo limit)",
                full.display()
            );
        }
        let mut bytes = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
        std::fs::File::open(&full)
            .and_then(|f| {
                std::io::Read::read_to_end(
                    &mut std::io::Read::take(f, MAX_LOGO_BYTES as u64 + 1),
                    &mut bytes,
                )
            })
            .with_context(|| format!("{path}: failed to read {}", full.display()))?;
        if bytes.len() > MAX_LOGO_BYTES {
            bail!(
                "{path}: {} is larger than 256 KiB (the logo limit)",
                full.display()
            );
        }
        *slot = serde_json::json!({ "data": b64std(&bytes) });
    }
    Ok(())
}

/// Strips one trailing newline (`\n` or `\r\n`) from file contents. The single implementation,
/// used by the CLI and startup seeding.
pub(crate) fn strip_newline(mut s: String) -> String {
    if s.ends_with('\n') {
        s.pop();
        if s.ends_with('\r') {
            s.pop();
        }
    }
    s
}

/// Replaces `{env: NAME}` and `{file: path}` secret references by `{value: …}`.
fn resolve_references(doc: &mut Value, base: &Path) -> anyhow::Result<()> {
    for (path, slot) in secret_slots(doc) {
        let Some(obj) = slot.as_object() else {
            continue;
        };
        let value = match (obj.get("env"), obj.get("file")) {
            (Some(_), Some(_)) => bail!("{path}: use either env or file, not both"),
            (Some(name), None) => {
                if obj.len() != 1 {
                    bail!("{path}: an env reference has no other keys");
                }
                let name = name
                    .as_str()
                    .with_context(|| format!("{path}: env must name a variable"))?;
                match std::env::var(name) {
                    Ok(v) if !v.is_empty() => v,
                    _ => bail!("{path}: environment variable {name} is not set or empty"),
                }
            }
            (None, Some(file)) => {
                if obj.len() != 1 {
                    bail!("{path}: a file reference has no other keys");
                }
                let file = file
                    .as_str()
                    .with_context(|| format!("{path}: file must be a path"))?;
                let full = base.join(file);
                let text = std::fs::read_to_string(&full)
                    .with_context(|| format!("{path}: failed to read {}", full.display()))?;
                let text = strip_newline(text);
                if text.is_empty() {
                    bail!("{path}: {} is empty", full.display());
                }
                text
            }
            (None, None) => continue,
        };
        *slot = serde_json::json!({ "value": value });
    }
    Ok(())
}

/// Reads a YAML document (or stdin for `-`) and resolves its secret references and logo files.
/// The single implementation, used by the CLI and startup seeding.
pub(crate) fn read_document(file: &Path) -> anyhow::Result<TenantConfigDocument> {
    let (text, base) = if file == Path::new("-") {
        let mut s = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut s)
            .context("failed to read the document from stdin")?;
        (s, PathBuf::from("."))
    } else {
        let text = std::fs::read_to_string(file)
            .with_context(|| format!("failed to read {}", file.display()))?;
        let base = file
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
        (text, base)
    };
    let mut value: Value = serde_saphyr::from_str(&text).context("the file is not valid YAML")?;
    resolve_references(&mut value, &base)?;
    resolve_logo_files(&mut value, &base)?;
    serde_json::from_value(value).context("the document does not match the TenantConfig schema")
}

/// Turns a `ConfigError` into an operator-facing error listing every issue. The single
/// implementation, used by the CLI and startup seeding.
pub(crate) fn report(e: ConfigError) -> anyhow::Error {
    match e {
        ConfigError::Invalid(issues) => {
            let mut msg = format!("the document is invalid ({} issue(s)):", issues.len());
            for i in issues {
                msg.push_str(&format!("\n  {}: {}", i.path, i.message));
            }
            anyhow::anyhow!(msg)
        }
        ConfigError::Core(e) => anyhow::Error::new(e).context("apply failed"),
    }
}

/// Plans (`dry_run`) or applies a document as the system actor with `admin:write`. The single
/// apply call, used by the CLI and startup seeding.
pub(crate) async fn apply_document(
    service: &ConfigService,
    doc: &TenantConfigDocument,
    prune: bool,
    dry_run: bool,
) -> anyhow::Result<ApplyOutcome> {
    let caller = Scope::parse(ADMIN_WRITE).context("admin scope")?;
    service
        .apply(ApplyRequest {
            actor: &AuditActor::system(),
            caller: &caller,
            document: doc,
            prune,
            dry_run,
            ctx: &RequestContext::system(),
        })
        .await
        .map_err(report)
}

/// `anvilid tenant plan`.
pub async fn plan(cfg: &Config, args: &PlanArgs) -> anyhow::Result<()> {
    let doc = read_document(&args.file)?;
    let service = service(cfg).await?;
    let outcome = apply_document(&service, &doc, false, true).await?;
    print!("{}", render(&outcome.plan));
    Ok(())
}

fn confirm() -> anyhow::Result<bool> {
    print!("Apply these changes? [y/N] ");
    std::io::stdout().flush().context("stdout")?;
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .context("failed to read the answer")?;
    Ok(matches!(line.trim(), "y" | "Y" | "yes" | "YES" | "Yes"))
}

/// `anvilid tenant apply`.
pub async fn apply(cfg: &Config, args: &ApplyArgs) -> anyhow::Result<()> {
    let doc = read_document(&args.file)?;
    let service = service(cfg).await?;
    let preview = apply_document(&service, &doc, args.prune, true).await?;
    let p = &preview.plan;
    print!("{}", render(p));
    let pending = !p.creates.is_empty() || !p.updates.is_empty();
    if !pending && (p.deletes.is_empty() || !args.prune) {
        if !p.deletes.is_empty() {
            println!("Nothing to apply without --prune.");
        }
        return Ok(());
    }
    if !args.yes {
        if args.file == Path::new("-") || !std::io::stdin().is_terminal() {
            bail!("refusing to apply without --yes (stdin is not an interactive terminal)");
        }
        if !confirm()? {
            println!("Not applied.");
            return Ok(());
        }
    }
    let outcome = apply_document(&service, &doc, args.prune, false).await?;
    let deletes = if outcome.pruned {
        outcome.plan.deletes.len()
    } else {
        0
    };
    if outcome.applied {
        println!(
            "Applied: {} created, {} updated, {deletes} deleted.",
            outcome.plan.creates.len(),
            outcome.plan.updates.len()
        );
    } else {
        println!("No changes.");
    }
    for g in &outcome.generated {
        let kind = serde_json::to_value(g.kind)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        println!(
            "Generated {} of {kind} {} (shown once, store it now): {}",
            g.field,
            g.key,
            g.value.expose_secret()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn references_resolve_at_secret_positions_only() {
        let dir = tempfile_dir();
        std::fs::write(dir.join("smtp.txt"), "from-file\n").expect("write");
        // PATH is set for every test process (the environment is never modified here).
        let var = "PATH";
        let path = std::env::var(var).expect("PATH is set");
        let mut doc = serde_json::json!({
            "clients": [{"secret": {"env": var}}, {"secret": {"configured": true}}],
            "connections": [{"secret": {"value": "inline"}}],
            "smtp": {"password": {"file": "smtp.txt"}},
            "attributes": [{"name": "x", "schema": {"env": "HOME"}}],
        });
        resolve_references(&mut doc, &dir).expect("resolve");
        assert_eq!(
            doc["clients"][0]["secret"],
            serde_json::json!({"value": path})
        );
        assert_eq!(
            doc["clients"][1]["secret"],
            serde_json::json!({"configured": true})
        );
        assert_eq!(
            doc["connections"][0]["secret"],
            serde_json::json!({"value": "inline"})
        );
        assert_eq!(
            doc["smtp"]["password"],
            serde_json::json!({"value": "from-file"})
        );
        // Not a secret position: left alone.
        assert_eq!(
            doc["attributes"][0]["schema"],
            serde_json::json!({"env": "HOME"})
        );

        let mut missing =
            serde_json::json!({"webhooks": [{"secret": {"env": "ANVILID_TEST_UNSET_VAR"}}]});
        let err = resolve_references(&mut missing, &dir)
            .unwrap_err()
            .to_string();
        assert!(err.contains("webhooks[0].secret"), "{err}");
        let mut both = serde_json::json!({"webhooks": [{"secret": {"env": var, "file": "x"}}]});
        assert!(resolve_references(&mut both, &dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn documented_example_is_a_valid_document() {
        let md = include_str!("../../../docs/CONFIG-YAML.md");
        let start = md.find("```yaml\n").expect("example") + "```yaml\n".len();
        let end = start + md[start..].find("```").expect("end of example");
        let mut value: Value = serde_saphyr::from_str(&md[start..end]).expect("example is YAML");
        for (_, slot) in secret_slots(&mut value) {
            if slot.get("env").is_some() || slot.get("file").is_some() {
                *slot = serde_json::json!({"value": "x"});
            }
        }
        let doc: TenantConfigDocument = serde_json::from_value(value).expect("example parses");
        assert_eq!(doc.tenant.slug, "acme");
        assert_eq!(doc.clients.len(), 1);
    }

    #[test]
    fn logo_files_are_inlined_at_logo_positions_only() {
        let dir = tempfile_dir();
        let png = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3];
        std::fs::write(dir.join("logo.png"), png).expect("write");
        std::fs::write(dir.join("big.png"), vec![0u8; MAX_LOGO_BYTES + 1]).expect("write");
        let mut doc = serde_json::json!({
            "branding": [{"logo": {"file": "logo.png"}}, {"logo": null}],
            "organizations": [{"slug": "o", "branding": {"logo": {"file": "logo.png"}},
                "connections": [{"secret": {"env": "PATH"}}]}],
            "attributes": [{"name": "x", "schema": {"file": "logo.png"}}],
        });
        resolve_logo_files(&mut doc, &dir).expect("resolve");
        let data = serde_json::json!({"data": b64std(&png)});
        assert_eq!(doc["branding"][0]["logo"], data);
        assert_eq!(doc["branding"][1]["logo"], Value::Null);
        assert_eq!(doc["organizations"][0]["branding"]["logo"], data);
        assert_eq!(
            doc["attributes"][0]["schema"],
            serde_json::json!({"file": "logo.png"})
        );
        // Org connection secrets are secret positions.
        resolve_references(&mut doc, &dir).expect("resolve");
        assert!(
            doc["organizations"][0]["connections"][0]["secret"]
                .get("value")
                .is_some()
        );

        let mut missing = serde_json::json!({"branding": [{"logo": {"file": "nope.png"}}]});
        let err = resolve_logo_files(&mut missing, &dir)
            .unwrap_err()
            .to_string();
        assert!(err.contains("branding[0].logo"), "{err}");
        let mut big =
            serde_json::json!({"organizations": [{"branding": {"logo": {"file": "big.png"}}}]});
        let err = resolve_logo_files(&mut big, &dir).unwrap_err().to_string();
        assert!(
            err.contains("organizations[0].branding.logo") && err.contains("256 KiB"),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn one_trailing_newline_is_stripped() {
        assert_eq!(strip_newline("a\n".into()), "a");
        assert_eq!(strip_newline("a\r\n".into()), "a");
        assert_eq!(strip_newline("a\n\n".into()), "a\n");
        assert_eq!(strip_newline("a".into()), "a");
    }

    fn tempfile_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "anvilid-tenant-config-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }
}
