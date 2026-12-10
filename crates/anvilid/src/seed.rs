//! Seed on start (DX-01): tenant configuration documents and user files applied before the
//! listener binds, so a fresh instance comes up with its tenants, clients and test users.
//!
//! `seed` (`ANVILID_SEED`) names a file or a directory:
//!
//! - `*.yaml` / `*.yml`: a tenant configuration document (docs/CONFIG-YAML.md), read with the
//!   CLI's [`tenant_config::read_document`] (secret references `{env: …}` / `{file: …}`
//!   resolved) and applied with [`tenant_config::apply_document`] (no prune, no dry run);
//! - `<slug>.ndjson` / `<slug>.users.ndjson`: users for tenant `<slug>` in the import format
//!   (docs/IMPORT-EXPORT.md), imported with [`users_import::import_reader`] without `--update`;
//! - in a directory, documentation (`*.md`) and dotfiles are skipped; any other entry is an
//!   error naming it. Documents are applied first, then user files, each sorted by file name.
//!
//! There is no second implementation: the CLI's own reading, apply and import functions are
//! called. Idempotent: applying the same seed again plans nothing and imports every user as
//! `unchanged`. Every failure (an invalid document, a rejected user record, an unknown file, a
//! confidential client without a secret) stops startup; rejected records are reported by line
//! number and reason code only, never by contents. Conflicting users (an existing user with
//! other data) are only logged as warnings.
//!
//! Seeding runs under the job lease `seed`, so several nodes sharing one Postgres database
//! never seed concurrently.
//!
//! In-memory items (used by `anvilid dev`) go through the same [`apply`].

use std::io::Cursor;
use std::path::Path;
use std::time::Duration;

use anvil_core::model::{ClientAuthMethod, ClientType, SecretInput, TenantConfigDocument};
use anvil_core::ports::{Clock, Storage};
use anvil_core::service::config::ConfigService;
use anvil_core::service::user_import::UserImportService;
use anyhow::{Context, bail};

use crate::tenant_config;
use crate::users_import::{self, ImportOptions};

/// The job lease name of seeding (string job names; no migration needed).
pub(crate) const SEED_LEASE: &str = "seed";
/// How long a node holds the seed lease at most (renewed implicitly by finishing earlier).
const LEASE_TTL: time::Duration = time::Duration::minutes(10);
/// How long startup waits for another node's seed lease before giving up.
const LEASE_WAIT: Duration = Duration::from_secs(120);
/// Pause between lease attempts.
const LEASE_RETRY: Duration = Duration::from_millis(250);

/// One unit of a seed.
#[derive(Debug)]
pub(crate) enum SeedItem {
    /// A tenant configuration document (secret references already resolved).
    Config {
        origin: String,
        document: Box<TenantConfigDocument>,
    },
    /// NDJSON user records for one tenant.
    Users {
        origin: String,
        tenant: String,
        ndjson: Vec<u8>,
    },
}

/// What a seed file is, by name.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Kind {
    Yaml,
    Users(String),
    Skip,
}

/// Classifies a file name. `Err` names the file.
fn classify(name: &str, in_dir: bool) -> anyhow::Result<Kind> {
    if in_dir && (name.starts_with('.') || name.ends_with(".md")) {
        return Ok(Kind::Skip);
    }
    if name.ends_with(".yaml") || name.ends_with(".yml") {
        return Ok(Kind::Yaml);
    }
    let slug = name
        .strip_suffix(".users.ndjson")
        .or_else(|| name.strip_suffix(".ndjson"));
    match slug {
        Some(slug) if !slug.is_empty() => Ok(Kind::Users(slug.to_owned())),
        _ => bail!(
            "seed: unexpected file {name}: a seed holds tenant documents (*.yaml, *.yml) and user \
             files (<tenant-slug>.ndjson or <tenant-slug>.users.ndjson)"
        ),
    }
}

fn read_item(path: &Path, kind: Kind) -> anyhow::Result<Option<SeedItem>> {
    let origin = path.display().to_string();
    Ok(match kind {
        Kind::Skip => None,
        Kind::Yaml => {
            let document =
                tenant_config::read_document(path).with_context(|| format!("seed: {origin}"))?;
            Some(SeedItem::Config {
                origin,
                document: Box::new(document),
            })
        }
        Kind::Users(tenant) => {
            let ndjson =
                std::fs::read(path).with_context(|| format!("seed: failed to read {origin}"))?;
            Some(SeedItem::Users {
                origin,
                tenant,
                ndjson,
            })
        }
    })
}

/// Loads a seed file or directory: documents first, then user files, each sorted by file name.
pub(crate) fn load(path: &Path) -> anyhow::Result<Vec<SeedItem>> {
    let meta = std::fs::metadata(path)
        .with_context(|| format!("seed: failed to read {}", path.display()))?;
    if !meta.is_dir() {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .with_context(|| format!("seed: unexpected file {}", path.display()))?;
        let kind = classify(name, false)?;
        return Ok(read_item(path, kind)?.into_iter().collect());
    }
    let mut yaml = Vec::new();
    let mut users = Vec::new();
    let entries = std::fs::read_dir(path)
        .with_context(|| format!("seed: failed to read {}", path.display()))?;
    for entry in entries {
        let entry = entry.with_context(|| format!("seed: failed to read {}", path.display()))?;
        let file = entry.path();
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            bail!("seed: unexpected file {}", file.display());
        };
        let kind = classify(name, true)?;
        if kind == Kind::Skip {
            continue;
        }
        if !file.is_file() {
            bail!("seed: unexpected entry {} (not a file)", file.display());
        }
        match kind {
            Kind::Yaml => yaml.push((name.to_owned(), file, kind)),
            Kind::Users(_) => users.push((name.to_owned(), file, kind)),
            Kind::Skip => {}
        }
    }
    yaml.sort_by(|a, b| a.0.cmp(&b.0));
    users.sort_by(|a, b| a.0.cmp(&b.0));
    let mut items = Vec::with_capacity(yaml.len() + users.len());
    for (_, file, kind) in yaml.into_iter().chain(users) {
        items.extend(read_item(&file, kind)?);
    }
    Ok(items)
}

/// Seeded confidential clients with a secret-based method must carry their secret (`{env}`,
/// `{file}` or `{value}`): a generated secret would have to be printed, and a seed never prints
/// secrets. Checked for every item before anything is written.
fn check_secrets(items: &[SeedItem]) -> anyhow::Result<()> {
    for item in items {
        let SeedItem::Config { origin, document } = item else {
            continue;
        };
        for client in &document.clients {
            let secret_based = matches!(
                client.auth_method,
                ClientAuthMethod::ClientSecretBasic | ClientAuthMethod::ClientSecretPost
            );
            if client.client_type == ClientType::Confidential
                && secret_based
                && !matches!(client.secret, Some(SecretInput::Inline { .. }))
            {
                bail!(
                    "seed: {origin}: client {}: seeded confidential clients need a secret: use \
                     {{env: NAME}}, {{file: path}} or {{value: ...}}",
                    client.client_id
                );
            }
        }
    }
    Ok(())
}

/// What [`apply`] needs: the server's services on its opened storage.
pub(crate) struct SeedContext<'a> {
    pub(crate) config_service: &'a ConfigService,
    pub(crate) importer: &'a UserImportService,
    pub(crate) storage: &'a dyn Storage,
    pub(crate) clock: &'a dyn Clock,
    /// The seed lease owner (unique per process).
    pub(crate) node_id: &'a str,
}

/// Counts for the one seed log line.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SeedReport {
    pub(crate) documents: usize,
    pub(crate) changes: usize,
    pub(crate) users_created: u64,
    pub(crate) users_unchanged: u64,
    pub(crate) users_conflict: u64,
}

impl SeedReport {
    pub(crate) fn users(&self) -> u64 {
        self.users_created + self.users_unchanged + self.users_conflict
    }
}

impl std::fmt::Display for SeedReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "seed: {} documents ({} changes), {} users ({} created, {} unchanged, {} conflict)",
            self.documents,
            self.changes,
            self.users(),
            self.users_created,
            self.users_unchanged,
            self.users_conflict
        )
    }
}

/// Takes the seed lease, waiting up to [`LEASE_WAIT`] for another node to finish.
async fn take_lease(ctx: &SeedContext<'_>) -> anyhow::Result<()> {
    let deadline = tokio::time::Instant::now() + LEASE_WAIT;
    loop {
        let now = ctx.clock.now();
        let taken = ctx
            .storage
            .jobs()
            .try_lease(SEED_LEASE, ctx.node_id, now + LEASE_TTL, now)
            .await
            .context("seed: failed to take the job lease `seed`")?;
        if taken {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            bail!(
                "seed: another node holds the job lease `seed` (seeding in progress); try again \
                 when it has finished"
            );
        }
        tokio::time::sleep(LEASE_RETRY).await;
    }
}

/// Applies the items in order under the seed lease. Any failure stops at that item.
pub(crate) async fn apply(
    ctx: &SeedContext<'_>,
    items: Vec<SeedItem>,
) -> anyhow::Result<SeedReport> {
    check_secrets(&items)?;
    take_lease(ctx).await?;
    let result = apply_items(ctx, items).await;
    if let Err(e) = ctx.storage.jobs().release(SEED_LEASE, ctx.node_id).await {
        // The lease expires on its own.
        tracing::warn!(error = %e, "failed to release the seed lease");
    }
    result
}

async fn apply_items(ctx: &SeedContext<'_>, items: Vec<SeedItem>) -> anyhow::Result<SeedReport> {
    let mut report = SeedReport::default();
    for item in items {
        match item {
            SeedItem::Config { origin, document } => {
                let outcome =
                    tenant_config::apply_document(ctx.config_service, &document, false, false)
                        .await
                        .with_context(|| format!("seed: {origin}"))?;
                if !outcome.generated.is_empty() {
                    // Unreachable after check_secrets; a safety net so no secret is ever
                    // generated (and lost) by a seed.
                    bail!(
                        "seed: {origin}: the server had to generate {} secret(s); give every \
                         secret in the document",
                        outcome.generated.len()
                    );
                }
                report.documents += 1;
                report.changes += outcome.plan.creates.len() + outcome.plan.updates.len();
            }
            SeedItem::Users {
                origin,
                tenant,
                ndjson,
            } => {
                let summary = users_import::import_reader(
                    ctx.importer,
                    &tenant,
                    Cursor::new(ndjson),
                    ImportOptions {
                        dry_run: false,
                        update: false,
                        source: Some("seed"),
                    },
                )
                .await
                .with_context(|| format!("seed: {origin}"))?;
                if !summary.rejected.is_empty() {
                    let lines = summary
                        .rejected
                        .iter()
                        .map(|(line, reason)| format!("line {line}: {}", reason.as_str()))
                        .collect::<Vec<_>>()
                        .join(", ");
                    bail!(
                        "seed: {origin}: {} user record(s) rejected ({lines}); see \
                         docs/IMPORT-EXPORT.md for the reason codes",
                        summary.rejected.len()
                    );
                }
                for line in &summary.conflicts {
                    tracing::warn!(
                        file = %origin,
                        line,
                        "seed: an existing user has different data; it was left unchanged"
                    );
                }
                report.users_created += summary.counts.created;
                report.users_unchanged += summary.counts.unchanged;
                report.users_conflict += summary.counts.conflict;
            }
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const DOC: &str =
        "version: 1\nkind: TenantConfig\ntenant:\n  slug: {slug}\n  display_name: X\n";

    fn temp_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "anvilid-seed-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn origins(items: &[SeedItem]) -> Vec<String> {
        items
            .iter()
            .map(|i| {
                let (SeedItem::Config { origin, .. } | SeedItem::Users { origin, .. }) = i;
                Path::new(origin)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default()
                    .to_owned()
            })
            .collect()
    }

    #[test]
    fn load_orders_documents_before_users_each_sorted() {
        let dir = temp_dir();
        for (name, text) in [
            ("b.users.ndjson", "{}\n".to_owned()),
            ("z.yaml", DOC.replace("{slug}", "z")),
            ("a.ndjson", "{}\n".to_owned()),
            ("m.yml", DOC.replace("{slug}", "m")),
            ("README.md", "docs".to_owned()),
            (".gitkeep", String::new()),
        ] {
            std::fs::write(dir.join(name), text).expect("write");
        }
        let items = load(&dir).expect("load");
        assert_eq!(
            origins(&items),
            ["m.yml", "z.yaml", "a.ndjson", "b.users.ndjson"]
        );
        let tenants: Vec<_> = items
            .iter()
            .filter_map(|i| match i {
                SeedItem::Users { tenant, .. } => Some(tenant.as_str()),
                SeedItem::Config { .. } => None,
            })
            .collect();
        assert_eq!(tenants, ["a", "b"]);

        // A single file works as well.
        let single = load(&dir.join("a.ndjson")).expect("single");
        assert_eq!(origins(&single), ["a.ndjson"]);
        let single = load(&dir.join("z.yaml")).expect("single");
        assert!(
            matches!(&single[..], [SeedItem::Config { document, .. }] if document.tenant.slug == "z")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_rejects_unknown_files_by_name() {
        let dir = temp_dir();
        std::fs::write(dir.join("notes.txt"), "x").expect("write");
        let err = load(&dir).unwrap_err().to_string();
        assert!(err.contains("notes.txt"), "{err}");
        let err = load(&dir.join("notes.txt")).unwrap_err().to_string();
        assert!(err.contains("notes.txt"), "{err}");
        std::fs::remove_file(dir.join("notes.txt")).expect("rm");
        std::fs::write(dir.join(".ndjson"), "x").expect("write");
        assert!(load(&dir).is_ok(), "dotfiles are skipped");
        let err = load(&dir.join(".ndjson")).unwrap_err().to_string();
        assert!(err.contains(".ndjson"), "{err}");
        std::fs::create_dir(dir.join("nested.yaml")).expect("mkdir");
        let err = load(&dir).unwrap_err().to_string();
        assert!(err.contains("nested.yaml"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_names_the_file_of_an_invalid_document() {
        let dir = temp_dir();
        std::fs::write(dir.join("broken.yaml"), "version: [unclosed").expect("write");
        let err = format!("{:#}", load(&dir).unwrap_err());
        assert!(err.contains("broken.yaml"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn doc_with_client(secret: serde_json::Value, auth: &str, kind: &str) -> SeedItem {
        let mut client = serde_json::json!({
            "client_id": "app",
            "name": "App",
            "client_type": kind,
            "application_type": "web",
            "auth_method": auth,
            "redirect_uris": ["http://localhost:3000/callback"],
        });
        if !secret.is_null() {
            client["secret"] = secret;
        }
        let document: TenantConfigDocument = serde_json::from_value(serde_json::json!({
            "version": 1,
            "kind": "TenantConfig",
            "tenant": {"slug": "default", "display_name": "Default"},
            "clients": [client],
        }))
        .expect("document");
        SeedItem::Config {
            origin: "seed/app.yaml".into(),
            document: Box::new(document),
        }
    }

    #[test]
    fn confidential_clients_need_a_provided_secret() {
        for secret in [
            serde_json::Value::Null,
            serde_json::json!({"configured": true}),
            serde_json::json!({"configured": false}),
        ] {
            let item = doc_with_client(secret.clone(), "client_secret_basic", "confidential");
            let err = check_secrets(&[item]).unwrap_err().to_string();
            assert!(
                err.contains("seeded confidential clients need a secret")
                    && err.contains("client app")
                    && err.contains("seed/app.yaml"),
                "{secret}: {err}"
            );
        }
        let post = doc_with_client(
            serde_json::Value::Null,
            "client_secret_post",
            "confidential",
        );
        assert!(check_secrets(&[post]).is_err());
        let ok = doc_with_client(
            serde_json::json!({"value": "a-test-secret"}),
            "client_secret_basic",
            "confidential",
        );
        assert!(check_secrets(&[ok]).is_ok());
        let public = doc_with_client(serde_json::Value::Null, "none", "public");
        assert!(check_secrets(&[public]).is_ok());
    }

    #[test]
    fn report_line_lists_counts() {
        let r = SeedReport {
            documents: 1,
            changes: 0,
            users_created: 0,
            users_unchanged: 1,
            users_conflict: 0,
        };
        assert_eq!(
            r.to_string(),
            "seed: 1 documents (0 changes), 1 users (0 created, 1 unchanged, 0 conflict)"
        );
    }
}
