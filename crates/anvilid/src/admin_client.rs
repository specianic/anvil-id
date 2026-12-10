//! The environment-provided admin client (`admin_client_id` with `admin_client_secret` or
//! `admin_client_secret_file`): a confidential client-credentials client of the system tenant,
//! created or reconciled on every start before the listener binds, so automation (CI, scripts)
//! reaches the admin API without the interactive setup link.
//!
//! Errors name the configuration key (and the file path), never the secret.

use std::path::Path;

use anvil_core::error::CoreError;
use anvil_core::service::bootstrap::{AutomationOutcome, BootstrapService};
use anyhow::Context as _;
use secrecy::SecretString;

use crate::config::AdminClientSource;
use crate::tenant_config::strip_newline;

/// The configuration key that carries the secret for `source`.
fn secret_key(source: &AdminClientSource) -> &'static str {
    match source {
        AdminClientSource::Inline { .. } => "admin_client_secret",
        AdminClientSource::File { .. } => "admin_client_secret_file",
    }
}

/// The client id and secret, reading `admin_client_secret_file` when configured (one trailing
/// newline is stripped). A read error names the key and the path, never the contents.
pub(crate) fn resolve(source: &AdminClientSource) -> anyhow::Result<(String, SecretString)> {
    let secret = match source {
        AdminClientSource::Inline { secret, .. } => secret.clone(),
        AdminClientSource::File { path, .. } => read_secret_file(path)?,
    };
    Ok((source.id().to_owned(), secret))
}

fn read_secret_file(path: &Path) -> anyhow::Result<SecretString> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        anyhow::anyhow!(
            "invalid configuration: admin_client_secret_file: cannot read {}: {}",
            path.display(),
            e.kind()
        )
    })?;
    Ok(SecretString::from(strip_newline(text)))
}

/// Maps a refusal of the core reconcile to an error naming the configuration key.
fn config_error(source: &AdminClientSource, err: &CoreError) -> anyhow::Error {
    let key = match err {
        CoreError::Validation { field, .. } if field.contains("secret") => secret_key(source),
        CoreError::Validation { .. } | CoreError::Conflict(_) => "admin_client_id",
        other => {
            return anyhow::anyhow!("failed to reconcile the admin client: {other}");
        }
    };
    anyhow::anyhow!("invalid configuration: {key}: {}", err.description())
}

/// Creates or reconciles the admin client. Any refusal (short secret, the console id, an id owned
/// by a differently shaped client) is an error, so startup stops before the listener binds.
pub(crate) async fn ensure(
    bootstrap: &BootstrapService,
    source: &AdminClientSource,
) -> anyhow::Result<()> {
    let (id, secret) = resolve(source)?;
    let outcome = bootstrap
        .ensure_automation_client(&id, &secret)
        .await
        .map_err(|e| config_error(source, &e))
        .context("failed to provision the admin client")?;
    let what = match outcome {
        AutomationOutcome::Created => "created",
        AutomationOutcome::Unchanged => "unchanged",
        AutomationOutcome::Rotated => "secret rotated",
        AutomationOutcome::Reconciled => "reconciled",
    };
    tracing::info!(client_id = %id, "admin client {id}: {what}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret as _;

    #[test]
    fn secret_file_strips_one_trailing_newline() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        std::fs::write(&path, "abc\n").unwrap();
        let source = AdminClientSource::File {
            id: "ci".into(),
            path,
        };
        let (id, secret) = resolve(&source).unwrap();
        assert_eq!(id, "ci");
        assert_eq!(secret.expose_secret(), "abc");
    }

    #[test]
    fn missing_secret_file_names_key_and_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("absent");
        let source = AdminClientSource::File {
            id: "ci".into(),
            path: path.clone(),
        };
        let err = resolve(&source).unwrap_err().to_string();
        assert!(err.contains("admin_client_secret_file"), "{err}");
        assert!(err.contains(&path.display().to_string()), "{err}");
    }

    #[test]
    fn refusals_name_the_key_not_the_secret() {
        let inline = AdminClientSource::Inline {
            id: "ci".into(),
            secret: SecretString::from("short-secret-value"),
        };
        let short = CoreError::Validation {
            field: "secret",
            message: "must be 32-512 characters".into(),
        };
        let err = format!("{:#}", config_error(&inline, &short));
        assert!(err.contains("admin_client_secret"), "{err}");
        assert!(!err.contains("short-secret-value"), "{err}");
        let console = CoreError::Validation {
            field: "client_id",
            message: "built-in".into(),
        };
        let err = config_error(&inline, &console).to_string();
        assert!(err.contains("admin_client_id"), "{err}");
        let foreign = CoreError::Conflict("taken".into());
        let err = config_error(&inline, &foreign).to_string();
        assert!(err.contains("admin_client_id"), "{err}");
    }
}
