//! Outbound email delivery and templates (ARCHITECTURE.md §4).
//!
//! - [`render`]: renders the `themes/default/emails` templates (text + HTML), with an optional
//!   operator theme directory that overrides individual files.
//! - [`transport`]: the [`transport::MailTransport`] port and its production implementation,
//!   [`transport::SmtpTransport`] (lettre over rustls with aws-lc-rs).
//! - [`worker`]: the [`worker::OutboxWorker`] that drains the storage outbox with retries and
//!   exponential backoff, using tenant template overrides and tenant SMTP settings.
//! - [`check`]: [`check::TemplateChecker`], the compile/sample-render check for tenant template
//!   overrides, and the per-kind variable contract.
//! - [`tester`]: [`tester::LettreSmtpTester`], the synchronous SMTP test send.
//! - [`mailbox`]: [`mailbox::DevMailbox`], the development mailbox. A development feature: the
//!   binary enables it only on development URLs, where it replaces every transport (installation
//!   and per-tenant SMTP). It keeps a bounded ring buffer of mails in memory (lost on restart),
//!   readable per tenant, with the codes and links tests need.
//!
//! Message bodies and links contain single-use tokens. Nothing in this crate logs them, and
//! [`transport::OutgoingMail`]'s `Debug` output shows only the recipient and subject.

pub mod check;
pub mod mailbox;
pub mod render;
pub mod tester;
pub mod transport;
pub mod worker;

pub use check::TemplateChecker;
pub use mailbox::{CapturedMail, DevMailbox};
pub use render::EmailRenderer;
pub use tester::LettreSmtpTester;
pub use transport::{MailTransport, OutgoingMail, SmtpTransport};
pub use worker::{DeliveryHook, OutboxAccess, OutboxWorker, StorageOutbox};

/// Errors of the mail subsystem. Messages never contain message bodies, links or SMTP
/// credentials.
#[derive(Debug, thiserror::Error)]
pub enum MailError {
    /// A template is unknown, could not be loaded, or failed to render.
    #[error("template error: {0}")]
    Template(String),
    /// Invalid configuration (SMTP URL, sender address).
    #[error("invalid mail configuration: {0}")]
    Config(String),
    /// An address could not be parsed or the message could not be built.
    #[error("invalid message: {0}")]
    Message(String),
    /// The transport failed to deliver the message.
    #[error("send failed: {0}")]
    Send(String),
    /// The outbox storage failed.
    #[error("outbox storage error: {0}")]
    Storage(#[from] anvil_core::ports::StorageError),
}
