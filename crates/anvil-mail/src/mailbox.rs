//! The development mailbox ([`DevMailbox`]): a [`MailTransport`] and [`TransportFactory`] that
//! keeps outgoing mail in memory instead of sending it.
//!
//! This is a development feature. The binary wires it only when AnvilID runs on development
//! URLs (loopback / `localhost`); it then replaces both the installation transport and the
//! per-tenant SMTP transports, so every outgoing mail of every tenant lands here and nothing is
//! sent over SMTP.
//!
//! - The store is one bounded ring buffer per installation ([`DEFAULT_CAPACITY`] by default):
//!   when full, the oldest mail is dropped.
//! - It lives in memory only and is lost on restart.
//! - Reads are tenant-scoped: [`DevMailbox::messages`], [`DevMailbox::latest`],
//!   [`DevMailbox::get`] and [`DevMailbox::clear`] only see the given tenant's mail.
//! - Only the text part is kept (no HTML), with the payload's `code`, its `link` and the
//!   `http(s)` URLs found in the text, so tests can follow sign-in codes and links.
//!
//! Bodies, codes and links are single-use secrets: the `Debug` output of [`DevMailbox`] and
//! [`CapturedMail`] shows counts, recipient, subject and template only, and nothing here logs.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use anvil_core::model::{SmtpSettings, TenantId};
use anvil_core::ports::Clock;
use time::OffsetDateTime;

use crate::MailError;
use crate::transport::{MailTransport, OutgoingMail};
use crate::worker::TransportFactory;

/// Mails kept by [`DevMailbox`] when no other capacity is configured.
pub const DEFAULT_CAPACITY: usize = 500;

/// Characters that end a URL found in a text part (besides whitespace).
const URL_END: &[char] = &['<', '>', '"', '\''];
/// Trailing punctuation stripped from a URL found in a text part (sentence ends).
const URL_TRAILING: &[char] = &['.', ',', ';', ':', '!', '?', ')'];

/// One mail captured by the [`DevMailbox`].
#[derive(Clone, PartialEq, Eq)]
pub struct CapturedMail {
    /// Monotonic id within this process (starts at 1).
    pub id: u64,
    pub received_at: OffsetDateTime,
    pub tenant: TenantId,
    pub to: String,
    pub subject: String,
    /// Template kind (e.g. `login_code`), when the mail came from the outbox.
    pub template: Option<String>,
    /// The text part (the HTML part is not kept).
    pub text: String,
    /// The payload's `link` first, then `http(s)` URLs found in the text, deduplicated.
    pub links: Vec<String>,
    /// The payload's `code`, when present.
    pub codes: Vec<String>,
}

impl std::fmt::Debug for CapturedMail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CapturedMail")
            .field("id", &self.id)
            .field("received_at", &self.received_at)
            .field("tenant", &self.tenant)
            .field("to", &self.to)
            .field("subject", &self.subject)
            .field("template", &self.template)
            .field("links", &self.links.len())
            .field("codes", &self.codes.len())
            .finish_non_exhaustive()
    }
}

struct Store {
    mails: VecDeque<CapturedMail>,
    next_id: u64,
}

struct Shared {
    store: Mutex<Store>,
    capacity: usize,
    clock: Arc<dyn Clock>,
}

/// The in-memory development mailbox. Cloning shares the same store.
#[derive(Clone)]
pub struct DevMailbox {
    shared: Arc<Shared>,
}

impl std::fmt::Debug for DevMailbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DevMailbox")
            .field("capacity", &self.shared.capacity)
            .field("len", &self.lock().mails.len())
            .finish_non_exhaustive()
    }
}

impl DevMailbox {
    /// A mailbox keeping at most `capacity` mails (at least one). `clock` stamps
    /// `received_at`.
    pub fn new(capacity: usize, clock: Arc<dyn Clock>) -> Self {
        Self {
            shared: Arc::new(Shared {
                store: Mutex::new(Store {
                    mails: VecDeque::new(),
                    next_id: 1,
                }),
                capacity: capacity.max(1),
                clock,
            }),
        }
    }

    /// Maximum number of mails kept.
    pub fn capacity(&self) -> usize {
        self.shared.capacity
    }

    /// The tenant's mails, newest first, optionally only those to `to` (address compared
    /// case-insensitively; a `Name <address>` form is reduced to the address).
    pub fn messages(&self, tenant: TenantId, to: Option<&str>) -> Vec<CapturedMail> {
        let store = self.lock();
        store
            .mails
            .iter()
            .rev()
            .filter(|m| m.tenant == tenant && to.is_none_or(|to| same_address(&m.to, to)))
            .cloned()
            .collect()
    }

    /// The tenant's newest mail to `to`, if any.
    pub fn latest(&self, tenant: TenantId, to: &str) -> Option<CapturedMail> {
        let store = self.lock();
        store
            .mails
            .iter()
            .rev()
            .find(|m| m.tenant == tenant && same_address(&m.to, to))
            .cloned()
    }

    /// The tenant's mail with `id`, if still kept.
    pub fn get(&self, tenant: TenantId, id: u64) -> Option<CapturedMail> {
        let store = self.lock();
        store
            .mails
            .iter()
            .find(|m| m.tenant == tenant && m.id == id)
            .cloned()
    }

    /// Removes every mail of `tenant`. Returns how many were removed.
    pub fn clear(&self, tenant: TenantId) -> usize {
        let mut store = self.lock();
        let before = store.mails.len();
        store.mails.retain(|m| m.tenant != tenant);
        before - store.mails.len()
    }

    /// Stores `mail` for `tenant`, dropping the oldest mail when full. Returns the new id.
    fn capture(&self, tenant: TenantId, mail: OutgoingMail) -> u64 {
        let received_at = self.shared.clock.now();
        let mut links = Vec::new();
        for link in mail.links.into_iter().chain(extract_urls(&mail.text)) {
            if !links.contains(&link) {
                links.push(link);
            }
        }
        let mut store = self.lock();
        let id = store.next_id;
        store.next_id += 1;
        while store.mails.len() >= self.shared.capacity {
            store.mails.pop_front();
        }
        store.mails.push_back(CapturedMail {
            id,
            received_at,
            tenant,
            to: mail.to,
            subject: mail.subject,
            template: mail.template,
            text: mail.text,
            links,
            codes: mail.code.into_iter().collect(),
        });
        id
    }

    fn lock(&self) -> MutexGuard<'_, Store> {
        // Development data only: a panic while holding the lock leaves a usable store.
        self.shared
            .store
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

#[async_trait::async_trait]
impl MailTransport for DevMailbox {
    /// Captures the mail. A mail without a tenant (only the administrator's SMTP test send,
    /// which never goes through the mailbox) is refused.
    async fn send(&self, mail: OutgoingMail) -> Result<(), MailError> {
        let tenant = mail.tenant.ok_or_else(|| {
            MailError::Message("the development mailbox only accepts tenant mail".into())
        })?;
        self.capture(tenant, mail);
        Ok(())
    }
}

impl TransportFactory for DevMailbox {
    /// The mailbox itself, for every tenant and settings: tenant SMTP is never contacted.
    fn transport(
        &self,
        _tenant: TenantId,
        _settings: &SmtpSettings,
    ) -> Result<Arc<dyn MailTransport>, MailError> {
        Ok(Arc::new(self.clone()))
    }

    /// Nothing is cached per tenant.
    fn evict(&self, _tenant: TenantId) {}
}

/// The bare address of `Name <address>` or `address`, trimmed.
fn address(s: &str) -> &str {
    let s = s.trim();
    match (s.rfind('<'), s.rfind('>')) {
        (Some(open), Some(close)) if open < close => s[open + 1..close].trim(),
        _ => s,
    }
}

fn same_address(a: &str, b: &str) -> bool {
    address(a).eq_ignore_ascii_case(address(b))
}

/// `http://` and `https://` URLs in `text`, each ending at whitespace or one of `<>"'`, with
/// trailing sentence punctuation removed.
fn extract_urls(text: &str) -> Vec<String> {
    let mut urls = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("http") {
        let candidate = &rest[start..];
        if !(candidate.starts_with("http://") || candidate.starts_with("https://")) {
            rest = &candidate[4..];
            continue;
        }
        let end = candidate
            .find(|c: char| c.is_whitespace() || URL_END.contains(&c))
            .unwrap_or(candidate.len());
        let url = candidate[..end].trim_end_matches(URL_TRAILING);
        let scheme_len = if url.starts_with("https://") { 8 } else { 7 };
        if url.len() > scheme_len {
            urls.push(url.to_owned());
        }
        rest = &candidate[end..];
    }
    urls
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FixedClock(OffsetDateTime);

    impl Clock for FixedClock {
        fn now(&self) -> OffsetDateTime {
            self.0
        }
    }

    fn at() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
    }

    fn mailbox(capacity: usize) -> DevMailbox {
        DevMailbox::new(capacity, Arc::new(FixedClock(at())))
    }

    fn mail(tenant: TenantId, to: &str, subject: &str) -> OutgoingMail {
        OutgoingMail {
            to: to.into(),
            from: String::new(),
            subject: subject.into(),
            text: format!("Hello {to}"),
            html: "<p>html-part</p>".into(),
            tenant: Some(tenant),
            template: Some("verification".into()),
            code: None,
            links: Vec::new(),
        }
    }

    #[tokio::test]
    async fn mailbox_is_bounded() {
        let mb = mailbox(3);
        let t = TenantId::new_v7();
        for i in 0..4 {
            mb.send(mail(t, "a@example.test", &format!("m{i}")))
                .await
                .unwrap();
        }
        let subjects: Vec<_> = mb
            .messages(t, None)
            .into_iter()
            .map(|m| m.subject)
            .collect();
        assert_eq!(subjects, ["m3", "m2", "m1"]);
        let ids: Vec<_> = mb.messages(t, None).into_iter().map(|m| m.id).collect();
        assert_eq!(ids, [4, 3, 2]);
        assert_eq!(mb.capacity(), 3);
        assert_eq!(DevMailbox::new(0, Arc::new(FixedClock(at()))).capacity(), 1);
    }

    #[tokio::test]
    async fn mailbox_is_tenant_scoped() {
        let mb = mailbox(DEFAULT_CAPACITY);
        let (t1, t2) = (TenantId::new_v7(), TenantId::new_v7());
        mb.send(mail(t1, "Alice@Example.test", "one"))
            .await
            .unwrap();
        mb.send(mail(t2, "alice@example.test", "other tenant"))
            .await
            .unwrap();
        mb.send(mail(t1, "bob@example.test", "two")).await.unwrap();
        mb.send(mail(t1, "alice@example.test", "three"))
            .await
            .unwrap();

        let all: Vec<_> = mb
            .messages(t1, None)
            .into_iter()
            .map(|m| m.subject)
            .collect();
        assert_eq!(all, ["three", "two", "one"]);
        let alice: Vec<_> = mb
            .messages(t1, Some("ALICE@example.TEST"))
            .into_iter()
            .map(|m| m.subject)
            .collect();
        assert_eq!(alice, ["three", "one"]);
        let named: Vec<_> = mb
            .messages(t1, Some("Alice <alice@example.test>"))
            .into_iter()
            .map(|m| m.subject)
            .collect();
        assert_eq!(named, ["three", "one"]);

        assert_eq!(
            mb.latest(t1, "alice@example.test").unwrap().subject,
            "three"
        );
        assert_eq!(
            mb.latest(t2, "alice@example.test").unwrap().subject,
            "other tenant"
        );
        assert!(mb.latest(t2, "bob@example.test").is_none());
        let first = mb.messages(t1, None).pop().unwrap();
        assert_eq!(mb.get(t1, first.id).unwrap().subject, "one");
        assert!(mb.get(t2, first.id).is_none(), "ids are not cross-tenant");
        assert_eq!(first.received_at, at());
        assert_eq!(first.tenant, t1);
        assert_eq!(first.template.as_deref(), Some("verification"));

        assert_eq!(mb.clear(t1), 3);
        assert!(mb.messages(t1, None).is_empty());
        assert_eq!(mb.messages(t2, None).len(), 1);
    }

    #[tokio::test]
    async fn links_and_codes_are_extracted() {
        let mb = mailbox(10);
        let t = TenantId::new_v7();
        let mut m = mail(t, "a@example.test", "Sign in");
        m.text = "Code:\n\n    123456\n\nOpen https://id.test/ui/login?flow=1&code=x.\n\
                  Again https://id.test/ui/login?flow=1&code=x\n\
                  See <http://docs.test/help>, or 'https://q.test/a' and https:// alone, httpfoo."
            .into();
        m.code = Some("123456".into());
        m.links = vec!["https://id.test/ui/login?flow=1&code=x".into()];
        mb.send(m).await.unwrap();
        let got = mb.latest(t, "a@example.test").unwrap();
        assert_eq!(got.codes, ["123456"]);
        assert_eq!(
            got.links,
            [
                "https://id.test/ui/login?flow=1&code=x",
                "http://docs.test/help",
                "https://q.test/a",
            ]
        );
        assert!(!got.text.contains("html-part"), "HTML part is not kept");
    }

    #[tokio::test]
    async fn mail_without_tenant_is_refused() {
        let mb = mailbox(10);
        let mut m = mail(TenantId::new_v7(), "a@example.test", "x");
        m.tenant = None;
        assert!(matches!(mb.send(m).await, Err(MailError::Message(_))));
    }

    #[tokio::test]
    async fn factory_returns_the_shared_mailbox_for_every_tenant() {
        let mb = mailbox(10);
        let settings = SmtpSettings {
            host: "smtp.tenant.example".into(),
            port: 587,
            username: None,
            password_enc: None,
            from: "a@b.test".into(),
            tls: anvil_core::model::SmtpTls::Starttls,
            updated_at: at(),
        };
        let (t1, t2) = (TenantId::new_v7(), TenantId::new_v7());
        mb.transport(t1, &settings)
            .unwrap()
            .send(mail(t1, "a@example.test", "via factory 1"))
            .await
            .unwrap();
        mb.evict(t1);
        mb.transport(t2, &settings)
            .unwrap()
            .send(mail(t2, "a@example.test", "via factory 2"))
            .await
            .unwrap();
        assert_eq!(mb.messages(t1, None).len(), 1);
        assert_eq!(mb.messages(t2, None).len(), 1);
    }

    #[tokio::test]
    async fn captured_mail_debug_redacts_bodies() {
        let mb = mailbox(10);
        let t = TenantId::new_v7();
        let mut m = mail(t, "a@example.test", "Subject line");
        m.text = "secret-body https://id.test/l?token=secret-link".into();
        m.code = Some("secret-code".into());
        mb.send(m).await.unwrap();
        let got = mb.latest(t, "a@example.test").unwrap();
        for dbg in [format!("{got:?}"), format!("{mb:?}")] {
            assert!(!dbg.contains("secret-body"), "{dbg}");
            assert!(!dbg.contains("secret-link"), "{dbg}");
            assert!(!dbg.contains("secret-code"), "{dbg}");
        }
        let dbg = format!("{got:?}");
        assert!(dbg.contains("a@example.test") && dbg.contains("Subject line"));
        assert!(format!("{mb:?}").contains("len: 1"));
    }
}
