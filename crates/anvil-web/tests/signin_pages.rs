//! The sign-in side of the end-user pages (09.3, UI-13, UI-09): the system tenant's label, the
//! tenant monogram, "to continue to <app>", the language switcher before sign-in, the signed-in
//! page, the failed sign-in and the logout confirmation. Selected backend via `ANVILID_TEST_DB`.

mod support;
mod token_support;
mod ui_helpers;

use anvil_core::model::{
    AuditActor, AuthRequestId, BrandingScope, ClientAuthMethod, NewAuthorizationRequest,
    RequestContext, TenantUpdate,
};
use anvil_core::ports::Clock as _;
use anvil_core::service::branding::BrandingService;
use support::TestApp;
use ui_helpers::*;

const ALICE: &str = "alice@example.com";
const PASSWORD: &str = "correct horse battery staple";

/// A 1x1 PNG (the branding service sniffs the magic bytes).
const PNG: &[u8] = &[
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
    0x89, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00,
    0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae,
    0x42, 0x60, 0x82,
];

/// The harness clock as an owned `Clock` (the branding service takes an `Arc<dyn Clock>`).
struct FixedClock(time::OffsetDateTime);

impl anvil_core::ports::Clock for FixedClock {
    fn now(&self) -> time::OffsetDateTime {
        self.0
    }
}

/// The opening tag of the element with `id` (panics when absent).
fn tag<'a>(html: &'a str, id: &str) -> &'a str {
    let at = html
        .find(&format!("id=\"{id}\""))
        .unwrap_or_else(|| panic!("#{id} in {html}"));
    let start = html[..at].rfind('<').expect("tag start");
    let end = html[at..].find('>').expect("tag end") + at;
    &html[start..=end]
}

/// The attribute `attr` of the element with `id`, decoded like a browser would.
fn attr(html: &str, id: &str, attr: &str) -> Option<String> {
    let at = html.find(&format!("id=\"{id}\""))?;
    let start = html[..at].rfind('<')?;
    let end = html[at..].find('>')? + at;
    let t = &html[start..end];
    let marker = format!(" {attr}=\"");
    let a = t.find(&marker)? + marker.len();
    let b = t[a..].find('"')? + a;
    Some(t[a..b].replace("&#x2f;", "/").replace("&amp;", "&"))
}

/// The text of the element with `id` (up to its closing tag), tags stripped, entities decoded.
fn text_of(html: &str, id: &str) -> String {
    let open = tag(html, id);
    let at = html.find(open).expect("tag") + open.len();
    let name = open[1..]
        .split(|c: char| c.is_whitespace() || c == '>')
        .next()
        .expect("tag name");
    let close = html[at..].find(&format!("</{name}>")).expect("closing tag") + at;
    let mut out = String::new();
    let mut inside = false;
    for c in html[at..close].chars() {
        match c {
            '<' => inside = true,
            '>' => inside = false,
            _ if !inside => out.push(c),
            _ => {}
        }
    }
    out.replace("&#x27;", "'")
        .replace("&#x2f;", "/")
        .replace("&amp;", "&")
        .trim()
        .to_owned()
}

/// A live authorization request of the default tenant for a new client named `name`.
async fn live_request(app: &TestApp, name: &str) -> String {
    let tenant = default_tenant(app).id;
    let mut input = token_support::web_input(ClientAuthMethod::ClientSecretBasic);
    input.name = name.to_owned();
    let rp = token_support::register(app, tenant, input).await;
    let id = AuthRequestId(uuid::Uuid::now_v7());
    let now = app.clock().now();
    app.storage()
        .grants()
        .create_authorization_request(
            tenant,
            &NewAuthorizationRequest {
                id,
                client_id: rp.id().to_owned(),
                params: token_support::params("openid", Some(token_support::CHALLENGE)),
                created_at: now,
                expires_at: now + time::Duration::minutes(15),
            },
        )
        .await
        .expect("request stored");
    id.0.to_string()
}

async fn rename(app: &TestApp, tenant: anvil_core::model::TenantId, name: &str) {
    app.storage()
        .tenants()
        .update(
            tenant,
            &TenantUpdate {
                display_name: Some(name.to_owned()),
                ..TenantUpdate::default()
            },
        )
        .await
        .expect("tenant update")
        .expect("tenant exists");
}

/// The flow id of the sign-in form's action.
fn flow_of(html: &str) -> String {
    let action = attr(html, "login", "action").expect("login form action");
    let (_, rest) = action.split_once("?flow=").expect("flow-bound action");
    rest.split('&').next().expect("flow").to_owned()
}

// ---------------------------------------------------------------------------------------------
// Frame: system label, monogram, "to continue to", language switcher
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn system_tenant_reads_anvilid_console_until_it_is_renamed() {
    let app = TestApp::new().await;
    let html = app.get("/t/system/ui/login").await.html();
    assert!(
        html.contains("<p class=\"anvil-tenant\">AnvilID console</p>"),
        "{html}"
    );
    assert!(
        html.contains("<title>Sign in · AnvilID console</title>"),
        "{html}"
    );
    assert!(!html.contains(">System<"), "{html}");
    let html = app.get("/t/system/ui/login?ui_locales=de").await.html();
    assert!(
        html.contains("<p class=\"anvil-tenant\">AnvilID-Konsole</p>"),
        "{html}"
    );

    // A renamed system tenant keeps its own name.
    rename(&app, system_tenant(&app).id, "Ops").await;
    let html = app.get("/t/system/ui/login").await.html();
    assert!(html.contains("<p class=\"anvil-tenant\">Ops</p>"), "{html}");
    assert!(!html.contains("AnvilID console"), "{html}");

    // An application tenant called "System" is not the system tenant.
    let other = create_tenant(&app, "sys2").await;
    rename(&app, other.id, "System").await;
    let html = app.get("/t/sys2/ui/login").await.html();
    assert!(
        html.contains("<p class=\"anvil-tenant\">System</p>"),
        "{html}"
    );
    // The default tenant is unchanged.
    let html = app.get("/ui/login").await.html();
    assert!(
        html.contains("<p class=\"anvil-tenant\">Default</p>"),
        "{html}"
    );
}

#[tokio::test]
async fn tenant_without_a_logo_shows_its_monogram_and_a_logo_hides_it() {
    let app = TestApp::new().await;
    let html = app.get("/ui/login").await.html();
    assert_eq!(
        tag(&html, "brand-monogram"),
        "<span class=\"anvil-monogram\" id=\"brand-monogram\" aria-hidden=\"true\">"
    );
    assert_eq!(text_of(&html, "brand-monogram"), "D");
    // The monogram comes before the tenant name, in one brand row inside the card (09.3-16).
    assert!(html.find("brand-monogram") < html.find("anvil-tenant"));
    assert!(
        html.contains(
            "<div class=\"anvil-brand-row\"><span class=\"anvil-monogram\" id=\"brand-monogram\""
        ),
        "{html}"
    );
    let base_css = app.get("/assets/anvil.css").await.text();
    assert!(
        base_css.contains(".anvil-brand-row {"),
        "the brand row is styled"
    );
    let css = app.get("/theme/theme.css").await.text();
    assert!(!css.contains("anvil-monogram"), "{css}");

    let tenant = default_tenant(&app);
    BrandingService {
        storage: app.storage_arc(),
        clock: std::sync::Arc::new(FixedClock(app.clock().now())),
    }
    .set_logo(
        tenant.id,
        &BrandingScope::Tenant,
        PNG.to_vec(),
        AuditActor::system(),
        &RequestContext::system(),
    )
    .await
    .expect("logo");
    let css = app.get("/theme/theme.css").await.text();
    assert!(css.contains(".anvil-monogram{display:none}"), "{css}");
    assert!(css.contains(".anvil-logo{display:block"), "{css}");
}

#[tokio::test]
async fn sign_in_for_an_app_says_to_continue_to_it() {
    let app = TestApp::new().await;
    let request = live_request(&app, "Demo").await;
    let html = app
        .get(&format!("/ui/login?request={request}"))
        .await
        .html();
    assert_eq!(text_of(&html, "continue-to"), "to continue to Demo");
    assert!(tag(&html, "continue-to").contains("class=\"anvil-continue-to\""));
    assert!(
        html.find("page-heading") < html.find("continue-to"),
        "{html}"
    );
    let html = app
        .get(&format!("/ui/login?request={request}&ui_locales=de"))
        .await
        .html();
    assert_eq!(text_of(&html, "continue-to"), "weiter zu Demo");
    // Without a request there is no app to name.
    let html = app.get("/ui/login").await.html();
    assert!(!html.contains("id=\"continue-to\""), "{html}");
}

#[tokio::test]
async fn language_switcher_links_each_catalog_by_its_own_name() {
    let app = TestApp::new().await;
    let request = live_request(&app, "Demo").await;
    let resp = app.get(&format!("/ui/login?request={request}")).await;
    let html = resp.html();
    let flow = flow_of(&html);
    let nav = tag(&html, "language-switcher");
    assert!(nav.starts_with("<nav "), "{nav}");
    assert!(nav.contains("aria-label=\"Language\""), "{nav}");
    assert_eq!(text_of(&html, "language-en"), "English");
    assert_eq!(text_of(&html, "language-de"), "Deutsch");
    assert!(tag(&html, "language-en").contains("aria-current=\"true\""));
    assert!(!tag(&html, "language-de").contains("aria-current"));
    assert!(tag(&html, "language-de").contains("lang=\"de\""));
    let issuer = app.issuer(None);
    assert_eq!(
        attr(&html, "language-de", "href"),
        Some(format!(
            "{issuer}/ui/login?flow={flow}&request={request}&ui_locales=de"
        ))
    );
    // The switcher sits after the card, in the page footer: plain links, no form or script.
    assert!(
        html.find("</main>") < html.find("language-switcher"),
        "{html}"
    );
    let footer = &html[html.find("id=\"page-footer\"").expect("footer")..];
    assert!(
        !footer.contains("<script") && !footer.contains("<form"),
        "{footer}"
    );

    // Following the link shows the same flow in German, still for the app.
    let link = attr(&html, "language-de", "href").expect("href");
    let html = app.get(&to_path(&app, &link)).await.html();
    assert!(html.contains("<html lang=\"de\""), "{html}");
    assert_eq!(flow_of(&html), flow, "the flow continues");
    assert!(
        attr(&html, "login", "action")
            .expect("action")
            .ends_with("&ui_locales=de"),
        "the next POST keeps the language"
    );
    assert!(tag(&html, "language-de").contains("aria-current=\"true\""));
    assert_eq!(text_of(&html, "continue-to"), "weiter zu Demo");

    // Registration and recovery offer it too.
    for page in ["/ui/registration", "/ui/recovery"] {
        let html = app.get(page).await.html();
        assert!(html.contains("id=\"language-switcher\""), "{page}: {html}");
    }
}

/// Only ids the server validated go into the switcher's links: a forged request stops at the
/// expired page (no switcher), and other query values are never echoed.
#[tokio::test]
async fn language_switcher_never_echoes_query_values() {
    let app = TestApp::new().await;
    let forged = uuid::Uuid::now_v7().to_string();
    let resp = app.get(&format!("/ui/login?request={forged}")).await;
    assert_eq!(resp.status, 400);
    let html = resp.html();
    assert!(!html.contains("language-switcher"), "{html}");
    assert!(!html.contains(&forged), "{html}");

    let resp = app
        .get("/ui/login?ui_locales=de&request=&flow=not-a-flow&x=%22%3E%3Cb%3Eevil")
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    let html = resp.html();
    let flow = flow_of(&html);
    for tag_ in ["en", "de"] {
        let href = attr(&html, &format!("language-{tag_}"), "href").expect("href");
        assert_eq!(
            href,
            format!(
                "{}/ui/login?flow={flow}&ui_locales={tag_}",
                app.issuer(None)
            )
        );
    }
    assert!(!html.contains("evil"), "{html}");
    assert!(!html.contains("not-a-flow"), "{html}");
}

/// The account pages (after sign-in) and the signed-in page have no switcher.
#[tokio::test]
async fn pages_after_sign_in_have_no_language_switcher() {
    let app = TestApp::new().await;
    register(&app, "", ALICE, PASSWORD).await;
    let html = login(&app, "", ALICE, PASSWORD).await.html();
    assert!(!html.contains("language-switcher"), "{html}");
    let html = app.get("/ui/account/").await.html();
    assert!(!html.contains("language-switcher"), "{html}");
}

// ---------------------------------------------------------------------------------------------
// Signed-in page, failed sign-in, error page, logout confirmation
// ---------------------------------------------------------------------------------------------

/// Audit B4: the signed-in page says who is signed in and where, offers "Manage your account"
/// as the primary action and Sign out as a secondary one, and lists no apps (no service lists
/// the apps a user can open).
#[tokio::test]
async fn signed_in_page_names_the_account_and_leads_to_it() {
    let app = TestApp::new().await;
    register(&app, "", ALICE, PASSWORD).await;
    let resp = login(&app, "", ALICE, PASSWORD).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    let html = resp.html();
    assert!(
        html.contains("<h1 id=\"page-heading\">You&#x27;re signed in</h1>"),
        "{html}"
    );
    assert_eq!(html.matches("<h1").count(), 1, "{html}");
    assert_eq!(
        text_of(&html, "message-body"),
        format!("Signed in as {ALICE} at Default.")
    );
    assert!(
        tag(&html, "message-body").contains("data-message-key=\"login.signed_in\""),
        "the message key stays the contract"
    );
    let account = tag(&html, "link-account");
    assert!(
        account.contains("class=\"anvil-button-primary\""),
        "{account}"
    );
    assert_eq!(
        attr(&html, "link-account", "href"),
        Some(format!("{}/ui/account/", app.issuer(None)))
    );
    assert_eq!(text_of(&html, "link-account"), "Manage your account");
    assert!(
        tag(&html, "sign-out-submit").contains("class=\"anvil-button-secondary\""),
        "{html}"
    );
    // The primary action comes before Sign out; no app list, no Back to app without an app.
    assert!(html.find("link-account") < html.find("form-sign-out"));
    assert!(!html.contains("id=\"link-back-to-app\""), "{html}");
}

#[tokio::test]
async fn signed_in_page_in_the_system_tenant_says_anvilid_console() {
    let app = TestApp::new().await;
    let tenant = system_tenant(&app);
    let mut settings = tenant.settings.clone();
    settings.registration = anvil_core::model::RegistrationMode::Open;
    set_settings(&app, tenant.id, settings).await;
    register(&app, "/t/system", ALICE, PASSWORD).await;
    let html = login(&app, "/t/system", ALICE, PASSWORD).await.html();
    assert_eq!(
        text_of(&html, "message-body"),
        format!("Signed in as {ALICE} at AnvilID console.")
    );
    assert!(html.contains("id=\"link-console\""), "{html}");
}

/// After a failed sign-in the error is above the fields and the password field has focus.
#[tokio::test]
async fn failed_sign_in_puts_the_error_first_and_focuses_the_password() {
    let app = TestApp::new().await;
    register(&app, "", ALICE, PASSWORD).await;
    let resp = submit_form(
        &app,
        "/ui/login",
        &[("identifier", ALICE), ("password", "wrong password here")],
    )
    .await;
    let resp = follow_prg(&app, resp).await;
    assert_eq!(resp.status, 400, "{}", resp.text());
    let html = resp.html();
    let error = html
        .find("data-message-key=\"login.invalid_credentials\"")
        .expect("credential error");
    assert!(
        error < html.find("id=\"identifier\"").expect("field"),
        "{html}"
    );
    assert!(
        html.contains("<div class=\"anvil-form-messages anvil-form-error\">"),
        "{html}"
    );
    let password = tag(&html, "password");
    assert!(password.contains("autofocus"), "{password}");
    assert!(!tag(&html, "identifier").contains("autofocus"), "{html}");
    assert_eq!(html.matches("autofocus").count(), 1, "{html}");

    // A fresh sign-in page focuses the first field.
    app.clear_cookies();
    let html = app.get("/ui/login").await.html();
    assert!(tag(&html, "identifier").contains("autofocus"), "{html}");
    assert!(!tag(&html, "password").contains("autofocus"), "{html}");
}

/// Error pages: one heading, the status code as the small label, the contract sentence and the
/// way forward as buttons (first primary).
#[tokio::test]
async fn error_page_has_one_heading_a_status_label_and_button_links() {
    let app = TestApp::new().await;
    let resp = app.get("/ui/does-not-exist").await;
    assert_eq!(resp.status, 404);
    let html = resp.html();
    assert_eq!(html.matches("<h1").count(), 1, "{html}");
    assert_eq!(text_of(&html, "error-label"), "Error 404");
    assert_eq!(text_of(&html, "error-message"), "Page not found.");
    assert!(
        !html.contains("anvil-status\""),
        "no second status line: {html}"
    );
    let first = html.find("id=\"link-").expect("a way forward");
    let first_tag = &html[html[..first].rfind('<').expect("tag")..];
    assert!(
        first_tag.starts_with("<a id=\"link-")
            && first_tag.contains("class=\"anvil-button-primary\""),
        "{html}"
    );
}

#[tokio::test]
async fn passkey_or_divider_uses_the_companion_class_hidden_with_its_button() {
    // 09.3-16: the "or" before the passkey button is hidden like the button until webauthn.js runs,
    // through a class of its own (not the account page's passkey name field class).
    let app = TestApp::new().await;
    let html = app.get("/ui/login").await.html();
    assert_eq!(
        tag(&html, "login-passkey-or"),
        "<p class=\"anvil-divider anvil-passkey-companion\" id=\"login-passkey-or\">"
    );
    let css = app.get("/assets/anvil.css").await.text();
    assert!(
        css.contains(
            "form[data-webauthn]:has([data-webauthn-trigger][hidden]) .anvil-passkey-companion"
        ),
        "the divider is hidden while the passkey button is"
    );
}

#[tokio::test]
async fn links_styled_as_buttons_have_button_rules() {
    // 09.3-16: the error page's ways forward, "Manage your account" and "Stay signed in" are links
    // with the button classes; the stylesheet styles them (not only `button.*`).
    let app = TestApp::new().await;
    let css = app.get("/assets/anvil.css").await.text();
    assert!(
        css.contains("a.anvil-button-primary {"),
        "primary link rule"
    );
    assert!(
        css.contains("a.anvil-button-secondary {"),
        "secondary link rule"
    );
}

/// The markup inside the element with `id` (up to the first closing tag of its name; the action
/// rows hold no nested element of their own name).
fn inner<'a>(html: &'a str, id: &str) -> &'a str {
    let open = tag(html, id);
    let at = html.find(open).expect("tag") + open.len();
    let name = open[1..]
        .split(|c: char| c.is_whitespace() || c == '>')
        .next()
        .expect("tag name");
    let close = html[at..].find(&format!("</{name}>")).expect("closing tag") + at;
    &html[at..close]
}

#[tokio::test]
async fn signed_in_page_puts_its_actions_in_one_row() {
    // 09.3-18 (N1): "Manage your account", "Back to <app>" and Sign out share one action row.
    let app = TestApp::new().await;
    register(&app, "", ALICE, PASSWORD).await;
    let html = login(&app, "", ALICE, PASSWORD).await.html();
    let row = tag(&html, "message-actions");
    assert!(row.contains("class=\"anvil-actions\""), "{row}");
    let inside = inner(&html, "message-actions");
    let account = inside
        .find("id=\"link-account\"")
        .expect("account link in the row");
    let sign_out = inside
        .find("id=\"form-sign-out\"")
        .expect("sign-out form in the row");
    assert!(account < sign_out, "{inside}");
    assert!(inside.contains("id=\"sign-out-submit\""), "{inside}");
    // The row holds a form, so it is a labelled group rather than a navigation landmark.
    assert!(
        row.starts_with("<div role=\"group\" aria-label=\""),
        "{row}"
    );
    assert_eq!(html.matches("class=\"anvil-actions\"").count(), 1, "{html}");
    let css = app.get("/assets/anvil.css").await.text();
    assert!(
        css.contains(".anvil-actions > form {\n  display: contents;"),
        "forms join the row"
    );
}

#[tokio::test]
async fn signed_in_not_found_is_a_plain_sentence_with_the_account_in_the_action_row() {
    // 09.3-18 (N3): the contract sentence is plain text (no danger box, no alert role); a signed-in
    // visitor gets "Go to your account" next to Sign out in one action row.
    let app = TestApp::new().await;
    register(&app, "", ALICE, PASSWORD).await;
    login(&app, "", ALICE, PASSWORD).await;
    for path in ["/ui/nope", "/t/default/ui/nope"] {
        let resp = app.get(path).await;
        assert_eq!(resp.status, 404, "{path}");
        let html = resp.html();
        assert_eq!(html.matches("<h1").count(), 1, "{html}");
        assert_eq!(text_of(&html, "error-label"), "Error 404");
        let sentence = tag(&html, "error-message");
        assert_eq!(
            sentence,
            "<p class=\"anvil-error-sentence anvil-visually-hidden\" id=\"error-message\" data-error-key=\"not_found\">"
        );
        assert_eq!(text_of(&html, "error-message"), "Page not found.");
        assert!(!html.contains("anvil-error-text"), "no danger box: {html}");
        assert_eq!(text_of(&html, "link-account"), "Go to your account");
        let inside = inner(&html, "error-actions");
        assert!(
            inside.find("id=\"link-account\"") < inside.find("id=\"form-sign-out\""),
            "{inside}"
        );
        assert!(!html.contains("id=\"link-login\""), "{html}");
    }
    // Signed out: the way forward is sign-in, in a navigation row.
    app.clear_cookies();
    let html = app.get("/ui/nope").await.html();
    assert!(
        tag(&html, "error-actions").starts_with("<nav class=\"anvil-actions\""),
        "{html}"
    );
    assert!(
        inner(&html, "error-actions").contains("id=\"link-login\""),
        "{html}"
    );
    let css = app.get("/assets/anvil.css").await.text();
    let rule = css
        .split(".anvil-error-sentence {")
        .nth(1)
        .expect("error sentence rule");
    let rule = &rule[..rule.find('}').expect("rule end")];
    assert!(
        !rule.contains("background") && !rule.contains("border"),
        "{rule}"
    );
}

#[tokio::test]
async fn sign_in_or_is_a_divider_with_rules() {
    // 09.3-18: the "or" before the passkey button is a divider with rules on both sides.
    let app = TestApp::new().await;
    for path in ["/ui/login"] {
        let html = app.get(path).await.html();
        assert_eq!(
            tag(&html, "login-passkey-or"),
            "<p class=\"anvil-divider anvil-passkey-companion\" id=\"login-passkey-or\">"
        );
    }
    let css = app.get("/assets/anvil.css").await.text();
    assert!(
        css.contains(".anvil-divider::before,\n.anvil-divider::after {"),
        "{css}"
    );
}

#[tokio::test]
async fn help_links_use_the_body_size() {
    // 09.3-18: help and way-forward links are body size (15 px); the narrow-screen links row does
    // not shrink them and links inside small muted text are reset to the body size.
    let app = TestApp::new().await;
    let css = app.get("/assets/anvil.css").await.text();
    assert!(
        css.contains(".anvil-muted a,\n.anvil-message a {\n  font-size: var(--anvil-text-body);"),
        "{css}"
    );
}

#[tokio::test]
async fn not_found_states_the_problem_once() {
    // 09.3-22 (N3): the heading already says the page doesn't exist, so the contract sentence
    // ("Page not found.", byte for byte) is visually hidden; the page shows the heading, the small
    // status code and one sentence (the explanation). A sentence that adds to its heading stays
    // visible.
    let app = TestApp::new().await;
    let html = app.get("/ui/does-not-exist").await.html();
    assert_eq!(text_of(&html, "page-heading"), "This page doesn't exist");
    assert_eq!(text_of(&html, "error-label"), "Error 404");
    assert_eq!(
        tag(&html, "error-message"),
        "<p class=\"anvil-error-sentence anvil-visually-hidden\" id=\"error-message\" data-error-key=\"not_found\">"
    );
    assert_eq!(text_of(&html, "error-message"), "Page not found.");
    assert_eq!(
        text_of(&html, "error-explanation"),
        "The address may be mistyped, or the page has moved."
    );
    assert_eq!(html.matches("<h1").count(), 1, "{html}");
    assert_eq!(html.matches("<h2").count(), 0, "no second heading: {html}");

    let html = app
        .get("/authorize?client_id=nope&response_type=code&scope=openid&redirect_uri=https%3A%2F%2Fx.example%2Fcb")
        .await
        .html();
    assert_eq!(
        tag(&html, "error-message"),
        "<p class=\"anvil-error-sentence\" id=\"error-message\" data-error-key=\"unknown_client\">"
    );

    let css = app.get("/assets/anvil.css").await.text();
    let rule = css
        .split(".anvil-visually-hidden {")
        .nth(1)
        .expect("visually hidden rule");
    let rule = &rule[..rule.find('}').expect("rule end")];
    assert!(
        rule.contains("position: absolute;") && rule.contains("clip-path: inset(50%);"),
        "{rule}"
    );
    assert!(
        !rule.contains("display: none"),
        "still read by screen readers: {rule}"
    );
}

#[tokio::test]
async fn sign_in_or_has_one_rule_and_actions_start_from_their_label_width() {
    // 09.3-22 (R3): the "or" divider draws the separation; the passkey form has no rule of its own.
    // (R2): actions in a row start from their label's width (no fixed 8rem basis that wrapped
    // "Manage your account" in the card).
    let app = TestApp::new().await;
    let css = app.get("/assets/anvil.css").await.text();
    let rule = css
        .split("\n.anvil-passkey {")
        .nth(1)
        .expect("passkey form rule");
    let rule = &rule[..rule.find('}').expect("rule end")];
    assert!(!rule.contains("border"), "{rule}");
    assert!(!rule.contains("padding-top"), "{rule}");
    assert!(
        css.contains(
            ".anvil-actions > button,\n.anvil-actions > a,\n.anvil-actions > form > button {\n  flex: 1 1 auto;"
        ),
        "{css}"
    );
    assert!(!css.contains("flex: 1 1 8rem"), "{css}");
}

/// A [`BootstrapService`] over the test app's storage (only to create the console client).
fn bootstrap(app: &TestApp) -> anvil_core::service::bootstrap::BootstrapService {
    struct Frozen(time::OffsetDateTime);
    impl anvil_core::ports::Clock for Frozen {
        fn now(&self) -> time::OffsetDateTime {
            self.0
        }
    }
    anvil_core::service::bootstrap::BootstrapService {
        storage: app.storage_arc(),
        clock: std::sync::Arc::new(Frozen(app.clock().now())),
        kek: app.kek_arc(),
        hasher: std::sync::Arc::new(
            anvil_web::adapters::argon2::Argon2Pool::new(
                argon2::Params::new(256, 1, 1, None).expect("test argon2 params"),
                1,
            )
            .expect("argon2 pool"),
        ),
        policy: app.config.password_policy,
        public_url: app.config.public_url.clone(),
    }
}

#[tokio::test]
async fn console_sign_in_names_the_console_like_its_brand() {
    // 09.3-22 (R9): the admin sign-in said "to continue to AnvilID Console" under the brand
    // "AnvilID console"; the built-in console client is now named like the brand (localized).
    use anvil_core::service::bootstrap::{CONSOLE_CLIENT_ID, CONSOLE_CLIENT_NAME};
    let app = TestApp::new().await;
    bootstrap(&app)
        .ensure_console_client(&app.config.public_url)
        .await
        .expect("console client");
    let system = system_tenant(&app).id;
    let client = app
        .storage()
        .clients()
        .get(system, CONSOLE_CLIENT_ID)
        .await
        .expect("lookup")
        .expect("console client");
    assert_eq!(client.name, CONSOLE_CLIENT_NAME);
    let id = AuthRequestId(uuid::Uuid::now_v7());
    let now = app.clock().now();
    app.storage()
        .grants()
        .create_authorization_request(
            system,
            &NewAuthorizationRequest {
                id,
                client_id: CONSOLE_CLIENT_ID.to_owned(),
                params: token_support::params("openid", Some(token_support::CHALLENGE)),
                created_at: now,
                expires_at: now + time::Duration::minutes(15),
            },
        )
        .await
        .expect("request stored");
    let html = app
        .get(&format!("/t/system/ui/login?request={}", id.0))
        .await
        .html();
    assert!(
        html.contains("<p class=\"anvil-tenant\">AnvilID console</p>"),
        "{html}"
    );
    assert_eq!(
        text_of(&html, "continue-to"),
        "to continue to AnvilID console"
    );
    assert!(!html.contains("AnvilID Console"), "one casing: {html}");
    let html = app
        .get(&format!(
            "/t/system/ui/login?request={}&ui_locales=de",
            id.0
        ))
        .await
        .html();
    assert_eq!(text_of(&html, "continue-to"), "weiter zu AnvilID-Konsole");
    // Any other application keeps its own name (see sign_in_for_an_app_says_to_continue_to_it).
}
