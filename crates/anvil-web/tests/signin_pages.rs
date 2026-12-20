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
    // The monogram comes before the tenant name, inside the card.
    assert!(html.find("brand-monogram") < html.find("anvil-tenant"));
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
