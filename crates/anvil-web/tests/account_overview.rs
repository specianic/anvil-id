//! The account overview (09.3, UI-09, UI-13): `/ui/account/` is the landing of the account area.
//!
//! It shows the user's name, email with its verified state, the 2-step verification status, the
//! active sessions count and a link to each section, with no JavaScript. `/ui/account` answers 303
//! to it; a signed-out visit signs in and comes back (`return_to=/ui/account/`, an allowlisted
//! target, see also `account_return_to.rs`). Selected backend via `ANVILID_TEST_DB`.

mod support;
mod ui_helpers;

use anvil_core::model::RegistrationMode;
use anvil_core::ports::Clock as _;
use support::{TestApp, location};
use ui_helpers::to_path;

const ALICE: &str = "alice@example.com";
const PASSWORD: &str = "correct horse battery staple";

async fn app() -> TestApp {
    TestApp::with(|c| c.rate_limits.enabled = false).await
}

/// Registers and signs in Alice on the tenant at `base` ("" or "/t/{slug}").
async fn signed_in_at(app: &TestApp, base: &str) {
    ui_helpers::register(app, base, ALICE, PASSWORD).await;
    let resp = ui_helpers::login(app, base, ALICE, PASSWORD).await;
    assert!(resp.status == 200 || resp.status == 303, "{}", resp.text());
}

/// A tenant `slug` with open registration and Alice signed in to it.
async fn signed_in_tenant(app: &TestApp, slug: &str) {
    let tenant = if slug == anvil_core::model::SYSTEM_TENANT_SLUG {
        ui_helpers::system_tenant(app)
    } else {
        ui_helpers::create_tenant(app, slug).await
    };
    let mut settings = tenant.settings.clone();
    settings.registration = RegistrationMode::Open;
    ui_helpers::set_settings(app, tenant.id, settings).await;
    signed_in_at(app, &format!("/t/{slug}")).await;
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

/// The `href` of the element with `id`, decoded like a browser would (`None` when absent).
fn href(html: &str, id: &str) -> Option<String> {
    let at = html.find(&format!("id=\"{id}\""))?;
    let start = html[..at].rfind('<')?;
    let end = html[at..].find('>')? + at;
    let t = &html[start..end];
    let a = t.find("href=\"")? + "href=\"".len();
    let b = t[a..].find('"')? + a;
    Some(t[a..b].replace("&#x2f;", "/").replace("&amp;", "&"))
}

#[tokio::test]
async fn overview_shows_the_account_facts_and_links_each_section() {
    let app = app().await;
    // The registration's session (its cookie forgotten by the helper) and this sign-in's.
    signed_in_at(&app, "").await;
    let resp = app.get("/ui/account/").await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert_eq!(resp.header("cache-control"), Some("no-store"));
    let html = resp.html();
    assert!(html.contains("id=\"account-overview\""), "{html}");
    assert!(
        html.contains("<h1 id=\"page-heading\">Your account</h1>"),
        "{html}"
    );
    // The facts: email and its state, 2-step verification, sessions.
    assert!(
        html.contains("<bdi id=\"overview-email\">alice@<wbr>example<wbr>.com</bdi>"),
        "{html}"
    );
    assert!(html.contains("id=\"overview-email-unverified\""), "{html}");
    assert!(!html.contains("id=\"overview-email-verified\""), "{html}");
    assert!(
        tag(&html, "overview-two-step").contains("data-state=\"off\""),
        "{html}"
    );
    assert!(
        tag(&html, "overview-sessions-count").contains("data-count=\"2\""),
        "{html}"
    );
    assert!(html.contains("2 active sessions"), "{html}");
    assert!(html.contains("No name set"), "{html}");
    // A link to each section (Linked accounts only with connections, Attributes only with
    // user-editable attributes).
    for section in [
        "profile",
        "email",
        "password",
        "security",
        "sessions",
        "apps",
        "organizations",
    ] {
        assert_eq!(
            href(&html, &format!("overview-link-{section}")),
            Some(format!("/ui/account/{section}")),
            "{section}"
        );
    }
    assert!(!html.contains("id=\"overview-link-attributes\""), "{html}");
    // The navigation starts with the overview, marked current.
    let overview = tag(&html, "account-nav-overview");
    assert!(overview.contains("href=\"/ui/account/\""), "{overview}");
    assert!(overview.contains("aria-current=\"page\""), "{overview}");
    assert_eq!(html.matches("aria-current=\"page\"").count(), 1, "{html}");
    assert!(html.find("account-nav-overview") < html.find("account-nav-profile"));
    // No JavaScript, and no form besides the header's sign-out and, for this unverified
    // address, "Send a new verification email".
    assert!(!html.contains("<script"), "{html}");
    assert_eq!(html.matches("<form").count(), 2, "{html}");
    assert!(
        html.contains("<form id=\"overview-verify-resend\" method=\"post\""),
        "{html}"
    );
    assert!(
        html.contains("<form id=\"form-sign-out\" method=\"post\""),
        "{html}"
    );

    // A verified email shows the badge; a second session is counted.
    let tenant = ui_helpers::default_tenant(&app);
    let user = app
        .storage()
        .users()
        .get_by_email(tenant.id, ALICE)
        .await
        .expect("lookup")
        .expect("alice");
    app.storage()
        .users()
        .update(
            tenant.id,
            user.id,
            &anvil_core::model::UserUpdate {
                email_verified: Some(true),
                ..anvil_core::model::UserUpdate::default()
            },
            app.clock().now(),
        )
        .await
        .expect("update")
        .expect("user");
    // A second browser signs in (the first session stays active).
    app.clear_cookies();
    let resp = ui_helpers::login(&app, "", ALICE, PASSWORD).await;
    assert!(resp.status == 200 || resp.status == 303, "{}", resp.text());
    let html = app.get("/ui/account/").await.html();
    let badge = tag(&html, "overview-email-verified");
    assert!(badge.contains("class=\"anvil-badge\""), "{badge}");
    assert!(!html.contains("id=\"overview-email-unverified\""), "{html}");
    // Verified: the sign-out is the only form again.
    assert_eq!(html.matches("<form").count(), 1, "{html}");
    assert!(
        tag(&html, "overview-sessions-count").contains("data-count=\"3\""),
        "{html}"
    );
    assert!(html.contains("3 active sessions"), "{html}");
}

#[tokio::test]
async fn bare_account_path_redirects_to_the_overview() {
    let app = app().await;
    // Signed out or in, with or without a query: 303 to the overview of the same tenant.
    let resp = app.get("/ui/account").await;
    assert_eq!(resp.status, 303, "{}", resp.text());
    assert_eq!(location(&resp), "https://op.test/ui/account/");
    assert_eq!(resp.header("cache-control"), Some("no-store"));
    let resp = app.get("/ui/account?x=https://evil.example").await;
    assert_eq!(resp.status, 303);
    assert_eq!(location(&resp), "https://op.test/ui/account/");

    signed_in_tenant(&app, "acme").await;
    let resp = app.get("/t/acme/ui/account").await;
    assert_eq!(resp.status, 303, "{}", resp.text());
    assert_eq!(location(&resp), "https://op.test/t/acme/ui/account/");
    let page = app.follow(&resp).await;
    assert_eq!(page.status, 200, "{}", page.text());
    let html = page.html();
    assert!(html.contains("id=\"account-overview\""), "{html}");
    assert_eq!(
        href(&html, "account-nav-overview").as_deref(),
        Some("/t/acme/ui/account/")
    );
    assert_eq!(
        href(&html, "overview-link-security").as_deref(),
        Some("/t/acme/ui/account/security")
    );
}

#[tokio::test]
async fn signed_out_overview_signs_in_and_comes_back() {
    let app = app().await;
    ui_helpers::register(&app, "", ALICE, PASSWORD).await;
    app.clear_cookies();
    let resp = app.get("/ui/account/").await;
    assert_eq!(resp.status, 303, "{}", resp.text());
    assert_eq!(resp.header("cache-control"), Some("no-store"));
    let login = location(&resp);
    assert_eq!(
        login,
        "https://op.test/ui/login?return_to=%2Fui%2Faccount%2F"
    );
    let resp = ui_helpers::submit_form(
        &app,
        &to_path(&app, &login),
        &[("identifier", ALICE), ("password", PASSWORD)],
    )
    .await;
    assert_eq!(resp.status, 303, "{}", resp.text());
    assert_eq!(location(&resp), "https://op.test/ui/account/");
    let page = app.follow(&resp).await;
    assert_eq!(page.status, 200, "{}", page.text());
    assert!(page.html().contains("id=\"account-overview\""));

    // The same on a path tenant: the overview of that tenant.
    app.clear_cookies();
    ui_helpers::create_tenant(&app, "acme").await;
    let resp = app.get("/t/acme/ui/account/").await;
    assert_eq!(resp.status, 303);
    assert_eq!(
        location(&resp),
        "https://op.test/t/acme/ui/login?return_to=%2Fui%2Faccount%2F"
    );
}

#[tokio::test]
async fn signed_in_page_links_the_overview() {
    let app = app().await;
    ui_helpers::register(&app, "", ALICE, PASSWORD).await;
    let resp = ui_helpers::login(&app, "", ALICE, PASSWORD).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert_eq!(
        href(&resp.html(), "link-account").as_deref(),
        Some("https://op.test/ui/account/")
    );
}

/// Every account page (one per account route).
const ACCOUNT_PAGES: [&str; 9] = [
    "/ui/account/",
    "/ui/account/profile",
    "/ui/account/email",
    "/ui/account/password",
    "/ui/account/security",
    "/ui/account/sessions",
    "/ui/account/apps",
    "/ui/account/linked",
    "/ui/account/attributes",
];

/// UI-13: in the system tenant (the installation's administrators) every account page header
/// leads back to the console; an application tenant's account pages never show it, and their way
/// back is the overview entry first in the navigation.
#[tokio::test]
async fn system_tenant_account_pages_lead_back_to_the_console() {
    let app = app().await;
    signed_in_tenant(&app, anvil_core::model::SYSTEM_TENANT_SLUG).await;
    for page in ACCOUNT_PAGES {
        let path = format!("/t/system{page}");
        let resp = app.get(&path).await;
        assert_eq!(resp.status, 200, "{path}: {}", resp.text());
        let html = resp.html();
        assert_eq!(
            href(&html, "link-console").as_deref(),
            Some("https://op.test/console/"),
            "{path}"
        );
        assert!(html.contains(">Back to console</a>"), "{path}");
        // Inside the header, after the identity.
        let header = html.find("id=\"account-header\"").expect("header");
        let nav = html.find("id=\"account-nav\"").expect("nav");
        let console = html.find("id=\"link-console\"").expect("console");
        assert!(header < console && console < nav, "{path}");
    }

    signed_in_tenant(&app, "acme").await;
    for page in ACCOUNT_PAGES {
        let path = format!("/t/acme{page}");
        let resp = app.get(&path).await;
        assert_eq!(resp.status, 200, "{path}: {}", resp.text());
        let html = resp.html();
        assert!(!html.contains("id=\"link-console\""), "{path}: {html}");
        assert!(!html.contains("/console/"), "{path}");
        assert_eq!(
            href(&html, "account-nav-overview").as_deref(),
            Some("/t/acme/ui/account/"),
            "{path}: the way back"
        );
    }
}

/// Linked accounts is offered only when the tenant has an upstream connection (the page stays
/// reachable when opened directly, without a navigation entry).
#[tokio::test]
async fn linked_accounts_entry_only_with_upstream_connections() {
    use anvil_core::model::{ConnectionConfig, ConnectionId, NewConnection, OidcConfig};

    let app = app().await;
    signed_in_at(&app, "").await;
    for page in ACCOUNT_PAGES {
        let html = app.get(page).await.html();
        // 09.3-18: not even on /linked opened directly (it no longer brings the item back).
        assert!(
            !html.contains("id=\"account-nav-linked\""),
            "{page}: {html}"
        );
    }
    let html = app.get("/ui/account/").await.html();
    assert!(!html.contains("id=\"overview-link-linked\""), "{html}");

    let tenant = ui_helpers::default_tenant(&app);
    app.storage()
        .connections()
        .create(
            tenant.id,
            &NewConnection {
                id: ConnectionId::new_v7(),
                org_id: None,
                slug: "corp".into(),
                display_name: "Corporate".into(),
                enabled: true,
                config: ConnectionConfig::Oidc(OidcConfig {
                    issuer: "https://idp.example.test".into(),
                    client_id: "anvil".into(),
                    scopes: vec!["openid".into()],
                    use_pkce: true,
                    fetch_userinfo: false,
                }),
                secret_enc: None,
                trust_email_verified: false,
                created_at: app.clock().now(),
            },
        )
        .await
        .expect("connection");
    for page in ACCOUNT_PAGES {
        let html = app.get(page).await.html();
        assert_eq!(
            href(&html, "account-nav-linked").as_deref(),
            Some("/ui/account/linked"),
            "{page}"
        );
        if page == "/ui/account/linked" {
            assert!(
                tag(&html, "account-nav-linked").contains("aria-current=\"page\""),
                "{page}"
            );
        }
    }
    let html = app.get("/ui/account/").await.html();
    assert_eq!(
        href(&html, "overview-link-linked").as_deref(),
        Some("/ui/account/linked")
    );
}

#[tokio::test]
async fn overview_stands_above_the_groups_and_the_header_shows_the_brand() {
    // 09.3-18: Overview is its own list before the first group (not under "Personal info"); the
    // header shows the monogram and the tenant name in the sign-in brand row.
    let app = app().await;
    signed_in_at(&app, "").await;
    for page in ACCOUNT_PAGES {
        let html = app.get(page).await.html();
        let overview = html.find("id=\"account-nav-overview\"").expect("overview");
        let first_group = html
            .find("class=\"anvil-account-nav-group\"")
            .expect("a group");
        assert!(overview < first_group, "{page}: overview before the groups");
        assert!(
            html.find("id=\"account-nav-profile\"") > Some(first_group),
            "{page}"
        );
        // Order of the ids is unchanged.
        assert!(overview < html.find("id=\"account-nav-profile\"").expect("profile"));
        let header_start = html.find("id=\"account-header\"").expect("header");
        let header_end = html[header_start..].find("</header>").expect("end") + header_start;
        let header = &html[header_start..header_end];
        assert!(
            header.contains("class=\"anvil-brand-row\""),
            "{page}: {header}"
        );
        assert!(
            header.contains(
                "<span class=\"anvil-monogram\" id=\"brand-monogram\" aria-hidden=\"true\">"
            ),
            "{page}: {header}"
        );
        assert!(
            header.contains("<p class=\"anvil-tenant\">Default</p>"),
            "{page}: {header}"
        );
        // No h2 repeats the page heading.
        let h1_at =
            html.find("<h1 id=\"page-heading\">").expect("h1") + "<h1 id=\"page-heading\">".len();
        let h1 = html[h1_at..h1_at + html[h1_at..].find("</h1>").expect("h1 end")].to_lowercase();
        for h2 in html.split("<h2").skip(1) {
            let text =
                h2[h2.find('>').expect("h2") + 1..h2.find("</h2>").expect("h2 end")].to_lowercase();
            assert!(!text.contains(&h1), "{page}: h2 {text:?} repeats h1 {h1:?}");
        }
    }
}

#[tokio::test]
async fn phone_navigation_ends_with_all_settings_and_the_overview_lists_sections_first() {
    // 09.3-22: every account page's navigation ends with "All settings" (#account-nav-all), the
    // overview's section list (#overview-links), which comes before the cards. On a phone the
    // current group's heading is a visible label and the overview shows no navigation (CSS).
    let app = app().await;
    signed_in_at(&app, "").await;
    for page in ACCOUNT_PAGES {
        let html = app.get(page).await.html();
        assert_eq!(
            href(&html, "account-nav-all").as_deref(),
            Some("/ui/account/#overview-links"),
            "{page}"
        );
        assert_eq!(
            tag(&html, "account-nav-all"),
            "<a id=\"account-nav-all\" href=\"/ui/account/#overview-links\">",
            "{page}"
        );
        // The last entry of the navigation, after every group.
        let nav_start = html.find("id=\"account-nav\"").expect("nav");
        let nav_end = html[nav_start..].find("</nav>").expect("nav end") + nav_start;
        let nav = &html[nav_start..nav_end];
        let all = nav
            .find("id=\"account-nav-all\"")
            .expect("all settings in the nav");
        assert!(
            nav.rfind("class=\"anvil-account-nav-group\"") < Some(all),
            "{page}"
        );
        assert!(
            nav[all..].find("<a ").is_none(),
            "{page}: All settings is last"
        );
        assert!(html.contains(">All settings</a></p>\n</nav>"), "{page}");
    }
    let html = app.get("/ui/account/").await.html();
    let links = html.find("id=\"overview-links\"").expect("section list");
    let cards = html.find("id=\"overview-cards\"").expect("cards");
    assert!(links < cards, "the section list comes first");

    let css = app.get("/assets/anvil.css").await.text();
    let phone = css
        .split("@media (max-width: 47.99rem) {")
        .skip(1)
        .find(|b| b.contains(".anvil-account-nav-all"))
        .expect("phone rules");
    assert!(
        phone.contains(".anvil-layout-account .anvil-account-nav:has(#account-nav-overview[aria-current=\"page\"]),"),
        "no navigation on the overview: {phone}"
    );
    let heading = phone
        .split(".anvil-layout-account .anvil-account-nav-heading {")
        .nth(1)
        .expect("visible group label on a phone");
    let heading = &heading[..heading.find('}').expect("rule end")];
    assert!(
        heading.contains("position: static;") && heading.contains("clip-path: none;"),
        "{heading}"
    );
    // Hidden outside the phone layout.
    assert!(
        css.contains(".anvil-account-nav-all {\n  display: none;"),
        "{css}"
    );
}

#[tokio::test]
async fn header_way_back_links_are_secondary_buttons() {
    // 09.3-22: "Back to console" is a secondary button like Sign out, not a small text link.
    let app = app().await;
    signed_in_tenant(&app, anvil_core::model::SYSTEM_TENANT_SLUG).await;
    let html = app.get("/t/system/ui/account/").await.html();
    assert!(
        tag(&html, "link-console")
            .starts_with("<a id=\"link-console\" class=\"anvil-button-secondary\" href="),
        "{html}"
    );
}
