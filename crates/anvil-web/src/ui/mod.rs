//! Browser-facing self-service pages. Every route here is behind the Fetch-Metadata CSRF layer,
//! except the upstream sign-in callback (`upstream::callback_routes`): a provider may return with
//! a cross-site `form_post`; that callback is protected by state, binding cookie and nonce. The
//! SAML assertion consumer service (`saml::callback_routes`) is exempt for the same reason (the
//! HTTP-POST binding is a cross-site form post).

mod account_apps;
mod account_confirm;
// Phase 5 (pre-declared by plan 05-02; the owning plan adds its routes)
mod account_attributes;
mod account_linked;
mod account_organizations;
mod account_overview;
mod account_profile;
mod account_security;
mod account_sessions;
mod consent;
mod email_code;
mod flash;
pub(crate) mod flow_driver;
mod format;
mod login;
mod logout;
mod mfa;
pub(crate) mod nav;
mod preview;
mod recovery;
mod recovery_code_sign_in;
mod registration;
mod select_account;
mod setup;
mod upstream;
mod verification;
// Phase 6 (pre-declared by plan 06-04; the owning plans add their routes)
mod invitation;
mod saml;
mod select_organization;

use axum::Router;

use crate::layers::csrf::fetch_metadata_layer;
use crate::state::AppState;

/// The shared body-limit rejection check, also used by the admin API's JSON extractor.
pub(crate) use login::rejection_is_too_large;

/// All UI routes (tenant-relative paths), behind the Fetch-Metadata CSRF layer; the upstream
/// callback and the SAML ACS are merged after the layer and are not covered by it.
pub fn routes() -> Router<AppState> {
    Router::new()
        .merge(login::routes())
        .merge(registration::routes())
        .merge(verification::routes())
        .merge(recovery::routes())
        .merge(setup::routes())
        .merge(mfa::routes())
        .merge(consent::routes())
        .merge(account_overview::routes())
        .merge(account_security::routes())
        .merge(account_sessions::routes())
        .merge(account_apps::routes())
        .merge(account_profile::routes())
        .merge(account_linked::routes())
        .merge(account_organizations::routes())
        .merge(account_attributes::routes())
        .merge(select_account::routes())
        .merge(email_code::routes())
        .merge(recovery_code_sign_in::routes())
        .merge(logout::routes())
        .merge(preview::routes())
        .merge(upstream::routes())
        .merge(select_organization::routes())
        .merge(invitation::routes())
        .merge(saml::routes())
        .layer(fetch_metadata_layer())
        // After the layer: exempt from the Fetch-Metadata check (cross-site `form_post`).
        .merge(upstream::callback_routes())
        // After the layer: the SAML HTTP-POST binding to the ACS is cross-site.
        .merge(saml::callback_routes())
}

#[cfg(test)]
mod tests {
    use crate::render::Renderer;

    #[test]
    fn account_base_marks_the_current_section() {
        let r = Renderer::new(None).expect("renderer");
        let html = r
            .page(
                "account_base.html",
                minijinja::context! {
                    page => minijinja::context! { title => "Sessions", asset_base => "/assets" },
                    account_base => "/t/acme",
                    account_nav => "sessions",
                },
            )
            .expect("renders")
            .0
            .replace("&#x2f;", "/");
        assert!(html.contains(r#"aria-label="Account""#), "{html}");
        assert!(
            html.contains(r#"href="/t/acme/ui/account/sessions" aria-current="page""#),
            "{html}"
        );
        assert_eq!(html.matches("aria-current").count(), 1, "{html}");
        assert!(html.contains(r#"href="/t/acme/ui/account/security""#));
        assert!(html.contains(r#"href="/t/acme/ui/account/apps""#));
        assert!(html.contains(r#"id="account-nav-overview" href="/t/acme/ui/account/""#));
        // No header, so no upstream connections known: Linked accounts is not offered.
        assert!(!html.contains("account-nav-linked"), "{html}");
        // 1.3 layout: opt-in body class, grouped navigation, heading inside the content column.
        assert!(
            html.contains(r#"<body class="anvil-layout-account">"#),
            "{html}"
        );
        assert_eq!(
            html.matches(r#"class="anvil-account-nav-group""#).count(),
            3
        );
        let nav = html.find(r#"id="account-nav""#).expect("nav");
        let main = html
            .find(r#"<main id="main" class="anvil-account-main""#)
            .expect("main");
        let h1 = html
            .find(r#"<h1 id="page-heading">Sessions</h1>"#)
            .expect("h1");
        let content = html.find(r#"id="account-content""#).expect("content");
        assert!(nav < main && main < h1 && h1 < content, "{html}");
        assert_eq!(html.matches("<main").count(), 1, "{html}");
    }

    fn header() -> minijinja::Value {
        minijinja::context! {
            email => "ada@example.test",
            sign_out_url => "/t/acme/logout",
            back_to_app => minijinja::context! { href => "https://app.test/", name => "App" },
            nav_query => "",
            console => "https://id.test/console/",
            linked_nav => true,
        }
    }

    #[test]
    fn account_base_keeps_the_header_contract_and_one_main() {
        let r = Renderer::new(None).expect("renderer");
        let html = r
            .page(
                "account_base.html",
                minijinja::context! {
                    page => minijinja::context! {
                        title => "Profile", asset_base => "/assets", tenant_name => "Acme",
                    },
                    account_nav => "profile",
                    account_header => header(),
                },
            )
            .expect("renders")
            .0
            .replace("&#x2f;", "/");
        for id in [
            r#"id="account-header""#,
            r#"<strong id="account-identity">ada@example.test</strong>"#,
            r#"id="link-back-to-app""#,
            r#"<form id="form-sign-out" method="post""#,
            r#"<button type="submit" id="sign-out-submit" class="anvil-button-secondary">"#,
            r#"<p class="anvil-tenant">Acme</p>"#,
            r#"<a id="link-console" class="anvil-button-secondary" href="https://id.test/console/">Back to console</a>"#,
            r#"<a id="link-back-to-app" class="anvil-button-secondary" href="#,
            r#"<a id="account-nav-all" href="/ui/account/#overview-links">All settings</a>"#,
            r#"id="account-nav-linked""#,
            r#"id="account-nav-overview""#,
            r#"<div class="anvil-brand-row">"#,
            r#"<ul class="anvil-account-nav-top">"#,
        ] {
            assert_eq!(html.matches(id).count(), 1, "{id}: {html}");
        }
        // Overview first in the navigation, in its own list above the groups (09.3-18).
        assert!(html.find("account-nav-overview") < html.find("account-nav-profile"));
        assert!(
            html.find("account-nav-overview") < html.find("class=\"anvil-account-nav-group\""),
            "{html}"
        );
        // Header (sign out) comes before the navigation, so the focus order is unchanged.
        assert!(html.find("sign-out-submit") < html.find("account-nav-profile"));
    }

    /// An operator's base.html from before 1.3 (no body_attrs/frame blocks) still renders the
    /// account pages: header, navigation and content inside its card.
    #[test]
    fn account_base_falls_back_to_an_old_base_override() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join("templates")).expect("templates dir");
        std::fs::write(
            dir.path().join("templates/base.html"),
            "<!DOCTYPE html><html><body><main id=\"main\" class=\"operator\">\
             <h1 id=\"page-heading\">{% block heading %}{{ page.title }}{% endblock %}</h1>\
             {% block content %}{% endblock %}</main></body></html>",
        )
        .expect("write base");
        let r = Renderer::new(Some(dir.path())).expect("renderer");
        let html = r
            .page(
                "account_password.html",
                minijinja::context! {
                    page => minijinja::context! { title => "Password", asset_base => "/assets" },
                    account_nav => "password",
                    account_header => header(),
                    csrf_token => "t", messages => minijinja::Value::from(Vec::<i32>::new()),
                    action => "/ui/account/password", has_password => true, recent_auth => true,
                },
            )
            .expect("renders")
            .0;
        assert!(!html.contains("anvil-layout-account"), "{html}");
        let main = html
            .find(r#"<main id="main" class="operator">"#)
            .expect("operator main");
        for id in [
            "id=\"account-header\"",
            "id=\"account-nav\"",
            "id=\"account-content\"",
            "id=\"password-form\"",
            "aria-current=\"page\"",
        ] {
            assert_eq!(html.matches(id).count(), 1, "{id}: {html}");
            assert!(html.find(id) > Some(main), "{id} inside the card: {html}");
        }
    }
}
