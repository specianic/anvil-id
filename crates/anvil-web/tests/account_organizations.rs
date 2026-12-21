//! The organizations account page on the selected backend (`ANVILID_TEST_DB`): the list with the
//! user's roles, the navigation entry and empty state, leaving an organization through the
//! confirmation step (audited `org_member_removed` with the user as actor), the decision that the
//! last org admin may leave, and the refusals: an org the user is not in, another user's
//! membership, a missing or wrong CSRF token, a missing flow cookie and no session.

mod support;
mod ui_helpers;

use anvil_core::model::{
    ActorKind, AuditAction, AuditQuery, NewMembership, NewOrganization, NewRole, OrgId,
    OrgSettings, Organization, Role, RoleId, TenantId, User, UserId,
};
use anvil_core::ports::Clock as _;
use axum::body::Body;
use axum::http::{Method, Request, header};
use serde_json::json;
use support::{TestApp, TestResponse, csrf_from};
use ui_helpers::*;

const ALICE: &str = "alice@example.com";
const BOB: &str = "bob@example.com";
const PASSWORD: &str = "correct horse battery";
const PAGE: &str = "/ui/account/organizations";

// ---------------------------------------------------------------------------------------------
// Helpers (test code only)
// ---------------------------------------------------------------------------------------------

struct Fixture {
    app: TestApp,
    tenant: TenantId,
    alice: User,
    bob: User,
}

/// Alice and Bob are registered; Alice is signed in.
async fn fixture() -> Fixture {
    let app = TestApp::new().await;
    let tenant = default_tenant(&app).id;
    register(&app, "", BOB, PASSWORD).await;
    app.clear_cookies();
    register(&app, "", ALICE, PASSWORD).await;
    let resp = login(&app, "", ALICE, PASSWORD).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    take_emails(&app).await;
    let users = app.storage().users();
    let alice = users.get_by_email(tenant, ALICE).await.unwrap().unwrap();
    let bob = users.get_by_email(tenant, BOB).await.unwrap().unwrap();
    Fixture {
        app,
        tenant,
        alice,
        bob,
    }
}

impl Fixture {
    async fn org(&self, slug: &str, name: &str) -> Organization {
        self.app
            .storage()
            .organizations()
            .create(
                self.tenant,
                &NewOrganization {
                    id: OrgId::new_v7(),
                    slug: slug.into(),
                    display_name: name.into(),
                    mfa_policy: None,
                    settings: OrgSettings::default(),
                    metadata: json!({}),
                    created_at: self.app.clock().now(),
                },
            )
            .await
            .expect("org")
    }

    async fn role(&self, org: &Organization, name: &str, perms: &[&str]) -> Role {
        self.app
            .storage()
            .roles()
            .create(
                self.tenant,
                &NewRole {
                    id: RoleId::new_v7(),
                    org_id: Some(org.id),
                    name: name.into(),
                    description: String::new(),
                    permissions: perms.iter().map(|p| (*p).to_owned()).collect(),
                    created_at: self.app.clock().now(),
                },
            )
            .await
            .expect("role")
    }

    async fn join(&self, org: &Organization, user: &User, roles: &[&Role]) {
        self.app
            .storage()
            .organizations()
            .add_member(
                self.tenant,
                &NewMembership {
                    org_id: org.id,
                    user_id: user.id,
                    role_ids: roles.iter().map(|r| r.id).collect(),
                    created_at: self.app.clock().now(),
                },
            )
            .await
            .expect("member");
    }

    async fn is_member(&self, org: &Organization, user: UserId) -> bool {
        self.app
            .storage()
            .organizations()
            .is_member(self.tenant, org.id, user)
            .await
            .expect("is_member")
    }

    async fn removed_events(&self) -> Vec<anvil_core::model::AuditEvent> {
        self.app
            .storage()
            .audit()
            .query(
                self.tenant,
                &AuditQuery {
                    limit: 200,
                    ..AuditQuery::default()
                },
            )
            .await
            .expect("audit")
            .items
            .into_iter()
            .filter(|e| e.action == AuditAction::OrgMemberRemoved)
            .collect()
    }
}

async fn page(app: &TestApp) -> String {
    let resp = app.get(PAGE).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    resp.html()
}

/// The `action` of the form with `id`, as a path.
fn action_of(app: &TestApp, html: &str, form_id: &str) -> String {
    let start = html
        .find(&format!("<form id=\"{form_id}\""))
        .unwrap_or_else(|| panic!("form #{form_id} in {html}"));
    form_action(app, &html[start..])
}

/// The page's leave action for `org` (Alice must be a member) and its CSRF token.
async fn leave_form(app: &TestApp, org: &Organization) -> (String, String) {
    let html = page(app).await;
    (
        action_of(app, &html, &format!("org-leave-{}", org.id)),
        csrf_from(&html),
    )
}

/// The page's binding, with the leave URL pointed at `org` (any org id).
async fn forged_leave(app: &TestApp, org: &str) -> (String, String) {
    let html = page(app).await;
    // Every page carries the account navigation; take the flow of the page's own binding from
    // a form if there is one, else start one through the email page.
    let flow = html
        .find("?flow=")
        .map(|i| html[i + 6..i + 6 + 36].to_owned())
        .expect("a flow-bound form");
    (format!("{PAGE}/{org}/leave?flow={flow}"), csrf_from(&html))
}

fn assert_message(resp: &TestResponse, status: u16, key: &str) {
    assert_eq!(resp.status, status, "{}", resp.text());
    assert!(
        message_keys(&resp.html()).contains(&key.to_owned()),
        "{key}: {}",
        resp.text()
    );
}

// ---------------------------------------------------------------------------------------------
// Page
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn page_needs_a_session_is_in_the_navigation_and_has_an_empty_state() {
    let app = TestApp::new().await;
    let resp = app.get(PAGE).await;
    assert_eq!(resp.status, 303);
    assert!(
        support::location(&resp).ends_with("/ui/login?return_to=%2Fui%2Faccount%2Forganizations"),
        "{}",
        support::location(&resp)
    );

    let f = fixture().await;
    let resp = f.app.get(PAGE).await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert_eq!(
        resp.headers
            .get("cache-control")
            .map(|v| v.to_str().unwrap()),
        Some("no-store")
    );
    let html = resp.html().replace("&#x2f;", "/");
    assert!(
        html.contains(
            r#"id="account-nav-organizations" href="/ui/account/organizations" aria-current="page""#
        ),
        "{html}"
    );
    // The way back and the phone route to every section.
    assert!(html.contains("id=\"account-nav-overview\""));
    assert!(html.contains("id=\"account-nav-all\""));
    assert!(html.contains("id=\"organizations-empty\""), "{html}");
    assert!(html.contains("id=\"organizations-empty-hint\""), "{html}");
    assert!(!html.contains("<script"), "no script");
    // Linked from the overview and the other account pages.
    let overview = f.app.get("/ui/account/").await.html();
    assert!(overview.contains("id=\"overview-link-organizations\""));
    let security = f.app.get("/ui/account/security").await.html();
    assert!(security.contains("id=\"account-nav-organizations\""));
}

#[tokio::test]
async fn page_lists_the_users_organizations_with_their_roles_only() {
    let f = fixture().await;
    let acme = f.org("acme", "Acme <Corp>").await;
    let globex = f.org("globex", "Globex").await;
    let bobs = f.org("bobs", "Bob's Club").await;
    let billing = f.role(&acme, "billing", &["invoices:read"]).await;
    f.join(&acme, &f.alice, &[&billing]).await;
    f.join(&globex, &f.alice, &[]).await;
    f.join(&bobs, &f.bob, &[]).await;

    let html = page(&f.app).await;
    assert!(html.contains("id=\"organization-list\""), "{html}");
    assert!(html.contains(&format!("id=\"org-{}\"", acme.id)));
    assert!(html.contains(&format!("id=\"org-{}\"", globex.id)));
    assert!(!html.contains(&format!("id=\"org-{}\"", bobs.id)), "{html}");
    assert!(!html.contains("Bob&#x27;s Club") && !html.contains("Bob's Club"));
    assert!(html.contains("Acme &lt;Corp&gt;"), "escaped: {html}");
    let roles = &html[html.find(&format!("id=\"org-{}-roles\"", acme.id)).unwrap()..];
    assert!(roles[..200].contains("<code>billing</code>"), "{roles}");
    assert!(!html.contains("id=\"organizations-empty\""));
}

// ---------------------------------------------------------------------------------------------
// Leave
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn leaving_needs_confirmation_and_is_audited_with_the_user_as_actor() {
    let f = fixture().await;
    let acme = f.org("acme", "Acme").await;
    f.join(&acme, &f.alice, &[]).await;
    f.join(&acme, &f.bob, &[]).await;

    let (action, csrf) = leave_form(&f.app, &acme).await;
    // The first POST only asks.
    let resp = f
        .app
        .post_form_follow(&action, &[("csrf_token", &csrf)])
        .await;
    assert_eq!(resp.status, 200, "{}", resp.text());
    let html = resp.html();
    assert!(
        html.contains("data-action=\"leave-organization\""),
        "{html}"
    );
    assert!(html.contains("Acme"));
    assert!(f.is_member(&acme, f.alice.id).await, "nothing changed yet");
    assert!(f.removed_events().await.is_empty());

    // The confirmed POST leaves.
    let confirm_action = action_of(&f.app, &html, "form-confirm");
    let resp = f
        .app
        .post_form_follow(
            &confirm_action,
            &[("csrf_token", &csrf), ("confirm", "yes")],
        )
        .await;
    assert_message(&resp, 200, "organizations.left");
    assert!(resp.html().contains("id=\"organizations-empty\""));
    assert!(!f.is_member(&acme, f.alice.id).await);
    assert!(f.is_member(&acme, f.bob.id).await, "others stay");
    let events = f.removed_events().await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].actor.kind, ActorKind::User);
    assert_eq!(
        events[0].actor.id.as_deref(),
        Some(f.alice.id.to_string().as_str())
    );
    assert_eq!(
        events[0].target.as_deref(),
        Some(f.alice.id.to_string().as_str())
    );

    // Again: no longer a member.
    let resp = f
        .app
        .post_form_follow(
            &confirm_action,
            &[("csrf_token", &csrf), ("confirm", "yes")],
        )
        .await;
    assert_message(&resp, 404, "organizations.not_found");
    assert_eq!(f.removed_events().await.len(), 1);
}

#[tokio::test]
async fn the_last_org_admin_may_leave() {
    let f = fixture().await;
    let acme = f.org("acme", "Acme").await;
    let admin = f.role(&acme, "admin", &["org:admin"]).await;
    f.join(&acme, &f.alice, &[&admin]).await;
    f.join(&acme, &f.bob, &[]).await;
    let (action, csrf) = leave_form(&f.app, &acme).await;
    let resp = f
        .app
        .post_form_follow(&action, &[("csrf_token", &csrf), ("confirm", "yes")])
        .await;
    assert_message(&resp, 200, "organizations.left");
    assert!(!f.is_member(&acme, f.alice.id).await);
}

#[tokio::test]
async fn another_users_membership_or_an_org_without_the_user_is_refused() {
    let f = fixture().await;
    let acme = f.org("acme", "Acme").await;
    let bobs = f.org("bobs", "Bob's Club").await;
    f.join(&acme, &f.alice, &[]).await;
    f.join(&bobs, &f.bob, &[]).await;

    // Bob's org (Alice is not in it), an unknown org and a malformed id: 404, nothing changes,
    // also with confirm=yes.
    for org in [
        bobs.id.to_string(),
        OrgId::new_v7().to_string(),
        "not-an-id".to_owned(),
    ] {
        let (action, csrf) = forged_leave(&f.app, &org).await;
        for pairs in [
            vec![("csrf_token", csrf.as_str())],
            vec![("csrf_token", csrf.as_str()), ("confirm", "yes")],
        ] {
            let resp = f.app.post_form_follow(&action, &pairs).await;
            assert_message(&resp, 404, "organizations.not_found");
        }
    }
    assert!(f.is_member(&bobs, f.bob.id).await, "Bob's membership stays");
    assert!(f.is_member(&acme, f.alice.id).await);
    assert!(f.removed_events().await.is_empty());

    // Bob's own page and flow cannot be used by Alice's browser, and Alice's leave URL with
    // Bob's org id never touches Bob's membership either (the flow belongs to Alice).
    let (action, csrf) = leave_form(&f.app, &acme).await;
    let bob_action = action.replace(&acme.id.to_string(), &bobs.id.to_string());
    let resp = f
        .app
        .post_form_follow(&bob_action, &[("csrf_token", &csrf), ("confirm", "yes")])
        .await;
    assert_message(&resp, 404, "organizations.not_found");
    assert!(f.is_member(&bobs, f.bob.id).await);
}

#[tokio::test]
async fn leave_without_csrf_wrong_token_flow_cookie_or_session_changes_nothing() {
    let f = fixture().await;
    let acme = f.org("acme", "Acme").await;
    f.join(&acme, &f.alice, &[]).await;
    let (action, csrf) = leave_form(&f.app, &acme).await;

    for pairs in [
        vec![("confirm", "yes")],
        vec![("csrf_token", "wrong"), ("confirm", "yes")],
    ] {
        let resp = f.app.post_form_follow(&action, &pairs).await;
        assert_eq!(resp.status, 403, "{pairs:?}");
        assert_eq!(error_key(&resp.html()).as_deref(), Some("csrf"));
    }
    // Missing flow parameter.
    let no_flow = action.split('?').next().unwrap().to_owned();
    let resp = f
        .app
        .post_form_follow(&no_flow, &[("csrf_token", &csrf), ("confirm", "yes")])
        .await;
    assert_eq!(resp.status, 403);

    // Without the flow cookie (another browser) the token alone is not enough.
    let mut jar = f.app.cookies();
    jar.retain(|k, _| !k.contains("anvil_flow_"));
    let cookie = jar
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ");
    let resp = f
        .app
        .send(
            Request::builder()
                .method(Method::POST)
                .uri(&action)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, cookie)
                .body(Body::from(format!("csrf_token={csrf}&confirm=yes")))
                .expect("request"),
        )
        .await;
    assert_eq!(resp.status, 403);

    // Bob's browser (his session, his flow cookie) with Alice's flow and token.
    f.app.clear_cookies();
    login(&f.app, "", BOB, PASSWORD).await;
    page(&f.app).await;
    let resp = f
        .app
        .post_form_follow(&action, &[("csrf_token", &csrf), ("confirm", "yes")])
        .await;
    assert_eq!(resp.status, 403, "{}", resp.text());

    // Signed out: to the sign-in page.
    f.app.clear_cookies();
    let resp = f
        .app
        .post_form(&action, &[("csrf_token", &csrf), ("confirm", "yes")])
        .await;
    assert_eq!(resp.status, 303);
    assert!(support::location(&resp).contains("/ui/login"));

    assert!(f.is_member(&acme, f.alice.id).await, "nothing changed");
    assert!(f.removed_events().await.is_empty());
}
