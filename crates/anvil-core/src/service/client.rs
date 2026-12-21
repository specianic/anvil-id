//! Client registration and management.
//!
//! [`validate_client`] holds every registration rule: redirect URIs (through the injected
//! [`RedirectValidator`]), the PKCE rule (only confidential clients may opt out), auth-method and
//! grant consistency, and the key rules for `private_key_jwt` (an inline `jwks` or a `jwks_uri`,
//! never both, RFC 7591 §2).
//! [`validate_client_options`] checks the 0.2 client options (token format, consent mode, ID-token
//! signing algorithm, tenant-wide introspection) against the client and its tenant, and
//! [`validate_client_phase4`] the 0.3 options: post-logout redirect URIs (the redirect URI rules),
//! the back-channel logout URI (absolute, no fragment, https or loopback http), allowed
//! resource indicators (RFC 8707 rules of `oauth::resource::parse_resources`) and the client
//! MFA policy. [`validate_client_policy`] holds the security-relevant combinations of the 1.0
//! fields (agent marker, native headless eligibility) and is called on every client write path:
//! admin API create and update, declarative configuration, dynamic registration (RFC 7591/7592)
//! and Client ID Metadata Documents.
//!
//! Every mutating [`ClientService`] method takes the acting administrator and the request context
//! and records exactly one audit event after the change commits (`client_created`,
//! `client_updated`, `client_deleted`, `client_secret_rotated`). Failed calls record nothing.
//! Audit details never carry a secret: updates list the changed field names only.

use std::sync::Arc;

use anvil_jose::Jwks;
use anvil_jose::encoding::{random_token, secret_hash};
use secrecy::{ExposeSecret as _, SecretString};

use crate::clock::Clock;
use crate::error::CoreError;
use crate::model::{
    ApplicationType, AuditAction, AuditActor, AuditDetails, AuditOutcome, Client, ClientAuthMethod,
    ClientId, ClientKind, ClientSource, ClientType, ClientUpdate, ConsentMode, GrantType,
    MfaPolicy, NewClient, OrgClientPolicy, Page, PageRequest, RequestContext, SYSTEM_TENANT_SLUG,
    Scope, SecretHash, Tenant, TenantId, TenantSettings, TokenFormat,
};
use crate::oauth::redirect::MAX_REDIRECT_URI_LEN;
use crate::oauth::resource::parse_resources;
use crate::ports::{Storage, StorageError};
use crate::service::admin_scope::{ORG_ADMIN_SCOPE, is_reserved_admin_token};
use crate::service::audit::AuditService;
use crate::service::bootstrap::CONSOLE_CLIENT_ID;
use crate::service::tenant::{MAX_DISPLAY_NAME_LEN, admin_page};

/// Validates one redirect URI for an application type. Wired to
/// `oauth::redirect::validate_redirect_uri` by the binary; tests inject their own.
pub type RedirectValidator = fn(&str, ApplicationType) -> Result<(), CoreError>;

/// Why [`ClientService::delete`] refuses the built-in console client (409).
pub const CONSOLE_CLIENT_DELETE_REFUSED: &str =
    "The console client is built in and cannot be deleted";

/// Why [`ClientService`] refuses to update, rotate, set the secret of or delete the
/// environment-provisioned admin client (409, ADM-13).
pub const ENVIRONMENT_CLIENT_REFUSED: &str = "this admin client is managed by the environment \
     (ANVILID_ADMIN_CLIENT_ID): change its secret there and restart; unset the variables to manage \
     it here";

/// Length of generated `client_id`s (base64url characters, 132 bits).
pub const CLIENT_ID_LEN: usize = 22;

/// Maximum number of redirect URIs per client.
pub const MAX_REDIRECT_URIS: usize = 50;

/// A client registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientInput {
    pub name: String,
    pub client_type: ClientType,
    pub application_type: ApplicationType,
    pub auth_method: ClientAuthMethod,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<GrantType>,
    pub scopes: Vec<String>,
    /// Defaults to `true`. Only confidential clients may set `false`.
    pub require_pkce: Option<bool>,
    /// Inline JWKS JSON (public keys only). `private_key_jwt` needs this or `jwks_uri`.
    pub jwks: Option<String>,
    /// URL of the client's JWK Set ([`validate_jwks_uri`]); mutually exclusive with `jwks`.
    pub jwks_uri: Option<String>,
}

/// Partial update of a registered client. Type, application type and auth method are fixed at
/// creation (they decide whether a secret exists). `jwks: Some(None)` clears the JWKS and
/// `jwks_uri: Some(None)` the JWK Set URL; switching from one to the other clears the old one in
/// the same patch (both set is refused).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClientPatch {
    pub name: Option<String>,
    pub redirect_uris: Option<Vec<String>>,
    pub grant_types: Option<Vec<GrantType>>,
    pub scopes: Option<Vec<String>>,
    pub require_pkce: Option<bool>,
    pub jwks: Option<Option<String>>,
    pub jwks_uri: Option<Option<String>>,
}

/// The 0.2 client options. Kept apart from [`ClientInput`] so registrations written before 0.2
/// keep their shape; `Default` is the secure default (JWT access tokens, consent required, RS256
/// ID tokens, no tenant-wide introspection).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClientOptions {
    pub token_format: TokenFormat,
    pub consent_mode: ConsentMode,
    /// ID-token signing algorithm; `None` = RS256. Must be enabled for the tenant.
    pub id_token_signed_response_alg: Option<String>,
    /// May introspect any token of the tenant. Confidential clients only.
    pub can_introspect: bool,
    /// Where RP-initiated logout may redirect (OIDC RP-Initiated Logout); redirect URI rules.
    pub post_logout_redirect_uris: Vec<String>,
    /// OIDC Back-Channel Logout endpoint of the client.
    pub backchannel_logout_uri: Option<String>,
    /// The logout token must carry `sid`.
    pub backchannel_logout_session_required: bool,
    /// Resource indicators (RFC 8707) the client may request; empty = none.
    pub allowed_resources: Vec<String>,
    /// Client MFA policy; `None` = the tenant's. The strictest of tenant and client wins.
    pub mfa_policy: Option<MfaPolicy>,
    /// Organization policy (`organization` parameter, org claims); default `off`.
    pub organization: OrgClientPolicy,
    /// RFC 9126 §6 `require_pushed_authorization_requests`: the client may only use pushed
    /// authorization requests. Default `false`.
    pub require_pushed_authorization_requests: bool,
    /// `agent` marks an AI agent acting for the user (AGT-03); agents never skip consent.
    /// Settable by administrators only (DCR and CIMD never set it).
    pub client_kind: ClientKind,
    /// May use the native headless flow API (UI-05). Administrator-registered, first-party
    /// (`consent_mode = skip_first_party`), PKCE-required, non-agent clients only.
    pub headless_native: bool,
    /// DX-09: also put the claims of the granted `profile` and `email` scopes in the ID token
    /// (UserInfo is unchanged). Administrator-registered clients only; default `false`.
    pub id_token_scope_claims: bool,
    /// OIDC `client_uri`, the app's home page ([`validate_client_home_uri`]). Stored for every
    /// client; the end-user UI renders it only for static (administrator-registered) clients,
    /// never for DCR or CIMD clients whose values are third-party controlled.
    pub client_uri: Option<String>,
    /// OIDC `initiate_login_uri`, where the app starts a sign-in. Same rules as `client_uri`.
    pub initiate_login_uri: Option<String>,
}

/// Partial update of [`ClientOptions`]. `id_token_signed_response_alg: Some(None)` resets the
/// algorithm to RS256.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClientOptionsPatch {
    pub token_format: Option<TokenFormat>,
    pub consent_mode: Option<ConsentMode>,
    pub id_token_signed_response_alg: Option<Option<String>>,
    pub can_introspect: Option<bool>,
    pub post_logout_redirect_uris: Option<Vec<String>>,
    /// `Some(None)` removes the back-channel logout URI.
    pub backchannel_logout_uri: Option<Option<String>>,
    pub backchannel_logout_session_required: Option<bool>,
    pub allowed_resources: Option<Vec<String>>,
    /// `Some(None)` falls back to the tenant policy.
    pub mfa_policy: Option<Option<MfaPolicy>>,
    pub organization: Option<OrgClientPolicy>,
    pub require_pushed_authorization_requests: Option<bool>,
    pub client_kind: Option<ClientKind>,
    pub headless_native: Option<bool>,
    pub id_token_scope_claims: Option<bool>,
    /// `Some(None)` removes the client home page.
    pub client_uri: Option<Option<String>>,
    /// `Some(None)` removes the initiate-login URI.
    pub initiate_login_uri: Option<Option<String>>,
}

/// A created client. `client_secret` is the plaintext secret, returned exactly once and only for
/// secret-based auth methods; only its hash is stored.
#[derive(Debug)]
pub struct CreatedClient {
    pub client: Client,
    pub client_secret: Option<SecretString>,
}

fn invalid(field: &'static str, message: impl Into<String>) -> CoreError {
    CoreError::Validation {
        field,
        message: message.into(),
    }
}

/// Refuses admin API scope tokens (`admin`, `admin:*`) on clients outside the system tenant.
///
/// The admin API accepts only system-tenant tokens, so such a scope would never grant admin
/// access; it is refused at the source, as DCR and CIMD already do. `system_tenant`: whether the
/// client belongs to the system tenant.
///
/// The organization admin scope ([`ORG_ADMIN_SCOPE`], decision Q1) is the mirror image: it is
/// refused on system-tenant clients (organizations do not exist there) and allowed on static
/// clients of application tenants. Self-registration never obtains either
/// ([`crate::oauth::registration::is_registration_forbidden_scope`]).
pub fn check_admin_scopes(system_tenant: bool, scopes: &[String]) -> Result<(), CoreError> {
    if system_tenant {
        if scopes.iter().any(|s| s.trim() == ORG_ADMIN_SCOPE) {
            return Err(invalid(
                "scopes",
                "the organization admin scope is not available in the system tenant",
            ));
        }
        return Ok(());
    }
    if scopes.iter().any(|s| is_reserved_admin_token(s.trim())) {
        return Err(invalid(
            "scopes",
            "admin API scopes are reserved for clients of the system tenant",
        ));
    }
    Ok(())
}

/// Refuses an organization policy other than `off` on system-tenant clients (organizations do
/// not exist in the system tenant). Clients of application tenants may use any policy.
pub fn check_org_policy(system_tenant: bool, policy: OrgClientPolicy) -> Result<(), CoreError> {
    if system_tenant && policy != OrgClientPolicy::Off {
        return Err(invalid(
            "organization",
            "organizations do not exist in the system tenant: the policy must be off",
        ));
    }
    Ok(())
}

/// Whether the auth method authenticates with a shared secret.
pub fn uses_secret(method: ClientAuthMethod) -> bool {
    matches!(
        method,
        ClientAuthMethod::ClientSecretBasic | ClientAuthMethod::ClientSecretPost
    )
}

/// A fresh client secret (256-bit random, base64url) and its storage hash.
pub fn new_client_secret() -> (SecretString, SecretHash) {
    let secret = random_token();
    let hash = SecretHash(secret_hash(&secret));
    (SecretString::from(secret), hash)
}

/// Checks every registration rule. Errors are `Validation` with the offending field.
/// `allow_http_loopback` is passed to [`validate_jwks_uri`] (administrator-registered clients
/// and development-mode metadata documents: `true`; dynamic registration: `false`).
pub fn validate_client(
    input: &ClientInput,
    redirect_validator: RedirectValidator,
    allow_http_loopback: bool,
) -> Result<(), CoreError> {
    let name = input.name.trim();
    if name.is_empty() {
        return Err(invalid("name", "is required"));
    }
    if name.chars().count() > MAX_DISPLAY_NAME_LEN || name.chars().any(char::is_control) {
        return Err(invalid(
            "name",
            "must be at most 200 characters without control characters",
        ));
    }

    // Grants.
    if input.grant_types.is_empty() {
        return Err(invalid(
            "grant_types",
            "at least one grant type is required",
        ));
    }
    let has = |g: GrantType| input.grant_types.contains(&g);
    if has(GrantType::RefreshToken) && !has(GrantType::AuthorizationCode) {
        return Err(invalid(
            "grant_types",
            "refresh_token requires authorization_code",
        ));
    }

    // Client type and auth method consistency.
    match input.client_type {
        ClientType::Public => {
            if input.auth_method != ClientAuthMethod::None {
                return Err(invalid(
                    "auth_method",
                    "public clients must use token endpoint auth method none",
                ));
            }
            if input.require_pkce == Some(false) {
                return Err(invalid(
                    "require_pkce",
                    "public clients must use PKCE; only confidential clients may disable it",
                ));
            }
            if has(GrantType::ClientCredentials) {
                return Err(invalid(
                    "grant_types",
                    "public clients may not use client_credentials",
                ));
            }
        }
        ClientType::Confidential => {
            if input.auth_method == ClientAuthMethod::None {
                return Err(invalid(
                    "auth_method",
                    "confidential clients must authenticate at the token endpoint",
                ));
            }
        }
    }

    // Keys: an inline JWKS or a JWK Set URL, never both (RFC 7591 §2).
    if let Some(uri) = &input.jwks_uri {
        if input.jwks.is_some() {
            return Err(invalid(
                "jwks_uri",
                "jwks and jwks_uri are mutually exclusive; set only one",
            ));
        }
        if input.auth_method != ClientAuthMethod::PrivateKeyJwt {
            return Err(invalid("jwks_uri", "only allowed with private_key_jwt"));
        }
        validate_jwks_uri(uri, allow_http_loopback)?;
    }
    match (&input.jwks, input.auth_method) {
        (None, ClientAuthMethod::PrivateKeyJwt) if input.jwks_uri.is_none() => {
            return Err(invalid(
                "jwks",
                "private_key_jwt requires an inline jwks or a jwks_uri",
            ));
        }
        (Some(jwks), ClientAuthMethod::PrivateKeyJwt) => {
            let parsed = Jwks::parse(jwks).map_err(|_| {
                invalid(
                    "jwks",
                    "must be a JWK Set of public keys (private members are not allowed)",
                )
            })?;
            if parsed.keys.is_empty() {
                return Err(invalid("jwks", "must contain at least one key"));
            }
        }
        (Some(_), _) => {
            return Err(invalid("jwks", "only allowed with private_key_jwt"));
        }
        (None, _) => {}
    }

    // Redirect URIs.
    if has(GrantType::AuthorizationCode) && input.redirect_uris.is_empty() {
        return Err(invalid(
            "redirect_uris",
            "authorization_code requires at least one redirect URI",
        ));
    }
    if input.redirect_uris.len() > MAX_REDIRECT_URIS {
        return Err(invalid("redirect_uris", "too many redirect URIs"));
    }
    for uri in &input.redirect_uris {
        redirect_validator(uri, input.application_type).map_err(|e| {
            let message = match e {
                CoreError::Validation { message, .. } => message,
                other => other.to_string(),
            };
            invalid("redirect_uris", message)
        })?;
    }

    // Scopes: each entry is a single scope token.
    for s in &input.scopes {
        if s.contains(' ') || Scope::parse(s).is_err() {
            return Err(invalid("scopes", format!("invalid scope token {s:?}")));
        }
    }
    Ok(())
}

/// Checks the 0.2 options of a registration against its tenant: the ID-token algorithm must be
/// one the tenant has enabled ([`TenantSettings::effective_signing_algs`]), and only confidential
/// clients may introspect tenant-wide. Token format and consent mode are enums, so any value is
/// valid here (unknown strings are rejected when the wire value is parsed).
pub fn validate_client_options(
    input: &ClientInput,
    options: &ClientOptions,
    settings: &TenantSettings,
) -> Result<(), CoreError> {
    if let Some(alg) = &options.id_token_signed_response_alg
        && !settings.effective_signing_algs().contains(alg)
    {
        return Err(invalid(
            "id_token_signed_response_alg",
            format!("{alg:?} is not enabled for this tenant"),
        ));
    }
    if options.can_introspect && input.client_type != ClientType::Confidential {
        return Err(invalid(
            "can_introspect",
            "only confidential clients may introspect tokens",
        ));
    }
    Ok(())
}

/// Maximum number of allowed resource indicators per client.
pub const MAX_ALLOWED_RESOURCES: usize = 50;

/// Checks the 0.3 client options: post-logout redirect URIs follow the redirect URI rules of the
/// client's application type; the back-channel logout URI is absolute without fragment (https,
/// or http to a loopback host, i.e. the web redirect URI rules); allowed resources follow RFC 8707
/// (absolute, no fragment, no query). Errors are `Validation` on the offending field.
pub fn validate_client_phase4(
    input: &ClientInput,
    options: &ClientOptions,
    redirect_validator: RedirectValidator,
) -> Result<(), CoreError> {
    let message_of = |e: CoreError| match e {
        CoreError::Validation { message, .. } => message,
        other => other.to_string(),
    };
    if options.post_logout_redirect_uris.len() > MAX_REDIRECT_URIS {
        return Err(invalid(
            "post_logout_redirect_uris",
            "too many post-logout redirect URIs",
        ));
    }
    for uri in &options.post_logout_redirect_uris {
        redirect_validator(uri, input.application_type)
            .map_err(|e| invalid("post_logout_redirect_uris", message_of(e)))?;
    }
    if let Some(uri) = &options.backchannel_logout_uri {
        redirect_validator(uri, ApplicationType::Web).map_err(|e| {
            invalid(
                "backchannel_logout_uri",
                message_of(e).replace("redirect URI", "back-channel logout URI"),
            )
        })?;
    }
    if options.allowed_resources.len() > MAX_ALLOWED_RESOURCES {
        return Err(invalid("allowed_resources", "too many resource indicators"));
    }
    parse_resources(&options.allowed_resources).map_err(|e| {
        let message = match e {
            CoreError::InvalidTarget(m) => m,
            other => other.to_string(),
        };
        invalid("allowed_resources", message)
    })?;
    Ok(())
}

/// Longest accepted `client_uri` / `initiate_login_uri` (the length cap of DCR's informational
/// metadata URIs).
pub const MAX_HOME_URI_LEN: usize = MAX_REDIRECT_URI_LEN;

/// The one validation of a client home URL (`client_uri`, `initiate_login_uri`), shared by the
/// admin API, declarative configuration, dynamic registration (RFC 7591) and Client ID Metadata
/// Documents: an absolute `https` URL with a host, no userinfo, no fragment, no whitespace or
/// control characters, at most [`MAX_HOME_URI_LEN`] bytes. `http` is accepted only when
/// `allow_http_loopback` is set and the host is `localhost` or a loopback address (the
/// administrator rule, as for redirect URIs; CIMD in development mode). DCR passes `false`.
///
/// These values are stored, not trusted: the end-user UI links to a client's home URL only for
/// static clients. Errors are `Validation` on `field`.
pub fn validate_client_home_uri(
    field: &'static str,
    value: &str,
    allow_http_loopback: bool,
) -> Result<(), CoreError> {
    if value.is_empty() {
        return Err(invalid(field, "must be an absolute https URL"));
    }
    if value.len() > MAX_HOME_URI_LEN {
        return Err(invalid(
            field,
            format!("must be at most {MAX_HOME_URI_LEN} characters"),
        ));
    }
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(invalid(field, "must not contain whitespace"));
    }
    let parsed =
        url::Url::parse(value).map_err(|_| invalid(field, "must be an absolute https URL"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(invalid(field, "must not contain user information"));
    }
    if parsed.fragment().is_some() {
        return Err(invalid(field, "must not contain a fragment"));
    }
    let loopback = match parsed.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    match parsed.scheme() {
        "https" if parsed.host_str().is_some_and(|h| !h.is_empty()) => Ok(()),
        "http" if allow_http_loopback && loopback => Ok(()),
        "http" if allow_http_loopback => Err(invalid(
            field,
            "http is only allowed for localhost and loopback addresses; use https",
        )),
        _ => Err(invalid(field, "must be an absolute https URL")),
    }
}

/// The one validation of a client `jwks_uri` (RFC 7591 §2), shared by every client write path:
/// the [`validate_client_home_uri`] rules (absolute `https` URL with a host, no userinfo, no
/// fragment, no whitespace, bounded length; plain `http` only to `localhost` or a loopback
/// address when `allow_http_loopback`). Where the URL may actually be fetched is decided at
/// fetch time by the SSRF-guarded outbound client (private and loopback destinations blocked,
/// plain http only in development mode), so an http loopback URL accepted here is still never
/// fetched in production.
pub fn validate_jwks_uri(value: &str, allow_http_loopback: bool) -> Result<(), CoreError> {
    validate_client_home_uri("jwks_uri", value, allow_http_loopback)
}

/// [`validate_client_home_uri`] for both home URLs of a set of options.
pub fn validate_client_home_uris(
    options: &ClientOptions,
    allow_http_loopback: bool,
) -> Result<(), CoreError> {
    if let Some(uri) = &options.client_uri {
        validate_client_home_uri("client_uri", uri, allow_http_loopback)?;
    }
    if let Some(uri) = &options.initiate_login_uri {
        validate_client_home_uri("initiate_login_uri", uri, allow_http_loopback)?;
    }
    Ok(())
}

/// The client fields [`validate_client_policy`] looks at, taken from a registration being
/// written (create: input and options; update: the merged values).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientPolicyView {
    pub consent_mode: ConsentMode,
    /// The effective value (`ClientInput::require_pkce` defaults to `true`).
    pub require_pkce: bool,
    pub client_kind: ClientKind,
    pub headless_native: bool,
    pub id_token_scope_claims: bool,
}

impl ClientPolicyView {
    /// The view of a registration and its options.
    pub fn of(input: &ClientInput, options: &ClientOptions) -> Self {
        Self {
            consent_mode: options.consent_mode,
            require_pkce: input.require_pkce.unwrap_or(true),
            client_kind: options.client_kind,
            headless_native: options.headless_native,
            id_token_scope_claims: options.id_token_scope_claims,
        }
    }
}

/// The security rules for the 1.0 client fields, one implementation for every write path
/// (admin API, declarative configuration, DCR, CIMD). `source` is where the client comes from
/// (the stored `registration_source` for an update).
///
/// - An agent (`client_kind = agent`) never skips consent (decision Q7): `consent_mode` must
///   be `required`.
/// - `headless_native` (research Pitfall 9) is for administrator-registered clients only
///   (`source = static`, never DCR or CIMD), never for an agent, only for a first-party client
///   (`consent_mode = skip_first_party`) and only with PKCE required.
/// - `id_token_scope_claims` (DX-09) is for administrator-registered clients only
///   (`source = static`, never DCR or CIMD). Agents and every consent mode may use it: the ID
///   token only ever carries claims of scopes granted for that token.
///
/// Errors are `Validation` on `consent_mode`, `headless_native` or `id_token_scope_claims`.
pub fn validate_client_policy(c: &ClientPolicyView, source: ClientSource) -> Result<(), CoreError> {
    if c.client_kind == ClientKind::Agent && c.consent_mode == ConsentMode::SkipFirstParty {
        return Err(invalid(
            "consent_mode",
            "agent clients never skip consent; use consent_mode required",
        ));
    }
    if c.headless_native {
        if source != ClientSource::Static {
            return Err(invalid(
                "headless_native",
                "only administrator-registered clients may use the native headless API \
                 (never dynamically registered or metadata-document clients)",
            ));
        }
        if c.client_kind == ClientKind::Agent {
            return Err(invalid(
                "headless_native",
                "agent clients may not use the native headless API",
            ));
        }
        if c.consent_mode != ConsentMode::SkipFirstParty {
            return Err(invalid(
                "headless_native",
                "the native headless API is for first-party clients: set consent_mode \
                 skip_first_party",
            ));
        }
        if !c.require_pkce {
            return Err(invalid(
                "headless_native",
                "the native headless API requires PKCE (require_pkce true)",
            ));
        }
    }
    if c.id_token_scope_claims && source != ClientSource::Static {
        return Err(invalid(
            "id_token_scope_claims",
            "only administrator-registered clients may put scope claims in the ID token \
             (never dynamically registered or metadata-document clients)",
        ));
    }
    Ok(())
}

fn options_of(client: &Client) -> ClientOptions {
    ClientOptions {
        token_format: client.token_format,
        consent_mode: client.consent_mode,
        id_token_signed_response_alg: client.id_token_signed_response_alg.clone(),
        can_introspect: client.can_introspect,
        post_logout_redirect_uris: client.post_logout_redirect_uris.clone(),
        backchannel_logout_uri: client.backchannel_logout_uri.clone(),
        backchannel_logout_session_required: client.backchannel_logout_session_required,
        allowed_resources: client.allowed_resources.clone(),
        mfa_policy: client.mfa_policy,
        organization: client.organization,
        require_pushed_authorization_requests: client.require_pushed_authorization_requests,
        client_kind: client.client_kind,
        headless_native: client.headless_native,
        id_token_scope_claims: client.id_token_scope_claims,
        client_uri: client.client_uri.clone(),
        initiate_login_uri: client.initiate_login_uri.clone(),
    }
}

/// Names of the fields a client update changes (for the audit event; never values).
fn changed_fields(patch: &ClientPatch, options: &ClientOptionsPatch) -> Vec<&'static str> {
    let mut f = Vec::new();
    let mut push = |set: bool, name: &'static str| {
        if set {
            f.push(name);
        }
    };
    push(patch.name.is_some(), "name");
    push(patch.redirect_uris.is_some(), "redirect_uris");
    push(patch.grant_types.is_some(), "grant_types");
    push(patch.scopes.is_some(), "scopes");
    push(patch.require_pkce.is_some(), "require_pkce");
    push(patch.jwks.is_some(), "jwks");
    push(patch.jwks_uri.is_some(), "jwks_uri");
    push(options.token_format.is_some(), "token_format");
    push(options.consent_mode.is_some(), "consent_mode");
    push(
        options.id_token_signed_response_alg.is_some(),
        "id_token_signed_response_alg",
    );
    push(options.can_introspect.is_some(), "can_introspect");
    push(
        options.post_logout_redirect_uris.is_some(),
        "post_logout_redirect_uris",
    );
    push(
        options.backchannel_logout_uri.is_some(),
        "backchannel_logout_uri",
    );
    push(
        options.backchannel_logout_session_required.is_some(),
        "backchannel_logout_session_required",
    );
    push(options.allowed_resources.is_some(), "allowed_resources");
    push(options.mfa_policy.is_some(), "mfa_policy");
    push(options.organization.is_some(), "organization");
    push(
        options.require_pushed_authorization_requests.is_some(),
        "require_pushed_authorization_requests",
    );
    push(options.client_kind.is_some(), "client_kind");
    push(options.headless_native.is_some(), "headless_native");
    push(
        options.id_token_scope_claims.is_some(),
        "id_token_scope_claims",
    );
    push(options.client_uri.is_some(), "client_uri");
    push(options.initiate_login_uri.is_some(), "initiate_login_uri");
    f
}

fn normalized_grants(grants: &[GrantType]) -> Vec<GrantType> {
    let mut g = grants.to_vec();
    g.sort();
    g.dedup();
    g
}

fn normalized_list(items: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(items.len());
    for i in items {
        if !out.contains(i) {
            out.push(i.clone());
        }
    }
    out
}

/// Longest caller-chosen `client_id` (declarative configuration).
pub const MAX_CLIENT_ID_LEN: usize = 128;
/// Shortest caller-provided client secret: the stored hash is a plain SHA-256, so provided
/// secrets must be as unguessable as generated ones (43 characters).
pub const MIN_CLIENT_SECRET_LEN: usize = 32;
/// Longest caller-provided client secret.
pub const MAX_CLIENT_SECRET_LEN: usize = 512;

/// A caller-chosen static `client_id`: 1-128 characters of A-Z, a-z, 0-9, '.', '_', '~' and
/// '-' (generated ids and the console client id fit; URL-shaped ids belong to CIMD clients).
pub fn validate_client_id(client_id: &str) -> Result<(), CoreError> {
    let ok = (1..=MAX_CLIENT_ID_LEN).contains(&client_id.len())
        && client_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(invalid(
            "client_id",
            "must be 1-128 characters of A-Z, a-z, 0-9, '.', '_', '~' and '-'",
        ))
    }
}

/// A caller-provided client secret: 32-512 characters without whitespace or control characters.
pub fn validate_client_secret(secret: &SecretString) -> Result<(), CoreError> {
    let s = secret.expose_secret();
    let len = s.chars().count();
    if (MIN_CLIENT_SECRET_LEN..=MAX_CLIENT_SECRET_LEN).contains(&len)
        && !s.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        Ok(())
    } else {
        Err(invalid(
            "secret",
            "must be 32-512 characters without whitespace (use a randomly generated value)",
        ))
    }
}

/// A freshly generated `client_id`.
pub fn new_client_id() -> String {
    random_token()[..CLIENT_ID_LEN].to_owned()
}

/// Client management.
pub struct ClientService {
    pub storage: Arc<dyn Storage>,
    pub clock: Arc<dyn Clock>,
    pub redirect_validator: RedirectValidator,
    /// The `client_id` of the environment-provisioned admin client (`admin_client_id`,
    /// reconciled at every start by `BootstrapService::ensure_automation_client`). Updates,
    /// secret rotation, secret replacement and deletion of that client in the system tenant are
    /// refused with `Conflict`([`ENVIRONMENT_CLIENT_REFUSED`]): the environment is its source of
    /// truth. `None` when no such client is configured.
    pub environment_client_id: Option<String>,
}

impl ClientService {
    /// Refuses a write to the environment admin client ([`Self::environment_client_id`]) of the
    /// system tenant. The system tenant is resolved through the tenant port and compared by id,
    /// so a client with the same `client_id` in any other tenant is an ordinary client.
    async fn refuse_environment_client(
        &self,
        tenant: TenantId,
        client_id: &str,
    ) -> Result<(), CoreError> {
        if self.environment_client_id.as_deref() == Some(client_id)
            && self
                .storage
                .tenants()
                .get_by_slug(SYSTEM_TENANT_SLUG)
                .await?
                .is_some_and(|system| system.id == tenant)
        {
            return Err(CoreError::Conflict(ENVIRONMENT_CLIENT_REFUSED.to_owned()));
        }
        Ok(())
    }

    fn audit(&self) -> AuditService {
        AuditService {
            storage: self.storage.clone(),
            clock: self.clock.clone(),
        }
    }

    async fn record(
        &self,
        tenant: TenantId,
        actor: AuditActor,
        action: AuditAction,
        client_id: &str,
        ctx: &RequestContext,
        details: AuditDetails,
    ) -> Result<(), CoreError> {
        self.audit()
            .record(
                tenant,
                actor,
                action,
                Some(client_id.to_owned()),
                AuditOutcome::Success,
                ctx,
                details,
            )
            .await
    }

    /// Validates and registers a client in `tenant`. Secret-based clients get a new secret,
    /// returned once. Audited as `client_created` (target = client_id).
    pub async fn create(
        &self,
        tenant: &Tenant,
        input: ClientInput,
        options: ClientOptions,
        actor: AuditActor,
        ctx: &RequestContext,
    ) -> Result<CreatedClient, CoreError> {
        self.insert(tenant, input, options, None, None, Some(actor), ctx)
            .await
    }

    /// Registers a static client under a caller-chosen `client_id` (declarative configuration),
    /// with the same rules and audit event as [`Self::create`]. A secret-based client gets
    /// `secret` when given (checked with [`validate_client_secret`]; `client_secret` of the result
    /// is then `None`), else a generated secret returned once. A taken `client_id` is `Conflict`.
    #[allow(
        clippy::too_many_arguments,
        reason = "create plus the chosen client_id and secret"
    )]
    pub async fn create_static(
        &self,
        tenant: &Tenant,
        client_id: &str,
        input: ClientInput,
        options: ClientOptions,
        secret: Option<SecretString>,
        actor: AuditActor,
        ctx: &RequestContext,
    ) -> Result<CreatedClient, CoreError> {
        validate_client_id(client_id)?;
        self.insert(
            tenant,
            input,
            options,
            None,
            Some((client_id, secret)),
            Some(actor),
            ctx,
        )
        .await
    }

    /// Registers a dynamic client (RFC 7591) with the same rules as [`Self::create`]: the row has
    /// `registration_source = Dynamic` and the registration access token hash. Audited as
    /// `client_registered`, with the new client as the actor.
    pub async fn create_dynamic(
        &self,
        tenant: &Tenant,
        input: ClientInput,
        options: ClientOptions,
        registration_access_token_hash: SecretHash,
        ctx: &RequestContext,
    ) -> Result<CreatedClient, CoreError> {
        self.insert(
            tenant,
            input,
            options,
            Some(registration_access_token_hash),
            None,
            None,
            ctx,
        )
        .await
    }

    /// The one client insertion path. `dynamic = Some(hash)` stores a dynamic client with its
    /// registration access token hash; `chosen` is a caller-chosen `client_id` and optional
    /// secret (declarative configuration); `actor = None` audits the new client as the actor.
    #[allow(
        clippy::too_many_arguments,
        reason = "the shared body of create, create_static and create_dynamic"
    )]
    async fn insert(
        &self,
        tenant: &Tenant,
        input: ClientInput,
        options: ClientOptions,
        dynamic: Option<SecretHash>,
        chosen: Option<(&str, Option<SecretString>)>,
        actor: Option<AuditActor>,
        ctx: &RequestContext,
    ) -> Result<CreatedClient, CoreError> {
        validate_client(&input, self.redirect_validator, dynamic.is_none())?;
        check_admin_scopes(tenant.slug == SYSTEM_TENANT_SLUG, &input.scopes)?;
        check_org_policy(tenant.slug == SYSTEM_TENANT_SLUG, options.organization)?;
        validate_client_options(&input, &options, &tenant.settings)?;
        validate_client_phase4(&input, &options, self.redirect_validator)?;
        let source = if dynamic.is_some() {
            ClientSource::Dynamic
        } else {
            ClientSource::Static
        };
        validate_client_policy(&ClientPolicyView::of(&input, &options), source)?;
        // Administrator-registered clients may point at a loopback http app (local
        // development, as for redirect URIs); DCR never.
        validate_client_home_uris(&options, source == ClientSource::Static)?;
        let allowed_resources = parse_resources(&options.allowed_resources)?;
        let provided = chosen.as_ref().and_then(|(_, s)| s.clone());
        let (secret, hash) = match (uses_secret(input.auth_method), provided) {
            (true, Some(s)) => {
                validate_client_secret(&s)?;
                (None, Some(SecretHash(secret_hash(s.expose_secret()))))
            }
            (true, None) => {
                let (s, h) = new_client_secret();
                (Some(s), Some(h))
            }
            (false, Some(_)) => {
                return Err(invalid(
                    "secret",
                    "only clients using client_secret_basic or client_secret_post have a secret",
                ));
            }
            (false, None) => (None, None),
        };
        let now = self.clock.now();
        let mut new = NewClient {
            id: ClientId::new_v7(),
            client_id: chosen
                .as_ref()
                .map_or_else(new_client_id, |(id, _)| (*id).to_owned()),
            name: input.name.trim().to_owned(),
            client_type: input.client_type,
            application_type: input.application_type,
            auth_method: input.auth_method,
            secret_hash: hash,
            jwks: input.jwks,
            jwks_uri: input.jwks_uri,
            redirect_uris: normalized_list(&input.redirect_uris),
            grant_types: normalized_grants(&input.grant_types),
            scopes: normalized_list(&input.scopes),
            require_pkce: input.require_pkce.unwrap_or(true),
            created_at: now,
            token_format: options.token_format,
            consent_mode: options.consent_mode,
            id_token_signed_response_alg: options.id_token_signed_response_alg,
            can_introspect: options.can_introspect,
            post_logout_redirect_uris: normalized_list(&options.post_logout_redirect_uris),
            backchannel_logout_uri: options.backchannel_logout_uri,
            backchannel_logout_session_required: options.backchannel_logout_session_required,
            allowed_resources,
            mfa_policy: options.mfa_policy,
            metadata_expires_at: None,
            registration_source: source,
            registration_access_token_hash: dynamic,
            organization: options.organization,
            require_pushed_authorization_requests: options.require_pushed_authorization_requests,
            client_kind: options.client_kind,
            headless_native: options.headless_native,
            id_token_scope_claims: options.id_token_scope_claims,
            client_uri: options.client_uri,
            initiate_login_uri: options.initiate_login_uri,
        };
        let action = if new.registration_access_token_hash.is_some() {
            AuditAction::ClientRegistered
        } else {
            AuditAction::ClientCreated
        };
        // A client_id collision is astronomically unlikely; retry once with a fresh id.
        let client = match self.storage.clients().create(tenant.id, &new).await {
            Err(StorageError::Conflict(_)) if chosen.is_some() => {
                return Err(CoreError::Conflict("client_id already in use".to_owned()));
            }
            Err(StorageError::Conflict(_)) => {
                new.id = ClientId::new_v7();
                new.client_id = new_client_id();
                self.storage
                    .clients()
                    .create(tenant.id, &new)
                    .await
                    .map_err(|e| match e {
                        StorageError::Conflict(_) => {
                            CoreError::Conflict("client_id already in use".to_owned())
                        }
                        other => other.into(),
                    })?
            }
            other => other?,
        };
        let actor = actor.unwrap_or_else(|| AuditActor::client(&client.client_id));
        self.record(
            tenant.id,
            actor,
            action,
            &client.client_id,
            ctx,
            AuditDetails::empty(),
        )
        .await?;
        Ok(CreatedClient {
            client,
            client_secret: secret,
        })
    }

    pub async fn get(&self, tenant: TenantId, client_id: &str) -> Result<Client, CoreError> {
        self.storage
            .clients()
            .get(tenant, client_id)
            .await?
            .ok_or(CoreError::NotFound)
    }

    pub async fn list(
        &self,
        tenant: TenantId,
        page: PageRequest,
    ) -> Result<Page<Client>, CoreError> {
        Ok(self
            .storage
            .clients()
            .list(tenant, admin_page(page))
            .await?)
    }

    /// Applies a patch. The merged registration and options are re-validated with the same rules
    /// as create (so an ID-token algorithm the tenant no longer enables must be changed with the
    /// next update). Audited as `client_updated` with the changed field names.
    pub async fn update(
        &self,
        tenant: &Tenant,
        client_id: &str,
        patch: ClientPatch,
        options: ClientOptionsPatch,
        actor: AuditActor,
        ctx: &RequestContext,
    ) -> Result<Client, CoreError> {
        self.refuse_environment_client(tenant.id, client_id).await?;
        self.apply_update(
            tenant,
            client_id,
            patch,
            options,
            AuditAction::ClientUpdated,
            actor,
            ctx,
        )
        .await
    }

    /// RFC 7592 update of a dynamic client: [`Self::update`]'s rules, audited as
    /// `client_registration_updated` with the client as the actor. The caller has authenticated
    /// the registration access token.
    pub async fn update_dynamic(
        &self,
        tenant: &Tenant,
        client_id: &str,
        patch: ClientPatch,
        options: ClientOptionsPatch,
        ctx: &RequestContext,
    ) -> Result<Client, CoreError> {
        self.apply_update(
            tenant,
            client_id,
            patch,
            options,
            AuditAction::ClientRegistrationUpdated,
            AuditActor::client(client_id),
            ctx,
        )
        .await
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "the shared body of update and update_dynamic"
    )]
    async fn apply_update(
        &self,
        tenant: &Tenant,
        client_id: &str,
        patch: ClientPatch,
        options: ClientOptionsPatch,
        action: AuditAction,
        actor: AuditActor,
        ctx: &RequestContext,
    ) -> Result<Client, CoreError> {
        let current = self.get(tenant.id, client_id).await?;
        let merged = ClientInput {
            name: patch.name.clone().unwrap_or_else(|| current.name.clone()),
            client_type: current.client_type,
            application_type: current.application_type,
            auth_method: current.auth_method,
            redirect_uris: patch
                .redirect_uris
                .clone()
                .unwrap_or_else(|| current.redirect_uris.clone()),
            grant_types: patch
                .grant_types
                .clone()
                .unwrap_or_else(|| current.grant_types.clone()),
            scopes: patch
                .scopes
                .clone()
                .unwrap_or_else(|| current.scopes.clone()),
            require_pkce: Some(patch.require_pkce.unwrap_or(current.require_pkce)),
            jwks: match &patch.jwks {
                None => current.jwks.clone(),
                Some(j) => j.clone(),
            },
            jwks_uri: match &patch.jwks_uri {
                None => current.jwks_uri.clone(),
                Some(u) => u.clone(),
            },
        };
        validate_client(
            &merged,
            self.redirect_validator,
            current.registration_source == ClientSource::Static,
        )?;
        // Only a patch that sets the scopes is checked, so clients stored before this rule stay
        // editable until their scopes change.
        if let Some(scopes) = &patch.scopes {
            check_admin_scopes(tenant.slug == SYSTEM_TENANT_SLUG, scopes)?;
        }
        let mut merged_options = options_of(&current);
        if let Some(f) = options.token_format {
            merged_options.token_format = f;
        }
        if let Some(m) = options.consent_mode {
            merged_options.consent_mode = m;
        }
        if let Some(a) = &options.id_token_signed_response_alg {
            merged_options.id_token_signed_response_alg = a.clone();
        }
        if let Some(i) = options.can_introspect {
            merged_options.can_introspect = i;
        }
        if let Some(u) = &options.post_logout_redirect_uris {
            merged_options.post_logout_redirect_uris = u.clone();
        }
        if let Some(u) = &options.backchannel_logout_uri {
            merged_options.backchannel_logout_uri = u.clone();
        }
        if let Some(r) = options.backchannel_logout_session_required {
            merged_options.backchannel_logout_session_required = r;
        }
        if let Some(r) = &options.allowed_resources {
            merged_options.allowed_resources = r.clone();
        }
        if let Some(m) = options.mfa_policy {
            merged_options.mfa_policy = m;
        }
        if let Some(o) = options.organization {
            merged_options.organization = o;
        }
        if let Some(r) = options.require_pushed_authorization_requests {
            merged_options.require_pushed_authorization_requests = r;
        }
        if let Some(k) = options.client_kind {
            merged_options.client_kind = k;
        }
        if let Some(h) = options.headless_native {
            merged_options.headless_native = h;
        }
        if let Some(c) = options.id_token_scope_claims {
            merged_options.id_token_scope_claims = c;
        }
        // Only the home URLs the patch sets are checked: stored values passed their source's
        // rule (CIMD in development mode may hold a loopback http URL).
        validate_client_home_uris(
            &ClientOptions {
                client_uri: options.client_uri.clone().flatten(),
                initiate_login_uri: options.initiate_login_uri.clone().flatten(),
                ..ClientOptions::default()
            },
            current.registration_source == ClientSource::Static,
        )?;
        check_org_policy(
            tenant.slug == SYSTEM_TENANT_SLUG,
            merged_options.organization,
        )?;
        validate_client_options(&merged, &merged_options, &tenant.settings)?;
        validate_client_phase4(&merged, &merged_options, self.redirect_validator)?;
        validate_client_policy(
            &ClientPolicyView::of(&merged, &merged_options),
            current.registration_source,
        )?;
        let fields = changed_fields(&patch, &options);
        let update = ClientUpdate {
            name: patch.name.map(|n| n.trim().to_owned()),
            redirect_uris: patch.redirect_uris.as_deref().map(normalized_list),
            grant_types: patch.grant_types.as_deref().map(normalized_grants),
            scopes: patch.scopes.as_deref().map(normalized_list),
            require_pkce: patch.require_pkce,
            jwks: patch.jwks,
            jwks_uri: patch.jwks_uri,
            token_format: options.token_format,
            consent_mode: options.consent_mode,
            id_token_signed_response_alg: options.id_token_signed_response_alg.clone(),
            can_introspect: options.can_introspect,
            post_logout_redirect_uris: options
                .post_logout_redirect_uris
                .as_deref()
                .map(normalized_list),
            backchannel_logout_uri: options.backchannel_logout_uri.clone(),
            backchannel_logout_session_required: options.backchannel_logout_session_required,
            allowed_resources: options
                .allowed_resources
                .as_deref()
                .map(parse_resources)
                .transpose()?,
            mfa_policy: options.mfa_policy,
            metadata_expires_at: None,
            registration_access_token_hash: None,
            organization: options.organization,
            require_pushed_authorization_requests: options.require_pushed_authorization_requests,
            client_kind: options.client_kind,
            headless_native: options.headless_native,
            id_token_scope_claims: options.id_token_scope_claims,
            client_uri: options.client_uri.clone(),
            initiate_login_uri: options.initiate_login_uri.clone(),
        };
        let client = self
            .storage
            .clients()
            .update(tenant.id, client_id, &update, self.clock.now())
            .await?
            .ok_or(CoreError::NotFound)?;
        self.record(
            tenant.id,
            actor,
            action,
            client_id,
            ctx,
            AuditDetails::fields(&fields),
        )
        .await?;
        Ok(client)
    }

    /// Replaces the secret of a secret-based client. The new secret is returned once; the old
    /// one stops working immediately. Audited as `client_secret_rotated` (no secret in details).
    pub async fn rotate_secret(
        &self,
        tenant: TenantId,
        client_id: &str,
        actor: AuditActor,
        ctx: &RequestContext,
    ) -> Result<SecretString, CoreError> {
        self.refuse_environment_client(tenant, client_id).await?;
        let current = self.get(tenant, client_id).await?;
        if !uses_secret(current.auth_method) {
            return Err(invalid(
                "auth_method",
                "only clients using client_secret_basic or client_secret_post have a secret",
            ));
        }
        let (secret, hash) = new_client_secret();
        self.store_secret_hash(tenant, client_id, hash, actor, ctx)
            .await?;
        Ok(secret)
    }

    /// Replaces the secret of a secret-based client with a caller-provided one (declarative
    /// configuration), checked with [`validate_client_secret`]. Audited like
    /// [`Self::rotate_secret`].
    pub async fn set_secret(
        &self,
        tenant: TenantId,
        client_id: &str,
        secret: SecretString,
        actor: AuditActor,
        ctx: &RequestContext,
    ) -> Result<(), CoreError> {
        self.refuse_environment_client(tenant, client_id).await?;
        let current = self.get(tenant, client_id).await?;
        if !uses_secret(current.auth_method) {
            return Err(invalid(
                "auth_method",
                "only clients using client_secret_basic or client_secret_post have a secret",
            ));
        }
        validate_client_secret(&secret)?;
        let hash = SecretHash(secret_hash(secret.expose_secret()));
        self.store_secret_hash(tenant, client_id, hash, actor, ctx)
            .await
    }

    async fn store_secret_hash(
        &self,
        tenant: TenantId,
        client_id: &str,
        hash: SecretHash,
        actor: AuditActor,
        ctx: &RequestContext,
    ) -> Result<(), CoreError> {
        if !self
            .storage
            .clients()
            .set_secret_hash(tenant, client_id, Some(hash), self.clock.now())
            .await?
        {
            return Err(CoreError::NotFound);
        }
        self.record(
            tenant,
            actor,
            AuditAction::ClientSecretRotated,
            client_id,
            ctx,
            AuditDetails::empty(),
        )
        .await
    }

    /// Deletes the client; its token families are revoked by the repository. Audited as
    /// `client_deleted`.
    ///
    /// The built-in console client ([`CONSOLE_CLIENT_ID`] of the system tenant) is refused with
    /// `Conflict` before anything is written: deleting it would lock every administrator out of
    /// the console. The system tenant is resolved through the tenant port and compared by id, so
    /// a client named `anvil-console` in any other tenant is an ordinary client.
    pub async fn delete(
        &self,
        tenant: TenantId,
        client_id: &str,
        actor: AuditActor,
        ctx: &RequestContext,
    ) -> Result<(), CoreError> {
        if client_id == CONSOLE_CLIENT_ID
            && self
                .storage
                .tenants()
                .get_by_slug(SYSTEM_TENANT_SLUG)
                .await?
                .is_some_and(|system| system.id == tenant)
        {
            return Err(CoreError::Conflict(
                CONSOLE_CLIENT_DELETE_REFUSED.to_owned(),
            ));
        }
        self.refuse_environment_client(tenant, client_id).await?;
        self.remove(tenant, client_id, AuditAction::ClientDeleted, actor, ctx)
            .await
    }

    /// RFC 7592 deletion of a dynamic client: [`Self::delete`] (token families revoked by the
    /// repository), audited as `client_registration_deleted` with the client as the actor.
    pub async fn delete_dynamic(
        &self,
        tenant: TenantId,
        client_id: &str,
        ctx: &RequestContext,
    ) -> Result<(), CoreError> {
        self.remove(
            tenant,
            client_id,
            AuditAction::ClientRegistrationDeleted,
            AuditActor::client(client_id),
            ctx,
        )
        .await
    }

    async fn remove(
        &self,
        tenant: TenantId,
        client_id: &str,
        action: AuditAction,
        actor: AuditActor,
        ctx: &RequestContext,
    ) -> Result<(), CoreError> {
        if !self.storage.clients().delete(tenant, client_id).await? {
            return Err(CoreError::NotFound);
        }
        self.record(tenant, actor, action, client_id, ctx, AuditDetails::empty())
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test validator: accepts https URIs, and http loopback URIs for native clients.
    fn test_validator(uri: &str, app: ApplicationType) -> Result<(), CoreError> {
        if uri.starts_with("https://")
            || (app == ApplicationType::Native && uri.starts_with("http://127.0.0.1"))
        {
            Ok(())
        } else {
            Err(CoreError::Validation {
                field: "redirect_uri",
                message: "redirect URI rejected by test validator".to_owned(),
            })
        }
    }

    fn confidential() -> ClientInput {
        ClientInput {
            name: "Web app".into(),
            client_type: ClientType::Confidential,
            application_type: ApplicationType::Web,
            auth_method: ClientAuthMethod::ClientSecretBasic,
            redirect_uris: vec!["https://app.example/cb".into()],
            grant_types: vec![GrantType::AuthorizationCode, GrantType::RefreshToken],
            scopes: vec!["openid".into(), "profile".into()],
            require_pkce: None,
            jwks: None,
            jwks_uri: None,
        }
    }

    fn public() -> ClientInput {
        ClientInput {
            name: "SPA".into(),
            client_type: ClientType::Public,
            auth_method: ClientAuthMethod::None,
            ..confidential()
        }
    }

    const PUBLIC_JWKS: &str = r#"{"keys":[{"kty":"RSA","kid":"k1","use":"sig","alg":"RS256","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw","e":"AQAB"}]}"#;

    fn field_of(r: Result<(), CoreError>) -> &'static str {
        match r {
            Err(CoreError::Validation { field, .. }) => field,
            other => panic!("expected a validation error, got {other:?}"),
        }
    }

    fn check(input: &ClientInput) -> Result<(), CoreError> {
        validate_client(input, test_validator, true)
    }

    #[test]
    fn valid_registrations_pass() {
        assert!(check(&confidential()).is_ok());
        assert!(check(&public()).is_ok());
        let m2m = ClientInput {
            redirect_uris: vec![],
            grant_types: vec![GrantType::ClientCredentials],
            ..confidential()
        };
        assert!(check(&m2m).is_ok());
    }

    #[test]
    fn confidential_client_may_disable_pkce_c1() {
        let c = ClientInput {
            require_pkce: Some(false),
            grant_types: vec![GrantType::AuthorizationCode],
            ..confidential()
        };
        assert!(check(&c).is_ok());
    }

    #[test]
    fn public_client_may_not_disable_pkce() {
        let c = ClientInput {
            require_pkce: Some(false),
            ..public()
        };
        assert_eq!(field_of(check(&c)), "require_pkce");
    }

    #[test]
    fn public_client_must_use_auth_method_none() {
        for m in [
            ClientAuthMethod::ClientSecretBasic,
            ClientAuthMethod::ClientSecretPost,
            ClientAuthMethod::PrivateKeyJwt,
        ] {
            let c = ClientInput {
                auth_method: m,
                ..public()
            };
            assert_eq!(field_of(check(&c)), "auth_method", "{m:?}");
        }
    }

    #[test]
    fn confidential_client_must_authenticate() {
        let c = ClientInput {
            auth_method: ClientAuthMethod::None,
            ..confidential()
        };
        assert_eq!(field_of(check(&c)), "auth_method");
    }

    #[test]
    fn public_client_may_not_use_client_credentials() {
        let c = ClientInput {
            grant_types: vec![GrantType::AuthorizationCode, GrantType::ClientCredentials],
            ..public()
        };
        assert_eq!(field_of(check(&c)), "grant_types");
    }

    #[test]
    fn private_key_jwt_requires_public_inline_jwks() {
        let base = ClientInput {
            auth_method: ClientAuthMethod::PrivateKeyJwt,
            ..confidential()
        };
        assert_eq!(field_of(check(&base)), "jwks");

        let ok = ClientInput {
            jwks: Some(PUBLIC_JWKS.into()),
            ..base.clone()
        };
        assert!(check(&ok).is_ok());

        let private = PUBLIC_JWKS.replace(r#""e":"AQAB""#, r#""e":"AQAB","d":"c2VjcmV0""#);
        let with_d = ClientInput {
            jwks: Some(private),
            ..base.clone()
        };
        assert_eq!(field_of(check(&with_d)), "jwks");

        for bad in ["not json", r#"{"keys":[]}"#, r#"{"nokeys":1}"#] {
            let c = ClientInput {
                jwks: Some(bad.into()),
                ..base.clone()
            };
            assert_eq!(field_of(check(&c)), "jwks", "{bad}");
        }
    }

    #[test]
    fn jwks_only_with_private_key_jwt() {
        let c = ClientInput {
            jwks: Some(PUBLIC_JWKS.into()),
            ..confidential()
        };
        assert_eq!(field_of(check(&c)), "jwks");
    }

    #[test]
    fn private_key_jwt_accepts_a_jwks_uri() {
        let c = ClientInput {
            auth_method: ClientAuthMethod::PrivateKeyJwt,
            jwks_uri: Some("https://app.example/.well-known/jwks.json".into()),
            ..confidential()
        };
        assert!(check(&c).is_ok());
        assert!(validate_client(&c, test_validator, false).is_ok());
    }

    #[test]
    fn jwks_and_jwks_uri_are_mutually_exclusive() {
        let c = ClientInput {
            auth_method: ClientAuthMethod::PrivateKeyJwt,
            jwks: Some(PUBLIC_JWKS.into()),
            jwks_uri: Some("https://app.example/jwks".into()),
            ..confidential()
        };
        match check(&c) {
            Err(CoreError::Validation { field, message }) => {
                assert_eq!(field, "jwks_uri");
                assert!(message.contains("mutually exclusive"), "{message}");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn jwks_uri_only_with_private_key_jwt() {
        let c = ClientInput {
            jwks_uri: Some("https://app.example/jwks".into()),
            ..confidential()
        };
        assert_eq!(field_of(check(&c)), "jwks_uri");
    }

    #[test]
    fn jwks_uri_must_be_an_https_url_without_fragment_or_credentials() {
        let base = ClientInput {
            auth_method: ClientAuthMethod::PrivateKeyJwt,
            ..confidential()
        };
        let with = |uri: &str| ClientInput {
            jwks_uri: Some(uri.into()),
            ..base.clone()
        };
        for bad in [
            "",
            "jwks.json",
            "/jwks.json",
            "http://app.example/jwks",
            "ftp://app.example/jwks",
            "https://app.example/jwks#frag",
            "https://user:pw@app.example/jwks",
            "https://user@app.example/jwks",
            "https://app.example/jw ks",
        ] {
            assert_eq!(field_of(check(&with(bad))), "jwks_uri", "{bad:?}");
        }
        let long = format!("https://app.example/{}", "a".repeat(MAX_HOME_URI_LEN));
        assert_eq!(field_of(check(&with(&long))), "jwks_uri");
        // Plain http: loopback only, and only when the write path allows it.
        assert!(check(&with("http://127.0.0.1:8080/jwks")).is_ok());
        assert!(check(&with("http://localhost/jwks")).is_ok());
        assert_eq!(
            field_of(validate_client(
                &with("http://127.0.0.1:8080/jwks"),
                test_validator,
                false
            )),
            "jwks_uri"
        );
        assert_eq!(
            field_of(check(&with("http://evil.example/jwks"))),
            "jwks_uri"
        );
    }

    #[test]
    fn authorization_code_requires_redirect_uris() {
        let c = ClientInput {
            redirect_uris: vec![],
            ..confidential()
        };
        assert_eq!(field_of(check(&c)), "redirect_uris");
    }

    #[test]
    fn redirect_validator_error_is_propagated_as_redirect_uris() {
        let c = ClientInput {
            redirect_uris: vec![
                "https://ok.example/cb".into(),
                "http://evil.example/cb".into(),
            ],
            ..confidential()
        };
        match check(&c) {
            Err(CoreError::Validation { field, message }) => {
                assert_eq!(field, "redirect_uris");
                assert!(message.contains("test validator"));
            }
            other => panic!("unexpected {other:?}"),
        }
        // The application type is passed to the validator.
        let native = ClientInput {
            application_type: ApplicationType::Native,
            redirect_uris: vec!["http://127.0.0.1:4000/cb".into()],
            ..public()
        };
        assert!(check(&native).is_ok());
        let web = ClientInput {
            application_type: ApplicationType::Web,
            ..native
        };
        assert_eq!(field_of(check(&web)), "redirect_uris");
    }

    #[test]
    fn refresh_token_requires_authorization_code() {
        let c = ClientInput {
            grant_types: vec![GrantType::RefreshToken, GrantType::ClientCredentials],
            ..confidential()
        };
        assert_eq!(field_of(check(&c)), "grant_types");
        let none = ClientInput {
            grant_types: vec![],
            ..confidential()
        };
        assert_eq!(field_of(check(&none)), "grant_types");
    }

    #[test]
    fn name_and_scopes_are_validated() {
        let c = ClientInput {
            name: "  ".into(),
            ..confidential()
        };
        assert_eq!(field_of(check(&c)), "name");
        for bad in ["open id", "", "a\"b"] {
            let c = ClientInput {
                scopes: vec![bad.into()],
                ..confidential()
            };
            assert_eq!(field_of(check(&c)), "scopes", "{bad:?}");
        }
    }

    #[test]
    fn secrets_and_ids_are_random_and_hashed() {
        let (s1, h1) = new_client_secret();
        let (s2, h2) = new_client_secret();
        assert_eq!(s1.expose_secret().len(), 43);
        assert_ne!(s1.expose_secret(), s2.expose_secret());
        assert_ne!(h1, h2);
        assert_eq!(h1, SecretHash(secret_hash(s1.expose_secret())));
        assert!(!format!("{s1:?}").contains(s1.expose_secret()));
        let id = new_client_id();
        assert_eq!(id.len(), CLIENT_ID_LEN);
        assert_ne!(id, new_client_id());
        assert!(uses_secret(ClientAuthMethod::ClientSecretPost));
        assert!(!uses_secret(ClientAuthMethod::PrivateKeyJwt));
        assert!(!uses_secret(ClientAuthMethod::None));
    }

    fn settings(algs: &[&str]) -> TenantSettings {
        TenantSettings {
            signing_algs: algs.iter().map(|a| (*a).to_owned()).collect(),
            ..TenantSettings::default()
        }
    }

    fn opts_field(r: Result<(), CoreError>) -> &'static str {
        field_of(r)
    }

    #[test]
    fn id_token_alg_must_be_enabled_for_the_tenant() {
        let es256 = ClientOptions {
            id_token_signed_response_alg: Some("ES256".into()),
            ..ClientOptions::default()
        };
        assert_eq!(
            opts_field(validate_client_options(
                &confidential(),
                &es256,
                &settings(&["RS256"])
            )),
            "id_token_signed_response_alg"
        );
        assert!(
            validate_client_options(&confidential(), &es256, &settings(&["RS256", "ES256"]))
                .is_ok()
        );
        // RS256 is always enabled, even when the stored list omits it.
        let rs256 = ClientOptions {
            id_token_signed_response_alg: Some("RS256".into()),
            ..ClientOptions::default()
        };
        assert!(validate_client_options(&confidential(), &rs256, &settings(&["ES256"])).is_ok());
        // Unknown / wrongly cased names are never enabled.
        for bad in ["HS256", "none", "es256", "EdDSA"] {
            let o = ClientOptions {
                id_token_signed_response_alg: Some(bad.into()),
                ..ClientOptions::default()
            };
            assert_eq!(
                opts_field(validate_client_options(
                    &confidential(),
                    &o,
                    &settings(&["RS256", "ES256", "Ed25519"])
                )),
                "id_token_signed_response_alg",
                "{bad}"
            );
        }
    }

    #[test]
    fn only_confidential_clients_may_introspect() {
        let o = ClientOptions {
            can_introspect: true,
            ..ClientOptions::default()
        };
        assert_eq!(
            opts_field(validate_client_options(
                &public(),
                &o,
                &TenantSettings::default()
            )),
            "can_introspect"
        );
        assert!(validate_client_options(&confidential(), &o, &TenantSettings::default()).is_ok());
    }

    #[test]
    fn option_defaults_are_secure() {
        let d = ClientOptions::default();
        assert_eq!(d.token_format, TokenFormat::Jwt);
        assert_eq!(d.consent_mode, ConsentMode::Required);
        assert_eq!(d.id_token_signed_response_alg, None);
        assert!(!d.can_introspect);
        assert!(validate_client_options(&public(), &d, &TenantSettings::default()).is_ok());
        for f in [TokenFormat::Jwt, TokenFormat::Opaque] {
            for m in [ConsentMode::Required, ConsentMode::SkipFirstParty] {
                let o = ClientOptions {
                    token_format: f,
                    consent_mode: m,
                    ..ClientOptions::default()
                };
                assert!(validate_client_options(&public(), &o, &TenantSettings::default()).is_ok());
            }
        }
    }

    #[test]
    fn changed_fields_list_names_only() {
        let patch = ClientPatch {
            name: Some("x".into()),
            jwks: Some(None),
            ..ClientPatch::default()
        };
        let opts = ClientOptionsPatch {
            id_token_signed_response_alg: Some(None),
            can_introspect: Some(true),
            ..ClientOptionsPatch::default()
        };
        assert_eq!(
            changed_fields(&patch, &opts),
            vec![
                "name",
                "jwks",
                "id_token_signed_response_alg",
                "can_introspect"
            ]
        );
        assert!(changed_fields(&ClientPatch::default(), &ClientOptionsPatch::default()).is_empty());
    }

    #[test]
    fn normalisation_dedups() {
        assert_eq!(
            normalized_grants(&[
                GrantType::RefreshToken,
                GrantType::AuthorizationCode,
                GrantType::RefreshToken
            ]),
            vec![GrantType::AuthorizationCode, GrantType::RefreshToken]
        );
        assert_eq!(
            normalized_list(&["b".into(), "a".into(), "b".into()]),
            vec!["b".to_owned(), "a".to_owned()]
        );
    }

    fn phase4(o: ClientOptions) -> Result<(), CoreError> {
        validate_client_phase4(
            &confidential(),
            &o,
            crate::oauth::redirect::validate_redirect_uri,
        )
    }

    #[test]
    fn backchannel_logout_uri_must_be_absolute_without_fragment() {
        let with = |uri: &str| ClientOptions {
            backchannel_logout_uri: Some(uri.into()),
            ..ClientOptions::default()
        };
        for bad in [
            "https://rp.example/bcl#frag",
            "/logout",
            "rp.example/logout",
            "http://rp.example/logout",
            "javascript:alert(1)",
            "",
        ] {
            assert_eq!(
                field_of(phase4(with(bad))),
                "backchannel_logout_uri",
                "{bad:?}"
            );
        }
        for ok in [
            "https://rp.example/bcl",
            "https://rp.example/bcl?tenant=a",
            "http://127.0.0.1:8080/bcl",
        ] {
            assert!(phase4(with(ok)).is_ok(), "{ok}");
        }
    }

    #[test]
    fn post_logout_redirect_uris_follow_redirect_rules() {
        let with = |uri: &str| ClientOptions {
            post_logout_redirect_uris: vec![uri.into()],
            ..ClientOptions::default()
        };
        for bad in [
            "https://rp.example/out#x",
            "https://*.rp.example/out",
            "relative",
            "http://rp.example/out",
        ] {
            assert_eq!(
                field_of(phase4(with(bad))),
                "post_logout_redirect_uris",
                "{bad:?}"
            );
        }
        assert!(phase4(with("https://rp.example/out")).is_ok());
        let many = ClientOptions {
            post_logout_redirect_uris: (0..=MAX_REDIRECT_URIS)
                .map(|i| format!("https://rp.example/{i}"))
                .collect(),
            ..ClientOptions::default()
        };
        assert_eq!(field_of(phase4(many)), "post_logout_redirect_uris");
    }

    #[test]
    fn allowed_resources_follow_rfc8707() {
        let with = |r: &str| ClientOptions {
            allowed_resources: vec![r.into()],
            ..ClientOptions::default()
        };
        for bad in [
            "https://api.example/#frag",
            "https://api.example/?q=1",
            "api.example",
            "",
            "https://api .example",
        ] {
            assert_eq!(field_of(phase4(with(bad))), "allowed_resources", "{bad:?}");
        }
        assert!(phase4(with("https://api.example/v1")).is_ok());
        assert!(phase4(with("urn:example:api")).is_ok());
    }

    #[test]
    fn phase4_changed_fields() {
        let opts = ClientOptionsPatch {
            post_logout_redirect_uris: Some(vec![]),
            backchannel_logout_uri: Some(None),
            backchannel_logout_session_required: Some(true),
            allowed_resources: Some(vec![]),
            mfa_policy: Some(Some(MfaPolicy::Required)),
            ..ClientOptionsPatch::default()
        };
        assert_eq!(
            changed_fields(&ClientPatch::default(), &opts),
            vec![
                "post_logout_redirect_uris",
                "backchannel_logout_uri",
                "backchannel_logout_session_required",
                "allowed_resources",
                "mfa_policy"
            ]
        );
        let d = ClientOptions::default();
        assert!(d.post_logout_redirect_uris.is_empty() && d.allowed_resources.is_empty());
        assert_eq!(d.backchannel_logout_uri, None);
        assert_eq!(d.mfa_policy, None);
    }

    #[test]
    fn org_admin_scope_is_refused_in_the_system_tenant_only() {
        let org = vec!["openid".to_owned(), ORG_ADMIN_SCOPE.to_owned()];
        assert!(matches!(
            check_admin_scopes(true, &org),
            Err(CoreError::Validation {
                field: "scopes",
                ..
            })
        ));
        assert!(check_admin_scopes(false, &org).is_ok());
        // The reserved admin tokens keep their rule.
        let admin = vec!["admin:read".to_owned()];
        assert!(check_admin_scopes(true, &admin).is_ok());
        assert!(check_admin_scopes(false, &admin).is_err());
    }

    #[test]
    fn org_policy_must_be_off_in_the_system_tenant() {
        for p in [OrgClientPolicy::Optional, OrgClientPolicy::Required] {
            assert!(matches!(
                check_org_policy(true, p),
                Err(CoreError::Validation {
                    field: "organization",
                    ..
                })
            ));
            assert!(check_org_policy(false, p).is_ok());
        }
        assert!(check_org_policy(true, OrgClientPolicy::Off).is_ok());
    }

    /// Every combination of kind x consent mode x headless_native x id_token_scope_claims x
    /// require_pkce x source, checked against the rules written out independently here.
    #[test]
    fn client_policy_truth_table() {
        let mut accepted = 0;
        for kind in [ClientKind::Application, ClientKind::Agent] {
            for consent in [ConsentMode::Required, ConsentMode::SkipFirstParty] {
                for headless in [false, true] {
                    for scope_claims in [false, true] {
                        for pkce in [false, true] {
                            for source in [
                                ClientSource::Static,
                                ClientSource::Dynamic,
                                ClientSource::Cimd,
                            ] {
                                let view = ClientPolicyView {
                                    consent_mode: consent,
                                    require_pkce: pkce,
                                    client_kind: kind,
                                    headless_native: headless,
                                    id_token_scope_claims: scope_claims,
                                };
                                let agent_skips = kind == ClientKind::Agent
                                    && consent == ConsentMode::SkipFirstParty;
                                let headless_ok = source == ClientSource::Static
                                    && kind == ClientKind::Application
                                    && consent == ConsentMode::SkipFirstParty
                                    && pkce;
                                let headless_bad = headless && !headless_ok;
                                let scope_claims_bad =
                                    scope_claims && source != ClientSource::Static;
                                let expected_ok =
                                    !agent_skips && !headless_bad && !scope_claims_bad;
                                let got = validate_client_policy(&view, source);
                                assert_eq!(
                                    got.is_ok(),
                                    expected_ok,
                                    "{view:?} {source:?}: {got:?}"
                                );
                                if expected_ok {
                                    accepted += 1;
                                } else if agent_skips {
                                    assert_eq!(field_of(got), "consent_mode", "{view:?}");
                                } else if headless_bad {
                                    assert_eq!(field_of(got), "headless_native", "{view:?}");
                                } else {
                                    assert_eq!(
                                        field_of(got),
                                        "id_token_scope_claims",
                                        "{view:?} {source:?}"
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
        // Without either flag: 2 kinds x 2 consent x 2 pkce x 3 sources minus agent skips (6) =
        // 18, plus the one headless shape (static application first-party with PKCE) = 19.
        // With id_token_scope_claims only the static third survives: 2 kinds x 2 consent x
        // 2 pkce = 8, minus agent skips (2) = 6, plus the same headless shape = 7.
        assert_eq!(accepted, 19 + 7);
    }

    /// DX-09: only administrator-registered clients may put scope claims in the ID token; agents
    /// and every consent mode may, DCR and CIMD clients never.
    #[test]
    fn id_token_scope_claims_static_clients_only() {
        for kind in [ClientKind::Application, ClientKind::Agent] {
            for consent in [ConsentMode::Required, ConsentMode::SkipFirstParty] {
                if kind == ClientKind::Agent && consent == ConsentMode::SkipFirstParty {
                    continue; // refused by the agent rule, covered elsewhere
                }
                let on = ClientPolicyView {
                    consent_mode: consent,
                    require_pkce: true,
                    client_kind: kind,
                    headless_native: false,
                    id_token_scope_claims: true,
                };
                assert!(
                    validate_client_policy(&on, ClientSource::Static).is_ok(),
                    "{on:?}"
                );
                for source in [ClientSource::Dynamic, ClientSource::Cimd] {
                    assert_eq!(
                        field_of(validate_client_policy(&on, source)),
                        "id_token_scope_claims",
                        "{on:?} {source:?}"
                    );
                    let off = ClientPolicyView {
                        id_token_scope_claims: false,
                        ..on
                    };
                    assert!(validate_client_policy(&off, source).is_ok(), "{off:?}");
                }
            }
        }
        // ClientPolicyView::of carries the option through.
        let options = ClientOptions {
            id_token_scope_claims: true,
            ..ClientOptions::default()
        };
        let view = ClientPolicyView::of(&confidential(), &options);
        assert!(view.id_token_scope_claims);
        assert_eq!(
            field_of(validate_client_policy(&view, ClientSource::Dynamic)),
            "id_token_scope_claims"
        );
    }

    #[test]
    fn agent_client_cannot_skip_consent() {
        let view = ClientPolicyView {
            consent_mode: ConsentMode::SkipFirstParty,
            require_pkce: true,
            client_kind: ClientKind::Agent,
            headless_native: false,
            id_token_scope_claims: false,
        };
        assert_eq!(
            field_of(validate_client_policy(&view, ClientSource::Static)),
            "consent_mode"
        );
        let required = ClientPolicyView {
            consent_mode: ConsentMode::Required,
            ..view
        };
        assert!(validate_client_policy(&required, ClientSource::Static).is_ok());
    }

    #[test]
    fn policy_view_takes_the_effective_pkce_value() {
        let options = ClientOptions {
            consent_mode: ConsentMode::SkipFirstParty,
            headless_native: true,
            ..ClientOptions::default()
        };
        // `require_pkce: None` means true.
        let view = ClientPolicyView::of(&public(), &options);
        assert!(view.require_pkce);
        assert!(validate_client_policy(&view, ClientSource::Static).is_ok());
        let no_pkce = ClientInput {
            require_pkce: Some(false),
            ..confidential()
        };
        assert_eq!(
            field_of(validate_client_policy(
                &ClientPolicyView::of(&no_pkce, &options),
                ClientSource::Static
            )),
            "headless_native"
        );
    }

    #[test]
    fn home_uris_accept_https_and_admin_loopback_http() {
        for ok in [
            "https://app.example/",
            "https://app.example:8443/login?from=idp",
            "https://xn--bcher-kva.example/",
        ] {
            assert!(
                validate_client_home_uri("client_uri", ok, false).is_ok(),
                "{ok}"
            );
        }
        for ok in [
            "http://localhost:5173/",
            "http://127.0.0.1:3000/x",
            "http://[::1]/",
        ] {
            assert!(
                validate_client_home_uri("client_uri", ok, true).is_ok(),
                "{ok}"
            );
            assert!(
                validate_client_home_uri("client_uri", ok, false).is_err(),
                "{ok}"
            );
        }
    }

    #[test]
    fn home_uris_refuse_unsafe_values() {
        let long = format!("https://app.example/{}", "a".repeat(MAX_HOME_URI_LEN));
        for bad in [
            "",
            "javascript:alert(1)",
            "data:text/html,x",
            "file:///etc/passwd",
            "http://evil.example/",
            "https://user:pw@app.example/",
            "https://user@app.example/",
            "https://app.example/#frag",
            "https://app.example/#",
            "/home",
            "app.example",
            "https://app.example/ x",
            "https://app.example/\u{7}",
            long.as_str(),
        ] {
            for allow in [false, true] {
                let r = validate_client_home_uri("initiate_login_uri", bad, allow);
                assert_eq!(field_of(r), "initiate_login_uri", "{bad} allow={allow}");
            }
        }
        // The non-loopback http message names the real problem.
        let Err(CoreError::Validation { message, .. }) =
            validate_client_home_uri("client_uri", "http://evil.example/", true)
        else {
            panic!("expected a validation error");
        };
        assert!(message.contains("localhost"), "{message}");
    }

    #[test]
    fn home_uris_of_options_name_the_field() {
        let options = ClientOptions {
            client_uri: Some("https://app.example/".into()),
            initiate_login_uri: Some("https://app.example/#x".into()),
            ..ClientOptions::default()
        };
        assert_eq!(
            field_of(validate_client_home_uris(&options, true)),
            "initiate_login_uri"
        );
        assert!(validate_client_home_uris(&ClientOptions::default(), false).is_ok());
    }

    // --- environment admin client (ADM-13) ---------------------------------------------------

    mod environment_client {
        use super::*;
        use crate::model::{PublicUrl, RegistrationMode};
        use crate::policy::PasswordPolicy;
        use crate::service::bootstrap::race_fake::{NoHasher, RaceFake};
        use crate::service::bootstrap::{AutomationOutcome, BootstrapService};
        use anvil_jose::Kek;

        const ENV_ID: &str = "ci-admin";

        fn tenant(slug: &str) -> Tenant {
            Tenant {
                id: TenantId::new_v7(),
                slug: slug.to_owned(),
                display_name: slug.to_owned(),
                host: None,
                settings: TenantSettings {
                    registration: RegistrationMode::Disabled,
                    ..TenantSettings::default()
                },
                created_at: time::OffsetDateTime::UNIX_EPOCH,
            }
        }

        fn secret(c: char) -> SecretString {
            SecretString::from(c.to_string().repeat(40))
        }

        struct Fixture {
            fake: Arc<RaceFake>,
            system: Tenant,
            bootstrap: BootstrapService,
        }

        /// A system tenant holding the environment client `ENV_ID`, created the way startup
        /// creates it.
        async fn fixture() -> Fixture {
            let system = tenant(SYSTEM_TENANT_SLUG);
            let fake = Arc::new(RaceFake::with_client_store(system.clone()));
            let bootstrap = BootstrapService {
                storage: fake.clone(),
                clock: Arc::new(crate::clock::SystemClock),
                kek: Arc::new(Kek::generate()),
                hasher: Arc::new(NoHasher),
                policy: PasswordPolicy::default(),
                public_url: PublicUrl::parse("https://id.example/").unwrap(),
            };
            let outcome = bootstrap
                .ensure_automation_client(ENV_ID, &secret('a'))
                .await
                .unwrap();
            assert_eq!(outcome, AutomationOutcome::Created);
            Fixture {
                fake,
                system,
                bootstrap,
            }
        }

        fn service(fake: &Arc<RaceFake>, env: Option<&str>) -> ClientService {
            ClientService {
                storage: fake.clone(),
                clock: Arc::new(crate::clock::SystemClock),
                redirect_validator: test_validator,
                environment_client_id: env.map(str::to_owned),
            }
        }

        fn rename() -> ClientPatch {
            ClientPatch {
                name: Some("Renamed".into()),
                ..ClientPatch::default()
            }
        }

        fn assert_refused<T: std::fmt::Debug>(r: Result<T, CoreError>) {
            match r {
                Err(CoreError::Conflict(m)) => assert_eq!(m, ENVIRONMENT_CLIENT_REFUSED),
                other => panic!("expected the environment-client conflict, got {other:?}"),
            }
        }

        #[tokio::test]
        async fn environment_client_writes_are_refused_in_the_system_tenant() {
            let f = fixture().await;
            let svc = service(&f.fake, Some(ENV_ID));
            let before = f.fake.stored_client(ENV_ID).unwrap();
            let audits = f.fake.audit_count();
            let actor = AuditActor::admin("admin-1");
            let ctx = RequestContext::system();

            assert_refused(
                svc.update(
                    &f.system,
                    ENV_ID,
                    rename(),
                    ClientOptionsPatch::default(),
                    actor.clone(),
                    &ctx,
                )
                .await,
            );
            assert_refused(
                svc.rotate_secret(f.system.id, ENV_ID, actor.clone(), &ctx)
                    .await,
            );
            assert_refused(
                svc.set_secret(f.system.id, ENV_ID, secret('z'), actor.clone(), &ctx)
                    .await,
            );
            assert_refused(svc.delete(f.system.id, ENV_ID, actor.clone(), &ctx).await);

            assert_eq!(
                f.fake.stored_client(ENV_ID).unwrap(),
                before,
                "nothing written"
            );
            assert_eq!(f.fake.audit_count(), audits, "no audit event");
        }

        #[tokio::test]
        async fn environment_client_id_in_an_application_tenant_is_ordinary() {
            let f = fixture().await;
            let app = tenant("acme");
            let svc = service(&f.fake, Some(ENV_ID));
            let actor = AuditActor::admin("admin-1");
            let ctx = RequestContext::system();
            let updated = svc
                .update(
                    &app,
                    ENV_ID,
                    rename(),
                    ClientOptionsPatch::default(),
                    actor.clone(),
                    &ctx,
                )
                .await
                .unwrap();
            assert_eq!(updated.name, "Renamed");
            svc.rotate_secret(app.id, ENV_ID, actor.clone(), &ctx)
                .await
                .unwrap();
            svc.set_secret(app.id, ENV_ID, secret('z'), actor.clone(), &ctx)
                .await
                .unwrap();
            svc.delete(app.id, ENV_ID, actor.clone(), &ctx)
                .await
                .unwrap();
            assert!(f.fake.stored_client(ENV_ID).is_none());
        }

        #[tokio::test]
        async fn environment_client_unset_keeps_system_client_writes() {
            let f = fixture().await;
            let svc = service(&f.fake, None);
            let actor = AuditActor::admin("admin-1");
            let ctx = RequestContext::system();
            svc.update(
                &f.system,
                ENV_ID,
                rename(),
                ClientOptionsPatch::default(),
                actor.clone(),
                &ctx,
            )
            .await
            .unwrap();
            svc.rotate_secret(f.system.id, ENV_ID, actor.clone(), &ctx)
                .await
                .unwrap();
            svc.delete(f.system.id, ENV_ID, actor.clone(), &ctx)
                .await
                .unwrap();
            assert!(f.fake.stored_client(ENV_ID).is_none());
        }

        #[tokio::test]
        async fn environment_client_other_ids_are_not_refused() {
            let f = fixture().await;
            let svc = service(&f.fake, Some("another-id"));
            svc.rotate_secret(
                f.system.id,
                ENV_ID,
                AuditActor::admin("admin-1"),
                &RequestContext::system(),
            )
            .await
            .unwrap();
        }

        #[tokio::test]
        async fn environment_client_startup_reconcile_still_rotates() {
            let f = fixture().await;
            let svc = service(&f.fake, Some(ENV_ID));
            assert_refused(
                svc.rotate_secret(
                    f.system.id,
                    ENV_ID,
                    AuditActor::admin("admin-1"),
                    &RequestContext::system(),
                )
                .await,
            );
            let new = secret('b');
            let outcome = f
                .bootstrap
                .ensure_automation_client(ENV_ID, &new)
                .await
                .unwrap();
            assert_eq!(outcome, AutomationOutcome::Rotated);
            assert_eq!(
                f.fake.stored_client(ENV_ID).unwrap().secret_hash,
                Some(SecretHash(secret_hash(new.expose_secret())))
            );
        }
    }
}
