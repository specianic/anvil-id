//! OAuth clients.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use super::ids::{ClientId, SecretHash, TenantId, str_enum};
use super::organization::OrgClientPolicy;
use super::registration::ClientSource;
use super::tenant::MfaPolicy;

/// RFC 6749 §2.1 client type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientType {
    Confidential,
    Public,
}

str_enum!(ClientType {
    Confidential => "confidential",
    Public => "public",
});

/// OIDC Dynamic Client Registration `application_type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplicationType {
    Web,
    Native,
}

str_enum!(ApplicationType {
    Web => "web",
    Native => "native",
});

/// Token endpoint authentication method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientAuthMethod {
    ClientSecretBasic,
    ClientSecretPost,
    PrivateKeyJwt,
    None,
}

str_enum!(ClientAuthMethod {
    ClientSecretBasic => "client_secret_basic",
    ClientSecretPost => "client_secret_post",
    PrivateKeyJwt => "private_key_jwt",
    None => "none",
});

/// Grant types a client may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantType {
    AuthorizationCode,
    RefreshToken,
    ClientCredentials,
}

str_enum!(GrantType {
    AuthorizationCode => "authorization_code",
    RefreshToken => "refresh_token",
    ClientCredentials => "client_credentials",
});

/// Format of the access tokens issued to a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenFormat {
    /// Signed JWT (RFC 9068 profile).
    #[default]
    Jwt,
    /// Random reference token, validated by introspection.
    Opaque,
}

str_enum!(TokenFormat {
    Jwt => "jwt",
    Opaque => "opaque",
});

/// When the consent screen is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsentMode {
    /// Ask for every scope the user has not granted yet. Secure default; 0.1 clients get it on
    /// upgrade.
    #[default]
    Required,
    /// Skip the consent screen (first-party clients only).
    SkipFirstParty,
}

str_enum!(ConsentMode {
    Required => "required",
    SkipFirstParty => "skip_first_party",
});

/// What a client is (decision Q7): an ordinary application, or an AI agent acting for a user.
/// Agents are marked explicitly (never inferred from metadata) so the consent screen can say
/// that an agent is asking (AGT-03). Stored as TEXT; an unknown stored value is corrupt data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientKind {
    /// An ordinary application (every client before 1.0).
    #[default]
    Application,
    /// An AI agent acting on a user's behalf.
    Agent,
}

str_enum!(ClientKind {
    Application => "application",
    Agent => "agent",
});

/// A persisted client. `client_id` (the OAuth identifier) is unique per tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    pub id: ClientId,
    pub tenant_id: TenantId,
    pub client_id: String,
    pub name: String,
    pub client_type: ClientType,
    pub application_type: ApplicationType,
    pub auth_method: ClientAuthMethod,
    /// Digest of the client secret (never the secret itself).
    pub secret_hash: Option<SecretHash>,
    /// Inline JWKS JSON for `private_key_jwt`, parsed by anvil-jose.
    pub jwks: Option<String>,
    /// URL of the client's JWK Set for `private_key_jwt` (RFC 7591 §2), fetched through the
    /// SSRF-guarded outbound client and cached. Mutually exclusive with `jwks`. `None` for every
    /// client created before 1.5.0.
    pub jwks_uri: Option<String>,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<GrantType>,
    pub scopes: Vec<String>,
    pub require_pkce: bool,
    pub token_format: TokenFormat,
    pub consent_mode: ConsentMode,
    /// ID token signing algorithm; `None` = RS256.
    pub id_token_signed_response_alg: Option<String>,
    /// May introspect any token of the tenant. A confidential client may always introspect
    /// tokens issued to itself.
    pub can_introspect: bool,
    /// Registered `post_logout_redirect_uri` values (exact match).
    pub post_logout_redirect_uris: Vec<String>,
    /// OIDC Back-Channel Logout endpoint of the RP.
    pub backchannel_logout_uri: Option<String>,
    /// The RP requires `sid` in logout tokens.
    pub backchannel_logout_session_required: bool,
    /// RFC 8707 resource indicators this client may request (exact match).
    pub allowed_resources: Vec<String>,
    /// MFA policy of this client; `None` = inherit the tenant's. Strictest wins.
    pub mfa_policy: Option<MfaPolicy>,
    /// How the client was created (static, RFC 7591 dynamic registration or CIMD).
    pub registration_source: ClientSource,
    /// CIMD clients: when the cached metadata document must be re-fetched; `None` otherwise.
    pub metadata_expires_at: Option<OffsetDateTime>,
    /// Dynamic clients: hash of the RFC 7592 registration access token; `None` otherwise.
    pub registration_access_token_hash: Option<SecretHash>,
    /// Organization policy (`organization` parameter, org claims); default `off`.
    pub organization: OrgClientPolicy,
    /// RFC 9126 §6 client metadata `require_pushed_authorization_requests`: the client must
    /// start every authorization request with a pushed request (`request_uri`). Default false.
    pub require_pushed_authorization_requests: bool,
    /// Application or AI agent (decision Q7); default [`ClientKind::Application`].
    pub client_kind: ClientKind,
    /// First-party native client allowed to drive the headless flow API through a pushed
    /// request plus PKCE, receiving the code as JSON (decision Q6). Never set for DCR or CIMD
    /// clients. Default false.
    pub headless_native: bool,
    /// DX-09: also put the claims of the granted `profile` and `email` scopes in the ID token.
    /// Administrator-registered clients only; default false.
    pub id_token_scope_claims: bool,
    /// OIDC `client_uri`: the app's home page. Rendered as "Back to &lt;app&gt;" only for static
    /// clients (DCR/CIMD values are third-party controlled and only stored); never taken from a
    /// request. `None` for every client created before 1.0.0-rc.4.
    pub client_uri: Option<String>,
    /// OIDC `initiate_login_uri`: starts a sign-in at the app (preferred over `client_uri` for
    /// "Back to &lt;app&gt;"). Same trust rules as `client_uri`.
    pub initiate_login_uri: Option<String>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

/// A client to be created. `updated_at` starts equal to `created_at`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewClient {
    pub id: ClientId,
    pub client_id: String,
    pub name: String,
    pub client_type: ClientType,
    pub application_type: ApplicationType,
    pub auth_method: ClientAuthMethod,
    pub secret_hash: Option<SecretHash>,
    pub jwks: Option<String>,
    /// See [`Client::jwks_uri`].
    pub jwks_uri: Option<String>,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<GrantType>,
    pub scopes: Vec<String>,
    pub require_pkce: bool,
    pub token_format: TokenFormat,
    pub consent_mode: ConsentMode,
    pub id_token_signed_response_alg: Option<String>,
    pub can_introspect: bool,
    pub post_logout_redirect_uris: Vec<String>,
    pub backchannel_logout_uri: Option<String>,
    pub backchannel_logout_session_required: bool,
    pub allowed_resources: Vec<String>,
    pub mfa_policy: Option<MfaPolicy>,
    /// How the client was created (static, RFC 7591 dynamic registration or CIMD).
    pub registration_source: ClientSource,
    /// CIMD clients: when the cached metadata document must be re-fetched; `None` otherwise.
    pub metadata_expires_at: Option<OffsetDateTime>,
    /// Dynamic clients: hash of the RFC 7592 registration access token; `None` otherwise.
    pub registration_access_token_hash: Option<SecretHash>,
    /// Organization policy; default `off`.
    pub organization: OrgClientPolicy,
    /// See [`Client::require_pushed_authorization_requests`].
    pub require_pushed_authorization_requests: bool,
    /// See [`Client::client_kind`].
    pub client_kind: ClientKind,
    /// See [`Client::headless_native`].
    pub headless_native: bool,
    /// DX-09: also put the claims of the granted `profile` and `email` scopes in the ID token.
    /// Administrator-registered clients only; default false.
    pub id_token_scope_claims: bool,
    /// See [`Client::client_uri`].
    pub client_uri: Option<String>,
    /// See [`Client::initiate_login_uri`].
    pub initiate_login_uri: Option<String>,
    pub created_at: OffsetDateTime,
}

/// Partial client update; `None` leaves a field unchanged. `jwks: Some(None)` clears the JWKS.
/// The secret changes only through `ClientRepo::set_secret_hash`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClientUpdate {
    pub name: Option<String>,
    pub redirect_uris: Option<Vec<String>>,
    pub grant_types: Option<Vec<GrantType>>,
    pub scopes: Option<Vec<String>>,
    pub require_pkce: Option<bool>,
    pub jwks: Option<Option<String>>,
    /// `Some(None)` clears the JWK Set URL.
    pub jwks_uri: Option<Option<String>>,
    pub token_format: Option<TokenFormat>,
    pub consent_mode: Option<ConsentMode>,
    /// `Some(None)` resets to RS256.
    pub id_token_signed_response_alg: Option<Option<String>>,
    pub can_introspect: Option<bool>,
    pub post_logout_redirect_uris: Option<Vec<String>>,
    /// `Some(None)` clears the back-channel logout URI.
    pub backchannel_logout_uri: Option<Option<String>>,
    pub backchannel_logout_session_required: Option<bool>,
    pub allowed_resources: Option<Vec<String>>,
    /// `Some(None)` resets to inheriting the tenant policy.
    pub mfa_policy: Option<Option<MfaPolicy>>,
    /// CIMD refresh: `Some(None)` clears the expiry.
    pub metadata_expires_at: Option<Option<OffsetDateTime>>,
    /// RFC 7592 token rotation: `Some(None)` clears the hash.
    pub registration_access_token_hash: Option<Option<SecretHash>>,
    pub organization: Option<OrgClientPolicy>,
    pub require_pushed_authorization_requests: Option<bool>,
    pub client_kind: Option<ClientKind>,
    pub headless_native: Option<bool>,
    /// See [`Client::id_token_scope_claims`].
    pub id_token_scope_claims: Option<bool>,
    /// `Some(None)` clears the client home page.
    pub client_uri: Option<Option<String>>,
    /// `Some(None)` clears the initiate-login URI.
    pub initiate_login_uri: Option<Option<String>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enum_names_round_trip() {
        for v in ClientType::ALL {
            assert_eq!(ClientType::parse(v.as_str()), Some(*v));
        }
        for v in ApplicationType::ALL {
            assert_eq!(ApplicationType::parse(v.as_str()), Some(*v));
        }
        for v in ClientAuthMethod::ALL {
            assert_eq!(ClientAuthMethod::parse(v.as_str()), Some(*v));
        }
        for v in GrantType::ALL {
            assert_eq!(GrantType::parse(v.as_str()), Some(*v));
        }
        assert_eq!(GrantType::parse("password"), None);
        for v in TokenFormat::ALL {
            assert_eq!(TokenFormat::parse(v.as_str()), Some(*v));
        }
        for v in ConsentMode::ALL {
            assert_eq!(ConsentMode::parse(v.as_str()), Some(*v));
        }
        assert_eq!(TokenFormat::default(), TokenFormat::Jwt);
        assert_eq!(ConsentMode::default(), ConsentMode::Required);
    }

    #[test]
    fn client_kind_round_trips_and_unknown_is_error() {
        for v in ClientKind::ALL {
            assert_eq!(ClientKind::parse(v.as_str()), Some(*v));
        }
        assert_eq!(ClientKind::Application.as_str(), "application");
        assert_eq!(ClientKind::Agent.as_str(), "agent");
        assert_eq!(ClientKind::default(), ClientKind::Application);
        for bad in ["", "Agent", "bot", "application "] {
            assert_eq!(ClientKind::parse(bad), None, "{bad:?}");
        }
        assert_eq!(
            serde_json::from_str::<ClientKind>("\"agent\"").unwrap(),
            ClientKind::Agent
        );
        assert!(serde_json::from_str::<ClientKind>("\"robot\"").is_err());
    }
}
