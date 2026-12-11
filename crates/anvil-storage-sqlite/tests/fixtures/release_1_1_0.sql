-- A populated 1.1.0 database (schema version 11: 0001 through 0011_release_1_0_rc4; 1.1.0 shipped
-- no migrations of its own). Loaded by tests/upgrade.rs before migrating to the 1.1.1 schema
-- (0012_release_1_1_1 and later). Hand-written in the 1.1.0 shape, aimed at the client table 0012
-- extends:
--
--   - a system tenant and a default tenant with one user;
--   - three clients of the default tenant: a static confidential web client with the rc.4 home
--     URLs (client_uri, initiate_login_uri) set, a static public native client with
--     headless_native set, and a dynamically registered (RFC 7591) client with a registration
--     access token hash;
--   - a token family of the confidential client.
--
-- Ids are fixed so the test can address the rows through the storage traits. Timestamps: created
-- 2026-12-01 (1796083200000 ms); far future 2100-01-01 (4102444800000 ms). Test data only.

INSERT INTO tenant (id, slug, display_name, created_at, host, settings) VALUES
  (x'00000000000070008000000001100001', 'system', 'System', 1796083200000, NULL,
   '{"registration":"disabled","require_verified_email":false}'),
  (x'00000000000070008000000001100002', 'default', 'Default', 1796083200000, NULL,
   '{"registration":"open","require_verified_email":true}');

INSERT INTO user (id, tenant_id, email, email_verified, username, claims, status, created_at,
                  updated_at, last_login_at, attributes) VALUES
  (x'00000000000070008000000001100011', x'00000000000070008000000001100002',
   'dana@example.test', 1, NULL, '{"name":"Dana","email":"dana@example.test"}', 'active',
   1796083200000, 1796083200000, 1796083200000, '{}');

INSERT INTO client (id, tenant_id, client_id, name, client_type, application_type, auth_method,
                    secret_hash, jwks, redirect_uris, grant_types, scopes, require_pkce,
                    created_at, updated_at, token_format, consent_mode,
                    id_token_signed_response_alg, can_introspect, post_logout_redirect_uris,
                    backchannel_logout_uri, backchannel_logout_session_required,
                    allowed_resources, mfa_policy, registration_source, metadata_expires_at,
                    registration_access_token_hash, organization,
                    require_pushed_authorization_requests, client_kind, headless_native,
                    client_uri, initiate_login_uri) VALUES
  -- Static confidential web client with the rc.4 home URLs.
  (x'00000000000070008000000001100070', x'00000000000070008000000001100002', 'v110-web',
   '1.1.0 web app', 'confidential', 'web', 'client_secret_basic',
   x'e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1', NULL,
   '["https://rp110.example.test/cb"]', '["authorization_code","refresh_token"]',
   '["openid","profile","email","offline_access"]', 1, 1796083200000, 1796083200000, 'jwt',
   'skip_first_party', 'RS256', 0, '["https://rp110.example.test/"]', NULL, 0, '[]', 'optional',
   'static', NULL, NULL, 'optional', 0, 'application', 0, 'https://rp110.example.test/',
   'https://rp110.example.test/login'),
  -- Static public native client with headless sign-in enabled.
  (x'00000000000070008000000001100071', x'00000000000070008000000001100002', 'v110-native',
   '1.1.0 native app', 'public', 'native', 'none', NULL, NULL,
   '["com.example.app110:/callback"]', '["authorization_code","refresh_token"]',
   '["openid","profile","offline_access"]', 1, 1796083200000, 1796083200000, 'jwt',
   'skip_first_party', NULL, 0, '[]', NULL, 0, '[]', NULL, 'static', NULL, NULL, 'off', 0,
   'application', 1, NULL, NULL),
  -- Dynamically registered client (RFC 7591), with its RFC 7592 registration token hash.
  (x'00000000000070008000000001100072', x'00000000000070008000000001100002', 'v110-dcr',
   '1.1.0 DCR app', 'confidential', 'web', 'client_secret_post',
   x'd1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1', NULL,
   '["https://dcr110.example.test/cb"]', '["authorization_code"]', '["openid","email"]', 1,
   1796083200000, 1796083200000, 'jwt', 'required', NULL, 0, '[]', NULL, 0, '[]', NULL,
   'dynamic', NULL, x'7373737373737373737373737373737373737373737373737373737373737373', 'off',
   0, 'application', 0, 'https://dcr110.example.test/', NULL);

INSERT INTO token_family (id, tenant_id, client_id, user_id, scope, auth_time, acr, amr,
                          session_id, claims, created_at, absolute_expires_at, revoked_at,
                          revoked_reason, org_id) VALUES
  (x'00000000000070008000000001100080', x'00000000000070008000000001100002', 'v110-web',
   x'00000000000070008000000001100011', 'openid profile email offline_access', 1796083200000,
   'urn:anvilid:acr:pwd', '["pwd"]', x'00000000000070008000000001100090', NULL, 1796083200000,
   4102444800000, NULL, NULL, NULL);
