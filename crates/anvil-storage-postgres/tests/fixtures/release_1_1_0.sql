-- A populated 1.1.0 database (schema version 9: 0001 through 0009_release_1_0_rc4; 1.1.0 shipped
-- no migrations of its own). Loaded by tests/upgrade.rs before migrating to the 1.1.1 schema
-- (0010_release_1_1_1 and later). Hand-written in the 1.1.0 shape, aimed at the client table 0010
-- extends (same rows as the SQLite 1.1.0 fixture):
--
--   - a system tenant and a default tenant with one user;
--   - three clients of the default tenant: a static confidential web client with the rc.4 home
--     URLs (client_uri, initiate_login_uri) set, a static public native client with
--     headless_native set, and a dynamically registered (RFC 7591) client with a registration
--     access token hash;
--   - a token family of the confidential client.
--
-- Ids are fixed so the test can address the rows through the storage traits. Test data only.

INSERT INTO tenant (id, slug, display_name, created_at, settings)
     VALUES ('00000000-0000-7000-8000-000001100001', 'system', 'System', '2026-12-01T00:00:00Z',
             '{"registration":"disabled","require_verified_email":false}'),
            ('00000000-0000-7000-8000-000001100002', 'default', 'Default', '2026-12-01T00:00:00Z',
             '{"registration":"open","require_verified_email":true}');

INSERT INTO "user" (id, tenant_id, email, email_verified, username, claims, status, created_at,
                    updated_at, last_login_at)
     VALUES ('00000000-0000-7000-8000-000001100011', '00000000-0000-7000-8000-000001100002',
             'dana@example.test', true, NULL, '{"name":"Dana","email":"dana@example.test"}',
             'active', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');

INSERT INTO client (id, tenant_id, client_id, name, client_type, application_type, auth_method,
                    secret_hash, jwks, redirect_uris, grant_types, scopes, require_pkce,
                    created_at, updated_at, token_format, consent_mode,
                    id_token_signed_response_alg, can_introspect, post_logout_redirect_uris,
                    backchannel_logout_uri, backchannel_logout_session_required,
                    allowed_resources, mfa_policy, registration_source, metadata_expires_at,
                    registration_access_token_hash, organization,
                    require_pushed_authorization_requests, client_kind, headless_native,
                    client_uri, initiate_login_uri)
     VALUES
            -- Static confidential web client with the rc.4 home URLs.
            ('00000000-0000-7000-8000-000001100070', '00000000-0000-7000-8000-000001100002',
             'v110-web', '1.1.0 web app', 'confidential', 'web', 'client_secret_basic',
             decode(repeat('e1', 32), 'hex'), NULL, ARRAY['https://rp110.example.test/cb'],
             ARRAY['authorization_code', 'refresh_token'],
             ARRAY['openid', 'profile', 'email', 'offline_access'], true, '2026-12-01T00:00:00Z',
             '2026-12-01T00:00:00Z', 'jwt', 'skip_first_party', 'RS256', false,
             '["https://rp110.example.test/"]', NULL, false, '[]', 'optional', 'static', NULL,
             NULL, 'optional', false, 'application', false, 'https://rp110.example.test/',
             'https://rp110.example.test/login'),
            -- Static public native client with headless sign-in enabled.
            ('00000000-0000-7000-8000-000001100071', '00000000-0000-7000-8000-000001100002',
             'v110-native', '1.1.0 native app', 'public', 'native', 'none', NULL, NULL,
             ARRAY['com.example.app110:/callback'], ARRAY['authorization_code', 'refresh_token'],
             ARRAY['openid', 'profile', 'offline_access'], true, '2026-12-01T00:00:00Z',
             '2026-12-01T00:00:00Z', 'jwt', 'skip_first_party', NULL, false, '[]', NULL, false,
             '[]', NULL, 'static', NULL, NULL, 'off', false, 'application', true, NULL, NULL),
            -- Dynamically registered client (RFC 7591), with its RFC 7592 registration token hash.
            ('00000000-0000-7000-8000-000001100072', '00000000-0000-7000-8000-000001100002',
             'v110-dcr', '1.1.0 DCR app', 'confidential', 'web', 'client_secret_post',
             decode(repeat('d1', 32), 'hex'), NULL, ARRAY['https://dcr110.example.test/cb'],
             ARRAY['authorization_code'], ARRAY['openid', 'email'], true, '2026-12-01T00:00:00Z',
             '2026-12-01T00:00:00Z', 'jwt', 'required', NULL, false, '[]', NULL, false, '[]',
             NULL, 'dynamic', NULL, decode(repeat('73', 32), 'hex'), 'off', false, 'application',
             false, 'https://dcr110.example.test/', NULL);

INSERT INTO token_family (id, tenant_id, client_id, user_id, scope, auth_time, acr, amr,
                          session_id, claims, created_at, absolute_expires_at, revoked_at,
                          revoked_reason, org_id)
     VALUES ('00000000-0000-7000-8000-000001100080', '00000000-0000-7000-8000-000001100002',
             'v110-web', '00000000-0000-7000-8000-000001100011',
             'openid profile email offline_access', '2026-12-01T00:00:00Z',
             'urn:anvilid:acr:pwd', ARRAY['pwd'], '00000000-0000-7000-8000-000001100090', NULL,
             '2026-12-01T00:00:00Z', '2100-01-01T00:00:00Z', NULL, NULL, NULL);
