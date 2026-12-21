-- Release 1.5.0, additive only (forward-only expand migration on top of 0010_release_1_1_1).
-- Released migrations 0001-0010 stay untouched.
--
-- Adds, without changing any existing row:
--   client.jwks_uri  URL of the client's JWK Set for private_key_jwt (RFC 7591 §2), fetched
--                    through the SSRF-guarded outbound client; mutually exclusive with jwks
--
-- Nullable without a default (metadata-only, no table rewrite): every existing client reads NULL
-- (inline jwks only, as in 1.4.0). The logical schema matches SQLite 0013.

ALTER TABLE client ADD COLUMN jwks_uri text;
