-- Release 1.1.1 (Phase 9.1), additive only (forward-only expand migration on top of
-- 0009_release_1_0_rc4). Released migrations 0001-0009 stay untouched.
--
-- Adds, without changing any existing row:
--   client.id_token_scope_claims  DX-09: also put the claims of the granted `profile` and `email`
--                                 scopes in the ID token
--
-- NOT NULL with a constant default (metadata-only, no table rewrite): every existing client reads
-- false, so ID tokens stay as in 1.1.0. Set only by an administrator (admin API / YAML);
-- dynamically registered and metadata-document clients always store false. The logical schema
-- matches SQLite 0012.

ALTER TABLE client ADD COLUMN id_token_scope_claims boolean NOT NULL DEFAULT false;
