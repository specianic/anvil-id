-- Release 1.1.1 (Phase 9.1), additive only (forward-only expand migration on top of
-- 0011_release_1_0_rc4). Released migrations 0001-0011 stay untouched.
--
-- Adds, without changing any existing row:
--   client.id_token_scope_claims  DX-09: also put the claims of the granted `profile` and `email`
--                                 scopes in the ID token
--
-- NOT NULL with default 0: every existing client reads false, so ID tokens stay as in 1.1.0. Set
-- only by an administrator (admin API / YAML); dynamically registered and metadata-document
-- clients always store 0.

ALTER TABLE client ADD COLUMN id_token_scope_claims INTEGER NOT NULL DEFAULT 0
  CHECK (id_token_scope_claims IN (0, 1));
