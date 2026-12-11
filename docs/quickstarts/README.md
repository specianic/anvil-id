# Quickstarts

Each quickstart is a small, complete app under
[`examples/`](https://github.com/specianic/anvil-id/tree/main/examples) that signs a user in with AnvilID using a common library
for its framework: authorization code flow with PKCE (S256), against a real AnvilID. CI signs in
to every one of them on each change, through the login page and through the headless helper, so
the code on these pages is known to work with the current AnvilID.

| Framework | Library | Port | Page |
|---|---|---|---|
| Next.js | Auth.js v5 (`next-auth` 5.0.0-beta.32) | 3000 | [Next.js with Auth.js](nextjs-authjs.md) |
| Express | openid-client 6.9.1 | 3000 | [Express](express.md) |
| Spring Boot | Spring Security `oauth2Login` (Boot 4.2.0) | 8081 | [Spring Boot](spring-boot.md) |
| FastAPI | Authlib 1.9.11 | 8000 | [FastAPI](fastapi.md) |
| Go | go-oidc v3.22.0 + x/oauth2 v0.36.0 | 8082 | [Go](go.md) |
| Rust | openidconnect 4.1.0 + axum 0.8.9 | 8083 | [Rust](rust.md) |

Every quickstart follows the same four steps:

1. **Run AnvilID** with `anvilid dev` (one command: an app client, a test user and the redirect
   URIs of all six apps) or with the shared
   [example seed](https://github.com/specianic/anvil-id/tree/main/examples/seed) (`ANVILID_SEED=examples/seed`).
2. **Set three variables:** `ANVILID_ISSUER`, `ANVILID_CLIENT_ID`, `ANVILID_CLIENT_SECRET`.
3. **Start the app** with its `run.sh`, which installs the pinned dependencies.
4. **Sign in** in the browser.

The examples need AnvilID 1.1 or newer (`anvilid dev` and seeding arrived in 1.1); the container
image is `ghcr.io/specianic/anvil-id:1.1.0`. The Express and Next.js apps both use port 3000, so
run one of them at a time.

If your app reads the user's email from the ID token only, read
[the first troubleshooting entry](../guides/testing-your-app.md#troubleshooting): AnvilID returns
`email` and `profile` claims from UserInfo when it issues an access token. From AnvilID 1.1.1 an
administrator can also set `id_token_scope_claims: true` on the client to get the granted `profile`
and `email` claims in the ID token; the examples keep reading UserInfo.
