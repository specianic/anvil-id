// Testcontainers recipe: start AnvilID for a Node test suite.
//
// Run: npm ci && npm test            (image ghcr.io/specianic/anvil-id:1.1.1)
//      ANVILID_IMAGE=anvilid:ci npm test
//
// The issuer (ANVILID_PUBLIC_URL) must be known before the container starts, so a random mapped
// port does not work. Pick a free host port first, then map it to the container's 8080.
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { createServer } from "node:net";
import { fileURLToPath } from "node:url";
import { GenericContainer, Wait } from "testcontainers";

const IMAGE = process.env.ANVILID_IMAGE ?? "ghcr.io/specianic/anvil-id:1.1.1";
// The shared example seed: six example clients and the test user alice@example.com.
// Files are read by the image's nonroot user, so they must be world-readable.
const SEED_DIR = fileURLToPath(new URL("../../seed", import.meta.url));

/** A free TCP port on 127.0.0.1 (listen on port 0, read it, close). */
function freePort() {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.unref();
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

let container;
let issuer;
const admin = { id: "test-admin", secret: randomBytes(32).toString("hex") };

before(async () => {
  const port = await freePort();
  issuer = `http://localhost:${port}`;
  container = await new GenericContainer(IMAGE)
    .withExposedPorts({ container: 8080, host: port })
    .withEnvironment({
      ANVILID_PUBLIC_URL: issuer,
      ANVILID_SEED: "/seed",
      ANVILID_DEV_MAILBOX: "true",
      ANVILID_ADMIN_CLIENT_ID: admin.id,
      ANVILID_ADMIN_CLIENT_SECRET: admin.secret,
      // The seed's clients take their secret from this variable; your app uses the same value.
      EXAMPLE_CLIENT_SECRET: randomBytes(32).toString("hex"),
    })
    .withCopyDirectoriesToContainer([{ source: SEED_DIR, target: "/seed" }])
    .withWaitStrategy(Wait.forHttp("/health/ready", 8080).forStatusCode(200))
    .withStartupTimeout(60_000)
    .start();
});

after(async () => {
  await container?.stop();
});

test("discovery names the pre-chosen issuer", async () => {
  const res = await fetch(`${issuer}/.well-known/openid-configuration`);
  assert.equal(res.status, 200);
  const discovery = await res.json();
  assert.equal(discovery.issuer, issuer);
  assert.equal(discovery.token_endpoint, `${issuer}/token`);
});

test("the admin client lists the seeded clients", async () => {
  const tokenRes = await fetch(`${issuer}/t/system/token`, {
    method: "POST",
    headers: {
      authorization: `Basic ${Buffer.from(`${admin.id}:${admin.secret}`).toString("base64")}`,
      "content-type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams({ grant_type: "client_credentials", scope: "admin:read" }),
  });
  assert.equal(tokenRes.status, 200);
  const { access_token: accessToken } = await tokenRes.json();

  const res = await fetch(`${issuer}/api/admin/v1/tenants/default/clients`, {
    headers: { authorization: `Bearer ${accessToken}` },
  });
  assert.equal(res.status, 200);
  const { items } = await res.json();
  const ids = items.map((c) => c.client_id);
  assert.ok(ids.includes("example-express"), `seeded clients missing: ${ids.join(", ")}`);
});

test("the dev mailbox is on", async () => {
  const res = await fetch(`${issuer}/dev/mailbox/api/messages`);
  assert.equal(res.status, 200);
});
