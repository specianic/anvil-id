# Testcontainers recipe: Node

`anvilid.test.mjs` starts AnvilID in a container for a Node test suite with
[Testcontainers for Node](https://node.testcontainers.org/) 12.2.2 (generic container, no
AnvilID-specific package). It then reads discovery, gets an admin token and lists the seeded clients.

```sh
npm ci
npm test                              # image ghcr.io/specianic/anvil-id:1.1.1
ANVILID_IMAGE=anvilid:ci npm test     # a locally built image
```

It requires Node 22.22 or later (needed by testcontainers 12) and Docker. The test runner is `node --test`,
so there are no other dependencies.

## What the test does

1. Picks a free host port `P` and sets `ANVILID_PUBLIC_URL=http://localhost:P`. A random mapped
   port does not work: the issuer has to be known before the container starts.
2. Maps `P` to the container's port 8080 (`withExposedPorts({ container: 8080, host: P })`).
3. Copies `examples/seed` to `/seed` and sets `ANVILID_SEED=/seed`. The image runs as a nonroot
   user, so the files must be world-readable (`chmod -R o+rX examples/seed` if your checkout
   uses a strict umask).
4. Generates `EXAMPLE_CLIENT_SECRET` (used by every seeded client) and an admin client secret
   (`ANVILID_ADMIN_CLIENT_ID` / `ANVILID_ADMIN_CLIENT_SECRET`) for each run.
5. Waits for `GET /health/ready` to return 200 (`Wait.forHttp("/health/ready", 8080)`).
6. Stops the container in `after`. If the process dies before that, Testcontainers' Ryuk sidecar removes it.

The `http://localhost:P` issuer counts as a development URL. That turns on the development mailbox
(`ANVILID_DEV_MAILBOX=true`, at `http://localhost:P/dev/mailbox`) and lets the example user's
plaintext password be accepted.

See [../README.md](../README.md) for the other languages.
