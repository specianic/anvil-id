# Testcontainers recipes

How to start AnvilID from your test suite with [Testcontainers](https://testcontainers.com/), using
a plain generic container. AnvilID does not publish Testcontainers modules as packages (npm, Maven,
PyPI, crates.io, Go) yet. Each recipe is a few lines you copy.

| Language | Library and version | Status |
| -------- | ------------------- | ------ |
| Node | `testcontainers` 12.2.2 (npm, Node 22.22 or later) | Tested in CI: [node/](node/) |
| Rust | `testcontainers` 0.27.3 | Tested in CI: `testcontainers_rust_recipe` in `crates/anvilid/tests/dx.rs` |
| Java | `org.testcontainers:testcontainers` 2.0.5 | Documented, not tested in CI |
| Go | `github.com/testcontainers/testcontainers-go` v0.45.0 (Go 1.26) | Documented, not tested in CI |
| Python | `testcontainers` 4.15.0 (PyPI, Python 3.10 or later) | Documented, not tested in CI |

## The rules every recipe follows

1. **Fixed host port, chosen before start.** AnvilID needs its issuer (`ANVILID_PUBLIC_URL`)
   before it starts, and tokens, discovery and redirects all use that exact string. Testcontainers'
   usual random mapped port is only known after start, so it cannot work. Instead:
   - Ask the OS for a free port `P` (bind port 0, read the port, close it).
   - Set `ANVILID_PUBLIC_URL=http://localhost:P`.
   - Map host port `P` to the container's port `8080`.

   There is a small race if something else takes `P` in between. Retry on a port conflict if your
   suite runs many containers in parallel.
2. **Use `localhost`.** `http://localhost:P` (also `127.0.0.1` or `[::1]`) is a development URL:
   - The development mailbox can be turned on (`ANVILID_DEV_MAILBOX=true`, at
     `http://localhost:P/dev/mailbox`).
   - Plaintext passwords in seed user files are accepted.
   - `http://localhost` redirect URIs are allowed.

   Your tests and your app must reach AnvilID at that same URL. If you can, publish the port on
   `127.0.0.1` only.
3. **Seed with files.** Copy a seed directory (for example the repository's
   [examples/seed](../seed/)) to `/seed` and set `ANVILID_SEED=/seed`. The image runs as a nonroot
   user, so copied files must be world-readable (mode `0644`). The example seed's clients read
   their secret from `EXAMPLE_CLIENT_SECRET`. Generate a value per run and give the same value to
   your app.
4. **Admin access.** Set `ANVILID_ADMIN_CLIENT_ID` and `ANVILID_ADMIN_CLIENT_SECRET` (at least 32
   characters, random per run). Then get a token with `client_credentials` at
   `http://localhost:P/t/system/token` (scope `admin:read admin:write`) and call
   `/api/admin/v1/...`.
5. **Wait for readiness.** Wait until `GET /health/ready` returns 200.

The examples below use `ghcr.io/specianic/anvil-id:1.1.1`. Pin the version you test against.

## Node (tested)

See [node/anvilid.test.mjs](node/anvilid.test.mjs) for the full test. The core is:

```js
import { GenericContainer, Wait } from "testcontainers";

const port = await freePort(); // node:net listen(0) on 127.0.0.1, read the port, close
const issuer = `http://localhost:${port}`;
const container = await new GenericContainer("ghcr.io/specianic/anvil-id:1.1.1")
  .withExposedPorts({ container: 8080, host: port })
  .withEnvironment({
    ANVILID_PUBLIC_URL: issuer,
    ANVILID_SEED: "/seed",
    ANVILID_DEV_MAILBOX: "true",
    ANVILID_ADMIN_CLIENT_ID: "test-admin",
    ANVILID_ADMIN_CLIENT_SECRET: adminSecret,
    EXAMPLE_CLIENT_SECRET: clientSecret,
  })
  .withCopyDirectoriesToContainer([{ source: "examples/seed", target: "/seed" }])
  .withWaitStrategy(Wait.forHttp("/health/ready", 8080).forStatusCode(200))
  .start();
// ... tests against `issuer` ...
await container.stop();
```

## Rust (tested)

Add `testcontainers = "0.27.3"` (default features are enough) and `reqwest` as dev-dependencies.
The `http_wait` feature is not needed: the test polls readiness itself. This is the
`testcontainers_rust_recipe` test from `crates/anvilid/tests/dx.rs`:

```rust
use testcontainers::core::IntoContainerPort;
use testcontainers::runners::AsyncRunner;
use testcontainers::{GenericImage, ImageExt};

// The issuer must be known before start, so pick a free host port and map it to 8080.
let port = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
let issuer = format!("http://localhost:{port}");
let _container = GenericImage::new("ghcr.io/specianic/anvil-id", "1.1.1")
    .with_exposed_port(8080.tcp())
    .with_mapped_port(port, 8080.tcp())
    .with_env_var("ANVILID_PUBLIC_URL", issuer.as_str())
    .with_env_var("ANVILID_SEED", "/seed")
    .with_env_var("ANVILID_DEV_MAILBOX", "true")
    .with_env_var("EXAMPLE_CLIENT_SECRET", client_secret)
    .with_copy_to("/seed/default.yaml", std::fs::read("examples/seed/default.yaml")?)
    .with_copy_to("/seed/default.ndjson", std::fs::read("examples/seed/default.ndjson")?)
    .start()
    .await?;

// Readiness: poll /health/ready.
let http = reqwest::Client::new();
loop {
    let ready = http.get(format!("{issuer}/health/ready")).send().await;
    if ready.is_ok_and(|r| r.status().is_success()) {
        break;
    }
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
}
// The container is removed when `_container` is dropped.
```

Add a deadline to the loop, as the test in `dx.rs` does.

## Java (documented)

`org.testcontainers:testcontainers:2.0.5`. `FixedHostPortGenericContainer` is deprecated, so set
the port binding with a create-command modifier:

```java
import com.github.dockerjava.api.model.ExposedPort;
import com.github.dockerjava.api.model.PortBinding;
import com.github.dockerjava.api.model.Ports;
import java.net.ServerSocket;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.utility.DockerImageName;
import org.testcontainers.utility.MountableFile;

int port;
try (ServerSocket socket = new ServerSocket(0)) {
    port = socket.getLocalPort();
}
String issuer = "http://localhost:" + port;
GenericContainer<?> anvilid = new GenericContainer<>(DockerImageName.parse("ghcr.io/specianic/anvil-id:1.1.1"))
    .withExposedPorts(8080)
    .withCreateContainerCmdModifier(cmd -> cmd.getHostConfig().withPortBindings(
        new PortBinding(Ports.Binding.bindIpAndPort("127.0.0.1", port), ExposedPort.tcp(8080))))
    .withEnv("ANVILID_PUBLIC_URL", issuer)
    .withEnv("ANVILID_SEED", "/seed")
    .withEnv("ANVILID_DEV_MAILBOX", "true")
    .withEnv("EXAMPLE_CLIENT_SECRET", clientSecret)
    .withCopyFileToContainer(MountableFile.forHostPath("examples/seed/default.yaml", 0644), "/seed/default.yaml")
    .withCopyFileToContainer(MountableFile.forHostPath("examples/seed/default.ndjson", 0644), "/seed/default.ndjson")
    .waitingFor(Wait.forHttp("/health/ready").forPort(8080).forStatusCode(200));
anvilid.start();
// ... tests against `issuer` ...
anvilid.stop();
```

## Go (documented)

`github.com/testcontainers/testcontainers-go v0.45.0` (needs Go 1.26). In this version,
`WithExposedPorts` does not accept a `host:container` mapping, so set the binding with a host
config modifier:

```go
import (
	"net"
	"net/netip"
	"strconv"
	"testing"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

func startAnvilID(t *testing.T, clientSecret string) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	issuer := "http://localhost:" + strconv.Itoa(port)

	ctr, err := testcontainers.Run(t.Context(), "ghcr.io/specianic/anvil-id:1.1.1",
		testcontainers.WithExposedPorts("8080/tcp"),
		testcontainers.WithHostConfigModifier(func(hc *container.HostConfig) {
			hc.PortBindings = network.PortMap{
				network.MustParsePort("8080/tcp"): {{HostIP: netip.MustParseAddr("127.0.0.1"), HostPort: strconv.Itoa(port)}},
			}
		}),
		testcontainers.WithEnv(map[string]string{
			"ANVILID_PUBLIC_URL":    issuer,
			"ANVILID_SEED":          "/seed",
			"ANVILID_DEV_MAILBOX":   "true",
			"EXAMPLE_CLIENT_SECRET": clientSecret,
		}),
		testcontainers.WithFiles(
			testcontainers.ContainerFile{HostFilePath: "examples/seed/default.yaml", ContainerFilePath: "/seed/default.yaml", FileMode: 0o644},
			testcontainers.ContainerFile{HostFilePath: "examples/seed/default.ndjson", ContainerFilePath: "/seed/default.ndjson", FileMode: 0o644},
		),
		testcontainers.WithWaitStrategy(wait.ForHTTP("/health/ready").WithPort("8080/tcp")),
	)
	testcontainers.CleanupContainer(t, ctr)
	if err != nil {
		t.Fatal(err)
	}
	return issuer
}
```

## Python (documented)

`testcontainers==4.15.0` (Python 3.10 or later):

```python
import socket
from pathlib import Path

from testcontainers.core.container import DockerContainer
from testcontainers.core.wait_strategies import HttpWaitStrategy

with socket.socket() as s:
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
issuer = f"http://localhost:{port}"
seed = Path("examples/seed")

anvilid = (
    DockerContainer("ghcr.io/specianic/anvil-id:1.1.1")
    .with_bind_ports(8080, port)
    .with_env("ANVILID_PUBLIC_URL", issuer)
    .with_env("ANVILID_SEED", "/seed")
    .with_env("ANVILID_DEV_MAILBOX", "true")
    .with_env("EXAMPLE_CLIENT_SECRET", client_secret)
    .with_copy_into_container(seed / "default.yaml", "/seed/default.yaml", 0o644)
    .with_copy_into_container(seed / "default.ndjson", "/seed/default.ndjson", 0o644)
    .waiting_for(HttpWaitStrategy(8080, "/health/ready").for_status_code(200))
)
with anvilid:
    ...  # tests against `issuer`
```

`with_bind_ports` publishes the port on all host interfaces. That is fine on a CI runner. On a
shared machine, use a firewall or the Docker CLI instead.

## Not offered yet

- Published Testcontainers modules (an `AnvilIdContainer` class per language). The recipes
  above are the supported way for now.
- Simulated social providers in development mode.
