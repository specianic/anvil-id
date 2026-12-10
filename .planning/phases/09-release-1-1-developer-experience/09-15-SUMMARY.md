---
phase: 09-release-1-1-developer-experience
plan: 15
subsystem: examples (Spring Boot quickstart)
tags: [dx, examples, spring-boot, java, maven, oidc, pkce]
requires:
  - "09-08 (examples/seed: example-spring client, alice@example.com)"
  - "09-12 (example contract, scripts/example-signin.sh, examples.yml matrix)"
provides:
  - "examples/spring-boot: Spring Boot 4.2.0 oauth2Login app that CI signs into (DX-06, Spring Boot)"
affects: [09-19, 09-20]
tech-stack:
  added:
    - "spring-boot-starter-parent 4.2.0 (spring-boot-starter-security-oauth2-client, spring-boot-starter-web)"
    - "Maven Wrapper 3.3.4 only-script, Maven 3.9.16 (distributionSha256Sum pinned)"
  patterns:
    - "Zero security config class: Boot's default oauth2Login + one registration in application.properties"
key-files:
  created:
    - examples/spring-boot/pom.xml
    - examples/spring-boot/mvnw
    - examples/spring-boot/mvnw.cmd
    - examples/spring-boot/.mvn/wrapper/maven-wrapper.properties
    - examples/spring-boot/src/main/java/dev/anvilid/example/ExampleApplication.java
    - examples/spring-boot/src/main/java/dev/anvilid/example/HomeController.java
    - examples/spring-boot/src/main/resources/application.properties
    - examples/spring-boot/run.sh
    - examples/spring-boot/example.env
    - examples/spring-boot/.gitignore
    - examples/spring-boot/README.md
  modified: []
key-decisions:
  - "No PKCE customizer: Spring Security 7's requireProofKey default sends S256 for the confidential client; AnvilID requires PKCE (S256 only), so the passing harness run proves it"
  - "Maven distribution pinned with distributionSha256Sum (5af3b743…89ce), computed from Central and cross-checked against Central's .sha512"
  - "finalName=app so run.sh execs a fixed target/app.jar (no glob)"
  - "APP_READY_PATH left at default /: curl -f treats the 302 to AnvilID as ready"
metrics:
  duration: 15min
  completed: 2026-12-10
---

# Phase 9 Plan 15: Spring Boot example Summary

examples/spring-boot is a Spring Boot 4.2.0 app with Spring Security's default `oauth2Login` and
a single `anvilid` registration. It needs no security config class and no PKCE code. Its one page
shows "Signed in as <email>" from the `OidcUser`. `scripts/example-signin.sh spring-boot` passes
in both modes: through the login page and through the headless helper.

## Tasks

| Task | Name | Commit |
|------|------|--------|
| 1 | Spring Boot app, pinned dependencies, wrapper, run.sh, example.env, .gitignore | 34ab195 |
| 2 | Quickstart README | 0944469 |

## Exact pins

- `org.springframework.boot:spring-boot-starter-parent:4.2.0`. Starters: `spring-boot-starter-security-oauth2-client`
  and `spring-boot-starter-web`, with versions managed by the parent. `java.version` is 17.
- Maven Wrapper 3.3.4 `only-script`. The scripts come from `maven-wrapper-distribution-3.3.4-only-script.zip`,
  whose SHA-1 matches Central's. They download Maven 3.9.16 `apache-maven-3.9.16-bin.zip` and check it
  against `distributionSha256Sum=5af3b743dd8b876b5c45da33b676251e5f1687712644abb4ee519ca56e1d89ce`.

## Verification

- `ANVILID_CI_PORT=18082 scripts/example-signin.sh spring-boot`: 2 passed (login page 368 ms,
  headless 178 ms), on the first run, with local Java 22.
- The plan's Task 2 grep and no-secrets check: OK.
- Afterwards, no container on 18082 and no `target/app.jar` process was left. `target/` was deleted.
  `~/.m2` is 197 MB and was kept, because other Java work may share it.

## Framework caveats found

- PKCE works out of the box on Spring Security 7 (research had rated this MEDIUM). This run
  confirms it, because AnvilID rejects authorization requests without an S256 challenge for this client.
- Spring's `/logout` link opens a confirmation page and ends only the local session. The README
  says so. RP-initiated logout is not part of the example.
- `issuer-uri` discovery runs at startup, so AnvilID must be up before the app starts. The
  harness already guarantees this order.

## Deviations from Plan

None. The plan was executed as written. The harness needed no changes.

## Self-Check: PASSED
