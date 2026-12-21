// What to do after creating an application, per kind of app (lib/app-kind.ts): for a web app the
// start command of the matching quickstart (examples/ in the repository, each with its docs page),
// for single-page, native and agent apps the settings an OpenID Connect library needs and the guide,
// for machine-to-machine the client credentials token request. Shown on the "Application created"
// page and as the "Quickstart" section of the application page. Usage:
//
//   <NextSteps kind={appKind(client)} client={client} issuer={tenantView.issuer} />
//
// Every snippet is built from the client's own values and commands that exist in the repository
// (examples/*/run.sh, the quickstart pages); nothing here talks to the app.
import { ExternalLink } from "lucide-react";
import { type ReactNode, useState } from "react";
import type { components } from "@/api/schema";
import { tokenRequest } from "@/components/AdminApiClient";
import { CodeBlock } from "@/components/CodeBlock";
import { SelectField } from "@/components/form";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import type { AppKind } from "@/lib/app-kind";

type ClientView = components["schemas"]["ClientView"];

/** The published documentation site. */
export const DOCS_BASE_URL = "https://specianic.github.io/anvil-id/";

interface Quickstart {
  id: string;
  title: string;
  /** Docs page, relative to DOCS_BASE_URL. */
  page: string;
  /** The example's start script, relative to the repository root. */
  script: string;
  /** The redirect URI the example signs in at (docs/quickstarts/<page>.md, step 1). */
  redirectUri: string;
}

const NEXTJS: Quickstart = {
  id: "nextjs-authjs",
  title: "Next.js with Auth.js",
  page: "quickstarts/nextjs-authjs.html",
  script: "examples/nextjs-authjs/run.sh",
  redirectUri: "http://localhost:3000/api/auth/callback/anvilid",
};

/** The quickstarts of docs/quickstarts/README.md, in its order. */
const QUICKSTARTS: readonly Quickstart[] = [
  NEXTJS,
  {
    id: "express",
    title: "Express (openid-client)",
    page: "quickstarts/express.html",
    script: "examples/node-rp/run.sh",
    redirectUri: "http://localhost:3000/callback",
  },
  {
    id: "spring-boot",
    title: "Spring Boot",
    page: "quickstarts/spring-boot.html",
    script: "examples/spring-boot/run.sh",
    redirectUri: "http://localhost:8081/login/oauth2/code/anvilid",
  },
  {
    id: "fastapi",
    title: "FastAPI (Authlib)",
    page: "quickstarts/fastapi.html",
    script: "examples/fastapi/run.sh",
    redirectUri: "http://localhost:8000/callback",
  },
  {
    id: "go",
    title: "Go (go-oidc)",
    page: "quickstarts/go.html",
    script: "examples/go/run.sh",
    redirectUri: "http://localhost:8082/callback",
  },
  {
    id: "rust",
    title: "Rust (openidconnect)",
    page: "quickstarts/rust.html",
    script: "examples/rust/run.sh",
    redirectUri: "http://localhost:8083/callback",
  },
];

/** The start command of a quickstart with this client's values; the secret stays in the shell. */
export function quickstartCommand(q: Quickstart, issuer: string, clientId: string): string {
  return [
    `ANVILID_ISSUER=${issuer} \\`,
    `ANVILID_CLIENT_ID=${clientId} \\`,
    `ANVILID_CLIENT_SECRET="$ANVILID_CLIENT_SECRET" \\`,
    q.script,
  ].join("\n");
}

/** The values an OpenID Connect library asks for (authorization code flow with PKCE). */
export function librarySettings(issuer: string, client: ClientView): string {
  return [
    `issuer: ${issuer}`,
    `client_id: ${client.client_id}`,
    `redirect_uri: ${client.redirect_uris[0] ?? "<one of the redirect URIs>"}`,
    `scope: ${client.scopes.join(" ") || "openid"}`,
    "response_type: code",
    "code_challenge_method: S256",
  ].join("\n");
}

function DocsLink({ page, children }: { page: string; children: ReactNode }) {
  return (
    <a
      href={`${DOCS_BASE_URL}${page}`}
      target="_blank"
      rel="noreferrer"
      className="text-link inline-flex items-center gap-1 text-sm underline-offset-4 hover:underline focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none"
    >
      {children}
      <ExternalLink aria-hidden="true" className="size-3.5" />
      <span className="sr-only">(opens in a new tab)</span>
    </a>
  );
}

function WebSteps({ client, issuer }: { client: ClientView; issuer: string }) {
  const [id, setId] = useState(NEXTJS.id);
  const q = QUICKSTARTS.find((x) => x.id === id) ?? NEXTJS;
  const registered = client.redirect_uris.includes(q.redirectUri);
  return (
    <div className="space-y-3">
      <p className="text-sm">
        Start from a working example: each quickstart is a small app in the repository that signs a user in with this
        application.
      </p>
      <div className="max-w-sm">
        <SelectField
          label="Framework"
          name="quickstart"
          value={id}
          onChange={(e) => setId(e.target.value)}
          options={QUICKSTARTS.map((x) => ({ value: x.id, label: x.title }))}
          data-testid="next-steps-framework"
        />
      </div>
      <ol className="list-decimal space-y-2 pl-5 text-sm">
        <li data-testid="next-steps-redirect">
          {registered ? (
            <>
              The example signs in at <code className="font-mono wrap-anywhere">{q.redirectUri}</code>, which is one of
              this application&apos;s redirect URIs.
            </>
          ) : (
            <>
              The example signs in at <code className="font-mono wrap-anywhere">{q.redirectUri}</code>: add it to the
              redirect URIs in the application&apos;s settings.
            </>
          )}
        </li>
        <li>
          Put the client secret in <code>$ANVILID_CLIENT_SECRET</code> and start the example from a checkout of the
          repository:
        </li>
      </ol>
      <CodeBlock label={`Start the ${q.title} example`} code={quickstartCommand(q, issuer, client.client_id)} testId="next-steps-command" />
      <p className="flex flex-wrap gap-x-4 gap-y-1">
        <DocsLink page={q.page}>{q.title} quickstart</DocsLink>
        <DocsLink page="guides/oidc-app.html">Web application guide</DocsLink>
      </p>
    </div>
  );
}

function LibrarySteps({ client, issuer, intro, links }: { client: ClientView; issuer: string; intro: ReactNode; links: ReactNode }) {
  return (
    <div className="space-y-3">
      <p className="text-sm">{intro}</p>
      <CodeBlock label="Library settings" code={librarySettings(issuer, client)} testId="next-steps-settings" />
      <p className="flex flex-wrap gap-x-4 gap-y-1">{links}</p>
    </div>
  );
}

function MachineSteps({ client, issuer }: { client: ClientView; issuer: string }) {
  return (
    <div className="space-y-3">
      <p className="text-sm">
        The service gets an access token with its own credentials (client credentials grant). With the secret in{" "}
        <code>$CLIENT_SECRET</code>:
      </p>
      <CodeBlock
        label="Token request"
        code={tokenRequest(`${issuer}/token`, client.client_id, client.scopes)}
        testId="next-steps-token-request"
      />
      <p className="text-muted-foreground text-sm">
        Send the access token to your API as <code>Authorization: Bearer …</code>.
      </p>
    </div>
  );
}

interface NextStepsProps {
  kind: AppKind;
  client: ClientView;
  issuer: string;
  /** Section heading: "Next steps" after creating, "Quickstart" on the application page. */
  title?: string;
}

export function NextSteps({ kind, client, issuer, title = "Next steps" }: NextStepsProps) {
  return (
    <Card data-testid="next-steps" data-kind={kind}>
      <CardHeader>
        <CardTitle>
          <h2>{title}</h2>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        {kind === "web" ? (
          <WebSteps client={client} issuer={issuer} />
        ) : kind === "spa" ? (
          <LibrarySteps
            client={client}
            issuer={issuer}
            intro="Use an OpenID Connect library for the browser: authorization code flow with PKCE and no secret. Let it read the endpoints from the issuer's discovery document."
            links={
              <>
                <DocsLink page="guides/oidc-app.html">Web application guide</DocsLink>
                <DocsLink page="guides/spa.html">Single-page app with your own login screen</DocsLink>
              </>
            }
          />
        ) : kind === "native" ? (
          <LibrarySteps
            client={client}
            issuer={issuer}
            intro="Sign in through the system browser (never an embedded web view) with an OpenID Connect library for your platform: authorization code flow with PKCE and no secret."
            links={
              <>
                <DocsLink page="guides/native-app.html">Native app guide</DocsLink>
                <DocsLink page="guides/oidc-app.html">Web application guide</DocsLink>
              </>
            }
          />
        ) : kind === "m2m" ? (
          <MachineSteps client={client} issuer={issuer} />
        ) : (
          <LibrarySteps
            client={client}
            issuer={issuer}
            intro="The agent signs users in with the authorization code flow and PKCE; users always see the consent screen. Keep the secret on the agent's server."
            links={
              <>
                <DocsLink page="MCP.html">MCP servers and AI agents</DocsLink>
                <DocsLink page="guides/oidc-app.html">Web application guide</DocsLink>
              </>
            }
          />
        )}
        {client.initiate_login_uri ? (
          <p>
            <a
              href={client.initiate_login_uri}
              target="_blank"
              rel="noreferrer"
              className="text-link inline-flex items-center gap-1 text-sm underline-offset-4 hover:underline focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none"
              data-testid="next-steps-open-sign-in"
            >
              Open the app&apos;s sign-in
              <ExternalLink aria-hidden="true" className="size-3.5" />
              <span className="sr-only">(opens in a new tab)</span>
            </a>
          </p>
        ) : null}
      </CardContent>
    </Card>
  );
}
