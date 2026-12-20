// Shared pieces of the "Admin API access" pages (routes/t/$tenant/api-clients/): which system
// clients count as admin API clients, the admin:write gate and the ready token request shown next to
// a one-time secret. Admin API clients are ordinary system-tenant clients created through the
// generic clients API; there is no separate client type.
import type { ClientView } from "@/api/client";
import { useTenantView, SYSTEM_TENANT } from "@/lib/tenant";
import { useGrantedScopes } from "@/lib/export";
import { CodeBlock } from "@/components/CodeBlock";
import type { Crumb } from "@/components/PageHeader";
import { ProblemAlert } from "@/components/ProblemAlert";
import { Skeleton } from "@/components/ui/skeleton";

/** Where the environment client (unattended CI) is documented. */
export const ENVIRONMENT_CLIENT_DOCS_URL = "https://specianic.github.io/anvil-id/OPERATIONS.html#automation-admin-client";

/** The breadcrumb of the Admin API access pages ("Security" has no page of its own). */
export function apiClientsCrumbs(current?: string): Crumb[] {
  const list: Crumb = { label: "Admin API access", to: "/t/$tenant/api-clients", params: { tenant: SYSTEM_TENANT } };
  return current ? [{ label: "Security" }, list, { label: current }] : [{ label: "Security" }, { label: list.label }];
}

/** Shown next to disabled create, rotate and delete controls. */
export const ADMIN_WRITE_HINT = "Needs the admin:write scope";

/** Whether the console's token may create, rotate and delete admin API clients (the server decides). */
export function useCanWriteAdminClients(): boolean {
  return useGrantedScopes().includes("admin:write");
}

/**
 * Admin-API-shaped system clients: confidential, client_credentials only, no redirect URIs,
 * registered by an administrator, an application (not an agent) and holding an admin scope. The
 * console client (public, authorization code) never matches.
 */
export function isAdminApiClient(client: ClientView): boolean {
  return (
    client.client_type === "confidential" &&
    client.grant_types.length === 1 &&
    client.grant_types[0] === "client_credentials" &&
    client.redirect_uris.length === 0 &&
    client.registration_source === "static" &&
    client.client_kind === "application" &&
    client.scopes.some((s) => s === "admin" || s.startsWith("admin:"))
  );
}

/**
 * The curl token request (client credentials) for a client; the secret is always the
 * `$CLIENT_SECRET` placeholder. Also the machine-to-machine next step of an application
 * (components/NextSteps.tsx), against that tenant's token endpoint.
 */
export function tokenRequest(tokenUrl: string, clientId: string, scopes: readonly string[]): string {
  // A client without scopes sends no scope parameter.
  const scope = scopes.length > 0 ? ` -d "scope=${scopes.join(" ")}"` : "";
  return [`curl -u "${clientId}:$CLIENT_SECRET" \\`, `  -d grant_type=client_credentials${scope} \\`, `  ${tokenUrl}`].join(
    "\n",
  );
}

/** The ready token request against the system tenant's token endpoint. */
export function TokenRequest({ clientId, scopes }: { clientId: string; scopes: readonly string[] }) {
  const system = useTenantView(SYSTEM_TENANT);
  if (system.isError) return <ProblemAlert error={system.error} />;
  if (!system.data) return <Skeleton className="h-16 w-full" />;
  const value = tokenRequest(`${system.data.issuer}/token`, clientId, scopes);
  return (
    <div className="space-y-1.5" data-testid="token-request">
      <p className="text-sm">
        Get an access token with the secret in <code>$CLIENT_SECRET</code>:
      </p>
      <CodeBlock label="Token request" code={value} testId="token-request-text" />
    </div>
  );
}
