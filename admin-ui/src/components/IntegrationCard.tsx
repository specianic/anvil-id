// Everything an app needs to sign users in (C-H7): issuer, discovery URL, client id, the secret
// (only right after creation or rotation, from the page's component state) and the redirect URIs,
// each with a Copy button, plus ONE `.env` block with one Copy button. Usage:
//
//   const view = useTenantView(tenant);
//   <IntegrationCard issuer={view.data.issuer} discoveryUrl={view.data.discovery_url}
//     clientId={client.client_id} redirectUris={client.redirect_uris} hasSecret secret={secret} />
//
// The issuer and discovery URL come from the tenant view (the server's own values, the ones in the
// tenant's discovery document), never from string building in the console.
import { CodeBlock } from "@/components/CodeBlock";
import { CopyField } from "@/components/CopyField";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

interface IntegrationCardProps {
  issuer: string;
  discoveryUrl: string;
  clientId: string;
  redirectUris: readonly string[];
  /** Whether the client authenticates with a client secret (the `.env` block then has a secret line). */
  hasSecret: boolean;
  /** The client secret, only while it is shown once; never stored in a query cache. */
  secret?: string | null;
}

/** The `.env` secret value when the secret is no longer on screen. */
export const SECRET_PLACEHOLDER = "<paste the secret shown when the application was created>";

/**
 * The `.env` lines for the app: issuer, client id, the first redirect URI and, for a client with a
 * secret, the secret while it is shown or else a placeholder line to fill in.
 */
export function envSnippet(
  issuer: string,
  clientId: string,
  redirectUris: readonly string[],
  hasSecret: boolean,
  secret?: string | null,
): string {
  const out = [`ANVILID_ISSUER=${issuer}`, `ANVILID_CLIENT_ID=${clientId}`];
  if (redirectUris.length > 0) out.push(`ANVILID_REDIRECT_URI=${redirectUris[0]}`);
  if (hasSecret) out.push(`ANVILID_CLIENT_SECRET=${secret || SECRET_PLACEHOLDER}`);
  return out.join("\n");
}

export function IntegrationCard({ issuer, discoveryUrl, clientId, redirectUris, hasSecret, secret }: IntegrationCardProps) {
  return (
    <Card data-testid="integration-card">
      <CardHeader>
        <CardTitle>
          <h2>Integration</h2>
        </CardTitle>
        <p className="text-muted-foreground text-sm">
          Configure your app with these values. Most OpenID Connect libraries need only the issuer (or the discovery
          URL), the client ID and, for an app with a secret, the secret.
        </p>
      </CardHeader>
      <CardContent className="space-y-3">
        <CodeBlock
          label=".env"
          code={envSnippet(issuer, clientId, redirectUris, hasSecret, secret)}
          testId="integration-env"
        />
        <div data-testid="integration-issuer">
          <CopyField label="Issuer" value={issuer} mono />
        </div>
        <div data-testid="integration-discovery-url">
          <CopyField label="Discovery URL" value={discoveryUrl} mono />
        </div>
        <div data-testid="integration-client-id">
          <CopyField label="Client ID" value={clientId} mono />
        </div>
        {secret ? (
          <div data-testid="integration-client-secret">
            <CopyField label="Client secret" value={secret} mono />
          </div>
        ) : null}
        {redirectUris.map((uri, i) => (
          <CopyField
            key={uri}
            label={redirectUris.length === 1 ? "Redirect URI" : `Redirect URI ${i + 1}`}
            value={uri}
            mono
          />
        ))}
      </CardContent>
    </Card>
  );
}
