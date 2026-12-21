// One client: its integration values (issuer, discovery URL, client id, redirect URIs, one `.env`
// block) with copy buttons, the Quickstart for its kind of app, the edit form (one Save), secret
// rotation and, in a danger zone, deletion. The server
// marks two system-tenant clients with `managed_by`: the built-in console client cannot be deleted
// (409), so the page offers no Delete for it; the environment admin client (ANVILID_ADMIN_CLIENT_ID)
// refuses every change (409), so the page shows it read-only.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, createFileRoute, useNavigate } from "@tanstack/react-router";
import { Info, KeyRound, ShieldCheck } from "lucide-react";
import { type ReactNode, useState } from "react";
import { type ClientView, api, unwrap } from "@/api/client";
import { labelFor, useTenant, useTenantView } from "@/lib/tenant";
import {
  AUTH_METHOD_LABELS,
  CREATED_BY_HINTS,
  ClientForm,
  type ClientFormValues,
  updateBody,
  valuesFromClient,
} from "@/components/ClientForm";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { DangerZone } from "@/components/DangerZone";
import { IntegrationCard } from "@/components/IntegrationCard";
import { NextSteps } from "@/components/NextSteps";
import { PageHeader } from "@/components/PageHeader";
import { NotFound, isNotFound } from "@/components/NotFound";
import { ProblemAlert } from "@/components/ProblemAlert";
import { StatusBadge } from "@/components/StatusBadge";
import { OneTimeSecret } from "@/components/WebhookForm";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { APP_KIND_LABELS, appKind } from "@/lib/app-kind";
import { formatDateTime } from "@/lib/format";

/** Shown instead of the settings, rotation and deletion of the environment admin client. */
export const ENVIRONMENT_CLIENT_NOTICE =
  "Managed by the environment (ANVILID_ADMIN_CLIENT_ID). Change its secret there and restart; unset the variables to manage it here.";

function Meta({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="space-y-0.5">
      <dt className="text-muted-foreground text-xs">{label}</dt>
      <dd className="text-sm">{children}</dd>
    </div>
  );
}

/** Who created a client, as a phrase for the page header (the list keeps the short CREATED_BY_LABELS). */
const CREATED_BY_TEXT: Record<ClientView["registration_source"], string> = {
  static: "An administrator",
  dynamic: "The app itself (dynamic registration)",
  cimd: "Its metadata document",
};

/** The client authenticates with a client secret (one is generated and can be rotated). */
function usesSecret(client: ClientView): boolean {
  return client.auth_method === "client_secret_basic" || client.auth_method === "client_secret_post";
}

/**
 * Facts the form cannot change and that differ between apps: kind of app, authentication and
 * dates. "Created by" only for apps that registered themselves (dynamic registration, metadata
 * document): for the apps an administrator created it says the same on every page.
 */
function ClientFacts({ client }: { client: ClientView }) {
  const selfRegistered = client.registration_source !== "static";
  return (
    <dl className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5" data-testid="client-facts">
      <Meta label="Type">{APP_KIND_LABELS[appKind(client)]}</Meta>
      <Meta label="Authentication">
        <span data-testid="client-facts-auth" data-auth-method={client.auth_method}>
          {AUTH_METHOD_LABELS[client.auth_method]}
        </span>
      </Meta>
      {selfRegistered ? (
        <Meta label="Created by">
          <span title={CREATED_BY_HINTS[client.registration_source]}>{CREATED_BY_TEXT[client.registration_source]}</span>
        </Meta>
      ) : null}
      <Meta label="Created">{formatDateTime(client.created_at)}</Meta>
      <Meta label="Updated">{formatDateTime(client.updated_at)}</Meta>
    </dl>
  );
}

/** The Integration card and, for applications the admin manages, the Quickstart for its kind. */
function Integration({ client, quickstart }: { client: ClientView; quickstart: boolean }) {
  const tenant = useTenant();
  const view = useTenantView(tenant);
  if (view.isError) return <ProblemAlert error={view.error} />;
  if (!view.data) return <Skeleton className="h-24 w-full" />;
  return (
    <>
      <IntegrationCard
        issuer={view.data.issuer}
        discoveryUrl={view.data.discovery_url}
        clientId={client.client_id}
        redirectUris={client.redirect_uris}
        hasSecret={usesSecret(client)}
      />
      {quickstart ? <NextSteps kind={appKind(client)} client={client} issuer={view.data.issuer} title="Quickstart" /> : null}
    </>
  );
}

function EditClient({ client }: { client: ClientView }) {
  const tenant = useTenant();
  const queryClient = useQueryClient();
  const [status, setStatus] = useState<string | null>(null);
  const update = useMutation({
    mutationFn: async (values: ClientFormValues) =>
      unwrap(
        await api.PATCH("/api/admin/v1/tenants/{slug}/clients/{client_id}", {
          params: { path: { slug: tenant, client_id: client.client_id } },
          body: updateBody(values),
        }),
      ),
    onMutate: () => setStatus(null),
    onSuccess: async (saved) => {
      queryClient.setQueryData(["client", tenant, client.client_id], saved);
      setStatus("Application saved.");
      await queryClient.invalidateQueries({ queryKey: ["clients"] });
    },
  });
  return (
    <Card>
      <CardHeader>
        <CardTitle>
          <h2>Settings</h2>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <ClientForm
          mode="edit"
          initial={valuesFromClient(client)}
          registrationSource={client.registration_source}
          submitLabel="Save changes"
          pending={update.isPending}
          error={update.error}
          onSubmit={(values) => update.mutate(values)}
          status={status}
        />
      </CardContent>
    </Card>
  );
}

/**
 * Secret rotation. The old secret stops working at once: a grace period with two valid secrets
 * needs dual-secret support on the server, which does not exist (C-L7, deferred).
 */
function ClientSecret({ client }: { client: ClientView }) {
  const tenant = useTenant();
  const [confirm, setConfirm] = useState(false);
  // The rotated secret lives only in component state; the cached mutation result has none.
  const [secret, setSecret] = useState<string | null>(null);
  const rotate = useMutation({
    mutationFn: async () => {
      const rotated = unwrap(
        await api.POST("/api/admin/v1/tenants/{slug}/clients/{client_id}/secret", {
          params: { path: { slug: tenant, client_id: client.client_id } },
        }),
      );
      setSecret(rotated.client_secret);
      return { client_id: rotated.client_id };
    },
    onSuccess: () => setConfirm(false),
  });

  return (
    <Card>
      <CardHeader>
        <CardTitle>
          <h2>Client secret</h2>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        {secret && (
          <OneTimeSecret
            title="Copy the new client secret now. It is not shown again."
            label="Client secret"
            value={secret}
            testId="rotated-client-secret"
            onDone={() => setSecret(null)}
          />
        )}
        <p className="text-muted-foreground text-sm">
          Rotating generates a new secret. The old secret stops working immediately, so update the app right away.
        </p>
        <Button variant="outline" onClick={() => setConfirm(true)}>
          <KeyRound aria-hidden="true" />
          Rotate secret
        </Button>
      </CardContent>
      <ConfirmDialog
        open={confirm}
        title="Rotate the client secret?"
        description={
          <p>
            A new secret is generated and the old secret stops working immediately. Apps using it fail to sign in
            until they are updated with the new one.
          </p>
        }
        confirmLabel="Rotate secret"
        onConfirm={() => rotate.mutate()}
        onCancel={() => {
          rotate.reset();
          setConfirm(false);
        }}
        pending={rotate.isPending}
        error={rotate.error}
      />
    </Card>
  );
}

function DeleteClient({ client }: { client: ClientView }) {
  const tenant = useTenant();
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const remove = useMutation({
    mutationFn: async () => {
      await api.DELETE("/api/admin/v1/tenants/{slug}/clients/{client_id}", {
        params: { path: { slug: tenant, client_id: client.client_id } },
      });
    },
    onSuccess: async () => {
      queryClient.removeQueries({ queryKey: ["client", tenant, client.client_id] });
      await queryClient.invalidateQueries({ queryKey: ["clients"] });
      await navigate({ to: "/t/$tenant/clients", params: { tenant } });
    },
  });
  return (
    <DangerZone
      title="Delete this application"
      description="The application is removed and every token issued to it is revoked. Apps using it can no longer sign users in. This cannot be undone."
      confirmText={client.name}
      actionLabel="Delete application"
      onConfirm={() => remove.mutate()}
      pending={remove.isPending}
      error={remove.error}
    />
  );
}

function ClientPage() {
  const tenant = useTenant();
  const { clientId } = Route.useParams();
  const query = useQuery({
    queryKey: ["client", tenant, clientId],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/clients/{client_id}", {
          params: { path: { slug: tenant, client_id: clientId } },
          signal,
        }),
      ),
  });
  const client = query.data;
  // The server sets managed_by (system tenant only); the console does not guess from the id.
  const builtIn = client?.managed_by === "built_in";
  const environment = client?.managed_by === "environment";
  const hasSecret = client ? usesSecret(client) : false;

  if (isNotFound(query.error)) {
    return <NotFound kind="application" tenant={tenant} list={{ label: labelFor("/t/$tenant/clients", tenant), to: "/t/$tenant/clients" }} />;
  }
  return (
    <section className="space-y-4">
      <PageHeader
        title={client?.name ?? "Application"}
        tenant={tenant}
        crumbs={[
          { label: "Applications", to: "/t/$tenant/clients", params: { tenant } },
          { label: client?.name ?? "Application" },
        ]}
        actions={
          <Button asChild variant="outline" size="sm">
            <Link to="/t/$tenant/branding/$clientId" params={{ tenant, clientId }} data-testid="client-branding-link">
              Branding
            </Link>
          </Button>
        }
      />
      {builtIn || environment ? (
        <div className="flex flex-wrap gap-2">
          {builtIn ? (
            <span data-testid="built-in-client">
              <StatusBadge tone="info">
                <ShieldCheck aria-hidden="true" />
                Built-in application
              </StatusBadge>
            </span>
          ) : null}
          {environment ? (
            <span data-testid="environment-client">
              <StatusBadge tone="info">
                <ShieldCheck aria-hidden="true" />
                Managed by the environment
              </StatusBadge>
            </span>
          ) : null}
        </div>
      ) : null}
      {query.isPending ? (
        <div role="status" aria-label="Loading application" className="space-y-2">
          <Skeleton className="h-6 w-1/2" />
          <Skeleton className="h-6 w-2/3" />
          <Skeleton className="h-6 w-1/3" />
        </div>
      ) : query.isError ? (
        <ProblemAlert error={query.error} />
      ) : (
        <>
          <ClientFacts client={query.data} />
          {builtIn ? (
            <p className="text-muted-foreground text-sm" data-testid="built-in-client-note">
              The console signs in with this application. It is part of AnvilID and cannot be deleted.
            </p>
          ) : null}
          {environment ? (
            <p
              role="note"
              className="flex items-start gap-2 rounded-md border p-3 text-sm"
              data-testid="environment-client-note"
            >
              <Info aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
              {ENVIRONMENT_CLIENT_NOTICE}
            </p>
          ) : null}
          <Integration client={query.data} quickstart={!builtIn && !environment} />
          {environment ? null : (
            <>
              <EditClient client={query.data} />
              {hasSecret ? <ClientSecret client={query.data} /> : null}
              {builtIn ? null : <DeleteClient client={query.data} />}
            </>
          )}
        </>
      )}
    </section>
  );
}

export const Route = createFileRoute("/t/$tenant/clients/$clientId")({ component: ClientPage });
