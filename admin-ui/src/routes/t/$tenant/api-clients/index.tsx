// "Admin API access" (system tenant only): the admin API clients of the system tenant, i.e.
// confidential client_credentials clients with admin scopes, created, rotated and deleted through
// the generic clients API. The environment admin client (managed_by "environment") is listed
// read-only; the console's own client never matches the filter. A rotated secret lives only in this
// page's state and is gone once the admin leaves the page.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, createFileRoute } from "@tanstack/react-router";
import { createColumnHelper } from "@tanstack/react-table";
import { KeyRound, Plus, Trash2 } from "lucide-react";
import { useId, useMemo, useState } from "react";
import { type ClientView, api, unwrap } from "@/api/client";
import {
  ADMIN_WRITE_HINT,
  ENVIRONMENT_CLIENT_DOCS_URL,
  TokenRequest,
  apiClientsCrumbs,
  isAdminApiClient,
  useCanWriteAdminClients,
} from "@/components/AdminApiClient";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { DataTable, type DataTableFeatures, useCursorPager } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { PageHeader } from "@/components/PageHeader";
import { StatusBadge } from "@/components/StatusBadge";
import { ProblemAlert } from "@/components/ProblemAlert";
import { StatusMessage } from "@/components/form";
import { OneTimeSecret } from "@/components/WebhookForm";
import { Button } from "@/components/ui/button";
import { formatDateTime } from "@/lib/format";
import { SYSTEM_TENANT, useTenant } from "@/lib/tenant";

/** Largest page the clients API serves. */
const PAGE_LIMIT = 200;

/** Every client of the system tenant (the API pages at most 200 per request). */
async function allSystemClients(signal: AbortSignal): Promise<ClientView[]> {
  const out: ClientView[] = [];
  let after: string | undefined;
  do {
    const page = unwrap(
      await api.GET("/api/admin/v1/tenants/{slug}/clients", {
        params: { path: { slug: SYSTEM_TENANT }, query: { limit: PAGE_LIMIT, after } },
        signal,
      }),
    );
    out.push(...page.items);
    after = page.next_cursor ?? undefined;
  } while (after);
  return out;
}

const ADMIN_API_CLIENTS_KEY = ["clients", SYSTEM_TENANT, "admin-api"] as const;

type Action = { kind: "rotate" | "delete"; client: ClientView } | null;

const col = createColumnHelper<DataTableFeatures, ClientView>();

function columnsFor(canWrite: boolean, hintId: string, onAction: (a: Action) => void) {
  return col.columns([
    col.accessor("name", {
      header: "Name",
      meta: { mobile: "title" },
      cell: (info) => (
        <div className="space-y-1">
          <Link
            to="/t/$tenant/clients/$clientId"
            params={{ tenant: SYSTEM_TENANT, clientId: info.row.original.client_id }}
            className="font-medium underline-offset-4 hover:underline focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none"
          >
            {info.getValue()}
          </Link>
          {info.row.original.managed_by === "environment" ? (
            <div>
              <span data-testid={`api-client-environment-${info.row.original.client_id}`}>
                <StatusBadge tone="info" title="ANVILID_ADMIN_CLIENT_ID">
                  Managed by the environment
                </StatusBadge>
              </span>
            </div>
          ) : null}
        </div>
      ),
    }),
    // The id once per row, under its column header (no per-cell label); the client's page has the
    // copy field.
    col.accessor("client_id", {
      header: "Client ID",
      meta: { truncate: true },
      cell: (info) => (
        <code className="text-xs max-md:break-all" data-testid="api-client-id">
          {info.getValue()}
        </code>
      ),
    }),
    col.accessor("scopes", {
      header: "Scopes",
      cell: (info) => (
        <span className="flex flex-wrap gap-1">
          {info.getValue().map((s) => (
            <code key={s} className="bg-muted rounded px-1 text-xs">
              {s}
            </code>
          ))}
        </span>
      ),
    }),
    col.accessor("created_at", {
      header: "Created",
      meta: { mobile: "hidden" },
      cell: (info) => formatDateTime(info.getValue()),
    }),
    col.display({
      id: "actions",
      header: "Actions",
      meta: { fit: true },
      cell: (info) => {
        const client = info.row.original;
        if (client.managed_by === "environment") {
          return <span className="text-muted-foreground text-xs">Change it in the environment</span>;
        }
        return (
          <div className="flex flex-wrap gap-2">
            <Button
              variant="outline"
              size="sm"
              disabled={!canWrite}
              aria-describedby={canWrite ? undefined : hintId}
              onClick={() => onAction({ kind: "rotate", client })}
              data-testid={`api-client-rotate-${client.client_id}`}
            >
              <KeyRound aria-hidden="true" />
              Rotate secret
            </Button>
            <Button
              variant="outline"
              size="sm"
              disabled={!canWrite}
              aria-describedby={canWrite ? undefined : hintId}
              onClick={() => onAction({ kind: "delete", client })}
              data-testid={`api-client-delete-${client.client_id}`}
            >
              <Trash2 aria-hidden="true" />
              Delete
            </Button>
          </div>
        );
      },
    }),
  ]);
}

function NotAvailable() {
  const tenant = useTenant();
  return (
    <section className="space-y-4">
      <PageHeader title="Admin API access" tenant={tenant} />
      <p className="text-sm" data-testid="api-clients-not-available">
        Admin API clients live in the system tenant.{" "}
        <Link to="/t/$tenant/api-clients" params={{ tenant: SYSTEM_TENANT }} className="underline underline-offset-4">
          Open Admin API access in the system tenant
        </Link>
        .
      </p>
    </section>
  );
}

function ApiClientsPage() {
  const tenant = useTenant();
  if (tenant !== SYSTEM_TENANT) return <NotAvailable />;
  return <ApiClientsList />;
}

function ApiClientsList() {
  const queryClient = useQueryClient();
  const canWrite = useCanWriteAdminClients();
  const hintId = useId();
  const pager = useCursorPager();
  const [action, setAction] = useState<Action>(null);
  // A rotated secret lives only in component state, never in a query or mutation cache.
  const [rotated, setRotated] = useState<{ client: ClientView; secret: string } | null>(null);
  const [status, setStatus] = useState<string | null>(null);
  const columns = useMemo(() => columnsFor(canWrite, hintId, setAction), [canWrite, hintId]);

  const query = useQuery({
    queryKey: ADMIN_API_CLIENTS_KEY,
    queryFn: async ({ signal }) => (await allSystemClients(signal)).filter(isAdminApiClient),
  });

  const rotate = useMutation({
    mutationFn: async (client: ClientView) => {
      const result = unwrap(
        await api.POST("/api/admin/v1/tenants/{slug}/clients/{client_id}/secret", {
          params: { path: { slug: SYSTEM_TENANT, client_id: client.client_id } },
        }),
      );
      setRotated({ client, secret: result.client_secret });
      return { client_id: result.client_id };
    },
    onMutate: () => setStatus(null),
    onSuccess: () => setAction(null),
  });

  const remove = useMutation({
    mutationFn: async (client: ClientView) => {
      // 204 without a body; error responses throw in the API middleware.
      await api.DELETE("/api/admin/v1/tenants/{slug}/clients/{client_id}", {
        params: { path: { slug: SYSTEM_TENANT, client_id: client.client_id } },
      });
      return client.name;
    },
    onMutate: () => setStatus(null),
    onSuccess: async (name, client) => {
      setAction(null);
      if (rotated?.client.client_id === client.client_id) setRotated(null);
      setStatus(`Admin API client ${name} deleted.`);
      queryClient.removeQueries({ queryKey: ["client", SYSTEM_TENANT, client.client_id] });
      await queryClient.invalidateQueries({ queryKey: ["clients"] });
    },
  });

  const cancel = () => {
    rotate.reset();
    remove.reset();
    setAction(null);
  };

  return (
    <section className="space-y-4">
      <PageHeader
        title="Admin API access"
        tenant={SYSTEM_TENANT}
        crumbs={apiClientsCrumbs()}
        description="Clients that scripts, CI jobs and test suites use to call the admin API."
        actions={
          canWrite ? (
            <Button asChild size="sm">
              <Link to="/t/$tenant/api-clients/new" params={{ tenant: SYSTEM_TENANT }} data-testid="api-client-create">
                <Plus aria-hidden="true" />
                Create admin API client
              </Link>
            </Button>
          ) : (
            <Button size="sm" disabled aria-describedby={hintId} data-testid="api-client-create">
              <Plus aria-hidden="true" />
              Create admin API client
            </Button>
          )
        }
      />
      {!canWrite && (
        <p id={hintId} className="text-muted-foreground text-xs" data-testid="api-client-scope-missing">
          {ADMIN_WRITE_HINT}
        </p>
      )}
      <div className="text-muted-foreground max-w-3xl space-y-2 text-sm">
        <p>
          An admin API client is a confidential client of the system tenant that gets access tokens with the{" "}
          <code>client_credentials</code> grant and calls the admin API: provisioning scripts, CI jobs and test
          suites. Its scopes decide what it may do. <strong>A client with admin:write is a full system
          administrator</strong>; give a script only the scopes it needs.
        </p>
        <p>
          For unattended CI that starts its own AnvilID, the{" "}
          <a href={ENVIRONMENT_CLIENT_DOCS_URL} className="underline underline-offset-4" target="_blank" rel="noreferrer">
            environment admin client
          </a>{" "}
          (ANVILID_ADMIN_CLIENT_ID) is still available; it is shown here as managed by the environment.
        </p>
      </div>
      {rotated ? (
        <OneTimeSecret
          title={`Copy the new secret of ${rotated.client.name} now. It is not shown again.`}
          label="Client secret"
          value={rotated.secret}
          testId="rotated-api-client-secret"
          onDone={() => setRotated(null)}
        >
          <p>The old secret no longer works. The secret is shown only now. Store it in your CI secret store.</p>
          <TokenRequest clientId={rotated.client.client_id} scopes={rotated.client.scopes} />
        </OneTimeSecret>
      ) : null}
      <StatusMessage message={status} />
      <DataTable
        caption="Admin API clients"
        columns={columns}
        data={query.data}
        getRowId={(c) => c.client_id}
        isPending={query.isPending}
        isFetching={query.isFetching}
        error={query.error}
        empty={
          <EmptyState title="No admin API clients yet" testId="api-clients-empty">
            Create one for each script or CI job that calls the admin API, with only the scopes it needs.
          </EmptyState>
        }
        itemNoun="admin API clients"
        pager={pager}
        nextCursor={null}
      />
      <ConfirmDialog
        open={action?.kind === "rotate"}
        title="Rotate the secret?"
        description={
          <p>
            A new secret is generated for <strong>{action?.client.name}</strong> and the old secret stops working
            immediately. Access tokens issued before stay valid until they expire.
          </p>
        }
        confirmLabel="Rotate secret"
        onConfirm={() => action && rotate.mutate(action.client)}
        onCancel={cancel}
        pending={rotate.isPending}
        error={rotate.error}
      />
      <ConfirmDialog
        open={action?.kind === "delete"}
        title={`Delete ${action?.client.name ?? "the client"}?`}
        description={
          <p>
            The admin API client <strong>{action?.client.name}</strong> (<code>{action?.client.client_id}</code>) is
            deleted. Its secret stops working and the admin API refuses its access tokens at once. This cannot be
            undone.
          </p>
        }
        confirmLabel="Delete client"
        onConfirm={() => action && remove.mutate(action.client)}
        onCancel={cancel}
        pending={remove.isPending}
        error={remove.error}
      />
      {rotate.error && !action ? <ProblemAlert error={rotate.error} /> : null}
    </section>
  );
}

export const Route = createFileRoute("/t/$tenant/api-clients/")({ component: ApiClientsPage });
