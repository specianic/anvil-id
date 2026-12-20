import { useQuery } from "@tanstack/react-query";
import { Link, createFileRoute } from "@tanstack/react-router";
import { createColumnHelper } from "@tanstack/react-table";
import { useMemo } from "react";
import { api, unwrap } from "@/api/client";
import { labelFor, useTenant } from "@/lib/tenant";
import { ConnectionStatusBadges, type ConnectionView, KIND_LABELS } from "@/components/ConnectionForm";
import { DataTable, type DataTableFeatures, type RowLink, listIsEmpty, useCursorPager } from "@/components/DataTable";
import { Plus } from "lucide-react";
import { EmptyState } from "@/components/EmptyState";
import { URL_NAME_HELP } from "@/components/form";
import { PageHeader } from "@/components/PageHeader";
import { StatusBadge } from "@/components/StatusBadge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";

const ORG_PAGE = 200;
const MAX_ORG_PAGES = 10;

const col = createColumnHelper<DataTableFeatures, ConnectionView>();


/** Display names of the tenant's organizations by id (for the organization column). */
type OrgNames = ReadonlyMap<string, string>;

function columnsFor(tenant: string, orgNames: OrgNames) {
  return col.columns([
  col.accessor("display_name", {
    header: "Name",
    meta: { mobile: "title" },
    cell: (info) => {
      const org = info.row.original.organization;
      // An organization's connection is changed only under that organization.
      return org ? (
        <Link to="/t/$tenant/organizations/$orgId/connections" params={{ tenant, orgId: org }} className="link font-medium">
          {info.getValue()}
        </Link>
      ) : (
        <Link
          to="/t/$tenant/connections/$connectionId"
          params={{ tenant, connectionId: info.row.original.id }}
          className="link font-medium"
        >
          {info.getValue()}
        </Link>
      );
    },
  }),
  col.accessor("organization", {
    header: "Organization",
    cell: (info) => {
      const org = info.getValue();
      if (!org) return <span className="text-muted-foreground">Tenant</span>;
      return (
        <span className="flex flex-wrap items-center gap-1" data-testid="connection-organization">
          <Link to="/t/$tenant/organizations/$orgId" params={{ tenant, orgId: org }} className="link font-medium">
            {orgNames.get(org) ?? org}
          </Link>
          <Badge variant="outline">Read-only here</Badge>
        </span>
      );
    },
  }),
  col.accessor("slug", {
    header: "URL name",
    meta: { mobile: "hidden" },
    cell: (info) => (
      <code className="text-xs" title={URL_NAME_HELP}>
        {info.getValue()}
      </code>
    ),
  }),
  col.accessor("kind", {
    header: "Provider",
    meta: { mobile: "badge" },
    cell: (info) => <Badge variant="secondary">{KIND_LABELS[info.getValue()]}</Badge>,
  }),
  col.accessor("enabled", {
    header: "Status",
    meta: { mobile: "badge" },
    // Text and icon, never colour alone; "Incomplete" = no secret yet (cannot be enabled).
    cell: (info) => <ConnectionStatusBadges connection={info.row.original} />,
  }),
  col.accessor("secret_configured", {
    header: "Secret",
    meta: { mobile: "badge" },
    cell: (info) =>
      info.row.original.kind === "saml" ? (
        <span className="text-muted-foreground">None (SAML)</span>
      ) : info.getValue() ? (
        <StatusBadge tone="success">Configured</StatusBadge>
      ) : (
        <StatusBadge tone="warning">Not set</StatusBadge>
      ),
  }),
  ]);
}

/** A row opens the connection, or for an organization's connection that organization's SSO page. */
function rowLinkFor(tenant: string) {
  return (c: ConnectionView): RowLink =>
    c.organization
      ? {
          to: "/t/$tenant/organizations/$orgId/connections",
          params: { tenant, orgId: c.organization },
          label: `Open the organization of ${c.display_name}`,
        }
      : {
          to: "/t/$tenant/connections/$connectionId",
          params: { tenant, connectionId: c.id },
          label: `Open connection ${c.display_name}`,
        };
}

function NewConnectionButton({ tenant, testId = "new-connection" }: { tenant: string; testId?: string }) {
  return (
    <Button asChild size="sm">
      <Link to="/t/$tenant/connections/new" params={{ tenant }} data-testid={testId}>
        <Plus aria-hidden="true" />
        Create connection
      </Link>
    </Button>
  );
}

function ConnectionsPage() {
  const tenant = useTenant();
  // The API returns every connection of the tenant in one list (no cursor).
  const pager = useCursorPager();
  const query = useQuery({
    queryKey: ["connections", tenant],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/connections", {
          params: { path: { slug: tenant } },
          signal,
        }),
      ),
  });
  const hasOrgConnections = query.data?.items.some((c) => c.organization) ?? false;
  // Names for the organization column; only loaded when an organization owns a connection. Without
  // them the column shows the organization's id.
  const orgs = useQuery({
    queryKey: ["organizations", tenant, "names"],
    enabled: hasOrgConnections,
    queryFn: async ({ signal }) => {
      const names = new Map<string, string>();
      let after: string | undefined;
      for (let page = 0; page < MAX_ORG_PAGES; page++) {
        const result = unwrap(
          await api.GET("/api/admin/v1/tenants/{slug}/organizations", {
            params: { path: { slug: tenant }, query: { limit: ORG_PAGE, after } },
            signal,
          }),
        );
        for (const o of result.items) names.set(o.id, o.display_name);
        if (!result.next_cursor) break;
        after = result.next_cursor;
      }
      return names;
    },
  });
  const orgNames = orgs.data;
  const columns = useMemo(() => columnsFor(tenant, orgNames ?? new Map()), [tenant, orgNames]);

  // The empty state carries the create action; the header shows it only next to a list.
  const empty = listIsEmpty({ data: query.data?.items, isPending: query.isPending, pager, nextCursor: null });

  return (
    <section className="space-y-4">
      <PageHeader
        title={labelFor("/t/$tenant/connections", tenant)}
        tenant={tenant}
        description={
          <>
            Let users sign in with Google, Apple, Microsoft, GitHub or any OpenID Connect or OAuth2 provider. A
            customer's own SSO (OpenID Connect, SAML) is set up under its organization and listed here read-only.
          </>
        }
        actions={empty ? undefined : <NewConnectionButton tenant={tenant} />}
      />
      <DataTable
        caption="Connections"
        columns={columns}
        data={query.data?.items}
        getRowId={(c) => c.id}
        isPending={query.isPending}
        isFetching={query.isFetching}
        error={query.error}
        empty={
          <EmptyState
            title="No social or enterprise login yet."
            action={{
              label: "Create connection",
              to: "/t/$tenant/connections/new",
              params: { tenant },
              testId: "new-connection",
            }}
            testId="connections-empty"
          >
            Add a provider so users can sign in with an account they already have, instead of creating a password.
          </EmptyState>
        }
        pager={pager}
        nextCursor={null}
        rowLink={rowLinkFor(tenant)}
        itemNoun="connections"
      />
    </section>
  );
}

export const Route = createFileRoute("/t/$tenant/connections/")({ component: ConnectionsPage });
