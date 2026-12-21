// The tenant's applications (OAuth clients): what kind of app each one is (derived from its settings,
// lib/app-kind.ts) and how it authenticates; a client not created by an administrator (dynamic
// registration, metadata document) carries a badge saying so. A click anywhere on a row opens the
// application; the trailing chevron link is the keyboard path. An empty tenant shows what an
// application is and the "Create application" action instead of an empty table.
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Link, createFileRoute } from "@tanstack/react-router";
import { createColumnHelper } from "@tanstack/react-table";
import { useMemo } from "react";
import { type ClientView, api, unwrap } from "@/api/client";
import { labelFor, useTenant } from "@/lib/tenant";
import { APP_KIND_LABELS, appKind } from "@/lib/app-kind";
import { AUTH_METHOD_LABELS, CREATED_BY_HINTS, CREATED_BY_LABELS } from "@/components/ClientForm";
import { DataTable, type DataTableFeatures, listIsEmpty, useCursorPager } from "@/components/DataTable";
import { Plus } from "lucide-react";
import { EmptyState } from "@/components/EmptyState";
import { PageHeader } from "@/components/PageHeader";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";

const PAGE_SIZE = 50;

const col = createColumnHelper<DataTableFeatures, ClientView>();

const COLUMNS = col.columns([
  col.accessor("name", {
    header: "Application",
    meta: { mobile: "title" },
    cell: (info) => (
      <span className="block min-w-0">
        <span className="flex flex-wrap items-center gap-2">
          <span className="font-medium break-words">{info.getValue()}</span>
          {/* Almost every client is created by an administrator; only the other sources are marked. */}
          {info.row.original.registration_source !== "static" && (
            <Badge
              variant="default"
              title={CREATED_BY_HINTS[info.row.original.registration_source]}
              data-testid={`client-source-${info.row.original.client_id}`}
            >
              {CREATED_BY_LABELS[info.row.original.registration_source]}
            </Badge>
          )}
        </span>
        <span className="text-muted-foreground block font-mono text-xs wrap-anywhere">{info.row.original.client_id}</span>
      </span>
    ),
  }),
  col.display({
    id: "kind",
    header: "Type",
    cell: (info) => (
      <span data-testid={`client-kind-${info.row.original.client_id}`}>{APP_KIND_LABELS[appKind(info.row.original)]}</span>
    ),
  }),
  col.accessor("auth_method", {
    header: "Authentication",
    cell: (info) => AUTH_METHOD_LABELS[info.getValue()],
  }),
]);

function CreateApplication({ tenant }: { tenant: string }) {
  return (
    <Button asChild size="sm">
      <Link to="/t/$tenant/clients/new" params={{ tenant }}>
        <Plus aria-hidden="true" />
        Create application
      </Link>
    </Button>
  );
}

function ClientsPage() {
  const tenant = useTenant();
  const pager = useCursorPager();
  const query = useQuery({
    queryKey: ["clients", tenant, pager.after],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/clients", {
          params: { path: { slug: tenant }, query: { limit: PAGE_SIZE, after: pager.after } },
          signal,
        }),
      ),
    placeholderData: keepPreviousData,
  });
  const rowLink = useMemo(
    () => (c: ClientView) => ({
      to: "/t/$tenant/clients/$clientId",
      params: { tenant, clientId: c.client_id },
      // Names are not unique: the id tells two applications of the same name apart.
      label: `Open ${c.name} (${c.client_id})`,
    }),
    [tenant],
  );
  // The empty state carries the create action; the header repeats it only next to a list.
  const empty = listIsEmpty({
    data: query.data?.items,
    isPending: query.isPending,
    pager,
    nextCursor: query.data?.next_cursor,
  });

  return (
    <section className="space-y-4">
      <PageHeader
        title={labelFor("/t/$tenant/clients", tenant)}
        tenant={tenant}
        description="The apps that sign users in through this tenant, or call its APIs with their own credentials."
        actions={empty ? undefined : <CreateApplication tenant={tenant} />}
      />
      <DataTable
        caption="Applications"
        columns={COLUMNS}
        data={query.data?.items}
        getRowId={(c) => c.client_id}
        isPending={query.isPending}
        isFetching={query.isFetching}
        error={query.error}
        empty={
          <EmptyState
            title="No applications yet"
            action={{ label: "Create application", to: "/t/$tenant/clients/new", params: { tenant } }}
            testId="clients-empty"
          >
            An application is a website, mobile app or service that uses this tenant to sign users in or to get
            tokens. Create one to get its client ID and the settings for your code.
          </EmptyState>
        }
        pager={pager}
        nextCursor={query.data?.next_cursor}
        rowLink={rowLink}
        itemNoun="applications"
      />
    </section>
  );
}

export const Route = createFileRoute("/t/$tenant/clients/")({ component: ClientsPage });
