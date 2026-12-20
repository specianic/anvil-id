// Webhook endpoints of the tenant (ADM-05): signed (Standard Webhooks) deliveries of lifecycle events.
import { useQuery } from "@tanstack/react-query";
import { Link, createFileRoute } from "@tanstack/react-router";
import { createColumnHelper } from "@tanstack/react-table";
import { useMemo } from "react";
import { api, unwrap } from "@/api/client";
import { DataTable, type DataTableFeatures, useCursorPager } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { PageHeader } from "@/components/PageHeader";
import { type WebhookEndpoint, WebhookStatusBadge } from "@/components/WebhookForm";
import { Button } from "@/components/ui/button";
import { useTenant } from "@/lib/tenant";

const col = createColumnHelper<DataTableFeatures, WebhookEndpoint>();

const linkClass =
  "font-mono font-medium underline-offset-4 hover:underline focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none";

function columnsFor(tenant: string) {
  return col.columns([
    col.accessor("name", {
      header: "Name",
      meta: { mobile: "title" },
      cell: (info) => (
        <Link
          to="/t/$tenant/webhooks/$webhookId"
          params={{ tenant, webhookId: info.row.original.id }}
          className={linkClass}
        >
          {info.getValue()}
        </Link>
      ),
    }),
    col.accessor("url", {
      header: "URL",
      meta: { mobile: "subtitle", truncate: true },
      cell: (info) => <code className="text-xs max-md:break-all">{info.getValue()}</code>,
    }),
    col.accessor("events", {
      header: "Events",
      cell: (info) => info.getValue().length,
    }),
    col.accessor("enabled", {
      header: "Status",
      meta: { mobile: "badge" },
      cell: (info) => <WebhookStatusBadge endpoint={info.row.original} />,
    }),
  ]);
}

function WebhooksPage() {
  const tenant = useTenant();
  // The API returns every endpoint of the tenant in one list (no cursor).
  const pager = useCursorPager();
  const columns = useMemo(() => columnsFor(tenant), [tenant]);
  const query = useQuery({
    queryKey: ["webhooks", tenant],
    queryFn: async ({ signal }) =>
      unwrap(await api.GET("/api/admin/v1/tenants/{slug}/webhooks", { params: { path: { slug: tenant } }, signal })),
  });

  return (
    <section className="space-y-4">
      <PageHeader
        title="Webhooks"
        tenant={tenant}
        description="Each endpoint receives the events it subscribes to, signed with its own secret (Standard Webhooks). Payloads carry ids only; fetch details through the admin API."
        actions={
          <Button asChild size="sm">
            <Link to="/t/$tenant/webhooks/new" params={{ tenant }} data-testid="new-webhook">
              New endpoint
            </Link>
          </Button>
        }
      />
      <DataTable
        caption="Webhook endpoints"
        columns={columns}
        data={query.data?.items}
        getRowId={(w) => w.id}
        isPending={query.isPending}
        isFetching={query.isFetching}
        error={query.error}
        pager={pager}
        nextCursor={null}
        itemNoun="endpoints"
        rowLink={(w) => ({
          to: "/t/$tenant/webhooks/$webhookId",
          params: { tenant, webhookId: w.id },
          label: `Open webhook endpoint ${w.name}`,
        })}
        empty={
          <EmptyState
            title="No webhook endpoints yet."
            testId="webhooks-empty"
            action={
              <Button asChild size="sm" variant="outline">
                <Link to="/t/$tenant/webhooks/new" params={{ tenant }}>
                  Create an endpoint
                </Link>
              </Button>
            }
          >
            Notify your services when users, sessions and organizations change.
          </EmptyState>
        }
      />
    </section>
  );
}

export const Route = createFileRoute("/t/$tenant/webhooks/")({ component: WebhooksPage });
