// Webhook endpoints of the tenant (ADM-05): signed (Standard Webhooks) deliveries of lifecycle events.
import { useQuery } from "@tanstack/react-query";
import { Link, createFileRoute } from "@tanstack/react-router";
import { createColumnHelper } from "@tanstack/react-table";
import { useMemo } from "react";
import { api, unwrap } from "@/api/client";
import { Plus } from "lucide-react";
import { DataTable, type DataTableFeatures, listIsEmpty, useCursorPager } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { PageHeader } from "@/components/PageHeader";
import { type WebhookEndpoint, WebhookStatusBadge } from "@/components/WebhookForm";
import { Button } from "@/components/ui/button";
import { useTenant } from "@/lib/tenant";

const col = createColumnHelper<DataTableFeatures, WebhookEndpoint>();


function columnsFor(tenant: string) {
  return col.columns([
    col.accessor("name", {
      header: "Name",
      meta: { mobile: "title" },
      cell: (info) => (
        <Link
          to="/t/$tenant/webhooks/$webhookId"
          params={{ tenant, webhookId: info.row.original.id }}
          className="link font-mono font-medium"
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

  // The empty state carries the create action; the header shows it only next to a list.
  const empty = listIsEmpty({ data: query.data?.items, isPending: query.isPending, pager, nextCursor: null });

  return (
    <section className="space-y-4">
      <PageHeader
        title="Webhooks"
        tenant={tenant}
        description="Each endpoint receives the events it subscribes to, signed with its own secret (Standard Webhooks). Payloads carry ids only; fetch details through the admin API."
        actions={
          empty ? undefined : (
            <Button asChild size="sm">
              <Link to="/t/$tenant/webhooks/new" params={{ tenant }} data-testid="new-webhook">
                <Plus aria-hidden="true" />
                Create endpoint
              </Link>
            </Button>
          )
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
            action={{
              label: "Create endpoint",
              to: "/t/$tenant/webhooks/new",
              params: { tenant },
              testId: "new-webhook",
            }}
          >
            Notify your services when users, sessions and organizations change.
          </EmptyState>
        }
      />
    </section>
  );
}

export const Route = createFileRoute("/t/$tenant/webhooks/")({ component: WebhooksPage });
