// Email of a tenant: where its mail goes (GET email-delivery: own server, installation server or
// none, never a 404 probe), a test send when the tenant has its own server, and the templates.
import { useQuery } from "@tanstack/react-query";
import { Link, createFileRoute } from "@tanstack/react-router";
import { createColumnHelper } from "@tanstack/react-table";
import { useMemo } from "react";
import { api, unwrap } from "@/api/client";
import type { components } from "@/api/schema";
import { DataTable, type DataTableFeatures, useCursorPager } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { TestEmailForm } from "@/components/EmailPreview";
import { PageHeader } from "@/components/PageHeader";
import { ProblemAlert } from "@/components/ProblemAlert";
import { StatusBadge } from "@/components/StatusBadge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { DELIVERY_SOURCES, EMAIL_KIND_LABELS } from "@/lib/email";
import { formatDateTime } from "@/lib/format";
import { useEmailDelivery } from "@/lib/smtp";
import { useTenant } from "@/lib/tenant";

type EmailTemplateView = components["schemas"]["EmailTemplateView"];

const linkClass =
  "font-medium underline-offset-4 hover:underline focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none";

const col = createColumnHelper<DataTableFeatures, EmailTemplateView>();

function columnsFor(tenant: string) {
  return col.columns([
    col.accessor("kind", {
      header: "Template",
      meta: { mobile: "title" },
      cell: (info) => (
        <Link to="/t/$tenant/email/$kind" params={{ tenant, kind: info.getValue() }} className={linkClass}>
          {EMAIL_KIND_LABELS[info.getValue()]}
        </Link>
      ),
    }),
    col.accessor("customized", {
      header: "Status",
      meta: { mobile: "badge" },
      cell: (info) =>
        info.getValue() ? (
          <StatusBadge tone="info">Customized</StatusBadge>
        ) : (
          <StatusBadge tone="neutral">Default</StatusBadge>
        ),
    }),
    col.accessor("updated_at", {
      header: "Last changed",
      cell: (info) => formatDateTime(info.getValue()),
    }),
  ]);
}

function Delivery({ tenant }: { tenant: string }) {
  const delivery = useEmailDelivery(tenant);
  return (
    <Card>
      <CardHeader>
        <CardTitle>
          <h2>Delivery</h2>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4 text-sm">
        {delivery.isPending ? (
          <div role="status" aria-label="Loading delivery status" className="space-y-2">
            <Skeleton className="h-5 w-40" />
            <Skeleton className="h-5 w-2/3" />
          </div>
        ) : delivery.isError ? (
          <ProblemAlert error={delivery.error} />
        ) : (
          <>
            <div className="space-y-1">
              <p>
                <span
                  data-testid="email-delivery-status"
                  data-source={delivery.data.source}
                >
                  <StatusBadge tone={DELIVERY_SOURCES[delivery.data.source].tone}>
                    {DELIVERY_SOURCES[delivery.data.source].label}
                  </StatusBadge>
                </span>
                {delivery.data.source === "tenant" && delivery.data.smtp && (
                  <span className="text-muted-foreground ml-2">
                    <code className="text-xs">
                      {delivery.data.smtp.host}:{delivery.data.smtp.port}
                    </code>
                  </span>
                )}
              </p>
              <p className="text-muted-foreground">{DELIVERY_SOURCES[delivery.data.source].description}</p>
            </div>
            {delivery.data.source === "tenant" ? (
              <div className="space-y-2">
                <h3 className="font-medium">Send a test email</h3>
                <TestEmailForm tenant={tenant} />
              </div>
            ) : (
              <p className="text-muted-foreground" data-testid="email-test-unavailable">
                A test email is sent through the tenant's own SMTP server. Add one in SMTP settings to send a test
                email.
              </p>
            )}
            <Button asChild variant="outline" size="sm">
              <Link to="/t/$tenant/email/smtp" params={{ tenant }}>
                SMTP settings
              </Link>
            </Button>
          </>
        )}
      </CardContent>
    </Card>
  );
}

function EmailPage() {
  const tenant = useTenant();
  const pager = useCursorPager();
  const columns = useMemo(() => columnsFor(tenant), [tenant]);
  const query = useQuery({
    queryKey: ["email-templates", tenant],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/email-templates", {
          params: { path: { slug: tenant } },
          signal,
        }),
      ),
  });

  return (
    <section className="space-y-6">
      <PageHeader
        title="Email"
        tenant={tenant}
        description="Where this tenant's email is sent from, and the templates of the emails it sends."
      />
      <Delivery tenant={tenant} />
      <div className="space-y-2">
        <h2 className="text-lg font-semibold">Templates</h2>
        <DataTable
          caption="Email templates"
          columns={columns}
          data={query.data?.items}
          getRowId={(t) => t.kind}
          rowAttributes={(t) => ({ "data-kind": t.kind })}
          rowLink={(t) => ({
            to: "/t/$tenant/email/$kind",
            params: { tenant, kind: t.kind },
            label: `Open ${EMAIL_KIND_LABELS[t.kind]}`,
          })}
          isPending={query.isPending}
          isFetching={query.isFetching}
          error={query.error}
          empty={
            <EmptyState title="No email templates" testId="email-templates-empty">
              The emails AnvilID sends to users (verification, recovery, invitations) use these templates.
            </EmptyState>
          }
          pager={pager}
          nextCursor={null}
          itemNoun="templates"
        />
      </div>
    </section>
  );
}

export const Route = createFileRoute("/t/$tenant/email/")({ component: EmailPage });
