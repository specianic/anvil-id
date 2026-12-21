// Tenant list (ORG-01): every tenant of the installation with its issuer, and a copy action for the
// discovery URL a relying party is configured with. Both come from the tenant view (`issuer`,
// `discovery_url`), computed by the server from the public URL and the tenant's custom host. The
// discovery URL is the issuer plus a fixed suffix, so it has no column of its own (09.3-23, re-review
// A: two cut URL columns left it one character); the tenant's Overview shows it in full with Copy.
// A slug opens the tenant's Overview (getting-started checklist).
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Link, createFileRoute } from "@tanstack/react-router";
import { createColumnHelper } from "@tanstack/react-table";
import { Check, Copy, Plus } from "lucide-react";
import { useState } from "react";
import { type TenantView, api, unwrap } from "@/api/client";
import { DataTable, type DataTableFeatures, useCursorPager } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { URL_NAME_HELP } from "@/components/form";
import { PageHeader } from "@/components/PageHeader";
import { StatusBadge } from "@/components/StatusBadge";
import { Button } from "@/components/ui/button";
import { formatDateTime } from "@/lib/format";
import { SYSTEM_TENANT } from "@/lib/tenant";

const PAGE_SIZE = 50;
const col = createColumnHelper<DataTableFeatures, TenantView>();


function IssuerCell({ tenant }: { tenant: TenantView }) {
  return (
    // One line at desktop width, cut with an ellipsis; the full issuer is the title. Not on phone cards:
    // the tenant's Overview shows it (and the discovery URL) with Copy.
    <code
      className="block text-xs max-md:wrap-anywhere md:truncate"
      title={tenant.issuer}
      data-testid={`tenant-issuer-${tenant.slug}`}
    >
      {tenant.issuer}
    </code>
  );
}

/** Copies the tenant's discovery URL (the issuer plus /.well-known/openid-configuration). */
function CopyDiscovery({ slug, url }: { slug: string; url: string }) {
  const [status, setStatus] = useState<"idle" | "copied" | "failed">("idle");
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(url);
      setStatus("copied");
    } catch {
      setStatus("failed");
    }
  };
  return (
    <span className="inline-flex items-center gap-1">
      <Button
        type="button"
        variant="ghost"
        size="icon-sm"
        onClick={() => void copy()}
        aria-label={`Copy discovery URL of ${slug}`}
        title={`Copy discovery URL: ${url}`}
        data-url={url}
        data-testid={`copy-discovery-${slug}`}
      >
        {status === "copied" ? <Check aria-hidden="true" /> : <Copy aria-hidden="true" />}
      </Button>
      <span role="status" className="sr-only">
        {status === "copied" ? "Copied." : status === "failed" ? "Copy failed; open the tenant's overview to select the URL." : ""}
      </span>
    </span>
  );
}

const columns = col.columns([
  col.accessor("slug", {
    header: () => <span title={URL_NAME_HELP}>URL name</span>,
    meta: { mobile: "title" },
    cell: (info) => (
      <Link to="/t/$tenant" params={{ tenant: info.getValue() }} className="link font-mono font-medium">
        {info.getValue()}
      </Link>
    ),
  }),
  col.accessor("display_name", {
    header: "Display name",
    meta: { mobile: "subtitle" },
    cell: (info) => (
      <span className="flex flex-wrap items-center gap-2">
        {info.getValue()}
        {info.row.original.slug === SYSTEM_TENANT && (
          <StatusBadge tone="info" title="The installation's own tenant: its users are the console admins">
            System
          </StatusBadge>
        )}
      </span>
    ),
  }),
  col.display({ id: "issuer", header: "Issuer", meta: { truncate: true, mobile: "hidden" }, cell: (info) => <IssuerCell tenant={info.row.original} /> }),
  col.accessor("host", {
    header: "Host",
    cell: (info) => (info.getValue() ? <code className="text-xs">{info.getValue()}</code> : "—"),
  }),
  col.accessor("created_at", { header: "Created", meta: { mobile: "hidden" }, cell: (info) => formatDateTime(info.getValue()) }),
  col.display({
    id: "discovery",
    header: () => <span className="sr-only">Discovery URL</span>,
    meta: { fit: true, mobile: "hidden" },
    cell: (info) => <CopyDiscovery slug={info.row.original.slug} url={info.row.original.discovery_url} />,
  }),
]);

function TenantsPage() {
  const pager = useCursorPager();
  const query = useQuery({
    queryKey: ["tenants", "page", pager.after],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET("/api/admin/v1/tenants", {
          params: { query: { limit: PAGE_SIZE, after: pager.after } },
          signal,
        }),
      ),
    placeholderData: keepPreviousData,
  });

  return (
    <div className="space-y-4">
      <PageHeader
        title="Tenants"
        description="Each tenant is isolated: its own users, apps, signing keys and issuer. Apps are configured with the tenant's discovery URL."
        actions={
          <Button asChild>
            <Link to="/tenants/new" data-testid="new-tenant">
              <Plus aria-hidden="true" />
              Create tenant
            </Link>
          </Button>
        }
      />
      <DataTable
        caption="Tenants"
        columns={columns}
        data={query.data?.items}
        getRowId={(t) => t.id}
        isPending={query.isPending}
        isFetching={query.isFetching}
        error={query.error}
        empty={
          <EmptyState title="No tenants" testId="tenants-empty">
            A tenant holds the users, applications and sign-in settings of one product or customer.
          </EmptyState>
        }
        itemNoun="tenants"
        rowLink={(t) => ({ to: "/t/$tenant", params: { tenant: t.slug }, label: `Open the overview of ${t.slug}` })}
        pager={pager}
        nextCursor={query.data?.next_cursor}
      />
    </div>
  );
}

export const Route = createFileRoute("/tenants/")({ component: TenantsPage });
