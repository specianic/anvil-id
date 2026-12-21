// Custom attribute definitions of the tenant (AUTH-14): the list; New attribute opens attributes/new. Values are edited on the
// user page (Attributes tab) and, for user-editable simple shapes, by users on the account page.
import { useQuery } from "@tanstack/react-query";
import { Link, createFileRoute } from "@tanstack/react-router";
import { createColumnHelper } from "@tanstack/react-table";
import { useMemo } from "react";
import { api, unwrap } from "@/api/client";
import { type AttributeDefinition, attributeShape, shapeLabel } from "@/components/AttributeForm";
import { DataTable, type DataTableFeatures, listIsEmpty, useCursorPager } from "@/components/DataTable";
import { Plus } from "lucide-react";
import { EmptyState } from "@/components/EmptyState";
import { PageHeader } from "@/components/PageHeader";
import { StatusBadge } from "@/components/StatusBadge";
import { Button } from "@/components/ui/button";
import { labelFor, useTenant } from "@/lib/tenant";

const col = createColumnHelper<DataTableFeatures, AttributeDefinition>();

function columnsFor(tenant: string) {
  return col.columns([
    col.accessor("name", {
      header: "Name",
      meta: { mobile: "title" },
      cell: (info) => (
        <Link
          to="/t/$tenant/attributes/$attributeName"
          params={{ tenant, attributeName: info.getValue() }}
          className="font-mono font-medium wrap-anywhere underline-offset-4 hover:underline focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none"
        >
          {info.getValue()}
        </Link>
      ),
    }),
    col.display({ id: "input", header: "Input", cell: (info) => shapeLabel(attributeShape(info.row.original.schema)) }),
    col.display({
      id: "flags",
      header: "Options",
      cell: (info) => {
        const a = info.row.original;
        return (
          <span className="flex flex-wrap gap-1">
            {a.required && <StatusBadge tone="info">Required</StatusBadge>}
            {a.user_editable && <StatusBadge tone="neutral">User editable</StatusBadge>}
            {!a.required && !a.user_editable && <span className="text-muted-foreground">—</span>}
          </span>
        );
      },
    }),
    col.display({
      id: "claim",
      header: "Claim",
      cell: (info) => {
        const claim = info.row.original.claim;
        return claim ? <code className="text-xs">{claim.claim}</code> : <span className="text-muted-foreground">Not in tokens</span>;
      },
    }),
  ]);
}

function NewAttributeButton({ tenant, testId }: { tenant: string; testId: string }) {
  return (
    <Button asChild size="sm">
      <Link to="/t/$tenant/attributes/new" params={{ tenant }} data-testid={testId}>
        <Plus aria-hidden="true" />
        Create attribute
      </Link>
    </Button>
  );
}

function AttributesPage() {
  const tenant = useTenant();
  const columns = useMemo(() => columnsFor(tenant), [tenant]);
  // The definitions list is one page (no cursor); the pager only satisfies DataTable.
  const pager = useCursorPager();
  const query = useQuery({
    queryKey: ["attributes", tenant],
    queryFn: async ({ signal }) =>
      unwrap(await api.GET("/api/admin/v1/tenants/{slug}/attributes", { params: { path: { slug: tenant } }, signal })),
  });

  // The empty state carries the create action; the header shows it only next to a list.
  const empty = listIsEmpty({ data: query.data?.items, isPending: query.isPending, pager, nextCursor: null });

  return (
    <section className="space-y-4">
      <PageHeader
        title={labelFor("/t/$tenant/attributes", tenant) || "Attributes"}
        tenant={tenant}
        description="Custom fields on user profiles, such as a department or an employee number. Edit a user's values on the user's page."
        actions={empty ? undefined : <NewAttributeButton tenant={tenant} testId="new-attribute" />}
      />
      <DataTable
        caption="Attributes"
        columns={columns}
        data={query.data?.items}
        getRowId={(a) => a.name}
        isPending={query.isPending}
        isFetching={query.isFetching}
        error={query.error}
        empty={
          <EmptyState
            title="No attributes yet"
            testId="attributes-empty"
            action={{
              label: "Create attribute",
              to: "/t/$tenant/attributes/new",
              params: { tenant },
              testId: "new-attribute",
            }}
          >
            Pick a type (text, date, yes/no, a choice, …); users can edit the ones you allow on their account page, and
            values can go into tokens.
          </EmptyState>
        }
        pager={pager}
        nextCursor={null}
        rowLink={(a) => ({
          to: "/t/$tenant/attributes/$attributeName",
          params: { tenant, attributeName: a.name },
          label: `Open attribute ${a.name}`,
        })}
        itemNoun="attributes"
      />
    </section>
  );
}

export const Route = createFileRoute("/t/$tenant/attributes/")({ component: AttributesPage });
