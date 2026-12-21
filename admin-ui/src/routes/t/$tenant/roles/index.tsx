// Roles of the tenant (ORG-05): name, description and permissions. Roles reach tokens through the
// tenant's claim mapping (Sign-in & sign-up > Token claims); in the system tenant their admin scopes
// bound what console users may do.
import { useQuery } from "@tanstack/react-query";
import { Link, createFileRoute } from "@tanstack/react-router";
import { createColumnHelper } from "@tanstack/react-table";
import { useMemo } from "react";
import { api, unwrap } from "@/api/client";
import { DataTable, type DataTableFeatures, listIsEmpty, useCursorPager } from "@/components/DataTable";
import { Plus } from "lucide-react";
import { EmptyState } from "@/components/EmptyState";
import { PageHeader } from "@/components/PageHeader";
import { type RoleDto } from "@/components/RoleForm";
import { Button } from "@/components/ui/button";
import { SYSTEM_TENANT, labelFor, useTenant } from "@/lib/tenant";

function rolesQueryKey(tenant: string) {
  return ["roles", tenant] as const;
}

const col = createColumnHelper<DataTableFeatures, RoleDto>();

function columnsFor(tenant: string) {
  return col.columns([
    col.accessor("name", {
      header: "Name",
      meta: { mobile: "title" },
      cell: (info) => (
        <Link
          to="/t/$tenant/roles/$roleName"
          params={{ tenant, roleName: info.getValue() }}
          className="font-mono font-medium wrap-anywhere underline-offset-4 hover:underline focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none"
        >
          {info.getValue()}
        </Link>
      ),
    }),
    col.accessor("description", {
      header: "Description",
      meta: { mobile: "subtitle" },
      cell: (info) => <span className="break-words">{info.getValue() || "—"}</span>,
    }),
    col.accessor("permissions", {
      header: "Permissions",
      meta: { truncate: true },
      cell: (info) =>
        info.getValue().length === 0 ? (
          <span className="text-muted-foreground">None</span>
        ) : (
          <code className="block text-xs max-md:wrap-anywhere md:truncate" title={info.getValue().join(" ")}>
            {info.getValue().join(" ")}
          </code>
        ),
    }),
  ]);
}

function NewRoleButton({ tenant, testId }: { tenant: string; testId: string }) {
  return (
    <Button asChild size="sm">
      <Link to="/t/$tenant/roles/new" params={{ tenant }} data-testid={testId}>
        <Plus aria-hidden="true" />
        Create role
      </Link>
    </Button>
  );
}

function RolesPage() {
  const tenant = useTenant();
  const columns = useMemo(() => columnsFor(tenant), [tenant]);
  // The roles list is one page (no cursor); the pager only satisfies DataTable.
  const pager = useCursorPager();
  const query = useQuery({
    queryKey: rolesQueryKey(tenant),
    queryFn: async ({ signal }) =>
      unwrap(await api.GET("/api/admin/v1/tenants/{slug}/roles", { params: { path: { slug: tenant } }, signal })),
  });

  // The empty state carries the create action; the header shows it only next to a list.
  const empty = listIsEmpty({ data: query.data?.items, isPending: query.isPending, pager, nextCursor: null });

  return (
    <section className="space-y-4">
      <PageHeader
        title={labelFor("/t/$tenant/roles", tenant) || "Roles"}
        tenant={tenant}
        description={
          tenant === SYSTEM_TENANT
            ? "Roles of console users. Admin scopes among a role's permissions decide what its holders may do here."
            : "Permissions you group and assign to users. Tokens carry them as configured under Sign-in & sign-up, Token claims."
        }
        actions={empty ? undefined : <NewRoleButton tenant={tenant} testId="new-role" />}
      />
      <DataTable
        caption="Roles"
        columns={columns}
        data={query.data?.items}
        getRowId={(r) => r.id}
        isPending={query.isPending}
        isFetching={query.isFetching}
        error={query.error}
        empty={
          <EmptyState
            title="No roles yet"
            testId="roles-empty"
            action={{ label: "Create role", to: "/t/$tenant/roles/new", params: { tenant }, testId: "new-role" }}
          >
            A role is a named set of permissions. Assign it to users on the role's page or the user's Roles tab.
          </EmptyState>
        }
        pager={pager}
        nextCursor={null}
        rowLink={(r) => ({ to: "/t/$tenant/roles/$roleName", params: { tenant, roleName: r.name }, label: `Open role ${r.name}` })}
        itemNoun="roles"
      />
    </section>
  );
}

export const Route = createFileRoute("/t/$tenant/roles/")({ component: RolesPage });
