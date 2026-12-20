// Roles owned by an organization: create, edit and delete. Members get them (and tenant roles)
// on the Members tab; `org:admin` makes holders administrators of the organization. The heading
// ("Roles · <organization>") comes from the organization layout.
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Link, createFileRoute } from "@tanstack/react-router";
import { createColumnHelper } from "@tanstack/react-table";
import { useMemo, useState } from "react";
import { api, unwrap } from "@/api/client";
import { ConfirmDialog, Modal } from "@/components/ConfirmDialog";
import { Plus } from "lucide-react";
import { DataTable, type DataTableFeatures, listIsEmpty, useCursorPager } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { NEW_ORG_ROLE, OrgRoleForm, type OrgRoleSubmit } from "@/components/OrgForm";
import { type OrgRoleView, orgRolesQueryKey, useOrgRoles } from "@/components/OrgRoleAssignments";
import { StatusMessage } from "@/components/form";
import { Button } from "@/components/ui/button";
import { useTenant } from "@/lib/tenant";

const col = createColumnHelper<DataTableFeatures, OrgRoleView>();

function OrgRolesPage() {
  const tenant = useTenant();
  const { orgId } = Route.useParams();
  const queryClient = useQueryClient();
  const query = useOrgRoles(tenant, orgId);
  // The org roles endpoint returns every role at once; the pager stays on its only page.
  const pager = useCursorPager();
  /** `new` for the create dialog, a role for the edit dialog. */
  const [editing, setEditing] = useState<OrgRoleView | "new" | null>(null);
  const [deleting, setDeleting] = useState<OrgRoleView | null>(null);
  const [status, setStatus] = useState<string | null>(null);

  const invalidate = async () => {
    await queryClient.invalidateQueries({ queryKey: orgRolesQueryKey(tenant, orgId) });
    await queryClient.invalidateQueries({ queryKey: ["org-member-roles", tenant, orgId] });
  };

  const save = useMutation({
    mutationFn: async ({ target, values }: { target: OrgRoleView | "new"; values: OrgRoleSubmit }) => {
      if (target === "new") {
        const role = unwrap(
          await api.POST("/api/admin/v1/tenants/{slug}/organizations/{org}/roles", {
            params: { path: { slug: tenant, org: orgId } },
            body: values,
          }),
        );
        return `Role ${role.name} created.`;
      }
      const role = unwrap(
        await api.PATCH("/api/admin/v1/tenants/{slug}/organizations/{org}/roles/{name}", {
          params: { path: { slug: tenant, org: orgId, name: target.name } },
          body: values,
        }),
      );
      return `Role ${role.name} saved.`;
    },
    onMutate: () => setStatus(null),
    onSuccess: async (message) => {
      setEditing(null);
      setStatus(message);
      await invalidate();
    },
  });

  const remove = useMutation({
    mutationFn: async (role: OrgRoleView) => {
      await api.DELETE("/api/admin/v1/tenants/{slug}/organizations/{org}/roles/{name}", {
        params: { path: { slug: tenant, org: orgId, name: role.name } },
      });
      return `Role ${role.name} deleted.`;
    },
    onMutate: () => setStatus(null),
    onSuccess: async (message) => {
      setDeleting(null);
      setStatus(message);
      await invalidate();
    },
  });

  const openEditor = (target: OrgRoleView | "new") => {
    save.reset();
    setEditing(target);
  };
  const openDelete = (role: OrgRoleView) => {
    remove.reset();
    setDeleting(role);
  };

  const columns = useMemo(
    () =>
      col.columns([
        col.accessor("name", {
          header: "Name",
          cell: (info) => <span className="font-mono font-medium">{info.getValue()}</span>,
        }),
        col.accessor("description", {
          header: "Description",
          cell: (info) => <span className="max-w-xs break-words">{info.getValue() || "—"}</span>,
        }),
        col.accessor("permissions", {
          header: "Permissions",
          cell: (info) =>
            info.getValue().length === 0 ? (
              <span className="text-muted-foreground">None</span>
            ) : (
              <code className="text-xs break-all" data-testid={`org-role-${info.row.original.name}`}>
                {info.getValue().join(" ")}
              </code>
            ),
        }),
        col.display({
          id: "actions",
          header: () => <span className="sr-only">Actions</span>,
          cell: (info) => {
            const r = info.row.original;
            return (
              <div className="flex justify-end gap-2">
                <Button variant="outline" size="sm" onClick={() => openEditor(r)} aria-label={`Edit role ${r.name}`}>
                  Edit
                </Button>
                <Button variant="outline" size="sm" onClick={() => openDelete(r)} aria-label={`Delete role ${r.name}`}>
                  Delete
                </Button>
              </div>
            );
          },
        }),
      ]),
    // openEditor/openDelete only reset mutations and set state; their identity does not matter.
    [],
  );

  // The empty state carries the create action; the button above shows only next to a list.
  const empty = listIsEmpty({ data: query.data?.items, isPending: query.isPending, pager, nextCursor: null });

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <p className="text-muted-foreground max-w-prose text-sm">
          Members can also hold the tenant's{" "}
          <Link to="/t/$tenant/roles" params={{ tenant }} className="underline underline-offset-4">
            roles
          </Link>{" "}
          within the organization; assign both on the Members tab.
        </p>
        {empty ? null : (
          <Button size="sm" onClick={() => openEditor("new")} data-testid="new-org-role">
            <Plus aria-hidden="true" />
            Create role
          </Button>
        )}
      </div>
      <StatusMessage message={status} />
      <DataTable
        caption="Organization roles"
        columns={columns}
        data={query.data?.items}
        getRowId={(r) => r.id}
        isPending={query.isPending}
        isFetching={query.isFetching}
        error={query.error}
        empty={
          <EmptyState
            title="No organization roles yet"
            testId="org-roles-empty"
            action={{ label: "Create role", onClick: () => openEditor("new"), testId: "new-org-role" }}
          >
            Create roles that exist only in this organization, for example <code>billing</code> with{" "}
            <code>invoices:pay</code>; <code>org:admin</code> makes holders administrators of the organization.
          </EmptyState>
        }
        pager={pager}
        nextCursor={null}
        itemNoun="roles"
      />
      <Modal
        open={editing !== null}
        onClose={() => setEditing(null)}
        title={editing === "new" ? "New organization role" : `Edit role ${editing?.name ?? ""}`}
      >
        {editing !== null && (
          <OrgRoleForm
            key={editing === "new" ? "new" : editing.id}
            initial={
              editing === "new"
                ? NEW_ORG_ROLE
                : { name: editing.name, description: editing.description, permissions: editing.permissions.join(" ") }
            }
            submitLabel={editing === "new" ? "Create role" : "Save role"}
            pending={save.isPending}
            error={save.error}
            onSubmit={(values) => save.mutate({ target: editing, values })}
            onCancel={() => setEditing(null)}
          />
        )}
      </Modal>
      <ConfirmDialog
        open={deleting !== null}
        title={`Delete role ${deleting?.name ?? ""}?`}
        description={<p>Members holding it lose it in this organization. This cannot be undone.</p>}
        confirmLabel="Delete role"
        onConfirm={() => deleting && remove.mutate(deleting)}
        onCancel={() => {
          setDeleting(null);
          remove.reset();
        }}
        pending={remove.isPending}
        error={remove.error}
      />
    </div>
  );
}

export const Route = createFileRoute("/t/$tenant/organizations/$orgId/roles")({ component: OrgRolesPage });
