// One role: edit name, description and permissions, see who holds it, assign it to a user by exact
// email (GET users?email= + PUT users/{id}/roles/{name}, the same operation as the user's Roles tab),
// remove it from a holder after a confirmation (DELETE users/{id}/roles/{name}, with the user's
// Roles tab's own-administrator warning), delete it in the Danger zone. Changes that would leave the
// system tenant without an administrator are refused (409) and explained.
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, createFileRoute, useNavigate } from "@tanstack/react-router";
import { createColumnHelper } from "@tanstack/react-table";
import { type FormEvent, useMemo, useState } from "react";
import { type UserView, api, unwrap } from "@/api/client";
import { useAuth } from "@/auth/AuthProvider";
import { OwnAdministratorWarning, isOwnAdministratorRole } from "@/components/AddAdministrator";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { DangerZone } from "@/components/DangerZone";
import { DataTable, type DataTableFeatures, useCursorPager } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { PageHeader } from "@/components/PageHeader";
import { NotFound, isNotFound } from "@/components/NotFound";
import { ProblemAlert } from "@/components/ProblemAlert";
import {
  type RoleDto,
  RoleForm,
  type RoleFormValues,
  RoleProblem,
  isLastAdministrator,
  valuesFromRole,
} from "@/components/RoleForm";
import { StatusBadge } from "@/components/StatusBadge";
import { userName } from "@/components/UserForm";
import { StatusMessage, TextField } from "@/components/form";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { labelFor, useTenant } from "@/lib/tenant";

const col = createColumnHelper<DataTableFeatures, UserView>();

function holderColumns(tenant: string, remove: (user: UserView) => void) {
  return col.columns([
    col.accessor((u) => userName(u) ?? "", {
      id: "name",
      header: "Name",
      cell: (info) => info.getValue() || <span className="text-muted-foreground">—</span>,
    }),
    col.accessor("email", {
      header: "Email",
      cell: (info) => (
        <Link
          to="/t/$tenant/users/$userId"
          params={{ tenant, userId: info.row.original.id }}
          className="font-medium underline-offset-4 hover:underline focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none"
        >
          {info.getValue()}
        </Link>
      ),
    }),
    col.accessor("status", {
      header: "Status",
      cell: (info) =>
        info.getValue() === "blocked" ? (
          <StatusBadge tone="danger">Blocked</StatusBadge>
        ) : (
          <StatusBadge tone="success">Active</StatusBadge>
        ),
    }),
    col.display({
      id: "actions",
      header: () => <span className="sr-only">Actions</span>,
      cell: (info) => (
        <Button
          variant="outline"
          size="sm"
          onClick={() => remove(info.row.original)}
          aria-label={`Remove the role from ${info.row.original.email}`}
          data-testid={`role-holder-remove-${info.row.original.email}`}
        >
          Remove
        </Button>
      ),
    }),
  ]);
}

/** Confirms and removes the role from one holder (the same operation as the user's Roles tab). */
function RemoveHolder({
  role,
  target,
  onClose,
  onRemoved,
}: {
  role: RoleDto;
  target: UserView | null;
  onClose: () => void;
  onRemoved: (user: UserView) => void;
}) {
  const tenant = useTenant();
  const queryClient = useQueryClient();
  const { user: admin } = useAuth();
  const unassign = useMutation({
    mutationFn: async (user: UserView) => {
      // Errors are thrown by the client middleware; a 204 has no body to unwrap.
      await api.DELETE("/api/admin/v1/tenants/{slug}/users/{user_id}/roles/{name}", {
        params: { path: { slug: tenant, user_id: user.id, name: role.name } },
      });
      return user;
    },
    onSuccess: async (user) => {
      onRemoved(user);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["role-users", tenant, role.name] }),
        queryClient.invalidateQueries({ queryKey: ["user-roles", tenant, user.id] }),
      ]);
    },
  });
  const ownAdmin = target !== null && isOwnAdministratorRole(tenant, target.id, admin.profile.sub, role.name);
  return (
    <ConfirmDialog
      open={target !== null}
      title={ownAdmin ? "Remove your own administrator role?" : "Remove role?"}
      description={
        <div className="space-y-3">
          {ownAdmin ? <OwnAdministratorWarning /> : null}
          <p>
            {target?.email} no longer holds <code>{role.name}</code>. Tokens issued from now on no longer carry it.
          </p>
          {unassign.error ? <RoleProblem error={unassign.error} /> : null}
        </div>
      }
      confirmLabel={ownAdmin ? "Remove my administrator role" : "Remove role"}
      onConfirm={() => target && unassign.mutate(target)}
      onCancel={() => {
        unassign.reset();
        onClose();
      }}
      pending={unassign.isPending}
    />
  );
}

/** "Assign to a user": finds the user by exact email, then assigns the role (idempotent PUT). */
function AssignUser({ role }: { role: RoleDto }) {
  const tenant = useTenant();
  const queryClient = useQueryClient();
  const [email, setEmail] = useState("");
  const [notFound, setNotFound] = useState<string | null>(null);
  const [status, setStatus] = useState<string | null>(null);
  const assign = useMutation({
    mutationFn: async (address: string) => {
      const user = unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/users", {
          params: { path: { slug: tenant }, query: { email: address } },
        }),
      ).items[0];
      if (!user) return null;
      unwrap(
        await api.PUT("/api/admin/v1/tenants/{slug}/users/{user_id}/roles/{name}", {
          params: { path: { slug: tenant, user_id: user.id, name: role.name } },
        }),
      );
      return user;
    },
    onMutate: () => {
      setStatus(null);
      setNotFound(null);
    },
    onSuccess: async (user, address) => {
      if (!user) {
        setNotFound(`No user in this tenant has the email ${address}.`);
        return;
      }
      setEmail("");
      setStatus(`Role ${role.name} assigned to ${user.email}.`);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["role-users", tenant, role.name] }),
        queryClient.invalidateQueries({ queryKey: ["user-roles", tenant, user.id] }),
      ]);
    },
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const address = email.trim();
    if (address === "") {
      setNotFound("Enter the email address of the user.");
      return;
    }
    assign.mutate(address);
  };
  return (
    <form onSubmit={submit} noValidate aria-label="Assign this role to a user" className="space-y-2" data-testid="role-assign-form">
      <div className="flex flex-wrap items-start gap-2">
        <div className="min-w-64 flex-1 sm:max-w-sm">
          <TextField
            label="Assign to a user"
            type="email"
            autoComplete="off"
            placeholder="name@example.com"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            hint="The user's exact email address."
            errors={notFound ? [{ message: notFound }] : undefined}
            data-testid="role-assign-email"
          />
        </div>
        <Button type="submit" variant="outline" className="max-md:w-full md:mt-6" disabled={assign.isPending} data-testid="role-assign-submit">
          {assign.isPending ? "Assigning…" : "Assign role"}
        </Button>
      </div>
      {assign.error ? <RoleProblem error={assign.error} /> : null}
      <StatusMessage message={status} />
    </form>
  );
}

function Holders({ role }: { role: RoleDto }) {
  const tenant = useTenant();
  const pager = useCursorPager();
  const [removing, setRemoving] = useState<UserView | null>(null);
  const [status, setStatus] = useState<string | null>(null);
  const columns = useMemo(
    () =>
      holderColumns(tenant, (user) => {
        setStatus(null);
        setRemoving(user);
      }),
    [tenant],
  );
  const query = useQuery({
    queryKey: ["role-users", tenant, role.name, pager.after],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/roles/{name}/users", {
          params: { path: { slug: tenant, name: role.name }, query: { limit: 50, after: pager.after } },
          signal,
        }),
      ),
    placeholderData: keepPreviousData,
  });
  return (
    <Card>
      <CardHeader>
        <CardTitle>
          <h2>Users with this role</h2>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <AssignUser role={role} />
        <StatusMessage message={status} />
        <DataTable
          caption="Users with this role"
          columns={columns}
          data={query.data?.items}
          getRowId={(u) => u.id}
          isPending={query.isPending}
          isFetching={query.isFetching}
          error={query.error}
          empty={
            <EmptyState title="No user holds this role" testId="role-holders-empty">
              Assign the role to a user above, or from the user's Roles tab.
            </EmptyState>
          }
          pager={pager}
          nextCursor={query.data?.next_cursor}
          rowLink={(u) => ({
            to: "/t/$tenant/users/$userId",
            params: { tenant, userId: u.id },
            // Not the email: link names match by substring, and the email cell is already a link.
            label: `Open ${u.email}`,
          })}
          itemNoun="users"
        />
        <RemoveHolder
          role={role}
          target={removing}
          onClose={() => setRemoving(null)}
          onRemoved={(user) => {
            setRemoving(null);
            setStatus(`Role ${role.name} removed from ${user.email}.`);
          }}
        />
      </CardContent>
    </Card>
  );
}

function EditRole({ role }: { role: RoleDto }) {
  const tenant = useTenant();
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const [status, setStatus] = useState<string | null>(null);
  const update = useMutation({
    mutationFn: async (values: RoleFormValues) =>
      unwrap(
        await api.PATCH("/api/admin/v1/tenants/{slug}/roles/{name}", {
          params: { path: { slug: tenant, name: role.name } },
          body: {
            name: values.name !== role.name ? values.name : undefined,
            description: values.description,
            permissions: values.permissions,
          },
        }),
      ),
    onMutate: () => setStatus(null),
    onSuccess: async (saved) => {
      queryClient.setQueryData(["role", tenant, saved.name], saved);
      setStatus("Role saved.");
      await queryClient.invalidateQueries({ queryKey: ["roles", tenant] });
      await queryClient.invalidateQueries({ queryKey: ["user-roles", tenant] });
      if (saved.name !== role.name) {
        queryClient.removeQueries({ queryKey: ["role", tenant, role.name] });
        await navigate({ to: "/t/$tenant/roles/$roleName", params: { tenant, roleName: saved.name }, replace: true });
      }
    },
  });
  return (
    <Card>
      <CardHeader>
        <CardTitle>
          <h2>Edit role</h2>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <RoleForm
          initial={valuesFromRole(role)}
          submitLabel="Save changes"
          pending={update.isPending}
          error={update.error}
          onSubmit={(values) => update.mutate(values)}
          status={status}
        />
      </CardContent>
    </Card>
  );
}

function DeleteRole({ role }: { role: RoleDto }) {
  const tenant = useTenant();
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const remove = useMutation({
    mutationFn: async () => {
      await api.DELETE("/api/admin/v1/tenants/{slug}/roles/{name}", {
        params: { path: { slug: tenant, name: role.name } },
      });
    },
    onSuccess: async () => {
      queryClient.removeQueries({ queryKey: ["role", tenant, role.name] });
      await queryClient.invalidateQueries({ queryKey: ["roles", tenant] });
      await queryClient.invalidateQueries({ queryKey: ["user-roles", tenant] });
      await navigate({ to: "/t/$tenant/roles", params: { tenant } });
    },
  });
  // The last-administrator conflict gets its explanation; other refusals the dialog's problem alert.
  const lastAdmin = isLastAdministrator(remove.error);
  return (
    <DangerZone
      title="Delete this role"
      description={
        <div className="space-y-3">
          <p>
            Removes the role <code>{role.name}</code> and every assignment of it. Tokens issued from now on no longer
            carry it. This cannot be undone.
          </p>
          {lastAdmin ? <RoleProblem error={remove.error} /> : null}
        </div>
      }
      confirmText={role.name}
      actionLabel="Delete role"
      onConfirm={() => remove.mutate()}
      pending={remove.isPending}
      error={lastAdmin ? null : remove.error}
    />
  );
}

function RolePage() {
  const tenant = useTenant();
  const { roleName } = Route.useParams();
  const query = useQuery({
    queryKey: ["role", tenant, roleName],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/roles/{name}", {
          params: { path: { slug: tenant, name: roleName } },
          signal,
        }),
      ),
  });

  const name = query.data?.name ?? roleName;
  if (isNotFound(query.error)) {
    return <NotFound kind="role" tenant={tenant} list={{ label: labelFor("/t/$tenant/roles", tenant) || "Roles", to: "/t/$tenant/roles" }} />;
  }
  return (
    <section className="space-y-4">
      <PageHeader
        title={name}
        tenant={tenant}
        crumbs={[{ label: labelFor("/t/$tenant/roles", tenant) || "Roles", to: "/t/$tenant/roles", params: { tenant } }, { label: name }]}
        description={query.data?.description || undefined}
      />
      {query.isPending ? (
        <div role="status" aria-label="Loading role" className="space-y-2">
          <Skeleton className="h-6 w-1/2" />
          <Skeleton className="h-6 w-2/3" />
        </div>
      ) : query.isError ? (
        <ProblemAlert error={query.error} />
      ) : (
        <>
          <EditRole role={query.data} />
          <Holders role={query.data} />
          <DeleteRole role={query.data} />
        </>
      )}
    </section>
  );
}

export const Route = createFileRoute("/t/$tenant/roles/$roleName")({ component: RolePage });
