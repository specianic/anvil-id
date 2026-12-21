// One role: edit name, description and permissions, see who holds it, assign it to a user by exact
// email (GET users?email= + PUT users/{id}/roles/{name}, the same operation as the user's Roles tab),
// delete it in the Danger zone. Removing an assignment stays on the user's Roles tab (it carries the
// own-administrator warning). Changes that would leave the system tenant without an administrator
// are refused (409) and explained.
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, createFileRoute, useNavigate } from "@tanstack/react-router";
import { createColumnHelper } from "@tanstack/react-table";
import { type FormEvent, useMemo, useState } from "react";
import { type UserView, api, unwrap } from "@/api/client";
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

function holderColumns(tenant: string) {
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
  ]);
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
  const columns = useMemo(() => holderColumns(tenant), [tenant]);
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
        <p className="text-muted-foreground text-xs">To remove the role from someone, open the user and use the Roles tab.</p>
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
