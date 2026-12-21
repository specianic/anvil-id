import { useMutation, useQueryClient } from "@tanstack/react-query";
import { createFileRoute, useNavigate } from "@tanstack/react-router";
import { api, unwrap } from "@/api/client";
import { PageHeader } from "@/components/PageHeader";
import { NEW_ROLE, RoleForm, type RoleFormValues } from "@/components/RoleForm";
import { labelFor, useTenant } from "@/lib/tenant";

function NewRolePage() {
  const tenant = useTenant();
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const create = useMutation({
    mutationFn: async (values: RoleFormValues) =>
      unwrap(
        await api.POST("/api/admin/v1/tenants/{slug}/roles", {
          params: { path: { slug: tenant } },
          body: { name: values.name, description: values.description, permissions: values.permissions },
        }),
      ),
    onSuccess: async (role) => {
      queryClient.setQueryData(["role", tenant, role.name], role);
      await queryClient.invalidateQueries({ queryKey: ["roles", tenant] });
      await navigate({ to: "/t/$tenant/roles/$roleName", params: { tenant, roleName: role.name } });
    },
  });

  return (
    <section className="space-y-4">
      <PageHeader
        title="Create role"
        tenant={tenant}
        crumbs={[{ label: labelFor("/t/$tenant/roles", tenant) || "Roles", to: "/t/$tenant/roles", params: { tenant } }, { label: "Create role" }]}
        description="A named set of permissions. You assign it to users after creating it."
      />
      <RoleForm
        initial={NEW_ROLE}
        submitLabel="Create role"
        pending={create.isPending}
        error={create.error}
        onSubmit={(values) => create.mutate(values)}
        cancel={{ to: "/t/$tenant/roles", params: { tenant } }}
      />
    </section>
  );
}

export const Route = createFileRoute("/t/$tenant/roles/new")({ component: NewRolePage });
