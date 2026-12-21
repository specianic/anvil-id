import { useMutation, useQueryClient } from "@tanstack/react-query";
import { createFileRoute, useNavigate } from "@tanstack/react-router";
import { api, unwrap } from "@/api/client";
import { NEW_ORG, OrgForm, type OrgFormValues, createOrgBody } from "@/components/OrgForm";
import { PageHeader } from "@/components/PageHeader";
import { useTenant } from "@/lib/tenant";

function NewOrganizationPage() {
  const tenant = useTenant();
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const create = useMutation({
    mutationFn: async (values: OrgFormValues) =>
      unwrap(
        await api.POST("/api/admin/v1/tenants/{slug}/organizations", {
          params: { path: { slug: tenant } },
          body: createOrgBody(values),
        }),
      ),
    onSuccess: async (org) => {
      queryClient.setQueryData(["organization", tenant, org.id], org);
      await queryClient.invalidateQueries({
        queryKey: ["organizations", tenant],
      });
      await navigate({
        to: "/t/$tenant/organizations/$orgId",
        params: { tenant, orgId: org.id },
      });
    },
  });

  return (
    <div className="space-y-4">
      <PageHeader
        title="Create organization"
        tenant={tenant}
        crumbs={[
          {
            label: "Organizations",
            to: "/t/$tenant/organizations",
            params: { tenant },
          },
          { label: "Create organization" },
        ]}
        description="A business customer of your application. Members, roles, SSO and branding are set up once it exists."
      />
      <OrgForm
        initial={NEW_ORG}
        submitLabel="Create organization"
        pending={create.isPending}
        error={create.error}
        onSubmit={(values) => create.mutate(values)}
        cancel={{ to: "/t/$tenant/organizations", params: { tenant } }}
      />
    </div>
  );
}

export const Route = createFileRoute("/t/$tenant/organizations/new")({
  component: NewOrganizationPage,
});
