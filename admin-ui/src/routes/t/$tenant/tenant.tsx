// Tenant settings: the tenant's identity (display name and slug, read-only here) and deleting the
// tenant in the Danger zone (C-M13). The slug is immutable; `system` and `default` are part of the
// installation and cannot be deleted (the API answers 403), the page says so instead.
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { createFileRoute, useNavigate } from "@tanstack/react-router";
import { api } from "@/api/client";
import type { components } from "@/api/schema";
import { DangerZone } from "@/components/DangerZone";
import { PageHeader } from "@/components/PageHeader";
import { StatusBadge } from "@/components/StatusBadge";
import { ProblemAlert } from "@/components/ProblemAlert";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { UNDELETABLE_TENANTS, forgetTenant, labelFor, tenantQueryKey, useTenant, useTenantView } from "@/lib/tenant";

type TenantView = components["schemas"]["TenantView"];

/** Display name and slug of the tenant. */
function TenantIdentity({ tenant }: { tenant: TenantView }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>
          <h2>Tenant</h2>
        </CardTitle>
      </CardHeader>
      <CardContent>
        <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[max-content_1fr]">
          <dt className="text-muted-foreground">Display name</dt>
          <dd data-testid="tenant-display-name">{tenant.display_name}</dd>
          <dt className="text-muted-foreground">URL name</dt>
          <dd>
            <code data-testid="tenant-slug">{tenant.slug}</code>{" "}
            <span className="text-muted-foreground">(the slug, used in URLs; cannot be changed)</span>
          </dd>
        </dl>
      </CardContent>
    </Card>
  );
}

/** Deleting the tenant removes all its data. `system` and `default` cannot be deleted (the API answers 403). */
function DeleteTenant({ tenant }: { tenant: TenantView }) {
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const remove = useMutation({
    mutationFn: async () => {
      await api.DELETE("/api/admin/v1/tenants/{slug}", { params: { path: { slug: tenant.slug } } });
    },
    onSuccess: async () => {
      forgetTenant(tenant.slug);
      await navigate({ to: "/tenants" });
      queryClient.removeQueries({ queryKey: tenantQueryKey(tenant.slug) });
      await queryClient.invalidateQueries({ queryKey: ["tenants"] });
    },
  });

  if (UNDELETABLE_TENANTS.includes(tenant.slug)) {
    return (
      <div className="flex flex-wrap items-center gap-2 rounded-md border p-4 text-sm" data-testid="tenant-undeletable">
        <StatusBadge tone="neutral">Not deletable</StatusBadge>
        <p className="text-muted-foreground">
          The <code>{tenant.slug}</code> tenant is part of the installation and cannot be deleted.
        </p>
      </div>
    );
  }
  return (
    <DangerZone
      title="Delete this tenant"
      description={
        <p>
          Deletes <code>{tenant.slug}</code> with all its users, clients, connections, sessions and keys. Relying
          parties of this tenant stop working. This cannot be undone.
        </p>
      }
      confirmText={tenant.slug}
      actionLabel="Delete tenant"
      onConfirm={() => remove.mutate()}
      pending={remove.isPending}
      error={remove.error}
    />
  );
}

function TenantSettingsPage() {
  const tenant = useTenant();
  const query = useTenantView(tenant);

  return (
    <div className="space-y-4">
      <PageHeader
        title={labelFor("/t/$tenant/tenant", tenant)}
        tenant={tenant}
        crumbs={[
          { label: "Overview", to: "/t/$tenant", params: { tenant } },
          { label: labelFor("/t/$tenant/tenant", tenant) },
        ]}
        description="The tenant's name and address, and deleting it."
      />
      {query.isPending ? (
        <div role="status" aria-label="Loading tenant settings" className="space-y-2">
          <Skeleton className="h-6 w-1/2" />
          <Skeleton className="h-6 w-2/3" />
        </div>
      ) : query.isError ? (
        <ProblemAlert error={query.error} />
      ) : (
        <>
          <TenantIdentity tenant={query.data} />
          <DeleteTenant tenant={query.data} />
        </>
      )}
    </div>
  );
}

export const Route = createFileRoute("/t/$tenant/tenant")({ component: TenantSettingsPage });
