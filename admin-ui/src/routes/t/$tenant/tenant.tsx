// Tenant settings: the tenant's identity (display name and custom host, editable; the slug,
// read-only) and deleting the tenant in the Danger zone (C-M13). The slug is immutable; `system` and
// `default` are part of the installation and cannot be deleted (the API answers 403), the page says
// so instead. Saving sends only what changed (`UpdateTenant`; `host: null` clears the host). A host
// change moves the tenant's issuer, so it asks first.
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { createFileRoute, useNavigate } from "@tanstack/react-router";
import { type FormEvent, useState } from "react";
import { api, unwrap } from "@/api/client";
import type { components } from "@/api/schema";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { CopyField } from "@/components/CopyField";
import { DangerZone } from "@/components/DangerZone";
import { FormActions } from "@/components/FormActions";
import { PageHeader } from "@/components/PageHeader";
import { StatusBadge } from "@/components/StatusBadge";
import { ProblemAlert } from "@/components/ProblemAlert";
import { UnsavedChangesGuard } from "@/components/UnsavedChangesGuard";
import { type FieldErrors, TextField, fieldErrors } from "@/components/form";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { useFormState } from "@/lib/formState";
import { UNDELETABLE_TENANTS, forgetTenant, labelFor, tenantQueryKey, useTenant, useTenantView } from "@/lib/tenant";
import { useUnsavedChanges } from "@/lib/unsaved";

type TenantView = components["schemas"]["TenantView"];
type UpdateTenant = components["schemas"]["UpdateTenant"];

interface IdentityValues {
  displayName: string;
  host: string;
}

const identityValues = (t: TenantView): IdentityValues => ({ displayName: t.display_name, host: t.host ?? "" });

/** Only the changed fields; an empty host clears it (`null`). */
function identityPatch(saved: IdentityValues, values: IdentityValues): UpdateTenant {
  const patch: UpdateTenant = {};
  const name = values.displayName.trim();
  if (name !== saved.displayName) patch.display_name = name;
  const host = values.host.trim().toLowerCase();
  if (host !== saved.host) patch.host = host === "" ? null : host;
  return patch;
}

/** Display name and custom host (editable) and the slug (read-only) of the tenant. */
function TenantIdentity({ tenant }: { tenant: TenantView }) {
  const queryClient = useQueryClient();
  const saved = identityValues(tenant);
  const form = useFormState<IdentityValues>(saved);
  const { values, setValues } = form;
  const [status, setStatus] = useState<string | null>(null);
  const [local, setLocal] = useState<FieldErrors>({});
  const [confirmHost, setConfirmHost] = useState(false);

  const save = useMutation({
    mutationFn: async (body: UpdateTenant) =>
      unwrap(await api.PATCH("/api/admin/v1/tenants/{slug}", { params: { path: { slug: tenant.slug } }, body })),
    onMutate: () => setStatus(null),
    onSuccess: async (updated) => {
      setConfirmHost(false);
      queryClient.setQueryData(tenantQueryKey(tenant.slug), updated);
      setStatus("Tenant saved.");
      await queryClient.invalidateQueries({ queryKey: ["tenants"] });
      await queryClient.invalidateQueries({ queryKey: ["tenant"] });
    },
    onError: () => setConfirmHost(false),
  });
  const blocker = useUnsavedChanges(form.isDirty && !save.isPending);

  const patch = identityPatch(saved, values);
  const hostChanges = "host" in patch;
  const api422 = fieldErrors(save.error);
  const errors: FieldErrors = { ...api422, ...local };
  const otherError = save.error && !("display_name" in api422 || "host" in api422) ? save.error : null;

  const run = () => {
    form.markSubmitted();
    save.mutate(patch);
  };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const errs: FieldErrors = {};
    if (!values.displayName.trim()) errs.display_name = [{ message: "Enter a display name." }];
    setLocal(errs);
    if (Object.keys(errs).length > 0) return;
    if (Object.keys(patch).length === 0) {
      setStatus("Nothing changed.");
      return;
    }
    if (hostChanges) {
      save.reset();
      setConfirmHost(true);
      return;
    }
    run();
  };

  const newHost = values.host.trim().toLowerCase();

  return (
    <Card>
      <CardHeader>
        <CardTitle>
          <h2>Tenant</h2>
        </CardTitle>
      </CardHeader>
      <CardContent>
        <UnsavedChangesGuard blocker={blocker} />
        <form className="max-w-xl space-y-4" onSubmit={submit} noValidate data-testid="tenant-identity-form">
          {otherError && !confirmHost ? <ProblemAlert error={otherError} /> : null}
          <TextField
            label="Display name"
            name="display_name"
            value={values.displayName}
            onChange={(e) => setValues((v) => ({ ...v, displayName: e.target.value }))}
            hint="Shown in the console and on this tenant's sign-in pages."
            errors={errors.display_name}
            autoComplete="off"
            data-testid="tenant-display-name"
          />
          <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[max-content_1fr]">
            <dt className="text-muted-foreground">URL name</dt>
            <dd>
              <code data-testid="tenant-slug">{tenant.slug}</code>{" "}
              <span className="text-muted-foreground">(used in its URLs; cannot be changed)</span>
            </dd>
          </dl>
          <TextField
            label="Custom host"
            name="host"
            optional
            value={values.host}
            placeholder="login.example.com"
            onChange={(e) => setValues((v) => ({ ...v, host: e.target.value }))}
            hint={
              <>
                Serve this tenant on a domain of its own instead of under <code>/t/{tenant.slug}</code>. Point the
                domain's DNS (and TLS) at this AnvilID server; requests for that host then reach this tenant, and its
                issuer becomes the host. A host name with an optional port, without <code>https://</code> or a path.
                Empty: no custom host.
              </>
            }
            errors={errors.host}
            autoComplete="off"
            spellCheck={false}
            data-testid="tenant-host"
          />
          <CopyField label="Issuer" value={tenant.issuer} mono />
          {hostChanges && (
            <p className="text-sm" role="note" data-testid="tenant-host-warning">
              Changing the host changes this tenant's issuer. Apps that check the issuer or use the old discovery
              URL must be updated, and tokens issued so far no longer match the new issuer.
            </p>
          )}
          <FormActions
            submitLabel="Save changes"
            pending={save.isPending}
            status={{ message: status }}
            testId="save-tenant"
          />
        </form>
        <ConfirmDialog
          open={confirmHost}
          title="Change the tenant's host?"
          description={
            <div className="space-y-2" data-testid="tenant-host-confirm">
              <p>
                {newHost === "" ? (
                  <>
                    The custom host <code>{saved.host}</code> is removed. The tenant is served under{" "}
                    <code>/t/{tenant.slug}</code> again.
                  </>
                ) : (
                  <>
                    The tenant is served at <code>{newHost}</code>.
                  </>
                )}
              </p>
              <p>
                Its issuer changes, so apps configured with the current issuer (<code>{tenant.issuer}</code>) must be
                updated.
              </p>
            </div>
          }
          confirmLabel="Change host"
          onConfirm={run}
          onCancel={() => {
            save.reset();
            setConfirmHost(false);
          }}
          pending={save.isPending}
          error={confirmHost ? save.error : null}
        />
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
