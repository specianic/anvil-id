// Create an admin API client (system tenant only): a name and the scopes, picked as Full
// administration, Read only or individual scopes from the list generated from the OpenAPI document.
// The client is always confidential, client_secret_basic, client_credentials only, without redirect
// URIs. The secret is shown once and kept only in this page's state (never in the query or mutation
// cache, never in the URL); leaving the page loses it.
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Link, createFileRoute } from "@tanstack/react-router";
import { type FormEvent, useId, useState } from "react";
import { api, unwrap } from "@/api/client";
import { ADMIN_SCOPES } from "@/api/admin-scopes.gen";
import { ADMIN_WRITE_HINT, TokenRequest, apiClientsCrumbs, useCanWriteAdminClients } from "@/components/AdminApiClient";
import { ChoiceCardGroup } from "@/components/ChoiceCard";
import { CopyField } from "@/components/CopyField";
import { FormActions } from "@/components/FormActions";
import { PageHeader } from "@/components/PageHeader";
import { ProblemAlert } from "@/components/ProblemAlert";
import { Checkbox, TextField, fieldErrors } from "@/components/form";
import { OneTimeSecret } from "@/components/WebhookForm";
import { SYSTEM_TENANT, useTenant } from "@/lib/tenant";

const linkClass =
  "text-sm underline-offset-4 hover:underline focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none";

type Preset = "full" | "read" | "custom";

const PRESETS: readonly { id: Preset; title: string; description: string; scopes: readonly string[] }[] = [
  {
    id: "full",
    title: "Full administration",
    description: "admin:read admin:write. Reads and changes everything: a full system administrator.",
    scopes: ["admin:read", "admin:write"],
  },
  {
    id: "read",
    title: "Read only",
    description: "admin:read. Reads everything, changes nothing. Does not include user exports.",
    scopes: ["admin:read"],
  },
  {
    id: "custom",
    title: "Choose scopes",
    description: "Pick individual admin scopes for a script that needs only part of the admin API.",
    scopes: [],
  },
];

function ScopeChecklist({ value, onChange }: { value: readonly string[]; onChange: (next: string[]) => void }) {
  return (
    <fieldset className="space-y-2" data-testid="api-client-scope-list">
      <legend className="text-sm font-medium">Scopes</legend>
      {ADMIN_SCOPES.map((scope) => {
        const id = `scope-${scope.name.replace(/:/g, "-")}`;
        return (
          <div key={scope.name} className="flex items-start gap-2">
            <Checkbox
              id={id}
              className="mt-0.5"
              checked={value.includes(scope.name)}
              onChange={(e) =>
                onChange(e.target.checked ? [...value, scope.name] : value.filter((s) => s !== scope.name))
              }
              aria-describedby={`${id}-description`}
            />
            <label htmlFor={id} className="text-sm">
              <code className="font-medium">{scope.name}</code>
              <span id={`${id}-description`} className="text-muted-foreground block text-xs">
                {scope.description}
              </span>
            </label>
          </div>
        );
      })}
    </fieldset>
  );
}

function NewApiClientPage() {
  const tenant = useTenant();
  if (tenant !== SYSTEM_TENANT) {
    return (
      <section className="space-y-4">
        <PageHeader title="New admin API client" tenant={tenant} />
        <p className="text-sm" data-testid="api-clients-not-available">
          Admin API clients live in the system tenant.{" "}
          <Link to="/t/$tenant/api-clients" params={{ tenant: SYSTEM_TENANT }} className="underline underline-offset-4">
            Open Admin API access in the system tenant
          </Link>
          .
        </p>
      </section>
    );
  }
  return <CreateApiClient />;
}

function CreateApiClient() {
  const queryClient = useQueryClient();
  const canWrite = useCanWriteAdminClients();
  const hintId = useId();
  const [name, setName] = useState("");
  const [preset, setPreset] = useState<Preset>("full");
  const [custom, setCustom] = useState<string[]>([]);
  // The secret goes to component state only; the cached mutation result is the client without it.
  const [secret, setSecret] = useState<string | null>(null);
  // Custom scopes in the generated (sorted) order, so the request and the audit log read the same.
  const scopes =
    preset === "custom"
      ? ADMIN_SCOPES.map((s) => s.name).filter((s) => custom.includes(s))
      : (PRESETS.find((p) => p.id === preset)?.scopes ?? []);

  const create = useMutation({
    mutationFn: async (chosen: readonly string[]) => {
      const { client_secret, ...client } = unwrap(
        await api.POST("/api/admin/v1/tenants/{slug}/clients", {
          params: { path: { slug: SYSTEM_TENANT } },
          body: {
            name: name.trim(),
            client_type: "confidential",
            auth_method: "client_secret_basic",
            grant_types: ["client_credentials"],
            redirect_uris: [],
            scopes: [...chosen],
          },
        }),
      );
      setSecret(client_secret ?? null);
      return client;
    },
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["clients"] });
    },
  });

  const errors = fieldErrors(create.error);
  const noScopes = scopes.length === 0;
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (noScopes || !canWrite) return;
    create.mutate(scopes);
  };
  const created = create.data;

  return (
    <section className="space-y-4">
      <PageHeader
        title={created ? "Admin API client created" : "New admin API client"}
        tenant={SYSTEM_TENANT}
        crumbs={apiClientsCrumbs(created ? "Admin API client created" : "New admin API client")}
      />
      {created ? (
        <div className="max-w-3xl space-y-4">
          <p className="text-sm">
            Client <code data-testid="created-api-client-id">{created.client_id}</code> created with{" "}
            <code>{created.scopes.join(" ")}</code>.
          </p>
          <CopyField label="Client ID" value={created.client_id} mono />
          {secret ? (
            <OneTimeSecret
              title="Copy the client secret now. It is not shown again."
              label="Client secret"
              value={secret}
              testId="created-api-client-secret"
              onDone={() => setSecret(null)}
            >
              <p>The secret is shown only now. Store it in your CI secret store.</p>
            </OneTimeSecret>
          ) : (
            <p className="text-muted-foreground text-sm" data-testid="created-api-client-secret-gone">
              The secret is no longer shown. Rotate it in Admin API access if it was lost.
            </p>
          )}
          <TokenRequest clientId={created.client_id} scopes={created.scopes} />
          <div className="flex gap-4">
            <Link to="/t/$tenant/api-clients" params={{ tenant: SYSTEM_TENANT }} className={linkClass}>
              Back to Admin API access
            </Link>
          </div>
        </div>
      ) : (
        <form onSubmit={submit} noValidate className="max-w-3xl space-y-5" data-testid="api-client-form">
          <p className="text-muted-foreground text-sm">
            The client is confidential and gets tokens with the <code>client_credentials</code> grant and its secret
            (HTTP Basic). It has no redirect URIs and cannot sign users in.
          </p>
          <TextField
            label="Name"
            name="name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            hint="Shown in the console and the audit log, for example the CI job that uses it."
            errors={errors.name}
            required
            data-testid="api-client-name"
          />
          <ChoiceCardGroup
            legend="Access"
            name="preset"
            value={preset}
            onChange={setPreset}
            choices={PRESETS.map((p) => ({
              value: p.id,
              title: p.title,
              description: p.description,
              testId: `api-client-preset-${p.id}`,
            }))}
          />
          {preset === "custom" ? <ScopeChecklist value={custom} onChange={setCustom} /> : null}
          {errors.scopes?.length ? (
            <ul className="text-destructive space-y-0.5 text-sm" data-field-error>
              {errors.scopes.map((e) => (
                <li key={e.message}>{e.message}</li>
              ))}
            </ul>
          ) : null}
          {create.error ? <ProblemAlert error={create.error} /> : null}
          <div className="space-y-1">
            <FormActions
              submitLabel="Create admin API client"
              pending={create.isPending}
              disabled={noScopes || !canWrite}
              cancel={{ to: "/t/$tenant/api-clients", params: { tenant: SYSTEM_TENANT } }}
              testId="api-client-submit"
              describedBy={!canWrite || noScopes ? hintId : undefined}
            />
            {!canWrite || noScopes ? (
              <p id={hintId} className="text-muted-foreground text-xs" data-testid="api-client-submit-hint">
                {!canWrite ? ADMIN_WRITE_HINT : "Choose at least one scope."}
              </p>
            ) : null}
          </div>
        </form>
      )}
    </section>
  );
}

export const Route = createFileRoute("/t/$tenant/api-clients/new")({ component: NewApiClientPage });
