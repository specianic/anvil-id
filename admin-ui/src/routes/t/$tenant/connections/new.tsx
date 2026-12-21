// New upstream connection, guided: what a connection does, the provider picker (the shared choice
// cards), what the admin needs from that provider, then the form with the callback URL first. A card
// points to enterprise SSO for one customer, which lives under Organizations.
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Link, createFileRoute, useNavigate } from "@tanstack/react-router";
import { Building2 } from "lucide-react";
import { useRef, useState } from "react";
import { api, unwrap } from "@/api/client";
import { labelFor, useTenant } from "@/lib/tenant";
import {
  ConnectionForm,
  type ConnectionFormValues,
  type ConnectionKind,
  ConnectionKindPicker,
  ConnectionNeeds,
  KIND_LABELS,
  createBody,
  newConnectionValues,
} from "@/components/ConnectionForm";
import { PageHeader } from "@/components/PageHeader";

function EnterpriseSsoCard({ tenant }: { tenant: string }) {
  return (
    <aside
      aria-labelledby="enterprise-sso-heading"
      className="flex gap-3 rounded-md border p-4 text-sm"
      data-testid="connection-enterprise-sso"
    >
      <Building2 aria-hidden="true" className="text-muted-foreground mt-0.5 size-5 shrink-0" />
      <div className="space-y-1">
        <h2 id="enterprise-sso-heading" className="font-semibold">
          Enterprise SSO for one customer?
        </h2>
        <p className="text-muted-foreground">
          A customer's own identity provider (SAML or OpenID Connect) belongs to that customer's organization, so only
          its members sign in with it. Set it up under{" "}
          <Link
            to="/t/$tenant/organizations"
            params={{ tenant }}
            className="text-link underline underline-offset-4 focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none"
          >
            Organizations → SSO
          </Link>
          .
        </p>
      </div>
    </aside>
  );
}

function NewConnectionPage() {
  const tenant = useTenant();
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const [kind, setKind] = useState<ConnectionKind | null>(null);
  // The secret is handed to the request through a ref, not the mutation variables, so it does not
  // stay in the query client's mutation cache after the submit.
  const secretRef = useRef<string | null>(null);
  const listLabel = labelFor("/t/$tenant/connections", tenant);

  const create = useMutation({
    mutationFn: async (values: ConnectionFormValues) => {
      const secret = secretRef.current;
      secretRef.current = null;
      return unwrap(
        await api.POST("/api/admin/v1/tenants/{slug}/connections", {
          params: { path: { slug: tenant } },
          body: createBody(values, secret),
        }),
      );
    },
    onSuccess: async (created) => {
      queryClient.setQueryData(["connection", tenant, created.id], created);
      await queryClient.invalidateQueries({ queryKey: ["connections"] });
      await navigate({ to: "/t/$tenant/connections/$connectionId", params: { tenant, connectionId: created.id } });
    },
  });

  return (
    <section className="space-y-6">
      <PageHeader
        title="Create connection"
        tenant={tenant}
        crumbs={[
          { label: listLabel, to: "/t/$tenant/connections", params: { tenant } },
          { label: "Create connection" },
        ]}
        description="Let users sign in with an account they already have. Choose the provider, register the callback URL there, paste the client ID and secret here, then enable the connection."
      />
      <EnterpriseSsoCard tenant={tenant} />
      <ConnectionKindPicker
        value={kind}
        onChange={(next) => {
          create.reset();
          setKind(next);
        }}
      />
      {kind && (
        <>
          <ConnectionNeeds kind={kind} />
          <p className="text-muted-foreground text-sm">
            The connection is saved disabled. Register the callback URL at {KIND_LABELS[kind]}, then enable the
            connection on its page.
          </p>
          <ConnectionForm
            // A new kind starts from that kind's defaults.
            key={kind}
            mode="create"
            initial={newConnectionValues(kind)}
            submitLabel="Create connection"
            pending={create.isPending}
            error={create.error}
            cancel={{ to: "/t/$tenant/connections", params: { tenant } }}
            onSubmit={(values, secret) => {
              secretRef.current = secret;
              create.mutate(values);
            }}
          />
        </>
      )}
    </section>
  );
}

export const Route = createFileRoute("/t/$tenant/connections/new")({ component: NewConnectionPage });
