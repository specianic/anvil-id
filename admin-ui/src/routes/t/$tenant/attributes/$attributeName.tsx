// One attribute definition: replace it (PUT) or delete it in the Danger zone (the name typed to confirm). Stored user values are kept when the
// schema changes or the definition is deleted; values that no longer validate are left out of tokens.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createFileRoute, useNavigate } from "@tanstack/react-router";
import { useState } from "react";
import { api, unwrap } from "@/api/client";
import {
  type AttributeBody,
  type AttributeDefinition,
  AttributeForm,
  valuesFromDefinition,
} from "@/components/AttributeForm";
import { DangerZone } from "@/components/DangerZone";
import { PageHeader } from "@/components/PageHeader";
import { NotFound, isNotFound } from "@/components/NotFound";
import { ProblemAlert } from "@/components/ProblemAlert";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { labelFor, useTenant } from "@/lib/tenant";

function EditAttribute({ definition }: { definition: AttributeDefinition }) {
  const tenant = useTenant();
  const queryClient = useQueryClient();
  const [status, setStatus] = useState<string | null>(null);
  const save = useMutation({
    mutationFn: async (body: AttributeBody) =>
      unwrap(
        await api.PUT("/api/admin/v1/tenants/{slug}/attributes/{name}", {
          params: { path: { slug: tenant, name: definition.name } },
          body,
        }),
      ),
    onMutate: () => setStatus(null),
    onSuccess: async (saved) => {
      queryClient.setQueryData(["attribute", tenant, saved.name], saved);
      setStatus("Attribute saved.");
      await queryClient.invalidateQueries({ queryKey: ["attributes", tenant] });
    },
  });
  return (
    <Card>
      <CardHeader>
        <CardTitle>
          <h2>Definition</h2>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <AttributeForm
          mode="edit"
          initial={valuesFromDefinition(definition)}
          submitLabel="Save changes"
          pending={save.isPending}
          error={save.error}
          onSubmit={(_name, body) => save.mutate(body)}
          status={status}
        />
      </CardContent>
    </Card>
  );
}

function DeleteAttribute({ definition }: { definition: AttributeDefinition }) {
  const tenant = useTenant();
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const remove = useMutation({
    mutationFn: async () => {
      await api.DELETE("/api/admin/v1/tenants/{slug}/attributes/{name}", {
        params: { path: { slug: tenant, name: definition.name } },
      });
    },
    onSuccess: async () => {
      queryClient.removeQueries({ queryKey: ["attribute", tenant, definition.name] });
      await queryClient.invalidateQueries({ queryKey: ["attributes", tenant] });
      await navigate({ to: "/t/$tenant/attributes", params: { tenant } });
    },
  });
  return (
    <DangerZone
      title="Delete this attribute"
      description={
        <p>
          Removes the definition of <code>{definition.name}</code>. Users' stored values are kept (shown as values
          without a definition) but no longer validated or put into tokens.
        </p>
      }
      confirmText={definition.name}
      actionLabel="Delete attribute"
      onConfirm={() => remove.mutate()}
      pending={remove.isPending}
      error={remove.error}
    />
  );
}

function AttributePage() {
  const tenant = useTenant();
  const { attributeName } = Route.useParams();
  const query = useQuery({
    queryKey: ["attribute", tenant, attributeName],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/attributes/{name}", {
          params: { path: { slug: tenant, name: attributeName } },
          signal,
        }),
      ),
  });
  if (isNotFound(query.error)) {
    return <NotFound kind="attribute" tenant={tenant} list={{ label: labelFor("/t/$tenant/attributes", tenant) || "Attributes", to: "/t/$tenant/attributes" }} />;
  }
  return (
    <section className="space-y-4">
      <PageHeader
        title={attributeName}
        tenant={tenant}
        crumbs={[
          { label: labelFor("/t/$tenant/attributes", tenant) || "Attributes", to: "/t/$tenant/attributes", params: { tenant } },
          { label: attributeName },
        ]}
      />
      {query.isPending ? (
        <div role="status" aria-label="Loading attribute" className="space-y-2">
          <Skeleton className="h-6 w-1/2" />
          <Skeleton className="h-6 w-2/3" />
        </div>
      ) : query.isError ? (
        <ProblemAlert error={query.error} />
      ) : (
        <>
          <EditAttribute definition={query.data} />
          <DeleteAttribute definition={query.data} />
        </>
      )}
    </section>
  );
}

export const Route = createFileRoute("/t/$tenant/attributes/$attributeName")({ component: AttributePage });
