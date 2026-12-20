// Create a webhook endpoint. The server generates the signing secret; it is shown once here and
// kept only in this page's state (the mutation result holds the endpoint without the secret).
// After the create the page becomes a "created" step: the secret, a signature verification snippet
// (docs/WEBHOOKS.md) and "Send test event" (POST …/webhooks/{id}/test) with its delivery inline.
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Link, createFileRoute } from "@tanstack/react-router";
import { useState } from "react";
import { api, unwrap } from "@/api/client";
import { CodeBlock } from "@/components/CodeBlock";
import { DeliveryLog, deliveriesQueryKey } from "@/components/DeliveryLog";
import { PageHeader } from "@/components/PageHeader";
import { ProblemAlert } from "@/components/ProblemAlert";
import {
  NEW_WEBHOOK,
  OneTimeSecret,
  SIGNATURE_VERIFICATION_SNIPPET,
  type WebhookEndpoint,
  WebhookForm,
  type WebhookFormValues,
} from "@/components/WebhookForm";
import { StatusMessage } from "@/components/form";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { useTenant } from "@/lib/tenant";

const linkClass =
  "text-sm underline-offset-4 hover:underline focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none";

function CreatedStep({
  endpoint,
  secret,
  onSecretStored,
}: {
  endpoint: WebhookEndpoint;
  secret: string | null;
  onSecretStored: () => void;
}) {
  const tenant = useTenant();
  const queryClient = useQueryClient();
  const test = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.POST("/api/admin/v1/tenants/{slug}/webhooks/{id}/test", {
          params: { path: { slug: tenant, id: endpoint.id } },
        }),
      ),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: deliveriesQueryKey(tenant, endpoint.id) });
    },
  });

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle>
            <h2>1. Store the signing secret</h2>
          </CardTitle>
        </CardHeader>
        <CardContent>
          {secret ? (
            <OneTimeSecret
              title="Copy the signing secret now. It is not shown again."
              label="Signing secret"
              value={secret}
              testId="webhook-secret"
              onDone={onSecretStored}
            >
              <p className="text-muted-foreground">
                Verify each delivery's <code>webhook-signature</code> header with it (Standard Webhooks).
              </p>
            </OneTimeSecret>
          ) : (
            <p role="status" className="text-sm">
              The secret is no longer shown. Rotate it on the endpoint page if it was lost.
            </p>
          )}
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>
            <h2>2. Verify signatures in your receiver</h2>
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3 text-sm">
          <p className="text-muted-foreground">
            Read the raw request body before parsing it, then check the signature with the secret. Node.js,
            no dependencies:
          </p>
          <CodeBlock label="verify-webhook.js" code={SIGNATURE_VERIFICATION_SNIPPET} testId="webhook-verify-snippet" />
          <p className="text-muted-foreground">
            Deliveries are at least once: deduplicate on the <code>webhook-id</code> header.
          </p>
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>
            <h2>3. Send a test event</h2>
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <p className="text-muted-foreground text-sm">
            A <code>test</code> event is sent to {endpoint.url}, whatever the endpoint subscribes to.
          </p>
          <Button onClick={() => test.mutate()} disabled={test.isPending} aria-busy={test.isPending || undefined} data-testid="send-webhook-test">
            Send test event
          </Button>
          {test.error ? <ProblemAlert error={test.error} /> : null}
          <StatusMessage message={test.isSuccess ? "Test event queued. Its delivery appears below." : null} />
          {test.isSuccess && <DeliveryLog tenant={tenant} endpointId={endpoint.id} />}
        </CardContent>
      </Card>
      <div className="flex flex-wrap gap-4">
        <Link
          to="/t/$tenant/webhooks/$webhookId"
          params={{ tenant, webhookId: endpoint.id }}
          className={linkClass}
          data-testid="open-webhook"
        >
          Open {endpoint.name}
        </Link>
        <Link to="/t/$tenant/webhooks" params={{ tenant }} className={linkClass}>
          Back to webhooks
        </Link>
      </div>
    </div>
  );
}

function NewWebhookPage() {
  const tenant = useTenant();
  const queryClient = useQueryClient();
  const [secret, setSecret] = useState<string | null>(null);
  const create = useMutation({
    mutationFn: async (values: WebhookFormValues) => {
      const created = unwrap(
        await api.POST("/api/admin/v1/tenants/{slug}/webhooks", {
          params: { path: { slug: tenant } },
          body: { name: values.name, url: values.url, events: values.events, enabled: values.enabled },
        }),
      );
      // The secret goes to component state only; the cached mutation result is the endpoint.
      setSecret(created.secret);
      return created.endpoint;
    },
    onSuccess: async (endpoint) => {
      queryClient.setQueryData(["webhook", tenant, endpoint.id], endpoint);
      await queryClient.invalidateQueries({ queryKey: ["webhooks", tenant] });
    },
  });
  const created = create.data;
  const title = created ? "Endpoint created" : "New webhook endpoint";

  return (
    <section className="space-y-4">
      <PageHeader
        title={title}
        tenant={tenant}
        crumbs={[{ label: "Webhooks", to: "/t/$tenant/webhooks", params: { tenant } }, { label: title }]}
        description={
          created
            ? "Three steps before the endpoint receives real events."
            : "An endpoint receives the events it subscribes to, signed with its own secret."
        }
      />
      {created ? (
        <CreatedStep endpoint={created} secret={secret} onSecretStored={() => setSecret(null)} />
      ) : (
        <WebhookForm
          mode="create"
          initial={NEW_WEBHOOK}
          submitLabel="Create endpoint"
          pending={create.isPending}
          error={create.error}
          onSubmit={(values) => create.mutate(values)}
          cancel={{ to: "/t/$tenant/webhooks", params: { tenant } }}
        />
      )}
    </section>
  );
}

export const Route = createFileRoute("/t/$tenant/webhooks/new")({ component: NewWebhookPage });
