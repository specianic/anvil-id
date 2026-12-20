// SMTP settings of a tenant. The delivery status and the stored settings come from GET
// email-delivery (one 200 answer, never a 404 probe of GET /smtp). Saving makes the tenant use its
// own server; "Use installation SMTP server" deletes the tenant settings (DELETE /smtp). The test
// send uses the stored settings, so it is offered once the tenant has its own server.
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { createFileRoute } from "@tanstack/react-router";
import { type FormEvent, useState } from "react";
import { ApiError, api, unwrap } from "@/api/client";
import { emailDeliveryQueryKey, useEmailDelivery, useSystemInfo } from "@/lib/smtp";
import { useTenant } from "@/lib/tenant";
import type { components } from "@/api/schema";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { TestEmailForm } from "@/components/EmailPreview";
import { FormActions } from "@/components/FormActions";
import { PageHeader } from "@/components/PageHeader";
import { ProblemAlert } from "@/components/ProblemAlert";
import { StatusBadge } from "@/components/StatusBadge";
import { SelectField, TextField, fieldErrors } from "@/components/form";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { DELIVERY_SOURCES, type EmailDeliverySource } from "@/lib/email";

type SmtpSettingsView = components["schemas"]["SmtpSettingsView"];
type SmtpTls = components["schemas"]["SmtpTls"];
type EmailDeliveryView = components["schemas"]["EmailDeliveryView"];

const TLS_OPTIONS: readonly { value: SmtpTls; label: string }[] = [
  { value: "starttls", label: "STARTTLS (port 587)" },
  { value: "implicit", label: "Implicit TLS (port 465)" },
  { value: "none", label: "None (plain text, local relays only)" },
];

/** Where this tenant's mail goes right now (C-M14), from GET email-delivery; never assumed. */
function SmtpSource({ source }: { source: EmailDeliverySource }) {
  const shown = DELIVERY_SOURCES[source];
  if (source === "none") {
    return (
      <Alert variant="destructive" data-testid="smtp-source" data-state={source}>
        <AlertTitle>No SMTP server configured</AlertTitle>
        <AlertDescription>
          <p>{shown.description}</p>
        </AlertDescription>
      </Alert>
    );
  }
  return (
    <div className="space-y-1 text-sm" data-testid="smtp-source" data-state={source}>
      <StatusBadge tone={shown.tone}>{shown.label}</StatusBadge>
      <p className="text-muted-foreground">{shown.description}</p>
    </div>
  );
}

function SmtpForm({ current, source }: { current: SmtpSettingsView | null; source: EmailDeliverySource }) {
  const tenant = useTenant();
  const queryClient = useQueryClient();
  const [host, setHost] = useState(current?.host ?? "");
  const [port, setPort] = useState(String(current?.port ?? 587));
  const [tls, setTls] = useState<SmtpTls>(current?.tls ?? "starttls");
  const [username, setUsername] = useState(current?.username ?? "");
  const [password, setPassword] = useState("");
  const [from, setFrom] = useState(current?.from ?? "");
  const [status, setStatus] = useState<string | null>(null);
  const [confirmRemove, setConfirmRemove] = useState(false);
  const installationConfigured = useSystemInfo().data?.smtp_configured;

  const save = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.PUT("/api/admin/v1/tenants/{slug}/smtp", {
          params: { path: { slug: tenant } },
          body: {
            host: host.trim(),
            port: Number.parseInt(port, 10) || 0,
            tls,
            username: username.trim() || null,
            // Empty keeps the stored password.
            password: password === "" ? null : password,
            from: from.trim(),
          },
        }),
      ),
    onMutate: () => setStatus(null),
    onSuccess: async (saved) => {
      setPassword("");
      queryClient.setQueryData<EmailDeliveryView>(emailDeliveryQueryKey(tenant), { source: "tenant", smtp: saved });
      setStatus("SMTP settings saved.");
      await queryClient.invalidateQueries({ queryKey: emailDeliveryQueryKey(tenant) });
    },
  });

  const remove = useMutation({
    mutationFn: async () => {
      await api.DELETE("/api/admin/v1/tenants/{slug}/smtp", { params: { path: { slug: tenant } } });
    },
    onSuccess: async () => {
      setConfirmRemove(false);
      setStatus(
        installationConfigured === false
          ? "Tenant SMTP settings removed. No SMTP server is configured now: emails can't be sent."
          : "Tenant SMTP settings removed; the installation's SMTP server is used.",
      );
      await queryClient.invalidateQueries({ queryKey: emailDeliveryQueryKey(tenant) });
    },
  });

  const errors = fieldErrors(save.error);
  const known = new Set(["host", "port", "tls", "username", "password", "from"]);
  const otherError =
    save.error && !(save.error instanceof ApiError && save.error.problem.errors.every((e) => known.has(e.field)))
      ? save.error
      : null;

  const submit = (e: FormEvent) => {
    e.preventDefault();
    save.mutate();
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle>
          <h2>Server</h2>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <SmtpSource source={source} />
        <form onSubmit={submit} aria-label="SMTP settings" className="grid gap-4 sm:grid-cols-2" noValidate>
          {otherError ? (
            <div className="sm:col-span-2">
              <ProblemAlert error={otherError} />
            </div>
          ) : null}
          <TextField
            label="Host"
            name="host"
            autoComplete="off"
            required
            value={host}
            onChange={(e) => setHost(e.target.value)}
            errors={errors.host}
          />
          <TextField
            label="Port"
            name="port"
            type="number"
            inputMode="numeric"
            min={1}
            max={65535}
            required
            value={port}
            onChange={(e) => setPort(e.target.value)}
            errors={errors.port}
          />
          <SelectField
            label="TLS"
            name="tls"
            value={tls}
            onChange={(e) => setTls(e.target.value as SmtpTls)}
            options={TLS_OPTIONS}
            errors={errors.tls}
          />
          <TextField
            label="From address"
            name="from"
            required
            hint="addr@example.com or Name <addr@example.com>"
            value={from}
            onChange={(e) => setFrom(e.target.value)}
            errors={errors.from}
          />
          <TextField
            label="Username"
            name="username"
            autoComplete="off"
            optional
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            errors={errors.username}
          />
          <TextField
            label="Password"
            name="password"
            type="password"
            autoComplete="new-password"
            optional
            hint={
              current?.password_set
                ? "A password is set. Leave empty to keep it."
                : "Stored encrypted; it is never shown again."
            }
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            errors={errors.password}
          />
          <div className="sm:col-span-2">
            <FormActions submitLabel="Save SMTP settings" pending={save.isPending} status={{ message: status }} />
          </div>
        </form>
        {source === "tenant" && (
          <div className="space-y-2 border-t pt-4">
            <p className="text-muted-foreground text-sm">
              {installationConfigured === false
                ? "Remove the tenant's settings to stop using this server. The installation has no SMTP server, so email can't be sent afterwards."
                : "Remove the tenant's settings to send through the installation's SMTP server again."}
            </p>
            <Button type="button" variant="outline" onClick={() => setConfirmRemove(true)}>
              {installationConfigured === false ? "Remove tenant SMTP settings" : "Use installation SMTP server"}
            </Button>
          </div>
        )}
        <ConfirmDialog
          open={confirmRemove}
          title="Remove tenant SMTP settings?"
          description={
            <p>
              {installationConfigured === false
                ? "The installation has no SMTP server: this tenant can't send email until a server is configured again."
                : "Mail for this tenant is sent through the installation's SMTP server again."}
            </p>
          }
          confirmLabel="Remove settings"
          onConfirm={() => remove.mutate()}
          onCancel={() => {
            remove.reset();
            setConfirmRemove(false);
          }}
          pending={remove.isPending}
          error={remove.error}
        />
      </CardContent>
    </Card>
  );
}

function TestSend({ source }: { source: EmailDeliverySource }) {
  const tenant = useTenant();
  return (
    <Card>
      <CardHeader>
        <CardTitle>
          <h2>Send a test email</h2>
        </CardTitle>
      </CardHeader>
      <CardContent>
        {source === "tenant" ? (
          <TestEmailForm tenant={tenant} variant="outline" />
        ) : (
          <p className="text-muted-foreground text-sm" data-testid="email-test-unavailable">
            The test send uses the tenant's saved SMTP settings. Save a server above to send a test email.
          </p>
        )}
      </CardContent>
    </Card>
  );
}

function SmtpPage() {
  const tenant = useTenant();
  const delivery = useEmailDelivery(tenant);

  return (
    <section className="space-y-4">
      <PageHeader
        title="SMTP settings"
        tenant={tenant}
        crumbs={[{ label: "Email", to: "/t/$tenant/email", params: { tenant } }, { label: "SMTP settings" }]}
        description="The mail server this tenant sends verification, recovery and invitation emails through."
      />
      {delivery.isPending ? (
        <div role="status" aria-label="Loading SMTP settings" className="space-y-2">
          <Skeleton className="h-6 w-1/2" />
          <Skeleton className="h-6 w-2/3" />
        </div>
      ) : delivery.isError ? (
        <ProblemAlert error={delivery.error} />
      ) : (
        <>
          {/* Initial values from the first load only: later refetches must not overwrite edits. */}
          <SmtpForm current={delivery.data.smtp ?? null} source={delivery.data.source} />
          <TestSend source={delivery.data.source} />
        </>
      )}
    </section>
  );
}

export const Route = createFileRoute("/t/$tenant/email/smtp")({ component: SmtpPage });
