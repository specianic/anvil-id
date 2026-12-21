// Signing keys of a tenant (06-11 keys API): lifecycle and timestamps only. The API has no field
// for private material or the JWK; the public keys are served by the tenant's /jwks. Rotating asks
// first and explains the overlap: by default the new key is published before it signs, and a
// retired key stays in the JWKS until the tokens it signed have expired.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { RefreshCw } from "lucide-react";
import { createFileRoute } from "@tanstack/react-router";
import { createColumnHelper } from "@tanstack/react-table";
import { useMemo, useState } from "react";
import { api, unwrap } from "@/api/client";
import type { components } from "@/api/schema";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { CopyField } from "@/components/CopyField";
import { EmptyState } from "@/components/EmptyState";
import { PageHeader } from "@/components/PageHeader";
import { StatusBadge, type StatusTone } from "@/components/StatusBadge";
import { DataTable, type DataTableFeatures, useCursorPager } from "@/components/DataTable";
import { CheckboxField, SelectField, StatusMessage } from "@/components/form";
import { ProblemAlert } from "@/components/ProblemAlert";
import { Button } from "@/components/ui/button";
import { formatDateTime } from "@/lib/format";
import { labelFor, useDiscovery, useTenant, useTenantView } from "@/lib/tenant";

type KeyView = components["schemas"]["KeyView"];
type KeyState = components["schemas"]["KeyState"];
type SigningAlg = components["schemas"]["SigningAlg"];

const SIGNING_ALGS: readonly SigningAlg[] = ["RS256", "ES256", "Ed25519"];

function isSigningAlg(value: string): value is SigningAlg {
  return (SIGNING_ALGS as readonly string[]).includes(value);
}

const STATE_LABELS: Record<KeyState, string> = { next: "Next", active: "Active", retired: "Retired" };
const STATE_TONES: Record<KeyState, StatusTone> = { next: "info", active: "success", retired: "neutral" };
const STATE_HINTS: Record<KeyState, string> = {
  next: "Published, not signing yet",
  active: "Signs new tokens",
  retired: "No longer signs; still published until its tokens expire",
};

function StateBadge({ state }: { state: KeyState }) {
  return (
    <span data-testid="key-state">
      <StatusBadge tone={STATE_TONES[state]} title={STATE_HINTS[state]}>
        {STATE_LABELS[state]}
      </StatusBadge>
    </span>
  );
}

const col = createColumnHelper<DataTableFeatures, KeyView>();

const COLUMNS = col.columns([
  col.accessor("kid", {
    header: "Key ID",
    meta: { mobile: "title", truncate: true },
    cell: (info) => <code className="text-xs max-md:wrap-anywhere">{info.getValue()}</code>,
  }),
  col.accessor("alg", { header: "Algorithm", meta: { mobile: "subtitle" } }),
  col.accessor("state", { header: "State", meta: { mobile: "badge" }, cell: (info) => <StateBadge state={info.getValue()} /> }),
  col.accessor("created_at", { header: "Created", meta: { mobile: "hidden" }, cell: (info) => formatDateTime(info.getValue()) }),
  col.accessor("activated_at", { header: "Activated", cell: (info) => formatDateTime(info.getValue()) }),
  col.accessor("retired_at", { header: "Retired", cell: (info) => formatDateTime(info.getValue()) }),
  col.accessor("expires_at", { header: "Unpublished on", cell: (info) => formatDateTime(info.getValue()) }),
]);

function KeysPage() {
  const tenant = useTenant();
  const queryClient = useQueryClient();
  // Every key of the tenant comes in one list (no cursor); the pager stays on page 1.
  const pager = useCursorPager();
  const tenantView = useTenantView(tenant);
  const discovery = useDiscovery(tenant);
  // lib/tenant's Discovery type names only the fields other pages use; jwks_uri is in every document.
  const published = (discovery.data as { jwks_uri?: unknown } | undefined)?.jwks_uri;
  const jwksUri = typeof published === "string" ? published : null;
  const [dialogOpen, setDialogOpen] = useState(false);
  const [alg, setAlg] = useState<SigningAlg>("RS256");
  const [immediate, setImmediate] = useState(false);
  const [status, setStatus] = useState<string | null>(null);

  const enabledAlgs = useMemo(
    () => (tenantView.data?.settings.signing_algs ?? []).filter(isSigningAlg),
    [tenantView.data],
  );

  const query = useQuery({
    queryKey: ["keys", tenant],
    queryFn: async ({ signal }) =>
      unwrap(await api.GET("/api/admin/v1/tenants/{slug}/keys", { params: { path: { slug: tenant } }, signal })),
  });

  const rotate = useMutation({
    mutationFn: async (body: { alg: SigningAlg; immediate: boolean }) =>
      unwrap(
        await api.POST("/api/admin/v1/tenants/{slug}/keys/rotate", {
          params: { path: { slug: tenant } },
          body,
        }),
      ),
    onSuccess: async ({ kid }, body) => {
      setDialogOpen(false);
      setStatus(
        body.immediate
          ? `New ${body.alg} key ${kid} is active. The previous key was retired and removed from the JWKS.`
          : `New ${body.alg} key ${kid} is published and becomes active after the prepublish period.`,
      );
      await queryClient.invalidateQueries({ queryKey: ["keys", tenant] });
    },
  });

  function openDialog() {
    rotate.reset();
    setStatus(null);
    setAlg(enabledAlgs[0] ?? "RS256");
    setImmediate(false);
    setDialogOpen(true);
  }

  return (
    <div className="space-y-4">
      <PageHeader
        title={labelFor("/t/$tenant/keys", tenant)}
        tenant={tenant}
        description="Keys that sign this tenant's tokens; apps check signatures with the public keys at the JWKS URL."
        actions={
          // A disruptive action, not the page's primary one: outline, and it opens a confirmation.
          <Button variant="outline" onClick={openDialog} disabled={enabledAlgs.length === 0} data-testid="rotate-key">
            <RefreshCw aria-hidden="true" />
            Rotate key
          </Button>
        }
      />
      <p className="text-muted-foreground text-sm">
        Private keys never leave the server. The JWKS (JSON Web Key Set) is the public list of this tenant's keys;
        OpenID Connect libraries find it through the discovery document. “Unpublished on” is when a retired key
        leaves the JWKS.
      </p>
      {jwksUri && <CopyField label="JWKS URL" value={jwksUri} mono />}
      {tenantView.error ? <ProblemAlert error={tenantView.error} /> : null}
      <StatusMessage message={status} />
      <DataTable
        caption="Signing keys"
        columns={COLUMNS}
        data={query.data?.items}
        getRowId={(k) => k.kid}
        isPending={query.isPending}
        isFetching={query.isFetching}
        error={query.error}
        empty={
          <EmptyState title="No signing keys" testId="keys-empty">
            AnvilID creates a signing key for every tenant. Rotate keys to create a new one.
          </EmptyState>
        }
        itemNoun="signing keys"
        pager={pager}
        nextCursor={null}
      />
      <ConfirmDialog
        open={dialogOpen}
        title="Rotate signing key?"
        description={
          <div className="space-y-4" data-testid="rotate-key-dialog">
            <p>A new key pair is generated on the server for the chosen algorithm.</p>
            <p data-testid="rotate-key-overlap">
              Normally the keys overlap so nothing breaks: the new key is published in the JWKS before it starts
              signing, and the current key stays published after it retires, until the tokens it signed have expired
              (the “Unpublished on” column).
            </p>
            <SelectField
              label="Algorithm"
              hint="Only the algorithms enabled for this tenant."
              value={alg}
              onChange={(e) => {
                if (isSigningAlg(e.target.value)) setAlg(e.target.value);
              }}
              options={enabledAlgs.map((a) => ({ value: a, label: a }))}
              data-testid="rotate-key-alg"
            />
            <CheckboxField
              label="Activate immediately"
              hint={
                immediate
                  ? "Use this after a key compromise: the new key signs at once and the current key leaves the JWKS, so tokens it signed stop verifying."
                  : "Off: the new key is published in the JWKS first and starts signing after the prepublish period, so relying parties pick it up without failed verifications."
              }
              checked={immediate}
              onChange={(e) => setImmediate(e.target.checked)}
              data-testid="rotate-key-immediate"
            />
          </div>
        }
        confirmLabel="Rotate key"
        onConfirm={() => rotate.mutate({ alg, immediate })}
        onCancel={() => {
          rotate.reset();
          setDialogOpen(false);
        }}
        pending={rotate.isPending}
        error={rotate.error}
      />
    </div>
  );
}

export const Route = createFileRoute("/t/$tenant/keys/")({ component: KeysPage });
