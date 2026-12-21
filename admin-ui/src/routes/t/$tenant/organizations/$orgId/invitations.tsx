// Invitations of an organization: invite an address with roles, list them with status and expiry,
// revoke an open one. The invitation link (its token) only ever goes to the invited address by
// email: the API returns no token, and the console has nothing to show or cache. The heading
// ("Invitations · <organization>") comes from the organization layout.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createFileRoute } from "@tanstack/react-router";
import { createColumnHelper } from "@tanstack/react-table";
import { type FormEvent, useMemo, useState } from "react";
import { api, unwrap } from "@/api/client";
import type { components } from "@/api/schema";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { DataTable, type DataTableFeatures, useCursorPager } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { FormActions } from "@/components/FormActions";
import { type AssignableRole, RolePicker, useAssignableRoles } from "@/components/OrgRoleAssignments";
import { ProblemAlert } from "@/components/ProblemAlert";
import { StatusBadge, type StatusTone } from "@/components/StatusBadge";
import { CheckboxField, StatusMessage, TextField, fieldErrors } from "@/components/form";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { formatDateTime } from "@/lib/format";
import { useTenant } from "@/lib/tenant";

type InvitationView = components["schemas"]["InvitationView"];
type InvitationStatus = components["schemas"]["InvitationStatus"];

const STATUS_LABELS: Record<InvitationStatus, string> = {
  open: "Pending",
  accepted: "Accepted",
  revoked: "Revoked",
  expired: "Expired",
};

const STATUS_TONES: Record<InvitationStatus, StatusTone> = {
  open: "warning",
  accepted: "success",
  revoked: "neutral",
  expired: "danger",
};

function invitationsQueryKey(tenant: string, org: string) {
  return ["org-invitations", tenant, org] as const;
}

function InviteForm({ tenant, org, roles }: { tenant: string; org: string; roles: ReturnType<typeof useAssignableRoles> }) {
  const queryClient = useQueryClient();
  const [email, setEmail] = useState("");
  const [roleIds, setRoleIds] = useState<string[]>([]);
  const [status, setStatus] = useState<string | null>(null);
  const create = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.POST("/api/admin/v1/tenants/{slug}/organizations/{org}/invitations", {
          params: { path: { slug: tenant, org } },
          body: { email: email.trim(), role_ids: roleIds },
        }),
      ),
    onMutate: () => setStatus(null),
    onSuccess: async (invitation) => {
      setStatus(`Invitation sent to ${invitation.email}. It expires ${formatDateTime(invitation.expires_at)}.`);
      setEmail("");
      setRoleIds([]);
      await queryClient.invalidateQueries({ queryKey: invitationsQueryKey(tenant, org) });
    },
  });
  const server = fieldErrors(create.error);
  const otherError = create.error && !server.email && !server.role_ids ? create.error : null;

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (email.trim() === "") return;
    create.mutate();
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle>
          <h2>Invite someone</h2>
        </CardTitle>
      </CardHeader>
      <CardContent>
        <form onSubmit={submit} className="space-y-4" noValidate aria-label="Invite someone" data-testid="invite-form">
          {otherError ? <ProblemAlert error={otherError} /> : null}
          <TextField
            label="Email"
            name="email"
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            hint="The address receives a link valid for 7 days. Accepting it adds the membership."
            errors={server.email}
            autoComplete="off"
            data-testid="invite-email"
          />
          <RolePicker
            legend="Roles on acceptance"
            roles={roles.roles}
            value={roleIds}
            onChange={setRoleIds}
            isPending={roles.isPending}
            error={roles.error}
            testId="invite-roles"
          />
          {server.role_ids && (
            <ul className="text-destructive space-y-0.5 text-sm" data-field-error>
              {server.role_ids.map((m) => (
                <li key={m.message}>{m.message}</li>
              ))}
            </ul>
          )}
          <FormActions
            submitLabel="Send invitation"
            pending={create.isPending}
            disabled={email.trim() === ""}
            status={{ message: status }}
            testId="send-invitation"
          />
        </form>
      </CardContent>
    </Card>
  );
}

function roleNames(ids: string[], roles: AssignableRole[]): string {
  if (ids.length === 0) return "None";
  return ids.map((id) => roles.find((r) => r.id === id)?.name ?? id).join(", ");
}

const col = createColumnHelper<DataTableFeatures, InvitationView>();

function InvitationsPage() {
  const tenant = useTenant();
  const { orgId } = Route.useParams();
  const queryClient = useQueryClient();
  const roles = useAssignableRoles(tenant, orgId);
  const [includeClosed, setIncludeClosed] = useState(false);
  const [revoking, setRevoking] = useState<InvitationView | null>(null);
  const [status, setStatus] = useState<string | null>(null);
  const query = useQuery({
    queryKey: [...invitationsQueryKey(tenant, orgId), includeClosed],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/organizations/{org}/invitations", {
          params: { path: { slug: tenant, org: orgId }, query: { include_closed: includeClosed } },
          signal,
        }),
      ),
  });
  const revoke = useMutation({
    mutationFn: async (invitation: InvitationView) => {
      await api.DELETE("/api/admin/v1/tenants/{slug}/organizations/{org}/invitations/{id}", {
        params: { path: { slug: tenant, org: orgId, id: invitation.id } },
      });
      return `Invitation for ${invitation.email} revoked.`;
    },
    onMutate: () => setStatus(null),
    onSuccess: async (message) => {
      setRevoking(null);
      setStatus(message);
      await queryClient.invalidateQueries({ queryKey: invitationsQueryKey(tenant, orgId) });
    },
  });
  const pager = useCursorPager();
  const assignable = roles.roles;
  const columns = useMemo(
    () =>
      col.columns([
        col.accessor("email", {
          header: "Email",
          cell: (info) => (
            <span className="wrap-anywhere" data-testid="invitation-email">
              {info.getValue()}
            </span>
          ),
        }),
        col.accessor("status", {
          header: "Status",
          cell: (info) => (
            <span data-testid="invitation-status" className="inline-flex">
              <StatusBadge tone={STATUS_TONES[info.getValue()]}>{STATUS_LABELS[info.getValue()]}</StatusBadge>
            </span>
          ),
        }),
        col.accessor("role_ids", {
          header: "Roles",
          cell: (info) => <span className="font-mono text-xs">{roleNames(info.getValue(), assignable)}</span>,
        }),
        col.accessor("created_at", { header: "Sent", cell: (info) => formatDateTime(info.getValue()) }),
        col.display({
          id: "expires",
          header: "Expires",
          cell: (info) => {
            const inv = info.row.original;
            return inv.status === "accepted"
              ? `Accepted ${formatDateTime(inv.accepted_at)}`
              : inv.status === "revoked"
                ? `Revoked ${formatDateTime(inv.revoked_at)}`
                : formatDateTime(inv.expires_at);
          },
        }),
        col.display({
          id: "actions",
          header: () => <span className="sr-only">Actions</span>,
          cell: (info) => {
            const inv = info.row.original;
            return inv.status === "open" ? (
              <div className="flex justify-end">
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => setRevoking(inv)}
                  aria-label={`Revoke invitation for ${inv.email}`}
                >
                  Revoke
                </Button>
              </div>
            ) : null;
          },
        }),
      ]),
    [assignable],
  );

  return (
    <div className="space-y-4">
      <CheckboxField
        label="Show accepted and revoked invitations"
        checked={includeClosed}
        onChange={(e) => setIncludeClosed(e.target.checked)}
        data-testid="invitations-include-closed"
      />
      <StatusMessage message={status} />
      <DataTable
        caption="Invitations"
        columns={columns}
        data={query.data?.items}
        getRowId={(inv) => inv.id}
        isPending={query.isPending}
        isFetching={query.isFetching}
        error={query.error}
        // The closed-invitations filter keeps the table with an in-table message.
        empty={
          includeClosed ? undefined : (
            <EmptyState title="No open invitations" testId="invitations-empty">
              Invite someone below: they get an email link, valid for 7 days, that adds them to the organization.
            </EmptyState>
          )
        }
        emptyMessage="No invitations."
        pager={pager}
        nextCursor={null}
        itemNoun="invitations"
      />
      <InviteForm tenant={tenant} org={orgId} roles={roles} />
      <ConfirmDialog
        open={revoking !== null}
        title="Revoke invitation?"
        description={<p>The link sent to {revoking?.email} stops working. You can invite the address again later.</p>}
        confirmLabel="Revoke invitation"
        onConfirm={() => revoking && revoke.mutate(revoking)}
        onCancel={() => {
          setRevoking(null);
          revoke.reset();
        }}
        pending={revoke.isPending}
        error={revoke.error}
      />
    </div>
  );
}

export const Route = createFileRoute("/t/$tenant/organizations/$orgId/invitations")({ component: InvitationsPage });
