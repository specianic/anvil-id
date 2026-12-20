// Organization overview: a summary strip (members, verified domains, SSO) from the same queries the
// sections use, the settings form (URL name, display name, MFA policy, default roles) and, at the
// bottom, the danger zone (the admin types the organization slug to confirm the delete).
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Link, createFileRoute, useNavigate } from "@tanstack/react-router";
import { type ReactNode, useState } from "react";
import { api, unwrap } from "@/api/client";
import { useOrgConnections } from "@/components/ConnectionForm";
import { DangerZone } from "@/components/DangerZone";
import { useOrgDomains } from "@/components/DomainPanel";
import {
  OrgForm,
  type OrgFormValues,
  type OrganizationView,
  orgQueryKey,
  patchOrgBody,
  useOrgMembersPage,
  useOrganization,
  valuesFromOrg,
} from "@/components/OrgForm";
import { StatusBadge } from "@/components/StatusBadge";
import { Skeleton } from "@/components/ui/skeleton";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { formatDateTime } from "@/lib/format";
import { useTenant } from "@/lib/tenant";

function EditOrganization({ org }: { org: OrganizationView }) {
  const tenant = useTenant();
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const [status, setStatus] = useState<string | null>(null);
  const update = useMutation({
    mutationFn: async (values: OrgFormValues) =>
      unwrap(
        await api.PATCH("/api/admin/v1/tenants/{slug}/organizations/{org}", {
          params: { path: { slug: tenant, org: org.id } },
          body: patchOrgBody(values),
        }),
      ),
    onMutate: () => setStatus(null),
    onSuccess: async (saved) => {
      queryClient.setQueryData(orgQueryKey(tenant, org.id), saved);
      setStatus("Organization saved.");
      await queryClient.invalidateQueries({ queryKey: ["organizations", tenant] });
      // The route may address the org by slug; follow a slug change.
      await navigate({ to: "/t/$tenant/organizations/$orgId", params: { tenant, orgId: saved.id }, replace: true });
    },
  });
  return (
    <Card>
      <CardHeader>
        <CardTitle>
          <h2>Settings</h2>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <OrgForm
          editing={{ tenant, org: org.id }}
          initial={valuesFromOrg(org)}
          submitLabel="Save changes"
          pending={update.isPending}
          error={update.error}
          onSubmit={(values) => update.mutate(values)}
          status={status}
        />
        <p className="text-muted-foreground text-xs">
          Id <code>{org.id}</code> · created {formatDateTime(org.created_at)} · updated {formatDateTime(org.updated_at)}
        </p>
      </CardContent>
    </Card>
  );
}

function DeleteOrganization({ org }: { org: OrganizationView }) {
  const tenant = useTenant();
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const remove = useMutation({
    mutationFn: async () => {
      // Errors are thrown by the client middleware; a 204 has no body to unwrap.
      await api.DELETE("/api/admin/v1/tenants/{slug}/organizations/{org}", {
        params: { path: { slug: tenant, org: org.id } },
      });
    },
    onSuccess: async () => {
      queryClient.removeQueries({ queryKey: orgQueryKey(tenant, org.id) });
      await queryClient.invalidateQueries({ queryKey: ["organizations", tenant] });
      await navigate({ to: "/t/$tenant/organizations", params: { tenant } });
    },
  });
  return (
    <DangerZone
      title="Delete this organization"
      description={
        <p>
          Removes the memberships, organization roles and their assignments, connections, domains and invitations of{" "}
          <strong>{org.display_name}</strong>. Members' sign-ins bound to this organization end. The users themselves
          stay in the tenant. This cannot be undone.
        </p>
      }
      confirmText={org.slug}
      actionLabel="Delete organization"
      onConfirm={() => remove.mutate()}
      pending={remove.isPending}
      error={remove.error}
    />
  );
}

function plural(count: number, noun: string): string {
  return `${count} ${noun}${count === 1 ? "" : "s"}`;
}

type SummaryTarget =
  | "/t/$tenant/organizations/$orgId/members"
  | "/t/$tenant/organizations/$orgId/domains"
  | "/t/$tenant/organizations/$orgId/connections";

/** One figure of the summary strip; the label links to its section. */
function SummaryItem({
  label,
  to,
  tenant,
  orgId,
  pending,
  failed,
  children,
  testId,
}: {
  label: string;
  to: SummaryTarget;
  tenant: string;
  orgId: string;
  pending: boolean;
  failed: boolean;
  children: ReactNode;
  testId: string;
}) {
  return (
    <div className="min-w-0 space-y-1 rounded-md border p-3" data-testid={testId}>
      <dt className="text-sm">
        <Link
          to={to}
          params={{ tenant, orgId }}
          className="text-link underline-offset-4 hover:underline focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none"
        >
          {label}
        </Link>
      </dt>
      <dd className="text-sm font-medium">
        {pending ? (
          <Skeleton className="h-5 w-24" />
        ) : failed ? (
          <span className="text-muted-foreground">Unavailable</span>
        ) : (
          children
        )}
      </dd>
    </div>
  );
}

/**
 * Members, verified domains and SSO at a glance, from the list endpoints the sections already use
 * (there is no count endpoint): the member figure is the first page's size, "50+ members" when
 * there are more pages.
 */
function OrganizationSummary({ tenant, orgId }: { tenant: string; orgId: string }) {
  const members = useOrgMembersPage(tenant, orgId, undefined);
  const domains = useOrgDomains(tenant, orgId);
  const connections = useOrgConnections(tenant, orgId);

  const memberCount = members.data?.items.length ?? 0;
  const memberText = members.data?.next_cursor ? `${memberCount}+ members` : plural(memberCount, "member");
  const domainItems = domains.data?.items ?? [];
  const verified = domainItems.filter((d) => d.status === "verified").length;
  const pendingDomains = domainItems.length - verified;
  const connectionItems = connections.data?.items ?? [];
  const enabled = connectionItems.filter((c) => c.enabled).length;

  return (
    <section aria-labelledby="org-summary-heading">
      <h2 id="org-summary-heading" className="sr-only">
        Summary
      </h2>
      <dl className="grid gap-2 sm:grid-cols-3" data-testid="org-summary">
        <SummaryItem
          label="Members"
          to="/t/$tenant/organizations/$orgId/members"
          tenant={tenant}
          orgId={orgId}
          pending={members.isPending}
          failed={members.isError}
          testId="org-summary-members"
        >
          {memberText}
        </SummaryItem>
        <SummaryItem
          label="Domains"
          to="/t/$tenant/organizations/$orgId/domains"
          tenant={tenant}
          orgId={orgId}
          pending={domains.isPending}
          failed={domains.isError}
          testId="org-summary-domains"
        >
          {plural(verified, "verified domain")}
          {pendingDomains > 0 && <span className="text-muted-foreground font-normal"> · {pendingDomains} pending</span>}
        </SummaryItem>
        <SummaryItem
          label="SSO"
          to="/t/$tenant/organizations/$orgId/connections"
          tenant={tenant}
          orgId={orgId}
          pending={connections.isPending}
          failed={connections.isError}
          testId="org-summary-sso"
        >
          {enabled > 0 ? (
            <StatusBadge tone="success">{enabled === 1 ? "On" : `On (${enabled} connections)`}</StatusBadge>
          ) : connectionItems.length > 0 ? (
            <StatusBadge tone="warning" title="No connection of this organization is enabled.">
              Configured, not enabled
            </StatusBadge>
          ) : (
            <StatusBadge tone="neutral">Not configured</StatusBadge>
          )}
        </SummaryItem>
      </dl>
    </section>
  );
}

function OrganizationOverview() {
  const tenant = useTenant();
  const { orgId } = Route.useParams();
  const query = useOrganization(tenant, orgId);
  // The layout renders this only once the organization loaded.
  if (!query.data) return null;
  return (
    <div className="space-y-4">
      <OrganizationSummary tenant={tenant} orgId={orgId} />
      <EditOrganization org={query.data} />
      <DeleteOrganization org={query.data} />
    </div>
  );
}

export const Route = createFileRoute("/t/$tenant/organizations/$orgId/")({ component: OrganizationOverview });
