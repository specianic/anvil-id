// Tenant Overview (/console/t/{slug}, C-M6, 09.3-10). While the getting-started checklist has steps
// left, it comes first (with its progress), followed by the issuer and discovery URL to configure
// relying parties with. Once every step is done the page leads with what the checklist already
// loaded (apps, enabled connections) and the newest audit events (the first page of the audit list,
// no extra stats endpoint); the finished checklist moves to the end. The console opens here after
// sign-in.
import { useQuery } from "@tanstack/react-query";
import { Link, createFileRoute } from "@tanstack/react-router";
import { api, unwrap } from "@/api/client";
import type { components } from "@/api/schema";
import { CopyField } from "@/components/CopyField";
import { GettingStarted, type GettingStartedChecklist, useGettingStarted } from "@/components/GettingStarted";
import { PageHeader } from "@/components/PageHeader";
import { ProblemAlert } from "@/components/ProblemAlert";
import { StatusBadge } from "@/components/StatusBadge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { AUDIT_ACTIONS } from "@/lib/audit-labels";
import { formatDateTime } from "@/lib/format";
import { SYSTEM_TENANT, useTenant, useTenantView } from "@/lib/tenant";

type TenantView = components["schemas"]["TenantView"];

/** Events shown under Recent activity. */
const RECENT = 5;

function ConnectAnApp({ view }: { view: TenantView }) {
  return (
    <Card data-testid="tenant-integration">
      <CardHeader>
        <CardTitle>
          <h2>Connect an app</h2>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-3">
        <p className="text-muted-foreground text-sm">
          Configure your app's OpenID Connect library with the issuer or the discovery URL.
        </p>
        <CopyField label="Issuer" value={view.issuer} mono />
        <CopyField label="Discovery URL" value={view.discovery_url} mono />
      </CardContent>
    </Card>
  );
}

function Stat({ label, value, to, slug }: { label: string; value: string; to: string; slug: string }) {
  return (
    <div className="rounded-md border p-4">
      <dt className="text-muted-foreground text-sm">{label}</dt>
      <dd className="text-2xl font-semibold">
        <Link
          to={to as never}
          params={{ tenant: slug } as never}
          className="rounded-sm underline-offset-4 hover:underline focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none"
        >
          {value}
        </Link>
      </dd>
    </div>
  );
}

/** Counts the checklist already loaded (list pages of up to 200; "200+" when there are more). */
function AtAGlance({ checklist }: { checklist: GettingStartedChecklist }) {
  const { slug, apps, clients, enabledConnections, isSystem, adminCount, admins } = checklist;
  const more = (next: string | null | undefined) => (next ? "+" : "");
  return (
    <section aria-labelledby="at-a-glance-heading" className="space-y-2" data-testid="overview-stats">
      <h2 id="at-a-glance-heading" className="text-base font-semibold">
        At a glance
      </h2>
      <dl className="grid gap-3 sm:grid-cols-3">
        {!isSystem && (
          <Stat
            label="Applications"
            value={`${apps.length}${more(clients.data?.next_cursor)}`}
            to="/t/$tenant/clients"
            slug={slug}
          />
        )}
        <Stat
          label="Enabled sign-in connections"
          value={String(enabledConnections.length)}
          to="/t/$tenant/connections"
          slug={slug}
        />
        {isSystem && (
          <Stat
            label="Administrators"
            value={`${adminCount}${more(admins.data?.next_cursor)}`}
            to="/t/$tenant/users"
            slug={slug}
          />
        )}
      </dl>
    </section>
  );
}

function RecentActivity({ slug }: { slug: string }) {
  const query = useQuery({
    queryKey: ["audit-events", slug, "overview"],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/audit-events", {
          params: { path: { slug }, query: { limit: RECENT } },
          signal,
        }),
      ),
  });
  return (
    <Card data-testid="overview-activity">
      <CardHeader>
        <CardTitle>
          <h2>Recent activity</h2>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        {query.isPending ? (
          <div role="status" aria-label="Loading recent activity" className="space-y-2">
            <Skeleton className="h-5 w-2/3" />
            <Skeleton className="h-5 w-1/2" />
          </div>
        ) : query.isError ? (
          <ProblemAlert error={query.error} />
        ) : query.data.items.length === 0 ? (
          <p className="text-muted-foreground">Nothing has happened in this tenant yet.</p>
        ) : (
          <ul className="divide-y">
            {query.data.items.map((e) => (
              <li key={e.id} className="flex flex-wrap items-center justify-between gap-2 py-2">
                <span className="min-w-0 break-words">{AUDIT_ACTIONS[e.action].label}</span>
                <span className="text-muted-foreground flex items-center gap-2 text-xs">
                  {e.outcome === "failure" && <StatusBadge tone="danger">Failed</StatusBadge>}
                  <time dateTime={e.at}>{formatDateTime(e.at)}</time>
                </span>
              </li>
            ))}
          </ul>
        )}
        <Link to="/t/$tenant/audit" params={{ tenant: slug }} className="text-link underline underline-offset-4">
          View the audit log
        </Link>
      </CardContent>
    </Card>
  );
}

function Overview({ view }: { view: TenantView }) {
  const checklist = useGettingStarted(view);
  return (
    <div className="space-y-4" data-testid="tenant-overview">
      <PageHeader
        title={view.display_name}
        crumbs={[{ label: "Overview" }]}
        description={
          view.slug === SYSTEM_TENANT ? (
            <>
              The system tenant holds the console administrators. Your applications belong in{" "}
              <code>default</code> or a tenant of their own.
            </>
          ) : (
            <>
              Tenant <code>{view.slug}</code>: its own users, apps, signing keys and issuer.
            </>
          )
        }
      />
      {checklist.complete ? (
        <>
          <AtAGlance checklist={checklist} />
          <RecentActivity slug={view.slug} />
          <ConnectAnApp view={view} />
          <GettingStarted tenant={view} checklist={checklist} />
        </>
      ) : (
        <>
          <GettingStarted tenant={view} checklist={checklist} />
          <ConnectAnApp view={view} />
        </>
      )}
    </div>
  );
}

function OverviewPage() {
  const tenant = useTenant();
  const query = useTenantView(tenant);

  if (query.isPending) {
    return (
      <div role="status" aria-label="Loading overview" className="space-y-2">
        <Skeleton className="h-6 w-1/3" />
        <Skeleton className="h-6 w-1/2" />
      </div>
    );
  }
  if (query.isError) return <ProblemAlert error={query.error} />;
  return <Overview view={query.data} />;
}

export const Route = createFileRoute("/t/$tenant/")({ component: OverviewPage });
