// Layout of one organization: the page header (breadcrumb Organizations → organization → section,
// the h1 and the section's one-line description) and the section navigation (Overview, Members,
// Invitations, Roles, SSO, Domains, Branding); the sections render in the Outlet. A new section
// adds a sibling route file and an entry to ORG_SECTIONS.
//
// The header lives here, not in the sections, so every section has exactly one h1: the
// organization's name on the overview, "<Section> · <organization>" elsewhere (unique document
// titles per section).
import { Link, Outlet, createFileRoute, useMatchRoute } from "@tanstack/react-router";
import { useEffect, useRef } from "react";
import { ApiError } from "@/api/client";
import { useOrganization } from "@/components/OrgForm";
import { type Crumb, PageHeader } from "@/components/PageHeader";
import { ProblemAlert } from "@/components/ProblemAlert";
import { scrollCurrentIntoView, tabStripClass } from "@/components/form";
import { Skeleton } from "@/components/ui/skeleton";
import { useTenant } from "@/lib/tenant";

const ORG_SECTIONS = [
  {
    to: "/t/$tenant/organizations/$orgId",
    label: "Overview",
    exact: true,
    description: null,
  },
  {
    to: "/t/$tenant/organizations/$orgId/members",
    label: "Members",
    exact: false,
    description: "Users of this tenant who belong to the organization, with their roles in it.",
  },
  {
    to: "/t/$tenant/organizations/$orgId/invitations",
    label: "Invitations",
    exact: false,
    description: "Email invitations to join the organization; an invited person signs up or signs in to accept.",
  },
  {
    to: "/t/$tenant/organizations/$orgId/roles",
    label: "Roles",
    exact: false,
    description: "Roles defined only for this organization.",
  },
  {
    // The route stays /connections; the section is named for what it does.
    to: "/t/$tenant/organizations/$orgId/connections",
    label: "SSO",
    exact: false,
    description:
      "Enterprise single sign-on: members sign in through the organization's own identity provider (OpenID Connect or SAML) instead of a password here.",
  },
  {
    to: "/t/$tenant/organizations/$orgId/domains",
    label: "Domains",
    exact: false,
    description:
      "Email domains the organization proved it owns; sign-ins with those addresses can be routed to its SSO.",
  },
  {
    to: "/t/$tenant/organizations/$orgId/branding",
    label: "Branding",
    exact: false,
    description: "How the sign-in pages look when a sign-in names this organization.",
  },
] as const;

type OrgSection = (typeof ORG_SECTIONS)[number];

const focusRing = "focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none";

/** The section the URL is on (the overview when no other section matches). */
function useActiveSection(): OrgSection {
  const matchRoute = useMatchRoute();
  return ORG_SECTIONS.find((s) => !s.exact && matchRoute({ to: s.to, fuzzy: true })) ?? ORG_SECTIONS[0];
}

function OrganizationLayout() {
  const tenant = useTenant();
  const { orgId } = Route.useParams();
  const query = useOrganization(tenant, orgId);
  const section = useActiveSection();
  const missing = query.error instanceof ApiError && query.error.status === 404;
  const listCrumb: Crumb = {
    label: "Organizations",
    to: "/t/$tenant/organizations",
    params: { tenant },
  };

  if (query.isPending) {
    return (
      <div role="status" aria-label="Loading organization" className="space-y-2">
        <Skeleton className="h-4 w-1/4" />
        <Skeleton className="h-7 w-1/3" />
        <Skeleton className="h-6 w-1/2" />
      </div>
    );
  }
  if (missing) {
    return (
      <div className="space-y-2" data-testid="org-not-found">
        <PageHeader
          title="Organization not found"
          tenant={tenant}
          crumbs={[listCrumb, { label: "Not found" }]}
          description="It may have been deleted."
        />
      </div>
    );
  }
  if (query.isError) {
    return (
      <div className="space-y-4">
        <PageHeader title="Organization" tenant={tenant} crumbs={[listCrumb, { label: "Organization" }]} />
        <ProblemAlert error={query.error} />
      </div>
    );
  }

  const org = query.data;
  const overview = section.exact;
  return (
    <div className="space-y-4">
      <PageHeader
        title={overview ? org.display_name : `${section.label} · ${org.display_name}`}
        tenant={tenant}
        crumbs={
          overview
            ? [listCrumb, { label: org.display_name }]
            : [
                listCrumb,
                {
                  label: org.display_name,
                  to: "/t/$tenant/organizations/$orgId",
                  params: { tenant, orgId },
                },
                { label: section.label },
              ]
        }
        description={
          overview ? (
            <>
              URL name <code>{org.slug}</code>
            </>
          ) : (
            section.description
          )
        }
      />
      <OrgSectionNav tenant={tenant} orgId={orgId} />
      <Outlet />
    </div>
  );
}

/** The section links: one tab strip (form.tsx tabStripClass) like the user page's tabs. */
function OrgSectionNav({ tenant, orgId }: { tenant: string; orgId: string }) {
  const nav = useRef<HTMLElement>(null);
  // On a narrow screen the strip scrolls sideways; the current section starts in view.
  useEffect(() => scrollCurrentIntoView(nav.current?.querySelector("[aria-current=page]")), []);
  return (
    <nav ref={nav} aria-label="Organization sections">
      <ul className={tabStripClass}>
        {ORG_SECTIONS.map((s) => (
          <li key={s.to} className="shrink-0">
            <Link
              to={s.to}
              params={{ tenant, orgId }}
              activeOptions={{ exact: s.exact }}
              className={`text-muted-foreground -mb-px inline-block border-b-2 border-transparent px-3 py-2 text-sm whitespace-nowrap ${focusRing}`}
              activeProps={{
                className: "border-foreground! text-foreground! font-medium",
                "aria-current": "page",
              }}
            >
              {s.label}
            </Link>
          </li>
        ))}
      </ul>
    </nav>
  );
}

export const Route = createFileRoute("/t/$tenant/organizations/$orgId")({
  component: OrganizationLayout,
});
