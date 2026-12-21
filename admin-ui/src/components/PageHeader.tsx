// The header of every console page: breadcrumb, h1, a one-line description and the page actions.
// It is also the console's single page-title mechanism: it sets document.title to
// "<Page> · <Tenant> · AnvilID" (or "<Page> · AnvilID" outside a tenant). Usage:
//
//   <PageHeader
//     title="Clients"
//     tenant={slug}
//     crumbs={[{ label: "Overview", to: "/t/$tenant", params: { tenant: slug } }, { label: "Clients" }]}
//     description="Applications that sign users in through this tenant."
//     actions={<Button asChild><Link …>Create client</Link></Button>}
//   />
//
// The tenant's display name comes from the cached tenant view (useTenantView); until it loads, and if
// it fails, the slug is used. Titles depend on React Query data, so they are set here in an effect
// rather than through route `head` options.
import { Link } from "@tanstack/react-router";
import { ChevronRight } from "lucide-react";
import { Fragment, type ReactNode, useEffect } from "react";
import { useTenantView } from "@/lib/tenant";

export interface Crumb {
  label: string;
  /** Route path (e.g. "/t/$tenant/clients"); the last crumb is the current page and is never linked. */
  to?: string;
  params?: Record<string, string>;
}

interface PageHeaderProps {
  /** The h1 text and the first segment of the document title. */
  title: string;
  /** Tenant slug; its display name becomes the second title segment. */
  tenant?: string;
  crumbs?: Crumb[];
  /** One line under the h1. */
  description?: ReactNode;
  /** Primary action (and optional overflow), right-aligned on the h1's row; wraps under the title on a phone. */
  actions?: ReactNode;
}

const APP_NAME = "AnvilID";

export function pageTitle(title: string, tenantName?: string): string {
  return [title, tenantName, APP_NAME].filter(Boolean).join(" · ");
}

function useDocumentTitle(title: string): void {
  useEffect(() => {
    document.title = title;
  }, [title]);
}

function DocumentTitle({ title }: { title: string }) {
  useDocumentTitle(pageTitle(title));
  return null;
}

function TenantDocumentTitle({ title, tenant }: { title: string; tenant: string }) {
  const view = useTenantView(tenant);
  useDocumentTitle(pageTitle(title, view.data?.display_name || tenant));
  return null;
}

function Breadcrumb({ crumbs }: { crumbs: Crumb[] }) {
  return (
    <nav aria-label="Breadcrumb">
      <ol className="text-muted-foreground flex flex-wrap items-center gap-1 text-sm">
        {crumbs.map((crumb, i) => {
          const last = i === crumbs.length - 1;
          return (
            <Fragment key={`${i}-${crumb.label}`}>
              <li className="min-w-0 break-words">
                {last || !crumb.to ? (
                  <span aria-current={last ? "page" : undefined} className={last ? "text-foreground" : undefined}>
                    {crumb.label}
                  </span>
                ) : (
                  <Link
                    // Crumb paths are route paths supplied by the page; the typed route union cannot
                    // be expressed for a generic list.
                    to={crumb.to as never}
                    params={crumb.params as never}
                    className="text-link rounded-sm underline-offset-4 hover:underline focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none"
                  >
                    {crumb.label}
                  </Link>
                )}
              </li>
              {!last && (
                <li aria-hidden="true" className="flex items-center">
                  <ChevronRight className="size-3.5" />
                </li>
              )}
            </Fragment>
          );
        })}
      </ol>
    </nav>
  );
}

export function PageHeader({ title, tenant, crumbs, description, actions }: PageHeaderProps) {
  return (
    <header className="space-y-2">
      {tenant ? <TenantDocumentTitle title={title} tenant={tenant} /> : <DocumentTitle title={title} />}
      {crumbs && crumbs.length > 0 && <Breadcrumb crumbs={crumbs} />}
      {/* From md up: the h1 and the actions share row 1 (actions top-aligned, never pushed down by a
          long description), the description spans row 2 under both columns (up to 65ch), so a wide
          action row never squeezes it (09.3-23, re-review D). Below md the actions wrap under the
          title block. */}
      <div className="grid grid-cols-1 items-start gap-x-3 gap-y-1 md:grid-cols-[minmax(0,1fr)_auto]">
        <h1 className="min-w-0 text-xl font-semibold break-words">{title}</h1>
        {description && (
          <p className="text-muted-foreground max-w-prose text-sm md:col-span-2 md:col-start-1 md:row-start-2" data-testid="page-header-description">
            {description}
          </p>
        )}
        {actions && (
          <div className="flex flex-wrap gap-2 max-md:mt-2 md:col-start-2 md:row-start-1 md:flex-nowrap md:justify-end" data-testid="page-header-actions">
            {actions}
          </div>
        )}
      </div>
    </header>
  );
}
