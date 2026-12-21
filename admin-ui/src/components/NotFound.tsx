// The not-found state of a console detail page (09.3-23, re-review B): a 404 from the item's GET is
// not an error to show raw ("Not Found (404)" / "not found"), it is a missing item. The page shows
// a heading that names the kind ("User not found"), one sentence that names the tenant and a way
// back to the list. Every other error keeps ProblemAlert and its problem details. Usage:
//
//   if (isNotFound(query.error))
//     return <NotFound kind="user" tenant={tenant} list={{ label: "Users", to: "/t/$tenant/users" }} />;
//
// The tenant layout has its own not-found panel for a tenant that does not exist (routes/t/$tenant.tsx).
import { Link } from "@tanstack/react-router";
import { ArrowLeft } from "lucide-react";
import { ApiError } from "@/api/client";
import { PageHeader } from "@/components/PageHeader";
import { Button } from "@/components/ui/button";
import { useTenantView } from "@/lib/tenant";

/** Whether a query failed because the item does not exist (HTTP 404). */
export function isNotFound(error: unknown): boolean {
  return error instanceof ApiError && error.status === 404;
}

interface NotFoundProps {
  /** The item kind in lower case, as in a sentence: "user", "application", "webhook endpoint". */
  kind: string;
  tenant: string;
  /** The list page the item belongs to: its label (as in the navigation) and route path. */
  list: { label: string; to: string };
  testId?: string;
}

function capitalize(s: string): string {
  return s.charAt(0).toUpperCase() + s.slice(1);
}

export function NotFound({ kind, tenant, list, testId = "not-found" }: NotFoundProps) {
  const view = useTenantView(tenant);
  const tenantName = view.data?.display_name || tenant;
  return (
    <section className="space-y-4" data-testid={testId}>
      <PageHeader
        title={`${capitalize(kind)} not found`}
        tenant={tenant}
        crumbs={[{ label: list.label, to: list.to, params: { tenant } }, { label: "Not found" }]}
        description={`There is no such ${kind} in ${tenantName}. It may have been deleted, or the link is out of date.`}
      />
      <Button asChild variant="outline">
        {/* Route paths come from the caller; the typed route union cannot express a generic one. */}
        <Link to={list.to as never} params={{ tenant } as never} data-testid="not-found-back">
          <ArrowLeft aria-hidden="true" />
          Back to {list.label.toLowerCase()}
        </Link>
      </Button>
    </section>
  );
}
