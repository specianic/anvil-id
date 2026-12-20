// Tenant branding: theme tokens, custom CSS and logo of the tenant's sign-in and consent pages,
// with a live preview. Clients are branded from their own page (Clients -> client -> Branding).
// The logo control comes first; `#logo` (linked from the getting-started checklist) scrolls to it
// once the branding has loaded.
import { useQuery } from "@tanstack/react-query";
import { Link, createFileRoute, useLocation } from "@tanstack/react-router";
import { useEffect, useMemo } from "react";
import { api, unwrap } from "@/api/client";
import { useTenant } from "@/lib/tenant";
import { ProblemAlert } from "@/components/ProblemAlert";
import { ThemeEditor } from "@/components/ThemeEditor";
import { type BrandingScope, brandingQueryKey } from "@/components/ThemePreview";
import { PageHeader } from "@/components/PageHeader";
import { Skeleton } from "@/components/ui/skeleton";

function TenantBrandingPage() {
  const tenant = useTenant();
  const scope = useMemo<BrandingScope>(() => ({ kind: "tenant", tenant }), [tenant]);
  const query = useQuery({
    queryKey: brandingQueryKey(scope),
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/branding", {
          params: { path: { slug: tenant } },
          signal,
        }),
      ),
    // The editor keeps local edits; a background refetch must not replace its starting point.
    refetchOnWindowFocus: false,
  });
  const hash = useLocation({ select: (l) => l.hash });
  const loaded = query.isSuccess;
  useEffect(() => {
    // The router scrolls to a hash on navigation, but the section only exists after the load.
    if (loaded && hash === "logo") document.getElementById("logo")?.scrollIntoView({ block: "start" });
  }, [loaded, hash]);

  return (
    <section className="space-y-4">
      <PageHeader
        title="Branding"
        tenant={tenant}
        crumbs={[{ label: "Overview", to: "/t/$tenant", params: { tenant } }, { label: "Branding" }]}
        description={
          <>
            Your brand colour, logo and look on this tenant's sign-in and consent pages. To brand a single
            application, open it under{" "}
            <Link to="/t/$tenant/clients" params={{ tenant }} className="text-link underline underline-offset-4">
              Applications
            </Link>{" "}
            and choose Branding.
          </>
        }
      />
      {query.isPending ? (
        <div role="status" aria-label="Loading branding" className="space-y-2">
          <Skeleton className="h-6 w-1/2" />
          <Skeleton className="h-6 w-2/3" />
        </div>
      ) : query.isError ? (
        <ProblemAlert error={query.error} />
      ) : (
        <ThemeEditor scope={scope} view={query.data} />
      )}
    </section>
  );
}

export const Route = createFileRoute("/t/$tenant/branding/")({ component: TenantBrandingPage });
