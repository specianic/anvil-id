// Client branding: overrides of the tenant theme for one client's sign-in and consent pages
// (tokens per field; the client's custom CSS follows the tenant's), with a live preview.
import { useQuery } from "@tanstack/react-query";
import { Link, createFileRoute } from "@tanstack/react-router";
import { useMemo } from "react";
import { api, unwrap } from "@/api/client";
import { useTenant } from "@/lib/tenant";
import { ProblemAlert } from "@/components/ProblemAlert";
import { ThemeEditor } from "@/components/ThemeEditor";
import { type BrandingScope, brandingQueryKey } from "@/components/ThemePreview";
import { PageHeader } from "@/components/PageHeader";
import { Skeleton } from "@/components/ui/skeleton";

function ClientBrandingPage() {
  const tenant = useTenant();
  const { clientId } = Route.useParams();
  const scope = useMemo<BrandingScope>(() => ({ kind: "client", tenant, clientId }), [tenant, clientId]);

  const client = useQuery({
    queryKey: ["client", tenant, clientId],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/clients/{client_id}", {
          params: { path: { slug: tenant, client_id: clientId } },
          signal,
        }),
      ),
  });
  const branding = useQuery({
    queryKey: brandingQueryKey(scope),
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/clients/{client_id}/branding", {
          params: { path: { slug: tenant, client_id: clientId } },
          signal,
        }),
      ),
    // The editor keeps local edits; a background refetch must not replace its starting point.
    refetchOnWindowFocus: false,
  });

  return (
    <section className="space-y-4">
      <PageHeader
        title={`Branding of ${client.data?.name ?? clientId}`}
        tenant={tenant}
        crumbs={[
          { label: "Applications", to: "/t/$tenant/clients", params: { tenant } },
          { label: client.data?.name ?? "Application", to: "/t/$tenant/clients/$clientId", params: { tenant, clientId } },
          { label: "Branding" },
        ]}
        description={
          <>
            Overrides the{" "}
            <Link to="/t/$tenant/branding" params={{ tenant }} className="text-link underline underline-offset-4">
              tenant branding
            </Link>{" "}
            on the sign-in and consent pages of this application.
          </>
        }
      />
      {branding.isPending ? (
        <div role="status" aria-label="Loading branding" className="space-y-2">
          <Skeleton className="h-6 w-1/2" />
          <Skeleton className="h-6 w-2/3" />
        </div>
      ) : branding.isError ? (
        <ProblemAlert error={branding.error} />
      ) : (
        // Keyed by client so another client starts with its own stored branding.
        <ThemeEditor key={clientId} scope={scope} view={branding.data} />
      )}
    </section>
  );
}

export const Route = createFileRoute("/t/$tenant/branding/$clientId")({ component: ClientBrandingPage });
