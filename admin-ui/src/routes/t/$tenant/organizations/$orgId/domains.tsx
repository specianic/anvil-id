// Domains of one organization: DNS TXT verification and identifier-first routing per domain. The
// heading ("Domains · <organization>") comes from the organization layout.
import { createFileRoute } from "@tanstack/react-router";
import { DomainPanel } from "@/components/DomainPanel";
import { useTenant } from "@/lib/tenant";

function OrgDomainsPage() {
  const tenant = useTenant();
  const { orgId } = Route.useParams();
  return (
    <DomainPanel tenant={tenant} org={orgId} />
  );
}

export const Route = createFileRoute("/t/$tenant/organizations/$orgId/domains")({ component: OrgDomainsPage });
