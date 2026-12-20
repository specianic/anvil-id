// Where a tenant's email goes (C-M14): its own SMTP settings, the installation's SMTP server, or
// nowhere. Delivery status comes from GET /tenants/{slug}/email-delivery (09.3-04): one 200 answer
// with `source` tenant | installation | none, so the console never probes GET /smtp for a 404.
// `useEmailDelivery` is the one hook for it.
import { type UseQueryResult, useQuery } from "@tanstack/react-query";
import { api, unwrap } from "@/api/client";
import type { components } from "@/api/schema";

type EmailDeliveryView = components["schemas"]["EmailDeliveryView"];

export function emailDeliveryQueryKey(tenant: string) {
  return ["email-delivery", tenant] as const;
}

/** The tenant's email delivery status (GET email-delivery; never a 404 for "not configured"). */
export function useEmailDelivery(tenant: string): UseQueryResult<EmailDeliveryView> {
  return useQuery({
    queryKey: emailDeliveryQueryKey(tenant),
    queryFn: async ({ signal }) =>
      unwrap(await api.GET("/api/admin/v1/tenants/{slug}/email-delivery", { params: { path: { slug: tenant } }, signal })),
  });
}

/** GET /system/info (version, smtp_configured); same query key as the console footer. */
export function useSystemInfo() {
  return useQuery({
    queryKey: ["system", "info"],
    queryFn: async ({ signal }) => unwrap(await api.GET("/api/admin/v1/system/info", { signal })),
    staleTime: Number.POSITIVE_INFINITY,
    retry: false,
  });
}
