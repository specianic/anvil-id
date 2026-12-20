// Where a tenant's email goes (C-M14): its own SMTP settings, the installation's SMTP server, or
// nowhere. Delivery status comes from GET /tenants/{slug}/email-delivery (09.3-04): one 200 answer
// with `source` tenant | installation | none, so the console never probes GET /smtp for a 404.
// `useEmailDelivery` is the one hook for it.
//
// Deprecated: `fetchTenantSmtp` and `smtpState` (GET /smtp, 404 = none, combined with
// `smtp_configured` of GET /system/info) remain only until their callers move to the hook:
// GettingStarted (plan 10), UserForm's useSmtpAvailable (plan 08) and the email pages (plan 11).
// Plan 16 removes them.
import { type UseQueryResult, useQuery } from "@tanstack/react-query";
import { ApiError, api, unwrap } from "@/api/client";
import type { components } from "@/api/schema";

type SmtpSettingsView = components["schemas"]["SmtpSettingsView"];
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

export function smtpQueryKey(tenant: string) {
  return ["smtp", tenant] as const;
}

/**
 * Tenant SMTP settings, or null when the tenant has none of its own (404).
 * @deprecated Use `useEmailDelivery` for delivery status; removed by plan 16.
 */
export async function fetchTenantSmtp(tenant: string, signal?: AbortSignal): Promise<SmtpSettingsView | null> {
  try {
    return unwrap(await api.GET("/api/admin/v1/tenants/{slug}/smtp", { params: { path: { slug: tenant } }, signal }));
  } catch (error) {
    if (error instanceof ApiError && error.status === 404) return null;
    throw error;
  }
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

/**
 * `tenant`: the tenant's own server; `installation`: no tenant settings, the operator configured an
 * installation server; `none`: neither, so verification, recovery and invitation emails cannot be
 * sent; `unknown`: the installation state could not be read.
 */
export type SmtpState = "tenant" | "installation" | "none" | "unknown";

/** @deprecated Use `useEmailDelivery` (`source`); removed by plan 16. */
export function smtpState(tenantSmtp: SmtpSettingsView | null, smtpConfigured: boolean | undefined): SmtpState {
  if (tenantSmtp !== null) return "tenant";
  if (smtpConfigured === undefined) return "unknown";
  return smtpConfigured ? "installation" : "none";
}
