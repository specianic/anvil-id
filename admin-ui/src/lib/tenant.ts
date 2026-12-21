// The tenant the console works on comes from the route (`/console/t/$tenant/...`, 05-04). Every
// tenant-scoped page and component reads it through useTenant(); nothing hardcodes a tenant.
import { useQuery } from "@tanstack/react-query";
import { useParams } from "@tanstack/react-router";
import { api, unwrap } from "@/api/client";

/**
 * The installation's default tenant: opened when no tenant was used before in this browser tab,
 * and served at the public URL itself (no /t/{slug} prefix needed).
 */
export const DEFAULT_TENANT = "default";
/** The installation's own tenant: its users are the console admins. It cannot be deleted. */
export const SYSTEM_TENANT = "system";
/** Tenants the API refuses to delete (403). */
export const UNDELETABLE_TENANTS: readonly string[] = [SYSTEM_TENANT, DEFAULT_TENANT];

/** Client-side mirror of the API's slug rule: 2-63 characters of a-z, 0-9 and '-'. The API decides. */
export const SLUG_PATTERN = /^[a-z0-9-]{2,63}$/;

const LAST_TENANT_KEY = "anvilid.console.tenant";

/** The slug of the tenant in the current route. Only valid below the `/t/$tenant` layout route. */
export function useTenant(): string {
  return useParams({ from: "/t/$tenant", select: (p) => p.tenant });
}

/** The tenant of the current route, or undefined outside tenant pages (tenant list, create page). */
export function useOptionalTenant(): string | undefined {
  return useParams({ strict: false, select: (p) => p.tenant });
}

/** The tenant used last in this browser tab, or `default`. */
export function lastTenant(): string {
  try {
    const stored = window.sessionStorage.getItem(LAST_TENANT_KEY);
    if (stored && SLUG_PATTERN.test(stored)) return stored;
  } catch {
    // Storage unavailable (privacy mode): fall back.
  }
  return DEFAULT_TENANT;
}

export function rememberTenant(slug: string): void {
  try {
    window.sessionStorage.setItem(LAST_TENANT_KEY, slug);
  } catch {
    // Storage unavailable: the console still works, it just opens `default` next time.
  }
}

/** Forget the remembered tenant if it is `slug` (after the tenant was deleted). */
export function forgetTenant(slug: string): void {
  try {
    if (window.sessionStorage.getItem(LAST_TENANT_KEY) === slug) window.sessionStorage.removeItem(LAST_TENANT_KEY);
  } catch {
    // Storage unavailable: nothing remembered.
  }
}

/**
 * The discovery document of a tenant on this installation (same origin). The default tenant is
 * served at the public URL itself (issuer = public URL, TenantBase::Root); every other tenant
 * under /t/{slug} (issuer = public URL + /t/{slug}).
 */
export function discoveryPath(slug: string): string {
  if (slug === DEFAULT_TENANT) return "/.well-known/openid-configuration";
  return `/t/${encodeURIComponent(slug)}/.well-known/openid-configuration`;
}

/**
 * The OpenID discovery document of a tenant (read for `ui_locales_supported`). The issuer and the
 * discovery URL shown in the console come from the tenant view (`issuer`, `discovery_url`, 05-23).
 */
export interface Discovery {
  issuer: string;
  ui_locales_supported?: string[];
}

export function discoveryQueryKey(slug: string) {
  return ["discovery", slug] as const;
}

async function fetchDiscovery(slug: string, signal: AbortSignal): Promise<Discovery> {
  const response = await fetch(discoveryPath(slug), { signal, headers: { Accept: "application/json" } });
  if (!response.ok) throw new Error(`Discovery answered ${response.status}.`);
  const body: unknown = await response.json();
  if (typeof body !== "object" || body === null || typeof (body as { issuer?: unknown }).issuer !== "string") {
    throw new Error("Discovery returned no issuer.");
  }
  return body as Discovery;
}

export function useDiscovery(slug: string) {
  return useQuery({
    queryKey: discoveryQueryKey(slug),
    queryFn: ({ signal }) => fetchDiscovery(slug, signal),
    staleTime: 5 * 60_000,
  });
}

/** Query key of one tenant's view (GET /tenants/{slug}); shared by the layout route and the pages. */
export function tenantQueryKey(slug: string) {
  return ["tenant", slug] as const;
}

export function useTenantView(slug: string) {
  return useQuery({
    queryKey: tenantQueryKey(slug),
    queryFn: async ({ signal }) =>
      unwrap(await api.GET("/api/admin/v1/tenants/{slug}", { params: { path: { slug } }, signal })),
  });
}

/** Headings of the main navigation, in display order (Overview stands alone, without a heading). */
export const NAV_GROUPS = [
  "Applications",
  "Authentication",
  "Users",
  "Branding & email",
  "Security",
  "Developer",
  "Tenant",
] as const;

export type NavGroup = (typeof NAV_GROUPS)[number];

/** Group headings that read differently in the system tenant (its users are the administrators). */
const SYSTEM_GROUP_HEADINGS: Partial<Record<NavGroup, string>> = { Users: "Administration" };

/**
 * Where a console section exists: in every tenant, only in application tenants, or only in the
 * system tenant.
 */
export type PageScope = "all" | "application" | "system";

interface TenantPageEntry {
  to: string;
  label: string;
  /** Label in the system tenant, where the section concerns the installation's administrators. */
  systemLabel?: string;
  /** Navigation group; null for Overview, which is rendered without a heading. */
  group: NavGroup | null;
  /** Group in the system tenant, when it differs. */
  systemGroup?: NavGroup;
  /** API availability: see pageAvailableIn. */
  scope: PageScope;
  /**
   * Whether the main navigation shows the section in the system tenant. Navigation visibility only:
   * a hidden section stays reachable by URL wherever `scope` allows it.
   */
  systemNav: boolean;
}

/**
 * The tenant-scoped console sections: the single source of the main navigation (grouped by `group`)
 * and of the tenant switcher's "keep the section" logic. `scope: "application"` marks sections the
 * API refuses in the system tenant (organizations do not exist there); `scope: "system"` marks
 * sections that exist only there (admin API clients are system-tenant clients). `systemNav` decides
 * what the system tenant's navigation lists, so it stays about administering the installation.
 */
export const TENANT_PAGES = [
  { to: "/t/$tenant", label: "Overview", group: null, scope: "all", systemNav: true },
  { to: "/t/$tenant/clients", label: "Applications", group: "Applications", scope: "all", systemNav: false },
  {
    to: "/t/$tenant/settings",
    label: "Sign-in & sign-up",
    systemLabel: "Admin sign-in",
    group: "Authentication",
    systemGroup: "Users",
    scope: "all",
    systemNav: true,
  },
  {
    to: "/t/$tenant/connections",
    label: "Social & enterprise login",
    group: "Authentication",
    scope: "all",
    systemNav: true,
  },
  {
    to: "/t/$tenant/users",
    label: "Users",
    systemLabel: "Administrators",
    group: "Users",
    scope: "all",
    systemNav: true,
  },
  { to: "/t/$tenant/organizations", label: "Organizations", group: "Users", scope: "application", systemNav: false },
  { to: "/t/$tenant/roles", label: "Roles", group: "Users", scope: "all", systemNav: false },
  { to: "/t/$tenant/attributes", label: "Attributes", group: "Users", scope: "all", systemNav: false },
  { to: "/t/$tenant/sessions", label: "Sessions", group: "Users", scope: "all", systemNav: true },
  { to: "/t/$tenant/branding", label: "Branding", group: "Branding & email", scope: "all", systemNav: true },
  { to: "/t/$tenant/email", label: "Email", group: "Branding & email", scope: "all", systemNav: true },
  { to: "/t/$tenant/keys", label: "Signing keys", group: "Security", scope: "all", systemNav: true },
  { to: "/t/$tenant/audit", label: "Audit log", group: "Security", scope: "all", systemNav: true },
  { to: "/t/$tenant/api-clients", label: "Admin API access", group: "Security", scope: "system", systemNav: true },
  { to: "/t/$tenant/webhooks", label: "Webhooks", group: "Developer", scope: "all", systemNav: true },
  { to: "/t/$tenant/settings/config", label: "Configuration", group: "Developer", scope: "all", systemNav: true },
  {
    to: "/t/$tenant/settings/registration",
    label: "App registration",
    group: "Developer",
    scope: "all",
    systemNav: false,
  },
  { to: "/t/$tenant/password-profiles", label: "Password import", group: "Developer", scope: "all", systemNav: false },
  { to: "/t/$tenant/tenant", label: "Tenant settings", group: "Tenant", scope: "all", systemNav: true },
] as const satisfies readonly TenantPageEntry[];

export type TenantPageEntryOf = (typeof TENANT_PAGES)[number];
export type TenantPage = TenantPageEntryOf["to"];

/** The label of a section in `tenant`: the system label in the system tenant, else the label. */
export function labelFor(page: TenantPage | TenantPageEntryOf, tenant: string): string {
  const entry: TenantPageEntry | undefined =
    typeof page === "string" ? TENANT_PAGES.find((p) => p.to === page) : page;
  if (!entry) return "";
  return tenant === SYSTEM_TENANT && entry.systemLabel ? entry.systemLabel : entry.label;
}

/** A navigation entry as rendered: the section with its label for the tenant. */
export type NavPage = Omit<TenantPageEntryOf, "label"> & { label: string };

/**
 * The sections shown for `tenant`, grouped under NAV_GROUPS in display order (group null = no
 * heading; empty groups are dropped). In the system tenant hidden sections are left out, labels and
 * headings read as administration ("Administration", "Administrators", "Admin sign-in"), and moved
 * sections follow the group's own sections.
 */
export function navGroupsFor(tenant: string): { group: string | null; pages: NavPage[] }[] {
  const system = tenant === SYSTEM_TENANT;
  const visible = TENANT_PAGES.filter((p) => scopeIncludes(p.scope, tenant) && (!system || p.systemNav));
  const groupOf = (p: TenantPageEntry): NavGroup | null => (system && p.systemGroup ? p.systemGroup : p.group);
  const withLabel = (p: TenantPageEntryOf): NavPage => ({ ...p, label: labelFor(p, tenant) });
  const pagesIn = (group: NavGroup | null) => {
    const own = visible.filter((p) => groupOf(p) === group && p.group === group);
    const moved = visible.filter((p) => groupOf(p) === group && p.group !== group);
    return [...own, ...moved].map(withLabel);
  };
  const heading = (group: NavGroup) => (system ? (SYSTEM_GROUP_HEADINGS[group] ?? group) : group);
  return [
    { group: null, pages: pagesIn(null) },
    ...NAV_GROUPS.map((group) => ({ group: heading(group), pages: pagesIn(group) })),
  ].filter((g) => g.pages.length > 0);
}

/** Installation-wide pages, shown as the navigation on /tenants and /tenants/new. */
export const INSTALLATION_PAGES = [
  { to: "/tenants", label: "Tenants" },
  { to: "/tenants/new", label: "Create tenant" },
  { to: "/t/$tenant", label: "System tenant", params: { tenant: SYSTEM_TENANT } },
] as const;

/** Whether a section with `scope` exists in `tenant`. */
function scopeIncludes(scope: PageScope, tenant: string): boolean {
  if (scope === "all") return true;
  return (tenant === SYSTEM_TENANT) === (scope === "system");
}

/**
 * Whether a section exists in `tenant` (sections refused by the API in the system tenant and
 * system-only sections in application tenants do not). Pages not in TENANT_PAGES exist everywhere.
 */
export function pageAvailableIn(page: TenantPage, tenant: string): boolean {
  const entry = TENANT_PAGES.find((p) => p.to === page);
  return entry ? scopeIncludes(entry.scope, tenant) : true;
}
