import { useQuery } from "@tanstack/react-query";
import { Link, useRouterState } from "@tanstack/react-router";
import { Menu, X } from "lucide-react";
import { type ReactNode, useEffect, useRef, useState } from "react";
import { api, unwrap } from "@/api/client";
import { useAuth } from "@/auth/AuthProvider";
import { ACCOUNT_LINKS, AccountMenu, accountLinkClass } from "@/components/AccountMenu";
import { Modal } from "@/components/ConfirmDialog";
import { TenantSwitcher } from "@/components/TenantSwitcher";
import { Button } from "@/components/ui/button";
import { INSTALLATION_PAGES, lastTenant, navGroupsFor, useOptionalTenant, useTenantView } from "@/lib/tenant";

// The console shell. The main navigation is rendered from TENANT_PAGES (lib/tenant.ts), grouped
// under eyebrow headings, for the tenant of the route; on the tenant list and create pages it is the
// installation navigation (INSTALLATION_PAGES).
//
// Desktop (768px and wider): header with brand, tenant switcher and the account menu (AccountMenu);
// the navigation and the running version in a sidebar.
// Phone: one sticky 56px bar (brand, "Menu" with aria-expanded / aria-controls="main-nav") and an
// off-canvas drawer on the native-<dialog> Modal holding the tenant switcher, the same navigation,
// the account entries and the version. The navigation is rendered in one place only (sidebar or
// drawer), so the id main-nav exists once.
//
// After every route change a polite live region announces the new document.title and focus moves
// to <main> (unless the page already put focus inside it).

const NAV_ID = "main-nav";
const DESKTOP_QUERY = "(min-width: 768px)";

/** True while the viewport matches `query`; follows changes (rotation, resizing). */
function useMediaQuery(query: string): boolean {
  const [matches, setMatches] = useState(() => window.matchMedia(query).matches);
  useEffect(() => {
    const list = window.matchMedia(query);
    const onChange = () => setMatches(list.matches);
    onChange();
    list.addEventListener("change", onChange);
    return () => list.removeEventListener("change", onChange);
  }, [query]);
  return matches;
}

/**
 * The route announcer: on every pathname change (not the first render) the polite live region
 * reads the new document.title and focus moves to #main, so screen reader and keyboard users land
 * on the new page. A page that moved focus into <main> itself (an autofocused field) keeps it.
 */
function RouteAnnouncer({ pathname, blocked }: { pathname: string; blocked: boolean }) {
  const [message, setMessage] = useState("");
  const first = useRef(true);
  const pending = useRef(false);
  useEffect(() => {
    if (first.current) {
      first.current = false;
      return;
    }
    pending.current = true;
  }, [pathname]);
  // `blocked` while the phone drawer is still open (the rest of the page is inert): announce and
  // move focus once it has closed.
  useEffect(() => {
    if (!pending.current || blocked) return;
    // Page titles are set in the pages' effects (PageHeader); read it on the next frame.
    const frame = requestAnimationFrame(() => {
      pending.current = false;
      setMessage(document.title);
      const main = document.getElementById("main");
      if (main && !main.contains(document.activeElement)) main.focus({ preventScroll: true });
    });
    return () => cancelAnimationFrame(frame);
  }, [pathname, blocked]);
  return (
    <div aria-live="polite" aria-atomic="true" className="sr-only" data-testid="route-announcer">
      {message}
    </div>
  );
}
const focusRing = "focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none";

// The running server version, from the admin-only GET /api/admin/v1/system/info. The shell renders
// only for a signed-in administrator, so the version never reaches the unauthenticated console;
// on any error (e.g. a token without admin scopes) it shows nothing. Placed at the bottom of the
// sidebar (desktop) or the drawer (phone).
function VersionFooter() {
  const { data } = useQuery({
    queryKey: ["system", "info"],
    queryFn: async ({ signal }) => unwrap(await api.GET("/api/admin/v1/system/info", { signal })),
    staleTime: Number.POSITIVE_INFINITY,
    retry: false,
  });
  if (!data?.version) return null;
  return (
    <p className="text-muted-foreground px-3 text-xs" data-testid="console-version">
      AnvilID {data.version}
    </p>
  );
}

/** Text of the signed-in admin in the header: email, else name, else the subject. */
function adminLabel(profile: { email?: string; name?: string; preferred_username?: string; sub: string }): string {
  return profile.email ?? profile.name ?? profile.preferred_username ?? profile.sub;
}

const navLinkClass = `text-muted-foreground hover:text-foreground hover:bg-accent block rounded-md border-l-2 border-transparent px-3 py-1.5 text-sm ${focusRing}`;
const navLinkActive = { className: "border-link! bg-accent text-foreground font-medium", "aria-current": "page" } as const;

/** Heading id of a navigation group: "Branding & email" -> "main-nav-branding-email". */
function groupHeadingId(navId: string, group: string): string {
  return `${navId}-${group.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "")}`;
}

function MainNav({ tenant, id, className }: { tenant: string; id: string; className: string }) {
  return (
    <nav aria-label="Main" id={id} className={className}>
      <div className="space-y-5">
        {navGroupsFor(tenant).map(({ group, pages }) => {
          const headingId = group ? groupHeadingId(id, group) : undefined;
          return (
            <div key={group ?? ""}>
              {group && (
                <h2
                  id={headingId}
                  className="text-muted-foreground mb-1 px-3 text-xs font-semibold tracking-[0.14em] uppercase"
                >
                  {group}
                </h2>
              )}
              <ul className="space-y-0.5">
                {pages.map((item) => (
                  <li key={item.to}>
                    <Link
                      to={item.to}
                      params={{ tenant }}
                      activeOptions={{ exact: item.to === "/t/$tenant" || item.to === "/t/$tenant/settings" }}
                      className={navLinkClass}
                      activeProps={navLinkActive}
                    >
                      {item.label}
                    </Link>
                  </li>
                ))}
              </ul>
            </div>
          );
        })}
      </div>
    </nav>
  );
}

/** The installation's navigation on the tenant list and create pages (no tenant is open there). */
function InstallationNav({ id, className }: { id: string; className: string }) {
  return (
    <nav aria-label="Main" id={id} className={className}>
      <ul className="space-y-0.5">
        {INSTALLATION_PAGES.map((item) => (
          <li key={item.label}>
            <Link
              to={item.to}
              params={"params" in item ? item.params : undefined}
              activeOptions={{ exact: true }}
              className={navLinkClass}
              activeProps={navLinkActive}
            >
              {item.label}
            </Link>
          </li>
        ))}
      </ul>
    </nav>
  );
}

/**
 * The phone bar's tenant name (N13): the display name of the route's tenant (the slug until the
 * view loads or if it fails), truncated with the full name in its title. Outside a tenant (the
 * tenant list and create pages) nothing is shown.
 */
function PhoneBarTenant() {
  const slug = useOptionalTenant();
  return slug ? <PhoneBarTenantName slug={slug} /> : null;
}

function PhoneBarTenantName({ slug }: { slug: string }) {
  const view = useTenantView(slug);
  const name = view.data?.display_name || slug;
  return (
    <span className="text-muted-foreground min-w-0 flex-1 truncate text-sm" title={name} data-testid="phone-bar-tenant">
      {name}
    </span>
  );
}

export function AppShell({ children }: { children: ReactNode }) {
  const { user, signOut } = useAuth();
  const who = adminLabel(user.profile);
  const tenant = useOptionalTenant() ?? lastTenant();
  const desktop = useMediaQuery(DESKTOP_QUERY);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const menuButton = useRef<HTMLButtonElement>(null);
  const returnFocus = useRef(false);
  const pathname = useRouterState({ select: (s) => s.location.pathname });

  // The tenant list and create pages belong to the installation, not to a tenant.
  const installation = pathname === "/tenants" || pathname.startsWith("/tenants/");
  const nav = (className: string) =>
    installation ? (
      <InstallationNav id={NAV_ID} className={className} />
    ) : (
      <MainNav tenant={tenant} id={NAV_ID} className={className} />
    );

  // Following a link closes the drawer (focus then goes to <main>, see RouteAnnouncer); so does
  // growing to the desktop layout.
  useEffect(() => {
    setDrawerOpen(false);
  }, [pathname, desktop]);

  // Closed by Escape or its close button: focus returns to Menu (after the dialog has closed).
  useEffect(() => {
    if (!drawerOpen && returnFocus.current) {
      returnFocus.current = false;
      menuButton.current?.focus();
    }
  }, [drawerOpen]);
  const closeDrawer = () => {
    returnFocus.current = true;
    setDrawerOpen(false);
  };

  return (
    // A flex column so the sidebar row fills the rest of the viewport height (its border and
    // background reach the bottom of the screen on short pages).
    <div className="flex min-h-screen flex-col">
      <a
        href="#main"
        className={`bg-background sr-only rounded-md border px-3 py-2 focus:not-sr-only focus:absolute focus:top-2 focus:left-2 focus:z-50 ${focusRing}`}
      >
        Skip to content
      </a>
      <RouteAnnouncer pathname={pathname} blocked={drawerOpen} />
      {desktop ? (
        <header className="border-b">
          <div className="mx-auto flex max-w-7xl flex-wrap items-center gap-x-6 gap-y-2 px-4 py-3">
            <span className="font-semibold tracking-[0.14em] uppercase">AnvilID</span>
            <TenantSwitcher />
            <div className="ml-auto">
              <AccountMenu label={who} onSignOut={() => void signOut()} />
            </div>
          </div>
        </header>
      ) : (
        <header className="bg-background sticky top-0 z-40 flex h-14 items-center gap-3 border-b px-4">
          <span className="shrink-0 font-semibold tracking-[0.14em] uppercase">AnvilID</span>
          <PhoneBarTenant />
          <Button
            className="ml-auto shrink-0"
            ref={menuButton}
            variant="outline"
            size="sm"
            aria-expanded={drawerOpen}
            aria-controls={NAV_ID}
            onClick={() => setDrawerOpen(true)}
          >
            <Menu aria-hidden="true" />
            Menu
          </Button>
        </header>
      )}
      {!desktop && (
        <Modal
          open={drawerOpen}
          onClose={closeDrawer}
          title="Menu"
          placement="side"
          className="max-w-xs p-4"
          titleAction={
            <Button variant="ghost" size="icon-sm" aria-label="Close" onClick={closeDrawer}>
              <X aria-hidden="true" />
            </Button>
          }
        >
          <div className="space-y-5">
            <TenantSwitcher layout="stacked" />
            {nav("")}
            <section aria-labelledby="drawer-account-heading" className="space-y-1 border-t pt-4">
              <h2
                id="drawer-account-heading"
                className="text-muted-foreground mb-1 px-3 text-xs font-semibold tracking-[0.14em] uppercase"
              >
                Account
              </h2>
              <p className="truncate px-3 text-sm" title={who} data-testid="drawer-admin">
                {who}
              </p>
              <ul className="space-y-0.5">
                {ACCOUNT_LINKS.map((link) => (
                  <li key={link.href}>
                    <a href={link.href} className={accountLinkClass}>
                      {link.label}
                    </a>
                  </li>
                ))}
                <li>
                  <button
                    type="button"
                    className={`${accountLinkClass} w-full text-left`}
                    onClick={() => void signOut()}
                  >
                    Sign out
                  </button>
                </li>
              </ul>
            </section>
            <VersionFooter />
          </div>
        </Modal>
      )}
      <div className="mx-auto flex w-full max-w-7xl flex-1 flex-col md:flex-row">
        {desktop && (
          <aside className="flex w-60 shrink-0 flex-col justify-between gap-6 border-r px-1 py-4">
            {nav("")}
            <VersionFooter />
          </aside>
        )}
        <main id="main" tabIndex={-1} className="min-w-0 flex-1 px-4 py-6 focus:outline-none md:px-8">
          {children}
        </main>
      </div>
    </div>
  );
}
