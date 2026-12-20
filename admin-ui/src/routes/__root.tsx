import { Link, Outlet, createRootRoute, useRouterState } from "@tanstack/react-router";
import { AuthProvider } from "@/auth/AuthProvider";
import { currentReturnTo } from "@/auth/oidc";
import { AppShell } from "@/components/AppShell";
import { PageHeader } from "@/components/PageHeader";

function Root() {
  const pathname = useRouterState({ select: (s) => s.location.pathname });
  // The OIDC callback runs before a session exists; every other route requires a signed-in admin.
  if (pathname === "/callback") return <Outlet />;
  return (
    <AuthProvider returnTo={currentReturnTo()}>
      <AppShell>
        <Outlet />
      </AppShell>
    </AuthProvider>
  );
}

function NotFound() {
  return (
    <div className="space-y-4" data-testid="page-not-found">
      <PageHeader title="Page not found" description="This console page does not exist." />
      <Link to="/tenants" className="text-link text-sm underline underline-offset-4">
        All tenants
      </Link>
    </div>
  );
}

export const Route = createRootRoute({
  component: Root,
  notFoundComponent: NotFound,
});
