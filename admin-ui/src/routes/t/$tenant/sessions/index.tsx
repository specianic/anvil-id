import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, createFileRoute } from "@tanstack/react-router";
import { createColumnHelper } from "@tanstack/react-table";
import { useMemo, useState } from "react";
import { api, unwrap } from "@/api/client";
import { labelFor, useTenant } from "@/lib/tenant";
import type { components } from "@/api/schema";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { DataTable, type DataTableFeatures, useCursorPager } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { PageHeader } from "@/components/PageHeader";
import { StatusBadge } from "@/components/StatusBadge";
import { StatusMessage } from "@/components/form";
import { Button } from "@/components/ui/button";
import { formatDateTime } from "@/lib/format";

type SessionView = components["schemas"]["SessionView"];

const PAGE_SIZE = 50;
const col = createColumnHelper<DataTableFeatures, SessionView>();
/** A session that ends (absolute or idle expiry) within this window is marked "Expires soon". */
const EXPIRES_SOON_MS = 60 * 60 * 1000;

function endsAt(session: SessionView): number {
  return Math.min(Date.parse(session.expires_at), Date.parse(session.idle_expires_at));
}

function SessionStatus({ session }: { session: SessionView }) {
  const ends = endsAt(session);
  const title = `Ends ${formatDateTime(new Date(ends).toISOString())} unless the user is active again (absolute expiry ${formatDateTime(session.expires_at)}).`;
  return ends - Date.now() < EXPIRES_SOON_MS ? (
    <StatusBadge tone="warning" title={title}>
      Expires soon
    </StatusBadge>
  ) : (
    <StatusBadge tone="success" title={title}>
      Active
    </StatusBadge>
  );
}

function SessionsPage() {
  const tenant = useTenant();
  const pager = useCursorPager();
  const queryClient = useQueryClient();
  const [target, setTarget] = useState<SessionView | null>(null);
  const [status, setStatus] = useState<string | null>(null);

  const query = useQuery({
    queryKey: ["sessions", tenant, pager.after],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/sessions", {
          params: { path: { slug: tenant }, query: { limit: PAGE_SIZE, after: pager.after } },
          signal,
        }),
      ),
    placeholderData: keepPreviousData,
  });

  const revoke = useMutation({
    mutationFn: async (session: SessionView) => {
      await api.DELETE("/api/admin/v1/tenants/{slug}/sessions/{session_id}", {
        params: { path: { slug: tenant, session_id: session.id } },
      });
      return session;
    },
    onSuccess: async (session) => {
      setTarget(null);
      setStatus(`Session ${session.id} revoked.`);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["sessions"] }),
        queryClient.invalidateQueries({ queryKey: ["user-sessions", tenant, session.user_id] }),
      ]);
    },
  });

  const columns = useMemo(
    () =>
      col.columns([
        col.accessor("user_id", {
          header: "User",
          meta: { mobile: "title", truncate: true },
          cell: (info) => (
            <Link
              to="/t/$tenant/users/$userId"
              params={{ tenant, userId: info.getValue() }}
              search={{ tab: "sessions" }}
              className="font-mono text-xs underline-offset-4 hover:underline focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none"
            >
              {info.getValue()}
            </Link>
          ),
        }),
        col.display({ id: "status", header: "Status", meta: { mobile: "badge" }, cell: (info) => <SessionStatus session={info.row.original} /> }),
        col.accessor("ip", { header: "IP address", cell: (info) => info.getValue() ?? "—" }),
        col.accessor("user_agent", {
          header: "User agent",
          meta: { truncate: true },
          cell: (info) => <span className="text-xs max-md:wrap-anywhere">{info.getValue() ?? "—"}</span>,
        }),
        col.accessor("created_at", { header: "Created", meta: { mobile: "hidden" }, cell: (info) => formatDateTime(info.getValue()) }),
        col.accessor("last_seen_at", { header: "Last seen", cell: (info) => formatDateTime(info.getValue()) }),
        col.display({
          id: "actions",
          header: () => <span className="sr-only">Actions</span>,
          meta: { fit: true },
          cell: (info) => (
            <Button
              variant="outline"
              size="sm"
              onClick={() => setTarget(info.row.original)}
              aria-label={`Revoke session ${info.row.original.id}`}
            >
              Revoke
            </Button>
          ),
        }),
      ]),
    [],
  );

  return (
    <section className="space-y-4">
      <PageHeader
        title={labelFor("/t/$tenant/sessions", tenant) || "Sessions"}
        tenant={tenant}
        description="Active browser sessions in this tenant. Revoking a session signs the user out and revokes the tokens issued from it."
      />
      <StatusMessage message={status} />
      <DataTable
        caption="Active sessions"
        columns={columns}
        data={query.data?.items}
        getRowId={(s) => s.id}
        isPending={query.isPending}
        isFetching={query.isFetching}
        error={query.error}
        empty={
          <EmptyState title="No active sessions" testId="sessions-empty">
            A session starts when someone signs in to this tenant and ends when they sign out, it expires, or you revoke
            it here.
          </EmptyState>
        }
        emptyMessage="No active sessions."
        pager={pager}
        itemNoun="sessions"
        nextCursor={query.data?.next_cursor}
      />
      <ConfirmDialog
        open={target !== null}
        title="Revoke session?"
        description={
          <p>
            The user is signed out on that device and its refresh tokens stop working. Session{" "}
            <code>{target?.id}</code>.
          </p>
        }
        confirmLabel="Revoke session"
        onConfirm={() => target && revoke.mutate(target)}
        onCancel={() => {
          revoke.reset();
          setTarget(null);
        }}
        pending={revoke.isPending}
        error={revoke.error}
      />
    </section>
  );
}

export const Route = createFileRoute("/t/$tenant/sessions/")({ component: SessionsPage });
