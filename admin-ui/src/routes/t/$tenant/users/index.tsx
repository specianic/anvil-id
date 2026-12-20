// Users of a tenant: create (password or invitation), exact email search, the import page and the
// bulk NDJSON export (behind one "Import and export" disclosure). In the system tenant the page is
// "Administrators" and its primary action is "Add administrator" (C-H2).
//
// The admin API lists users by cursor and finds one user by exact email (`?email=`); there is no
// prefix search, total count or status filter (each would need a new storage query on both
// backends), so the page offers what the API answers: "Find by email" and an "N users" count of a
// single page.
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, createFileRoute } from "@tanstack/react-router";
import { createColumnHelper } from "@tanstack/react-table";
import { Download, Ellipsis, Plus, Search, Upload, X } from "lucide-react";
import { type FormEvent, type KeyboardEvent, useEffect, useId, useMemo, useRef, useState } from "react";
import { type UserView, api, unwrap } from "@/api/client";
import { SYSTEM_TENANT, labelFor, useTenant } from "@/lib/tenant";
import { AddAdministrator } from "@/components/AddAdministrator";
import { Modal } from "@/components/ConfirmDialog";
import { DataTable, type DataTableFeatures, listIsEmpty, useCursorPager } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { PageHeader } from "@/components/PageHeader";
import { ProblemAlert } from "@/components/ProblemAlert";
import { StatusBadge } from "@/components/StatusBadge";
import { NEW_USER, UserForm, type UserFormValues, useSmtpAvailable, userName } from "@/components/UserForm";
import { StatusMessage, controlClass } from "@/components/form";
import { Button } from "@/components/ui/button";
import { EXPORT_SCOPE_HINT, saveBlob, useCanExportUsers } from "@/lib/export";
import { formatDateTime } from "@/lib/format";
import { cn } from "@/lib/utils";

const PAGE_SIZE = 50;
const col = createColumnHelper<DataTableFeatures, UserView>();

function columnsFor(tenant: string) {
  return col.columns([
    col.accessor((u) => userName(u) ?? "", {
      id: "name",
      header: "Name",
      meta: { mobile: "subtitle" },
      cell: (info) => info.getValue() || <span className="text-muted-foreground">—</span>,
    }),
    col.accessor("email", {
      header: "Email",
      meta: { mobile: "title", truncate: true },
      cell: (info) => (
        <Link
          to="/t/$tenant/users/$userId"
          params={{ tenant, userId: info.row.original.id }}
          className="font-medium break-all underline-offset-4 hover:underline focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none"
        >
          {info.getValue()}
        </Link>
      ),
    }),
    col.accessor("email_verified", {
      header: "Verified",
      meta: { mobile: "hidden" },
      cell: (info) => (info.getValue() ? "Yes" : "No"),
    }),
    col.accessor("status", {
      header: "Status",
      meta: { mobile: "badge" },
      cell: (info) =>
        info.getValue() === "blocked" ? (
          <StatusBadge tone="danger">Blocked</StatusBadge>
        ) : (
          <StatusBadge tone="success">Active</StatusBadge>
        ),
    }),
    col.accessor("created_at", { header: "Created", meta: { mobile: "hidden" }, cell: (info) => formatDateTime(info.getValue()) }),
    col.accessor("last_login_at", { header: "Last login", cell: (info) => formatDateTime(info.getValue()) }),
  ]);
}

/** The failure marker the server appends when a bulk export breaks off mid-stream. */
const EXPORT_FAILED_MARKER = '{"error":"export_failed"}';

/**
 * "Export all users" (one JSON record per line, NDJSON): downloads every user (never password hashes) through the typed client. The
 * menu item triggers it; the outcome is announced on the page (the menu closes on activation).
 */
function useExportAll(tenant: string) {
  const [status, setStatus] = useState<string | null>(null);
  const mutation = useMutation({
    mutationFn: async () => {
      const blob = unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/users/export", {
          params: { path: { slug: tenant } },
          parseAs: "blob",
        }),
      );
      const tail = (await blob.slice(Math.max(0, blob.size - 64)).text()).trim();
      if (tail.endsWith(EXPORT_FAILED_MARKER)) {
        throw new Error("The export broke off on the server before every user was written. Try again.");
      }
      const filename = `${tenant}.users.ndjson`;
      saveBlob(new Blob([blob], { type: "application/x-ndjson" }), filename);
      return filename;
    },
    onMutate: () => setStatus(null),
    onSuccess: (filename) => setStatus(`Downloaded ${filename}.`),
  });
  return { mutation, status };
}

/**
 * The page's secondary actions (Import users, Export all) behind one disclosure button: a plain
 * button with aria-expanded that shows a list of links/buttons below it. Escape and a click outside
 * close it; activating an item closes it too.
 */
function MoreActions({ tenant, exportAll }: { tenant: string; exportAll: ReturnType<typeof useExportAll>["mutation"] }) {
  const canExport = useCanExportUsers();
  const [open, setOpen] = useState(false);
  const menuId = useId();
  const hintId = `${menuId}-export-hint`;
  const formatId = `${menuId}-export-format`;
  const rootRef = useRef<HTMLDivElement>(null);
  const buttonRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!open) return;
    const onPointer = (e: PointerEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("pointerdown", onPointer);
    return () => document.removeEventListener("pointerdown", onPointer);
  }, [open]);

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.key === "Escape" && open) {
      e.stopPropagation();
      setOpen(false);
      buttonRef.current?.focus();
    }
  };

  const itemClass =
    "hover:bg-accent focus-visible:bg-accent flex w-full items-center gap-2 rounded-sm px-3 py-2 text-left text-sm focus-visible:outline-none disabled:pointer-events-none disabled:opacity-50";

  return (
    <div ref={rootRef} className="relative" onKeyDown={onKeyDown}>
      <Button
        ref={buttonRef}
        type="button"
        variant="outline"
        size="sm"
        aria-expanded={open}
        aria-controls={menuId}
        onClick={() => setOpen((o) => !o)}
        data-testid="users-more-actions"
      >
        <Ellipsis aria-hidden="true" />
        Import and export
      </Button>
      <div
        id={menuId}
        hidden={!open}
        className="bg-popover text-popover-foreground absolute right-0 z-20 mt-1 w-64 rounded-md border p-1 shadow-md"
      >
        <ul className="space-y-0.5">
          <li>
            <Link
              to="/t/$tenant/users/import"
              params={{ tenant }}
              className={itemClass}
              onClick={() => setOpen(false)}
              data-testid="import-users-link"
            >
              <Upload aria-hidden="true" className="size-4" />
              Import users
            </Link>
          </li>
          <li>
            <button
              type="button"
              className={itemClass}
              onClick={() => {
                setOpen(false);
                exportAll.mutate();
              }}
              disabled={!canExport || exportAll.isPending}
              aria-describedby={canExport ? formatId : `${formatId} ${hintId}`}
              data-testid="export-all-users"
            >
              <Download aria-hidden="true" className="size-4" />
              {exportAll.isPending ? "Exporting…" : "Export all users"}
            </button>
            <p id={formatId} className="text-muted-foreground px-3 pb-1 text-xs">
              One JSON record per line (NDJSON)
            </p>
            {!canExport && (
              <p id={hintId} className="text-muted-foreground px-3 pb-2 text-xs" data-testid="export-scope-missing">
                {EXPORT_SCOPE_HINT}
              </p>
            )}
          </li>
        </ul>
      </div>
    </div>
  );
}

interface Created {
  user: UserView;
  invited: boolean;
}

/** "Create user": the button that opens the CreateUserDialog. */
function CreateUserButton({ onOpen, variant = "default" }: { onOpen: () => void; variant?: "default" | "outline" }) {
  return (
    <Button size="sm" variant={variant} onClick={onOpen} data-testid="create-user">
      <Plus aria-hidden="true" />
      Create user
    </Button>
  );
}

/**
 * UserForm in a dialog; the outcome is announced on the list. Opened by the header's Create user
 * button or, while the list is empty, by the empty state's action.
 */
function CreateUserDialog({
  tenant,
  open,
  setOpen,
  onCreated,
}: {
  tenant: string;
  open: boolean;
  setOpen: (open: boolean) => void;
  onCreated: (c: Created) => void;
}) {
  const queryClient = useQueryClient();
  const smtpAvailable = useSmtpAvailable(tenant);
  const create = useMutation({
    mutationFn: async (values: UserFormValues): Promise<Created> => {
      const invited = values.method === "invite";
      const user = unwrap(
        await api.POST("/api/admin/v1/tenants/{slug}/users", {
          params: { path: { slug: tenant } },
          body: {
            email: values.email,
            ...(values.username ? { username: values.username } : {}),
            ...(values.emailVerified ? { email_verified: true } : {}),
            ...(invited ? { invite: true } : { password: values.password }),
          },
        }),
      );
      return { user, invited };
    },
    onSuccess: async (created) => {
      setOpen(false);
      onCreated(created);
      await queryClient.invalidateQueries({ queryKey: ["users", tenant] });
    },
  });
  const close = () => {
    setOpen(false);
    create.reset();
  };
  return (
    <>
      <Modal open={open} onClose={close} title="Create user">
        <UserForm
          mode="create"
          initial={NEW_USER}
          pending={create.isPending}
          error={create.error}
          onSubmit={(values) => create.mutate(values)}
          smtpAvailable={smtpAvailable}
        />
        <div className="flex justify-end">
          <Button type="button" variant="outline" onClick={close} disabled={create.isPending}>
            Cancel
          </Button>
        </div>
      </Modal>
    </>
  );
}

/** Exact email lookup (`?email=`): at most one user. */
function EmailSearch({ value, onSearch }: { value: string; onSearch: (email: string) => void }) {
  const id = useId();
  const [draft, setDraft] = useState(value);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    onSearch(draft.trim());
  };
  return (
    <form role="search" onSubmit={submit} className="space-y-1.5" aria-label="Find a user by email">
      <label htmlFor={id} className="block text-sm font-medium">
        Find by email
      </label>
      {/* Input and buttons share one row height (h-9) and baseline; the hint spans below. */}
      <div className="flex flex-wrap items-center gap-2">
        <input
          id={id}
          type="search"
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          placeholder="name@example.com"
          autoComplete="off"
          className={cn(controlClass, "h-9 min-w-64 flex-1 sm:max-w-sm")}
          aria-describedby={`${id}-hint`}
          data-testid="user-search"
        />
        <Button type="submit" variant="outline" data-testid="user-search-submit">
          <Search aria-hidden="true" />
          Search
        </Button>
        {value && (
          <Button
            type="button"
            variant="ghost"
            onClick={() => {
              setDraft("");
              onSearch("");
            }}
            data-testid="user-search-clear"
          >
            <X aria-hidden="true" />
            Clear search
          </Button>
        )}
      </div>
      <p id={`${id}-hint`} className="text-muted-foreground text-xs">
        Finds the one user with exactly this address (not case-sensitive); partial matches are not searched.
      </p>
    </form>
  );
}

function UsersPage() {
  const tenant = useTenant();
  const system = tenant === SYSTEM_TENANT;
  const columns = useMemo(() => columnsFor(tenant), [tenant]);
  const pager = useCursorPager();
  const [email, setEmail] = useState("");
  const [created, setCreated] = useState<Created | null>(null);
  const [createOpen, setCreateOpen] = useState(false);
  const openCreate = () => setCreateOpen(true);
  const exportAll = useExportAll(tenant);
  const query = useQuery({
    queryKey: ["users", tenant, email ? { email } : pager.after],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/users", {
          params: {
            path: { slug: tenant },
            query: email ? { email } : { limit: PAGE_SIZE, after: pager.after },
          },
          signal,
        }),
      ),
    placeholderData: keepPreviousData,
  });

  const title = labelFor("/t/$tenant/users", tenant);
  // An empty tenant (no search active) shows the empty state and its one create action: no header
  // create button and no search box next to it.
  const empty =
    !email && listIsEmpty({ data: query.data?.items, isPending: query.isPending, pager, nextCursor: query.data?.next_cursor });

  return (
    <section className="space-y-4">
      <PageHeader
        title={title}
        tenant={tenant}
        description={
          system
            ? "Accounts of the system tenant. Add administrator invites someone and gives them the administrator role (console access); Create user adds an account without it."
            : "The people who sign in to this tenant's applications."
        }
        actions={
          <>
            {system ? (
              <>
                <AddAdministrator primary />
                <CreateUserButton onOpen={openCreate} variant="outline" />
              </>
            ) : empty ? null : (
              <CreateUserButton onOpen={openCreate} />
            )}
            <MoreActions tenant={tenant} exportAll={exportAll.mutation} />
          </>
        }
      />
      <div aria-live="polite" role="status" data-testid="user-created-status">
        {created && (
          <p className="rounded-md border px-3 py-2 text-sm">
            {created.invited ? "Invitation sent to " : "User created: "}
            <Link
              to="/t/$tenant/users/$userId"
              params={{ tenant, userId: created.user.id }}
              className="text-link underline underline-offset-4"
            >
              {created.user.email}
            </Link>
            .
          </p>
        )}
      </div>
      {exportAll.mutation.error ? <ProblemAlert error={exportAll.mutation.error} /> : null}
      <StatusMessage message={exportAll.status} />
      <CreateUserDialog tenant={tenant} open={createOpen} setOpen={setCreateOpen} onCreated={setCreated} />
      {empty ? null : <EmailSearch value={email} onSearch={setEmail} />}
      <DataTable
        caption={email ? `Users with the email ${email}` : "Users"}
        columns={columns}
        data={query.data?.items}
        getRowId={(u) => u.id}
        isPending={query.isPending}
        isFetching={query.isFetching}
        error={query.error}
        empty={
          email ? undefined : (
            <EmptyState
              title="No users yet"
              testId="users-empty"
              action={system ? undefined : { label: "Create user", onClick: openCreate, testId: "create-user" }}
            >
              Create a user with a password, invite someone by email, or import users from another system.
            </EmptyState>
          )
        }
        emptyMessage={email ? `No user has the email ${email}.` : "No users on this page."}
        pager={pager}
        nextCursor={email ? null : query.data?.next_cursor}
        rowLink={(u) => ({
          to: "/t/$tenant/users/$userId",
          params: { tenant, userId: u.id },
          // The row target names the user; specs select the email cell's link with `exact: true`.
          label: `Open ${u.email}`,
        })}
        itemNoun="users"
      />
    </section>
  );
}

export const Route = createFileRoute("/t/$tenant/users/")({ component: UsersPage });
