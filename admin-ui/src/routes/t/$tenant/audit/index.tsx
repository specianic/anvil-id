// Audit log of a tenant: filters kept in the URL, readable action labels and groups
// (lib/audit-labels.ts), and actors/targets resolved to emails and client names (C-M8). Each
// unique id is fetched once per session through react-query (a record that does not exist is
// remembered as such), and the lookups are paced (see `paced`) so a page of events never bursts past
// the admin API rate limit; ids that do not resolve (deleted users, sessions, keys) are shown
// shortened (or by the name the event's details carry), with the full value and a copy button in the
// details. A click on a row (or its Details button, the keyboard path) opens the event in a side
// drawer (the native-dialog Modal). The filters are one compact toolbar that wraps on a phone.
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Link, createFileRoute, useNavigate } from "@tanstack/react-router";
import { createColumnHelper } from "@tanstack/react-table";
import { ChevronRight } from "lucide-react";
import { type FormEvent, type MouseEvent, type ReactNode, useId, useMemo, useState } from "react";
import { ApiError, api, unwrap } from "@/api/client";
import { SYSTEM_TENANT, labelFor, useTenant } from "@/lib/tenant";
import type { components } from "@/api/schema";
import { Modal } from "@/components/ConfirmDialog";
import { CopyField } from "@/components/CopyField";
import { DataTable, type DataTableFeatures, listIsEmpty, useCursorPager } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { PageHeader } from "@/components/PageHeader";
import { StatusBadge } from "@/components/StatusBadge";
import { SelectField, TextField, selectClass } from "@/components/form";
import { Button } from "@/components/ui/button";
import {
  AUDIT_ACTIONS,
  type AuditAction,
  auditActionGroups,
  type AuditTargetKind,
  auditTargetKind,
  auditTargetName,
  isAuditAction,
} from "@/lib/audit-labels";
import { formatDateTime } from "@/lib/format";

type AuditEventView = components["schemas"]["AuditEventView"];
type AuditActorView = components["schemas"]["AuditActorView"];
type AuditOutcome = components["schemas"]["AuditOutcome"];

const ACTION_GROUPS = auditActionGroups();

const OUTCOMES: readonly AuditOutcome[] = ["success", "failure"];

/** Filters as kept in the URL (`from`/`to` are datetime-local values in the browser's time zone). */
interface AuditSearch {
  from?: string;
  to?: string;
  action?: AuditAction;
  outcome?: AuditOutcome;
  actor?: string;
  target?: string;
}

function str(value: unknown): string | undefined {
  return typeof value === "string" && value.trim() !== "" ? value.trim() : undefined;
}

function validateSearch(search: Record<string, unknown>): AuditSearch {
  const action = str(search.action);
  const outcome = str(search.outcome);
  return {
    from: str(search.from),
    to: str(search.to),
    action: action && isAuditAction(action) ? action : undefined,
    outcome: outcome && (OUTCOMES as readonly string[]).includes(outcome) ? (outcome as AuditOutcome) : undefined,
    actor: str(search.actor),
    target: str(search.target),
  };
}

/** datetime-local value -> RFC 3339 (UTC); invalid values are dropped. */
function toRfc3339(value: string | undefined): string | undefined {
  if (!value) return undefined;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? undefined : date.toISOString();
}

const PAGE_SIZE = 50;
const col = createColumnHelper<DataTableFeatures, AuditEventView>();

/** The action filter: labelled actions grouped by area (optgroups); the value is the API name. */
function ActionSelect({ value, onChange }: { value: string; onChange: (e: { target: { value: string } }) => void }) {
  const id = useId();
  return (
    <div className="space-y-1.5">
      <label htmlFor={id} className="block text-sm font-medium">
        Action
      </label>
      <select id={id} name="action" value={value} onChange={onChange} className={selectClass} data-testid="audit-action-filter">
        <option value="">Any action</option>
        {ACTION_GROUPS.map(({ group, actions }) => (
          <optgroup key={group} label={group}>
            {actions.map((a) => (
              <option key={a.value} value={a.value}>
                {a.label}
              </option>
            ))}
          </optgroup>
        ))}
      </select>
    </div>
  );
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** First characters of a long id, for table cells (the details show the full value). */
function shortId(id: string): string {
  return id.length > 12 ? `${id.slice(0, 8)}…` : id;
}

type RefKind = AuditTargetKind;

/** A record the console can look up by id (lib/audit-labels.ts AuditTargetKind): its tenant and id. */
interface Ref {
  kind: RefKind;
  tenant: string;
  id: string;
}

/**
 * The record an actor names. Admin actors are console administrators (users of the system tenant,
 * by id) or management API clients (client ids of the system tenant); user and client actors
 * belong to this tenant.
 */
function actorRef(actor: AuditActorView, tenant: string): Ref | null {
  if (!actor.id) return null;
  if (actor.kind === "admin") return { kind: UUID.test(actor.id) ? "user" : "client", tenant: SYSTEM_TENANT, id: actor.id };
  if (actor.kind === "user") return { kind: "user", tenant, id: actor.id };
  if (actor.kind === "client") return { kind: "client", tenant, id: actor.id };
  return null;
}

function targetRef(event: AuditEventView, tenant: string): Ref | null {
  if (!event.target) return null;
  const kind = auditTargetKind(event.action);
  // Users, organizations, connections and webhook endpoints have UUID ids; client ids are free-form.
  if (kind && kind !== "client" && !UUID.test(event.target)) return null;
  return kind ? { kind, tenant, id: event.target } : null;
}

/**
 * Lookups share the admin API's per-IP rate limit (default 20 requests per second, burst 20) with
 * everything else the console loads, and one page of 50 events can name up to 100 different users
 * and clients. Starting them all at once would exhaust the limit and make the console's own
 * requests fail, so each lookup starts at least LOOKUP_INTERVAL_MS after the previous one (at most
 * 10 per second, half of the default limit); names fill in as they arrive.
 */
const LOOKUP_INTERVAL_MS = 100;
let nextLookupAt = 0;

function paced<T>(signal: AbortSignal, run: () => Promise<T>): Promise<T> {
  const now = Date.now();
  const at = Math.max(now, nextLookupAt);
  nextLookupAt = at + LOOKUP_INTERVAL_MS;
  if (at === now) return run();
  return new Promise<void>((resolve, reject) => {
    const timer = setTimeout(resolve, at - now);
    signal.addEventListener(
      "abort",
      () => {
        clearTimeout(timer);
        reject(signal.reason);
      },
      { once: true },
    );
  }).then(run);
}

const isNotFound = (error: unknown) => error instanceof ApiError && error.status === 404;
const isTooManyRequests = (error: unknown) => error instanceof ApiError && error.status === 429;

/** A resolved ref: the record's name and the console page it links to. */
interface Resolved {
  name: string;
  to: string;
  params: Record<string, string>;
}

/** One lookup through the existing admin GET-by-id of the ref's kind (no audit-specific API). */
async function lookup(ref: Ref, signal: AbortSignal): Promise<Resolved> {
  const tenant = ref.tenant;
  switch (ref.kind) {
    case "user": {
      const user = unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/users/{user_id}", { params: { path: { slug: tenant, user_id: ref.id } }, signal }),
      );
      return { name: user.email, to: "/t/$tenant/users/$userId", params: { tenant, userId: ref.id } };
    }
    case "client": {
      const client = unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/clients/{client_id}", {
          params: { path: { slug: tenant, client_id: ref.id } },
          signal,
        }),
      );
      return { name: client.name, to: "/t/$tenant/clients/$clientId", params: { tenant, clientId: ref.id } };
    }
    case "organization": {
      const org = unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/organizations/{org}", { params: { path: { slug: tenant, org: ref.id } }, signal }),
      );
      return { name: org.display_name, to: "/t/$tenant/organizations/$orgId", params: { tenant, orgId: ref.id } };
    }
    case "connection": {
      const connection = unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/connections/{id}", { params: { path: { slug: tenant, id: ref.id } }, signal }),
      );
      // An organization's connection is managed under its organization.
      return connection.organization
        ? {
            name: connection.display_name,
            to: "/t/$tenant/organizations/$orgId/connections",
            params: { tenant, orgId: connection.organization },
          }
        : { name: connection.display_name, to: "/t/$tenant/connections/$connectionId", params: { tenant, connectionId: ref.id } };
    }
    case "webhook": {
      const endpoint = unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/webhooks/{id}", { params: { path: { slug: tenant, id: ref.id } }, signal }),
      );
      return { name: endpoint.name, to: "/t/$tenant/webhooks/$webhookId", params: { tenant, webhookId: ref.id } };
    }
  }
}

/**
 * The name and page of a ref, or null when the record does not exist (any more). Both answers are
 * cached for the session, so every unique id costs one request; a refused lookup (429) is retried
 * after a pause, other errors leave the id unresolved.
 */
function useResolved(ref: Ref | null): Resolved | null {
  const query = useQuery({
    queryKey: ["audit-ref", ref?.kind, ref?.tenant, ref?.id],
    enabled: ref !== null,
    staleTime: Number.POSITIVE_INFINITY,
    retry: (failureCount, error) => isTooManyRequests(error) && failureCount < 3,
    retryDelay: (attempt) => 1000 * 2 ** attempt,
    // A failed lookup is not repeated whenever the table mounts again (filter change, paging).
    retryOnMount: false,
    queryFn: ({ signal }) =>
      paced(signal, async () => {
        if (!ref) return null;
        try {
          return await lookup(ref, signal);
        } catch (error) {
          if (isNotFound(error)) return null;
          throw error;
        }
      }),
  });
  return query.data ?? null;
}

/**
 * An actor or target cell: the resolved name linked to its page; otherwise the name the event
 * carries (`carried`) or the shortened raw id.
 */
function RefCell({
  target,
  raw,
  prefix,
  carried,
}: {
  target: Ref | null;
  raw: string | null | undefined;
  prefix?: string;
  carried?: string | null;
}) {
  const resolved = useResolved(target);
  if (target && resolved) {
    return (
      <span
        className="block text-sm max-md:wrap-anywhere md:truncate"
        title={resolved.name}
        data-testid="audit-ref"
        data-resolved="true"
        data-kind={target.kind}
      >
        {prefix ? <span className="text-muted-foreground">{prefix} </span> : null}
        {/* Paths come from lookup() above; the typed route union cannot express the switch. */}
        {/* py-1: a 24 px target (WCAG 2.5.8) in a one-line cell; padding of an inline link does not change the line. */}
        <Link to={resolved.to as never} params={resolved.params as never} className="link py-1">
          {resolved.name}
        </Link>
      </span>
    );
  }
  if (!raw) return <span className="text-sm">{prefix ?? "—"}</span>;
  if (carried) {
    return (
      <span className="block text-sm max-md:wrap-anywhere md:truncate" data-testid="audit-ref" data-resolved="false" title={raw}>
        {prefix ? <span className="text-muted-foreground">{prefix} </span> : null}
        {carried}
      </span>
    );
  }
  return (
    <span className="block text-sm md:truncate" data-testid="audit-ref" data-resolved="false" title={raw}>
      {prefix ? <span className="text-muted-foreground">{prefix} </span> : null}
      <span className="font-mono">
        {shortId(raw)}
      </span>
      {raw.length > 12 && <span className="sr-only"> (shortened; the full id is in the details)</span>}
    </span>
  );
}

const OUTCOME_LABELS: Record<AuditOutcome, string> = { success: "Succeeded", failure: "Failed" };

/** Whether any filter is set (decides between "no events yet" and "no events match"). */
function hasFilter(search: AuditSearch): boolean {
  return Object.values(search).some((v) => v !== undefined);
}

const ACTOR_KIND_LABELS: Record<AuditActorView["kind"], string> = {
  user: "User",
  client: "Client",
  admin: "Admin",
  system: "System",
};

function AuditFilters({ search }: { search: AuditSearch }) {
  const navigate = useNavigate({ from: Route.fullPath });
  const [draft, setDraft] = useState<AuditSearch>(search);
  const set = (key: keyof AuditSearch) => (e: { target: { value: string } }) =>
    setDraft((d) => ({ ...d, [key]: e.target.value || undefined }));

  const submit = (e: FormEvent) => {
    e.preventDefault();
    void navigate({ search: validateSearch({ ...draft }) });
  };

  return (
    <form
      onSubmit={submit}
      aria-label="Filter audit events"
      className="flex flex-wrap items-end gap-3 rounded-md border p-3"
    >
      <div className="w-full sm:w-56">
        <ActionSelect value={draft.action ?? ""} onChange={set("action")} />
      </div>
      <div className="w-full sm:w-36">
        <SelectField
          label="Outcome"
          name="outcome"
          value={draft.outcome ?? ""}
          onChange={set("outcome")}
          options={[{ value: "", label: "Any outcome" }, ...OUTCOMES.map((o) => ({ value: o, label: OUTCOME_LABELS[o] }))]}
        />
      </div>
      <div className="w-full sm:w-52">
        <TextField label="From" name="from" type="datetime-local" value={draft.from ?? ""} onChange={set("from")} />
      </div>
      <div className="w-full sm:w-52">
        <TextField label="To" name="to" type="datetime-local" value={draft.to ?? ""} onChange={set("to")} />
      </div>
      {/* Actor and Target share a row on a phone (short text fields), so the filters take less height. */}
      <div className="w-[calc(50%-0.375rem)] sm:w-52">
        <TextField
          label="Actor"
          name="actor"
          placeholder="User or client id"
          value={draft.actor ?? ""}
          onChange={set("actor")}
          autoComplete="off"
        />
      </div>
      <div className="w-[calc(50%-0.375rem)] sm:w-52">
        <TextField
          label="Target"
          name="target"
          placeholder="User, client, session"
          value={draft.target ?? ""}
          onChange={set("target")}
          autoComplete="off"
        />
      </div>
      <div className="flex gap-2 max-md:w-full">
        <Button type="submit" className="max-md:flex-1">
          Apply filters
        </Button>
        <Button
          type="button"
          variant="outline"
          className="max-md:flex-1"
          onClick={() => {
            setDraft({});
            void navigate({ search: {} });
          }}
        >
          Clear
        </Button>
      </div>
    </form>
  );
}

/** The table, with the filters above it (not while the tenant has no events at all: N9). */
function AuditTable({ search, filters }: { search: AuditSearch; filters: ReactNode }) {
  const tenant = useTenant();
  const pager = useCursorPager();
  const [selected, setSelected] = useState<AuditEventView | null>(null);

  const query = useQuery({
    queryKey: ["audit-events", tenant, search, pager.after],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/audit-events", {
          params: {
            path: { slug: tenant },
            query: {
              limit: PAGE_SIZE,
              cursor: pager.after,
              from: toRfc3339(search.from),
              to: toRfc3339(search.to),
              action: search.action,
              outcome: search.outcome,
              actor: search.actor,
              target: search.target,
            },
          },
          signal,
        }),
      ),
    placeholderData: keepPreviousData,
  });

  const columns = useMemo(
    () =>
      col.columns([
        // On a phone card the time shares the badge line with the outcome (a card stays short).
        col.accessor("at", {
          header: "Time",
          meta: { mobile: "badge" },
          cell: (info) => <span className="max-md:text-muted-foreground">{formatDateTime(info.getValue())}</span>,
        }),
        col.accessor("action", {
          header: "Action",
          meta: { mobile: "title" },
          cell: (info) => (
            <span className="flex flex-col">
              <span>{AUDIT_ACTIONS[info.getValue()].label}</span>
              {/* The raw action name: on the desktop table and in the details, not on phone cards. */}
              <span className="text-muted-foreground font-mono text-xs max-md:hidden">{info.getValue()}</span>
            </span>
          ),
        }),
        col.accessor("outcome", {
          header: "Outcome",
          meta: { mobile: "badge" },
          cell: (info) => (
            <StatusBadge tone={info.getValue() === "failure" ? "danger" : "success"}>
              {OUTCOME_LABELS[info.getValue()]}
            </StatusBadge>
          ),
        }),
        col.accessor("actor", {
          header: "Actor",
          meta: { truncate: true },
          cell: (info) => (
            <RefCell
              target={actorRef(info.getValue(), tenant)}
              raw={info.getValue().id}
              prefix={`${ACTOR_KIND_LABELS[info.getValue().kind]}${info.getValue().id ? ":" : ""}`}
            />
          ),
        }),
        col.accessor("target", {
          header: "Target",
          meta: { truncate: true },
          cell: (info) => (
            <RefCell
              target={targetRef(info.row.original, tenant)}
              raw={info.getValue()}
              carried={auditTargetName(info.row.original.details)}
            />
          ),
        }),
        col.accessor("ip", { header: "IP address", meta: { mobile: "hidden" }, cell: (info) => info.getValue() ?? "—" }),
        col.display({
          id: "details",
          header: () => <span className="sr-only">Details</span>,
          // On a phone card the button is a chevron in the card's corner (like a linked row's).
          meta: { fit: true, mobile: "corner" },
          cell: (info) => (
            <Button
              variant="outline"
              size="sm"
              className="max-md:size-8 max-md:border-0 max-md:bg-transparent max-md:p-0"
              onClick={() => setSelected(info.row.original)}
              aria-label={`Details of ${AUDIT_ACTIONS[info.row.original.action].label} at ${formatDateTime(info.row.original.at)}`}
            >
              <span className="max-md:hidden">Details</span>
              <ChevronRight aria-hidden="true" className="text-muted-foreground md:hidden" />
            </Button>
          ),
        }),
      ]),
    [tenant],
  );

  // A click on a non-interactive part of a row opens its details (the Details button is the
  // keyboard and screen-reader path; links and buttons in cells keep their own action).
  const openRow = (event: MouseEvent<HTMLDivElement>) => {
    if (event.button !== 0) return;
    const target = event.target as Element | null;
    if (!target || target.closest("a, button, input, select, textarea, label")) return;
    if (window.getSelection()?.toString()) return;
    const id = target.closest("tr[data-event-id]")?.getAttribute("data-event-id");
    const row = id ? query.data?.items.find((e) => e.id === id) : undefined;
    if (row) setSelected(row);
  };
  const filtered = hasFilter(search);
  const empty =
    !filtered &&
    listIsEmpty({ data: query.data?.items, isPending: query.isPending, pager, nextCursor: query.data?.next_cursor });

  return (
    <>
      {empty ? null : filters}
      {/* Mouse shortcut only; each row's Details button is the keyboard and screen-reader path. */}
      <div onClick={openRow} className="[&_tbody_tr[data-event-id]]:cursor-pointer" data-testid="audit-table">
        <DataTable
          caption="Audit events"
          columns={columns}
          data={query.data?.items}
          getRowId={(e) => e.id}
          isPending={query.isPending}
          isFetching={query.isFetching}
          error={query.error}
          empty={
            filtered ? undefined : (
              <EmptyState title="No audit events yet" testId="audit-empty">
                Sign-ins, account changes and administrator actions in this tenant are recorded here as they happen.
              </EmptyState>
            )
          }
          emptyMessage="No audit events match these filters."
          itemNoun="events"
          rowAttributes={(e) => ({ "data-event-id": e.id })}
          pager={pager}
          nextCursor={query.data?.next_cursor}
        />
      </div>
      <Modal open={selected !== null} onClose={() => setSelected(null)} title="Audit event" placement="side">
        {selected && (
          <>
            <dl className="divide-y text-sm">
              {(
                [
                  ["ID", selected.id],
                  ["Time", formatDateTime(selected.at)],
                  ["Action", `${AUDIT_ACTIONS[selected.action].label} (${selected.action})`],
                  ["Outcome", OUTCOME_LABELS[selected.outcome]],
                  ["Actor", ACTOR_KIND_LABELS[selected.actor.kind]],
                  ...(auditTargetName(selected.details)
                    ? ([["Target", auditTargetName(selected.details) ?? ""]] as const)
                    : []),
                  ["IP address", selected.ip ?? "—"],
                  ["User agent", selected.user_agent ?? "—"],
                  ["Trace ID", selected.trace_id ?? "—"],
                ] as const
              ).map(([label, value]) => (
                <div key={label} className="grid grid-cols-3 gap-4 py-2">
                  <dt className="text-muted-foreground">{label}</dt>
                  <dd className="col-span-2 wrap-anywhere">{value}</dd>
                </div>
              ))}
            </dl>
            <div className="space-y-2">
              {selected.actor.id ? <CopyField label="Actor id" value={selected.actor.id} mono /> : null}
              {selected.target ? <CopyField label="Target id" value={selected.target} mono /> : null}
            </div>
            <div className="space-y-1">
              <h3 className="text-sm font-medium">Details</h3>
              {/* A named, focusable region so keyboard users can scroll long details. */}
              <div
                role="region"
                tabIndex={0}
                aria-label="Event details (JSON)"
                className="bg-muted overflow-x-auto rounded-md p-3 focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none"
              >
                <pre className="text-xs" data-testid="audit-details">
                  {JSON.stringify(selected.details, null, 2)}
                </pre>
              </div>
            </div>
            <div className="flex justify-end">
              <Button variant="outline" onClick={() => setSelected(null)} autoFocus>
                Close
              </Button>
            </div>
          </>
        )}
      </Modal>
    </>
  );
}

function AuditPage() {
  const tenant = useTenant();
  const search = Route.useSearch();
  // A filter change starts again at the newest page (the cursor stack belongs to one filter set).
  const key = JSON.stringify(search);
  const title = labelFor("/t/$tenant/audit", tenant);
  return (
    <div className="space-y-4">
      <PageHeader
        title={title}
        tenant={tenant}
        description="Who did what in this tenant, and when."
      />
      <AuditTable key={`t-${key}`} search={search} filters={<AuditFilters key={`f-${key}`} search={search} />} />
    </div>
  );
}

export const Route = createFileRoute("/t/$tenant/audit/")({ validateSearch, component: AuditPage });
