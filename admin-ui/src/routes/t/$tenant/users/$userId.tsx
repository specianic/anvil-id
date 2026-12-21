import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, createFileRoute, useNavigate } from "@tanstack/react-router";
import { createColumnHelper } from "@tanstack/react-table";
import { Ban, CircleCheck, Download, KeyRound, MailCheck, Pencil, Plus, ShieldOff } from "lucide-react";
import { type FormEvent, type KeyboardEvent, type ReactNode, useEffect, useRef, useState } from "react";
import { ApiError, type UserView, api, unwrap } from "@/api/client";
import { useAuth } from "@/auth/AuthProvider";
import { SYSTEM_TENANT, labelFor, useTenant } from "@/lib/tenant";
import type { components } from "@/api/schema";
import { OwnAdministratorWarning, isOwnAdministratorRole } from "@/components/AddAdministrator";
import { DangerZone } from "@/components/DangerZone";
import { DataTable, type DataTableFeatures, useCursorPager } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { PageHeader } from "@/components/PageHeader";
import { StatusBadge } from "@/components/StatusBadge";
import {
  NEW_USER,
  NoSmtpWarning,
  UserForm,
  type UserFormValues,
  claimsWithProfile,
  profileChanged,
  profileOf,
  useSmtpAvailable,
  userName,
} from "@/components/UserForm";
import {
  type AttributeDefinition,
  AttributeValueInput,
  attributeShape,
  pointerAttribute,
  textToValue,
  toApiJson,
  valueToText,
} from "@/components/AttributeForm";
import { ConfirmDialog, Modal } from "@/components/ConfirmDialog";
import { NotFound, isNotFound } from "@/components/NotFound";
import { OverflowMenu, menuItemClass } from "@/components/OverflowMenu";
import { ProblemAlert } from "@/components/ProblemAlert";
import { type RoleDto, RoleProblem } from "@/components/RoleForm";
import { type FieldErrors, SelectField, StatusMessage, scrollCurrentIntoView, TabStripFade, tabStripClass } from "@/components/form";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { EXPORT_SCOPE_HINT, saveBlob, useCanExportUsers } from "@/lib/export";
import { formatDateTime } from "@/lib/format";

type SessionView = components["schemas"]["SessionView"];
type CredentialView = components["schemas"]["CredentialView"];

const TABS = [
  { id: "overview", label: "Overview" },
  { id: "sessions", label: "Sessions" },
  { id: "credentials", label: "Credentials" },
  { id: "roles", label: "Roles" },
  { id: "attributes", label: "Attributes" },
] as const;
type TabId = (typeof TABS)[number]["id"];

function validateSearch(search: Record<string, unknown>): { tab?: TabId } {
  const tab = TABS.find((t) => t.id === search.tab)?.id;
  return tab && tab !== "overview" ? { tab } : {};
}

/** One label/value row; stacks label over value on a phone, side by side from `sm`. */
function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid gap-1 py-2 sm:grid-cols-3 sm:gap-4">
      <dt className="text-muted-foreground text-sm">{label}</dt>
      <dd className="min-w-0 text-sm break-words sm:col-span-2">{children}</dd>
    </div>
  );
}

/** Labels of the OIDC standard claims (OpenID Connect Core 5.1). */
const CLAIM_LABELS: Record<string, string> = {
  name: "Name",
  given_name: "Given name",
  family_name: "Family name",
  middle_name: "Middle name",
  nickname: "Nickname",
  preferred_username: "Preferred username",
  profile: "Profile URL",
  picture: "Picture URL",
  website: "Website",
  gender: "Gender",
  birthdate: "Birth date",
  zoneinfo: "Time zone",
  locale: "Locale",
  phone_number: "Phone number",
  phone_number_verified: "Phone number verified",
  address: "Address",
};

/** "given_name" -> "Given name"; unknown claims get the same treatment. */
export function claimLabel(name: string): string {
  const known = CLAIM_LABELS[name];
  if (known) return known;
  const words = name.replace(/[_-]+/g, " ").trim();
  return words ? words.charAt(0).toUpperCase() + words.slice(1) : name;
}

function claimValue(value: unknown): string {
  if (typeof value === "string") return value;
  if (typeof value === "boolean") return value ? "Yes" : "No";
  return JSON.stringify(value);
}

function UserDetails({ user, onEdit }: { user: UserView; onEdit: () => void }) {
  // Only claims that are set. Edit (header or this card) changes name, given and family name and
  // locale; the other claims come from sign-in, import or the API.
  const claims = Object.entries(user.claims).filter(([, v]) => v !== null && v !== undefined);
  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle>Account</CardTitle>
        </CardHeader>
        <CardContent>
          <dl className="divide-y">
            <Field label="ID">
              <code className="wrap-anywhere">{user.id}</code>
            </Field>
            <Field label="Email">
              <span className="wrap-anywhere">{user.email}</span>
            </Field>
            <Field label="Email verified">{user.email_verified ? "Yes" : "No"}</Field>
            <Field label="Username">{user.username ?? "—"}</Field>
            <Field label="Status">
              {user.status === "blocked" ? (
                <StatusBadge tone="danger">Blocked</StatusBadge>
              ) : (
                <StatusBadge tone="success">Active</StatusBadge>
              )}
            </Field>
            <Field label="Created">{formatDateTime(user.created_at)}</Field>
            <Field label="Updated">{formatDateTime(user.updated_at)}</Field>
            <Field label="Last login">{formatDateTime(user.last_login_at)}</Field>
          </dl>
        </CardContent>
      </Card>
      <Card data-testid="user-profile">
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2">
          <CardTitle>Profile</CardTitle>
          <Button variant="outline" size="sm" onClick={onEdit} data-testid="user-profile-edit">
            <Pencil aria-hidden="true" />
            Edit profile
          </Button>
        </CardHeader>
        <CardContent>
          {claims.length === 0 ? (
            <p className="text-muted-foreground text-sm">No profile claims set.</p>
          ) : (
            <dl className="divide-y">
              {claims.map(([name, value]) => (
                <Field key={name} label={claimLabel(name)}>
                  {claimValue(value)}
                </Field>
              ))}
            </dl>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

/**
 * Edit and Block/Unblock are the user page's header actions; the account card holds the rest. One
 * PATCH mutation and one status line serve both, so they live with the loaded page.
 */
function useAccountUpdate(user: UserView) {
  const tenant = useTenant();
  const queryClient = useQueryClient();
  const [editing, setEditing] = useState(false);
  const [confirmBlock, setConfirmBlock] = useState(false);
  const [status, setStatus] = useState<string | null>(null);

  const update = useMutation({
    mutationFn: async (args: { body: components["schemas"]["UpdateUser"]; message: string }) => {
      const saved = unwrap(
        await api.PATCH("/api/admin/v1/tenants/{slug}/users/{user_id}", {
          params: { path: { slug: tenant, user_id: user.id } },
          body: args.body,
        }),
      );
      return { saved, message: args.message };
    },
    onMutate: () => setStatus(null),
    onSuccess: async ({ saved, message }) => {
      setEditing(false);
      setConfirmBlock(false);
      setStatus(message);
      queryClient.setQueryData(["user", tenant, user.id], saved);
      await queryClient.invalidateQueries({ queryKey: ["users", tenant] });
    },
  });

  const edit = (values: UserFormValues) => {
    const body: components["schemas"]["UpdateUser"] = {};
    if (values.email !== user.email) {
      body.email = values.email;
      // A new address is not verified until the user proves it (or an admin marks it).
      body.email_verified = false;
    }
    if (values.username !== (user.username ?? "")) body.username = values.username || null;
    // The API replaces the whole claims object: send the current claims with the edited ones.
    if (profileChanged(user.claims, values.profile)) body.claims = claimsWithProfile(user.claims, values.profile);
    if (Object.keys(body).length === 0) {
      setEditing(false);
      return;
    }
    update.mutate({ body, message: "User saved." });
  };

  return { update, edit, editing, setEditing, confirmBlock, setConfirmBlock, status, setStatus };
}

type AccountUpdate = ReturnType<typeof useAccountUpdate>;

/** Header actions: Edit and Block (or Unblock). */
function UserHeaderActions({ user, account }: { user: UserView; account: AccountUpdate }) {
  const { update } = account;
  return (
    <>
      <Button size="sm" onClick={() => account.setEditing(true)} data-testid="user-edit">
        <Pencil aria-hidden="true" />
        Edit
      </Button>
      {user.status === "blocked" ? (
        <Button
          variant="outline"
          size="sm"
          disabled={update.isPending}
          onClick={() => update.mutate({ body: { status: "active" }, message: "User unblocked. They can sign in again." })}
          data-testid="user-unblock"
        >
          <CircleCheck aria-hidden="true" />
          Unblock
        </Button>
      ) : (
        <Button variant="outline" size="sm" onClick={() => account.setConfirmBlock(true)} data-testid="user-block">
          <Ban aria-hidden="true" />
          Block
        </Button>
      )}
    </>
  );
}

/** The edit dialog and the block confirmation opened from the header. */
function UserHeaderDialogs({ user, account }: { user: UserView; account: AccountUpdate }) {
  const { update } = account;
  const closeEdit = () => {
    account.setEditing(false);
    update.reset();
  };
  return (
    <>
      <Modal open={account.editing} onClose={closeEdit} title="Edit user">
        <UserForm
          mode="edit"
          initial={{ ...NEW_USER, email: user.email, username: user.username ?? "", profile: profileOf(user.claims) }}
          pending={update.isPending}
          error={account.editing ? update.error : null}
          onSubmit={account.edit}
        />
        <div className="flex justify-end">
          <Button type="button" variant="outline" onClick={closeEdit} disabled={update.isPending}>
            Cancel
          </Button>
        </div>
      </Modal>
      <ConfirmDialog
        open={account.confirmBlock}
        title="Block this user?"
        description={
          <p>
            {user.email} can no longer sign in or get new tokens until you unblock the account. Nothing else changes.
          </p>
        }
        confirmLabel="Block user"
        onConfirm={() => update.mutate({ body: { status: "blocked" }, message: "User blocked. They can no longer sign in." })}
        onCancel={() => {
          update.reset();
          account.setConfirmBlock(false);
        }}
        pending={update.isPending}
        error={account.confirmBlock ? update.error : null}
      />
    </>
  );
}

/** Summary of removed second factors, e.g. "an authenticator app and 2 passkeys". */
function removedSummary(removed: CredentialView[]): string {
  const totp = removed.filter((c) => c.kind === "totp").length;
  const passkeys = removed.filter((c) => c.kind === "webauthn").length;
  const parts = [
    totp ? (totp === 1 ? "the authenticator app (with its recovery codes)" : `${totp} authenticator apps`) : "",
    passkeys ? (passkeys === 1 ? "1 passkey" : `${passkeys} passkeys`) : "",
  ].filter(Boolean);
  return parts.join(" and ");
}

/**
 * Account actions of the user page (C-H1): edit email/username, mark the email verified,
 * block/unblock, send a password reset, reset MFA and delete. Each goes through the existing admin
 * API and shows the server's refusal (e.g. the last-administrator guard) inline.
 */
function UserAccountActions({ user, account }: { user: UserView; account: AccountUpdate }) {
  const tenant = useTenant();
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const smtpAvailable = useSmtpAvailable(tenant);
  const [confirmMfa, setConfirmMfa] = useState(false);
  const { update, setStatus } = account;
  const userKey = ["user", tenant, user.id];

  const recovery = useMutation({
    mutationFn: async () => {
      await api.POST("/api/admin/v1/tenants/{slug}/users/{user_id}/recovery", {
        params: { path: { slug: tenant, user_id: user.id } },
      });
    },
    onMutate: () => setStatus(null),
    onSuccess: () => setStatus(`Reset email sent to ${user.email}.`),
  });

  // Reset MFA: remove every TOTP and passkey credential (TOTP removal also drops the recovery codes).
  const resetMfa = useMutation({
    mutationFn: async () => {
      const credentials = unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/users/{user_id}/credentials", {
          params: { path: { slug: tenant, user_id: user.id } },
        }),
      ).items.filter((c) => c.kind !== "password");
      const removed: CredentialView[] = [];
      try {
        for (const c of credentials) {
          await api.DELETE("/api/admin/v1/tenants/{slug}/users/{user_id}/credentials/{credential_id}", {
            params: { path: { slug: tenant, user_id: user.id, credential_id: c.id } },
          });
          removed.push(c);
        }
      } finally {
        await queryClient.invalidateQueries({ queryKey: ["user-credentials", tenant, user.id] });
      }
      return removed;
    },
    onMutate: () => setStatus(null),
    onSuccess: (removed) => {
      setConfirmMfa(false);
      setStatus(
        removed.length === 0
          ? "The user has no authenticator app or passkey; nothing was removed."
          : `MFA reset: removed ${removedSummary(removed)}. The user can enroll again at the next sign-in.`,
      );
    },
  });

  const remove = useMutation({
    mutationFn: async () => {
      await api.DELETE("/api/admin/v1/tenants/{slug}/users/{user_id}", {
        params: { path: { slug: tenant, user_id: user.id } },
      });
    },
    onSuccess: async () => {
      queryClient.removeQueries({ queryKey: userKey });
      await queryClient.invalidateQueries({ queryKey: ["users", tenant] });
      await navigate({ to: "/t/$tenant/users", params: { tenant } });
    },
  });

  return (
    <div className="space-y-4">
      <Card data-testid="user-account-actions">
        <CardHeader>
          <CardTitle>
            <h2>Account actions</h2>
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          {recovery.error ? <RoleProblem error={recovery.error} /> : null}
          <div className="flex flex-wrap gap-2">
            {!user.email_verified && (
              <Button
                variant="outline"
                size="sm"
                disabled={update.isPending}
                onClick={() => update.mutate({ body: { email_verified: true }, message: "Email marked as verified." })}
                data-testid="user-mark-verified"
              >
                <MailCheck aria-hidden="true" />
                Mark email verified
              </Button>
            )}
            <Button
              variant="outline"
              size="sm"
              disabled={recovery.isPending}
              onClick={() => recovery.mutate()}
              data-testid="user-send-reset"
            >
              <KeyRound aria-hidden="true" />
              {recovery.isPending ? "Sending…" : "Send password reset"}
            </Button>
            <Button variant="outline" size="sm" onClick={() => setConfirmMfa(true)} data-testid="user-reset-mfa">
              <ShieldOff aria-hidden="true" />
              Reset MFA
            </Button>
          </div>
          {smtpAvailable === false && <NoSmtpWarning action="Sending a password reset" />}
          <p className="text-muted-foreground text-xs">
            The password reset email links to the tenant's recovery page and is valid for one hour. Blocked users get no
            reset email.
          </p>
        </CardContent>
      </Card>

      <DangerZone
        title="Delete this user"
        description="Deletes the user with their credentials, sessions, role assignments and organization memberships. Their tokens stop working. This cannot be undone."
        confirmText={user.email}
        actionLabel="Delete user"
        onConfirm={() => remove.mutate()}
        pending={remove.isPending}
        error={remove.error}
      />

      <ConfirmDialog
        open={confirmMfa}
        title="Reset MFA?"
        description={
          <p>
            Removes the user's authenticator app (with its recovery codes) and every passkey. Their password stays. If
            the tenant requires MFA, they enroll again at the next sign-in.
          </p>
        }
        confirmLabel="Reset MFA"
        onConfirm={() => resetMfa.mutate()}
        onCancel={() => {
          resetMfa.reset();
          setConfirmMfa(false);
        }}
        pending={resetMfa.isPending}
        error={resetMfa.error}
      />
    </div>
  );
}

/** The user's organization memberships with their roles in each: one request. */
async function fetchMemberships(tenant: string, userId: string, signal: AbortSignal) {
  return unwrap(
    await api.GET("/api/admin/v1/tenants/{slug}/users/{user_id}/organizations", {
      params: { path: { slug: tenant, user_id: userId } },
      signal,
    }),
  ).items;
}

/** Organizations offered by "Add to organization" (one page; larger tenants use the org's Members page). */
const ORG_PICKER_LIMIT = 200;

type Membership = Awaited<ReturnType<typeof fetchMemberships>>[number];

/**
 * "Add to organization": a dialog that lists the tenant's organizations (fetched only once it is
 * opened, so the card itself stays one request) and adds the user without roles
 * (POST …/organizations/{org}/members, the organization Members page's operation).
 */
function AddToOrganization({
  user,
  memberOf,
  open,
  onClose,
  onAdded,
}: {
  user: UserView;
  memberOf: Set<string>;
  open: boolean;
  onClose: () => void;
  onAdded: (orgId: string, message: string) => Promise<void>;
}) {
  const tenant = useTenant();
  const [selected, setSelected] = useState("");
  const orgs = useQuery({
    queryKey: ["organizations", tenant, "picker"],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/organizations", {
          params: { path: { slug: tenant }, query: { limit: ORG_PICKER_LIMIT } },
          signal,
        }),
      ),
    enabled: open,
  });
  const add = useMutation({
    mutationFn: async (orgId: string) => {
      const result = unwrap(
        await api.POST("/api/admin/v1/tenants/{slug}/organizations/{org}/members", {
          params: { path: { slug: tenant, org: orgId } },
          body: { user_id: user.id, role_ids: [] },
        }),
      );
      const name = orgs.data?.items.find((o) => o.id === orgId)?.display_name ?? "the organization";
      return { orgId, message: result.added ? `Added to ${name}.` : `Already a member of ${name}; nothing changed.` };
    },
    onSuccess: async ({ orgId, message }) => {
      setSelected("");
      await onAdded(orgId, message);
    },
  });
  const close = () => {
    setSelected("");
    add.reset();
    onClose();
  };
  const available = (orgs.data?.items ?? []).filter((o) => !memberOf.has(o.id));
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (selected) add.mutate(selected);
  };
  return (
    <Modal open={open} onClose={close} title="Add to organization">
      {orgs.isError ? (
        <ProblemAlert error={orgs.error} />
      ) : orgs.isPending ? (
        <Skeleton className="h-9 w-full" />
      ) : available.length === 0 ? (
        <p className="text-muted-foreground text-sm" data-testid="no-addable-orgs">
          {orgs.data.items.length === 0
            ? "This tenant has no organizations yet. "
            : "The user is already a member of every organization listed here. "}
          <Link to="/t/$tenant/organizations" params={{ tenant }} className="text-link underline underline-offset-4">
            Manage organizations
          </Link>
        </p>
      ) : (
        <form onSubmit={submit} className="space-y-4" noValidate aria-label="Add to organization" data-testid="user-org-add-form">
          {add.error ? <ProblemAlert error={add.error} /> : null}
          <SelectField
            label="Organization"
            value={selected}
            onChange={(e) => setSelected(e.target.value)}
            options={[{ value: "", label: "Choose an organization" }, ...available.map((o) => ({ value: o.id, label: o.display_name }))]}
            hint="The user joins without roles; give roles on the organization's Members page."
            data-testid="user-org-select"
          />
          {orgs.data.next_cursor ? (
            <p className="text-muted-foreground text-xs">
              Only the first {ORG_PICKER_LIMIT} organizations are offered here. For another one, add the user on its Members
              page.
            </p>
          ) : null}
          <Button type="submit" className="max-md:w-full" disabled={!selected || add.isPending} data-testid="user-org-add">
            {add.isPending ? "Adding…" : "Add to organization"}
          </Button>
        </form>
      )}
      <div className="flex justify-end">
        <Button type="button" variant="outline" onClick={close} disabled={add.isPending}>
          Cancel
        </Button>
      </div>
    </Modal>
  );
}

/**
 * The user's organizations with their roles (one request), "Add to organization" and Remove after a
 * confirmation (DELETE …/members/{user_id}), the same operations as the organization's Members page.
 */
function UserOrganizations({ user }: { user: UserView }) {
  const tenant = useTenant();
  const queryClient = useQueryClient();
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState<Membership | null>(null);
  const [status, setStatus] = useState<string | null>(null);
  const enabled = tenant !== SYSTEM_TENANT;
  const query = useQuery({
    queryKey: ["user-orgs", tenant, user.id],
    queryFn: ({ signal }) => fetchMemberships(tenant, user.id, signal),
    enabled,
  });
  const refresh = async (orgId: string) => {
    await queryClient.invalidateQueries({ queryKey: ["user-orgs", tenant, user.id] });
    await queryClient.invalidateQueries({ queryKey: ["org-members", tenant, orgId] });
  };
  const remove = useMutation({
    mutationFn: async (m: Membership) => {
      // Errors are thrown by the client middleware; a 204 has no body to unwrap.
      await api.DELETE("/api/admin/v1/tenants/{slug}/organizations/{org}/members/{user_id}", {
        params: { path: { slug: tenant, org: m.organization.id, user_id: user.id } },
      });
      return m;
    },
    onMutate: () => setStatus(null),
    onSuccess: async (m) => {
      setRemoving(null);
      setStatus(`Removed from ${m.organization.display_name}.`);
      await refresh(m.organization.id);
    },
  });
  if (!enabled) return null;
  const memberOf = new Set((query.data ?? []).map((m) => m.organization.id));
  return (
    <Card data-testid="user-organizations">
      <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2">
        <CardTitle>Organizations</CardTitle>
        <Button
          variant="outline"
          size="sm"
          onClick={() => {
            setStatus(null);
            setAdding(true);
          }}
          disabled={!query.isSuccess}
          data-testid="user-org-open-add"
        >
          <Plus aria-hidden="true" />
          Add to organization
        </Button>
      </CardHeader>
      <CardContent className="space-y-3">
        <StatusMessage message={status} />
        {query.isError ? (
          <ProblemAlert error={query.error} />
        ) : query.isPending ? (
          <Skeleton className="h-5 w-1/2" />
        ) : query.data.length === 0 ? (
          <p className="text-muted-foreground text-sm">Not a member of any organization.</p>
        ) : (
          <ul className="divide-y">
            {query.data.map((m) => {
              const { organization: org, roles } = m;
              return (
                <li key={org.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2 text-sm" data-testid={`user-org-${org.slug}`}>
                  <Link
                    to="/t/$tenant/organizations/$orgId/members"
                    params={{ tenant, orgId: org.id }}
                    className="font-medium underline-offset-4 hover:underline focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none"
                  >
                    {org.display_name}
                  </Link>
                  <code className="text-muted-foreground text-xs">{org.slug}</code>
                  <span className="text-muted-foreground">
                    {roles.length === 0 ? "No roles" : `Roles: ${roles.map((r) => r.name).join(", ")}`}
                  </span>
                  <Button
                    variant="outline"
                    size="sm"
                    className="ml-auto"
                    onClick={() => {
                      remove.reset();
                      setRemoving(m);
                    }}
                    aria-label={`Remove from ${org.display_name}`}
                  >
                    Remove
                  </Button>
                </li>
              );
            })}
          </ul>
        )}
      </CardContent>
      <AddToOrganization
        user={user}
        memberOf={memberOf}
        open={adding}
        onClose={() => setAdding(false)}
        onAdded={async (orgId, message) => {
          setAdding(false);
          setStatus(message);
          await refresh(orgId);
        }}
      />
      <ConfirmDialog
        open={removing !== null}
        title="Remove from organization?"
        description={
          <p>
            {user.email} loses the membership and the roles in {removing?.organization.display_name}, and their sign-ins to
            this organization end. The account itself stays.
          </p>
        }
        confirmLabel="Remove from organization"
        onConfirm={() => removing && remove.mutate(removing)}
        onCancel={() => {
          setRemoving(null);
          remove.reset();
        }}
        pending={remove.isPending}
        error={remove.error}
      />
    </Card>
  );
}

const CREDENTIAL_KIND_LABELS: Record<CredentialView["kind"], string> = {
  password: "Password",
  webauthn: "Passkey",
  totp: "Authenticator app (TOTP)",
};

const sessionCol = createColumnHelper<DataTableFeatures, SessionView>();

function sessionColumns(revoke: (session: SessionView) => void) {
  return sessionCol.columns([
    sessionCol.accessor("created_at", { header: "Signed in", cell: (info) => formatDateTime(info.getValue()) }),
    sessionCol.accessor("last_seen_at", { header: "Last seen", cell: (info) => formatDateTime(info.getValue()) }),
    sessionCol.accessor("ip", { header: "IP address", cell: (info) => info.getValue() ?? "—" }),
    sessionCol.accessor("user_agent", {
      header: "User agent",
      cell: (info) => <span className="line-clamp-2 max-w-xs text-xs wrap-anywhere">{info.getValue() ?? "—"}</span>,
    }),
    sessionCol.accessor("amr", { header: "Methods", cell: (info) => <code className="text-xs">{info.getValue().join(", ")}</code> }),
    sessionCol.display({
      id: "actions",
      header: () => <span className="sr-only">Actions</span>,
      cell: (info) => (
        <Button
          variant="outline"
          size="sm"
          onClick={() => revoke(info.row.original)}
          aria-label={`Revoke session from ${formatDateTime(info.row.original.created_at)}`}
        >
          Revoke
        </Button>
      ),
    }),
  ]);
}

const credentialCol = createColumnHelper<DataTableFeatures, CredentialView>();

function credentialColumns(remove: (credential: CredentialView) => void) {
  return credentialCol.columns([
    credentialCol.accessor("kind", { header: "Kind", cell: (info) => CREDENTIAL_KIND_LABELS[info.getValue()] }),
    credentialCol.accessor("label", { header: "Label", cell: (info) => <span className="wrap-anywhere">{info.getValue()}</span> }),
    credentialCol.accessor("created_at", { header: "Added", cell: (info) => formatDateTime(info.getValue()) }),
    credentialCol.accessor("last_used_at", { header: "Last used", cell: (info) => formatDateTime(info.getValue()) }),
    credentialCol.display({
      id: "actions",
      header: () => <span className="sr-only">Actions</span>,
      cell: (info) => {
        const c = info.row.original;
        return c.kind === "password" ? (
          <span className="text-muted-foreground text-xs">Changed by the user</span>
        ) : (
          <Button variant="outline" size="sm" onClick={() => remove(c)} aria-label={`Remove ${CREDENTIAL_KIND_LABELS[c.kind]} ${c.label}`}>
            Remove
          </Button>
        );
      },
    }),
  ]);
}

const roleCol = createColumnHelper<DataTableFeatures, RoleDto>();

function roleColumns(tenant: string, remove: (role: RoleDto) => void) {
  return roleCol.columns([
    roleCol.accessor("name", {
      header: "Role",
      cell: (info) => (
        <Link
          to="/t/$tenant/roles/$roleName"
          params={{ tenant, roleName: info.getValue() }}
          className="font-mono underline-offset-4 hover:underline"
        >
          {info.getValue()}
        </Link>
      ),
    }),
    roleCol.accessor("permissions", {
      header: "Permissions",
      cell: (info) => <code className="text-xs wrap-anywhere">{info.getValue().join(" ") || "—"}</code>,
    }),
    roleCol.display({
      id: "actions",
      header: () => <span className="sr-only">Actions</span>,
      cell: (info) => (
        <Button variant="outline" size="sm" onClick={() => remove(info.row.original)} aria-label={`Remove role ${info.row.original.name}`}>
          Remove
        </Button>
      ),
    }),
  ]);
}

function UserSessions({ userId }: { userId: string }) {
  const pager = useCursorPager();
  const tenant = useTenant();
  const queryClient = useQueryClient();
  const [target, setTarget] = useState<SessionView | "all" | null>(null);
  const [status, setStatus] = useState<string | null>(null);
  const query = useQuery({
    queryKey: ["user-sessions", tenant, userId],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/users/{user_id}/sessions", {
          params: { path: { slug: tenant, user_id: userId } },
          signal,
        }),
      ),
  });

  const revoke = useMutation({
    mutationFn: async (which: SessionView | "all"): Promise<string> => {
      if (which === "all") {
        const result = unwrap(
          await api.DELETE("/api/admin/v1/tenants/{slug}/users/{user_id}/sessions", {
            params: { path: { slug: tenant, user_id: userId } },
          }),
        );
        return `${result.revoked} ${result.revoked === 1 ? "session" : "sessions"} revoked.`;
      }
      await api.DELETE("/api/admin/v1/tenants/{slug}/sessions/{session_id}", {
        params: { path: { slug: tenant, session_id: which.id } },
      });
      return "Session revoked.";
    },
    onSuccess: async (message) => {
      setTarget(null);
      setStatus(message);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["user-sessions", tenant, userId] }),
        queryClient.invalidateQueries({ queryKey: ["sessions"] }),
      ]);
    },
  });

  if (query.isError) return <ProblemAlert error={query.error} />;
  const items = query.data?.items ?? [];

  return (
    <div className="space-y-3">
      <StatusMessage message={status} />
      <div className="flex justify-end">
        <Button variant="outline" size="sm" disabled={items.length === 0} onClick={() => setTarget("all")}>
          Revoke all sessions
        </Button>
      </div>
      <DataTable
        caption="Active sessions of this user"
        columns={sessionColumns((session) => setTarget(session))}
        data={query.data?.items}
        getRowId={(session) => session.id}
        rowAttributes={(session) => ({ "data-session-id": session.id })}
        isPending={query.isPending}
        isFetching={query.isFetching}
        error={null}
        empty={
          <EmptyState title="No active sessions" testId="user-sessions-empty">
            A session starts when this user signs in and ends when they sign out, it expires, or you revoke it.
          </EmptyState>
        }
        pager={pager}
        nextCursor={null}
        itemNoun="sessions"
      />
      <ConfirmDialog
        open={target !== null}
        title={target === "all" ? "Revoke all sessions?" : "Revoke session?"}
        description={
          <p>
            {target === "all"
              ? "The user is signed out everywhere and every refresh token issued from these sessions stops working."
              : "The user is signed out on that device and its refresh tokens stop working."}
          </p>
        }
        confirmLabel={target === "all" ? "Revoke all" : "Revoke session"}
        onConfirm={() => target && revoke.mutate(target)}
        onCancel={() => {
          revoke.reset();
          setTarget(null);
        }}
        pending={revoke.isPending}
        error={revoke.error}
      />
    </div>
  );
}

function UserCredentials({ userId }: { userId: string }) {
  const pager = useCursorPager();
  const tenant = useTenant();
  const queryClient = useQueryClient();
  const [target, setTarget] = useState<CredentialView | null>(null);
  const [status, setStatus] = useState<string | null>(null);
  const query = useQuery({
    queryKey: ["user-credentials", tenant, userId],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/users/{user_id}/credentials", {
          params: { path: { slug: tenant, user_id: userId } },
          signal,
        }),
      ),
  });

  const remove = useMutation({
    mutationFn: async (credential: CredentialView) => {
      await api.DELETE("/api/admin/v1/tenants/{slug}/users/{user_id}/credentials/{credential_id}", {
        params: { path: { slug: tenant, user_id: userId, credential_id: credential.id } },
      });
      return credential;
    },
    onSuccess: async (credential) => {
      setTarget(null);
      setStatus(`${CREDENTIAL_KIND_LABELS[credential.kind]} “${credential.label}” removed.`);
      await queryClient.invalidateQueries({ queryKey: ["user-credentials", tenant, userId] });
    },
  });

  if (query.isError) return <ProblemAlert error={query.error} />;

  return (
    <div className="space-y-3">
      <StatusMessage message={status} />
      <DataTable
        caption="Credentials of this user"
        columns={credentialColumns((credential) => setTarget(credential))}
        data={query.data?.items}
        getRowId={(credential) => credential.id}
        isPending={query.isPending}
        isFetching={query.isFetching}
        error={null}
        empty={
          <EmptyState title="No credentials" testId="user-credentials-empty">
            Passwords, passkeys and authenticator apps the user signs in with are listed here.
          </EmptyState>
        }
        pager={pager}
        nextCursor={null}
        itemNoun="credentials"
      />
      <ConfirmDialog
        open={target !== null}
        title="Remove credential?"
        description={
          <p>
            {target?.kind === "totp"
              ? "The authenticator app and the user's recovery codes are removed. The user can enroll again."
              : "The user can no longer sign in with this passkey."}
          </p>
        }
        confirmLabel="Remove credential"
        onConfirm={() => target && remove.mutate(target)}
        onCancel={() => {
          remove.reset();
          setTarget(null);
        }}
        pending={remove.isPending}
        error={remove.error}
      />
    </div>
  );
}

function UserRoles({ userId }: { userId: string }) {
  const pager = useCursorPager();
  const tenant = useTenant();
  const queryClient = useQueryClient();
  const { user: admin } = useAuth();
  const [selected, setSelected] = useState("");
  const [target, setTarget] = useState<RoleDto | null>(null);
  const [status, setStatus] = useState<string | null>(null);
  const held = useQuery({
    queryKey: ["user-roles", tenant, userId],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/users/{user_id}/roles", {
          params: { path: { slug: tenant, user_id: userId } },
          signal,
        }),
      ),
  });
  const all = useQuery({
    queryKey: ["roles", tenant],
    queryFn: async ({ signal }) =>
      unwrap(await api.GET("/api/admin/v1/tenants/{slug}/roles", { params: { path: { slug: tenant } }, signal })),
  });
  const refresh = async () => {
    await queryClient.invalidateQueries({ queryKey: ["user-roles", tenant, userId] });
    await queryClient.invalidateQueries({ queryKey: ["role-users", tenant] });
  };

  const assign = useMutation({
    mutationFn: async (name: string) =>
      unwrap(
        await api.PUT("/api/admin/v1/tenants/{slug}/users/{user_id}/roles/{name}", {
          params: { path: { slug: tenant, user_id: userId, name } },
        }),
      ),
    onMutate: () => setStatus(null),
    onSuccess: async (a) => {
      setSelected("");
      setStatus(`Role ${a.role.name} assigned.`);
      await refresh();
    },
  });
  const unassign = useMutation({
    mutationFn: async (role: RoleDto) => {
      await api.DELETE("/api/admin/v1/tenants/{slug}/users/{user_id}/roles/{name}", {
        params: { path: { slug: tenant, user_id: userId, name: role.name } },
      });
      return role;
    },
    onMutate: () => setStatus(null),
    onSuccess: async (role) => {
      setTarget(null);
      setStatus(`Role ${role.name} removed.`);
      await refresh();
    },
  });

  // Removing your own administrator role in the system tenant locks you out of the console.
  const removingOwnAdmin = isOwnAdministratorRole(tenant, userId, admin.profile.sub, target?.name);

  if (held.isError) return <ProblemAlert error={held.error} />;
  const items = held.data?.items ?? [];
  const available = (all.data?.items ?? []).filter((r) => !items.some((h) => h.id === r.id));

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (selected) assign.mutate(selected);
  };

  return (
    <div className="space-y-3">
      <StatusMessage message={status} />
      {assign.error ? <RoleProblem error={assign.error} /> : null}
      {available.length > 0 ? (
        <form onSubmit={submit} className="flex flex-wrap items-end gap-2" aria-label="Assign role">
          <div className="min-w-56">
            <SelectField
              label="Role"
              value={selected}
              onChange={(e) => setSelected(e.target.value)}
              options={[{ value: "", label: "Choose a role" }, ...available.map((r) => ({ value: r.name, label: r.name }))]}
              data-testid="assign-role-select"
            />
          </div>
          <Button type="submit" className="max-md:w-full" disabled={!selected || assign.isPending} data-testid="assign-role">
            {assign.isPending ? "Assigning…" : "Assign role"}
          </Button>
          <Link to="/t/$tenant/roles" params={{ tenant }} className="text-sm underline underline-offset-4">
            Manage roles
          </Link>
        </form>
      ) : all.isSuccess && held.isSuccess ? (
        // C-L5: no empty select when there is nothing to assign.
        <p className="text-muted-foreground text-sm" data-testid="no-assignable-roles">
          {all.data.items.length === 0 ? "This tenant has no roles yet. " : "The user holds every role of this tenant. "}
          <Link to="/t/$tenant/roles" params={{ tenant }} className="text-link underline underline-offset-4">
            Manage roles
          </Link>
        </p>
      ) : null}
      {all.isError ? <ProblemAlert error={all.error} /> : null}
      <DataTable
        caption="Roles of this user"
        columns={roleColumns(tenant, (role) => setTarget(role))}
        data={held.data?.items}
        getRowId={(role) => role.id}
        rowAttributes={(role) => ({ "data-testid": `user-role-${role.name}` })}
        isPending={held.isPending}
        isFetching={held.isFetching}
        error={null}
        empty={
          <EmptyState title="No roles assigned" testId="user-roles-empty">
            Roles grant permissions; tokens carry them as configured under Sign-in &amp; sign-up, Token claims.
          </EmptyState>
        }
        pager={pager}
        nextCursor={null}
        itemNoun="roles"
      />
      <ConfirmDialog
        open={target !== null}
        title={removingOwnAdmin ? "Remove your own administrator role?" : "Remove role?"}
        description={
          <div className="space-y-3">
            {removingOwnAdmin ? <OwnAdministratorWarning /> : null}
            <p>{`Tokens issued from now on no longer carry ${target?.name ?? "the role"}.`}</p>
            {unassign.error ? <RoleProblem error={unassign.error} /> : null}
          </div>
        }
        confirmLabel={removingOwnAdmin ? "Remove my administrator role" : "Remove role"}
        onConfirm={() => target && unassign.mutate(target)}
        onCancel={() => {
          unassign.reset();
          setTarget(null);
        }}
        pending={unassign.isPending}
      />
    </div>
  );
}

function UserAttributesForm({
  userId,
  definitions,
  stored,
}: {
  userId: string;
  definitions: AttributeDefinition[];
  stored: Record<string, unknown>;
}) {
  const tenant = useTenant();
  const queryClient = useQueryClient();
  const initial = () =>
    Object.fromEntries(definitions.map((d) => [d.name, valueToText(attributeShape(d.schema), stored[d.name])]));
  const [texts, setTexts] = useState<Record<string, string>>(initial);
  const [local, setLocal] = useState<FieldErrors>({});
  const [status, setStatus] = useState<string | null>(null);
  const orphans = Object.entries(stored).filter(([k]) => !definitions.some((d) => d.name === k));

  const save = useMutation({
    mutationFn: async (values: Record<string, unknown>) =>
      unwrap(
        await api.PUT("/api/admin/v1/tenants/{slug}/users/{user_id}/attributes", {
          params: { path: { slug: tenant, user_id: userId } },
          body: { values: toApiJson(values) },
        }),
      ),
    onMutate: () => setStatus(null),
    onSuccess: (saved) => {
      queryClient.setQueryData(["user-attributes", tenant, userId], saved);
      setStatus("Attributes saved.");
    },
  });

  // Field errors of a 422 name JSON pointers (`/department`, `/tags/0`); group them by attribute.
  const server: FieldErrors = {};
  if (save.error instanceof ApiError) {
    for (const e of save.error.problem.errors) {
      if (e.field.startsWith("/")) (server[pointerAttribute(e.field)] ??= []).push({ message: e.message });
    }
  }
  const otherError = save.error && Object.keys(server).length === 0 ? save.error : null;

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const issues: FieldErrors = {};
    const values: Record<string, unknown> = {};
    for (const d of definitions) {
      const parsed = textToValue(attributeShape(d.schema), texts[d.name] ?? "");
      if (parsed.error) issues[d.name] = [{ message: parsed.error }];
      else if (parsed.value !== undefined) values[d.name] = parsed.value;
      else if (d.required) issues[d.name] = [{ message: "A value is required." }];
    }
    setLocal(issues);
    if (Object.keys(issues).length > 0) return;
    save.mutate(values);
  };

  return (
    <form onSubmit={submit} className="space-y-4" noValidate aria-label="User attributes" data-testid="user-attributes-form">
      {save.error instanceof ApiError && Object.keys(server).length > 0 && (
        <p role="alert" className="text-destructive text-sm">
          The values were not saved. Fix the marked attributes.
        </p>
      )}
      {otherError ? <ProblemAlert error={otherError} /> : null}
      {definitions.map((d) => (
        <AttributeValueInput
          key={d.name}
          definition={d}
          text={texts[d.name] ?? ""}
          onChange={(text) => setTexts((t) => ({ ...t, [d.name]: text }))}
          errors={local[d.name] ?? server[d.name]}
        />
      ))}
      {orphans.length > 0 && (
        <div className="space-y-1 text-sm">
          <p className="font-medium">Stored values without a definition</p>
          <p className="text-muted-foreground text-xs">Kept as they are; they cannot be edited here.</p>
          <dl className="divide-y">
            {orphans.map(([k, v]) => (
              <Field key={k} label={k}>
                <code className="text-xs">{JSON.stringify(v)}</code>
              </Field>
            ))}
          </dl>
        </div>
      )}
      <Button type="submit" className="max-md:w-full" disabled={save.isPending} data-testid="save-user-attributes">
        {save.isPending ? "Saving…" : "Save attributes"}
      </Button>
      <StatusMessage message={status} />
    </form>
  );
}

function UserAttributes({ userId }: { userId: string }) {
  const tenant = useTenant();
  const definitions = useQuery({
    queryKey: ["attributes", tenant],
    queryFn: async ({ signal }) =>
      unwrap(await api.GET("/api/admin/v1/tenants/{slug}/attributes", { params: { path: { slug: tenant } }, signal })),
  });
  const values = useQuery({
    queryKey: ["user-attributes", tenant, userId],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/users/{user_id}/attributes", {
          params: { path: { slug: tenant, user_id: userId } },
          signal,
        }),
      ),
  });
  if (definitions.isError) return <ProblemAlert error={definitions.error} />;
  if (values.isError) return <ProblemAlert error={values.error} />;
  if (definitions.isPending || values.isPending) {
    return (
      <div role="status" aria-label="Loading attributes" className="space-y-2">
        <Skeleton className="h-6 w-1/2" />
        <Skeleton className="h-6 w-2/3" />
      </div>
    );
  }
  if (definitions.data.items.length === 0) {
    return (
      <p className="text-muted-foreground text-sm">
        This tenant defines no attributes.{" "}
        <Link to="/t/$tenant/attributes" params={{ tenant }} className="underline underline-offset-4">
          Define attributes
        </Link>
      </p>
    );
  }
  return (
    <UserAttributesForm
      userId={userId}
      definitions={definitions.data.items}
      stored={values.data.values as unknown as Record<string, unknown>}
    />
  );
}

/** WAI-ARIA tabs (manual activation is not needed: panels are cheap, arrows select directly). */
function Tabs({ active, onSelect }: { active: TabId; onSelect: (tab: TabId) => void }) {
  const refs = useRef<Record<string, HTMLButtonElement | null>>({});
  const onKeyDown = (e: KeyboardEvent<HTMLButtonElement>) => {
    const index = TABS.findIndex((t) => t.id === active);
    let next: number | null = null;
    if (e.key === "ArrowRight") next = (index + 1) % TABS.length;
    else if (e.key === "ArrowLeft") next = (index - 1 + TABS.length) % TABS.length;
    else if (e.key === "Home") next = 0;
    else if (e.key === "End") next = TABS.length - 1;
    const target = next === null ? undefined : TABS[next];
    if (!target) return;
    e.preventDefault();
    const tab = target.id;
    onSelect(tab);
    refs.current[tab]?.focus();
  };
  // On a narrow screen the strip scrolls sideways; the current tab starts in view.
  // Only on mount: a tab chosen later was clicked or reached by arrow keys, so it is in view.
  useEffect(() => scrollCurrentIntoView(refs.current[active]), []);
  return (
    <TabStripFade>
      <div role="tablist" aria-label="User sections" className={tabStripClass} data-tab-strip="">
        {TABS.map((t) => (
          <button
            key={t.id}
            ref={(el) => {
              refs.current[t.id] = el;
            }}
            type="button"
            role="tab"
            id={`tab-${t.id}`}
            aria-selected={active === t.id}
            aria-controls={active === t.id ? `panel-${t.id}` : undefined}
            tabIndex={active === t.id ? 0 : -1}
            onClick={() => onSelect(t.id)}
            onKeyDown={onKeyDown}
            className={`-mb-px shrink-0 border-b-2 px-3 py-2 text-sm whitespace-nowrap focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none ${
              active === t.id ? "border-foreground font-medium" : "text-muted-foreground border-transparent"
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>
    </TabStripFade>
  );
}

/**
 * "Export" (the user's record) and "GDPR export" (the data-subject bundle) downloads, offered in
 * the header's overflow menu (UserMoreActions); the outcome is shown under the header. Disabled
 * with an explanation when the token lacks admin:users:export / admin:write. Never password hashes.
 */
function useUserExport(userId: string) {
  const tenant = useTenant();
  const [status, setStatus] = useState<string | null>(null);
  const download = useMutation({
    mutationFn: async (profile: "user" | "gdpr") => {
      const blob = unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/users/{user_id}/export", {
          params: { path: { slug: tenant, user_id: userId }, query: profile === "gdpr" ? { profile: "gdpr" } : {} },
          parseAs: "blob",
        }),
      );
      const filename = profile === "gdpr" ? `user-${userId}.gdpr.json` : `user-${userId}.json`;
      saveBlob(new Blob([blob], { type: "application/json" }), filename);
      return filename;
    },
    onMutate: () => setStatus(null),
    onSuccess: (filename) => setStatus(`Downloaded ${filename}.`),
  });
  return { download, status };
}

type UserExport = ReturnType<typeof useUserExport>;

/** The header's overflow menu: the export downloads (secondary actions). */
function UserMoreActions({ userId, exporter }: { userId: string; exporter: UserExport }) {
  const canExport = useCanExportUsers();
  const { download } = exporter;
  const hintId = `user-export-hint-${userId}`;
  const item = (close: () => void, profile: "user" | "gdpr", label: string, testId: string) => (
    <li>
      <button
        type="button"
        className={menuItemClass}
        onClick={() => {
          close();
          download.mutate(profile);
        }}
        disabled={!canExport || download.isPending}
        aria-describedby={canExport ? undefined : hintId}
        data-testid={testId}
      >
        <Download aria-hidden="true" className="size-4" />
        {label}
      </button>
    </li>
  );
  return (
    <div data-testid="user-export">
      <OverflowMenu label="More actions" testId="user-more-actions">
        {(close) => (
          <>
            {item(close, "user", "Export (JSON)", "export-user")}
            {item(close, "gdpr", "GDPR export", "export-user-gdpr")}
            {!canExport && (
              <li>
                <p id={hintId} className="text-muted-foreground px-3 pb-2 text-xs" data-testid="export-scope-missing">
                  {EXPORT_SCOPE_HINT}
                </p>
              </li>
            )}
          </>
        )}
      </OverflowMenu>
    </div>
  );
}

function UserPage() {
  const tenant = useTenant();
  const { userId } = Route.useParams();
  const query = useQuery({
    queryKey: ["user", tenant, userId],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/users/{user_id}", {
          params: { path: { slug: tenant, user_id: userId } },
          signal,
        }),
      ),
  });

  if (query.isSuccess) return <UserLoaded user={query.data} />;
  if (isNotFound(query.error)) {
    return <NotFound kind={tenant === SYSTEM_TENANT ? "administrator" : "user"} tenant={tenant} list={{ label: labelFor("/t/$tenant/users", tenant), to: "/t/$tenant/users" }} />;
  }
  return (
    <section className="space-y-4">
      <PageHeader title="User" tenant={tenant} crumbs={usersCrumbs(tenant, "User")} />
      {query.isPending ? (
        <div role="status" aria-label="Loading user" className="space-y-2">
          <Skeleton className="h-6 w-1/2" />
          <Skeleton className="h-6 w-2/3" />
          <Skeleton className="h-6 w-1/3" />
        </div>
      ) : (
        <ProblemAlert error={query.error} />
      )}
    </section>
  );
}

function usersCrumbs(tenant: string, current: string) {
  return [{ label: labelFor("/t/$tenant/users", tenant), to: "/t/$tenant/users", params: { tenant } }, { label: current }];
}

function UserLoaded({ user }: { user: UserView }) {
  const tenant = useTenant();
  const { tab = "overview" } = Route.useSearch();
  const navigate = useNavigate({ from: "/t/$tenant/users/$userId" });
  const account = useAccountUpdate(user);
  const title = userName(user) ?? user.email;
  const { update } = account;
  const headerError = update.error && !account.editing && !account.confirmBlock ? update.error : null;
  const exporter = useUserExport(user.id);

  return (
    <section className="space-y-4">
      <PageHeader
        title={title}
        tenant={tenant}
        crumbs={usersCrumbs(tenant, title)}
        description={title === user.email ? undefined : <span className="wrap-anywhere">{user.email}</span>}
        actions={
          <>
            <UserHeaderActions user={user} account={account} />
            <UserMoreActions userId={user.id} exporter={exporter} />
          </>
        }
      />
      <StatusMessage message={account.status} />
      <StatusMessage message={exporter.status} />
      {headerError ? <RoleProblem error={headerError} /> : null}
      {exporter.download.error ? <ProblemAlert error={exporter.download.error} /> : null}
      <Tabs active={tab} onSelect={(next) => void navigate({ search: next === "overview" ? {} : { tab: next }, replace: true })} />
      <div role="tabpanel" id={`panel-${tab}`} aria-labelledby={`tab-${tab}`} tabIndex={0} className="focus:outline-none">
        {tab === "overview" && (
          <div className="space-y-4">
            <UserDetails user={user} onEdit={() => account.setEditing(true)} />
            <UserOrganizations user={user} />
            <UserAccountActions user={user} account={account} />
          </div>
        )}
        {tab === "sessions" && <UserSessions userId={user.id} />}
        {tab === "credentials" && <UserCredentials userId={user.id} />}
        {tab === "roles" && <UserRoles userId={user.id} />}
        {tab === "attributes" && <UserAttributes userId={user.id} />}
      </div>
      <UserHeaderDialogs user={user} account={account} />
    </section>
  );
}

export const Route = createFileRoute("/t/$tenant/users/$userId")({ validateSearch, component: UserPage });
