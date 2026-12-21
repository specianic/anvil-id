// Password import (password hash profiles of a tenant, 07-17 API): the Firebase scrypt parameters that
// imported Firebase password hashes reference by id, so imported users keep their password. The signer
// key is a write-only secret: it is sent once on create and the API never returns it, so the console
// never shows it.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, createFileRoute } from "@tanstack/react-router";
import { createColumnHelper } from "@tanstack/react-table";
import { type FormEvent, useMemo, useState } from "react";
import { ApiError, api, unwrap } from "@/api/client";
import type { components } from "@/api/schema";
import { ConfirmDialog, Modal } from "@/components/ConfirmDialog";
import { Plus } from "lucide-react";
import { DataTable, type DataTableFeatures, listIsEmpty, useCursorPager } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { FormActions } from "@/components/FormActions";
import { PageHeader } from "@/components/PageHeader";
import { ProblemAlert } from "@/components/ProblemAlert";
import { type FieldErrors, StatusMessage, TextField, fieldErrors } from "@/components/form";
import { Button } from "@/components/ui/button";
import { formatDateTime } from "@/lib/format";
import { labelFor, useTenant } from "@/lib/tenant";

type HashProfileView = components["schemas"]["HashProfileView"];
type CreateHashProfile = components["schemas"]["CreateHashProfile"];
type RenameHashProfile = components["schemas"]["RenameHashProfile"];

/** The only profile kind today. */
const FIREBASE_SCRYPT = "firebase_scrypt";

/** Human names of the profile kinds. */
const KIND_NAMES: Record<string, string> = { [FIREBASE_SCRYPT]: "Firebase (scrypt)" };

interface FormValues {
  name: string;
  rounds: string;
  mem_cost: string;
  salt_separator: string;
  signer_key: string;
}

// Firebase's usual defaults (rounds 8, mem_cost 14, separator 0x07); copy the real values from the
// Firebase console's password hash parameters.
const EMPTY_FORM: FormValues = { name: "", rounds: "8", mem_cost: "14", salt_separator: "Bw==", signer_key: "" };

const FORM_FIELDS = new Set(["name", "rounds", "mem_cost", "salt_separator", "signer_key", "kind"]);

/** A whole number from a form field, or NaN (the API refuses it with a field error). */
function whole(value: string): number {
  return /^\d+$/.test(value.trim()) ? Number(value.trim()) : Number.NaN;
}

function profilesQueryKey(tenant: string) {
  return ["password-hash-profiles", tenant] as const;
}

function CreateProfileDialog({ open, onClose, onCreated }: { open: boolean; onClose: () => void; onCreated: (p: HashProfileView) => void }) {
  const tenant = useTenant();
  const [values, setValues] = useState<FormValues>(EMPTY_FORM);
  const [localErrors, setLocalErrors] = useState<FieldErrors>({});
  const set = <K extends keyof FormValues>(key: K, value: FormValues[K]) => setValues((v) => ({ ...v, [key]: value }));

  const create = useMutation({
    mutationFn: async (body: CreateHashProfile) =>
      unwrap(
        await api.POST("/api/admin/v1/tenants/{slug}/password-hash-profiles", {
          params: { path: { slug: tenant } },
          body,
        }),
      ),
    onSuccess: (profile) => {
      // Drop the signer key from memory as soon as it was accepted.
      setValues(EMPTY_FORM);
      onCreated(profile);
    },
    // On a refusal the signer key is cleared too: it is re-entered, never kept around.
    onError: () => setValues((v) => ({ ...v, signer_key: "" })),
  });

  const close = () => {
    setValues(EMPTY_FORM);
    setLocalErrors({});
    create.reset();
    onClose();
  };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const rounds = whole(values.rounds);
    const memCost = whole(values.mem_cost);
    const local: FieldErrors = {};
    if (Number.isNaN(rounds)) local.rounds = [{ message: "Enter a whole number." }];
    if (Number.isNaN(memCost)) local.mem_cost = [{ message: "Enter a whole number." }];
    if (values.signer_key.trim() === "") local.signer_key = [{ message: "Enter the base64 signer key." }];
    setLocalErrors(local);
    if (Object.keys(local).length > 0) return;
    create.mutate({
      kind: FIREBASE_SCRYPT,
      name: values.name.trim(),
      rounds,
      mem_cost: memCost,
      salt_separator: values.salt_separator.trim(),
      signer_key: values.signer_key.trim(),
    });
  };

  const apiErrors = fieldErrors(create.error);
  const errors: FieldErrors = { ...apiErrors, ...localErrors };
  const otherError =
    create.error &&
    !(create.error instanceof ApiError && create.error.problem.errors.length > 0 && create.error.problem.errors.every((x) => FORM_FIELDS.has(x.field)))
      ? create.error
      : null;

  return (
    <Modal open={open} onClose={close} title="Create profile">
      <form onSubmit={submit} noValidate className="space-y-4" aria-label="Create profile" data-testid="profile-form">
        <p className="text-muted-foreground text-sm">
          Copy the values from the Firebase console (Authentication → Users → ⋮ → Password hash parameters). Imported
          Firebase records name this profile by its id.
        </p>
        {otherError ? <ProblemAlert error={otherError} /> : null}
        <TextField
          label="Name"
          required
          value={values.name}
          onChange={(e) => set("name", e.target.value)}
          hint="For you to recognise it, e.g. the Firebase project. Unique in this tenant, 1-64 characters."
          errors={errors.name}
          autoComplete="off"
          data-testid="profile-name"
        />
        <div className="grid gap-4 sm:grid-cols-2">
          <TextField
            label="Rounds"
            inputMode="numeric"
            value={values.rounds}
            onChange={(e) => set("rounds", e.target.value)}
            errors={errors.rounds}
            data-testid="profile-rounds"
          />
          <TextField
            label="Memory cost"
            inputMode="numeric"
            value={values.mem_cost}
            onChange={(e) => set("mem_cost", e.target.value)}
            hint="Firebase mem_cost."
            errors={errors.mem_cost}
            data-testid="profile-mem-cost"
          />
        </div>
        <TextField
          label="Salt separator"
          value={values.salt_separator}
          onChange={(e) => set("salt_separator", e.target.value)}
          hint="Firebase base64_salt_separator (standard base64)."
          errors={errors.salt_separator}
          autoComplete="off"
          data-testid="profile-salt-separator"
        />
        <TextField
          label="Signer key"
          type="password"
          value={values.signer_key}
          onChange={(e) => set("signer_key", e.target.value)}
          hint="Firebase base64_signer_key. Stored on the server and never shown again."
          errors={errors.signer_key}
          autoComplete="off"
          spellCheck={false}
          data-testid="profile-signer-key"
        />
        <FormActions submitLabel="Create profile" pending={create.isPending} cancel={{ onClick: close }} testId="profile-submit" />
      </form>
    </Modal>
  );
}

/** Renames a profile. Only the name can change: the hash parameters are fixed, and imported hashes
 * reference the id, so a rename is allowed while the profile is in use. */
function RenameProfileDialog({
  profile,
  onClose,
  onRenamed,
}: {
  profile: HashProfileView | null;
  onClose: () => void;
  onRenamed: (p: HashProfileView) => void;
}) {
  const tenant = useTenant();
  const [name, setName] = useState("");
  const [shownFor, setShownFor] = useState<string | null>(null);
  // Prefill with the current name each time the dialog opens for a profile.
  if (profile && shownFor !== profile.id) {
    setShownFor(profile.id);
    setName(profile.name);
  }

  const rename = useMutation({
    mutationFn: async (vars: { id: string; body: RenameHashProfile }) =>
      unwrap(
        await api.PATCH("/api/admin/v1/tenants/{slug}/password-hash-profiles/{id}", {
          params: { path: { slug: tenant, id: vars.id } },
          body: vars.body,
        }),
      ),
    onSuccess: (renamed) => onRenamed(renamed),
  });

  const close = () => {
    setShownFor(null);
    rename.reset();
    onClose();
  };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (profile) rename.mutate({ id: profile.id, body: { name: name.trim() } });
  };

  const taken = rename.error instanceof ApiError && rename.error.status === 409;
  const errors: FieldErrors = taken
    ? { name: [{ message: "Another profile in this tenant has this name." }] }
    : fieldErrors(rename.error);
  const otherError =
    rename.error && !taken && !(rename.error instanceof ApiError && rename.error.problem.errors.some((x) => x.field === "name"))
      ? rename.error
      : null;

  return (
    <Modal open={profile !== null} onClose={close} title="Rename profile">
      <form onSubmit={submit} noValidate className="space-y-4" aria-label="Rename profile" data-testid="profile-rename-form">
        <p className="text-muted-foreground text-sm">
          Only the name changes. Imported users reference the profile by its id, so renaming is safe while the profile is in
          use. The hash settings cannot be changed: create a new profile for different values.
        </p>
        {otherError ? <ProblemAlert error={otherError} /> : null}
        <TextField
          label="Name"
          required
          value={name}
          onChange={(e) => setName(e.target.value)}
          hint="Unique in this tenant, 1-64 characters."
          errors={errors.name}
          autoComplete="off"
          data-testid="profile-rename-name"
        />
        <FormActions submitLabel="Save name" pending={rename.isPending} cancel={{ onClick: close }} testId="profile-rename-submit" />
      </form>
    </Modal>
  );
}

const col = createColumnHelper<DataTableFeatures, HashProfileView>();

function columnsFor(onRename: (p: HashProfileView) => void, onDelete: (p: HashProfileView) => void) {
  return col.columns([
    col.accessor("name", {
      header: "Name",
      // The row marker for specs (profile-row, data-name) sits on the name: DataTable owns the <tr>.
      cell: (info) => (
        <span className="font-medium" data-testid="profile-row" data-name={info.getValue()}>
          {info.getValue()}
        </span>
      ),
    }),
    col.accessor("id", {
      header: "Profile ID (used in import files)",
      cell: (info) => <code className="text-xs wrap-anywhere">{info.getValue()}</code>,
    }),
    col.accessor("kind", {
      header: "Hash type",
      cell: (info) => KIND_NAMES[info.getValue()] ?? info.getValue(),
    }),
    col.accessor("rounds", { header: "Rounds" }),
    col.accessor("mem_cost", { header: "Memory cost" }),
    col.accessor("salt_separator", {
      header: "Salt separator",
      cell: (info) => <code className="text-xs">{info.getValue()}</code>,
    }),
    col.accessor("created_at", {
      header: "Created",
      cell: (info) => formatDateTime(info.getValue()),
    }),
    col.display({
      id: "actions",
      header: () => <span className="sr-only">Actions</span>,
      cell: (info) => (
        <div className="flex justify-end gap-2">
          <Button
            variant="outline"
            size="sm"
            aria-label={`Rename ${info.row.original.name}`}
            onClick={() => onRename(info.row.original)}
            data-testid="profile-rename"
          >
            Rename
          </Button>
          <Button
            variant="outline"
            size="sm"
            aria-label={`Delete ${info.row.original.name}`}
            onClick={() => onDelete(info.row.original)}
          >
            Delete
          </Button>
        </div>
      ),
    }),
  ]);
}

function PasswordProfilesPage() {
  const tenant = useTenant();
  const queryClient = useQueryClient();
  const [creating, setCreating] = useState(false);
  const [deleting, setDeleting] = useState<HashProfileView | null>(null);
  const [renaming, setRenaming] = useState<HashProfileView | null>(null);
  const [status, setStatus] = useState<string | null>(null);

  const query = useQuery({
    queryKey: profilesQueryKey(tenant),
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/password-hash-profiles", {
          params: { path: { slug: tenant } },
          signal,
        }),
      ),
  });

  const remove = useMutation({
    mutationFn: async (profile: HashProfileView) => {
      await api.DELETE("/api/admin/v1/tenants/{slug}/password-hash-profiles/{id}", {
        params: { path: { slug: tenant, id: profile.id } },
      });
      return profile;
    },
    onSuccess: async (profile) => {
      setDeleting(null);
      setStatus(`Profile ${profile.name} deleted.`);
      await queryClient.invalidateQueries({ queryKey: profilesQueryKey(tenant) });
    },
  });

  const inUse = remove.error instanceof ApiError && remove.error.status === 409;
  // The API returns every profile in one list (no cursor).
  const pager = useCursorPager();
  const resetRemove = remove.reset;
  const columns = useMemo(
    () =>
      columnsFor(
        (p) => {
          setStatus(null);
          setRenaming(p);
        },
        (p) => {
          setStatus(null);
          resetRemove();
          setDeleting(p);
        },
      ),
    [resetRemove],
  );
  const openCreate = () => {
    setStatus(null);
    setCreating(true);
  };

  // The empty state carries the create action; the header shows it only next to a list.
  const empty = listIsEmpty({ data: query.data?.items, isPending: query.isPending, pager, nextCursor: null });

  return (
    <section className="space-y-4">
      <PageHeader
        title={labelFor("/t/$tenant/password-profiles", tenant)}
        tenant={tenant}
        description={
          <>
            Keep the passwords of users you import from Firebase: add the hash settings of your Firebase project, then
            reference the profile ID in the{" "}
            <Link to="/t/$tenant/users/import" params={{ tenant }} className="text-link underline underline-offset-4">
              user import
            </Link>
            . At each user's first sign-in the imported hash is replaced by an Argon2id hash; a profile can be deleted
            once no imported hash uses it, and renamed at any time.
          </>
        }
        actions={
          empty ? undefined : (
            <Button size="sm" onClick={openCreate} data-testid="new-profile">
              <Plus aria-hidden="true" />
              Create profile
            </Button>
          )
        }
      />
      <StatusMessage message={status} />
      <DataTable
        caption="Password hash profiles"
        columns={columns}
        data={query.data?.items}
        getRowId={(p) => p.id}
        isPending={query.isPending}
        isFetching={query.isFetching}
        error={query.error}
        empty={
          <EmptyState
            title="No password hash profiles yet"
            testId="profiles-empty"
            action={{ label: "Create profile", onClick: openCreate, testId: "new-profile" }}
          >
            Only needed when you import users with Firebase password hashes, so they can keep signing in with their
            current password.
          </EmptyState>
        }
        pager={pager}
        nextCursor={null}
        itemNoun="profiles"
      />
      <CreateProfileDialog
        open={creating}
        onClose={() => setCreating(false)}
        onCreated={async (profile) => {
          setCreating(false);
          setStatus(`Profile ${profile.name} created. Use its id ${profile.id} in imported Firebase records.`);
          await queryClient.invalidateQueries({ queryKey: profilesQueryKey(tenant) });
        }}
      />
      <RenameProfileDialog
        profile={renaming}
        onClose={() => setRenaming(null)}
        onRenamed={async (profile) => {
          setRenaming(null);
          setStatus(`Profile renamed to ${profile.name}.`);
          await queryClient.invalidateQueries({ queryKey: profilesQueryKey(tenant) });
        }}
      />
      <ConfirmDialog
        open={deleting !== null}
        title="Delete this profile?"
        description={
          <div className="space-y-2">
            <p>{`The profile ${deleting?.name ?? ""} is removed.`}</p>
            {inUse && (
              <p className="text-destructive font-medium" data-testid="profile-in-use">
                This profile is in use: imported users whose Firebase hash has not been replaced yet (they have not
                signed in since the import) reference it. It cannot be deleted until none do.
              </p>
            )}
          </div>
        }
        confirmLabel="Delete profile"
        onConfirm={() => deleting && remove.mutate(deleting)}
        onCancel={() => {
          setDeleting(null);
          remove.reset();
        }}
        pending={remove.isPending}
        error={inUse ? null : remove.error}
      />
    </section>
  );
}

export const Route = createFileRoute("/t/$tenant/password-profiles/")({ component: PasswordProfilesPage });
