// User form (C-H1): create a user with a password or by invitation, or edit a user's email,
// username and profile (name, given name, family name, locale). One Save button; unsaved edits are guarded (lib/formState.ts + lib/unsaved.ts). The
// API decides every rule (password policy, email syntax, uniqueness); its field errors show next to
// the fields and anything else in a problem alert, with the server's own text.
import { type FormEvent, useId } from "react";
import { ApiError, type UserView } from "@/api/client";
import type { components } from "@/api/schema";
import { ProblemAlert } from "@/components/ProblemAlert";
import { UnsavedChangesGuard } from "@/components/UnsavedChangesGuard";
import { CheckboxField, Radio, TextField, fieldErrors } from "@/components/form";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { useFormState } from "@/lib/formState";
import { useEmailDelivery } from "@/lib/smtp";
import { useUnsavedChanges } from "@/lib/unsaved";

export type UserFormMode = "create" | "edit";
export type UserCreateMethod = "password" | "invite";

export interface UserFormValues {
  email: string;
  username: string;
  /** Create only: how the user gets a password. */
  method: UserCreateMethod;
  /** Create only, with method "password". */
  password: string;
  /** Create only. */
  emailVerified: boolean;
  /** Profile claims edited by the form; an empty value removes the claim. */
  profile: ProfileValues;
}

type StandardClaims = components["schemas"]["StandardClaims"];

/** The OIDC standard claims the form edits (OpenID Connect Core 5.1). */
export const PROFILE_CLAIMS = ["name", "given_name", "family_name", "locale"] as const;
export type ProfileClaim = (typeof PROFILE_CLAIMS)[number];
export type ProfileValues = Record<ProfileClaim, string>;

const EMPTY_PROFILE: ProfileValues = { name: "", given_name: "", family_name: "", locale: "" };

const PROFILE_FIELDS: Record<ProfileClaim, { label: string; hint?: string }> = {
  name: { label: "Full name", hint: "Shown in the console instead of the email address." },
  given_name: { label: "Given name" },
  family_name: { label: "Family name" },
  locale: { label: "Locale", hint: "A language tag, for example en or pt-BR." },
};

/** Every standard claim unset: the API's `StandardClaims` with nothing in it. */
const NO_CLAIMS: StandardClaims = {
  address: null,
  birthdate: null,
  family_name: null,
  gender: null,
  given_name: null,
  locale: null,
  middle_name: null,
  name: null,
  nickname: null,
  phone_number: null,
  phone_number_verified: false,
  picture: null,
  preferred_username: null,
  profile: null,
  website: null,
  zoneinfo: null,
};

/** The form's profile values of a user (unset claims are empty). */
export function profileOf(claims: StandardClaims): ProfileValues {
  const out = { ...EMPTY_PROFILE };
  for (const k of PROFILE_CLAIMS) out[k] = claims[k] ?? "";
  return out;
}

/**
 * The full claims object to send: `base` (the user's current claims; the API replaces the whole
 * object) with the edited profile claims applied, empty values removed.
 */
export function claimsWithProfile(base: StandardClaims | undefined, profile: ProfileValues): StandardClaims {
  const out: StandardClaims = { ...NO_CLAIMS, ...base };
  for (const k of PROFILE_CLAIMS) out[k] = profile[k].trim() || null;
  return out;
}

/** Whether any profile value differs (after trimming) from the user's claims. */
export function profileChanged(claims: StandardClaims, profile: ProfileValues): boolean {
  return PROFILE_CLAIMS.some((k) => (claims[k] ?? "") !== profile[k].trim());
}

/** Whether the form sets any profile claim (create: send claims only then). */
export function hasProfile(profile: ProfileValues): boolean {
  return PROFILE_CLAIMS.some((k) => profile[k].trim() !== "");
}

export const NEW_USER: UserFormValues = {
  email: "",
  username: "",
  method: "password",
  password: "",
  emailVerified: false,
  profile: EMPTY_PROFILE,
};

/**
 * Whether this tenant can send email: its own SMTP settings or the installation SMTP server
 * (GET email-delivery, `source` tenant | installation | none). `undefined` while unknown (loading,
 * or the token may not read it), so callers warn only when delivery is known to be missing.
 */
export function useSmtpAvailable(tenant: string): boolean | undefined {
  const delivery = useEmailDelivery(tenant);
  if (!delivery.isSuccess) return undefined;
  return delivery.data.source !== "none";
}

/** The user's display name (`name` claim), if set; pages fall back to the email. */
export function userName(user: UserView): string | null {
  const name = user.claims.name;
  return typeof name === "string" && name.trim() !== "" ? name : null;
}

/** Shown where an action sends email and the tenant has no way to send it. */
export function NoSmtpWarning({ action }: { action: string }) {
  return (
    <Alert data-testid="no-smtp-warning">
      <AlertTitle>No email server is configured</AlertTitle>
      <AlertDescription>
        <p>
          {action} needs SMTP: set up this tenant's SMTP settings under Email, or configure the installation SMTP server
          (<code>smtp_url</code>). Until then the email is queued but not delivered.
        </p>
      </AlertDescription>
    </Alert>
  );
}

interface UserFormProps {
  mode: UserFormMode;
  initial: UserFormValues;
  pending: boolean;
  error: unknown;
  onSubmit: (values: UserFormValues) => void;
  /** Create mode: whether the tenant can send email (undefined = unknown, no warning). */
  smtpAvailable?: boolean;
}

const KNOWN_FIELDS = ["email", "username", "password", "email_verified", "invite", "claims"];

export function UserForm({ mode, initial, pending, error, onSubmit, smtpAvailable }: UserFormProps) {
  const form = useFormState<UserFormValues>(initial);
  const { values, setValues } = form;
  const blocker = useUnsavedChanges(form.isDirty && !pending);
  const methodName = useId();
  const server = fieldErrors(error);
  // "invite" errors belong to the method choice; show them with the password field.
  const passwordErrors = [...(server.password ?? []), ...(server.invite ?? [])];
  const otherError =
    error &&
    !(error instanceof ApiError && error.problem.errors.length > 0 && error.problem.errors.every((e) => KNOWN_FIELDS.includes(e.field)))
      ? error
      : null;

  const set = <K extends keyof UserFormValues>(key: K, value: UserFormValues[K]) =>
    setValues((v) => ({ ...v, [key]: value }));
  const setProfile = (key: ProfileClaim, value: string) =>
    setValues((v) => ({ ...v, profile: { ...v.profile, [key]: value } }));

  const submit = (e: FormEvent) => {
    e.preventDefault();
    form.markSubmitted();
    onSubmit({ ...values, email: values.email.trim(), username: values.username.trim() });
  };

  const create = mode === "create";

  return (
    <>
      {/* Outside the form: the guard's buttons must not submit it. */}
      <UnsavedChangesGuard blocker={blocker} />
      <form onSubmit={submit} className="space-y-4" noValidate aria-label={create ? "Create user" : "Edit user"} data-testid="user-form">
        {otherError ? <ProblemAlert error={otherError} /> : null}
        <TextField
          label="Email"
          type="email"
          required
          autoComplete="off"
          value={values.email}
          onChange={(e) => set("email", e.target.value)}
          errors={server.email}
          hint={create ? undefined : "A changed address is saved as unverified."}
          data-testid="user-form-email"
        />
        <TextField
          label="Username"
          optional
          autoComplete="off"
          value={values.username}
          onChange={(e) => set("username", e.target.value)}
          errors={server.username}
          hint={create ? "Lets the user sign in with a name instead of the email address." : "Leave empty to remove the username."}
          data-testid="user-form-username"
        />
        <fieldset className="space-y-4" data-testid="user-form-profile">
          <legend className="text-sm font-medium">Profile</legend>
          <p className="text-muted-foreground text-xs">
            Applications that ask for the profile scope receive these. An empty field leaves the claim unset.
          </p>
          {server.claims && (
            <ul className="text-destructive space-y-0.5 text-sm" data-field-error>
              {server.claims.map((m) => (
                <li key={m.message}>{m.message}</li>
              ))}
            </ul>
          )}
          <div className="grid gap-4 sm:grid-cols-2">
            {PROFILE_CLAIMS.map((k) => (
              <TextField
                key={k}
                label={PROFILE_FIELDS[k].label}
                optional
                autoComplete="off"
                value={values.profile[k]}
                onChange={(e) => setProfile(k, e.target.value)}
                hint={PROFILE_FIELDS[k].hint}
                data-testid={`user-form-${k.replace("_", "-")}`}
              />
            ))}
          </div>
        </fieldset>
        {create && (
          <>
            <fieldset className="space-y-2">
              <legend className="text-sm font-medium">Password</legend>
              <div className="flex items-center gap-2">
                <Radio
                  id={`${methodName}-password`}
                  name={methodName}
                  checked={values.method === "password"}
                  onChange={() => set("method", "password")}
                  data-testid="user-form-method-password"
                />
                <label htmlFor={`${methodName}-password`} className="text-sm">
                  Set a password now
                </label>
              </div>
              <div className="flex items-center gap-2">
                <Radio
                  id={`${methodName}-invite`}
                  name={methodName}
                  checked={values.method === "invite"}
                  onChange={() => set("method", "invite")}
                  data-testid="user-form-method-invite"
                />
                <label htmlFor={`${methodName}-invite`} className="text-sm">
                  Send an invitation email (the user chooses a password; the link is valid for 7 days)
                </label>
              </div>
            </fieldset>
            {values.method === "password" ? (
              <TextField
                label="Initial password"
                type="password"
                autoComplete="new-password"
                value={values.password}
                onChange={(e) => set("password", e.target.value)}
                errors={passwordErrors}
                hint="The tenant's password policy applies."
                data-testid="user-form-password"
              />
            ) : (
              <>
                {passwordErrors.length > 0 && (
                  <ul className="text-destructive space-y-0.5 text-sm" data-field-error>
                    {passwordErrors.map((m) => (
                      <li key={m.message}>{m.message}</li>
                    ))}
                  </ul>
                )}
                {smtpAvailable === false && <NoSmtpWarning action="An invitation" />}
              </>
            )}
            <CheckboxField
              label="Email address is verified"
              hint="Only check this when you know the address belongs to the user."
              checked={values.emailVerified}
              onChange={(e) => set("emailVerified", e.target.checked)}
              errors={server.email_verified}
              data-testid="user-form-verified"
            />
          </>
        )}
        <Button type="submit" className="max-md:w-full" disabled={pending} data-testid="user-form-save">
          {pending ? "Saving…" : create ? (values.method === "invite" ? "Create and invite" : "Create user") : "Save"}
        </Button>
      </form>
    </>
  );
}
