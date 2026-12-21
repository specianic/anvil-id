// Tenant sign-in & sign-up settings ("Admin sign-in" in the system tenant): who may sign up (registration mode, first), MFA policy, passwordless email
// sign-in, automatic account linking, registration through upstream connections, the default page
// language, the token claim mapping of roles and permissions, the tenant PAR policy and the
// headless flow API's allowed browser origins. One form with one Save (C-M12): a field-wise PATCH
// of the tenant that sends only what changed, and an unsaved-changes guard. Links to the other
// settings pages follow. Deleting the tenant lives on the Tenant settings page (/t/$tenant/tenant).
//
// The form is split into anchored sections (SECTIONS: ids are stable and linked from docs and other
// pages, e.g. /t/$tenant/settings#sign-up) with an "On this page" index: a sticky column on desktop,
// a wrapping row on a phone. Labels say what a setting does; the protocol term is in the hint.
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Link, createFileRoute } from "@tanstack/react-router";
import { type FormEvent, type MouseEvent, type ReactNode, useId, useState } from "react";
import { ApiError, api, unwrap } from "@/api/client";
import { FormActions } from "@/components/FormActions";
import { PageHeader } from "@/components/PageHeader";
import { labelFor, tenantQueryKey, useDiscovery, useTenant, useTenantView } from "@/lib/tenant";
import type { components } from "@/api/schema";
import { ProblemAlert } from "@/components/ProblemAlert";
import { TOKEN_TARGETS } from "@/components/AttributeForm";
import { UnsavedChangesGuard } from "@/components/UnsavedChangesGuard";
import {
  CheckboxField,
  CheckboxGroup,
  type FieldErrors,
  type FieldMessage,
  Radio,
  SelectField,
  TextField,
} from "@/components/form";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { useFormState } from "@/lib/formState";
import { useUnsavedChanges } from "@/lib/unsaved";

type TenantView = components["schemas"]["TenantView"];
type TenantSettingsPatch = components["schemas"]["TenantSettingsPatch"];
type MfaPolicy = components["schemas"]["MfaPolicy"];
type RegistrationMode = components["schemas"]["RegistrationMode"];
type TokenClaimRule = components["schemas"]["TokenClaimRule"];
type TokenTarget = components["schemas"]["TokenTarget"];

const MFA_OPTIONS: readonly { value: MfaPolicy; label: string }[] = [
  { value: "off", label: "Never" },
  { value: "optional", label: "When the user has set one up" },
  { value: "required", label: "Always (users without one set it up first)" },
];

/** The anchored sections of the page, in order. The ids are part of the console's URLs (#sign-up). */
const SECTIONS = [
  { id: "sign-up", title: "Sign-up" },
  { id: "email-sign-in", title: "Sign-in by email" },
  { id: "multi-factor", title: "Second factor" },
  { id: "social-login", title: "Social & enterprise login" },
  { id: "language", title: "Language" },
  { id: "token-claims", title: "Roles in tokens" },
  { id: "advanced", title: "Advanced" },
  { id: "more-settings", title: "More settings" },
] as const;
type SectionId = (typeof SECTIONS)[number]["id"];
const sectionTitle = (id: SectionId) => SECTIONS.find((s) => s.id === id)?.title ?? id;

/** "Deutsch (de)" style names of language tags, in the admin's browser language. */
function languageName(tag: string): string {
  try {
    const name = new Intl.DisplayNames([navigator.language], { type: "language" }).of(tag);
    return name && name !== tag ? `${name} (${tag})` : tag;
  } catch {
    return tag;
  }
}

const SIGN_UP_OPTIONS: readonly { value: RegistrationMode; label: string; hint: string }[] = [
  {
    value: "open",
    label: "Open",
    hint: "Anyone can create an account: the sign-in page shows “Create an account”.",
  },
  {
    value: "invite_only",
    label: "Invite only",
    hint: "People join through an invitation an administrator sends. There is no public sign-up page.",
  },
  {
    value: "disabled",
    label: "Disabled",
    hint: "Nobody signs up. Administrators create users here in the console or through the API.",
  },
];

const SIGN_UP_LABEL: Record<RegistrationMode, string> = { open: "open", invite_only: "invite only", disabled: "disabled" };

type UpstreamChoice = "follow" | "allow" | "deny";

interface RuleValues {
  enabled: boolean;
  claim: string;
  tokens: TokenTarget[];
  scope: string;
}

interface Values {
  registration: RegistrationMode;
  mfa_policy: MfaPolicy;
  email_otp: boolean;
  magic_link: boolean;
  auto_link: boolean;
  upstream_registration: UpstreamChoice;
  default_locale: string;
  claims: { roles: RuleValues; permissions: RuleValues };
  require_par: boolean;
  origins: string[];
}

function ruleValues(rule: TokenClaimRule | null | undefined, fallbackClaim: string): RuleValues {
  return {
    enabled: Boolean(rule),
    claim: rule?.claim ?? fallbackClaim,
    tokens: rule?.tokens ?? ["access_token"],
    scope: rule?.scope ?? "",
  };
}

function ruleBody(v: RuleValues): TokenClaimRule | null {
  return v.enabled ? { claim: v.claim.trim(), tokens: v.tokens, scope: v.scope.trim() || null } : null;
}

function valuesFromTenant(t: TenantView): Values {
  const s = t.settings;
  return {
    registration: s.registration,
    mfa_policy: s.mfa_policy,
    email_otp: s.email_otp,
    magic_link: s.magic_link,
    auto_link: s.auto_link,
    upstream_registration:
      s.upstream_registration === true ? "allow" : s.upstream_registration === false ? "deny" : "follow",
    default_locale: s.default_locale,
    claims: { roles: ruleValues(s.claims.roles, "roles"), permissions: ruleValues(s.claims.permissions, "permissions") },
    require_par: s.par.require_pushed_authorization_requests,
    origins: [...s.headless.allowed_origins],
  };
}

function upstreamValue(choice: UpstreamChoice): boolean | null {
  return choice === "allow" ? true : choice === "deny" ? false : null;
}

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

/** Only the fields that differ from the saved settings (absent fields keep their value). */
function patchBody(saved: Values, values: Values): TenantSettingsPatch {
  const patch: TenantSettingsPatch = {};
  if (values.registration !== saved.registration) patch.registration = values.registration;
  if (values.mfa_policy !== saved.mfa_policy) patch.mfa_policy = values.mfa_policy;
  if (values.email_otp !== saved.email_otp) patch.email_otp = values.email_otp;
  if (values.magic_link !== saved.magic_link) patch.magic_link = values.magic_link;
  if (values.auto_link !== saved.auto_link) patch.auto_link = values.auto_link;
  if (values.upstream_registration !== saved.upstream_registration)
    patch.upstream_registration = upstreamValue(values.upstream_registration);
  if (values.default_locale !== saved.default_locale) patch.default_locale = values.default_locale;
  if (!same(values.claims, saved.claims))
    patch.claims = { roles: ruleBody(values.claims.roles), permissions: ruleBody(values.claims.permissions) };
  // PAR and headless objects are replaced whole; the API validates the origins.
  if (values.require_par !== saved.require_par)
    patch.par = { require_pushed_authorization_requests: values.require_par };
  if (!same(values.origins, saved.origins)) patch.headless = { allowed_origins: values.origins };
  return patch;
}

/** Field errors of the PATCH, keyed by settings field (`settings.x` and `x` both map to `x`). */
function settingsErrors(error: unknown): FieldErrors {
  if (!(error instanceof ApiError)) return {};
  const out: FieldErrors = {};
  for (const e of error.problem.errors) {
    const field = e.field.startsWith("settings.") ? e.field.slice("settings.".length) : e.field;
    (out[field] ??= []).push({ message: e.message, line: e.line });
  }
  return out;
}

/** Field errors under `key` (`headless.allowed_origins[0]`, `claims.roles.claim`, ...). */
function errorsUnder(errors: FieldErrors, key: string): FieldMessage[] {
  return Object.entries(errors)
    .filter(([field]) => field === key || field.startsWith(`${key}.`) || field.startsWith(`${key}[`))
    .flatMap(([, messages]) => messages);
}

/** Fields the form places next to their control; anything else goes to the problem alert. */
const PLACED = [
  "registration",
  "mfa_policy",
  "email_otp",
  "magic_link",
  "auto_link",
  "upstream_registration",
  "default_locale",
  "claims",
  "par",
  "headless",
];
const placed = (field: string) => PLACED.some((p) => field === p || field.startsWith(`${p}.`) || field.startsWith(`${p}[`));

/** Languages the tenant's sign-in pages offer (`ui_locales_supported` of its discovery document). */
function useUiLocales(slug: string): { locales: string[]; failed: boolean } {
  const query = useDiscovery(slug);
  const list = query.data?.ui_locales_supported;
  const locales = Array.isArray(list) ? list.filter((l): l is string => typeof l === "string") : [];
  return { locales, failed: query.isError };
}

function Section({ id, testId, children }: { id: SectionId; testId?: string; children: ReactNode }) {
  const title = sectionTitle(id);
  return (
    <Card id={id} data-testid={testId} tabIndex={-1} className="scroll-mt-4 focus:outline-none">
      <CardHeader>
        <CardTitle>
          <h2>{title}</h2>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">{children}</CardContent>
    </Card>
  );
}

const CLAIM_RULES = [
  { key: "roles", title: "Roles", hint: "The names of the user's roles." },
  { key: "permissions", title: "Permissions", hint: "The union of the permissions of the user's roles." },
] as const;

function SignUpField({
  value,
  onChange,
  errors,
}: {
  value: RegistrationMode;
  onChange: (mode: RegistrationMode) => void;
  errors?: FieldMessage[];
}) {
  const name = useId();
  const errorId = `${name}-error`;
  return (
    <fieldset
      className="space-y-3"
      data-testid="sign-up-mode"
      aria-describedby={errors?.length ? errorId : undefined}
    >
      <legend className="text-sm font-medium">Who can create an account</legend>
      {SIGN_UP_OPTIONS.map((o) => {
        const id = `${name}-${o.value}`;
        return (
          <div key={o.value} className="flex items-start gap-2">
            <Radio
              id={id}
              name="registration"
              value={o.value}
              checked={value === o.value}
              onChange={() => onChange(o.value)}
              aria-describedby={`${id}-hint`}
              className="mt-0.5"
              data-testid={`sign-up-${o.value}`}
            />
            <div>
              <label htmlFor={id} className="text-sm font-medium">
                {o.label}
              </label>
              <p id={`${id}-hint`} className="text-muted-foreground text-xs">
                {o.hint}
              </p>
            </div>
          </div>
        );
      })}
      {errors?.length ? (
        <ul id={errorId} className="text-destructive space-y-0.5 text-sm" data-field-error>
          {errors.map((e) => (
            <li key={e.message}>{e.message}</li>
          ))}
        </ul>
      ) : null}
    </fieldset>
  );
}

function SettingsForm({ tenant }: { tenant: TenantView }) {
  const slug = tenant.slug;
  const queryClient = useQueryClient();
  const saved = valuesFromTenant(tenant);
  const form = useFormState<Values>(saved);
  const { values, setValues } = form;
  const [status, setStatus] = useState<string | null>(null);
  // Set when the API refused to turn on an email sign-in method because no SMTP server is configured.
  const [smtpMissing, setSmtpMissing] = useState(false);
  const [draft, setDraft] = useState("");
  const [localError, setLocalError] = useState<string | null>(null);
  const { locales, failed: localesFailed } = useUiLocales(slug);
  const set = <K extends keyof Values>(key: K, value: Values[K]) => setValues((v) => ({ ...v, [key]: value }));
  const setRule = (key: "roles" | "permissions", patch: Partial<RuleValues>) =>
    setValues((v) => ({ ...v, claims: { ...v.claims, [key]: { ...v.claims[key], ...patch } } }));

  const save = useMutation({
    mutationFn: async (body: TenantSettingsPatch) =>
      unwrap(
        await api.PATCH("/api/admin/v1/tenants/{slug}", {
          params: { path: { slug } },
          body: { settings: body },
        }),
      ),
    onMutate: () => setStatus(null),
    onSuccess: async (updated) => {
      queryClient.setQueryData(tenantQueryKey(slug), updated);
      setStatus("Sign-in settings saved.");
      await queryClient.invalidateQueries({ queryKey: ["tenant"] });
    },
    onError: (error) => {
      const errs = settingsErrors(error);
      if (errs.email_otp || errs.magic_link) {
        setSmtpMissing(true);
        // Revert the refused switches so the form matches what is stored.
        setValues((v) => ({
          ...v,
          email_otp: errs.email_otp ? saved.email_otp : v.email_otp,
          magic_link: errs.magic_link ? saved.magic_link : v.magic_link,
        }));
      }
    },
  });

  const blocker = useUnsavedChanges(form.isDirty && !save.isPending);

  const errors = settingsErrors(save.error);
  const parErrors = errorsUnder(errors, "par");
  const originErrors = errorsUnder(errors, "headless");
  const otherError =
    save.error &&
    !(
      save.error instanceof ApiError &&
      save.error.problem.errors.length > 0 &&
      Object.keys(errors).every((f) => placed(f))
    )
      ? save.error
      : null;

  const localeOptions = (locales.includes(values.default_locale) ? locales : [values.default_locale, ...locales]).map(
    (l) => ({ value: l, label: languageName(l) }),
  );

  const smtpHint = (
    <>
      Needs email delivery (the tenant's{" "}
      <Link to="/t/$tenant/email/smtp" params={{ tenant: slug }} className="underline underline-offset-4">
        SMTP settings
      </Link>{" "}
      or the installation's).
    </>
  );

  const addOrigin = () => {
    const value = draft.trim();
    if (value === "") return;
    // Exact comparison only; the API checks the form of each origin.
    if (values.origins.includes(value)) {
      setLocalError(`${value} is already in the list.`);
      return;
    }
    setLocalError(null);
    setValues((v) => ({ ...v, origins: [...v.origins, value] }));
    setDraft("");
  };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const body = patchBody(saved, values);
    if (Object.keys(body).length === 0) {
      setStatus("Nothing changed.");
      return;
    }
    form.markSubmitted();
    save.mutate(body);
  };

  return (
    <>
      <UnsavedChangesGuard blocker={blocker} />
      <form
        onSubmit={submit}
        aria-label={`${labelFor("/t/$tenant/settings", slug)} settings`}
        className="min-w-0 space-y-6"
        noValidate
        data-testid="login-settings-form"
      >
        {save.error instanceof ApiError && save.error.status === 422 && (
          <p role="alert" className="text-destructive text-sm" data-testid="login-settings-invalid">
            The settings were not saved. Fix the errors below.
          </p>
        )}
        {otherError ? <ProblemAlert error={otherError} /> : null}

        <Section id="sign-up" testId="sign-up-section">
          <SignUpField value={values.registration} onChange={(mode) => set("registration", mode)} errors={errors.registration} />
          <p className="text-muted-foreground text-xs">
            This is about people creating accounts. Apps registering themselves are configured under{" "}
            <Link to="/t/$tenant/settings/registration" params={{ tenant: slug }} className="underline underline-offset-4">
              App registration
            </Link>
            .
          </p>
        </Section>

        <Section id="email-sign-in">
          <p className="text-muted-foreground text-sm">
            Let people sign in without a password, with a message sent to their email address.
          </p>
          <CheckboxField
            label="Sign in with a one-time code by email"
            name="email_otp"
            checked={values.email_otp}
            // Turning it on is refused without SMTP; turning it off is always possible.
            disabled={smtpMissing && !values.email_otp && !saved.email_otp}
            hint={smtpHint}
            onChange={(e) => set("email_otp", e.target.checked)}
            errors={errors.email_otp}
          />
          <CheckboxField
            label="Sign in with a link by email (magic link)"
            name="magic_link"
            checked={values.magic_link}
            disabled={smtpMissing && !values.magic_link && !saved.magic_link}
            hint={smtpHint}
            onChange={(e) => set("magic_link", e.target.checked)}
            errors={errors.magic_link}
          />
          {smtpMissing && (
            <p className="text-muted-foreground text-sm" data-testid="smtp-missing-hint">
              This tenant cannot send email yet, so email sign-in cannot be turned on.{" "}
              <Link to="/t/$tenant/email/smtp" params={{ tenant: slug }} className="underline underline-offset-4">
                Set up email delivery
              </Link>{" "}
              and reload this page.
            </p>
          )}
        </Section>

        <Section id="multi-factor">
          <SelectField
            label="Ask for a second factor"
            name="mfa_policy"
            value={values.mfa_policy}
            onChange={(e) => set("mfa_policy", e.target.value as MfaPolicy)}
            options={MFA_OPTIONS}
            hint="The tenant's MFA policy (authenticator app or passkey after the password). An application may ask for more; the stricter of the two applies."
            errors={errors.mfa_policy}
          />
        </Section>

        <Section id="social-login">
          <p className="text-muted-foreground text-sm">
            How sign-ins through{" "}
            <Link to="/t/$tenant/connections" params={{ tenant: slug }} className="underline underline-offset-4">
              social and enterprise connections
            </Link>{" "}
            are matched to accounts.
          </p>
          <CheckboxField
            label="Link verified emails automatically"
            name="auto_link"
            hint="A sign-in through a connection whose trusted, verified email equals an existing account's verified email is linked to that account."
            checked={values.auto_link}
            onChange={(e) => set("auto_link", e.target.checked)}
            errors={errors.auto_link}
          />
          <SelectField
            label="Create accounts on first sign-in through a connection"
            name="upstream_registration"
            value={values.upstream_registration}
            onChange={(e) => set("upstream_registration", e.target.value as UpstreamChoice)}
            options={[
              { value: "follow", label: `Follow the sign-up setting (currently: ${SIGN_UP_LABEL[values.registration]})` },
              { value: "allow", label: "Yes: the first sign-in creates an account" },
              { value: "deny", label: "No: only existing or linked accounts" },
            ]}
            errors={errors.upstream_registration}
          />
        </Section>

        <Section id="language">
          <SelectField
            label="Default language"
            name="default_locale"
            value={values.default_locale}
            onChange={(e) => set("default_locale", e.target.value)}
            options={localeOptions}
            hint={
              localesFailed
                ? "The list of available languages could not be loaded."
                : "Sign-in pages use it when the person's browser language is not offered (the app's ui_locales and the browser's Accept-Language come first)."
            }
            errors={errors.default_locale}
          />
        </Section>

        <Section id="token-claims" testId="claim-mapping-form">
          <p className="text-muted-foreground text-sm">
            Which tokens carry the user's roles and permissions (token claims). A claim with a required scope appears
            only when the application was granted that scope. Attribute claims are set on each{" "}
            <Link to="/t/$tenant/attributes" params={{ tenant: slug }} className="underline underline-offset-4">
              attribute
            </Link>
            .
          </p>
          {CLAIM_RULES.map(({ key, title, hint }) => {
            const v = values.claims[key];
            return (
              <fieldset key={key} className="space-y-3 rounded-md border p-4" data-testid={`claim-rule-${key}`}>
                <legend className="px-1 text-sm font-medium">{title}</legend>
                <CheckboxField
                  label={`Put ${key} into tokens`}
                  checked={v.enabled}
                  onChange={(e) => setRule(key, { enabled: e.target.checked })}
                  hint={hint}
                />
                {v.enabled && (
                  <>
                    <TextField
                      label="Claim name"
                      value={v.claim}
                      onChange={(e) => setRule(key, { claim: e.target.value })}
                      errors={errors[`claims.${key}.claim`] ?? errors[`claims.${key}`]}
                      autoComplete="off"
                    />
                    <CheckboxGroup
                      legend="Tokens"
                      options={TOKEN_TARGETS}
                      value={v.tokens}
                      onChange={(next) => setRule(key, { tokens: next })}
                      errors={errors[`claims.${key}.tokens`]}
                    />
                    <TextField
                      label="Required scope"
                      optional
                      value={v.scope}
                      onChange={(e) => setRule(key, { scope: e.target.value })}
                      hint="Empty: always included."
                      errors={errors[`claims.${key}.scope`]}
                      autoComplete="off"
                    />
                  </>
                )}
              </fieldset>
            );
          })}
        </Section>

        <Section id="advanced" testId="par-headless-form">
          <CheckboxField
            label="Apps must send sign-in requests server-to-server first"
            name="require_pushed_authorization_requests"
            hint="Every application of this tenant first sends its sign-in request to AnvilID directly, so the request parameters never travel in the browser URL (pushed authorization requests, PAR). Applications can also require it individually."
            checked={values.require_par}
            onChange={(e) => set("require_par", e.target.checked)}
            errors={parErrors}
            data-testid="tenant-require-par"
          />
          <fieldset className="space-y-3 rounded-md border p-4" data-testid="headless-origins">
            {/* A short legend: a long one wraps across the fieldset border on a phone (re-review E). */}
            <legend className="px-1 text-sm font-medium">Own sign-in screens</legend>
            <p className="text-muted-foreground text-sm">
              Browser apps that build their own sign-in screens. Single-page apps on these exact origins may call the headless flow API from the browser. Use{" "}
              <code>https://host[:port]</code> without a path or wildcard; the app must be on the same site as the
              issuer. Empty: only the tenant's own origin. At most 50.
            </p>
            {values.origins.length === 0 ? (
              <p className="text-muted-foreground text-sm" data-testid="headless-origins-empty">
                No extra origins.
              </p>
            ) : (
              <ul className="space-y-1">
                {values.origins.map((origin) => (
                  <li key={origin} className="flex items-center gap-2" data-testid="headless-origin" data-origin={origin}>
                    <code className="text-sm wrap-anywhere">{origin}</code>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      aria-label={`Remove ${origin}`}
                      onClick={() => setValues((v) => ({ ...v, origins: v.origins.filter((x) => x !== origin) }))}
                    >
                      Remove
                    </Button>
                  </li>
                ))}
              </ul>
            )}
            <div className="flex flex-wrap items-end gap-2">
              <div className="min-w-64 flex-1">
                <TextField
                  label="Origin to add"
                  value={draft}
                  placeholder="https://app.example.com"
                  autoComplete="off"
                  onChange={(e) => setDraft(e.target.value)}
                  onKeyDown={(e) => {
                    // Enter adds the origin instead of submitting the whole form.
                    if (e.key === "Enter") {
                      e.preventDefault();
                      addOrigin();
                    }
                  }}
                  errors={[...(localError ? [{ message: localError }] : []), ...originErrors]}
                  data-testid="headless-origin-input"
                />
              </div>
              <Button type="button" variant="outline" onClick={addOrigin} data-testid="headless-origin-add">
                Add origin
              </Button>
            </div>
          </fieldset>
        </Section>

        <div
          className="bg-background sticky bottom-0 z-10 flex flex-wrap items-start gap-3 border-t py-3"
          data-testid="login-settings-save-bar"
        >
          <FormActions
            submitLabel="Save changes"
            pending={save.isPending}
            status={{ message: status }}
            testId="save-login-settings"
          />
          {form.isDirty && (
            <span className="text-muted-foreground py-2 text-sm" data-testid="login-settings-dirty">
              Unsaved changes
            </span>
          )}
        </div>
      </form>
    </>
  );
}

/** The other tenant settings pages. */
function MoreSettings() {
  const tenant = useTenant();
  const link = "font-medium underline underline-offset-4";
  return (
    <Card id="more-settings" tabIndex={-1} className="scroll-mt-4 focus:outline-none">
      <CardHeader>
        <CardTitle>
          <h2>{sectionTitle("more-settings")}</h2>
        </CardTitle>
      </CardHeader>
      <CardContent>
        <ul className="space-y-2 text-sm">
          <li>
            <Link to="/t/$tenant/settings/registration" params={{ tenant }} className={link} data-testid="registration-settings-link">
              App registration
            </Link>{" "}
            <span className="text-muted-foreground">
              Let apps register themselves (dynamic client registration, RFC 7591, and Client ID Metadata Documents).
              Not about people signing up.
            </span>
          </li>
          <li>
            <Link to="/t/$tenant/settings/config" params={{ tenant }} className={link} data-testid="config-settings-link">
              Configuration
            </Link>{" "}
            <span className="text-muted-foreground">
              Download the tenant as a file, preview and apply changes from one.
            </span>
          </li>
          <li>
            <Link to="/t/$tenant/password-profiles" params={{ tenant }} className={link} data-testid="password-profiles-link">
              Password import
            </Link>{" "}
            <span className="text-muted-foreground">
              Let users imported from Firebase keep their passwords (scrypt parameters).
            </span>
          </li>
          <li>
            <Link to="/t/$tenant/webhooks" params={{ tenant }} className={link}>
              Webhooks
            </Link>{" "}
            <span className="text-muted-foreground">Tell your servers when something happens (signed HTTP calls).</span>
          </li>
        </ul>
      </CardContent>
    </Card>
  );
}

/**
 * The in-page section index. Links keep their #id href (copyable, works without script) but scroll
 * and focus the section themselves: a fragment navigation would go through the router's history
 * listener and the unsaved-changes guard.
 */
function SectionIndex() {
  const jump = (e: MouseEvent<HTMLAnchorElement>, id: SectionId) => {
    const target = document.getElementById(id);
    if (!target) return;
    e.preventDefault();
    target.scrollIntoView({ block: "start" });
    target.focus({ preventScroll: true });
  };
  return (
    <nav aria-label="On this page" className="lg:sticky lg:top-4 lg:self-start" data-testid="settings-section-index">
      <p
        className="text-muted-foreground mb-2 hidden text-xs font-medium tracking-wide uppercase lg:block"
        aria-hidden="true"
      >
        On this page
      </p>
      <ul className="flex flex-wrap gap-x-4 gap-y-1 text-sm lg:flex-col lg:gap-1">
        {SECTIONS.map((s) => (
          <li key={s.id}>
            <a
              href={`#${s.id}`}
              onClick={(e) => jump(e, s.id)}
              className="text-link inline-block rounded-sm py-1 underline-offset-4 hover:underline focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none"
            >
              {s.title}
            </a>
          </li>
        ))}
      </ul>
    </nav>
  );
}

function SignInSettingsPage() {
  const tenant = useTenant();
  const query = useTenantView(tenant);
  const title = labelFor("/t/$tenant/settings", tenant);

  return (
    <div className="space-y-4">
      <PageHeader
        title={title}
        tenant={tenant}
        description="Who can create an account, how people sign in, and what their tokens carry."
      />
      {query.isPending ? (
        <div role="status" aria-label="Loading sign-in settings" className="space-y-2">
          <Skeleton className="h-6 w-1/2" />
          <Skeleton className="h-6 w-2/3" />
        </div>
      ) : query.isError ? (
        <ProblemAlert error={query.error} />
      ) : (
        // The form keeps local edits; it is keyed by tenant so another tenant starts fresh.
        <div className="grid gap-6 lg:grid-cols-[11rem_minmax(0,1fr)]">
          <SectionIndex />
          <div className="min-w-0 space-y-6">
            <SettingsForm key={query.data.id} tenant={query.data} />
            <MoreSettings />
          </div>
        </div>
      )}
    </div>
  );
}

export const Route = createFileRoute("/t/$tenant/settings/")({ component: SignInSettingsPage });
