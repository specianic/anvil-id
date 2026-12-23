// Tenant sign-in & sign-up settings ("Admin sign-in" in the system tenant): who may sign up (registration mode, first), MFA policy, passwordless email
// sign-in, automatic account linking, registration through upstream connections, the default page
// language, bot protection (CAPTCHA), the token claim mapping of roles and permissions (tenant-wide
// and in the active organization), whether users may delete their own account, the tenant PAR
// policy and the headless flow API's allowed browser origins. One form with one Save (C-M12): a field-wise PATCH
// of the tenant that sends only what changed, and an unsaved-changes guard. Links to the other
// settings pages follow. Deleting the tenant lives on the Tenant settings page (/t/$tenant/tenant).
//
// The form is split into anchored sections (SECTIONS: ids are stable and linked from docs and other
// pages, e.g. /t/$tenant/settings#sign-up) with an "On this page" index: a sticky column on desktop,
// a wrapping row on a phone. Labels say what a setting does; the protocol term is in the hint.
//
// The CAPTCHA secret is write-only: the API reports only that one is stored, the field starts empty
// and is never filled from the server. The API takes the provider, site key and secret together,
// so changing the provider or site key asks for the secret again; "off" sends `captcha: null`.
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
type TokenClaimMappingPatch = components["schemas"]["TokenClaimMappingPatch"];
type CaptchaProvider = components["schemas"]["CaptchaProvider"];

const CAPTCHA_PROVIDERS: readonly { value: CaptchaProvider; label: string }[] = [
  { value: "turnstile", label: "Cloudflare Turnstile" },
  { value: "hcaptcha", label: "hCaptcha" },
];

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
  { id: "bot-protection", title: "Bot protection" },
  { id: "social-login", title: "Social & enterprise login" },
  { id: "language", title: "Language" },
  { id: "token-claims", title: "Roles in tokens" },
  { id: "account-deletion", title: "Account deletion" },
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

type ClaimKey = "roles" | "permissions" | "org_roles" | "org_permissions";

interface CaptchaValues {
  enabled: boolean;
  provider: CaptchaProvider;
  site_key: string;
  /** Typed by the admin only; never filled from the server (write-only). */
  secret: string;
}

interface Values {
  registration: RegistrationMode;
  require_verified_email: boolean;
  mfa_policy: MfaPolicy;
  email_otp: boolean;
  magic_link: boolean;
  auto_link: boolean;
  passkey_recovery_codes: boolean;
  authenticator_sign_in: boolean;
  upstream_registration: UpstreamChoice;
  default_locale: string;
  captcha: CaptchaValues;
  claims: Record<ClaimKey, RuleValues>;
  require_par: boolean;
  origins: string[];
  allow_account_deletion: boolean;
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
    require_verified_email: s.require_verified_email,
    mfa_policy: s.mfa_policy,
    email_otp: s.email_otp,
    magic_link: s.magic_link,
    auto_link: s.auto_link,
    passkey_recovery_codes: s.passkey_recovery_codes,
    authenticator_sign_in: s.authenticator_sign_in,
    upstream_registration:
      s.upstream_registration === true ? "allow" : s.upstream_registration === false ? "deny" : "follow",
    default_locale: s.default_locale,
    captcha: {
      enabled: Boolean(s.captcha),
      provider: s.captcha?.provider ?? "turnstile",
      site_key: s.captcha?.site_key ?? "",
      secret: "",
    },
    claims: {
      roles: ruleValues(s.claims.roles, "roles"),
      permissions: ruleValues(s.claims.permissions, "permissions"),
      org_roles: ruleValues(s.claims.org_roles, "org_roles"),
      org_permissions: ruleValues(s.claims.org_permissions, "org_permissions"),
    },
    require_par: s.par.require_pushed_authorization_requests,
    origins: [...s.headless.allowed_origins],
    allow_account_deletion: s.allow_account_deletion,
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
  if (values.require_verified_email !== saved.require_verified_email)
    patch.require_verified_email = values.require_verified_email;
  if (values.mfa_policy !== saved.mfa_policy) patch.mfa_policy = values.mfa_policy;
  if (values.email_otp !== saved.email_otp) patch.email_otp = values.email_otp;
  if (values.magic_link !== saved.magic_link) patch.magic_link = values.magic_link;
  if (values.auto_link !== saved.auto_link) patch.auto_link = values.auto_link;
  if (values.passkey_recovery_codes !== saved.passkey_recovery_codes)
    patch.passkey_recovery_codes = values.passkey_recovery_codes;
  if (values.authenticator_sign_in !== saved.authenticator_sign_in)
    patch.authenticator_sign_in = values.authenticator_sign_in;
  if (values.upstream_registration !== saved.upstream_registration)
    patch.upstream_registration = upstreamValue(values.upstream_registration);
  if (values.default_locale !== saved.default_locale) patch.default_locale = values.default_locale;
  // Only the changed rules: an absent rule keeps its stored value.
  const claims: TokenClaimMappingPatch = {};
  for (const { key } of CLAIM_RULES) {
    if (!same(values.claims[key], saved.claims[key])) claims[key] = ruleBody(values.claims[key]);
  }
  if (Object.keys(claims).length > 0) patch.claims = claims;
  const captcha = captchaPatch(saved.captcha, values.captcha);
  if (captcha !== undefined) patch.captcha = captcha;
  // PAR and headless objects are replaced whole; the API validates the origins.
  if (values.require_par !== saved.require_par)
    patch.par = { require_pushed_authorization_requests: values.require_par };
  if (!same(values.origins, saved.origins)) patch.headless = { allowed_origins: values.origins };
  if (values.allow_account_deletion !== saved.allow_account_deletion)
    patch.allow_account_deletion = values.allow_account_deletion;
  return patch;
}

/**
 * The CAPTCHA change: `undefined` keeps it, `null` turns it off, an object sets or replaces it.
 * Provider, site key and secret always travel together.
 */
function captchaPatch(saved: CaptchaValues, values: CaptchaValues): TenantSettingsPatch["captcha"] | undefined {
  if (!values.enabled) return saved.enabled ? null : undefined;
  const changed =
    !saved.enabled ||
    values.provider !== saved.provider ||
    values.site_key.trim() !== saved.site_key ||
    values.secret !== "";
  if (!changed) return undefined;
  return { provider: values.provider, site_key: values.site_key.trim(), secret: values.secret.trim() };
}

/** Checks before the request: a CAPTCHA change needs a site key and the secret. */
function captchaErrors(saved: CaptchaValues, values: CaptchaValues): FieldErrors {
  const out: FieldErrors = {};
  if (captchaPatch(saved, values) && values.enabled) {
    if (values.site_key.trim() === "") out["captcha.site_key"] = [{ message: "Enter the site key." }];
    if (values.secret.trim() === "")
      out["captcha.secret"] = [
        {
          message: saved.enabled
            ? "Enter the secret key again: it is needed to change the provider or site key."
            : "Enter the secret key.",
        },
      ];
  }
  return out;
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
  "require_verified_email",
  "captcha",
  "mfa_policy",
  "email_otp",
  "magic_link",
  "auto_link",
  "passkey_recovery_codes",
  "authenticator_sign_in",
  "upstream_registration",
  "default_locale",
  "claims",
  "par",
  "headless",
  "allow_account_deletion",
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

const CLAIM_RULES: readonly { key: ClaimKey; title: string; noun: string; hint: string }[] = [
  { key: "roles", title: "Roles", noun: "roles", hint: "The names of the user's roles." },
  {
    key: "permissions",
    title: "Permissions",
    noun: "permissions",
    hint: "The union of the permissions of the user's roles.",
  },
  {
    key: "org_roles",
    title: "Organization roles",
    noun: "organization roles",
    hint: "The names of the user's roles in the organization they signed in to. No claim without an organization.",
  },
  {
    key: "org_permissions",
    title: "Organization permissions",
    noun: "organization permissions",
    hint: "The permissions of the user's roles in the organization they signed in to. No claim without an organization.",
  },
];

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
  const [localErrors, setLocalErrors] = useState<FieldErrors>({});
  const setCaptcha = (patch: Partial<CaptchaValues>) => setValues((v) => ({ ...v, captcha: { ...v.captcha, ...patch } }));
  const setRule = (key: ClaimKey, patch: Partial<RuleValues>) =>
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

  const errors: FieldErrors = { ...settingsErrors(save.error), ...localErrors };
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
    const local = captchaErrors(saved.captcha, values.captcha);
    setLocalErrors(local);
    if (Object.keys(local).length > 0) {
      setStatus(null);
      return;
    }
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
          <CheckboxField
            label="Require a verified email address to sign in with a password"
            name="require_verified_email"
            checked={values.require_verified_email}
            onChange={(e) => set("require_verified_email", e.target.checked)}
            hint="Password sign-in is refused until the account's email address is verified, by the person confirming it or by an administrator on the user's page."
            errors={errors.require_verified_email}
            data-testid="require-verified-email"
          />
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
          <CheckboxField
            label="Recovery codes for people who sign in with a passkey only"
            name="passkey_recovery_codes"
            checked={values.passkey_recovery_codes}
            onChange={(e) => set("passkey_recovery_codes", e.target.checked)}
            hint="People without a password can create recovery codes on their account page and sign in with one when they lose their passkey. A recovery code alone counts as a single factor, never as two-step verification. Turning this off keeps codes already created but refuses them until it is turned on again."
            errors={errors.passkey_recovery_codes}
            data-testid="passkey-recovery-codes"
          />
          <CheckboxField
            label="Authenticator app sign-in for people without a password"
            name="authenticator_sign_in"
            checked={values.authenticator_sign_in}
            onChange={(e) => set("authenticator_sign_in", e.target.checked)}
            hint="People without a password who set up an authenticator app can sign in with their email address and a code from the app, for example when they lose their passkey. Such a sign-in counts as a single factor, never as two-step verification. For people with a password the app stays a second factor only."
            errors={errors.authenticator_sign_in}
            data-testid="authenticator-sign-in"
          />
        </Section>

        <Section id="bot-protection" testId="captcha-section">
          <p className="text-muted-foreground text-sm">
            After many failed sign-in attempts for the same account, the sign-in page asks for a CAPTCHA (a check that
            a person, not a script, is signing in) instead of only slowing the attempts down. Create a site with the
            provider and paste its keys here.
          </p>
          <CheckboxField
            label="Ask for a CAPTCHA after repeated failed sign-ins"
            name="captcha_enabled"
            checked={values.captcha.enabled}
            onChange={(e) => setCaptcha({ enabled: e.target.checked })}
            hint={
              saved.captcha.enabled && !values.captcha.enabled
                ? "Saving turns CAPTCHA off and deletes the stored secret key."
                : undefined
            }
            errors={values.captcha.enabled ? undefined : errors.captcha}
            data-testid="captcha-enabled"
          />
          {values.captcha.enabled && (
            <div className="space-y-4" data-testid="captcha-fields">
              <SelectField
                label="Provider"
                name="captcha_provider"
                value={values.captcha.provider}
                onChange={(e) => setCaptcha({ provider: e.target.value as CaptchaProvider })}
                options={CAPTCHA_PROVIDERS}
                errors={errors["captcha.provider"]}
              />
              <TextField
                label="Site key"
                name="captcha_site_key"
                value={values.captcha.site_key}
                onChange={(e) => setCaptcha({ site_key: e.target.value })}
                hint="The public key from the provider's dashboard; the sign-in page shows it."
                errors={errors["captcha.site_key"]}
                autoComplete="off"
                spellCheck={false}
                data-testid="captcha-site-key"
              />
              <TextField
                label="Secret key"
                name="captcha_secret"
                type="password"
                autoComplete="new-password"
                optional={saved.captcha.enabled}
                value={values.captcha.secret}
                onChange={(e) => setCaptcha({ secret: e.target.value })}
                hint={
                  saved.captcha.enabled
                    ? "A secret key is stored and cannot be shown. Leave empty to keep it; to change the provider or site key, enter the secret key again."
                    : "The private key from the provider's dashboard. It is stored encrypted and cannot be read back."
                }
                errors={[...(errors["captcha.secret"] ?? []), ...(errors.captcha ?? [])]}
                data-testid="captcha-secret"
              />
            </div>
          )}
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
            Which tokens carry the user's roles and permissions (token claims), tenant-wide and in the
            organization the user signed in to. A claim with a required scope appears only when the application was granted that
            scope. Attribute claims are set on each{" "}
            <Link to="/t/$tenant/attributes" params={{ tenant: slug }} className="underline underline-offset-4">
              attribute
            </Link>
            .
          </p>
          {CLAIM_RULES.map(({ key, title, noun, hint }) => {
            const v = values.claims[key];
            return (
              <fieldset key={key} className="space-y-3 rounded-md border p-4" data-testid={`claim-rule-${key}`}>
                <legend className="px-1 text-sm font-medium">{title}</legend>
                <CheckboxField
                  label={`Put ${noun} into tokens`}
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

        <Section id="account-deletion" testId="account-deletion-section">
          <CheckboxField
            label="Let people delete their own account"
            name="allow_account_deletion"
            checked={values.allow_account_deletion}
            onChange={(e) => set("allow_account_deletion", e.target.checked)}
            hint="Shows “Delete account” on the account's Security page. People must have signed in within the last 15 minutes and confirm. Turn it off to keep deleting accounts to administrators."
            errors={errors.allow_account_deletion}
            data-testid="allow-account-deletion"
          />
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
