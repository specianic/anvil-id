// Create/edit form for upstream connections (social presets, generic OIDC, generic OAuth2), shared
// by /connections/new, /connections/$connectionId and an organization's OIDC connections. Secrets
// are write-only: they are read from the password field (or the Apple .p8 file) at submit time and
// never shown again.
//
// New connections start disabled (C-H6): the natural order is save, register the redirect URI at
// the provider, then enable. The server refuses to enable an incomplete connection (or a generic
// OIDC one whose issuer fails discovery) and names the field; the form shows that message. The
// redirect URI ({issuer}/ui/login/upstream/{slug}/callback) is shown before saving, the slug follows
// the display name until edited, and leaving with unsaved changes asks first.
import { useMutation, useQuery } from "@tanstack/react-query";
import { CircleCheck, CircleDashed, CircleOff } from "lucide-react";
import { type FormEvent, type RefObject, useEffect, useId, useRef, useState } from "react";
import { ApiError, api, unwrap } from "@/api/client";
import type { components } from "@/api/schema";
import { ProblemAlert } from "@/components/ProblemAlert";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { type Choice, ChoiceCardGroup } from "@/components/ChoiceCard";
import { CopyField } from "@/components/CopyField";
import { FormActions } from "@/components/FormActions";
import { StatusBadge } from "@/components/StatusBadge";
import { UnsavedChangesGuard } from "@/components/UnsavedChangesGuard";
import {
  CheckboxField,
  type FieldErrors,
  type FieldMessage,
  StatusMessage,
  TextField,
  TextareaField,
  URL_NAME_HELP,
  fieldErrors,
  fileInputClass,
  lines,
  tokens,
} from "@/components/form";
import { Button } from "@/components/ui/button";
import { useFormState } from "@/lib/formState";
import { slugify, useSlugFromName } from "@/lib/slug";
import { useTenant, useTenantView } from "@/lib/tenant";
import { useUnsavedChanges } from "@/lib/unsaved";

export type ConnectionView = components["schemas"]["ConnectionView"];
export type ConnectionKind = components["schemas"]["ConnectionKind"];
type ConnectionConfig = components["schemas"]["ConnectionConfig"];
type EndpointOverrides = components["schemas"]["EndpointOverrides"];
type SocialProvider = components["schemas"]["SocialProvider"];
export type CreateConnection = components["schemas"]["CreateConnection"];
export type UpdateConnection = components["schemas"]["UpdateConnection"];

/** Human names of the connection kinds (Record: the compiler flags new API kinds). */
export const KIND_LABELS: Record<ConnectionKind, string> = {
  google: "Google",
  apple: "Apple",
  microsoft: "Microsoft",
  github: "GitHub",
  oidc: "Generic OpenID Connect",
  oauth2: "Generic OAuth2",
  saml: "SAML 2.0 (experimental)",
};

export const KIND_DESCRIPTIONS: Record<ConnectionKind, string> = {
  google: "Sign in with Google accounts, optionally limited to Workspace domains.",
  apple: "Sign in with Apple; needs a Services ID, team id, key id and a .p8 key.",
  microsoft: "Microsoft personal and work or school accounts (Entra ID).",
  github: "GitHub.com or GitHub Enterprise Server.",
  oidc: "Any OpenID Connect provider with a discovery document.",
  oauth2: "An OAuth2 provider without ID tokens; the identity comes from a profile endpoint.",
  saml: "An organization's SAML 2.0 identity provider.",
};

/** The kinds this form can create. SAML connections get their own form with organizations. */
export const KINDS = (Object.keys(KIND_LABELS) as ConnectionKind[]).filter((k) => k !== "saml");

/** What an admin has to get from the provider before the form can be completed, per kind. */
export const KIND_NEEDS: Record<ConnectionKind, readonly string[]> = {
  google: [
    "An OAuth client of type \"Web application\" in the Google Cloud console (APIs & Services → Credentials).",
    "Its client ID and client secret.",
    "Optional: the Google Workspace domains allowed to sign in.",
  ],
  apple: [
    "A Services ID (it is the client ID) with Sign in with Apple enabled.",
    "Your Apple Developer team ID and the key ID of a Sign in with Apple key.",
    "The key's .p8 file.",
  ],
  microsoft: [
    "An app registration in Microsoft Entra ID (platform: Web).",
    "Its application (client) ID and a client secret.",
    "Which accounts may sign in: any, work or school only, personal only, or one directory.",
  ],
  github: [
    "An OAuth app in GitHub (Settings → Developer settings → OAuth Apps).",
    "Its client ID and a client secret.",
    "For GitHub Enterprise Server: the server's API base URL.",
  ],
  oidc: [
    "The provider's issuer URL (its discovery document is read at sign-in).",
    "A client ID and client secret registered at the provider.",
  ],
  oauth2: [
    "The provider's authorization, token and profile endpoint URLs.",
    "A client ID and client secret registered at the provider.",
    "Where the profile response carries the user ID, email and name.",
  ],
  saml: ["The identity provider's metadata (entity ID, sign-in URL and signing certificate)."],
};

/**
 * The provider picker of a new connection: the shared choice cards (ChoiceCardGroup, the same as
 * the app-type picker). `value` is null until a provider is chosen.
 */
export function ConnectionKindPicker({
  value,
  onChange,
  kinds = KINDS,
}: {
  value: ConnectionKind | null;
  onChange: (kind: ConnectionKind) => void;
  kinds?: readonly ConnectionKind[];
}) {
  const choices: Choice<ConnectionKind | "">[] = kinds.map((kind) => ({
    value: kind,
    title: KIND_LABELS[kind],
    description: KIND_DESCRIPTIONS[kind],
    testId: `connection-kind-${kind}`,
  }));
  return (
    <ChoiceCardGroup<ConnectionKind | "">
      legend="Provider"
      name="kind"
      choices={choices}
      value={value ?? ""}
      onChange={(next) => {
        if (next !== "") onChange(next);
      }}
      testId="connection-kind-picker"
    />
  );
}

/** The "What you'll need" list of a provider kind. */
export function ConnectionNeeds({ kind }: { kind: ConnectionKind }) {
  return (
    <section aria-labelledby="connection-needs-heading" className="bg-muted/40 space-y-2 rounded-md border p-4" data-testid="connection-needs">
      <h2 id="connection-needs-heading" className="text-base font-semibold">
        What you'll need from {KIND_LABELS[kind].replace(/ \(experimental\)$/, "")}
      </h2>
      <ul className="list-disc space-y-1 pl-5 text-sm">
        {KIND_NEEDS[kind].map((need) => (
          <li key={need}>{need}</li>
        ))}
      </ul>
    </section>
  );
}

/** The kinds an organization's (enterprise) connection can have; SAML uses SamlConnectionForm. */
export const ORG_KINDS = ["oidc", "saml"] as const satisfies readonly ConnectionKind[];

/** Query key of an organization's connections (the tenant list is `["connections", tenant]`). */
export function orgConnectionsQueryKey(tenant: string, org: string) {
  return ["org-connections", tenant, org] as const;
}

/** The connections of one organization (one list, slug order). */
export function useOrgConnections(tenant: string, org: string) {
  return useQuery({
    queryKey: orgConnectionsQueryKey(tenant, org),
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/organizations/{org}/connections", {
          params: { path: { slug: tenant, org } },
          signal,
        }),
      ),
  });
}

/** Scopes the server requests when a social connection has none (shown as the starting value). */
const PRESET_SCOPES: Record<ConnectionKind, string> = {
  google: "openid email profile",
  apple: "name email",
  microsoft: "openid email profile",
  github: "read:user user:email",
  oidc: "openid email profile",
  oauth2: "",
  saml: "",
};

/** Whether the provider's verified-email claim is trusted by default (matches the API default). */
const TRUST_DEFAULT: Record<ConnectionKind, boolean> = {
  google: true,
  apple: true,
  github: true,
  microsoft: false,
  oidc: false,
  oauth2: false,
  saml: false,
};

const NO_OVERRIDES: EndpointOverrides = {
  issuer: null,
  authorization_endpoint: null,
  token_endpoint: null,
  userinfo_endpoint: null,
  jwks_uri: null,
  api_base_url: null,
};

export interface ConnectionFormValues {
  kind: ConnectionKind;
  slug: string;
  display_name: string;
  enabled: boolean;
  client_id: string;
  scopes: string;
  trust_email_verified: boolean;
  accept_email_trust_risk: boolean;
  // Google
  hosted_domains: string;
  // Microsoft
  microsoft_tenant: string;
  allowed_tenants: string;
  // Apple
  apple_team_id: string;
  apple_key_id: string;
  // Social endpoint overrides (only the GitHub Enterprise ones are editable; the rest is kept).
  endpoints: EndpointOverrides;
  // Generic OIDC
  issuer: string;
  fetch_userinfo: boolean;
  // Generic OAuth2
  authorization_endpoint: string;
  token_endpoint: string;
  userinfo_endpoint: string;
  mapping_subject: string;
  mapping_email: string;
  mapping_email_verified: string;
  mapping_name: string;
  // OIDC and OAuth2
  use_pkce: boolean;
}

/**
 * The callback URL a connection with `slug` gets in the tenant with `issuer` (the tenant view's
 * canonical issuer): the same format as the server's `redirect_uri` (route
 * /ui/login/upstream/{slug}/callback). Used to show the URI before saving and to check the saved view.
 */
export function redirectUriFor(issuer: string, slug: string): string {
  return `${issuer.replace(/\/+$/, "")}/ui/login/upstream/${slug}/callback`;
}

/** Hint of the Enabled control: connections are enabled once the provider knows the redirect URI. */
export const ENABLE_HINT =
  "Turn on after you registered the redirect URI at the provider. Disabled connections are hidden from the sign-in page.";

/** Human names of the fields the server reports when it refuses to enable a connection. */
export const ENABLE_FIELD_LABELS: Record<string, string> = {
  secret: "Client secret",
  "config.client_id": "Client ID",
  "config.issuer": "Issuer",
  "config.apple": "Apple team and key",
  "config.apple.team_id": "Team ID",
  "config.apple.key_id": "Key ID",
  "config.authorization_endpoint": "Authorization endpoint",
  "config.token_endpoint": "Token endpoint",
  "config.userinfo_endpoint": "Profile (userinfo) endpoint",
  "config.mapping.subject": "Subject mapping",
};

/**
 * Whether a connection lacks its secret (every kind but SAML needs one). Such a connection cannot be
 * enabled, and the sign-in page never offers it.
 */
export function isIncomplete(c: Pick<ConnectionView, "kind" | "secret_configured">): boolean {
  return c.kind !== "saml" && !c.secret_configured;
}

/** Status badges of a connection: Enabled / Disabled and Incomplete, with text and an icon. */
export function ConnectionStatusBadges({ connection }: { connection: ConnectionView }) {
  return (
    <span className="inline-flex flex-wrap items-center gap-1" data-testid="connection-status-badges">
      {connection.enabled ? (
        <StatusBadge tone="success">
          <CircleCheck aria-hidden="true" />
          Enabled
        </StatusBadge>
      ) : (
        <StatusBadge tone="neutral">
          <CircleOff aria-hidden="true" />
          Disabled
        </StatusBadge>
      )}
      {isIncomplete(connection) && (
        <StatusBadge tone="warning" title="No client secret: the connection cannot be enabled yet.">
          <CircleDashed aria-hidden="true" />
          Incomplete
        </StatusBadge>
      )}
    </span>
  );
}

export function newConnectionValues(kind: ConnectionKind): ConnectionFormValues {
  return {
    kind,
    slug: kind === "oidc" || kind === "oauth2" ? "" : kind,
    display_name: kind === "oidc" || kind === "oauth2" ? "" : KIND_LABELS[kind],
    // Off until the redirect URI is registered at the provider (the server also refuses to
    // enable an incomplete connection).
    enabled: false,
    client_id: "",
    scopes: PRESET_SCOPES[kind],
    trust_email_verified: TRUST_DEFAULT[kind],
    accept_email_trust_risk: false,
    hosted_domains: "",
    microsoft_tenant: "",
    allowed_tenants: "",
    apple_team_id: "",
    apple_key_id: "",
    endpoints: NO_OVERRIDES,
    issuer: "",
    fetch_userinfo: false,
    authorization_endpoint: "",
    token_endpoint: "",
    userinfo_endpoint: "",
    mapping_subject: "/id",
    mapping_email: "/email",
    mapping_email_verified: "",
    mapping_name: "/name",
    use_pkce: true,
  };
}

export function valuesFromConnection(c: ConnectionView): ConnectionFormValues {
  const v: ConnectionFormValues = {
    ...newConnectionValues(c.kind),
    slug: c.slug,
    display_name: c.display_name,
    enabled: c.enabled,
    trust_email_verified: c.trust_email_verified,
  };
  const config = c.config;
  // SAML connections belong to organizations and are not edited with this form.
  if (config.type === "saml") return v;
  v.client_id = config.client_id;
  v.scopes = (config.scopes ?? []).join(" ");
  if (config.type === "social") {
    v.hosted_domains = (config.hosted_domains ?? []).join("\n");
    v.microsoft_tenant = config.microsoft_tenant ?? "";
    v.allowed_tenants = (config.allowed_tenants ?? []).join("\n");
    v.apple_team_id = config.apple?.team_id ?? "";
    v.apple_key_id = config.apple?.key_id ?? "";
    v.endpoints = { ...NO_OVERRIDES, ...config.endpoints };
  } else if (config.type === "oidc") {
    v.issuer = config.issuer;
    v.fetch_userinfo = config.fetch_userinfo ?? false;
    v.use_pkce = config.use_pkce ?? true;
  } else {
    v.authorization_endpoint = config.authorization_endpoint;
    v.token_endpoint = config.token_endpoint;
    v.userinfo_endpoint = config.userinfo_endpoint;
    v.mapping_subject = config.mapping.subject;
    v.mapping_email = config.mapping.email ?? "";
    v.mapping_email_verified = config.mapping.email_verified ?? "";
    v.mapping_name = config.mapping.name ?? "";
    v.use_pkce = config.use_pkce ?? true;
  }
  return v;
}

const orNull = (s: string): string | null => (s.trim() === "" ? null : s.trim());

/** The `config` object of the API for the form values (only the fields of the chosen kind). */
export function configFromValues(v: ConnectionFormValues): ConnectionConfig {
  const client_id = v.client_id.trim();
  const scopes = tokens(v.scopes);
  if (v.kind === "oidc") {
    return { type: "oidc", issuer: v.issuer.trim(), client_id, scopes, use_pkce: v.use_pkce, fetch_userinfo: v.fetch_userinfo };
  }
  if (v.kind === "oauth2") {
    return {
      type: "oauth2",
      authorization_endpoint: v.authorization_endpoint.trim(),
      token_endpoint: v.token_endpoint.trim(),
      userinfo_endpoint: v.userinfo_endpoint.trim(),
      client_id,
      scopes,
      use_pkce: v.use_pkce,
      mapping: {
        subject: v.mapping_subject.trim(),
        email: orNull(v.mapping_email),
        email_verified: orNull(v.mapping_email_verified),
        name: orNull(v.mapping_name),
      },
    };
  }
  if (v.kind === "saml") {
    // Not offered by this form (see KINDS).
    throw new Error("SAML connections cannot be configured with this form");
  }
  const provider: SocialProvider = v.kind;
  return {
    type: "social",
    provider,
    client_id,
    scopes,
    hosted_domains: provider === "google" ? lines(v.hosted_domains) : [],
    microsoft_tenant: provider === "microsoft" ? orNull(v.microsoft_tenant) : null,
    allowed_tenants: provider === "microsoft" ? lines(v.allowed_tenants) : [],
    apple: provider === "apple" ? { team_id: v.apple_team_id.trim(), key_id: v.apple_key_id.trim() } : null,
    endpoints: {
      ...v.endpoints,
      api_base_url: provider === "github" ? orNull(v.endpoints.api_base_url ?? "") : null,
    },
  };
}

export function createBody(v: ConnectionFormValues, secret: string | null): CreateConnection {
  return {
    slug: v.slug.trim(),
    display_name: v.display_name.trim(),
    enabled: v.enabled,
    config: configFromValues(v),
    secret,
    trust_email_verified: v.trust_email_verified,
    accept_email_trust_risk: v.kind === "microsoft" && v.trust_email_verified && v.accept_email_trust_risk,
  };
}

/**
 * The PATCH body for the form values. `includeEnabled: false` leaves `enabled` unchanged (pages with
 * a separate Enable action).
 */
export function updateBody(v: ConnectionFormValues, includeEnabled = true): UpdateConnection {
  return {
    display_name: v.display_name.trim(),
    ...(includeEnabled ? { enabled: v.enabled } : {}),
    config: configFromValues(v),
    trust_email_verified: v.trust_email_verified,
    accept_email_trust_risk: v.kind === "microsoft" && v.trust_email_verified && v.accept_email_trust_risk,
  };
}

/** Thrown for input that never reaches the server (an unreadable key file). */
export class LocalFieldError extends Error {
  constructor(
    readonly field: string,
    message: string,
  ) {
    super(message);
  }
}

/** Read a small text file (the Apple .p8 PEM) in the browser. */
function readFileAsText(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(typeof reader.result === "string" ? reader.result : "");
    reader.onerror = () => reject(reader.error ?? new Error("read failed"));
    reader.readAsText(file);
  });
}

/**
 * The secret entered for a connection: the Apple key file's PEM text, or the password field.
 * `null` when nothing was entered.
 */
export async function readSecret(
  kind: ConnectionKind,
  password: string,
  fileInput: RefObject<HTMLInputElement | null>,
): Promise<string | null> {
  if (kind !== "apple") return password === "" ? null : password;
  const file = fileInput.current?.files?.[0];
  if (!file) return null;
  if (file.size > 16 * 1024) throw new LocalFieldError("secret", "The key file is too large for a .p8 key.");
  try {
    return await readFileAsText(file);
  } catch {
    throw new LocalFieldError("secret", "The key file could not be read.");
  }
}

/** Write-only secret input: a password field, or a .p8 file picker for Apple. */
export function SecretInput({
  kind,
  label,
  hint,
  password,
  onPasswordChange,
  fileInput,
  errors,
}: {
  kind: ConnectionKind;
  label: string;
  hint: string;
  password: string;
  onPasswordChange: (value: string) => void;
  fileInput: RefObject<HTMLInputElement | null>;
  errors?: FieldMessage[];
}) {
  if (kind !== "apple") {
    return (
      <TextField
        label={label}
        name="secret"
        type="password"
        autoComplete="new-password"
        optional
        hint={hint}
        value={password}
        onChange={(e) => onPasswordChange(e.target.value)}
        errors={errors}
        data-testid="connection-secret-input"
      />
    );
  }
  return <AppleKeyInput label={label} hint={hint} fileInput={fileInput} errors={errors} />;
}

function AppleKeyInput({
  label,
  hint,
  fileInput,
  errors,
}: {
  label: string;
  hint: string;
  fileInput: RefObject<HTMLInputElement | null>;
  errors?: FieldMessage[];
}) {
  const id = useId();
  const hintId = `${id}-hint`;
  const errorId = errors?.length ? `${id}-error` : undefined;
  return (
    <div className="space-y-1.5">
      <label htmlFor={id} className="text-sm font-medium">
        {label} <span className="text-muted-foreground font-normal">(optional)</span>
      </label>
      <input
        id={id}
        ref={fileInput}
        type="file"
        name="secret"
        accept=".p8,.pem,application/x-pem-file,text/plain"
        className={fileInputClass}
        aria-describedby={[hintId, errorId].filter(Boolean).join(" ")}
        aria-invalid={errorId ? true : undefined}
        data-testid="connection-secret-file"
      />
      <p id={hintId} className="text-muted-foreground text-sm">
        {hint}
      </p>
      {errorId && (
        <ul id={errorId} className="text-destructive space-y-0.5 text-sm" data-field-error>
          {errors?.map((e) => (
            <li key={e.message}>{e.message}</li>
          ))}
        </ul>
      )}
    </div>
  );
}

const FORM_FIELDS = new Set([
  "slug",
  "display_name",
  "enabled",
  "secret",
  "trust_email_verified",
  "accept_email_trust_risk",
  "config.client_id",
  "config.scopes",
  "config.hosted_domains",
  "config.microsoft_tenant",
  "config.allowed_tenants",
  "config.apple",
  "config.apple.team_id",
  "config.apple.key_id",
  "config.endpoints.api_base_url",
  "config.endpoints.authorization_endpoint",
  "config.endpoints.token_endpoint",
  "config.issuer",
  "config.authorization_endpoint",
  "config.token_endpoint",
  "config.userinfo_endpoint",
  "config.mapping.subject",
  "config.mapping.email",
  "config.mapping.email_verified",
  "config.mapping.name",
]);

interface ConnectionFormProps {
  mode: "create" | "edit";
  initial: ConnectionFormValues;
  submitLabel: string;
  pending: boolean;
  error: unknown;
  /** `secret` is only read in create mode (edit mode rotates it separately). */
  onSubmit: (values: ConnectionFormValues, secret: string | null) => void;
  status?: string | null;
  /**
   * Whether the form has the Enabled checkbox (default). Pages with their own Enable action pass
   * `false` and send the PATCH body with `updateBody(values, false)`.
   */
  showEnabled?: boolean;
  /** Where Cancel goes (a route) or what it does; no Cancel without it. */
  cancel?: { to: string; params?: Record<string, string> } | { onClick: () => void };
}

/** The callback URL the connection will get, shown first (create mode): it is registered at the provider. */
function RedirectUriPreview({ slug, providerName }: { slug: string; providerName: string }) {
  const view = useTenantView(useTenant());
  const issuer = view.data?.issuer;
  if (!issuer) return null;
  return (
    <div className="space-y-1" data-testid="connection-redirect-uri-preview">
      <CopyField label="Callback URL" value={slug.trim() ? redirectUriFor(issuer, slug.trim()) : ""} mono />
      <p className="text-muted-foreground text-sm">
        {slug.trim()
          ? `Register this callback URL at ${providerName} (it may be called "authorized redirect URI"). It follows the URL name below.`
          : "Enter a URL name below to see the callback URL to register at the provider."}
      </p>
    </div>
  );
}

export function ConnectionForm({
  mode,
  initial,
  submitLabel,
  pending,
  error,
  onSubmit,
  status,
  showEnabled = true,
  cancel,
}: ConnectionFormProps) {
  const form = useFormState<ConnectionFormValues>(initial);
  const { values, setValues } = form;
  const [password, setPassword] = useState("");
  const [localError, setLocalError] = useState<LocalFieldError | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  // A typed secret counts as an unsaved change too.
  const blocker = useUnsavedChanges((form.isDirty || password !== "") && !pending);
  // The slug follows the display name until edited (create only; it cannot change later). A preset's
  // starting slug ("google" for "Google") follows the name as well.
  const followsName = mode === "create" && initial.slug === slugify(initial.display_name);
  const slugFill = useSlugFromName(followsName ? "" : initial.slug);
  const { onNameChange } = slugFill;
  useEffect(() => {
    if (followsName) onNameChange(initial.display_name);
    // Once, for the starting display name.
  }, []);
  useEffect(() => {
    if (mode !== "create") return;
    setValues((v) => (v.slug === slugFill.slug ? v : { ...v, slug: slugFill.slug }));
  }, [mode, slugFill.slug, setValues]);
  const set = <K extends keyof ConnectionFormValues>(key: K, value: ConnectionFormValues[K]) =>
    setValues((v) => ({ ...v, [key]: value }));
  const setEndpoint = (key: keyof EndpointOverrides, value: string) =>
    setValues((v) => ({ ...v, endpoints: { ...v.endpoints, [key]: value === "" ? null : value } }));

  const { kind } = values;
  const shownError = localError ?? error;
  const errors: FieldErrors = fieldErrors(shownError);
  if (shownError instanceof LocalFieldError) errors[shownError.field] = [{ message: shownError.message }];
  const otherError =
    shownError &&
    !(shownError instanceof LocalFieldError) &&
    !(
      shownError instanceof ApiError &&
      shownError.problem.errors.length > 0 &&
      shownError.problem.errors.every((e) => FORM_FIELDS.has(e.field))
    )
      ? shownError
      : null;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setLocalError(null);
    let secret: string | null = null;
    if (mode === "create") {
      try {
        secret = await readSecret(kind, password, fileInput);
      } catch (err) {
        if (err instanceof LocalFieldError) {
          setLocalError(err);
          return;
        }
        throw err;
      }
    }
    form.markSubmitted();
    if (mode === "create") setPassword("");
    onSubmit(values, secret);
  };

  const social = kind !== "oidc" && kind !== "oauth2";

  return (
    <form
      onSubmit={(e) => void submit(e)}
      aria-label={mode === "create" ? `New ${KIND_LABELS[kind]} connection` : "Edit connection"}
      className="space-y-6"
      noValidate
      data-testid="connection-form"
    >
      <UnsavedChangesGuard blocker={blocker} />
      {shownError instanceof ApiError && shownError.status === 422 && (
        <p role="alert" className="text-destructive text-sm">
          The connection was not saved. Fix the errors below.
        </p>
      )}
      {otherError ? <ProblemAlert error={otherError} /> : null}

      {mode === "create" && <RedirectUriPreview slug={values.slug} providerName={KIND_LABELS[kind]} />}

      <fieldset className="grid gap-4 sm:grid-cols-2">
        <legend className="mb-2 text-base font-semibold">Connection</legend>
        <TextField
          label="Display name"
          name="display_name"
          required
          hint="Shown on the sign-in button."
          value={values.display_name}
          onChange={(e) => {
            set("display_name", e.target.value);
            if (mode === "create") onNameChange(e.target.value);
          }}
          errors={errors.display_name}
        />
        <TextField
          label="URL name"
          name="slug"
          required
          disabled={mode === "edit"}
          hint={
            mode === "edit"
              ? "The URL name (the slug) cannot change; it is part of the callback URL."
              : `Filled from the display name. ${URL_NAME_HELP}. Part of the callback URL; cannot change later.`
          }
          value={values.slug}
          onChange={(e) => {
            // Update the form value in the same event: the effect that copies slugFill.slug runs a
            // render later, and a controlled input showing the stale value meanwhile lets the next
            // keystroke (or a clear-then-type) append to it.
            set("slug", e.target.value);
            slugFill.setSlug(e.target.value);
          }}
          errors={errors.slug}
        />
        {showEnabled && (
          <div className="sm:col-span-2">
            <CheckboxField
              label="Enabled"
              name="enabled"
              hint={ENABLE_HINT}
              checked={values.enabled}
              onChange={(e) => set("enabled", e.target.checked)}
              // The edit form has no secret field: a refusal to enable for a missing secret shows here.
              errors={mode === "edit" ? [...(errors.enabled ?? []), ...(errors.secret ?? [])] : errors.enabled}
            />
          </div>
        )}
      </fieldset>

      <fieldset className="grid gap-4 sm:grid-cols-2">
        <legend className="mb-2 text-base font-semibold">Provider</legend>
        {kind === "oidc" && (
          <div className="sm:col-span-2">
            <TextField
              label="Issuer"
              name="issuer"
              type="url"
              required
              hint="The provider's issuer URL; its discovery document is read at sign-in."
              value={values.issuer}
              onChange={(e) => set("issuer", e.target.value)}
              errors={errors["config.issuer"]}
            />
          </div>
        )}
        {kind === "oauth2" && (
          <>
            <div className="sm:col-span-2">
              <TextField
                label="Authorization endpoint"
                name="authorization_endpoint"
                type="url"
                required
                value={values.authorization_endpoint}
                onChange={(e) => set("authorization_endpoint", e.target.value)}
                errors={errors["config.authorization_endpoint"]}
              />
            </div>
            <TextField
              label="Token endpoint"
              name="token_endpoint"
              type="url"
              required
              value={values.token_endpoint}
              onChange={(e) => set("token_endpoint", e.target.value)}
              errors={errors["config.token_endpoint"]}
            />
            <TextField
              label="Profile endpoint"
              name="userinfo_endpoint"
              type="url"
              required
              hint="Returns the signed-in user's profile (the UserInfo endpoint)."
              value={values.userinfo_endpoint}
              onChange={(e) => set("userinfo_endpoint", e.target.value)}
              errors={errors["config.userinfo_endpoint"]}
            />
          </>
        )}
        <TextField
          label={kind === "apple" ? "Services ID (client ID)" : "Client ID"}
          name="client_id"
          required
          autoComplete="off"
          value={values.client_id}
          onChange={(e) => set("client_id", e.target.value)}
          errors={errors["config.client_id"]}
        />
        <TextField
          label="Scopes"
          name="scopes"
          optional
          hint={
            social
              ? `Separated by spaces. Empty uses the defaults (${PRESET_SCOPES[kind]}).`
              : kind === "oidc"
                ? "Separated by spaces; openid is always requested."
                : "Separated by spaces."
          }
          value={values.scopes}
          onChange={(e) => set("scopes", e.target.value)}
          errors={errors["config.scopes"]}
        />

        {kind === "google" && (
          <div className="sm:col-span-2">
            <TextareaField
              label="Allowed Workspace domains"
              name="hosted_domains"
              rows={2}
              optional
              hint="Google Workspace domains allowed to sign in (hosted domain, hd), one per line. Empty allows any Google account."
              value={values.hosted_domains}
              onChange={(e) => set("hosted_domains", e.target.value)}
              errors={errors["config.hosted_domains"]}
            />
          </div>
        )}

        {kind === "microsoft" && (
          <>
            <TextField
              label="Which accounts can sign in"
              name="microsoft_tenant"
              optional
              hint="The Microsoft tenant: common (any account, default), organizations (work or school), consumers (personal) or one directory (tenant) id."
              value={values.microsoft_tenant}
              onChange={(e) => set("microsoft_tenant", e.target.value)}
              errors={errors["config.microsoft_tenant"]}
            />
            <TextareaField
              label="Only these directories"
              name="allowed_tenants"
              rows={2}
              optional
              hint="Directory (tenant) ids, the tid claim, accepted at sign-in, one per line. Empty accepts any."
              value={values.allowed_tenants}
              onChange={(e) => set("allowed_tenants", e.target.value)}
              errors={errors["config.allowed_tenants"]}
            />
          </>
        )}

        {kind === "apple" && (
          <>
            <TextField
              label="Team ID"
              name="apple_team_id"
              required
              autoComplete="off"
              value={values.apple_team_id}
              onChange={(e) => set("apple_team_id", e.target.value)}
              errors={errors["config.apple.team_id"] ?? errors["config.apple"]}
            />
            <TextField
              label="Key ID"
              name="apple_key_id"
              required
              autoComplete="off"
              value={values.apple_key_id}
              onChange={(e) => set("apple_key_id", e.target.value)}
              errors={errors["config.apple.key_id"]}
            />
          </>
        )}

        {kind === "github" && (
          <>
            <div className="sm:col-span-2">
              <TextField
                label="GitHub Enterprise API base URL"
                name="api_base_url"
                type="url"
                optional
                hint="Only for GitHub Enterprise Server, e.g. https://github.example.com/api/v3. Empty uses github.com."
                value={values.endpoints.api_base_url ?? ""}
                onChange={(e) => setEndpoint("api_base_url", e.target.value)}
                errors={errors["config.endpoints.api_base_url"]}
              />
            </div>
            <TextField
              label="Enterprise authorization endpoint"
              name="enterprise_authorization_endpoint"
              type="url"
              optional
              value={values.endpoints.authorization_endpoint ?? ""}
              onChange={(e) => setEndpoint("authorization_endpoint", e.target.value)}
              errors={errors["config.endpoints.authorization_endpoint"]}
            />
            <TextField
              label="Enterprise token endpoint"
              name="enterprise_token_endpoint"
              type="url"
              optional
              value={values.endpoints.token_endpoint ?? ""}
              onChange={(e) => setEndpoint("token_endpoint", e.target.value)}
              errors={errors["config.endpoints.token_endpoint"]}
            />
          </>
        )}

        {(kind === "oidc" || kind === "oauth2") && (
          <CheckboxField
            label="Protect the sign-in with a code challenge"
            name="use_pkce"
            hint="PKCE (RFC 7636). Turn off only for providers that reject code_challenge."
            checked={values.use_pkce}
            onChange={(e) => set("use_pkce", e.target.checked)}
          />
        )}
        {kind === "oidc" && (
          <CheckboxField
            label="Load extra profile details"
            name="fetch_userinfo"
            hint="Also calls the provider's UserInfo endpoint after the ID token was validated."
            checked={values.fetch_userinfo}
            onChange={(e) => set("fetch_userinfo", e.target.checked)}
          />
        )}
      </fieldset>

      {kind === "oauth2" && (
        <fieldset className="grid gap-4 sm:grid-cols-2">
          <legend className="mb-2 text-base font-semibold">Where the profile keeps the user's details</legend>
          <p className="text-muted-foreground text-sm sm:col-span-2">
            JSON pointers (claim mapping) into the profile response, for example <code>/id</code> or{" "}
            <code>/data/email</code>.
          </p>
          <TextField
            label="User ID"
            hint="A stable, unique id of the user (the subject)."
            name="mapping_subject"
            required
            value={values.mapping_subject}
            onChange={(e) => set("mapping_subject", e.target.value)}
            errors={errors["config.mapping.subject"]}
          />
          <TextField
            label="Email"
            name="mapping_email"
            optional
            value={values.mapping_email}
            onChange={(e) => set("mapping_email", e.target.value)}
            errors={errors["config.mapping.email"]}
          />
          <TextField
            label="Email verified"
            name="mapping_email_verified"
            optional
            value={values.mapping_email_verified}
            onChange={(e) => set("mapping_email_verified", e.target.value)}
            errors={errors["config.mapping.email_verified"]}
          />
          <TextField
            label="Name"
            name="mapping_name"
            optional
            value={values.mapping_name}
            onChange={(e) => set("mapping_name", e.target.value)}
            errors={errors["config.mapping.name"]}
          />
        </fieldset>
      )}

      <fieldset className="grid gap-4 sm:grid-cols-2">
        <legend className="mb-2 text-base font-semibold">Account linking</legend>
        <div className="sm:col-span-2 space-y-3">
          <CheckboxField
            label="Link to an existing account with the same verified email"
            name="trust_email_verified"
            hint="Trusts the provider's email_verified claim, so a verified email can link to an existing account with that email (if automatic linking is on)."
            checked={values.trust_email_verified}
            onChange={(e) => set("trust_email_verified", e.target.checked)}
            errors={errors.trust_email_verified}
          />
          {kind === "microsoft" && (
            <p className="text-muted-foreground text-sm" data-testid="microsoft-email-note">
              Microsoft can return email addresses that nobody verified, so they are untrusted by default. Trusting them
              lets anyone who controls a Microsoft directory claim an address and take over the matching account.
            </p>
          )}
          {kind === "microsoft" && values.trust_email_verified && (
            <CheckboxField
              label="I accept the risk of trusting Microsoft email addresses"
              name="accept_email_trust_risk"
              checked={values.accept_email_trust_risk}
              onChange={(e) => set("accept_email_trust_risk", e.target.checked)}
              errors={errors.accept_email_trust_risk}
            />
          )}
        </div>
      </fieldset>

      {mode === "create" && (
        <fieldset className="grid gap-4 sm:grid-cols-2">
          <legend className="mb-2 text-base font-semibold">{kind === "apple" ? "Private key" : "Client secret"}</legend>
          <SecretInput
            kind={kind}
            label={kind === "apple" ? "Key file (.p8)" : "Client secret"}
            hint={
              kind === "apple"
                ? "The .p8 key downloaded from Apple. It is stored encrypted and never shown again."
                : "Stored encrypted; it is never shown again."
            }
            password={password}
            onPasswordChange={setPassword}
            fileInput={fileInput}
            errors={errors.secret}
          />
        </fieldset>
      )}

      <FormActions
        submitLabel={submitLabel}
        pending={pending}
        cancel={cancel}
        status={status !== undefined ? { message: status } : undefined}
        testId="connection-submit"
      />
    </form>
  );
}

/**
 * Replace or remove the write-only secret of an existing connection. `put` sends it (`null`
 * removes it); the secret travels through a ref, never through the mutation's variables, so it
 * does not stay in the query client's mutation cache.
 */
export function SecretRotation({
  kind,
  configured,
  put,
  onSaved,
}: {
  kind: ConnectionKind;
  configured: boolean;
  put: (secret: string | null) => Promise<ConnectionView>;
  onSaved: (saved: ConnectionView) => void | Promise<void>;
}) {
  const apple = kind === "apple";
  const [password, setPassword] = useState("");
  const [localError, setLocalError] = useState<LocalFieldError | null>(null);
  const [status, setStatus] = useState<string | null>(null);
  const [confirmClear, setConfirmClear] = useState(false);
  const fileInput = useRef<HTMLInputElement>(null);
  const secretRef = useRef<string | null>(null);

  const mutation = useMutation({
    mutationFn: async (_action: "set" | "clear") => {
      const secret = secretRef.current;
      secretRef.current = null;
      return put(secret);
    },
    onMutate: () => setStatus(null),
    onSuccess: async (saved, action) => {
      setPassword("");
      if (fileInput.current) fileInput.current.value = "";
      setConfirmClear(false);
      setStatus(action === "clear" ? "Secret removed." : "Secret saved.");
      await onSaved(saved);
    },
  });

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setLocalError(null);
    let secret: string | null;
    try {
      secret = await readSecret(kind, password, fileInput);
    } catch (err) {
      if (err instanceof LocalFieldError) {
        setLocalError(err);
        return;
      }
      throw err;
    }
    if (secret === null) {
      setLocalError(new LocalFieldError("secret", apple ? "Choose a .p8 key file." : "Enter the new secret."));
      return;
    }
    secretRef.current = secret;
    mutation.mutate("set");
  };

  const formError = mutation.variables === "set" ? mutation.error : null;
  const errors = fieldErrors(formError);
  if (localError) errors.secret = [{ message: localError.message }];
  const otherError =
    formError && !(formError instanceof ApiError && formError.problem.errors.every((e) => e.field === "secret"))
      ? formError
      : null;

  return (
    <div className="space-y-4">
      <p className="text-sm" data-testid="connection-secret-status">
        {configured ? <StatusBadge tone="success">Configured</StatusBadge> : <StatusBadge tone="neutral">Not set</StatusBadge>}{" "}
        <span className="text-muted-foreground">
          The {apple ? "key" : "secret"} is stored encrypted and never shown. Enter a new one to replace it.
        </span>
      </p>
      <form
        onSubmit={(e) => void submit(e)}
        aria-label={apple ? "Replace private key" : "Rotate secret"}
        className="space-y-4"
        noValidate
      >
        {otherError ? <ProblemAlert error={otherError} /> : null}
        <SecretInput
          kind={kind}
          label={apple ? "New key file (.p8)" : "New client secret"}
          hint={apple ? "The .p8 key downloaded from Apple." : "Replaces the current secret immediately."}
          password={password}
          onPasswordChange={setPassword}
          fileInput={fileInput}
          errors={errors.secret}
        />
        <div className="flex flex-wrap gap-2">
          <Button type="submit" className="max-md:flex-1" disabled={mutation.isPending} data-testid="rotate-connection-secret">
            {mutation.isPending && mutation.variables === "set" ? "Saving…" : apple ? "Replace key" : "Rotate secret"}
          </Button>
          {configured && (
            <Button type="button" variant="outline" className="max-md:flex-1" onClick={() => setConfirmClear(true)}>
              Remove {apple ? "key" : "secret"}
            </Button>
          )}
        </div>
        <StatusMessage message={status} />
      </form>
      <ConfirmDialog
        open={confirmClear}
        title={apple ? "Remove the private key?" : "Remove the client secret?"}
        description={<p>Sign-in through this connection fails until a new one is set.</p>}
        confirmLabel={apple ? "Remove key" : "Remove secret"}
        onConfirm={() => {
          secretRef.current = null;
          mutation.mutate("clear");
        }}
        onCancel={() => {
          mutation.reset();
          setConfirmClear(false);
        }}
        pending={mutation.isPending}
        error={mutation.variables === "clear" ? mutation.error : null}
      />
    </div>
  );
}
