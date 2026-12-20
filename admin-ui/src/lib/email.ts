import type { components } from "@/api/schema";

export type EmailKind = components["schemas"]["EmailKind"];

/** Human names of the transactional email kinds (Record: the compiler flags new API kinds). */
export const EMAIL_KIND_LABELS: Record<EmailKind, string> = {
  verification: "Email verification",
  recovery: "Account recovery",
  invitation: "Invitation",
  password_changed: "Password changed",
  recovery_code_used: "Recovery code used",
  login_code: "Sign-in code",
  email_change: "Email change confirmation",
  email_changed: "Email changed",
  org_invitation: "Organization invitation",
};

export function isEmailKind(value: string): value is EmailKind {
  return value in EMAIL_KIND_LABELS;
}

/** The template fields, in form order; also the `field` of a template 422. */
export type TemplateField = "subject" | "body_html" | "body_text";

/** Labels of the template fields (form labels and preview error lines). */
export const TEMPLATE_FIELD_LABELS: Record<TemplateField, string> = {
  subject: "Subject",
  body_html: "HTML body",
  body_text: "Text body",
};

/** The minijinja expression a variable chip inserts. */
export function variableToken(name: string): string {
  return `{{ ${name} }}`;
}

/**
 * `value` with `text` inserted over the selection [start, end); returns the new value and the caret
 * position after the insertion. Out-of-range positions are clamped (no selection = append).
 */
export function insertAt(
  value: string,
  start: number | null | undefined,
  end: number | null | undefined,
  text: string,
): { value: string; caret: number } {
  const from = Math.min(Math.max(start ?? value.length, 0), value.length);
  const to = Math.min(Math.max(end ?? from, from), value.length);
  return { value: value.slice(0, from) + text + value.slice(to), caret: from + text.length };
}

export type EmailDeliverySource = components["schemas"]["EmailDeliverySource"];

/** How each delivery source is shown (status badge text and tone, one-line explanation). */
export const DELIVERY_SOURCES: Record<
  EmailDeliverySource,
  { label: string; tone: "success" | "info" | "danger"; description: string }
> = {
  tenant: {
    label: "Own SMTP server",
    tone: "success",
    description: "This tenant sends email through its own SMTP server.",
  },
  installation: {
    label: "Installation server",
    tone: "info",
    description:
      "This tenant uses the installation's SMTP server, configured by the operator. Save SMTP settings to use a different server.",
  },
  none: {
    label: "Not configured",
    tone: "danger",
    description:
      "No SMTP server configured — verification, recovery and invitation emails can't be sent. Enter a server in SMTP settings, or ask the operator to configure the installation's SMTP server.",
  },
};
