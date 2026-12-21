import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createFileRoute } from "@tanstack/react-router";
import { type FormEvent, useRef, useState } from "react";
import { ApiError, api, unwrap } from "@/api/client";
import { useTenant } from "@/lib/tenant";
import type { components } from "@/api/schema";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { EmailPreview } from "@/components/EmailPreview";
import { FormActions } from "@/components/FormActions";
import { PageHeader } from "@/components/PageHeader";
import { ProblemAlert } from "@/components/ProblemAlert";
import { StatusBadge } from "@/components/StatusBadge";
import { UnsavedChangesGuard } from "@/components/UnsavedChangesGuard";
import { TextField, TextareaField, fieldErrors } from "@/components/form";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import {
  EMAIL_KIND_LABELS,
  type EmailKind,
  TEMPLATE_FIELD_LABELS,
  type TemplateField,
  insertAt,
  isEmailKind,
  variableToken,
} from "@/lib/email";
import { formatDateTime } from "@/lib/format";
import { useUnsavedChanges } from "@/lib/unsaved";

type EmailTemplateView = components["schemas"]["EmailTemplateView"];

function TemplateEditor({ kind, template }: { kind: EmailKind; template: EmailTemplateView }) {
  const tenant = useTenant();
  const queryClient = useQueryClient();
  const [subject, setSubject] = useState(template.subject);
  const [bodyHtml, setBodyHtml] = useState(template.body_html);
  const [bodyText, setBodyText] = useState(template.body_text);
  const [status, setStatus] = useState<string | null>(null);
  const [confirmReset, setConfirmReset] = useState(false);

  const invalidate = () =>
    Promise.all([
      queryClient.invalidateQueries({ queryKey: ["email-templates", tenant] }),
      queryClient.invalidateQueries({ queryKey: ["email-template", tenant, kind] }),
    ]);

  const save = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.PUT("/api/admin/v1/tenants/{slug}/email-templates/{kind}", {
          params: { path: { slug: tenant, kind } },
          body: { subject, body_html: bodyHtml, body_text: bodyText },
        }),
      ),
    onMutate: () => setStatus(null),
    onSuccess: async (saved) => {
      queryClient.setQueryData(["email-template", tenant, kind], saved);
      // Show what is stored (the server may normalise), so the form is clean after a save.
      setSubject(saved.subject);
      setBodyHtml(saved.body_html);
      setBodyText(saved.body_text);
      setStatus("Template saved.");
      await invalidate();
    },
  });

  const reset = useMutation({
    mutationFn: async () => {
      await api.DELETE("/api/admin/v1/tenants/{slug}/email-templates/{kind}", {
        params: { path: { slug: tenant, kind } },
      });
    },
    onSuccess: async () => {
      setConfirmReset(false);
      save.reset();
      const fresh = unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/email-templates/{kind}", {
          params: { path: { slug: tenant, kind } },
        }),
      );
      queryClient.setQueryData(["email-template", tenant, kind], fresh);
      setSubject(fresh.subject);
      setBodyHtml(fresh.body_html);
      setBodyText(fresh.body_text);
      setStatus("Template reset to the default.");
      await invalidate();
    },
  });

  const errors = fieldErrors(save.error);
  const known = new Set(["subject", "body_html", "body_text"]);
  const otherError =
    save.error && !(save.error instanceof ApiError && save.error.problem.errors.every((e) => known.has(e.field)))
      ? save.error
      : null;
  const invalid = save.error instanceof ApiError && save.error.status === 422;
  // The parent's query data: updated by setQueryData after a save or reset.
  const current = template;
  // Unsaved edits (C-M13): compared with the stored template, which a save or reset replaces.
  const dirty =
    subject !== current.subject || bodyHtml !== current.body_html || bodyText !== current.body_text;
  const blocker = useUnsavedChanges(dirty && !save.isPending && !reset.isPending);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    save.mutate();
  };

  // Variable chips insert at the caret of the field last focused (the HTML body by default).
  const fieldRefs = {
    subject: useRef<HTMLInputElement>(null),
    body_html: useRef<HTMLTextAreaElement>(null),
    body_text: useRef<HTMLTextAreaElement>(null),
  };
  const [activeField, setActiveField] = useState<TemplateField>("body_html");
  const values: Record<TemplateField, string> = { subject, body_html: bodyHtml, body_text: bodyText };
  const setters: Record<TemplateField, (v: string) => void> = {
    subject: setSubject,
    body_html: setBodyHtml,
    body_text: setBodyText,
  };
  const insertVariable = (name: string) => {
    const el = fieldRefs[activeField].current;
    const next = insertAt(values[activeField], el?.selectionStart, el?.selectionEnd, variableToken(name));
    setters[activeField](next.value);
    // Back to the field with the caret after the inserted variable, once React has rendered it.
    window.requestAnimationFrame(() => {
      el?.focus();
      el?.setSelectionRange(next.caret, next.caret);
    });
  };

  return (
    <div className="space-y-4">
      <UnsavedChangesGuard blocker={blocker} />
      <div className="flex flex-wrap items-center gap-3 text-sm">
        <span data-testid="template-status">
          {current.customized ? (
            <StatusBadge tone="info">Customized</StatusBadge>
          ) : (
            <StatusBadge tone="neutral">Default</StatusBadge>
          )}
        </span>
        {current.updated_at && <span className="text-muted-foreground">Saved {formatDateTime(current.updated_at)}</span>}
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="ml-auto"
          disabled={!current.customized || reset.isPending}
          title={current.customized ? undefined : "This template is the default already."}
          onClick={() => setConfirmReset(true)}
        >
          Reset to default
        </Button>
      </div>
      {/* The preview column is wide enough that the 600 px email is scaled to 90 % at least
          (09.3-23, re-review C); below xl the preview follows the form at full width. */}
      <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_542px]">
        <div className="min-w-0 space-y-4">
          <div className="text-sm">
            <h2 className="font-medium">Available variables</h2>
            <p className="text-muted-foreground text-xs">
              Select a variable to insert it at the cursor in the {TEMPLATE_FIELD_LABELS[activeField]}.
            </p>
            <ul className="mt-2 flex flex-wrap gap-2" aria-label="Available variables">
              {current.variables.map((v) => (
                <li key={v}>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-7 px-2 font-mono text-xs"
                    aria-label={`Insert ${variableToken(v)}`}
                    data-testid={`insert-variable-${v}`}
                    onClick={() => insertVariable(v)}
                  >
                    {variableToken(v)}
                  </Button>
                </li>
              ))}
            </ul>
          </div>
          <form onSubmit={submit} aria-label={`${EMAIL_KIND_LABELS[kind]} template`} className="space-y-4" noValidate>
            {invalid && (
              <p role="alert" className="text-destructive text-sm">
                The template was not saved. Fix the errors below.
              </p>
            )}
            {otherError ? <ProblemAlert error={otherError} /> : null}
            <TextField
              ref={fieldRefs.subject}
              label={TEMPLATE_FIELD_LABELS.subject}
              name="subject"
              required
              value={subject}
              onFocus={() => setActiveField("subject")}
              onChange={(e) => setSubject(e.target.value)}
              errors={errors.subject}
            />
            <TextareaField
              ref={fieldRefs.body_html}
              label={TEMPLATE_FIELD_LABELS.body_html}
              name="body_html"
              rows={12}
              value={bodyHtml}
              onFocus={() => setActiveField("body_html")}
              onChange={(e) => setBodyHtml(e.target.value)}
              errors={errors.body_html}
              hint="Use {{ name }} to insert a value; values are HTML-escaped. The template syntax is MiniJinja (Jinja2)."
            />
            <TextareaField
              ref={fieldRefs.body_text}
              label={TEMPLATE_FIELD_LABELS.body_text}
              name="body_text"
              rows={8}
              value={bodyText}
              onFocus={() => setActiveField("body_text")}
              onChange={(e) => setBodyText(e.target.value)}
              errors={errors.body_text}
            />
            <FormActions
              submitLabel="Save template"
              pending={save.isPending}
              cancel={{ to: "/t/$tenant/email", params: { tenant } }}
              status={{ message: status }}
            />
          </form>
        </div>
        <div className="min-w-0">
          <EmailPreview tenant={tenant} kind={kind} subject={subject} bodyHtml={bodyHtml} bodyText={bodyText} />
        </div>
      </div>
      <ConfirmDialog
        open={confirmReset}
        title="Reset template?"
        description={<p>The tenant's customized template is deleted and the theme default is used again.</p>}
        confirmLabel="Reset to default"
        onConfirm={() => reset.mutate()}
        onCancel={() => {
          reset.reset();
          setConfirmReset(false);
        }}
        pending={reset.isPending}
        error={reset.error}
      />
    </div>
  );
}

function TemplatePage() {
  const tenant = useTenant();
  const { kind: param } = Route.useParams();
  const kind = isEmailKind(param) ? param : null;
  const query = useQuery({
    queryKey: ["email-template", tenant, param],
    enabled: kind !== null,
    // Edits live in local state; a background refetch must not overwrite them.
    staleTime: Number.POSITIVE_INFINITY,
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/email-templates/{kind}", {
          params: { path: { slug: tenant, kind: kind as EmailKind } },
          signal,
        }),
      ),
  });

  const title = kind ? EMAIL_KIND_LABELS[kind] : "Unknown template";
  return (
    <section className="space-y-4">
      <PageHeader
        title={title}
        tenant={tenant}
        crumbs={[{ label: "Email", to: "/t/$tenant/email", params: { tenant } }, { label: title }]}
        description="The subject, HTML and text body of this email. Changes apply to the next email sent."
      />
      {kind === null ? (
        <p className="text-muted-foreground text-sm">There is no email template named “{param}”.</p>
      ) : query.isPending ? (
        <div role="status" aria-label="Loading template" className="space-y-2">
          <Skeleton className="h-6 w-1/2" />
          <Skeleton className="h-40 w-full" />
        </div>
      ) : query.isError ? (
        <ProblemAlert error={query.error} />
      ) : (
        <TemplateEditor kind={kind} template={query.data} />
      )}
    </section>
  );
}

export const Route = createFileRoute("/t/$tenant/email/$kind")({ component: TemplatePage });
