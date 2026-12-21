// The email pages' shared parts: the live template preview and the test-send form.
//
// Live preview of an email template: the current (unsaved) form values rendered by the server with
// the sample values of the kind (POST …/email-templates/{kind}/preview; nothing is stored or sent).
// The request is debounced while the admin types. An invalid template answers the same 422 as a
// save; it is shown here with field and line, without replacing the form's own save errors.
//
// The HTML body is shown in an iframe with `sandbox=""` (no scripts, no forms, opaque origin) and
// `srcdoc`. A srcdoc document inherits the console CSP (style-src 'self'), so inline `style`
// attributes and <style> blocks of a template are not applied here; the note under the frame says
// so. The console CSP is not weakened for the preview.
//
// The frame is laid out at the width of an email (EMAIL_WIDTH, the width the default templates and
// most email clients design for) and scaled down to fit its column (N6, 2026-12-20 re-review): a
// narrow frame either clipped the 560 px content table sideways or, on a phone, showed only the
// near-white page background of the email. A ResizeObserver on the container sets
// `--preview-scale` and `--preview-height` through the CSSOM (allowed under `style-src 'self'`,
// unlike a `style` attribute in markup); the classes below read them.
import { keepPreviousData, useMutation, useQuery } from "@tanstack/react-query";
import { type FormEvent, useEffect, useLayoutEffect, useRef, useState } from "react";
import { ApiError, api, unwrap } from "@/api/client";
import { ProblemAlert } from "@/components/ProblemAlert";
import { TextField, fieldErrors } from "@/components/form";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { type EmailKind, TEMPLATE_FIELD_LABELS, type TemplateField } from "@/lib/email";

const DEBOUNCE_MS = 400;
/** The layout width of the HTML preview, in CSS pixels: the width emails are designed for. */
export const EMAIL_WIDTH = 600;
/**
 * The layout height of the HTML preview; longer emails scroll inside the frame. The frame cannot
 * follow its content's height: the sandbox (opaque origin) keeps the console from reading the
 * frame's document, and the sandbox is not weakened for it. 520 px holds the default templates
 * (about 470 px) without an empty band (09.3-23, re-review C: 800 px left about 260 px empty).
 */
const EMAIL_HEIGHT = 520;

interface EmailPreviewProps {
  tenant: string;
  kind: EmailKind;
  subject: string;
  bodyHtml: string;
  bodyText: string;
}

function useDebounced<T>(value: T, ms: number): T {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const timer = window.setTimeout(() => setDebounced(value), ms);
    return () => window.clearTimeout(timer);
  }, [value, ms]);
  return debounced;
}

function fieldLabel(field: string): string {
  return field in TEMPLATE_FIELD_LABELS ? TEMPLATE_FIELD_LABELS[field as TemplateField] : field;
}

function PreviewError({ error }: { error: unknown }) {
  if (error instanceof ApiError && error.status === 422 && error.problem.errors.length > 0) {
    return (
      <div className="border-destructive text-destructive space-y-1 rounded-md border px-3 py-2 text-sm" data-testid="email-preview-error">
        <p className="font-medium">The preview cannot be rendered:</p>
        <ul className="space-y-0.5">
          {error.problem.errors.map((e) => (
            <li key={`${e.field}-${e.line ?? 0}-${e.message}`}>
              {fieldLabel(e.field)}
              {e.line ? `, line ${e.line}` : ""}: {e.message}
            </li>
          ))}
        </ul>
      </div>
    );
  }
  return <ProblemAlert error={error} />;
}

/**
 * The HTML version in a sandboxed frame of EMAIL_WIDTH x EMAIL_HEIGHT, scaled by
 * min(1, container width / EMAIL_WIDTH). The container's height follows the scaled height, so the
 * frame is never cut and leaves no empty band.
 */
function ScaledEmailFrame({ html }: { html: string }) {
  const boxRef = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const box = boxRef.current;
    if (!box) return;
    const apply = (width: number) => {
      if (width <= 0) return;
      const scale = Math.min(1, width / EMAIL_WIDTH);
      box.style.setProperty("--preview-scale", String(scale));
      box.style.setProperty("--preview-height", `${Math.ceil(EMAIL_HEIGHT * scale)}px`);
    };
    apply(box.clientWidth);
    const observer = new ResizeObserver((entries) => {
      for (const entry of entries) apply(entry.contentRect.width);
    });
    observer.observe(box);
    return () => observer.disconnect();
  }, []);
  return (
    <div
      ref={boxRef}
      className="w-full max-w-[602px] overflow-hidden rounded-md border bg-white h-[calc(var(--preview-height,520px)+2px)]"
      data-testid="email-preview-frame"
    >
      <iframe
        title="HTML version preview"
        sandbox=""
        srcDoc={html}
        width={EMAIL_WIDTH}
        height={EMAIL_HEIGHT}
        className="block h-[520px] w-[600px] origin-top-left bg-white [scale:var(--preview-scale,1)]"
        data-testid="email-preview-html"
      />
    </div>
  );
}

export function EmailPreview({ tenant, kind, subject, bodyHtml, bodyText }: EmailPreviewProps) {
  const input = useDebounced({ subject, body_html: bodyHtml, body_text: bodyText }, DEBOUNCE_MS);
  const query = useQuery({
    queryKey: ["email-preview", tenant, kind, input],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.POST("/api/admin/v1/tenants/{slug}/email-templates/{kind}/preview", {
          params: { path: { slug: tenant, kind } },
          body: input,
          signal,
        }),
      ),
    // Keep the last good render on screen while the next one loads.
    placeholderData: keepPreviousData,
    retry: false,
    staleTime: Number.POSITIVE_INFINITY,
  });
  const preview = query.isError ? undefined : query.data;

  return (
    <section aria-labelledby="email-preview-heading" className="space-y-3" data-testid="email-preview" aria-busy={query.isFetching}>
      <div>
        <h2 id="email-preview-heading" className="font-medium">
          Preview
        </h2>
        <p className="text-muted-foreground text-xs">
          Rendered with sample values from the current form. Nothing is saved or sent.
        </p>
      </div>
      <div aria-live="polite">{query.isError && <PreviewError error={query.error} />}</div>
      {query.isPending ? (
        <div role="status" aria-label="Loading preview" className="space-y-2">
          <Skeleton className="h-5 w-2/3" />
          <Skeleton className="h-40 w-full" />
        </div>
      ) : preview ? (
        <div className="space-y-3">
          <p className="text-sm">
            <span className="text-muted-foreground">Subject: </span>
            <span className="font-medium break-words" data-testid="email-preview-subject">
              {preview.subject}
            </span>
          </p>
          <figure className="space-y-1">
            <figcaption className="text-muted-foreground text-xs">HTML version</figcaption>
            <ScaledEmailFrame html={preview.body_html} />
            <p className="text-muted-foreground text-xs">
              Styles from the template may look different in email clients: inline styles are not applied in this
              preview.
            </p>
          </figure>
          <figure className="space-y-1">
            {/* Not "Text body": that name belongs to the form field (getByLabel in the specs). */}
            <figcaption id="email-preview-text-caption" className="text-muted-foreground text-xs">
              Plain-text version
            </figcaption>
            <div
              role="region"
              aria-labelledby="email-preview-text-caption"
              tabIndex={0}
              className="bg-muted max-h-64 overflow-auto rounded-md p-3 focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none"
            >
              <pre className="text-xs whitespace-pre-wrap" data-testid="email-preview-text">
                {preview.body_text}
              </pre>
            </div>
          </figure>
        </div>
      ) : null}
    </section>
  );
}

/**
 * Sends one test email through the tenant's stored SMTP settings (POST …/smtp/test). The endpoint
 * needs the tenant's own server (422 otherwise), so callers show it only when the delivery source
 * is `tenant`. SMTP failures are a 200 with `delivered: false` and the redacted error.
 */
export function TestEmailForm({ tenant, variant = "default" }: { tenant: string; variant?: "default" | "outline" }) {
  const [to, setTo] = useState("");
  const send = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.POST("/api/admin/v1/tenants/{slug}/smtp/test", {
          params: { path: { slug: tenant } },
          body: { to: to.trim() },
        }),
      ),
  });

  const submit = (e: FormEvent) => {
    e.preventDefault();
    send.mutate();
  };

  const errors = fieldErrors(send.error);
  const result = send.data;
  return (
    <form onSubmit={submit} aria-label="Send a test email" className="space-y-4" noValidate>
      <TextField
        label="Recipient"
        name="to"
        type="email"
        autoComplete="email"
        required
        value={to}
        onChange={(e) => setTo(e.target.value)}
        errors={errors.to}
      />
      <Button type="submit" variant={variant} className="max-md:w-full" disabled={send.isPending} aria-busy={send.isPending || undefined}>
        Send test email
      </Button>
      <div aria-live="polite" role="status" data-testid="smtp-test-result">
        {send.isSuccess && result?.delivered && (
          <p className="rounded-md border px-3 py-2 text-sm">Test email delivered to the SMTP server.</p>
        )}
        {send.isSuccess && result && !result.delivered && (
          <p className="border-destructive text-destructive rounded-md border px-3 py-2 text-sm">
            Delivery failed: {result.error ?? "unknown error"}
          </p>
        )}
      </div>
      {send.isError && !errors.to ? <ProblemAlert error={send.error} /> : null}
    </form>
  );
}
