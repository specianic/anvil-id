// Accessible form controls for the console: every control has a visible label, field errors are
// linked with aria-describedby/aria-invalid, and nothing uses inline styles (the console CSP has
// style-src 'self').
import { type ComponentProps, type ReactNode, useEffect, useId, useRef, useState } from "react";
import { ChevronRight } from "lucide-react";
import { ApiError } from "@/api/client";
import { cn } from "@/lib/utils";

export const controlClass =
  "border-input bg-background w-full rounded-md border px-3 py-1.5 text-sm shadow-xs focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none aria-invalid:border-destructive disabled:opacity-50";

/** Native checkbox: 16px, primary accent, the shared focus ring. */
export const checkboxClass =
  "accent-primary size-4 shrink-0 rounded-sm border border-input focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none disabled:opacity-50";

/** Native radio: 16px, primary accent, the shared focus ring. */
export const radioClass =
  "accent-primary size-4 shrink-0 rounded-full focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none disabled:opacity-50";

/**
 * Native select: the control look plus its own chevron (no browser arrow). Plain concatenation:
 * tailwind-merge would read bg-select-chevron as a background colour and drop bg-background.
 */
export const selectClass = `${controlClass} bg-select-chevron appearance-none pr-8`;

/**
 * The select look with extra classes (size, width). The extras go through tailwind-merge with the
 * control classes only; the chevron classes are appended afterwards (see selectClass).
 */
export function selectClassWith(className?: string): string {
  return className ? `${cn(controlClass, className)} bg-select-chevron appearance-none pr-8` : selectClass;
}

/** The help text of every "URL name" (slug) column and field: the plain label, the spec term in the help. */
export const URL_NAME_HELP = "Lowercase letters, digits and hyphens, used in URLs (the slug)";

/** Native file input: the control look with a muted "Choose file" button inside it. */
export const fileInputClass = cn(
  controlClass,
  "cursor-pointer file:bg-muted file:text-foreground file:mr-3 file:cursor-pointer file:rounded-sm file:border-0 file:px-2 file:py-0.5 file:text-sm file:font-medium",
);

/**
 * A row of tabs or section links that scrolls sideways instead of wrapping (the user page's tabs,
 * the organization sections). Its items are focusable, so the strip scrolls by keyboard; the page
 * scrolls the current item into view on mount (scrollCurrentIntoView).
 */
export const tabStripClass = "flex gap-1 overflow-x-auto overflow-y-hidden border-b whitespace-nowrap";

/**
 * The overflow cue of a tab strip (09.3-23, re-review K): wraps the strip (its only child, the
 * element with tabStripClass) and fades the edge where more tabs are hidden, so a cut tab ("A…")
 * reads as "scroll for more". `data-more-start` / `data-more-end` say which edges have hidden
 * tabs; they follow scrolling and resizing.
 */
export function TabStripFade({ children }: { children: ReactNode }) {
  const root = useRef<HTMLDivElement>(null);
  const [more, setMore] = useState({ start: false, end: false });
  useEffect(() => {
    const strip = root.current?.querySelector<HTMLElement>("[data-tab-strip]");
    if (!strip) return;
    const update = () => {
      const max = strip.scrollWidth - strip.clientWidth;
      setMore({ start: strip.scrollLeft > 1, end: max - strip.scrollLeft > 1 });
    };
    update();
    strip.addEventListener("scroll", update, { passive: true });
    const observer = new ResizeObserver(update);
    observer.observe(strip);
    return () => {
      strip.removeEventListener("scroll", update);
      observer.disconnect();
    };
  }, []);
  return (
    <div
      ref={root}
      className={cn(
        "relative",
        "before:from-background before:pointer-events-none before:absolute before:inset-y-0 before:left-0 before:z-10 before:w-8 before:bg-linear-to-r before:to-transparent before:opacity-0 before:transition-opacity",
        "after:from-background after:pointer-events-none after:absolute after:inset-y-0 after:right-0 after:z-10 after:w-10 after:bg-linear-to-l after:to-transparent after:opacity-0 after:transition-opacity",
        more.start && "before:opacity-100",
        more.end && "after:opacity-100",
      )}
      data-tab-strip-fade=""
      data-more-start={more.start ? "true" : "false"}
      data-more-end={more.end ? "true" : "false"}
    >
      {children}
    </div>
  );
}

/**
 * The one disclosure look (09.3-23, re-review G): a chevron that turns when open, then the label, no
 * box. A <details> uses it on its <summary> (the details element needs the `group` class); a
 * button disclosure (ClientForm "Advanced settings") shows ChevronRight / ChevronDown the same way.
 */
export const summaryClass =
  "flex w-fit cursor-pointer list-none items-center gap-2 rounded-sm text-sm font-medium [&::-webkit-details-marker]:hidden focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none";

/** The chevron of a <summary> with summaryClass (rotates while the group's details is open). */
export function SummaryChevron() {
  return <ChevronRight aria-hidden="true" className="size-4 shrink-0 transition-transform group-open:rotate-90" />;
}

/** Brings the current tab of a tab strip into view (no vertical page scroll beyond "nearest"). */
export function scrollCurrentIntoView(el: Element | null | undefined): void {
  el?.scrollIntoView({ block: "nearest", inline: "nearest" });
}

/** A styled native checkbox without a label (the caller labels it). */
export function Checkbox({ className, ...props }: Omit<ComponentProps<"input">, "type">) {
  return <input type="checkbox" className={cn(checkboxClass, className)} {...props} />;
}

/** A styled native radio without a label (the caller labels it). */
export function Radio({ className, ...props }: Omit<ComponentProps<"input">, "type">) {
  return <input type="radio" className={cn(radioClass, className)} {...props} />;
}

/** A styled native select without a label (the caller labels it). */
export function Select({ className, ...props }: ComponentProps<"select">) {
  return <select className={selectClassWith(className)} {...props} />;
}

/** One field error as shown below a control (template errors carry a line number). */
export interface FieldMessage {
  message: string;
  line?: number | null;
}

/** Field errors of a 422 problem, keyed by field name (several messages per field possible). */
export type FieldErrors = Record<string, FieldMessage[]>;

/** Group the `errors` of an API problem by field. Non-API errors yield no field errors. */
export function fieldErrors(error: unknown): FieldErrors {
  if (!(error instanceof ApiError)) return {};
  const out: FieldErrors = {};
  for (const e of error.problem.errors) {
    (out[e.field] ??= []).push({ message: e.message, line: e.line });
  }
  return out;
}

function errorText(e: FieldMessage): string {
  return e.line ? `Line ${e.line}: ${e.message}` : e.message;
}

interface FieldShellProps {
  id: string;
  label: string;
  hint?: ReactNode;
  errors?: FieldMessage[];
  optional?: boolean;
  children: (describedBy: string | undefined, invalid: boolean) => ReactNode;
}

function FieldShell({ id, label, hint, errors, optional, children }: FieldShellProps) {
  const hintId = hint ? `${id}-hint` : undefined;
  const errorId = errors?.length ? `${id}-error` : undefined;
  const describedBy = [hintId, errorId].filter(Boolean).join(" ") || undefined;
  return (
    <div className="space-y-1.5">
      <label htmlFor={id} className="block text-sm font-medium">
        {label}
        {optional && <span className="text-muted-foreground font-normal"> (optional)</span>}
      </label>
      {children(describedBy, Boolean(errorId))}
      {hint && (
        <p id={hintId} className="text-muted-foreground text-xs">
          {hint}
        </p>
      )}
      {errorId && (
        <ul id={errorId} className="text-destructive space-y-0.5 text-sm" data-field-error>
          {errors?.map((e) => (
            <li key={errorText(e)}>{errorText(e)}</li>
          ))}
        </ul>
      )}
    </div>
  );
}

type InputProps = Omit<ComponentProps<"input">, "id"> & {
  label: string;
  hint?: ReactNode;
  errors?: FieldMessage[];
  optional?: boolean;
  id?: string;
};

export function TextField({ label, hint, errors, optional, id, className, ...props }: InputProps) {
  const autoId = useId();
  const fieldId = id ?? autoId;
  return (
    <FieldShell id={fieldId} label={label} hint={hint} errors={errors} optional={optional}>
      {(describedBy, invalid) => (
        <input
          id={fieldId}
          aria-describedby={describedBy}
          aria-invalid={invalid || undefined}
          className={cn(controlClass, className)}
          {...props}
        />
      )}
    </FieldShell>
  );
}

type TextareaProps = Omit<ComponentProps<"textarea">, "id"> & {
  label: string;
  hint?: ReactNode;
  errors?: FieldMessage[];
  optional?: boolean;
  id?: string;
};

export function TextareaField({ label, hint, errors, optional, id, className, ...props }: TextareaProps) {
  const autoId = useId();
  const fieldId = id ?? autoId;
  return (
    <FieldShell id={fieldId} label={label} hint={hint} errors={errors} optional={optional}>
      {(describedBy, invalid) => (
        <textarea
          id={fieldId}
          aria-describedby={describedBy}
          aria-invalid={invalid || undefined}
          className={cn(controlClass, "font-mono", className)}
          {...props}
        />
      )}
    </FieldShell>
  );
}

type SelectProps = Omit<ComponentProps<"select">, "id"> & {
  label: string;
  hint?: ReactNode;
  errors?: FieldMessage[];
  optional?: boolean;
  id?: string;
  options: readonly { value: string; label: string }[];
};

export function SelectField({ label, hint, errors, optional, id, options, className, ...props }: SelectProps) {
  const autoId = useId();
  const fieldId = id ?? autoId;
  return (
    <FieldShell id={fieldId} label={label} hint={hint} errors={errors} optional={optional}>
      {(describedBy, invalid) => (
        <Select id={fieldId} aria-describedby={describedBy} aria-invalid={invalid || undefined} className={className} {...props}>
          {options.map((o) => (
            <option key={o.value} value={o.value}>
              {o.label}
            </option>
          ))}
        </Select>
      )}
    </FieldShell>
  );
}

type CheckboxProps = Omit<ComponentProps<"input">, "id" | "type"> & {
  label: string;
  hint?: ReactNode;
  errors?: FieldMessage[];
  id?: string;
};

export function CheckboxField({ label, hint, errors, id, ...props }: CheckboxProps) {
  const autoId = useId();
  const fieldId = id ?? autoId;
  const hintId = hint ? `${fieldId}-hint` : undefined;
  const errorId = errors?.length ? `${fieldId}-error` : undefined;
  const describedBy = [hintId, errorId].filter(Boolean).join(" ") || undefined;
  return (
    <div className="space-y-1">
      <div className="flex items-center gap-2">
        <Checkbox id={fieldId} aria-describedby={describedBy} aria-invalid={errorId ? true : undefined} {...props} />
        <label htmlFor={fieldId} className="text-sm font-medium">
          {label}
        </label>
      </div>
      {hint && (
        <p id={hintId} className="text-muted-foreground pl-6 text-xs">
          {hint}
        </p>
      )}
      {errorId && (
        <ul id={errorId} className="text-destructive space-y-0.5 pl-6 text-sm" data-field-error>
          {errors?.map((e) => (
            <li key={errorText(e)}>{errorText(e)}</li>
          ))}
        </ul>
      )}
    </div>
  );
}

/** A group of checkboxes with a legend (e.g. grant types). */
export function CheckboxGroup<T extends string>({
  legend,
  options,
  value,
  onChange,
  errors,
  disabled,
}: {
  legend: string;
  options: readonly { value: T; label: string }[];
  value: readonly T[];
  onChange: (next: T[]) => void;
  errors?: FieldMessage[];
  disabled?: boolean;
}) {
  const id = useId();
  const errorId = errors?.length ? `${id}-error` : undefined;
  return (
    <fieldset className="space-y-1.5" aria-describedby={errorId}>
      <legend className="text-sm font-medium">{legend}</legend>
      <div className="flex flex-wrap gap-4">
        {options.map((o) => (
          <label key={o.value} className="flex items-center gap-2 text-sm">
            <Checkbox
              checked={value.includes(o.value)}
              disabled={disabled}
              onChange={(e) =>
                onChange(e.target.checked ? [...value, o.value] : value.filter((v) => v !== o.value))
              }
            />
            {o.label}
          </label>
        ))}
      </div>
      {errorId && (
        <ul id={errorId} className="text-destructive space-y-0.5 text-sm" data-field-error>
          {errors?.map((e) => (
            <li key={errorText(e)}>{errorText(e)}</li>
          ))}
        </ul>
      )}
    </fieldset>
  );
}

/**
 * A live region for the outcome of an action (saved, revoked, test sent). It stays mounted so
 * screen readers announce changes to its text.
 */
export function StatusMessage({ message, tone = "success" }: { message: string | null; tone?: "success" | "error" }) {
  return (
    <div aria-live="polite" role="status" className="min-h-0">
      {message && (
        <p
          className={cn(
            "rounded-md border px-3 py-2 text-sm",
            tone === "error" ? "border-destructive text-destructive" : "border-border",
          )}
        >
          {message}
        </p>
      )}
    </div>
  );
}

/** Split a textarea value into trimmed, non-empty lines. */
export function lines(value: string): string[] {
  return value
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
}

/** Split a space- or comma-separated value into tokens. */
export function tokens(value: string): string[] {
  return value
    .split(/[\s,]+/)
    .map((t) => t.trim())
    .filter((t) => t.length > 0);
}
