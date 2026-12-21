// Custom attribute definitions (AUTH-14): a type picker (Text, Email, URL, Date, Number, Whole
// number, Yes/No, Choice; lib/attribute-schema.ts) and a Label (the schema's `title`, the field label
// on the account page) that generate the JSON Schema with a live preview, the raw schema under "Edit as JSON Schema" (raw edits the picker cannot express switch it
// to "Custom (JSON Schema)"), plus the per-user value editor of the user page. The simple shapes
// mirror the account page's (05-19): string enum -> select, string (email/uri/date formats) -> text
// input, boolean, integer/number. Anything else is edited as JSON. The API validates.
import { type FormEvent, useMemo, useState } from "react";
import { ApiError } from "@/api/client";
import type { components } from "@/api/schema";
import { ProblemAlert } from "@/components/ProblemAlert";
import { UnsavedChangesGuard } from "@/components/UnsavedChangesGuard";
import {
  CheckboxField,
  CheckboxGroup,
  type FieldErrors,
  type FieldMessage,
  SelectField,
  TextField,
  TextareaField,
  SummaryChevron,
  fieldErrors,
  summaryClass,
} from "@/components/form";
import { CodeBlock } from "@/components/CodeBlock";
import { FormActions } from "@/components/FormActions";
import {
  ATTRIBUTE_TYPES,
  type AttributeType,
  type TypeOptions,
  hasLengthOptions,
  hasRangeOptions,
  schemaFor,
  typeOf,
} from "@/lib/attribute-schema";
import { useFormState } from "@/lib/formState";
import { useUnsavedChanges } from "@/lib/unsaved";

export type AttributeDefinition = components["schemas"]["AttributeDefinitionDto"];
type TokenTarget = components["schemas"]["TokenTarget"];

/** `^[a-z][a-z0-9_]{0,63}$`; protocol and standard claim names are refused by the API. */
export const ATTRIBUTE_NAME_PATTERN = /^[a-z][a-z0-9_]{0,63}$/;

export const TOKEN_TARGETS: readonly { value: TokenTarget; label: string }[] = [
  { value: "access_token", label: "Access token" },
  { value: "id_token", label: "ID token" },
  { value: "userinfo", label: "UserInfo" },
];

/** The generated API types model free-form JSON as `Record<string, never>`; values cross that boundary here. */
export function toApiJson(value: unknown): Record<string, never> {
  return value as Record<string, never>;
}

// ---------------------------------------------------------------------------------------------
// Shapes

export type AttributeShape =
  | { kind: "enum"; options: string[] }
  | { kind: "string"; input: "text" | "email" | "url" | "date"; minLength?: number; maxLength?: number }
  | { kind: "boolean" }
  | { kind: "number"; integer: boolean; min?: number; max?: number };

const ANNOTATIONS = ["title", "description", "$comment", "$schema", "examples", "default"];
const STRING_KEYS = ["type", "minLength", "maxLength", "pattern", "format", ...ANNOTATIONS];
const NUMBER_KEYS = ["type", "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf", ...ANNOTATIONS];

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function onlyKeys(schema: Record<string, unknown>, allowed: string[]): boolean {
  return Object.keys(schema).every((k) => allowed.includes(k));
}

function num(v: unknown): number | undefined {
  return typeof v === "number" && Number.isFinite(v) ? v : undefined;
}

/** The simple input a schema maps to, or null when it needs the JSON editor. */
export function attributeShape(schema: unknown): AttributeShape | null {
  if (!isObject(schema)) return null;
  const type = schema.type;
  if (type === "string" && Array.isArray(schema.enum)) {
    const options = schema.enum;
    if (options.length > 0 && options.every((o) => typeof o === "string") && onlyKeys(schema, ["type", "enum", ...ANNOTATIONS]))
      return { kind: "enum", options: options as string[] };
    return null;
  }
  if (type === "string") {
    if (!onlyKeys(schema, STRING_KEYS)) return null;
    const format = schema.format;
    const input =
      format === undefined ? "text" : format === "email" ? "email" : format === "uri" ? "url" : format === "date" ? "date" : null;
    if (!input) return null;
    return { kind: "string", input, minLength: num(schema.minLength), maxLength: num(schema.maxLength) };
  }
  if (type === "boolean") return onlyKeys(schema, ["type", ...ANNOTATIONS]) ? { kind: "boolean" } : null;
  if (type === "integer" || type === "number") {
    if (!onlyKeys(schema, NUMBER_KEYS)) return null;
    return { kind: "number", integer: type === "integer", min: num(schema.minimum), max: num(schema.maximum) };
  }
  return null;
}

export function shapeLabel(shape: AttributeShape | null): string {
  if (!shape) return "JSON value (edited as JSON)";
  switch (shape.kind) {
    case "enum":
      return `Choice of ${shape.options.length}`;
    case "string":
      return shape.input === "text" ? "Text" : `Text (${shape.input})`;
    case "boolean":
      return "Yes / no";
    case "number":
      return shape.integer ? "Integer" : "Number";
  }
}

// ---------------------------------------------------------------------------------------------
// Definition form

export interface AttributeFormValues {
  name: string;
  schema: string;
  required: boolean;
  user_editable: boolean;
  position: string;
  claimEnabled: boolean;
  claim: string;
  claimTokens: TokenTarget[];
  claimScope: string;
}

/** Pretty JSON of a schema, as the raw editor shows it. */
export function schemaText(schema: unknown): string {
  return JSON.stringify(schema, null, 2);
}

export const NEW_ATTRIBUTE: AttributeFormValues = {
  name: "",
  schema: schemaText(schemaFor("text", { maxLength: 100 })),
  required: false,
  user_editable: false,
  position: "0",
  claimEnabled: false,
  claim: "",
  claimTokens: ["id_token", "userinfo"],
  claimScope: "profile",
};

export function valuesFromDefinition(d: AttributeDefinition): AttributeFormValues {
  return {
    name: d.name,
    schema: JSON.stringify(d.schema, null, 2),
    required: d.required,
    user_editable: d.user_editable,
    position: String(d.position),
    claimEnabled: Boolean(d.claim),
    claim: d.claim?.claim ?? d.name,
    claimTokens: d.claim?.tokens ?? ["id_token", "userinfo"],
    claimScope: d.claim?.scope ?? "",
  };
}

export type AttributeBody = components["schemas"]["PutAttributeDefinition"];

/** Parse the schema text: the value, or the parse error to show. */
function parseSchema(text: string): { value?: unknown; error?: string } {
  try {
    const value: unknown = JSON.parse(text);
    if (!isObject(value) && typeof value !== "boolean") return { error: "A JSON Schema is an object." };
    return { value };
  } catch (e) {
    return { error: `Not valid JSON: ${e instanceof Error ? e.message : "parse error"}` };
  }
}

/** The picker's option inputs as typed (strings, so partial input like "-" survives). */
interface Drafts {
  minLength: string;
  maxLength: string;
  minimum: string;
  maximum: string;
  /** One choice per line. */
  choices: string;
}

const EMPTY_DRAFTS: Drafts = { minLength: "", maxLength: "", minimum: "", maximum: "", choices: "" };

type PickerType = AttributeType | "custom";

function draftsFrom(opts: TypeOptions): Drafts {
  const str = (n: number | undefined) => (n === undefined ? "" : String(n));
  return {
    minLength: str(opts.minLength),
    maxLength: str(opts.maxLength),
    minimum: str(opts.minimum),
    maximum: str(opts.maximum),
    choices: (opts.choices ?? []).join("\n"),
  };
}

/** The picker state a schema text maps to. */
function pickerFrom(text: string): { type: PickerType; drafts: Drafts } {
  const parsed = parseSchema(text);
  const found = parsed.value === undefined ? null : typeOf(parsed.value);
  return found ? { type: found.type, drafts: draftsFrom(found.opts) } : { type: "custom", drafts: EMPTY_DRAFTS };
}

/** The label of a schema text: its string `title`, else empty. */
function labelFrom(text: string): string {
  const parsed = parseSchema(text);
  return isObject(parsed.value) && typeof parsed.value.title === "string" ? parsed.value.title : "";
}

/** A raw schema with its `title` set to the label (removed when the label is empty). */
function withTitle(schema: Record<string, unknown>, label: string): Record<string, unknown> {
  const { title: _old, ...rest } = schema;
  const title = label.trim();
  return title ? { ...(typeof rest.type === "string" ? { type: rest.type } : {}), title, ...rest } : rest;
}

type DraftIssues = Partial<Record<keyof Drafts, string>>;

/** Drafts -> options, with the input errors of the fields that apply to the type. */
function optionsFrom(type: AttributeType, drafts: Drafts): { opts: TypeOptions; issues: DraftIssues } {
  const issues: DraftIssues = {};
  const read = (key: keyof Drafts, whole: boolean, nonNegative: boolean): number | undefined => {
    const text = drafts[key].trim();
    if (text === "") return undefined;
    const n = Number(text);
    if (!Number.isFinite(n) || (whole && !Number.isInteger(n)) || (nonNegative && n < 0)) {
      issues[key] = nonNegative ? "Enter a whole number, 0 or more." : whole ? "Enter a whole number." : "Enter a number.";
      return undefined;
    }
    return n;
  };
  const opts: TypeOptions = {};
  if (hasLengthOptions(type)) {
    opts.minLength = read("minLength", true, true);
    opts.maxLength = read("maxLength", true, true);
    if (opts.minLength !== undefined && opts.maxLength !== undefined && opts.minLength > opts.maxLength)
      issues.maxLength = "The maximum length is below the minimum length.";
  }
  if (hasRangeOptions(type)) {
    opts.minimum = read("minimum", type === "integer", false);
    opts.maximum = read("maximum", type === "integer", false);
    if (opts.minimum !== undefined && opts.maximum !== undefined && opts.minimum > opts.maximum)
      issues.maximum = "The maximum is below the minimum.";
  }
  if (type === "choice") {
    const choices: string[] = [];
    for (const line of drafts.choices.split("\n")) {
      const c = line.trim();
      if (c !== "" && !choices.includes(c)) choices.push(c);
    }
    if (choices.length === 0) issues.choices = "Enter at least one choice.";
    opts.choices = choices;
  }
  return { opts, issues };
}

const PICKER_OPTIONS: readonly { value: PickerType; label: string }[] = [
  ...ATTRIBUTE_TYPES.map((t) => ({ value: t.value as PickerType, label: t.label })),
  { value: "custom", label: "Custom (JSON Schema)" },
];

interface AttributeFormProps {
  mode: "create" | "edit";
  initial: AttributeFormValues;
  submitLabel: string;
  pending: boolean;
  error: unknown;
  onSubmit: (name: string, body: AttributeBody) => void;
  cancel?: { to: string; params?: Record<string, string> };
  /** Save feedback shown next to the submit button. */
  status?: string | null;
}

/** Option drafts that carry over to another type (lengths between string types, bounds between numbers). */
function sharedDrafts(drafts: Drafts, to: PickerType): Partial<Drafts> {
  if (to === "custom") return {};
  if (hasLengthOptions(to)) return { minLength: drafts.minLength, maxLength: drafts.maxLength };
  if (hasRangeOptions(to)) return { minimum: drafts.minimum, maximum: drafts.maximum };
  return {};
}

export function AttributeForm({ mode, initial, submitLabel, pending, error, onSubmit, cancel, status }: AttributeFormProps) {
  const form = useFormState<AttributeFormValues>(initial);
  const { values, setValues } = form;
  const blocker = useUnsavedChanges(form.isDirty && !pending);
  const [local, setLocal] = useState<FieldErrors>({});
  const set = <K extends keyof AttributeFormValues>(key: K, value: AttributeFormValues[K]) =>
    setValues((v) => ({ ...v, [key]: value }));
  const parsed = useMemo(() => parseSchema(values.schema), [values.schema]);
  const shape = parsed.value === undefined ? undefined : attributeShape(parsed.value);
  // The picker: derived from the schema text on load and after raw edits; picker edits regenerate it.
  const [picker, setPicker] = useState(() => pickerFrom(initial.schema));
  const [rawOpen, setRawOpen] = useState(() => pickerFrom(initial.schema).type === "custom");
  // The Label input as typed; the schema's `title` is the trimmed label.
  const [label, setLabel] = useState(() => labelFrom(initial.schema));
  const draftIssues = picker.type === "custom" ? {} : optionsFrom(picker.type, picker.drafts).issues;

  const pick = (type: PickerType, drafts: Drafts) => {
    setPicker({ type, drafts });
    if (type === "custom") {
      // Keep the current schema and open the editor for it.
      setRawOpen(true);
      return;
    }
    set("schema", schemaText(schemaFor(type, optionsFrom(type, drafts).opts, label)));
  };
  const changeLabel = (text: string) => {
    setLabel(text);
    if (picker.type !== "custom") {
      set("schema", schemaText(schemaFor(picker.type, optionsFrom(picker.type, picker.drafts).opts, text)));
    } else if (isObject(parsed.value)) {
      set("schema", schemaText(withTitle(parsed.value, text)));
    }
  };
  const setDraft = (key: keyof Drafts, value: string) => pick(picker.type, { ...picker.drafts, [key]: value });
  const editRaw = (text: string) => {
    set("schema", text);
    const title = labelFrom(text);
    setLabel((current) => (current.trim() === title ? current : title));
    const next = pickerFrom(text);
    // A raw edit that still means what the typed drafts generate keeps them (e.g. "10" vs "1e1").
    setPicker((current) => {
      if (next.type === "custom" || current.type !== next.type) return next;
      const mine = schemaFor(current.type, optionsFrom(current.type, current.drafts).opts);
      const theirs = schemaFor(next.type, optionsFrom(next.type, next.drafts).opts);
      return schemaText(mine) === schemaText(theirs) ? current : next;
    });
  };

  const server = fieldErrors(error);
  const errorsFor = (field: string): FieldMessage[] | undefined => {
    const own = [...(local[field] ?? []), ...(server[field] ?? [])];
    for (const [k, v] of Object.entries(server)) if (k.startsWith(`${field}.`)) own.push(...v);
    return own.length ? own : undefined;
  };
  const known = (f: string) => ["name", "schema", "claim", "position", "required", "user_editable"].some((k) => f === k || f.startsWith(`${k}.`));
  const otherError =
    error && !(error instanceof ApiError && error.problem.errors.length > 0 && error.problem.errors.every((e) => known(e.field)))
      ? error
      : null;

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const issues: FieldErrors = {};
    if (mode === "create" && !ATTRIBUTE_NAME_PATTERN.test(values.name))
      issues.name = [{ message: "Start with a-z; then up to 63 of a-z, 0-9 and '_'." }];
    if (parsed.error) issues.schema = [{ message: parsed.error }];
    const position = Number(values.position || "0");
    if (!Number.isInteger(position)) issues.position = [{ message: "Enter a whole number." }];
    if (values.claimEnabled) {
      if (!values.claim.trim()) issues.claim = [{ message: "Enter the claim name." }];
      if (values.claimTokens.length === 0) issues.claim = [{ message: "Choose at least one token." }];
    }
    setLocal(issues);
    // Option errors are shown next to the type options.
    if (Object.keys(issues).length > 0 || (picker.type !== "custom" && Object.keys(draftIssues).length > 0)) return;
    form.markSubmitted();
    onSubmit(values.name, {
      schema: toApiJson(parsed.value),
      required: values.required,
      user_editable: values.user_editable,
      position,
      claim: values.claimEnabled
        ? { claim: values.claim.trim(), tokens: values.claimTokens, scope: values.claimScope.trim() || null }
        : null,
    });
  };

  return (
    <>
      {/* Outside the form: the guard's buttons must not submit it. */}
      <UnsavedChangesGuard blocker={blocker} />
      <form onSubmit={submit} className="space-y-4" noValidate aria-label="Attribute definition" data-testid="attribute-form">
        {otherError ? <ProblemAlert error={otherError} /> : null}
        <TextField
          label="Name"
          name="name"
          value={values.name}
          disabled={mode === "edit"}
          onChange={(e) => set("name", e.target.value)}
          hint={
            mode === "edit"
              ? "The name cannot be changed: users' stored values and token claims refer to it. To use another name, create a new attribute."
              : "The key of the value (and the default claim name); it cannot be changed later. Standard claims such as email or name are refused."
          }
          errors={errorsFor("name")}
          autoComplete="off"
          data-testid="attribute-name"
        />
        <TextField
          label="Label"
          optional
          value={label}
          onChange={(e) => changeLabel(e.target.value)}
          disabled={!isObject(parsed.value)}
          hint={
            isObject(parsed.value)
              ? "Shown to users on their account page; defaults to the attribute name. Stored as the schema's title."
              : "Fix the JSON Schema below to change the label."
          }
          autoComplete="off"
          data-testid="attribute-label"
        />
        <fieldset className="space-y-3 rounded-md border p-4" data-testid="attribute-type">
          <legend className="px-1 text-sm font-medium">Type</legend>
          <SelectField
            label="Value type"
            value={picker.type}
            onChange={(e) => {
              const type = e.target.value as PickerType;
              pick(type, type === picker.type ? picker.drafts : { ...EMPTY_DRAFTS, ...sharedDrafts(picker.drafts, type) });
            }}
            options={PICKER_OPTIONS}
            hint={
              picker.type === "custom"
                ? "This schema is edited as JSON below; pick a type to replace it with a generated one."
                : ATTRIBUTE_TYPES.find((t) => t.value === picker.type)?.description
            }
            data-testid="attribute-type-select"
          />
          {picker.type !== "custom" && hasLengthOptions(picker.type) && (
            <div className="grid gap-4 sm:grid-cols-2">
              <TextField
                label="Minimum length"
                optional
                inputMode="numeric"
                value={picker.drafts.minLength}
                onChange={(e) => setDraft("minLength", e.target.value)}
                errors={draftIssues.minLength ? [{ message: draftIssues.minLength }] : undefined}
                data-testid="attribute-min-length"
              />
              <TextField
                label="Maximum length"
                optional
                inputMode="numeric"
                value={picker.drafts.maxLength}
                onChange={(e) => setDraft("maxLength", e.target.value)}
                errors={draftIssues.maxLength ? [{ message: draftIssues.maxLength }] : undefined}
                data-testid="attribute-max-length"
              />
            </div>
          )}
          {picker.type !== "custom" && hasRangeOptions(picker.type) && (
            <div className="grid gap-4 sm:grid-cols-2">
              <TextField
                label="Minimum"
                optional
                inputMode="decimal"
                value={picker.drafts.minimum}
                onChange={(e) => setDraft("minimum", e.target.value)}
                errors={draftIssues.minimum ? [{ message: draftIssues.minimum }] : undefined}
                data-testid="attribute-minimum"
              />
              <TextField
                label="Maximum"
                optional
                inputMode="decimal"
                value={picker.drafts.maximum}
                onChange={(e) => setDraft("maximum", e.target.value)}
                errors={draftIssues.maximum ? [{ message: draftIssues.maximum }] : undefined}
                data-testid="attribute-maximum"
              />
            </div>
          )}
          {picker.type === "choice" && (
            <TextareaField
              label="Choices"
              rows={4}
              value={picker.drafts.choices}
              onChange={(e) => setDraft("choices", e.target.value)}
              hint="One per line. Users pick one of them from a list."
              errors={draftIssues.choices ? [{ message: draftIssues.choices }] : undefined}
              spellCheck={false}
              className="font-sans"
              data-testid="attribute-choices"
            />
          )}
          {picker.type !== "custom" && parsed.value !== undefined && (
            <CodeBlock label="Generated JSON Schema" code={values.schema} testId="attribute-schema-preview" />
          )}
          {!rawOpen && errorsFor("schema") && (
            <ul className="text-destructive space-y-0.5 text-sm" data-field-error>
              {errorsFor("schema")?.map((m) => (
                <li key={m.message}>Schema: {m.message}</li>
              ))}
            </ul>
          )}
        </fieldset>
        <details
          open={rawOpen}
          onToggle={(e) => setRawOpen(e.currentTarget.open)}
          className="group space-y-3"
          data-testid="attribute-schema-editor"
        >
          <summary className={summaryClass}>
            <SummaryChevron />
            Edit as JSON Schema
          </summary>
          <div className="mt-3 space-y-2">
            <TextareaField
              label="JSON Schema"
              name="schema"
              rows={8}
              value={values.schema}
              onChange={(e) => editRaw(e.target.value)}
              hint="Draft 2020-12, at most 16 KiB; only local #/$defs references. The server checks it when you save. A schema the type picker cannot express makes the type Custom."
              errors={errorsFor("schema")}
              spellCheck={false}
              data-testid="attribute-schema"
            />
          </div>
        </details>
        <p className="text-sm" role="status" data-testid="attribute-schema-feedback">
          {parsed.error ? (
            <span className="text-destructive">{parsed.error}</span>
          ) : (
            <span className="text-muted-foreground">
              Input on the user and account pages: <strong>{shapeLabel(shape ?? null)}</strong>
            </span>
          )}
        </p>
        <div className="grid gap-4 sm:grid-cols-2">
          <CheckboxField
            label="Required"
            name="required"
            checked={values.required}
            onChange={(e) => set("required", e.target.checked)}
            hint="Every write of a user's values must include it."
            errors={errorsFor("required")}
          />
          <CheckboxField
            label="Editable by the user"
            name="user_editable"
            checked={values.user_editable}
            onChange={(e) => set("user_editable", e.target.checked)}
            hint="Shown on the account page (simple shapes only)."
            errors={errorsFor("user_editable")}
          />
        </div>
        <TextField
          label="Position"
          name="position"
          type="number"
          step={1}
          value={values.position}
          onChange={(e) => set("position", e.target.value)}
          hint="Display order (ascending)."
          errors={errorsFor("position")}
          className="max-w-32"
        />
        <fieldset className="space-y-3 rounded-md border p-4">
          <legend className="px-1 text-sm font-medium">Token claim</legend>
          <CheckboxField
            label="Include the value in tokens"
            checked={values.claimEnabled}
            onChange={(e) => set("claimEnabled", e.target.checked)}
            hint="Only values that pass the current schema are included."
          />
          {values.claimEnabled && (
            <>
              <TextField
                label="Claim name"
                value={values.claim}
                onChange={(e) => set("claim", e.target.value)}
                errors={errorsFor("claim")}
                autoComplete="off"
              />
              <CheckboxGroup
                legend="Tokens"
                options={TOKEN_TARGETS}
                value={values.claimTokens}
                onChange={(next) => set("claimTokens", next)}
              />
              <TextField
                label="Required scope"
                optional
                value={values.claimScope}
                onChange={(e) => set("claimScope", e.target.value)}
                hint="A single scope the client must be granted; empty = always."
                autoComplete="off"
              />
            </>
          )}
        </fieldset>
        <FormActions submitLabel={submitLabel} pending={pending} cancel={cancel} status={status === undefined ? undefined : { message: status }} testId="attribute-submit" />
      </form>
    </>
  );
}

// ---------------------------------------------------------------------------------------------
// User values

/** The text an input shows for a stored value. */
export function valueToText(shape: AttributeShape | null, value: unknown): string {
  if (value === undefined || value === null) return "";
  if (!shape) return JSON.stringify(value, null, 2);
  if (shape.kind === "boolean") return value === true ? "true" : value === false ? "false" : "";
  if (shape.kind === "number") return typeof value === "number" ? String(value) : JSON.stringify(value);
  return typeof value === "string" ? value : JSON.stringify(value);
}

/** The JSON value of an input (undefined = not set), or an error message. */
export function textToValue(shape: AttributeShape | null, text: string): { value?: unknown; error?: string } {
  if (text.trim() === "") return {};
  if (!shape) {
    try {
      return { value: JSON.parse(text) as unknown };
    } catch {
      return { error: "Not valid JSON." };
    }
  }
  switch (shape.kind) {
    case "boolean":
      return { value: text === "true" };
    case "number": {
      const n = Number(text);
      if (!Number.isFinite(n)) return { error: "Enter a number." };
      if (shape.integer && !Number.isInteger(n)) return { error: "Enter a whole number." };
      return { value: n };
    }
    default:
      return { value: text };
  }
}

/** First segment of a JSON pointer (`/tags/0` -> `tags`), unescaped (RFC 6901). */
export function pointerAttribute(pointer: string): string {
  const first = pointer.replace(/^\//, "").split("/")[0] ?? "";
  return first.replace(/~1/g, "/").replace(/~0/g, "~");
}

export function AttributeValueInput({
  definition,
  text,
  onChange,
  errors,
}: {
  definition: AttributeDefinition;
  text: string;
  onChange: (text: string) => void;
  errors?: FieldMessage[];
}) {
  const shape = attributeShape(definition.schema);
  const schema = definition.schema as unknown as Record<string, unknown>;
  const label = typeof schema.title === "string" && schema.title ? `${schema.title} (${definition.name})` : definition.name;
  const hint = [
    typeof schema.description === "string" ? schema.description : null,
    definition.required ? "Required." : null,
    definition.user_editable ? "The user can edit it." : null,
  ]
    .filter(Boolean)
    .join(" ");
  const id = `user-attr-${definition.name}`;
  const common = { id, label, hint: hint || undefined, errors, "data-testid": id };

  if (!shape) {
    return (
      <TextareaField
        {...common}
        rows={4}
        value={text}
        onChange={(e) => onChange(e.target.value)}
        optional={!definition.required}
        spellCheck={false}
      />
    );
  }
  switch (shape.kind) {
    case "enum":
      return (
        <SelectField
          {...common}
          value={text}
          onChange={(e) => onChange(e.target.value)}
          options={[{ value: "", label: "Not set" }, ...shape.options.map((o) => ({ value: o, label: o }))]}
        />
      );
    case "boolean":
      return (
        <SelectField
          {...common}
          value={text}
          onChange={(e) => onChange(e.target.value)}
          options={[
            { value: "", label: "Not set" },
            { value: "true", label: "Yes" },
            { value: "false", label: "No" },
          ]}
        />
      );
    case "number":
      return (
        <TextField
          {...common}
          type="number"
          step={shape.integer ? 1 : "any"}
          min={shape.min}
          max={shape.max}
          value={text}
          onChange={(e) => onChange(e.target.value)}
          optional={!definition.required}
        />
      );
    case "string":
      return (
        <TextField
          {...common}
          type={shape.input}
          minLength={shape.minLength}
          maxLength={shape.maxLength}
          value={text}
          onChange={(e) => onChange(e.target.value)}
          optional={!definition.required}
          autoComplete="off"
        />
      );
  }
}
