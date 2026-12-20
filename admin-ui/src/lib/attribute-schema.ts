// The attribute type picker <-> JSON Schema mapping (09.3-08). Each type generates exactly one of the
// shapes the account page renders as a form input (crates/anvil-web/src/ui/account_attributes.rs,
// "Form shapes"):
//
// | Type          | Schema                                         |
// |---------------|------------------------------------------------|
// | text          | string (+ minLength, maxLength)                 |
// | email         | string, format email (+ minLength, maxLength)   |
// | url           | string, format uri (+ minLength, maxLength)     |
// | date          | string, format date                             |
// | number        | number (+ minimum, maximum)                     |
// | integer       | integer (+ minimum, maximum)                    |
// | boolean       | boolean                                         |
// | choice        | string + enum (the choices)                     |
//
// Every type may carry a `title`: the attribute's label. The account page shows it as the field
// label (account_attributes.rs), so it is the "Label" field of the picker, not a custom keyword.
// `schemaFor(type, opts, label)` adds `title` when the label is not empty.
//
// `typeOf` is the inverse: it takes a non-empty string `title` as the label, then maps the rest of
// the schema back to a type only when `schemaFor` regenerates that exact schema, so switching
// between the picker and "Edit as JSON Schema" never drops a keyword. Anything else (patterns,
// descriptions, nested types, a non-string title, ...) is null: "Custom (JSON Schema)".

export type AttributeType = "text" | "email" | "url" | "date" | "number" | "integer" | "boolean" | "choice";

export interface TypeOptions {
  minLength?: number;
  maxLength?: number;
  minimum?: number;
  maximum?: number;
  choices?: string[];
}

export const ATTRIBUTE_TYPES: readonly { value: AttributeType; label: string; description: string }[] = [
  { value: "text", label: "Text", description: "A line of text." },
  { value: "email", label: "Email", description: "An email address." },
  { value: "url", label: "URL", description: "A web address." },
  { value: "date", label: "Date", description: "A calendar date (YYYY-MM-DD)." },
  { value: "number", label: "Number", description: "Any number, decimals allowed." },
  { value: "integer", label: "Whole number", description: "A number without decimals." },
  { value: "boolean", label: "Yes/No", description: "A checkbox." },
  { value: "choice", label: "Choice", description: "One of a fixed list of values." },
];

const STRING_FORMAT: Partial<Record<AttributeType, string>> = { email: "email", url: "uri", date: "date" };

/** Types with length bounds, and types with value bounds. */
export function hasLengthOptions(type: AttributeType): boolean {
  return type === "text" || type === "email" || type === "url";
}
export function hasRangeOptions(type: AttributeType): boolean {
  return type === "number" || type === "integer";
}

function defined<T>(value: T | undefined): value is T {
  return value !== undefined;
}

/**
 * The JSON Schema of a picked type, with `title` set to the label when the label is not empty
 * (surrounding whitespace trimmed). Options that do not apply to the type are ignored.
 */
export function schemaFor(type: AttributeType, opts: TypeOptions, label?: string): Record<string, unknown> {
  const title = label?.trim();
  const schema = typeSchema(type, opts);
  return title ? { type: schema.type, title, ...schema } : schema;
}

function typeSchema(type: AttributeType, opts: TypeOptions): Record<string, unknown> {
  switch (type) {
    case "boolean":
      return { type: "boolean" };
    case "choice":
      return { type: "string", enum: [...(opts.choices ?? [])] };
    case "number":
    case "integer":
      return {
        type,
        ...(defined(opts.minimum) ? { minimum: opts.minimum } : {}),
        ...(defined(opts.maximum) ? { maximum: opts.maximum } : {}),
      };
    case "date":
      return { type: "string", format: "date" };
    case "text":
    case "email":
    case "url": {
      const format = STRING_FORMAT[type];
      return {
        type: "string",
        ...(format ? { format } : {}),
        ...(defined(opts.minLength) ? { minLength: opts.minLength } : {}),
        ...(defined(opts.maxLength) ? { maxLength: opts.maxLength } : {}),
      };
    }
  }
}

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function finite(v: unknown): number | undefined {
  return typeof v === "number" && Number.isFinite(v) ? v : undefined;
}

/** Order-insensitive deep equality of JSON values (object key order does not matter). */
function sameJson(a: unknown, b: unknown): boolean {
  if (Array.isArray(a) || Array.isArray(b)) {
    return Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((v, i) => sameJson(v, b[i]));
  }
  if (isObject(a) && isObject(b)) {
    const ka = Object.keys(a);
    const kb = Object.keys(b);
    return ka.length === kb.length && ka.every((k) => k in b && sameJson(a[k], b[k]));
  }
  return a === b;
}

/** The candidate type of a schema, before the exact round-trip check. */
function candidate(schema: Record<string, unknown>): { type: AttributeType; opts: TypeOptions } | null {
  const opts: TypeOptions = {
    minLength: finite(schema.minLength),
    maxLength: finite(schema.maxLength),
    minimum: finite(schema.minimum),
    maximum: finite(schema.maximum),
  };
  switch (schema.type) {
    case "boolean":
      return { type: "boolean", opts: {} };
    case "number":
    case "integer":
      return { type: schema.type, opts: { minimum: opts.minimum, maximum: opts.maximum } };
    case "string": {
      if ("enum" in schema) {
        const choices = schema.enum;
        if (!Array.isArray(choices) || !choices.every((c) => typeof c === "string")) return null;
        return { type: "choice", opts: { choices: choices as string[] } };
      }
      const lengths = { minLength: opts.minLength, maxLength: opts.maxLength };
      switch (schema.format) {
        case undefined:
          return { type: "text", opts: lengths };
        case "email":
          return { type: "email", opts: lengths };
        case "uri":
          return { type: "url", opts: lengths };
        case "date":
          return { type: "date", opts: {} };
        default:
          return null;
      }
    }
    default:
      return null;
  }
}

/**
 * The picker type of a schema, or null when the picker cannot express it exactly (then it is
 * edited only under "Edit as JSON Schema").
 */
export function typeOf(schema: unknown): { type: AttributeType; opts: TypeOptions; label: string } | null {
  if (!isObject(schema)) return null;
  // A non-empty string title is the label; anything else under `title` stays in the comparison
  // (and makes the schema Custom), so it is never dropped.
  const { title, ...rest } = schema;
  const labelled = typeof title === "string" && title.trim() !== "" && title === title.trim();
  const body = labelled ? rest : schema;
  const found = candidate(body);
  if (!found) return null;
  if (!sameJson(typeSchema(found.type, found.opts), body)) return null;
  return { ...found, label: labelled ? title : "" };
}
