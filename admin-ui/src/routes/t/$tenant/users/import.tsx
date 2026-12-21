// Import users with their existing password hashes (07-17 API, docs/IMPORT-EXPORT.md) in four
// steps: 1 download the template, 2 upload a file, 3 check it (a dry run: the server's report, nothing
// written), 4 import. Import is offered only after a check of the same file and options. One NDJSON
// batch per upload, checked here against the server's limits (1 MiB, 1,000 records) before it is
// sent. A CSV file is converted to NDJSON in the browser first (lib/csv.ts, C-M10) and goes to the
// same endpoint. The report lists every line's outcome and reason; it never contains a hash.
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Link, createFileRoute } from "@tanstack/react-router";
import { createColumnHelper } from "@tanstack/react-table";
import { type FormEvent, type ReactNode, useId, useState } from "react";
import { api, unwrap } from "@/api/client";
import type { components } from "@/api/schema";
import { FormActions } from "@/components/FormActions";
import { DataTable, type DataTableFeatures, useCursorPager } from "@/components/DataTable";
import { EmptyState } from "@/components/EmptyState";
import { PageHeader } from "@/components/PageHeader";
import { ProblemAlert } from "@/components/ProblemAlert";
import { CheckboxField, TextField, fileInputClass } from "@/components/form";
import { StatusBadge, type StatusTone } from "@/components/StatusBadge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { type CsvError, EXAMPLE_CSV, csvToNdjson, looksLikeCsv } from "@/lib/csv";
import { saveBlob } from "@/lib/export";
import { labelFor, useTenant } from "@/lib/tenant";

type ImportReportView = components["schemas"]["ImportReportView"];
type ImportRecordView = components["schemas"]["ImportRecordView"];
type ImportCountsView = components["schemas"]["ImportCountsView"];

/** Server limits (IMPORT_BODY_LIMIT and IMPORT_BATCH_MAX); the server enforces them too. */
const MAX_BYTES = 1024 * 1024;
const MAX_RECORDS = 1000;
/** A CSV file this large cannot convert into a 1 MiB batch; refuse it before reading. */
const MAX_CSV_BYTES = 4 * MAX_BYTES;

/** The import documentation (published docs site, docs/IMPORT-EXPORT.md). */
export const IMPORT_DOCS_URL = "https://specianic.github.io/anvil-id/IMPORT-EXPORT.html";

/** Count labels of a real import, and of a dry run (nothing was written: conditional wording). */
const COUNT_LABELS: readonly { key: keyof ImportCountsView; label: string; dryRun: string }[] = [
  { key: "created", label: "Created", dryRun: "Would create" },
  { key: "updated", label: "Updated", dryRun: "Would update" },
  { key: "unchanged", label: "Skipped (unchanged)", dryRun: "Would skip (unchanged)" },
  { key: "conflict", label: "Conflict", dryRun: "Conflict" },
  { key: "rejected", label: "Rejected", dryRun: "Rejected" },
  { key: "weak", label: "Weak hashes", dryRun: "Weak hashes" },
];

/** Outcome badge text per record, real run and dry run. */
const OUTCOME_LABELS: Record<string, { label: string; dryRun: string }> = {
  created: { label: "Created", dryRun: "Would create" },
  updated: { label: "Updated", dryRun: "Would update" },
  unchanged: { label: "Skipped", dryRun: "Would skip" },
  conflict: { label: "Conflict", dryRun: "Conflict" },
  rejected: { label: "Rejected", dryRun: "Rejected" },
};

function outcomeLabel(outcome: string, dryRun: boolean): string {
  const labels = OUTCOME_LABELS[outcome];
  if (!labels) return outcome;
  return dryRun ? labels.dryRun : labels.label;
}

const REASON_TEXT: Record<string, string> = {
  invalid_email: "The email address is invalid.",
  invalid_record: "The line is not a valid user record.",
  unknown_scheme: "The password hash scheme is not supported.",
  weak_parameters: "The hash parameters are below the import floors.",
  over_cap: "The hash parameters are above the server's cost caps.",
  refused_variant: "This hash variant is refused.",
  unknown_profile: "The Firebase hash profile does not exist in this tenant.",
  id_conflict: "The user id is already used by another user.",
};

/** Non-blank lines (the server counts records the same way). */
function countRecords(text: string): number {
  let n = 0;
  for (const line of text.split("\n")) if (line.trim() !== "") n += 1;
  return n;
}

interface Upload {
  name: string;
  /** The NDJSON body (converted when the file was CSV). */
  text: string;
  records: number;
  /** CSV files: the CSV line of each record (index 0 = record line 1). */
  sourceLines?: number[];
}

function outcomeTone(outcome: string): StatusTone {
  if (outcome === "rejected") return "danger";
  if (outcome === "conflict") return "warning";
  if (outcome === "created" || outcome === "updated") return "success";
  return "neutral";
}

const recordCol = createColumnHelper<DataTableFeatures, ImportRecordView>();

function recordColumns(tenant: string, dryRun: boolean, sourceLines?: number[]) {
  return recordCol.columns([
    recordCol.accessor("line", { header: "Line" }),
    ...(sourceLines
      ? [recordCol.display({ id: "source", header: "CSV line", cell: (info) => sourceLines[info.row.original.line - 1] ?? "—" })]
      : []),
    recordCol.accessor("outcome", {
      header: "Outcome",
      cell: (info) => <StatusBadge tone={outcomeTone(info.getValue())}>{outcomeLabel(info.getValue(), dryRun)}</StatusBadge>,
    }),
    recordCol.accessor("reason", {
      header: "Reason",
      cell: (info) => {
        const reason = info.getValue();
        return reason ? (
          <>
            <code className="text-xs">{reason}</code>{" "}
            <span className="text-muted-foreground text-xs">{REASON_TEXT[reason] ?? ""}</span>
          </>
        ) : (
          "—"
        );
      },
    }),
    recordCol.accessor("weak", { header: "Weak hash", cell: (info) => (info.getValue() ? "Weak" : "—") }),
    recordCol.accessor("user_id", {
      header: "User",
      cell: (info) => {
        const userId = info.getValue();
        if (userId && !dryRun) {
          return (
            <Link to="/t/$tenant/users/$userId" params={{ tenant, userId }} className="underline underline-offset-4">
              <code className="text-xs">{userId}</code>
            </Link>
          );
        }
        return userId ? <code className="text-xs">{userId}</code> : "—";
      },
    }),
  ]);
}

function Report({ report, tenant, sourceLines }: { report: ImportReportView; tenant: string; sourceLines?: number[] }) {
  const pager = useCursorPager();
  return (
    <Card data-testid="import-report" data-dry-run={report.dry_run ? "true" : "false"}>
      <CardHeader>
        <CardTitle>
          <h2>{report.dry_run ? "Dry run report (nothing was written)" : "Import report"}</h2>
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <dl className="grid grid-cols-2 gap-2 sm:grid-cols-6">
          {COUNT_LABELS.map(({ key, label, dryRun }) => (
            <div key={key} className="rounded-md border p-2">
              <dt className="text-muted-foreground text-xs">{report.dry_run ? dryRun : label}</dt>
              <dd className="text-lg font-semibold" data-testid={`import-count-${key}`}>
                {report.counts[key]}
              </dd>
            </div>
          ))}
        </dl>
        {report.counts.weak > 0 && (
          <p className="text-muted-foreground text-sm">
            Weak hashes are accepted but below today's recommended parameters; each is replaced by an Argon2id hash at
            the user's first sign-in.
          </p>
        )}
        <DataTable
          caption="Records by line"
          columns={recordColumns(tenant, report.dry_run, sourceLines)}
          data={report.records}
          getRowId={(r) => String(r.line)}
          rowAttributes={(r) => ({
            "data-testid": "import-row",
            "data-line": String(r.line),
            "data-outcome": r.outcome,
            "data-reason": r.reason ?? "",
            "data-weak": r.weak ? "true" : "false",
          })}
          isPending={false}
          isFetching={false}
          error={null}
          empty={
            <EmptyState title="The file holds no records" testId="import-no-records">
              Each line of the file is one user record.
            </EmptyState>
          }
          pager={pager}
          nextCursor={null}
          itemNoun="records"
        />
      </CardContent>
    </Card>
  );
}

/** One numbered step of the import. */
function Step({ n, title, children, testId }: { n: number; title: string; children: ReactNode; testId?: string }) {
  return (
    <li className="space-y-3 rounded-md border p-4" data-testid={testId}>
      <h2 className="flex items-center gap-2 text-base font-semibold">
        <span
          aria-hidden="true"
          className="bg-primary text-primary-foreground flex size-6 shrink-0 items-center justify-center rounded-full text-xs"
        >
          {n}
        </span>
        <span>
          <span className="sr-only">Step {n}: </span>
          {title}
        </span>
      </h2>
      {children}
    </li>
  );
}

function ImportUsersPage() {
  const tenant = useTenant();
  const queryClient = useQueryClient();
  const fileId = useId();
  const [upload, setUpload] = useState<Upload | null>(null);
  const [fileError, setFileError] = useState<string | null>(null);
  const [csvErrors, setCsvErrors] = useState<CsvError[]>([]);
  const [update, setUpdate] = useState(false);
  const [source, setSource] = useState("");

  const post = async (args: { text: string; dryRun: boolean; update: boolean; source: string }) =>
    unwrap(
      await api.POST("/api/admin/v1/tenants/{slug}/users/import", {
        params: {
          path: { slug: tenant },
          query: {
            ...(args.dryRun ? { dry_run: true } : {}),
            ...(args.update ? { update: true } : {}),
            ...(args.source ? { source: args.source } : {}),
          },
        },
        body: args.text,
        // The body is the NDJSON file as is (openapi-fetch would JSON-encode it otherwise).
        bodySerializer: (body: string) => body,
        headers: { "Content-Type": "application/x-ndjson" },
      }),
    );

  // Step 3: the dry run. Step 4: the real import, after a check of the same file and options.
  const check = useMutation({ mutationFn: (args: { text: string; update: boolean; source: string }) => post({ ...args, dryRun: true }) });
  const commit = useMutation({
    mutationFn: (args: { text: string; update: boolean; source: string }) => post({ ...args, dryRun: false }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["users", tenant] });
    },
  });

  const resetRuns = () => {
    check.reset();
    commit.reset();
  };

  const tooManyRecords = (records: number) =>
    `The file holds ${records.toLocaleString()} records; one import holds at most 1,000. Split it into several files.`;

  const chooseFile = async (file: File | undefined) => {
    resetRuns();
    setUpload(null);
    setFileError(null);
    setCsvErrors([]);
    if (!file) return;
    const csvByName = file.name.toLowerCase().endsWith(".csv");
    if (file.size > (csvByName ? MAX_CSV_BYTES : MAX_BYTES)) {
      setFileError(`The file is ${file.size.toLocaleString()} bytes; one import holds at most 1 MiB. Split it into several files.`);
      return;
    }
    const text = await file.text();
    if (looksLikeCsv(file.name, text)) {
      const converted = csvToNdjson(text);
      if ("errors" in converted) {
        setCsvErrors(converted.errors);
        setFileError("The CSV file could not be converted. Fix the lines below and choose the file again; nothing was uploaded.");
        return;
      }
      if (converted.records > MAX_RECORDS) {
        setFileError(tooManyRecords(converted.records));
        return;
      }
      const bytes = new Blob([converted.ndjson]).size;
      if (bytes > MAX_BYTES) {
        setFileError(`Converted to JSON Lines the file is ${bytes.toLocaleString()} bytes; one import holds at most 1 MiB. Split it into several files.`);
        return;
      }
      setUpload({ name: file.name, text: converted.ndjson, records: converted.records, sourceLines: converted.sourceLines });
      return;
    }
    const records = countRecords(text);
    if (records > MAX_RECORDS) {
      setFileError(tooManyRecords(records));
      return;
    }
    setUpload({ name: file.name, text, records });
  };

  const downloadExample = () => saveBlob(new Blob([EXAMPLE_CSV], { type: "text/csv" }), "users-example.csv");

  const args = () => ({ text: upload?.text ?? "", update, source: source.trim() });

  const submitCheck = (e: FormEvent) => {
    e.preventDefault();
    if (!upload) {
      setFileError("Choose a CSV or JSON Lines file first.");
      return;
    }
    commit.reset();
    check.mutate(args());
  };

  const checked = check.isSuccess;
  const imported = commit.isSuccess;
  const report = commit.data ?? check.data;
  const fileHintId = `${fileId}-hint`;
  const fileErrorId = `${fileId}-error`;
  const importHintId = `${fileId}-import-hint`;

  return (
    <section className="space-y-4">
      <PageHeader
        title="Import users"
        tenant={tenant}
        crumbs={[{ label: labelFor("/t/$tenant/users", tenant), to: "/t/$tenant/users", params: { tenant } }, { label: "Import users" }]}
        description={
          <>
            Upload users, optionally with their existing password hashes, as CSV or JSON Lines. Users sign in with their old
            passwords; each hash is replaced by an Argon2id hash at the first sign-in. Firebase hashes need a{" "}
            <Link to="/t/$tenant/password-profiles" params={{ tenant }} className="text-link underline underline-offset-4">
              password import profile
            </Link>
            .
          </>
        }
      />
      <form onSubmit={submitCheck} noValidate aria-label="Import users" data-testid="import-form">
        <ol className="space-y-4" aria-label="Import steps">
          <Step n={1} title="Download the template" testId="import-step-template">
            <p className="text-muted-foreground text-sm">
              A CSV file with a header row naming the fields, or JSON Lines with one user per line. Start from the example or
              read the format.
            </p>
            <div className="flex flex-wrap items-center gap-3 text-sm">
              <Button type="button" variant="outline" size="sm" onClick={downloadExample} data-testid="import-example">
                Download example CSV
              </Button>
              <a
                href={IMPORT_DOCS_URL}
                target="_blank"
                rel="noreferrer"
                className="text-link underline underline-offset-4"
                data-testid="import-docs-link"
              >
                Import file format (documentation)
              </a>
            </div>
          </Step>
          <Step n={2} title="Upload your file" testId="import-step-upload">
            <div className="space-y-4">
              <div className="space-y-1.5">
                <label htmlFor={fileId} className="block text-sm font-medium">
                  CSV or JSON Lines file
                </label>
                <input
                  id={fileId}
                  type="file"
                  accept=".csv,.ndjson,.jsonl,text/csv,application/x-ndjson,text/plain"
                  className={fileInputClass}
                  aria-describedby={fileError ? `${fileHintId} ${fileErrorId}` : fileHintId}
                  aria-invalid={fileError ? true : undefined}
                  onChange={(e) => void chooseFile(e.target.files?.[0])}
                  data-testid="import-file"
                />
                <p id={fileHintId} className="text-muted-foreground text-xs">
                  JSON Lines: one JSON record per line (NDJSON, .ndjson or .jsonl). At most 1 MiB (after conversion from CSV) and 1,000 records per file. CSV columns: email (required),
                  email_verified, id, claims.name and other standard claims, attributes.&lt;name&gt;, password.scheme,
                  password.hash and the other password fields.
                </p>
                {fileError && (
                  <div id={fileErrorId} className="text-destructive space-y-1 text-sm" data-testid="import-file-error">
                    <p>{fileError}</p>
                    {csvErrors.length > 0 && (
                      <ul className="list-disc pl-5" data-testid="import-csv-errors">
                        {csvErrors.map((e) => (
                          <li key={`${e.line}:${e.message}`} data-line={e.line}>
                            Line {e.line}: {e.message}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                )}
                {upload && (
                  <p className="text-sm" data-testid="import-file-summary">
                    {upload.name}: {upload.records} {upload.records === 1 ? "record" : "records"}
                    {upload.sourceLines ? " (converted from CSV)" : ""}.
                  </p>
                )}
              </div>
              <CheckboxField
                label="Update existing users"
                hint="Users that already exist (same email) with different data are overwritten instead of reported as conflicts."
                checked={update}
                onChange={(e) => {
                  setUpdate(e.target.checked);
                  resetRuns();
                }}
                data-testid="import-update"
              />
              <TextField
                label="Source label"
                optional
                value={source}
                maxLength={64}
                onChange={(e) => setSource(e.target.value)}
                hint="Names the source system in the audit log, for example auth0 or firebase."
                autoComplete="off"
                data-testid="import-source"
              />
            </div>
          </Step>
          <Step n={3} title="Check the file" testId="import-step-check">
            <p className="text-muted-foreground text-sm">
              The server checks every record and reports what an import would do. Nothing is created or changed.
            </p>
            {check.error ? <ProblemAlert error={check.error} /> : null}
            <FormActions
              submitLabel="Check file"
              pending={check.isPending}
              disabled={!upload || commit.isPending}
              cancel={{ to: "/t/$tenant/users", params: { tenant } }}
              testId="import-check"
            />
          </Step>
          <Step n={4} title="Import" testId="import-step-import">
            <p id={importHintId} className="text-muted-foreground text-sm">
              {imported
                ? "Imported. Choose another file to import more users."
                : checked
                  ? "Creates (and with “Update existing users”, updates) the users the check reported."
                  : "Check the file first; the import runs on the checked file and options."}
            </p>
            {commit.error ? <ProblemAlert error={commit.error} /> : null}
            <Button
              type="button"
              disabled={!upload || !checked || imported || commit.isPending || check.isPending}
              aria-busy={commit.isPending || undefined}
              aria-describedby={importHintId}
              onClick={() => commit.mutate(args())}
              data-testid="import-submit"
            >
              Import users
            </Button>
          </Step>
        </ol>
      </form>
      {report ? <Report report={report} tenant={tenant} sourceLines={upload?.sourceLines} /> : null}
    </section>
  );
}

export const Route = createFileRoute("/t/$tenant/users/import")({ component: ImportUsersPage });
