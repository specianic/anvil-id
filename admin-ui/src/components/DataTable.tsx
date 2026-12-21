import { Link, useNavigate } from "@tanstack/react-router";
import { type ColumnDef, type RowData, tableFeatures, useTable } from "@tanstack/react-table";
import type { CellData, TableFeatures } from "@tanstack/table-core";
import { ChevronRight } from "lucide-react";
import { type MouseEvent, type ReactNode, useCallback, useState } from "react";
import { ProblemAlert } from "@/components/ProblemAlert";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCaption, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { cn } from "@/lib/utils";

/**
 * Paging, sorting and filtering happen on the server (cursor pagination), so the table needs only
 * the core features: no client-side row models.
 */
export const dataTableFeatures = tableFeatures({});
export type DataTableFeatures = typeof dataTableFeatures;

/**
 * What a column is on a phone card (below md, where rows are cards):
 * - `title`: the card's first line (font-medium, no label)
 * - `subtitle`: a muted line under the title (no label)
 * - `badge`: shown inline with the other badges on one line under the title block
 * - `field`: a label/value pair (the default)
 * - `hidden`: not on the card (the desktop table still shows it)
 * - `corner`: an action (one small button) pinned to the card's top-right corner, where the row
 *   chevron sits on linked lists; the card keeps room for it
 * Without any title column, the first column is the title. Cells whose value is empty (null,
 * undefined, "") are not rendered on cards, so no card shows or starts with "—".
 */
export type MobileRole = "title" | "subtitle" | "badge" | "hidden" | "field" | "corner";

// The column roles live in TanStack's own column meta (module augmentation): one mechanism, set
// per column as `meta: { mobile: "title", truncate: true }`.
declare module "@tanstack/table-core" {
  interface ColumnMeta<in out TFeatures extends TableFeatures, in out TData extends RowData, TValue extends CellData = CellData> {
    /** The column's role on a phone card (default `field`; see MobileRole). */
    mobile?: MobileRole;
    /**
     * Long values (URLs, ids): at desktop width the column takes the table's spare width and its
     * content is cut to one line with an ellipsis (the `max-width: 0` table-cell technique), so
     * the table never scrolls sideways. The column never gets narrower than TRUNCATE_MIN (10rem),
     * so a cut value still shows a readable part (the UX gate fails a cut cell that shows fewer
     * than 12 characters). A string value is wrapped and gets the full text as its
     * title; a custom cell (accessor not a string, e.g. the tenant list's issuer) cuts its own
     * element (`truncate`) and sets its own title.
     */
    truncate?: boolean;
    /** An action column (buttons): as wide as its content and never shrinks or wraps. */
    fit?: boolean;
  }
}

/**
 * Cursor stack for "Previous"/"Next" over the API's `after` cursors. `after` is the cursor of the
 * current page (undefined on the first page).
 */
export function useCursorPager() {
  const [stack, setStack] = useState<string[]>([]);
  const after = stack.at(-1);
  const next = useCallback((cursor: string) => setStack((s) => [...s, cursor]), []);
  const previous = useCallback(() => setStack((s) => s.slice(0, -1)), []);
  return { after, page: stack.length + 1, hasPrevious: stack.length > 0, next, previous };
}

export type CursorPager = ReturnType<typeof useCursorPager>;

/** Where a whole-row click goes (DataTable `rowLink`). */
export interface RowLink {
  /** Route path, e.g. "/t/$tenant/clients/$clientId". */
  to: string;
  params?: Record<string, string>;
  /** Accessible name of the trailing chevron link, e.g. "Open client Web app". */
  label: string;
}

interface DataTableProps<TData extends RowData> {
  /** Accessible name of the table (and of its scroll region). */
  caption: string;
  columns: ColumnDef<DataTableFeatures, TData, any>[];
  data: readonly TData[] | undefined;
  getRowId: (row: TData) => string;
  isPending: boolean;
  isFetching: boolean;
  error: unknown;
  /**
   * Shown when the list has no rows at all: an EmptyState with a title, one sentence and usually the
   * create action; it replaces the table. Every caller passes it. Pass `undefined` only while a filter
   * is active: a filtered list with no hits keeps the table and shows `emptyMessage`.
   */
  empty: ReactNode;
  /** The text of the empty-table row of a filtered list with no hits ("No results for this filter."). */
  emptyMessage?: string;
  pager: CursorPager;
  nextCursor: string | null | undefined;
  /**
   * Makes every row open a page: a click on a non-interactive part of the row navigates, and a
   * trailing chevron link (named `label`) is the keyboard and screen-reader path. Links inside cells
   * keep working.
   */
  rowLink?: (row: TData) => RowLink;
  /**
   * Plural noun of the "N <noun>" count shown instead of the pager when there is one page ("users",
   * "signing keys"); required so every list counts its own items, never "items".
   */
  itemNoun: string;
  /** data-* attributes of a row's <tr> (stable hooks for specs, e.g. { "data-kind": row.kind }). */
  rowAttributes?: (row: TData) => Record<`data-${string}`, string>;
}

/** The condition DataTable uses to replace the table with `empty`; routes use it to hide header create actions and search. */
export function listIsEmpty({
  data,
  isPending,
  pager,
  nextCursor,
}: {
  data: readonly unknown[] | undefined;
  isPending: boolean;
  pager: Pick<CursorPager, "hasPrevious">;
  nextCursor: string | null | undefined;
}): boolean {
  return !isPending && !pager.hasPrevious && !nextCursor && data !== undefined && data.length === 0;
}

/** Card layout classes per mobile role (below md the row is a wrapping flex box; order sorts it). */
const MOBILE_CELL: Record<MobileRole, string> = {
  title: "max-md:order-1 max-md:w-full max-md:py-0.5 max-md:font-medium",
  subtitle: "max-md:order-2 max-md:w-full max-md:py-0.5 max-md:text-muted-foreground",
  badge: "max-md:order-3 max-md:w-auto max-md:py-0.5",
  field: "max-md:order-4 max-md:w-full",
  hidden: "max-md:hidden",
  corner: "max-md:absolute max-md:top-1.5 max-md:right-1.5 max-md:p-0!",
};

/** The floor of a `truncate` column at desktop width (see ColumnMeta.truncate). */
const TRUNCATE_MIN = "md:min-w-40";

/** A cell value that is empty on a card (not rendered there). */
function isEmptyValue(value: unknown): boolean {
  return value === null || value === undefined || (typeof value === "string" && value.trim() === "");
}

/** Clicks on these (or inside them) are the element's own, not a row navigation. */
const INTERACTIVE = "a, button, input, select, textarea, label, summary, [role=button], [contenteditable=true]";

/** The singular of a plural noun: "deliveries" -> "delivery", "signing keys" -> "signing key". */
export function singularNoun(plural: string): string {
  if (/ies$/.test(plural)) return plural.replace(/ies$/, "y");
  return plural.replace(/s$/, "");
}

function countText(count: number, itemNoun: string): string {
  return `${count} ${count === 1 ? singularNoun(itemNoun) : itemNoun}`;
}

/** The text label of a column on phone cards: its header when that is a string. */
function columnLabel(header: unknown): string | undefined {
  return typeof header === "string" && header.trim() !== "" ? header : undefined;
}

export function DataTable<TData extends RowData>({
  caption,
  columns,
  data,
  getRowId,
  isPending,
  isFetching,
  error,
  empty,
  emptyMessage = "No results.",
  pager,
  nextCursor,
  rowLink,
  itemNoun,
  rowAttributes,
}: DataTableProps<TData>) {
  const navigate = useNavigate();
  const table = useTable({
    features: dataTableFeatures,
    columns,
    data: data ?? [],
    getRowId: (row) => getRowId(row),
  });

  if (error) return <ProblemAlert error={error} />;

  const rows = table.getRowModel().rows;
  const columnCount = table.getAllLeafColumns().length + (rowLink ? 1 : 0);
  const onlyPage = !pager.hasPrevious && !nextCursor;
  const showEmpty = empty !== undefined && empty !== null && listIsEmpty({ data, isPending, pager, nextCursor });
  const leafColumns = table.getAllLeafColumns();
  // Without an explicit title column, the first column is the card's title.
  const hasTitle = leafColumns.some((c) => c.columnDef.meta?.mobile === "title");
  const hasCorner = leafColumns.some((c) => c.columnDef.meta?.mobile === "corner");
  const roleOf = (columnId: string, index: number): MobileRole =>
    leafColumns.find((c) => c.id === columnId)?.columnDef.meta?.mobile ?? (!hasTitle && index === 0 ? "title" : "field");

  const onRowClick = (link: RowLink) => (event: MouseEvent<HTMLTableRowElement>) => {
    if (event.defaultPrevented || event.button !== 0) return;
    const target = event.target as Element | null;
    if (target?.closest(INTERACTIVE)) return;
    // Selecting text in a row is not a click on it.
    if (window.getSelection()?.toString()) return;
    void navigate({ to: link.to as never, params: link.params as never });
  };

  if (showEmpty) return <>{empty}</>;

  return (
    <div className="space-y-3">
      <div className="rounded-md border max-md:border-0">
        {/* aria-label names the table and makes its scroll container a focusable, named region
            (ui/table.tsx), so a wide table can be scrolled by keyboard. */}
        <Table aria-label={caption} aria-busy={isFetching} className="max-md:block">
          <TableCaption className="sr-only">{caption}</TableCaption>
          <TableHeader className="max-md:sr-only">
            {table.getHeaderGroups().map((group) => (
              <TableRow key={group.id}>
                {group.headers.map((header) => (
                  <TableHead
                    key={header.id}
                    scope="col"
                    className={cn(
                      header.column.columnDef.meta?.fit && "w-px whitespace-nowrap",
                      header.column.columnDef.meta?.truncate && cn("md:w-full", TRUNCATE_MIN),
                    )}
                  >
                    {header.isPlaceholder ? null : <table.FlexRender header={header} />}
                  </TableHead>
                ))}
                {rowLink && (
                  <TableHead scope="col" className="w-10 min-w-10">
                    <span className="sr-only">Open</span>
                  </TableHead>
                )}
              </TableRow>
            ))}
          </TableHeader>
          <TableBody className="max-md:block max-md:space-y-2">
            {isPending ? (
              [0, 1, 2].map((i) => (
                <TableRow key={`loading-${i}`} className="max-md:block">
                  <TableCell colSpan={columnCount} className="max-md:block">
                    <Skeleton className="h-5 w-full" />
                  </TableCell>
                </TableRow>
              ))
            ) : rows.length === 0 ? (
              <TableRow className="max-md:block">
                <TableCell colSpan={columnCount} className="text-muted-foreground h-20 text-center max-md:block">
                  {emptyMessage}
                </TableCell>
              </TableRow>
            ) : (
              rows.map((row) => {
                const link = rowLink?.(row.original);
                return (
                  <TableRow
                    key={row.id}
                    {...rowAttributes?.(row.original)}
                    onClick={link ? onRowClick(link) : undefined}
                    className={cn(
                      "max-md:relative max-md:flex max-md:flex-wrap max-md:items-center max-md:gap-x-2 max-md:rounded-md max-md:border max-md:p-2 max-md:last:border!",
                      (link || hasCorner) && "max-md:pr-10",
                      link && "hover:bg-muted cursor-pointer",
                    )}
                  >
                    {row.getAllCells().map((cell, index) => {
                      const meta = cell.column.columnDef.meta;
                      const role = roleOf(cell.column.id, index);
                      const value = cell.getValue();
                      const label = role === "field" ? columnLabel(cell.column.columnDef.header) : undefined;
                      const content = <table.FlexRender cell={cell} />;
                      return (
                        <TableCell
                          key={cell.id}
                          data-label={label}
                          data-mobile={role}
                          className={cn(
                            "max-md:min-w-0 max-md:px-1 max-md:py-1 max-md:whitespace-normal max-md:break-words",
                            MOBILE_CELL[role],
                            role === "field" && "max-md:flex max-md:gap-2",
                            label &&
                              "max-md:before:text-muted-foreground max-md:before:w-28 max-md:before:shrink-0 max-md:before:font-medium max-md:before:content-[attr(data-label)]",
                            // Display columns (no accessor) have no value to judge.
                            cell.column.accessorFn !== undefined && isEmptyValue(value) && "max-md:hidden",
                            meta?.fit && "w-px whitespace-nowrap",
                            meta?.truncate && cn("md:w-full md:max-w-0", TRUNCATE_MIN),
                          )}
                        >
                          {meta?.truncate && typeof value === "string" ? (
                            <div className="md:truncate" title={value}>
                              {content}
                            </div>
                          ) : (
                            content
                          )}
                        </TableCell>
                      );
                    })}
                    {link && (
                      <TableCell className="w-10 min-w-10 text-right max-md:absolute max-md:top-2 max-md:right-2 max-md:p-0">
                        <Link
                          to={link.to as never}
                          params={link.params as never}
                          aria-label={link.label}
                          className="text-muted-foreground hover:text-foreground inline-flex rounded-sm p-1 focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none"
                        >
                          <ChevronRight aria-hidden="true" className="size-4" />
                        </Link>
                      </TableCell>
                    )}
                  </TableRow>
                );
              })
            )}
          </TableBody>
        </Table>
      </div>
      {isPending && (
        <p role="status" className="sr-only">
          Loading…
        </p>
      )}
      {onlyPage ? (
        !isPending &&
        rows.length > 0 && (
          <p className="text-muted-foreground text-sm" data-testid="data-table-count">
            {countText(rows.length, itemNoun)}
          </p>
        )
      ) : (
        <nav aria-label={`${caption} pages`} className="flex items-center justify-end gap-2">
          <span className="text-muted-foreground mr-auto text-sm" aria-live="polite">
            Page {pager.page}
          </span>
          <Button variant="outline" size="sm" onClick={pager.previous} disabled={!pager.hasPrevious || isFetching}>
            Previous
          </Button>
          <Button
            variant="outline"
            size="sm"
            onClick={() => nextCursor && pager.next(nextCursor)}
            disabled={!nextCursor || isFetching}
          >
            Next
          </Button>
        </nav>
      )}
    </div>
  );
}
