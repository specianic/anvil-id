// What a list shows when it has no rows yet: a title, one sentence on what the list is for and,
// when the list can be filled from here, the action that creates the first entry. DataTable renders
// it through its `empty` prop. Usage:
//
//   <EmptyState title="No roles yet" testId="roles-empty"
//     action={{ label: "Create role", to: "/t/$tenant/roles/new", params: { tenant }, testId: "new-role-empty" }}>
//     Roles group permissions …
//   </EmptyState>
//
// The one empty-state rule (09.3-19, N9):
// - The action is data; EmptyState renders it as the page's one primary Button with the Plus icon.
//   Lists that are not filled from the console (audit events, sessions, deliveries, a filtered
//   view) pass no action.
// - While the list is empty (DataTable listIsEmpty) the page shows no second create button and no
//   search or filter controls: the empty state is the only way forward. The UX gate checks this on
//   every console stop that shows an EmptyState (lib/ux-gate.ts `empty`).
// - Create wording: a control that opens a create flow reads "Create <noun>" with the Plus icon,
//   in the empty state and in the page header alike. Actions that add people keep their verb
//   ("Add administrator", "Add member", "Invite"). The create page (or dialog) it opens has the
//   same words as its title ("Create role" opens "Create role", 09.3-23).
import { Link } from "@tanstack/react-router";
import { Plus } from "lucide-react";
import type { ReactNode } from "react";
import { Button } from "@/components/ui/button";

/** The create action of an empty list: a route link or a button (e.g. one that opens a dialog). */
export type EmptyAction =
  | { label: string; to: string; params?: Record<string, string>; testId?: string }
  | { label: string; onClick: () => void; testId?: string };

interface EmptyStateProps {
  title: string;
  /** One sentence explaining the list. */
  children?: ReactNode;
  /** The create action (rendered as the primary button with the Plus icon). */
  action?: EmptyAction;
  testId?: string;
}

export function EmptyState({ title, children, action, testId }: EmptyStateProps) {
  return (
    <div
      className="flex flex-col items-center gap-2 rounded-md border border-dashed px-4 py-8 text-center"
      data-testid={testId}
      data-empty-state=""
    >
      <h2 className="text-base font-semibold">{title}</h2>
      {children && <p className="text-muted-foreground max-w-prose text-sm">{children}</p>}
      {action && (
        <div className="mt-2">
          {"to" in action ? (
            <Button asChild size="sm">
              {/* Route paths come from the caller; the typed route union cannot express a generic one. */}
              <Link to={action.to as never} params={action.params as never} data-testid={action.testId}>
                <Plus aria-hidden="true" />
                {action.label}
              </Link>
            </Button>
          ) : (
            <Button size="sm" onClick={action.onClick} data-testid={action.testId}>
              <Plus aria-hidden="true" />
              {action.label}
            </Button>
          )}
        </div>
      )}
    </div>
  );
}
