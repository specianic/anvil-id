// What a list shows when it has no rows yet: a title, one sentence on what the list is for and the
// action that creates the first entry. DataTable renders it through its `empty` prop. Usage:
//
//   <EmptyState title="No clients yet" action={<Button asChild><Link …>Create client</Link></Button>}>
//     Clients are the applications that sign users in through this tenant.
//   </EmptyState>
import type { ReactNode } from "react";

interface EmptyStateProps {
  title: string;
  /** One sentence explaining the list. */
  children?: ReactNode;
  /** The call to action (usually the page's primary button). */
  action?: ReactNode;
  testId?: string;
}

export function EmptyState({ title, children, action, testId }: EmptyStateProps) {
  return (
    <div
      className="flex flex-col items-center gap-2 rounded-md border border-dashed px-4 py-8 text-center"
      data-testid={testId}
    >
      <h2 className="text-base font-semibold">{title}</h2>
      {children && <p className="text-muted-foreground max-w-prose text-sm">{children}</p>}
      {action && <div className="mt-2 flex flex-wrap justify-center gap-2">{action}</div>}
    </div>
  );
}
