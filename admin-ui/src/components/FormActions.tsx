// The action row at the end of a console form: primary submit, optional Cancel (a link back or a
// button), and the save feedback in a live region. Stacks on a phone. Usage:
//
//   <FormActions
//     submitLabel="Save changes"
//     pending={mutation.isPending}
//     cancel={{ to: "/t/$tenant/clients", params: { tenant } }}
//     status={{ message: saved ? "Saved." : null }}
//     testId="client-save"
//   />
import { Link } from "@tanstack/react-router";
import { StatusMessage } from "@/components/form";
import { Button } from "@/components/ui/button";

type Cancel = { to: string; params?: Record<string, string> } | { onClick: () => void };

interface FormActionsProps {
  submitLabel: string;
  pending?: boolean;
  disabled?: boolean;
  cancel?: Cancel;
  /** Save feedback, rendered with StatusMessage. */
  status?: { message: string | null; tone?: "success" | "error" };
  /** data-testid of the submit button. */
  testId?: string;
  /** id of a hint that explains the submit button (e.g. why it is disabled): its aria-describedby. */
  describedBy?: string;
}

export function FormActions({ submitLabel, pending, disabled, cancel, status, testId, describedBy }: FormActionsProps) {
  return (
    <div className="space-y-3">
      <div className="flex flex-col-reverse gap-2 sm:flex-row sm:items-center">
        {cancel &&
          ("onClick" in cancel ? (
            <Button type="button" variant="outline" onClick={cancel.onClick} className="sm:order-2">
              Cancel
            </Button>
          ) : (
            <Button asChild variant="outline" className="sm:order-2">
              {/* Cancel targets are route paths supplied by the page. */}
              <Link to={cancel.to as never} params={cancel.params as never}>
                Cancel
              </Link>
            </Button>
          ))}
        {/* The label stays the same while pending so the button's accessible name is stable. */}
        <Button
          type="submit"
          disabled={disabled || pending}
          aria-busy={pending || undefined}
          aria-describedby={describedBy}
          data-testid={testId}
          className="sm:order-1"
        >
          {submitLabel}
        </Button>
      </div>
      {status && <StatusMessage message={status.message} tone={status.tone} />}
    </div>
  );
}
