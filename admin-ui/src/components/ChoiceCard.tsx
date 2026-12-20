// A group of radio cards (app type, connection type, …): a fieldset with a legend, one native radio
// per card (visually hidden) so arrow keys move the choice and the form semantics stay native. The
// chosen card shows a strong border and a check mark (not colour alone). Usage:
//
//   <ChoiceCardGroup
//     legend="What are you building?"
//     name="app_type"
//     choices={[{ value: "web", title: "Web app", description: "…", icon: <Globe /> }, …]}
//     value={appType}
//     onChange={setAppType}
//   />
import { Check } from "lucide-react";
import { type ReactNode, useId } from "react";
import { cn } from "@/lib/utils";

export interface Choice<T extends string> {
  value: T;
  title: string;
  description?: ReactNode;
  /** Decorative icon shown before the title (rendered aria-hidden). */
  icon?: ReactNode;
  /** Shown after the title (e.g. an "Experimental" badge). */
  badge?: ReactNode;
  /** The choice cannot be picked; pass `describedBy` with the id of the note that says why. */
  disabled?: boolean;
  /** Extra id(s) for the radio's aria-describedby. */
  describedBy?: string;
  testId?: string;
}

interface ChoiceCardGroupProps<T extends string> {
  legend: string;
  /** Name of the radio inputs. */
  name: string;
  choices: readonly Choice<T>[];
  value: T;
  onChange: (next: T) => void;
  testId?: string;
}

export function ChoiceCardGroup<T extends string>({
  legend,
  name,
  choices,
  value,
  onChange,
  testId,
}: ChoiceCardGroupProps<T>) {
  const id = useId();
  return (
    <fieldset className="space-y-2" data-testid={testId}>
      <legend className="mb-2 text-base font-semibold">{legend}</legend>
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {choices.map((choice) => {
          const checked = choice.value === value;
          const descriptionId = choice.description ? `${id}-${choice.value}-description` : undefined;
          const describedBy = [descriptionId, choice.describedBy].filter(Boolean).join(" ") || undefined;
          return (
            <label
              key={choice.value}
              data-testid={choice.testId}
              className={cn(
                "relative flex gap-3 rounded-md border p-3 text-sm focus-within:ring-[3px] focus-within:ring-ring/50",
                choice.disabled ? "cursor-not-allowed opacity-70" : "cursor-pointer",
                checked ? "border-primary bg-muted" : "border-border",
                !checked && !choice.disabled && "hover:bg-muted/50",
              )}
            >
              {/* Visually hidden: the card is the control (border, check mark, focus ring), so the
                  radio carries no visible style of its own (form.tsx Radio is for visible radios). */}
              <input
                type="radio"
                name={name}
                value={choice.value}
                checked={checked}
                disabled={choice.disabled}
                onChange={() => onChange(choice.value)}
                className="sr-only"
                aria-describedby={describedBy}
              />
              <span className="min-w-0 flex-1 space-y-1 pr-5">
                <span className="flex items-center gap-2 font-medium">
                  {choice.icon && (
                    <span aria-hidden="true" className="flex [&_svg]:size-4">
                      {choice.icon}
                    </span>
                  )}
                  {choice.title}
                  {choice.badge}
                </span>
                {choice.description && (
                  <span id={descriptionId} className="text-muted-foreground block text-xs">
                    {choice.description}
                  </span>
                )}
              </span>
              {checked && <Check aria-hidden="true" className="text-link absolute top-3 right-3 size-4" />}
            </label>
          );
        })}
      </div>
    </fieldset>
  );
}
