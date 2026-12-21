// A page's secondary actions behind one disclosure button in the PageHeader action row (09.3-23:
// one placement rule; every page action is in the header, the primary ones as buttons, the
// secondary ones in this menu). A plain button with aria-expanded shows a list of links and buttons
// below it; it is a disclosure, not an ARIA menu, so Tab walks the entries. Escape closes it and
// returns focus to the button, a click outside closes it, and activating an entry closes it
// (entries call `close` from the render prop). Usage:
//
//   <OverflowMenu label="Import and export" testId="users-more-actions">
//     {(close) => (
//       <li><button type="button" className={menuItemClass} onClick={() => { close(); run(); }}>Export</button></li>
//     )}
//   </OverflowMenu>
import { Ellipsis } from "lucide-react";
import { type KeyboardEvent, type ReactNode, useCallback, useEffect, useId, useRef, useState } from "react";
import { Button } from "@/components/ui/button";

/** The class of an entry (link or button) of an OverflowMenu. */
export const menuItemClass =
  "hover:bg-accent focus-visible:bg-accent flex w-full items-center gap-2 rounded-sm px-3 py-2 text-left text-sm focus-visible:outline-none disabled:pointer-events-none disabled:opacity-50";

interface OverflowMenuProps {
  /** The button's visible label ("Import and export", "More actions"). */
  label: string;
  testId?: string;
  /** The entries (<li> elements); `close` closes the menu. */
  children: (close: () => void) => ReactNode;
}

export function OverflowMenu({ label, testId, children }: OverflowMenuProps) {
  const [open, setOpen] = useState(false);
  const menuId = useId();
  const rootRef = useRef<HTMLDivElement>(null);
  const buttonRef = useRef<HTMLButtonElement>(null);
  const close = useCallback(() => setOpen(false), []);

  useEffect(() => {
    if (!open) return;
    const onPointer = (e: PointerEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("pointerdown", onPointer);
    return () => document.removeEventListener("pointerdown", onPointer);
  }, [open]);

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.key === "Escape" && open) {
      e.stopPropagation();
      setOpen(false);
      buttonRef.current?.focus();
    }
  };

  return (
    <div ref={rootRef} className="relative" onKeyDown={onKeyDown}>
      <Button
        ref={buttonRef}
        type="button"
        variant="outline"
        size="sm"
        aria-expanded={open}
        aria-controls={menuId}
        onClick={() => setOpen((o) => !o)}
        data-testid={testId}
      >
        <Ellipsis aria-hidden="true" />
        {label}
      </Button>
      <div
        id={menuId}
        hidden={!open}
        className="bg-popover text-popover-foreground absolute right-0 z-20 mt-1 w-64 rounded-md border p-1 shadow-md max-md:left-0 max-md:right-auto"
      >
        <ul className="space-y-0.5">{children(close)}</ul>
      </div>
    </div>
  );
}
