// The signed-in administrator's account menu in the console header (audit B1): a disclosure button
// showing the admin's email that opens a short list, "Your account" and "Security" (the admin's
// own account pages in the system tenant, server-rendered outside the /console basepath, so plain
// <a href>) and "Sign out". A disclosure, not an ARIA menu: Tab walks the entries, Escape closes
// the list and returns focus to the button, a click outside or focus leaving the list closes it.
// Positioned with classes only (CSP style-src 'self': no inline styles, no Radix popover).
import { ChevronDown } from "lucide-react";
import { useEffect, useId, useRef, useState } from "react";
import { Button } from "@/components/ui/button";

/** The admin's own account pages (the system tenant's account area). */
export const ACCOUNT_LINKS = [
  { href: "/t/system/ui/account/", label: "Your account" },
  { href: "/t/system/ui/account/security", label: "Security" },
] as const;

const focusRing = "focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none";
export const accountLinkClass = `hover:bg-accent block rounded-md px-3 py-2 text-sm ${focusRing}`;

export function AccountMenu({ label, onSignOut }: { label: string; onSignOut: () => void }) {
  const [open, setOpen] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const listId = useId();

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (e: PointerEvent) => {
      if (!root.current?.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("pointerdown", onPointerDown);
    return () => document.removeEventListener("pointerdown", onPointerDown);
  }, [open]);

  return (
    <div
      ref={root}
      className="relative"
      onKeyDown={(e) => {
        if (e.key === "Escape" && open) {
          e.stopPropagation();
          setOpen(false);
          trigger.current?.focus();
        }
      }}
      onBlur={(e) => {
        // Focus moved out of the trigger and the list (Tab past the last entry): close.
        if (open && !root.current?.contains(e.relatedTarget as Node | null)) setOpen(false);
      }}
    >
      <Button
        ref={trigger}
        variant="ghost"
        size="sm"
        className="max-w-72"
        aria-expanded={open}
        aria-controls={listId}
        data-testid="console-admin"
        title={label}
        onClick={() => setOpen((o) => !o)}
      >
        <span className="truncate">{label}</span>
        <ChevronDown aria-hidden="true" />
      </Button>
      {open && (
        <ul
          id={listId}
          aria-label="Account"
          className="bg-popover text-popover-foreground absolute top-full right-0 z-50 mt-1 w-56 space-y-0.5 rounded-md border p-1 shadow-md"
        >
          {ACCOUNT_LINKS.map((link) => (
            <li key={link.href}>
              <a href={link.href} className={accountLinkClass}>
                {link.label}
              </a>
            </li>
          ))}
          <li className="border-t pt-1">
            <button
              type="button"
              className={`${accountLinkClass} w-full text-left`}
              onClick={() => {
                setOpen(false);
                onSignOut();
              }}
            >
              Sign out
            </button>
          </li>
        </ul>
      )}
    </div>
  );
}
