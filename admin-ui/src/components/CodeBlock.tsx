// A multi-line snippet (environment variables, a config file, a curl command) with ONE Copy button
// that copies the whole snippet exactly, newlines included. Usage:
//
//   <CodeBlock label=".env" code={`ANVIL_ISSUER=${issuer}\nANVIL_CLIENT_ID=${id}`} />
//
// Copy behaviour matches CopyField: navigator.clipboard when available; otherwise (insecure context,
// denied permission) the code is selected so the admin can copy it by hand, and the live region
// says so. The <pre> scrolls horizontally inside a focusable, named region (axe
// scrollable-region-focusable).
import { Check, Copy } from "lucide-react";
import { useEffect, useId, useRef, useState } from "react";
import { Button } from "@/components/ui/button";

interface CodeBlockProps {
  /** Visible caption of the snippet; also names the scroll region and the Copy button. */
  label: string;
  code: string;
  testId?: string;
  /** Visible text of the Copy button (default "Copy"). */
  copyLabel?: string;
}

type CopyStatus = "idle" | "copied" | "selected";

const STATUS_TEXT: Record<CopyStatus, string> = {
  idle: "",
  copied: "Copied",
  selected: "Copying is not available here. The text is selected: press Ctrl+C (or Cmd+C) to copy it.",
};

export function CodeBlock({ label, code, testId, copyLabel = "Copy" }: CodeBlockProps) {
  const captionId = useId();
  const pre = useRef<HTMLPreElement>(null);
  const [status, setStatus] = useState<CopyStatus>("idle");

  useEffect(() => {
    if (status !== "copied") return;
    const timer = window.setTimeout(() => setStatus("idle"), 3000);
    return () => window.clearTimeout(timer);
  }, [status]);

  const selectAll = () => {
    const node = pre.current;
    const selection = window.getSelection();
    if (node && selection) {
      const range = document.createRange();
      range.selectNodeContents(node);
      selection.removeAllRanges();
      selection.addRange(range);
    }
    setStatus("selected");
  };

  const copy = async () => {
    if (!navigator.clipboard?.writeText) {
      selectAll();
      return;
    }
    try {
      await navigator.clipboard.writeText(code);
      setStatus("copied");
    } catch {
      selectAll();
    }
  };

  return (
    <figure className="space-y-1.5" data-testid={testId} aria-labelledby={captionId}>
      <div className="flex items-center justify-between gap-2">
        <figcaption id={captionId} className="text-sm font-medium">
          {label}
        </figcaption>
        <Button type="button" variant="outline" size="sm" onClick={() => void copy()} aria-label={`${copyLabel} ${label}`}>
          {status === "copied" ? <Check aria-hidden="true" /> : <Copy aria-hidden="true" />}
          {copyLabel}
        </Button>
      </div>
      <div
        role="region"
        aria-label={label}
        tabIndex={0}
        className="bg-muted overflow-x-auto rounded-md border focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none"
      >
        {/* The region above scrolls; the <pre> must not be a second (unfocusable) scroll container. */}
        <pre ref={pre} className="w-max min-w-full p-3 text-xs whitespace-pre">
          <code>{code}</code>
        </pre>
      </div>
      <p role="status" aria-live="polite" className="text-muted-foreground min-h-0 text-xs">
        {STATUS_TEXT[status]}
      </p>
    </figure>
  );
}
