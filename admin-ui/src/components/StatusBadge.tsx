// The one status pill of the console (Active, Blocked, Pending, Expired, …). The caller supplies the
// Title Case text; the tone picks the colour. Usage:
//
//   <StatusBadge tone="success">Active</StatusBadge>
import type { ReactNode } from "react";
import { Badge } from "@/components/ui/badge";

export type StatusTone = "success" | "warning" | "danger" | "neutral" | "info";

interface StatusBadgeProps {
  tone: StatusTone;
  children: ReactNode;
  title?: string;
}

export function StatusBadge({ tone, children, title }: StatusBadgeProps) {
  return (
    <Badge variant={tone} title={title} data-tone={tone}>
      {children}
    </Badge>
  );
}
