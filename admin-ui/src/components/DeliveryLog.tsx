// Delivery log of one webhook endpoint (newest first, cursor pages) with redelivery. Refreshes on
// its own while a delivery is pending, so a test send shows its outcome without a reload.
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createColumnHelper } from "@tanstack/react-table";
import { useMemo, useState } from "react";
import { api, unwrap } from "@/api/client";
import type { components } from "@/api/schema";
import { DataTable, type DataTableFeatures, useCursorPager } from "@/components/DataTable";
import { ProblemAlert } from "@/components/ProblemAlert";
import { EmptyState } from "@/components/EmptyState";
import { StatusBadge, type StatusTone } from "@/components/StatusBadge";
import { StatusMessage } from "@/components/form";
import { Button } from "@/components/ui/button";
import { formatDateTime } from "@/lib/format";

type Delivery = components["schemas"]["WebhookDeliveryDto"];
type DeliveryStatus = components["schemas"]["DeliveryStatus"];

const PAGE_SIZE = 25;
const PENDING_REFRESH_MS = 2_000;

const STATUS_LABELS: Record<DeliveryStatus, string> = {
  pending: "Pending",
  delivered: "Delivered",
  failed: "Failed",
};

const STATUS_TONES: Record<DeliveryStatus, StatusTone> = {
  pending: "warning",
  delivered: "success",
  failed: "danger",
};

const col = createColumnHelper<DataTableFeatures, Delivery>();

function columnsFor(redeliver: (d: Delivery) => void, redelivering: boolean) {
  return col.columns([
    col.accessor("created_at", {
      header: "Created",
      cell: (info) => formatDateTime(info.getValue()),
    }),
    col.accessor("event_type", {
      header: "Event",
      cell: (info) => <code className="text-xs">{info.getValue()}</code>,
    }),
    col.accessor("status", {
      header: "Status",
      cell: (info) => <StatusBadge tone={STATUS_TONES[info.getValue()]}>{STATUS_LABELS[info.getValue()]}</StatusBadge>,
    }),
    col.accessor("attempts", { header: "Attempts" }),
    col.accessor("last_http_status", {
      header: "Last response",
      cell: (info) => {
        const d = info.row.original;
        return (
          <span>
            {d.last_http_status ? <code className="text-xs">HTTP {d.last_http_status}</code> : null}
            {d.error_class ? <code className="text-destructive block text-xs">{d.error_class}</code> : null}
            {!d.last_http_status && !d.error_class ? "—" : null}
          </span>
        );
      },
    }),
    col.accessor("completed_at", {
      header: "Next attempt / completed",
      cell: (info) => {
        const d = info.row.original;
        return d.status === "pending" ? formatDateTime(d.next_attempt_at) : formatDateTime(d.completed_at);
      },
    }),
    col.display({
      id: "actions",
      header: () => <span className="sr-only">Actions</span>,
      cell: (info) => {
        const d = info.row.original;
        return (
          <Button
            variant="outline"
            size="sm"
            disabled={redelivering}
            onClick={() => redeliver(d)}
            aria-label={`Redeliver ${d.event_type} from ${formatDateTime(d.created_at)}`}
          >
            Redeliver
          </Button>
        );
      },
    }),
  ]);
}

export function deliveriesQueryKey(tenant: string, endpointId: string) {
  return ["webhook-deliveries", tenant, endpointId] as const;
}

export function DeliveryLog({ tenant, endpointId }: { tenant: string; endpointId: string }) {
  const queryClient = useQueryClient();
  const pager = useCursorPager();
  const [status, setStatus] = useState<string | null>(null);
  const query = useQuery({
    queryKey: [...deliveriesQueryKey(tenant, endpointId), pager.after],
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET("/api/admin/v1/tenants/{slug}/webhooks/{id}/deliveries", {
          params: { path: { slug: tenant, id: endpointId }, query: { limit: PAGE_SIZE, after: pager.after } },
          signal,
        }),
      ),
    placeholderData: keepPreviousData,
    refetchInterval: (q) => (q.state.data?.items.some((d) => d.status === "pending") ? PENDING_REFRESH_MS : false),
  });

  const redeliver = useMutation({
    mutationFn: async (delivery: Delivery) =>
      unwrap(
        await api.POST("/api/admin/v1/tenants/{slug}/webhooks/deliveries/{delivery_id}/redeliver", {
          params: { path: { slug: tenant, delivery_id: delivery.id } },
        }),
      ),
    onMutate: () => setStatus(null),
    onSuccess: async () => {
      setStatus("Redelivery queued.");
      await queryClient.invalidateQueries({ queryKey: deliveriesQueryKey(tenant, endpointId) });
    },
  });

  const redeliverRow = redeliver.mutate;
  const columns = useMemo(() => columnsFor(redeliverRow, redeliver.isPending), [redeliverRow, redeliver.isPending]);

  return (
    <div className="space-y-3" data-testid="delivery-log">
      <div className="flex items-center justify-between gap-2">
        <StatusMessage message={status} />
        <Button
          variant="outline"
          size="sm"
          className="ml-auto"
          onClick={() => void query.refetch()}
          disabled={query.isFetching}
          data-testid="refresh-deliveries"
        >
          Refresh
        </Button>
      </div>
      {redeliver.error ? <ProblemAlert error={redeliver.error} /> : null}
      <DataTable
        caption="Deliveries, newest first"
        columns={columns}
        data={query.data?.items}
        getRowId={(d) => d.id}
        rowAttributes={(d) => ({ "data-testid": `delivery-${d.id}`, "data-status": d.status, "data-event": d.event_type })}
        isPending={query.isPending}
        isFetching={query.isFetching}
        error={query.error}
        empty={
          <EmptyState title="No deliveries yet" testId="deliveries-empty">
            Each event this webhook subscribes to is listed here with its delivery status, newest first.
          </EmptyState>
        }
        pager={pager}
        nextCursor={query.data?.next_cursor}
        itemNoun="deliveries"
      />
    </div>
  );
}
