import { useEffect, useMemo, useState } from "react";
import { useTranslations } from "use-intl";
import {
  AlertTriangle,
  Boxes,
  ChevronRight,
  Crosshair,
  HelpCircle,
  MonitorSmartphone,
  Network,
} from "lucide-react";
import {
  DataTable,
  type ColumnDef,
  type SortState,
} from "@/components/data/data-table";
import { ClientDeviceIcon } from "@/components/icons/client-device-icon";
import { ApplicationIdentity } from "@/components/network/application-identity";
import { type EntityStatus } from "@/components/network/status-badge";
import { SidePanel, PropertyRow } from "@/components/overlays/side-panel";
import { EmptyState } from "@/components/states/empty-state";
import { Card } from "@/components/ui/card";
import {
  formatBitrate,
  formatIdentifier,
  formatTimestamp,
} from "@/lib/formatters";
import { Link } from "@/lib/navigation";
import type { ApplicationSummary, ClientSummary } from "@/lib/network-types";
import {
  automaticTargetKind,
  formatTargetEndpoint,
  metrics,
  qualityRequest,
  QualityError,
  type QualityData,
  type QualityEvent,
  type Row,
  type Target,
} from "@/lib/quality";
import { cn } from "@/lib/utils";
import { qualityMetricLabel, reading } from "./trends";

const KIND_ICON = {
  clients: MonitorSmartphone,
  applications: Boxes,
  interfaces: Network,
  targets: Crosshair,
} as const;

function clientDisplayName(client: ClientSummary) {
  return client.self_host_application
    ? formatIdentifier(client.self_host_application.application_id)
    : client.name;
}

function metricTone(key: string, value: number | null | undefined) {
  if (value == null) return "text-foreground-muted";
  if (key === "loss_pct") {
    if (value >= 5) return "text-danger font-medium";
    if (value > 0) return "text-warning font-medium";
  }
  if (key === "availability_pct") {
    if (value < 95) return "text-danger font-medium";
    if (value < 100) return "text-warning font-medium";
    return "text-success";
  }
  if (key === "drops" && value > 0) {
    return "text-warning font-medium";
  }
  return undefined;
}

function eventStatus(state: string): EntityStatus {
  switch (state) {
    case "active":
    case "open":
    case "ongoing":
      return "active";
    case "resolved":
      return "online";
    case "ended":
    case "closed":
      return "ended";
    case "uncertain":
      return "warning";
    default:
      return "unknown";
  }
}

function eventBadgeTone(state: string): { badge: string; dot: string } {
  switch (eventStatus(state)) {
    case "active":
      return {
        badge: "bg-accent-soft text-accent border-accent/25",
        dot: "bg-accent",
      };
    case "online":
      return {
        badge: "bg-success-soft text-success border-success/20",
        dot: "bg-success",
      };
    case "ended":
      return {
        badge: "bg-surface-subtle text-foreground-muted border-border",
        dot: "bg-foreground-muted/60",
      };
    case "warning":
      return {
        badge: "bg-warning-soft text-warning border-warning/30",
        dot: "bg-warning",
      };
    default:
      return {
        badge: "bg-surface-subtle text-foreground-muted border-border",
        dot: "bg-foreground-muted",
      };
  }
}

export function Observations({
  rows,
  kind,
  onSelect,
  targets,
  clients,
  applications,
}: {
  rows: Row[];
  kind: "clients" | "applications" | "interfaces" | "targets";
  onSelect?: (id: string) => void;
  targets?: Map<string, Target>;
  clients?: Map<string, ClientSummary>;
  applications?: Map<string, ApplicationSummary>;
}) {
  const t = useTranslations("quality");
  const [sort, setSort] = useState<SortState>({
    columnId: "",
    direction: null,
  });
  const KindIcon = KIND_ICON[kind];
  const peakRate =
    kind === "interfaces"
      ? Math.max(
          1,
          ...rows.flatMap((row) => [row.rx_bps ?? 0, row.tx_bps ?? 0]),
        )
      : 1;

  const sortedRows = useMemo(() => {
    if (!sort.columnId || !sort.direction) return rows;
    const dir = sort.direction === "asc" ? 1 : -1;
    return [...rows].sort((a, b) => {
      const av = a[sort.columnId as keyof Row];
      const bv = b[sort.columnId as keyof Row];
      if (av == null && bv == null) return 0;
      if (av == null) return 1;
      if (bv == null) return -1;
      if (typeof av === "number" && typeof bv === "number") {
        return (av - bv) * dir;
      }
      return String(av).localeCompare(String(bv)) * dir;
    });
  }, [rows, sort]);

  const columns: ColumnDef<Row>[] = [
    {
      id: "label",
      header: t(kind),
      cell: (row) => {
        if (kind === "interfaces") {
          const ifaceName = row.path || row.label || row.id;
          return (
            <button
              type="button"
              className="group/iface flex min-w-0 cursor-pointer items-center gap-2.5 text-left text-accent"
              onClick={() => onSelect?.(row.id)}
            >
              <span
                aria-hidden="true"
                className="grid size-7 shrink-0 place-items-center rounded-md border border-accent/20 bg-accent-soft text-accent transition-colors group-hover/iface:border-accent/35"
              >
                <Network className="size-3.5" aria-hidden="true" />
              </span>
              <span className="truncate font-mono font-medium group-hover/iface:underline">
                {ifaceName}
              </span>
              <ChevronRight
                className="size-3.5 shrink-0 text-foreground-muted transition-transform group-hover/iface:translate-x-0.5"
                aria-hidden="true"
              />
            </button>
          );
        }

        if (kind === "targets") {
          const meta = targets?.get(row.id);
          const matchesTarget =
            meta?.method === row.method && meta.family === row.family;
          const preset = meta && automaticTargetKind(meta.host);
          const displayName =
            (preset && meta?.label === meta?.host ? t(preset) : meta?.label) ||
            (preset ? t(preset) : null) ||
            (row.label && row.label !== row.id ? row.label : null) ||
            meta?.host ||
            row.id;
          const endpoint = !matchesTarget
            ? null
            : preset
              ? t("automaticAddress")
              : meta
                ? formatTargetEndpoint(meta)
                : null;
          const schedule =
            meta && matchesTarget
              ? t("targetSchedule", {
                  interval: meta.interval_seconds,
                  timeout: meta.timeout_ms,
                })
              : null;
          return (
            <div className="flex min-w-0 items-center gap-2.5">
              <span className="flex size-7 shrink-0 items-center justify-center rounded-md border border-border bg-surface-subtle text-foreground-secondary">
                <Crosshair className="size-3.5" />
              </span>
              <div className="min-w-0">
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    className="cursor-pointer truncate font-medium text-accent hover:underline"
                    onClick={() => onSelect?.(row.id)}
                  >
                    {displayName}
                  </button>
                  {!!row.results?.local_error && (
                    <span className="rounded bg-warning-soft px-1.5 py-0.5 text-xs text-warning">
                      {t("localProbeErrors", {
                        count: row.results.local_error,
                      })}
                    </span>
                  )}
                  {meta && !meta.enabled && (
                    <span className="rounded border border-border bg-surface-subtle px-1.5 py-0.5 text-[11px] text-foreground-muted">
                      {t("paused")}
                    </span>
                  )}
                </div>
                {(endpoint || schedule) && (
                  <div className="truncate text-[11px] text-foreground-muted">
                    {[endpoint, schedule].filter(Boolean).join(" · ")}
                  </div>
                )}
              </div>
            </div>
          );
        }

        if (kind === "clients") {
          if (row.id === "unattributed" || row.id === "other") {
            return (
              <div className="flex min-w-0 items-center gap-2.5">
                <span className="flex size-7 shrink-0 items-center justify-center rounded-md border border-border bg-surface-subtle text-foreground-muted">
                  <HelpCircle className="size-3.5" />
                </span>
                <span className="truncate text-foreground-secondary">
                  {t(row.id)}
                </span>
              </div>
            );
          }
          const client = clients?.get(row.id);
          const clientId = client ? String(client.id) : row.id;
          const isLinkable = /^\d+$/.test(clientId);
          const name =
            (client && clientDisplayName(client)) ||
            (row.label && row.label !== row.id ? row.label : null) ||
            client?.ip ||
            row.id;
          const subtitle = client
            ? [client.ip, client.identity?.vendor ?? client.vendor, client.mac]
                .filter(
                  (part, idx, arr) =>
                    Boolean(part) && part !== name && arr.indexOf(part) === idx,
                )
                .slice(0, 2)
                .join(" · ")
            : null;
          const content = (
            <div className="flex min-w-0 items-center gap-2.5">
              {client ? (
                <ClientDeviceIcon client={client} size="md" />
              ) : (
                <span className="flex size-7 shrink-0 items-center justify-center rounded-md border border-border bg-surface-subtle text-foreground-secondary">
                  <MonitorSmartphone className="size-3.5" />
                </span>
              )}
              <div className="min-w-0">
                <div
                  className={cn(
                    "truncate font-medium",
                    isLinkable
                      ? "text-accent group-hover/link:underline"
                      : "text-foreground",
                  )}
                >
                  {name}
                </div>
                {subtitle && (
                  <div className="truncate text-[11px] text-foreground-muted">
                    {subtitle}
                  </div>
                )}
              </div>
            </div>
          );
          return isLinkable ? (
            <Link
              className="group/link block min-w-0"
              href={`/clients/${encodeURIComponent(clientId)}?tab=quality`}
            >
              {content}
            </Link>
          ) : (
            content
          );
        }

        // kind === "applications"
        if (row.id === "unattributed" || row.id === "other") {
          return (
            <div className="flex min-w-0 items-center gap-2.5">
              <span className="flex size-7 shrink-0 items-center justify-center rounded-md border border-border bg-surface-subtle text-foreground-muted">
                <HelpCircle className="size-3.5" />
              </span>
              <span className="truncate text-foreground-secondary">
                {t(row.id)}
              </span>
            </div>
          );
        }
        const app = applications?.get(row.id);
        return (
          <Link
            className="block min-w-0 hover:opacity-85 transition-opacity"
            href={`/applications/${encodeURIComponent(row.id)}?tab=quality`}
          >
            <ApplicationIdentity
              id={row.id}
              name={
                app?.name ??
                (row.label && row.label !== row.id ? row.label : null)
              }
              category={app?.category_id}
              icon={app?.icon}
              showProtocolDescription={false}
              hideUnknownCategory
              unknownUsesCategory
            />
          </Link>
        );
      },
    },
  ];

  if (kind === "targets") {
    columns.push(
      {
        id: "method",
        header: t("method"),
        cell: (row) => {
          const val = row.method?.toUpperCase();
          return val ? (
            <span className="inline-flex items-center rounded border border-border bg-surface-subtle px-1.5 py-0.5 font-mono text-[11px] font-medium text-foreground-secondary">
              {val}
            </span>
          ) : (
            <span className="text-foreground-muted">—</span>
          );
        },
      },
      {
        id: "family",
        header: t("family"),
        cell: (row) => {
          const val = row.family?.toUpperCase();
          return val ? (
            <span className="font-mono text-[11px] text-foreground-secondary">
              {val}
            </span>
          ) : (
            <span className="text-foreground-muted">—</span>
          );
        },
      },
      {
        id: "path",
        header: t("path"),
        cell: (row) => {
          const path = row.path;
          return path ? (
            <span className="inline-flex items-center rounded border border-border bg-surface-subtle px-1.5 py-0.5 font-mono text-[11px] text-foreground-secondary">
              {path}
            </span>
          ) : (
            <span className="text-foreground-muted">{t("defaultRoute")}</span>
          );
        },
      },
    );
  }

  if (kind === "interfaces") {
    for (const key of ["rx_bps", "tx_bps", "drops"] as const) {
      columns.push({
        id: key,
        header: t(key),
        align: "right",
        sortable: true,
        cell: (row) => {
          const value = row[key];
          if (value == null)
            return <span className="text-foreground-muted">—</span>;
          if (key === "drops")
            return (
              <span
                className={cn("font-mono tabular-nums", metricTone(key, value))}
              >
                {reading(key, value)}
              </span>
            );
          return (
            <div className="ml-auto flex items-center justify-end gap-3">
              <span
                aria-hidden="true"
                className="hidden h-1.5 w-20 overflow-hidden rounded-full bg-surface-subtle sm:block"
              >
                <span
                  className={cn(
                    "block h-full rounded-full",
                    key === "rx_bps"
                      ? "bg-[var(--chart-download)]"
                      : "bg-[var(--chart-upload)]",
                  )}
                  style={{ width: `${(100 * value) / peakRate}%` }}
                />
              </span>
              <span className="min-w-20 font-mono tabular-nums">
                {formatBitrate(value)}
              </span>
            </div>
          );
        },
      });
    }
  } else {
    for (const key of [...metrics, "successes", "timeouts"] as const) {
      if (
        kind !== "targets" &&
        (key === "loss_pct" || key === "jitter_ms" || key === "coverage_pct")
      )
        continue;
      if (
        kind === "targets" &&
        key === "loss_pct" &&
        !rows.some((row) => row.method === "icmp" || row.loss_pct != null)
      )
        continue;
      columns.push({
        id: key,
        header: t(
          qualityMetricLabel(key, kind === "targets" ? "active" : "passive"),
        ),
        align: "right",
        sortable: true,
        cell: (row) => (
          <span
            className={cn(
              "font-mono tabular-nums",
              metricTone(key, row[key]),
              key === "timeouts" &&
                (row[key] ?? 0) > 0 &&
                "font-medium text-warning",
            )}
            title={
              row[key] == null && row.source_status === "mixed"
                ? t("mixedTrend")
                : undefined
            }
          >
            {reading(key, row[key])}
          </span>
        ),
      });
    }
  }

  return (
    <section className="min-w-0 space-y-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span
            className="flex size-6 shrink-0 items-center justify-center rounded-md border border-border bg-surface-subtle text-foreground-muted"
            aria-hidden="true"
          >
            <KindIcon className="size-3.5" />
          </span>
          <h2 className="text-sm font-semibold tracking-tight text-foreground">
            {t(kind)}
          </h2>
          {rows.length > 0 && (
            <span className="rounded-full border border-border bg-surface-subtle px-2 py-0.5 font-mono text-[11px] font-medium tabular-nums text-foreground-muted">
              {t("rowsCount", { count: rows.length })}
            </span>
          )}
        </div>
      </div>
      {kind === "interfaces" && (
        <p className="text-xs leading-relaxed text-foreground-muted">
          {t("interfaceHint")}
        </p>
      )}
      <DataTable
        columns={columns.map((column) => ({
          ...column,
          tooltip: t(`headers.${column.id === "label" ? kind : column.id}`),
        }))}
        data={sortedRows}
        sortState={sort}
        onSortChange={setSort}
        keyExtractor={(row, i) =>
          [row.id, row.method, row.family, row.path, i].join("/")
        }
        emptyState={
          <EmptyState
            icon={KindIcon}
            title={t("empty")}
            className="min-h-36 py-8"
          />
        }
      />
    </section>
  );
}

function formatQueueId(value: number) {
  const minor = value & 0xffff;
  return (value >>> 16).toString(16) + ":" + (minor ? minor.toString(16) : "");
}

function InterfaceDetails({
  row,
  gateway,
  from,
  to,
  onClose,
}: {
  row: Row;
  gateway: string;
  from: number;
  to: number;
  onClose: () => void;
}) {
  const t = useTranslations("quality");
  const a = useTranslations("common.actions");
  const [page, setPage] = useState(1);
  const [retry, setRetry] = useState(0);
  const [result, setResult] = useState<{
    page: number;
    retry: number;
    data?: { items: Row[]; has_more: boolean };
  }>();
  const { id, path } = row;
  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    const query = new URLSearchParams({
      gateway_id: gateway,
      from_ms: String(from),
      to_ms: String(to),
      page: String(page),
      limit: "50",
      group_by: "source",
      ...(path ? { path } : { interface_id: id }),
    });
    qualityRequest<{ items: Row[]; has_more: boolean }>("interfaces", query, {
      signal,
    }).then(
      (data) => {
        if (!signal.aborted) setResult({ page, retry, data });
      },
      () => {
        if (!signal.aborted) setResult({ page, retry });
      },
    );
    return () => controller.abort();
  }, [from, gateway, id, page, path, retry, to]);
  const current =
    result?.page === page && result.retry === retry ? result : undefined;
  const hasQueues = current?.data?.items.some((source) => !!source.kind);
  const columns: ColumnDef<Row>[] = [
    {
      id: "kind",
      header: t("interfaceSource"),
      cell: (source) => {
        if (!source.kind) return t("interfaceLink");
        const queue = source.handle ? formatQueueId(source.handle) : "";
        const parent =
          source.parent && source.parent !== 0xffffffff
            ? t("queueParent", { id: formatQueueId(source.parent) })
            : "";
        return [source.kind, queue, parent].filter(Boolean).join(" · ");
      },
    },
    ...(["rx_bps", "tx_bps", "backlog_bytes", "qlen", "drops"] as const).map(
      (key): ColumnDef<Row> => ({
        id: key,
        header: t(key),
        align: "right",
        cell: (source) => {
          const value =
            key === "drops"
              ? (source.drops ?? source.results?.qdisc_drops)
              : source[key];
          if (value == null) return "—";
          return key === "rx_bps" || key === "tx_bps"
            ? formatBitrate(value)
            : reading(key, value);
        },
      }),
    ),
  ];
  return (
    <SidePanel
      open
      width="lg"
      onClose={onClose}
      title={row.path || row.label || row.id}
    >
      {current && !current.data ? (
        <div role="alert" className="space-y-2 text-sm">
          <p>{t("loadError")}</p>
          <button
            className="text-accent hover:underline"
            onClick={() => setRetry((n) => n + 1)}
          >
            {a("retry")}
          </button>
        </div>
      ) : (
        <DataTable
          columns={columns
            .filter(
              (column) =>
                hasQueues ||
                (column.id !== "backlog_bytes" && column.id !== "qlen"),
            )
            .map((column) => ({
              ...column,
              tooltip: t(`headers.${column.id}`),
            }))}
          data={current?.data?.items ?? []}
          keyExtractor={(source) =>
            [source.id, source.method, source.family].join("/")
          }
          loading={!current}
          emptyState={
            <p className="p-5 text-xs text-foreground-muted">{t("empty")}</p>
          }
          pagination={
            page > 1 || current?.data?.has_more
              ? {
                  pageIndex: page - 1,
                  pageSize: 50,
                  hasPrevious: page > 1 && !!current,
                  hasNext: current?.data?.has_more && page < 10000,
                  onPreviousPage: () => setPage(page - 1),
                  onNextPage: () => setPage(page + 1),
                }
              : undefined
          }
        />
      )}
    </SidePanel>
  );
}

export function InterfaceHealth({
  data,
}: {
  data: Pick<QualityData, "interfaces" | "status" | "start" | "end">;
}) {
  const [selection, select] = useState<{
    row: Row;
    from: number;
    to: number;
  }>();
  return (
    <>
      <Observations
        rows={data.interfaces}
        kind="interfaces"
        onSelect={(id) => {
          const row = data.interfaces.find((item) => item.id === id);
          if (row) select({ row, from: data.start, to: data.end });
        }}
      />
      {selection && (
        <InterfaceDetails
          {...selection}
          gateway={data.status.gateway_id}
          onClose={() => select(undefined)}
        />
      )}
    </>
  );
}

function Evidence({ value }: { value: unknown }) {
  const t = useTranslations("quality");
  if (
    value == null ||
    (typeof value === "object" && !Object.keys(value).length)
  )
    return <p className="text-foreground-muted">{t("empty")}</p>;
  if (typeof value !== "object")
    return <span className="break-all">{String(value)}</span>;
  return (
    <dl className="space-y-2">
      {Object.entries(value).map(([key, item]) => (
        <div key={key} className="border-l border-border pl-3">
          {!Array.isArray(value) && (
            <dt className="mb-1 break-all text-foreground-muted">
              {/^[a-z_]+$/.test(key) && t.has(key)
                ? t(key)
                : key.replaceAll("_", " ")}
            </dt>
          )}
          <dd>
            <Evidence value={item} />
          </dd>
        </div>
      ))}
    </dl>
  );
}

export function Events({
  events,
  gateway,
}: {
  events: QualityEvent[];
  gateway: string;
}) {
  const t = useTranslations("quality");
  const [id, select] = useState<string | null>(null);
  const row = events.find((e) => e.id === id);
  const [detail, setDetail] = useState<QualityEvent | null>(null);
  const [error, setError] = useState<"denied" | "loadError" | null>(null);
  useEffect(() => {
    if (!row) return;
    const controller = new AbortController();
    const { signal } = controller;
    qualityRequest<QualityEvent>(
      `events/${encodeURIComponent(row.id)}`,
      new URLSearchParams({ gateway_id: gateway }),
      { signal },
    )
      .then((value) => {
        if (signal.aborted) return;
        if (value.id !== row.id) throw new QualityError(502);
        setError(null);
        setDetail(value);
      })
      .catch((e: unknown) => {
        if (!signal.aborted)
          setError(
            e instanceof QualityError && e.status === 403
              ? "denied"
              : "loadError",
          );
      });
    return () => controller.abort();
  }, [row, gateway]);
  const selected = row && detail?.id === row.id ? detail : row;
  const eventStateLabel = (state: string) =>
    /^[a-z_]+$/.test(state) && t.has(`eventStates.${state}`)
      ? t(`eventStates.${state}`)
      : state;
  return (
    <Card className="gap-4 p-4">
      <div className="space-y-1 border-b border-border pb-3">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <AlertTriangle
              className="size-4 shrink-0 text-foreground-muted"
              aria-hidden="true"
            />
            <h2 className="text-xs font-semibold tracking-tight text-foreground">
              {t("events")}
            </h2>
            {events.length > 0 && (
              <span className="rounded-full border border-border bg-surface-subtle px-2 py-0.5 font-mono text-[11px] font-medium tabular-nums text-foreground-muted">
                {t("rowsCount", { count: events.length })}
              </span>
            )}
          </div>
        </div>
        <p className="text-xs text-foreground-muted">{t("source")}</p>
      </div>
      {!events.length ? (
        <EmptyState
          icon={AlertTriangle}
          title={t("empty")}
          className="min-h-36 py-8"
        />
      ) : (
        <ol className="ml-2 space-y-1.5 border-l border-border">
          {events.map((event) => {
            const tone = eventBadgeTone(event.state);
            return (
              <li key={event.id} className="relative pl-4">
                <span
                  className={cn(
                    "absolute top-4 -left-[5px] size-2.5 rounded-full ring-4 ring-surface",
                    tone.dot,
                  )}
                  aria-hidden="true"
                />
                <button
                  type="button"
                  className="group/event flex w-full cursor-pointer items-center justify-between gap-3 rounded-lg border border-transparent px-3 py-2.5 text-left text-xs transition-colors hover:border-border hover:bg-surface-hover/70"
                  onClick={() => {
                    setDetail(null);
                    setError(null);
                    select(event.id);
                  }}
                >
                  <span className="min-w-0 space-y-1">
                    <span className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-foreground">
                        {event.kind}
                      </span>
                      <span
                        className={cn(
                          "inline-flex h-[22px] items-center gap-1.5 rounded-[5px] border px-2 text-[11px] font-medium tracking-tight shrink-0 whitespace-nowrap",
                          tone.badge,
                        )}
                      >
                        <span
                          className={cn(
                            "size-1.5 rounded-full shrink-0",
                            tone.dot,
                          )}
                          aria-hidden="true"
                        />
                        <span>{eventStateLabel(event.state)}</span>
                      </span>
                    </span>
                    <span className="block font-mono text-[11px] tabular-nums text-foreground-muted">
                      {formatTimestamp(event.started_at_ms, "date")} –{" "}
                      {event.state === "uncertain"
                        ? t("uncertain")
                        : event.ended_at_ms == null
                          ? t("ongoing")
                          : formatTimestamp(event.ended_at_ms, "date")}
                    </span>
                  </span>
                  <span className="flex shrink-0 items-center gap-2 text-foreground-secondary tabular-nums">
                    <span className="rounded-md border border-border/80 bg-surface-subtle px-2 py-0.5 font-mono text-[11px] font-medium">
                      {t("confidence")} {event.confidence ?? "—"}
                    </span>
                    <ChevronRight
                      className="size-4 text-foreground-muted transition-transform group-hover/event:translate-x-0.5"
                      aria-hidden="true"
                    />
                  </span>
                </button>
              </li>
            );
          })}
        </ol>
      )}
      {selected && (
        <SidePanel
          open
          onClose={() => select(null)}
          title={selected.kind}
          subtitle={eventStateLabel(selected.state)}
        >
          <div>
            <PropertyRow
              label={t("confidence")}
              value={selected.confidence}
              mono
            />
            <PropertyRow
              label={t("started")}
              value={formatTimestamp(selected.started_at_ms, "tooltip")}
              mono
            />
            <PropertyRow
              label={t("ended")}
              value={
                selected.state === "uncertain"
                  ? t("uncertain")
                  : selected.ended_at_ms == null
                    ? t("ongoing")
                    : formatTimestamp(selected.ended_at_ms, "tooltip")
              }
              mono
            />
          </div>
          {error && (
            <div className="rounded-md border border-danger/30 bg-danger-soft/40 p-3 text-xs text-danger">
              <p role="alert">{t(error)}</p>
            </div>
          )}
          {!error &&
            detail &&
            (["evidence", "contributors"] as const).map((key) => (
              <section key={key} className="space-y-2">
                <h3 className="text-[11px] font-semibold uppercase tracking-wider text-foreground-muted">
                  {t(key)}
                </h3>
                {key === "contributors" &&
                  selected.contributor_scope === "gateway_wide" && (
                    <p className="text-xs leading-relaxed text-foreground-muted">
                      {t("gatewayScope")}
                    </p>
                  )}
                <div className="rounded-lg border border-border bg-surface-subtle/40 p-3">
                  <Evidence value={selected[key]} />
                </div>
              </section>
            ))}
        </SidePanel>
      )}
    </Card>
  );
}
