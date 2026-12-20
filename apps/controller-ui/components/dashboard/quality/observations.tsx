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
  aggregateInterfaceRows,
  formatTargetEndpoint,
  metrics,
  qualityRequest,
  QualityError,
  type QualityEvent,
  type Row,
  type Target,
} from "@/lib/quality";
import { cn } from "@/lib/utils";
import { reading } from "./trends";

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

  const normalizedRows = useMemo(
    () => (kind === "interfaces" ? aggregateInterfaceRows(rows) : rows),
    [kind, rows],
  );

  const sortedRows = useMemo(() => {
    if (!sort.columnId || !sort.direction) return normalizedRows;
    const dir = sort.direction === "asc" ? 1 : -1;
    return [...normalizedRows].sort((a, b) => {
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
  }, [normalizedRows, sort]);

  const columns: ColumnDef<Row>[] = [
    {
      id: "label",
      header: t(kind),
      cell: (row) => {
        if (kind === "interfaces") {
          const ifaceName = row.path || row.label || row.id;
          const secondary =
            row.qdiscs && row.qdiscs.length > 0
              ? null
              : row.path && row.label && row.label !== row.path
                ? row.label
                : null;
          return (
            <div className="flex min-w-0 items-center gap-2.5">
              <span className="flex size-7 shrink-0 items-center justify-center rounded-md border border-border bg-surface-subtle text-foreground-secondary">
                <Network className="size-3.5" />
              </span>
              <div className="min-w-0">
                <div className="flex items-center gap-1.5">
                  <span className="truncate font-medium text-foreground">
                    {ifaceName}
                  </span>
                  {row.qdiscs?.map((qdisc) => (
                    <span
                      key={qdisc}
                      className="rounded border border-border bg-surface-subtle px-1.5 py-0.5 font-mono text-[10px] text-foreground-muted"
                    >
                      {qdisc}
                    </span>
                  ))}
                </div>
                {secondary && (
                  <div className="truncate font-mono text-[10px] text-foreground-muted">
                    {secondary}
                  </div>
                )}
              </div>
            </div>
          );
        }

        if (kind === "targets") {
          const meta = targets?.get(row.id);
          const displayName =
            meta?.label ||
            (row.label && row.label !== row.id ? row.label : null) ||
            meta?.host ||
            row.id;
          const endpoint = meta ? formatTargetEndpoint(meta) : null;
          const schedule = meta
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
                  {meta && !meta.enabled && (
                    <span className="rounded border border-border bg-surface-subtle px-1.5 py-0.5 text-[10px] text-foreground-muted">
                      {t("paused")}
                    </span>
                  )}
                </div>
                {(endpoint || schedule) && (
                  <div className="truncate font-mono text-[10px] text-foreground-muted">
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
                  <div className="truncate font-mono text-[10px] text-foreground-muted">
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
          const val = (
            targets?.get(row.id)?.method || row.method
          )?.toUpperCase();
          return val ? (
            <span className="inline-flex items-center rounded border border-border bg-surface-subtle px-1.5 py-0.5 font-mono text-[11px] font-medium text-foreground-secondary">
              {val}
            </span>
          ) : (
            "—"
          );
        },
      },
      {
        id: "family",
        header: t("family"),
        cell: (row) => {
          const val = (
            targets?.get(row.id)?.family || row.family
          )?.toUpperCase();
          return val ? (
            <span className="font-mono text-[11px] text-foreground-secondary">
              {val}
            </span>
          ) : (
            "—"
          );
        },
      },
      {
        id: "path",
        header: t("path"),
        cell: (row) => {
          const path = targets?.get(row.id)?.path || row.path;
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
    for (const key of [
      "rx_bps",
      "tx_bps",
      "backlog_bytes",
      "qlen",
      "drops",
    ] as const) {
      columns.push({
        id: key,
        header: t(key),
        align: "right",
        sortable: true,
        cell: (row) => {
          const value = row[key];
          if (value == null)
            return <span className="text-foreground-muted">—</span>;
          return (
            <span className={metricTone(key, value)}>
              {key === "rx_bps" || key === "tx_bps"
                ? formatBitrate(value)
                : reading(key, value)}
            </span>
          );
        },
      });
    }
  } else {
    for (const key of [...metrics, "successes", "timeouts"] as const) {
      columns.push({
        id: key,
        header: t(key),
        align: "right",
        sortable: true,
        cell: (row) => (
          <span className={metricTone(key, row[key])}>
            {reading(key, row[key])}
          </span>
        ),
      });
    }
  }

  return (
    <section className="min-w-0 space-y-2.5">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <KindIcon className="size-4 text-foreground-muted" />
          <h2 className="text-sm font-semibold text-foreground">{t(kind)}</h2>
          {normalizedRows.length > 0 && (
            <span className="rounded-full border border-border bg-surface-subtle px-2 py-0.5 text-[11px] font-medium tabular-nums text-foreground-muted">
              {t("rowsCount", { count: normalizedRows.length })}
            </span>
          )}
        </div>
      </div>
      <DataTable
        columns={columns}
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
    <Card className="gap-3 p-4">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <AlertTriangle className="size-4 text-foreground-muted" />
          <h2 className="text-sm font-semibold">{t("events")}</h2>
          {events.length > 0 && (
            <span className="rounded-full border border-border bg-surface-subtle px-2 py-0.5 text-[11px] font-medium tabular-nums text-foreground-muted">
              {t("rowsCount", { count: events.length })}
            </span>
          )}
        </div>
      </div>
      <p className="text-xs text-foreground-muted">{t("source")}</p>
      {!events.length ? (
        <EmptyState
          icon={AlertTriangle}
          title={t("empty")}
          className="min-h-36 py-8"
        />
      ) : (
        <ol className="ml-1.5 border-l border-border">
          {events.map((event) => (
            <li key={event.id} className="relative pl-4">
              <span className="absolute top-4 -left-1.5 size-2.5 rounded-full border-2 border-surface bg-accent" />
              <button
                type="button"
                className="flex w-full cursor-pointer items-center justify-between gap-3 rounded-md p-2.5 text-left text-xs transition-colors hover:bg-surface-hover"
                onClick={() => {
                  setDetail(null);
                  setError(null);
                  select(event.id);
                }}
              >
                <span className="min-w-0 space-y-0.5">
                  <span className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-foreground">
                      {event.kind}
                    </span>
                    <span
                      className={cn(
                        "inline-flex h-[22px] items-center gap-1.5 rounded-[5px] border px-2 text-[11px] font-medium tracking-tight shrink-0 whitespace-nowrap",
                        eventBadgeTone(event.state).badge,
                      )}
                    >
                      <span
                        className={cn(
                          "size-1.5 rounded-full shrink-0",
                          eventBadgeTone(event.state).dot,
                        )}
                        aria-hidden="true"
                      />
                      <span>{eventStateLabel(event.state)}</span>
                    </span>
                  </span>
                  <span className="block text-foreground-muted">
                    {formatTimestamp(event.started_at_ms, "date")} –{" "}
                    {event.state === "uncertain"
                      ? t("uncertain")
                      : event.ended_at_ms == null
                        ? t("ongoing")
                        : formatTimestamp(event.ended_at_ms, "date")}
                  </span>
                </span>
                <span className="flex shrink-0 items-center gap-2 text-foreground-secondary tabular-nums">
                  {t("confidence")} {event.confidence ?? "—"}
                  <ChevronRight className="size-4 text-foreground-muted" />
                </span>
              </button>
            </li>
          ))}
        </ol>
      )}
      {selected && (
        <SidePanel
          open
          onClose={() => select(null)}
          title={selected.kind}
          subtitle={eventStateLabel(selected.state)}
        >
          <PropertyRow label={t("confidence")} value={selected.confidence} />
          <PropertyRow
            label={t("started")}
            value={formatTimestamp(selected.started_at_ms, "tooltip")}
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
          />
          {error && <p role="alert">{t(error)}</p>}
          {!error &&
            detail &&
            (["evidence", "contributors"] as const).map((key) => (
              <section key={key}>
                <h3 className="mb-2 font-semibold">{t(key)}</h3>
                {key === "contributors" &&
                  selected.contributor_scope === "gateway_wide" && (
                    <p className="mb-2 text-xs text-foreground-muted">
                      {t("gatewayScope")}
                    </p>
                  )}
                <Evidence value={selected[key]} />
              </section>
            ))}
        </SidePanel>
      )}
    </Card>
  );
}
