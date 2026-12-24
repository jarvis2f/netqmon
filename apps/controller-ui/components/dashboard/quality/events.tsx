import { useEffect, useState } from "react";
import { useTranslations } from "use-intl";
import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  Boxes,
  ChevronRight,
  Clock,
  Gauge,
  HelpCircle,
  Info,
  Layers,
  MonitorSmartphone,
  Network,
  Route,
  Timer,
  Zap,
} from "lucide-react";
import { ClientDeviceIcon } from "@/components/icons/client-device-icon";
import { ApplicationIdentity } from "@/components/network/application-identity";
import { type EntityStatus } from "@/components/network/status-badge";
import { PropertyRow, SidePanel } from "@/components/overlays/side-panel";
import { EmptyState } from "@/components/states/empty-state";
import { SkeletonBox } from "@/components/states/loading-state";
import { Card } from "@/components/ui/card";
import { protocolApplicationName } from "@/lib/application-identity";
import {
  formatBytes,
  formatDuration,
  formatIdentifier,
  formatTimestamp,
} from "@/lib/formatters";
import { Link } from "@/lib/navigation";
import type { ApplicationSummary, ClientSummary } from "@/lib/network-types";
import {
  QualityError,
  qualityRequest,
  type QualityEvent,
  type Target,
} from "@/lib/quality";
import { cn } from "@/lib/utils";

type QualityTranslator = ReturnType<typeof useTranslations<"quality">>;

interface ContributorEntry {
  id: string;
  bytes: number;
}

interface StructuredContributors {
  clients: ContributorEntry[];
  applications: ContributorEntry[];
}

function clientDisplayName(client: ClientSummary) {
  return client.self_host_application
    ? formatIdentifier(client.self_host_application.application_id)
    : client.name;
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

function resolveKeyLabel(
  t: QualityTranslator,
  namespace: string,
  raw: string,
): string | null {
  if (/^[a-z0-9_]+$/.test(raw)) {
    const key = `${namespace}.${raw}`;
    if (t.has(key as never)) {
      return t(key as never);
    }
  }
  return null;
}

function eventKindTitle(t: QualityTranslator, kind: string): string {
  return resolveKeyLabel(t, "eventKinds", kind) ?? formatIdentifier(kind);
}

function eventKindDescription(
  t: QualityTranslator,
  kind: string,
): string | null {
  return resolveKeyLabel(t, "eventKindDescriptions", kind);
}

function eventStateLabel(t: QualityTranslator, state: string): string {
  return resolveKeyLabel(t, "eventStates", state) ?? state;
}

function eventDirectionLabel(
  t: QualityTranslator,
  direction?: string,
): string | null {
  if (!direction) return null;
  return (
    resolveKeyLabel(t, "eventDirections", direction) ??
    formatIdentifier(direction)
  );
}

function eventEvidenceLabel(t: QualityTranslator, token: string): string {
  const mapped = resolveKeyLabel(t, "eventEvidence", token);
  if (mapped) return mapped;
  if (/^[a-z0-9_]+$/.test(token) && t.has(token as never)) {
    return t(token as never);
  }
  return formatIdentifier(token);
}

function eventEvidenceDescription(
  t: QualityTranslator,
  token: string,
): string | null {
  return resolveKeyLabel(t, "eventEvidenceDescriptions", token);
}

function formatIpFamily(family?: string): string | null {
  if (!family) return null;
  const lower = family.toLowerCase();
  if (lower === "ipv4") return "IPv4";
  if (lower === "ipv6") return "IPv6";
  return family.toUpperCase();
}

function formatConfidence(value: string | number | null | undefined): {
  label: string;
  numeric: number | null;
} {
  if (value == null || value === "") return { label: "—", numeric: null };
  const num = typeof value === "number" ? value : Number(value);
  if (Number.isFinite(num)) {
    const pct = num > 0 && num < 1 ? num * 100 : num;
    const clamped = Math.max(0, Math.min(100, Math.round(pct)));
    return { label: `${clamped}%`, numeric: clamped };
  }
  return { label: String(value), numeric: null };
}

function confidenceTone(numeric: number | null): string {
  if (numeric == null)
    return "border-border/80 bg-surface-subtle text-foreground-secondary";
  if (numeric >= 80) return "border-accent/25 bg-accent-soft/70 text-accent";
  if (numeric >= 50) return "border-warning/30 bg-warning-soft/70 text-warning";
  return "border-border/80 bg-surface-subtle text-foreground-secondary";
}

function formatEventTimeRange(
  startedMs: number,
  endedMs: number | null,
  state: string,
  t: QualityTranslator,
): string {
  const start = new Date(startedMs);
  if (Number.isNaN(start.getTime())) return "—";
  const pad = (n: number) => String(n).padStart(2, "0");
  const startDate = formatTimestamp(startedMs, "date");
  const startFull = `${startDate}:${pad(start.getSeconds())}`;

  if (state === "uncertain") {
    return `${startFull} – ${t("uncertain")}`;
  }
  if (endedMs == null) {
    return `${startFull} – ${t("ongoing")}`;
  }
  const end = new Date(endedMs);
  if (Number.isNaN(end.getTime())) {
    return startFull;
  }
  const sameDay =
    start.getFullYear() === end.getFullYear() &&
    start.getMonth() === end.getMonth() &&
    start.getDate() === end.getDate();
  const endLabel = sameDay
    ? `${pad(end.getHours())}:${pad(end.getMinutes())}:${pad(end.getSeconds())}`
    : `${formatTimestamp(endedMs, "date")}:${pad(end.getSeconds())}`;
  return `${startFull} – ${endLabel}`;
}

function eventDurationSeconds(event: QualityEvent): number | null {
  const endMs =
    event.ended_at_ms ??
    (event.updated_at_ms != null && event.updated_at_ms >= event.started_at_ms
      ? event.updated_at_ms
      : null);
  if (endMs == null || endMs < event.started_at_ms) return null;
  return (endMs - event.started_at_ms) / 1000;
}

function isContributorEntry(value: unknown): value is ContributorEntry {
  return (
    typeof value === "object" &&
    value !== null &&
    typeof (value as { id?: unknown }).id === "string" &&
    typeof (value as { bytes?: unknown }).bytes === "number"
  );
}

function parseStructuredContributors(
  value: unknown,
): StructuredContributors | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const obj = value as Record<string, unknown>;
  const rawClients = Array.isArray(obj.clients) ? obj.clients : null;
  const rawApplications = Array.isArray(obj.applications)
    ? obj.applications
    : null;
  if (!rawClients && !rawApplications) return null;
  return {
    clients: rawClients ? rawClients.filter(isContributorEntry) : [],
    applications: rawApplications
      ? rawApplications.filter(isContributorEntry)
      : [],
  };
}

function extractEvidenceTokens(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === "string");
}

function DirectionIcon({
  direction,
  className,
}: {
  direction?: string;
  className?: string;
}) {
  if (direction === "upload") {
    return <ArrowUp className={className} aria-hidden="true" />;
  }
  if (direction === "download") {
    return <ArrowDown className={className} aria-hidden="true" />;
  }
  if (direction === "bidirectional") {
    return <ArrowUpDown className={className} aria-hidden="true" />;
  }
  return <Activity className={className} aria-hidden="true" />;
}

function EvidenceSignalIcon({ token }: { token: string }) {
  const cls = "size-3.5 shrink-0";
  if (token.includes("utilization") || token.includes("load")) {
    return <Gauge className={cls} aria-hidden="true" />;
  }
  if (token.includes("rtt") || token.includes("latency")) {
    return <Timer className={cls} aria-hidden="true" />;
  }
  if (token.includes("route")) {
    return <Route className={cls} aria-hidden="true" />;
  }
  if (token.includes("queue") || token.includes("drop")) {
    return <Layers className={cls} aria-hidden="true" />;
  }
  return <Zap className={cls} aria-hidden="true" />;
}

function EventEvidenceView({
  value,
  targets,
}: {
  value: unknown;
  targets?: Map<string, Target>;
}) {
  const t = useTranslations("quality");
  if (
    value == null ||
    (Array.isArray(value) && value.length === 0) ||
    (typeof value === "object" &&
      !Array.isArray(value) &&
      !Object.keys(value).length)
  ) {
    return <p className="text-xs text-foreground-muted">{t("empty")}</p>;
  }

  // Case 1: Array of signal tokens (e.g. ["high_utilization", "rtt_inflation"] or ["utilization=900"])
  if (Array.isArray(value) && value.every((item) => typeof item === "string")) {
    return (
      <ul className="space-y-2">
        {value.map((raw, index) => {
          const eqIdx = raw.indexOf("=");
          if (eqIdx > 0) {
            const key = raw.slice(0, eqIdx).trim();
            const val = raw.slice(eqIdx + 1).trim();
            return (
              <li
                key={`${raw}-${index}`}
                className="flex items-center justify-between gap-3 rounded-md border border-border/70 bg-surface px-3 py-2"
              >
                <span className="flex items-center gap-2 font-medium text-foreground">
                  <EvidenceSignalIcon token={key} />
                  <span>{eventEvidenceLabel(t, key)}</span>
                </span>
                <span className="font-mono tabular-nums text-foreground-secondary">
                  {val}
                </span>
              </li>
            );
          }
          const title = eventEvidenceLabel(t, raw);
          const desc = eventEvidenceDescription(t, raw);
          return (
            <li
              key={`${raw}-${index}`}
              className="flex items-start gap-2.5 rounded-md border border-border/70 bg-surface px-3 py-2.5"
            >
              <span className="mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-md border border-warning/25 bg-warning-soft/70 text-warning">
                <EvidenceSignalIcon token={raw} />
              </span>
              <div className="min-w-0 space-y-0.5">
                <div className="font-medium text-foreground">{title}</div>
                {desc && (
                  <p className="text-[11px] leading-relaxed text-foreground-muted">
                    {desc}
                  </p>
                )}
              </div>
            </li>
          );
        })}
      </ul>
    );
  }

  // Case 2: Flat key-value record (e.g. { latency_ms: 241.5, baseline_ms: 21.7, target_id: "public-https" })
  if (typeof value === "object" && !Array.isArray(value)) {
    const entries = Object.entries(value as Record<string, unknown>);
    return (
      <div className="rounded-lg border border-border bg-surface px-3 py-1">
        {entries.map(([key, item]) => {
          const label = eventEvidenceLabel(t, key);
          let rendered: React.ReactNode;
          if (item == null) {
            rendered = "—";
          } else if (typeof item === "number") {
            if (key.endsWith("_bytes") || key === "bytes") {
              rendered = formatBytes(item);
            } else if (key.endsWith("_ms")) {
              rendered = (
                <>
                  <span>{String(item)}</span>
                  <span className="ml-0.5 text-foreground-muted">ms</span>
                </>
              );
            } else if (key.endsWith("_pct")) {
              rendered = (
                <>
                  <span>{String(item)}</span>
                  <span className="ml-0.5 text-foreground-muted">%</span>
                </>
              );
            } else {
              rendered = String(item);
            }
          } else if (typeof item === "string") {
            if (key === "target_id") {
              const targetMeta = targets?.get(item);
              rendered = targetMeta?.label || item;
            } else {
              rendered = item;
            }
          } else if (typeof item === "boolean") {
            rendered = item ? t("on") : t("off");
          } else {
            rendered = JSON.stringify(item);
          }
          return (
            <PropertyRow
              key={key}
              label={label}
              value={rendered}
              mono={typeof item === "number"}
              className="last:border-b-0"
            />
          );
        })}
      </div>
    );
  }

  return <span className="break-all text-xs">{String(value)}</span>;
}

function EventContributorsView({
  value,
  clients,
  applications,
  direction,
}: {
  value: unknown;
  clients?: Map<string, ClientSummary>;
  applications?: Map<string, ApplicationSummary>;
  direction?: string;
}) {
  const t = useTranslations("quality");
  const structured = parseStructuredContributors(value);

  if (structured) {
    const hasClients = structured.clients.length > 0;
    const hasApplications = structured.applications.length > 0;
    if (!hasClients && !hasApplications) {
      return (
        <p className="text-xs text-foreground-muted">{t("noContributors")}</p>
      );
    }

    const barTone =
      direction === "upload"
        ? "bg-[var(--chart-upload)]"
        : direction === "download"
          ? "bg-[var(--chart-download)]"
          : "bg-accent";

    const maxClientBytes = Math.max(
      1,
      ...structured.clients.map((item) => item.bytes),
    );
    const totalClientBytes = structured.clients.reduce(
      (sum, item) => sum + item.bytes,
      0,
    );

    const maxAppBytes = Math.max(
      1,
      ...structured.applications.map((item) => item.bytes),
    );
    const totalAppBytes = structured.applications.reduce(
      (sum, item) => sum + item.bytes,
      0,
    );

    return (
      <div className="space-y-4">
        {hasClients && (
          <div className="space-y-2">
            <div className="flex items-center gap-1.5 text-[11px] font-medium text-foreground-secondary">
              <MonitorSmartphone
                className="size-3.5 text-foreground-muted"
                aria-hidden="true"
              />
              <span>{t("topClients")}</span>
            </div>
            <ul className="space-y-1.5">
              {structured.clients.map((entry) => {
                const client =
                  clients?.get(entry.id.toLowerCase()) ??
                  clients?.get(entry.id);
                const name = client ? clientDisplayName(client) : entry.id;
                const secondary = client
                  ? [client.ip, client.mac]
                      .filter(
                        (part, idx, arr) =>
                          Boolean(part) &&
                          part !== name &&
                          arr.indexOf(part) === idx,
                      )
                      .slice(0, 2)
                      .join(" · ")
                  : null;
                const sharePct =
                  totalClientBytes > 0
                    ? Math.round((entry.bytes / totalClientBytes) * 100)
                    : 0;
                const widthPct = Math.max(
                  4,
                  Math.round((entry.bytes / maxClientBytes) * 100),
                );
                const body = (
                  <div className="space-y-1.5 rounded-md border border-border/70 bg-surface px-3 py-2 transition-colors group-hover/row:border-border group-hover/row:bg-surface-hover/60">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex min-w-0 items-center gap-2">
                        {client ? (
                          <ClientDeviceIcon client={client} size="sm" />
                        ) : (
                          <span className="flex size-6 shrink-0 items-center justify-center rounded-md border border-border bg-surface-subtle text-foreground-muted">
                            <MonitorSmartphone
                              className="size-3.5"
                              aria-hidden="true"
                            />
                          </span>
                        )}
                        <div className="min-w-0">
                          <div
                            className={cn(
                              "truncate font-medium",
                              client
                                ? "text-foreground group-hover/row:text-accent"
                                : "font-mono text-foreground",
                            )}
                          >
                            {name}
                          </div>
                          {secondary && (
                            <div className="truncate font-mono text-[10px] text-foreground-muted">
                              {secondary}
                            </div>
                          )}
                        </div>
                      </div>
                      <div className="shrink-0 text-right font-mono tabular-nums">
                        <div className="font-medium text-foreground">
                          {formatBytes(entry.bytes)}
                        </div>
                        {totalClientBytes > 0 && (
                          <div className="text-[10px] text-foreground-muted">
                            {sharePct}%
                          </div>
                        )}
                      </div>
                    </div>
                    <div
                      aria-hidden="true"
                      className="h-1 w-full overflow-hidden rounded-full bg-surface-subtle"
                    >
                      <div
                        className={cn(
                          "h-full rounded-full opacity-80",
                          barTone,
                        )}
                        style={{ width: `${widthPct}%` }}
                      />
                    </div>
                  </div>
                );
                return (
                  <li key={entry.id}>
                    {client ? (
                      <Link
                        href={`/clients/${encodeURIComponent(String(client.id))}?tab=quality`}
                        className="group/row block"
                      >
                        {body}
                      </Link>
                    ) : (
                      <div className="group/row">{body}</div>
                    )}
                  </li>
                );
              })}
            </ul>
          </div>
        )}

        {hasApplications && (
          <div className="space-y-2">
            <div className="flex items-center gap-1.5 text-[11px] font-medium text-foreground-secondary">
              <Boxes
                className="size-3.5 text-foreground-muted"
                aria-hidden="true"
              />
              <span>{t("topApplications")}</span>
            </div>
            <ul className="space-y-1.5">
              {structured.applications.map((entry) => {
                const isUnknown =
                  entry.id === "unknown" || entry.id === "unattributed";
                const app = isUnknown ? undefined : applications?.get(entry.id);
                const sharePct =
                  totalAppBytes > 0
                    ? Math.round((entry.bytes / totalAppBytes) * 100)
                    : 0;
                const widthPct = Math.max(
                  4,
                  Math.round((entry.bytes / maxAppBytes) * 100),
                );
                const body = (
                  <div className="space-y-1.5 rounded-md border border-border/70 bg-surface px-3 py-2 transition-colors group-hover/row:border-border group-hover/row:bg-surface-hover/60">
                    <div className="flex items-center justify-between gap-2">
                      <div className="min-w-0 flex-1">
                        {isUnknown ? (
                          <div className="flex items-center gap-2">
                            <span className="flex size-6 shrink-0 items-center justify-center rounded-md border border-border bg-surface-subtle text-foreground-muted">
                              <HelpCircle
                                className="size-3.5"
                                aria-hidden="true"
                              />
                            </span>
                            <span className="truncate text-foreground-secondary">
                              {t("unattributed")}
                            </span>
                          </div>
                        ) : (
                          <ApplicationIdentity
                            id={entry.id}
                            name={app?.name ?? null}
                            category={app?.category_id}
                            icon={app?.icon}
                            showProtocolDescription={false}
                            hideUnknownCategory
                            unknownUsesCategory
                          />
                        )}
                      </div>
                      <div className="shrink-0 text-right font-mono tabular-nums">
                        <div className="font-medium text-foreground">
                          {formatBytes(entry.bytes)}
                        </div>
                        {totalAppBytes > 0 && (
                          <div className="text-[10px] text-foreground-muted">
                            {sharePct}%
                          </div>
                        )}
                      </div>
                    </div>
                    <div
                      aria-hidden="true"
                      className="h-1 w-full overflow-hidden rounded-full bg-surface-subtle"
                    >
                      <div
                        className={cn(
                          "h-full rounded-full opacity-80",
                          barTone,
                        )}
                        style={{ width: `${widthPct}%` }}
                      />
                    </div>
                  </div>
                );
                return (
                  <li key={entry.id}>
                    {isUnknown ? (
                      <div className="group/row">{body}</div>
                    ) : (
                      <Link
                        href={`/applications/${encodeURIComponent(entry.id)}?tab=quality`}
                        className="group/row block"
                      >
                        {body}
                      </Link>
                    )}
                  </li>
                );
              })}
            </ul>
          </div>
        )}
      </div>
    );
  }

  // Fallback: array of contributor objects (e.g. target-based contributors in fixtures)
  if (Array.isArray(value) && value.length > 0) {
    return (
      <ul className="space-y-1.5">
        {value.map((item, idx) => {
          if (item && typeof item === "object" && !Array.isArray(item)) {
            const rec = item as Record<string, unknown>;
            const primary =
              typeof rec.label === "string"
                ? rec.label
                : typeof rec.id === "string"
                  ? rec.id
                  : `#${idx + 1}`;
            const method =
              typeof rec.method === "string" ? rec.method.toUpperCase() : null;
            const host = typeof rec.host === "string" ? rec.host : null;
            const bytes = typeof rec.bytes === "number" ? rec.bytes : null;
            return (
              <li
                key={`${primary}-${idx}`}
                className="flex items-center justify-between gap-2 rounded-md border border-border/70 bg-surface px-3 py-2"
              >
                <div className="min-w-0">
                  <div className="truncate font-medium text-foreground">
                    {primary}
                  </div>
                  {host && (
                    <div className="truncate font-mono text-[11px] text-foreground-muted">
                      {host}
                    </div>
                  )}
                </div>
                <div className="flex shrink-0 items-center gap-1.5">
                  {method && (
                    <span className="rounded border border-border bg-surface-subtle px-1.5 py-0.5 font-mono text-[10px] font-medium text-foreground-secondary">
                      {method}
                    </span>
                  )}
                  {bytes != null && (
                    <span className="font-mono text-xs font-medium tabular-nums text-foreground">
                      {formatBytes(bytes)}
                    </span>
                  )}
                </div>
              </li>
            );
          }
          return (
            <li
              key={idx}
              className="rounded-md border border-border/70 bg-surface px-3 py-2 text-xs text-foreground"
            >
              {String(item)}
            </li>
          );
        })}
      </ul>
    );
  }

  return <p className="text-xs text-foreground-muted">{t("noContributors")}</p>;
}

export function Events({
  events,
  gateway,
  clients,
  applications,
  targets,
}: {
  events: QualityEvent[];
  gateway: string;
  clients?: Map<string, ClientSummary>;
  applications?: Map<string, ApplicationSummary>;
  targets?: Map<string, Target>;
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
  const loadingDetail = Boolean(row && !error && detail?.id !== row.id);

  const selectedScopeParts = selected
    ? [
        eventDirectionLabel(t, selected.direction),
        selected.path || null,
        formatIpFamily(selected.family),
      ].filter(Boolean)
    : [];
  const selectedTone = selected ? eventBadgeTone(selected.state) : null;
  const selectedConfidence = selected
    ? formatConfidence(selected.confidence)
    : null;
  const selectedDuration = selected ? eventDurationSeconds(selected) : null;
  const selectedDescription = selected
    ? eventKindDescription(t, selected.kind)
    : null;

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
        <ol className="ml-2 space-y-2.5 border-l border-border">
          {events.map((event) => {
            const tone = eventBadgeTone(event.state);
            const title = eventKindTitle(t, event.kind);
            const stateText = eventStateLabel(t, event.state);
            const directionText = eventDirectionLabel(t, event.direction);
            const confidence = formatConfidence(event.confidence);
            const durationSec = eventDurationSeconds(event);
            const evidenceTokens = extractEvidenceTokens(event.evidence);
            const structuredContributors = parseStructuredContributors(
              event.contributors,
            );
            const topClient = structuredContributors?.clients[0];
            const topClientMeta = topClient
              ? (clients?.get(topClient.id.toLowerCase()) ??
                clients?.get(topClient.id))
              : undefined;
            const topApp = structuredContributors?.applications[0];
            const topAppMeta =
              topApp && topApp.id !== "unknown" && topApp.id !== "unattributed"
                ? applications?.get(topApp.id)
                : undefined;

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
                  className="group/event flex w-full cursor-pointer flex-col gap-2.5 rounded-lg border border-border/70 bg-surface-subtle/25 px-3.5 py-3 text-left text-xs transition-colors hover:border-border hover:bg-surface-hover/60 sm:flex-row sm:items-center sm:justify-between"
                  onClick={() => {
                    setDetail(null);
                    setError(null);
                    select(event.id);
                  }}
                >
                  <span className="min-w-0 flex-1 space-y-1.5">
                    {/* Title + state + path/direction scope */}
                    <span className="flex flex-wrap items-center gap-1.5">
                      <span className="font-semibold text-foreground">
                        {title}
                      </span>
                      <span
                        className={cn(
                          "inline-flex h-5 shrink-0 items-center gap-1.5 rounded-[5px] border px-1.5 text-[11px] font-medium whitespace-nowrap",
                          tone.badge,
                        )}
                      >
                        <span
                          className={cn(
                            "size-1.5 shrink-0 rounded-full",
                            tone.dot,
                          )}
                          aria-hidden="true"
                        />
                        <span>{stateText}</span>
                      </span>
                      {(directionText || event.path || event.family) && (
                        <span className="inline-flex h-5 shrink-0 items-center gap-1 rounded-[5px] border border-border bg-surface px-1.5 font-mono text-[11px] text-foreground-secondary">
                          <DirectionIcon
                            direction={event.direction}
                            className="size-3 shrink-0 text-foreground-muted"
                          />
                          <span>
                            {[
                              directionText,
                              event.path || null,
                              formatIpFamily(event.family),
                            ]
                              .filter(Boolean)
                              .join(" · ")}
                          </span>
                        </span>
                      )}
                    </span>

                    {/* Evidence tags & top contributor preview */}
                    {(evidenceTokens.length > 0 || topClient || topApp) && (
                      <span className="flex flex-wrap items-center gap-1.5">
                        {evidenceTokens.map((token, idx) => (
                          <span
                            key={`${token}-${idx}`}
                            className="inline-flex items-center gap-1 rounded border border-warning/25 bg-warning-soft/50 px-1.5 py-0.5 text-[11px] font-medium text-warning"
                          >
                            {eventEvidenceLabel(t, token)}
                          </span>
                        ))}
                        {topClient && (
                          <span className="inline-flex max-w-full items-center gap-1 rounded border border-border/80 bg-surface px-1.5 py-0.5 text-[11px] text-foreground-secondary">
                            <MonitorSmartphone
                              className="size-3 shrink-0 text-foreground-muted"
                              aria-hidden="true"
                            />
                            <span className="truncate">
                              {topClientMeta
                                ? clientDisplayName(topClientMeta)
                                : topClient.id}
                            </span>
                            <span className="font-mono text-[10px] text-foreground-muted">
                              {formatBytes(topClient.bytes)}
                            </span>
                          </span>
                        )}
                        {topApp && (
                          <span className="inline-flex max-w-full items-center gap-1 rounded border border-border/80 bg-surface px-1.5 py-0.5 text-[11px] text-foreground-secondary">
                            <Boxes
                              className="size-3 shrink-0 text-foreground-muted"
                              aria-hidden="true"
                            />
                            <span className="truncate">
                              {topApp.id === "unknown" ||
                              topApp.id === "unattributed"
                                ? t("unattributed")
                                : (topAppMeta?.name ??
                                  protocolApplicationName(topApp.id) ??
                                  formatIdentifier(topApp.id))}
                            </span>
                            <span className="font-mono text-[10px] text-foreground-muted">
                              {formatBytes(topApp.bytes)}
                            </span>
                          </span>
                        )}
                      </span>
                    )}

                    {/* Time range + duration + relative time */}
                    <span className="flex flex-wrap items-center gap-x-2.5 gap-y-1 font-mono text-[11px] tabular-nums text-foreground-muted">
                      <span className="inline-flex items-center gap-1">
                        <Clock className="size-3 shrink-0" aria-hidden="true" />
                        <span>
                          {formatEventTimeRange(
                            event.started_at_ms,
                            event.ended_at_ms,
                            event.state,
                            t,
                          )}
                        </span>
                      </span>
                      {durationSec != null && (
                        <span className="rounded bg-surface-subtle px-1.5 py-0.5 text-[10px] font-medium text-foreground-secondary">
                          {t("eventDuration", {
                            duration: formatDuration(durationSec),
                          })}
                        </span>
                      )}
                      <span className="font-sans text-[11px] text-foreground-muted/80">
                        {formatTimestamp(event.started_at_ms, "relative")}
                      </span>
                    </span>
                  </span>

                  {/* Confidence + drilldown chevron */}
                  <span className="flex shrink-0 items-center justify-between gap-2 border-t border-border/50 pt-2 sm:justify-end sm:border-t-0 sm:pt-0">
                    <span
                      className={cn(
                        "inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-[11px] font-medium tabular-nums",
                        confidenceTone(confidence.numeric),
                      )}
                    >
                      {t("confidence")} {confidence.label}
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
          width="lg"
          onClose={() => select(null)}
          title={eventKindTitle(t, selected.kind)}
          subtitle={
            selectedScopeParts.length > 0
              ? selectedScopeParts.join(" · ")
              : undefined
          }
          statusBadge={
            selectedTone && (
              <span
                className={cn(
                  "inline-flex h-5 shrink-0 items-center gap-1.5 rounded-[5px] border px-2 text-[11px] font-medium whitespace-nowrap",
                  selectedTone.badge,
                )}
              >
                <span
                  className={cn(
                    "size-1.5 shrink-0 rounded-full",
                    selectedTone.dot,
                  )}
                  aria-hidden="true"
                />
                <span>{eventStateLabel(t, selected.state)}</span>
              </span>
            )
          }
        >
          {selectedDescription && (
            <div className="flex items-start gap-2 rounded-lg border border-border bg-surface-subtle/60 px-3 py-2.5 text-xs leading-relaxed text-foreground-secondary">
              <Info
                className="mt-0.5 size-3.5 shrink-0 text-foreground-muted"
                aria-hidden="true"
              />
              <p>{selectedDescription}</p>
            </div>
          )}

          <section className="space-y-2">
            <h3 className="text-[11px] font-semibold uppercase tracking-wider text-foreground-muted">
              {t("eventOverview")}
            </h3>
            <div className="rounded-lg border border-border bg-surface px-3 py-1">
              {selected.direction && (
                <PropertyRow
                  label={t("direction")}
                  value={
                    <span className="inline-flex items-center gap-1.5">
                      <DirectionIcon
                        direction={selected.direction}
                        className="size-3.5 text-foreground-muted"
                      />
                      <span>{eventDirectionLabel(t, selected.direction)}</span>
                    </span>
                  }
                />
              )}
              {selected.path && (
                <PropertyRow
                  label={t("path")}
                  value={
                    <span className="inline-flex items-center gap-1.5 font-mono">
                      <Network
                        className="size-3.5 text-foreground-muted"
                        aria-hidden="true"
                      />
                      <span>{selected.path}</span>
                    </span>
                  }
                />
              )}
              {selected.family && (
                <PropertyRow
                  label={t("family")}
                  value={formatIpFamily(selected.family)}
                  mono
                />
              )}
              <PropertyRow
                label={t("confidence")}
                value={
                  <span className="inline-flex items-center gap-2">
                    {selectedConfidence?.numeric != null && (
                      <span
                        aria-hidden="true"
                        className="h-1.5 w-14 overflow-hidden rounded-full bg-surface-subtle"
                      >
                        <span
                          className="block h-full rounded-full bg-accent"
                          style={{ width: `${selectedConfidence.numeric}%` }}
                        />
                      </span>
                    )}
                    <span className="font-mono tabular-nums">
                      {selectedConfidence?.label ?? "—"}
                    </span>
                  </span>
                }
              />
              {selectedDuration != null && (
                <PropertyRow
                  label={t("duration")}
                  value={formatDuration(selectedDuration)}
                  mono
                />
              )}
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
                className="border-b-0"
              />
            </div>
          </section>

          {error && (
            <div className="rounded-md border border-danger/30 bg-danger-soft/40 p-3 text-xs text-danger">
              <p role="alert">{t(error)}</p>
            </div>
          )}

          {loadingDetail && (
            <div className="space-y-3" aria-busy="true">
              <SkeletonBox className="h-20" />
              <SkeletonBox className="h-28" />
            </div>
          )}

          {!error && detail && (
            <>
              <section className="space-y-2">
                <h3 className="text-[11px] font-semibold uppercase tracking-wider text-foreground-muted">
                  {t("evidence")}
                </h3>
                <div className="rounded-lg border border-border bg-surface-subtle/35 p-3">
                  <EventEvidenceView
                    value={selected.evidence}
                    targets={targets}
                  />
                </div>
              </section>

              <section className="space-y-2">
                <h3 className="text-[11px] font-semibold uppercase tracking-wider text-foreground-muted">
                  {t("contributors")}
                </h3>
                {selected.contributor_scope === "gateway_wide" && (
                  <div className="flex items-start gap-2 rounded-md border border-border/80 bg-surface-subtle/50 px-3 py-2 text-[11px] leading-relaxed text-foreground-muted">
                    <Info
                      className="mt-0.5 size-3.5 shrink-0"
                      aria-hidden="true"
                    />
                    <p>{t("gatewayScope")}</p>
                  </div>
                )}
                <div className="rounded-lg border border-border bg-surface-subtle/35 p-3">
                  <EventContributorsView
                    value={selected.contributors}
                    clients={clients}
                    applications={applications}
                    direction={selected.direction}
                  />
                </div>
              </section>
            </>
          )}
        </SidePanel>
      )}
    </Card>
  );
}
