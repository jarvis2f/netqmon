import { useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router";
import { useTranslations } from "use-intl";
import {
  AlertTriangle,
  ArrowLeftRight,
  Boxes,
  CheckCircle2,
  CircleHelp,
  Clock,
  Crosshair,
  Gauge,
  Globe2,
  HardDrive,
  Info,
  LayoutDashboard,
  LockKeyhole,
  MonitorSmartphone,
  Route,
  Router,
  Settings2,
  Sparkles,
  Star,
} from "lucide-react";
import { PaginationButtons } from "@/components/data/data-table";
import { AppLayout } from "@/components/app-shell/app-layout";
import { useGatewayStatus } from "@/components/app-shell/gateway-status-provider";
import { useAuthUser } from "@/components/auth-guard";
import { DemoComparisonBanner } from "@/components/demo/demo-comparison-banner";
import { useRuntimeMode } from "@/components/runtime-mode-provider";
import {
  TimeRangePicker,
  type TimeRangeValue,
  type CustomDateRange,
} from "@/components/data/time-range-picker";
import {
  StatusBadge,
  type EntityStatus,
} from "@/components/network/status-badge";
import { ErrorState } from "@/components/states/error-state";
import { SkeletonBox } from "@/components/states/loading-state";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";
import { formatBytes, formatTimestamp } from "@/lib/formatters";
import { Link } from "@/lib/navigation";
import type {
  ApiEnvelope,
  ApplicationSummary,
  ClientSummary,
} from "@/lib/network-types";
import {
  automaticTargetKind,
  buildTargetMap,
  loadQuality,
  observationKey,
  readTargetPreference,
  targetPreferenceKey,
  methods,
  QualityError,
  tabs,
  type CachedGateway,
  type QualityData,
  type Scope,
  type Tab,
  type Target,
} from "@/lib/quality";
import { InterfaceHealth, Observations } from "./quality/observations";
import { Events } from "./quality/events";
import { QualitySettings } from "./quality/settings";
import { SummaryCards, Trends } from "./quality/trends";

const TAB_ICONS: Record<Tab, React.ComponentType<{ className?: string }>> = {
  overview: LayoutDashboard,
  connectivity: Globe2,
  clients: MonitorSmartphone,
  applications: Boxes,
  congestion: Gauge,
  events: AlertTriangle,
};

const RANGE_MINUTES: Record<Exclude<TimeRangeValue, "custom">, number> = {
  "15m": 15,
  "1h": 60,
  "24h": 1440,
  "7d": 10080,
  "30d": 43200,
};

function qualityBadgeStatus(status: string): EntityStatus {
  switch (status) {
    case "healthy":
      return "online";
    case "partial":
    case "degraded":
    case "stale":
      return "degraded";
    case "disabled":
    case "no_data":
      return "idle";
    case "unavailable":
      return "offline";
    default:
      return "unknown";
  }
}

const GATEWAY_CACHE_TTL_MS = 15_000;

function useQuality(scope: Scope, defaultUser?: string) {
  const { demoEdition } = useRuntimeMode();
  const [attempt, retry] = useState(0);
  const [preferredSource, chooseSource] = useState("");
  const key = JSON.stringify({
    scope,
    preferredSource,
    defaultUser,
    demoEdition,
  });
  const gatewayCacheRef = useRef<{
    edition: string;
    attempt: number;
    value: CachedGateway;
  } | null>(null);
  const [result, setResult] = useState<{
    key: string;
    data?: QualityData;
    error?: string;
  }>();
  useEffect(() => {
    let timer: number | undefined;
    let active: AbortController | undefined;
    async function refresh(allowGatewayCache: boolean) {
      window.clearTimeout(timer);
      active?.abort();
      if (document.hidden) return;
      const controller = new AbortController();
      active = controller;
      const { signal } = controller;
      const cached =
        allowGatewayCache &&
        gatewayCacheRef.current &&
        gatewayCacheRef.current.edition === demoEdition &&
        gatewayCacheRef.current.attempt === attempt &&
        Date.now() - gatewayCacheRef.current.value.fetchedAt <
          GATEWAY_CACHE_TTL_MS
          ? gatewayCacheRef.current.value
          : undefined;
      try {
        const data = await loadQuality(
          JSON.parse(key).scope,
          signal,
          preferredSource,
          defaultUser,
          cached,
        );
        if (!signal.aborted) {
          if (!cached) {
            gatewayCacheRef.current = {
              edition: demoEdition,
              attempt,
              value: {
                status: data.status,
                config: data.config,
                fetchedAt: Date.now(),
              },
            };
          }
          setResult({ key, data });
        }
      } catch (error) {
        if (!signal.aborted) {
          gatewayCacheRef.current = null;
          const status = error instanceof QualityError ? error.status : 0;
          setResult((previous) => ({
            key,
            error:
              status === 403
                ? "denied"
                : status === 503
                  ? "unavailable"
                  : status === 422
                    ? "rangeError"
                    : "loadError",
            data:
              ![401, 403, 503].includes(status) && previous?.key === key
                ? previous.data
                : undefined,
          }));
        }
      } finally {
        if (!signal.aborted)
          timer = window.setTimeout(() => void refresh(false), 20000);
      }
    }
    void refresh(true);
    const onVisibility = () => void refresh(false);
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      active?.abort();
      window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [key, attempt, preferredSource, defaultUser, demoEdition]);
  return {
    ...(result?.key === key ? result : {}),
    // Gateway metadata is shared across tabs. Keep observations scoped to the current request.
    gateway: result?.data && {
      status: result.data.status,
      config: result.data.config,
    },
    chooseSource,
    reload: () => {
      gatewayCacheRef.current = null;
      retry((n) => n + 1);
    },
  };
}

function useQualityEntities(
  tab: Tab,
  range: TimeRangeValue,
  custom?: CustomDateRange,
) {
  const { demoEdition } = useRuntimeMode();
  const [clients, setClients] = useState<Map<string, ClientSummary>>(
    () => new Map(),
  );
  const [applications, setApplications] = useState<
    Map<string, ApplicationSummary>
  >(() => new Map());

  useEffect(() => {
    if (tab !== "clients" && tab !== "events") return;
    const controller = new AbortController();
    fetch("/api/clients?limit=200", {
      cache: "no-store",
      signal: controller.signal,
    })
      .then((res) => (res.ok ? res.json() : null))
      .then((envelope: ApiEnvelope<ClientSummary[]> | null) => {
        if (controller.signal.aborted || !Array.isArray(envelope?.data)) return;
        const map = new Map<string, ClientSummary>();
        for (const item of envelope.data) {
          map.set(String(item.id), item);
          if (item.ip) map.set(item.ip, item);
          if (item.mac) map.set(item.mac.toLowerCase(), item);
        }
        setClients(map);
      })
      .catch(() => {});
    return () => controller.abort();
  }, [tab, demoEdition]);

  useEffect(() => {
    if (tab !== "applications" && tab !== "events") return;
    const controller = new AbortController();
    const end =
      range === "custom" && custom?.to ? Date.parse(custom.to) : Date.now();
    const start =
      range === "custom" && custom?.from
        ? Date.parse(custom.from)
        : end - RANGE_MINUTES[range === "custom" ? "24h" : range] * 60_000;
    const params = new URLSearchParams({ limit: "200" });
    if (Number.isFinite(start) && Number.isFinite(end) && end > start) {
      params.set("from", String(start));
      params.set("to", String(end));
    }
    fetch(`/api/applications?${params}`, {
      cache: "no-store",
      signal: controller.signal,
    })
      .then((res) => (res.ok ? res.json() : null))
      .then((envelope: ApiEnvelope<ApplicationSummary[]> | null) => {
        if (controller.signal.aborted || !Array.isArray(envelope?.data)) return;
        const map = new Map<string, ApplicationSummary>();
        for (const item of envelope.data) {
          if (!map.has(item.application_id)) {
            map.set(item.application_id, item);
          }
        }
        setApplications(map);
      })
      .catch(() => {});
    return () => controller.abort();
  }, [tab, range, custom?.from, custom?.to, demoEdition]);

  return { clients, applications };
}

type DiagnosticKey =
  "wal" | "historyDays" | "sampling" | "pendingAttribution" | "diagnosisDelay";

function DiagnosticHelp({ field }: { field: DiagnosticKey }) {
  const t = useTranslations("quality");
  const [open, setOpen] = useState(false);
  const text = t(`help.${field}`);
  return (
    <Tooltip open={open} onOpenChange={setOpen}>
      <TooltipTrigger>
        <button
          type="button"
          onClick={() => setOpen((prev) => !prev)}
          className="inline-flex size-5 shrink-0 items-center justify-center rounded text-foreground-muted hover:bg-surface-hover hover:text-foreground focus-visible:ring-2 focus-visible:ring-accent"
          aria-label={t("about", { name: t(field) })}
        >
          <CircleHelp className="size-3.5" aria-hidden="true" />
        </button>
      </TooltipTrigger>
      <TooltipContent
        side="top"
        className="max-w-[min(17rem,calc(100vw-1rem))] px-3 py-2 text-xs font-normal leading-relaxed"
      >
        {text}
      </TooltipContent>
    </Tooltip>
  );
}

function GatewaySummary({
  status,
  config,
  onSettings,
}: Pick<QualityData, "status" | "config"> & {
  onSettings: () => void;
}) {
  const t = useTranslations("quality");
  const { gatewayName } = useGatewayStatus();
  const displayName =
    gatewayName && gatewayName !== status.gateway_id
      ? gatewayName
      : t("gatewayName");
  const statusLabel =
    /^[a-z_]+$/.test(status.status) && t.has(`statusLabels.${status.status}`)
      ? t(`statusLabels.${status.status}`)
      : status.status;
  return (
    <Card size="sm" className="gap-0 overflow-hidden p-0">
      <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5">
        <div className="flex min-w-0 flex-1 basis-56 items-center gap-3">
          <div className="hidden size-9 shrink-0 items-center justify-center rounded-lg border border-border bg-surface-subtle text-foreground-secondary sm:flex">
            <Router className="size-4" aria-hidden="true" />
          </div>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <strong className="break-words text-sm font-semibold tracking-tight text-foreground">
                {displayName}
              </strong>
              <StatusBadge
                status={qualityBadgeStatus(status.status)}
                label={statusLabel}
              />
            </div>
            <div className="mt-1.5 flex flex-wrap items-center gap-x-3.5 gap-y-1 text-xs text-foreground-muted">
              <span className="inline-flex items-center gap-1.5 tabular-nums">
                <Clock className="size-3 shrink-0" aria-hidden="true" />
                {t("lastSeen")}{" "}
                <span className="font-medium text-foreground-secondary">
                  {formatTimestamp(status.last_seen_ms, "relative")}
                </span>
              </span>
              <span
                className="hidden h-3 w-px bg-border sm:inline-block"
                aria-hidden="true"
              />
              <span className="inline-flex items-center gap-1.5 tabular-nums">
                <HardDrive className="size-3 shrink-0" aria-hidden="true" />
                {t("storage")}{" "}
                <span className="font-mono font-medium text-foreground-secondary">
                  {formatBytes(status.physical_bytes ?? status.storage_bytes)}
                </span>
              </span>
              <span
                className="hidden h-3 w-px bg-border sm:inline-block"
                aria-hidden="true"
              />
              <span className="inline-flex items-center gap-1.5">
                <CheckCircle2
                  className={
                    config.ack_status === "applied"
                      ? "size-3 shrink-0 text-success"
                      : "size-3 shrink-0 text-warning"
                  }
                  aria-hidden="true"
                />
                {t("gatewayAck", { ack: config.ack_status })}
              </span>
            </div>
          </div>
        </div>
        <div className="flex w-full items-center gap-2 sm:w-auto">
          <Button
            size="sm"
            className="flex-1 sm:flex-none"
            variant="outline"
            onClick={onSettings}
          >
            <Settings2 className="size-3.5" aria-hidden="true" />
            {t("settings")}
          </Button>
        </div>
      </div>
      <div
        data-quality-diagnostics=""
        className="border-t border-border bg-surface-subtle/40 px-4 py-3 text-xs"
      >
        <dl className="grid grid-cols-2 gap-x-5 gap-y-3 sm:grid-cols-3 lg:grid-cols-5">
          {(
            [
              [
                "wal",
                status.wal_bytes == null ? "—" : formatBytes(status.wal_bytes),
              ],
              ["historyDays", status.retained_days?.toFixed(2) ?? "—"],
              ["sampling", status.sampling_level ?? "—"],
              ...(status.pro
                ? ([
                    ["pendingAttribution", status.attribution_pending ?? "—"],
                    [
                      "diagnosisDelay",
                      status.rule_lag_ms == null
                        ? "—"
                        : status.rule_lag_ms / 1000,
                    ],
                  ] as const)
                : []),
            ] as const
          ).map(([label, value]) => (
            <div key={label} className="min-w-0">
              <div className="flex items-center gap-1">
                <dt className="truncate text-[10px] font-semibold uppercase tracking-wider text-foreground-muted">
                  {t(label)}
                </dt>
                <DiagnosticHelp field={label} />
              </div>
              <dd className="mt-0.5 font-mono text-sm font-semibold tabular-nums text-foreground">
                {value}
              </dd>
            </div>
          ))}
        </dl>
      </div>
    </Card>
  );
}

function Results({
  state,
  scope,
  selectTarget,
  targets,
  clients,
  applications,
}: {
  state: ReturnType<typeof useQuality>;
  scope: Scope;
  selectTarget?: (id: string) => void;
  targets?: Map<string, Target>;
  clients?: Map<string, ClientSummary>;
  applications?: Map<string, ApplicationSummary>;
}) {
  const t = useTranslations("quality");
  const tDemo = useTranslations("common.demoEdition");
  const { isDemo, setDemoEdition, openUpgradeModal } = useRuntimeMode();
  const { data, error, reload } = state;
  const { tab, client_id, application_id } = scope;
  const detail = !!client_id || !!application_id;
  const problem = error && (
    <ErrorState title={t("title")} message={t(error)} onRetry={reload} />
  );
  if (!data) return problem || <SkeletonBox className="h-56" />;
  const { status, locked, disabled, rows } = data;
  const measurements = scope.measurements ?? "passive";
  const preset =
    data.focus && automaticTargetKind(targets?.get(data.focus.id)?.host ?? "");
  const method =
    data.focus?.method ||
    data.selectedSource?.method ||
    scope.method ||
    targets?.get(scope.target_id ?? "")?.method;
  return (
    <>
      {problem}
      {status.reason_codes.length > 0 && (
        <div
          data-quality-reasons=""
          className="flex items-start gap-2.5 rounded-lg border border-warning/30 bg-warning-soft/80 px-3.5 py-2.5 text-xs text-warning"
        >
          <AlertTriangle
            className="mt-0.5 size-3.5 shrink-0"
            aria-hidden="true"
          />
          <div className="min-w-0 flex-1 space-y-1">
            <div className="font-medium">{t("reasons")}</div>
            <ul className="space-y-1">
              {status.reason_codes.map((code) => {
                const valid = /^[a-z0-9_]+$/.test(code);
                const label =
                  valid && t.has(`reasonCodes.${code}` as never)
                    ? t(`reasonCodes.${code}` as never)
                    : code;
                const desc =
                  valid && t.has(`reasonCodeDescriptions.${code}` as never)
                    ? t(`reasonCodeDescriptions.${code}` as never)
                    : null;
                const detailCount =
                  code === "attribution_drop" &&
                  (status.attribution_drops ?? 0) > 0
                    ? t("attributionDropsCount", {
                        count: status.attribution_drops ?? 0,
                      })
                    : code === "queue_drop" && (status.dropped_windows ?? 0) > 0
                      ? t("queueDropsCount", {
                          count: status.dropped_windows ?? 0,
                        })
                      : null;
                return (
                  <li key={code} className="leading-relaxed">
                    <span className="font-medium">{label}</span>
                    {detailCount && (
                      <span className="ml-1.5 inline-flex items-center rounded border border-warning/30 bg-surface/60 px-1.5 py-0.5 font-mono text-[10px] tabular-nums">
                        {detailCount}
                      </span>
                    )}
                    {desc && (
                      <span className="ml-1.5 text-warning/85">{desc}</span>
                    )}
                  </li>
                );
              })}
            </ul>
          </div>
        </div>
      )}
      {!detail &&
        (tab === "clients" ||
          tab === "applications" ||
          tab === "congestion") && (
          <div className="flex items-start gap-2 rounded-lg border border-border bg-surface-subtle/60 px-3.5 py-2.5 text-xs leading-relaxed text-foreground-secondary">
            <Info
              className="mt-0.5 size-3.5 shrink-0 text-foreground-muted"
              aria-hidden="true"
            />
            <p>{t(`intro.${tab}`)}</p>
          </div>
        )}
      {data.selectedSource && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-surface px-3.5 py-2 text-xs">
          <div className="flex flex-wrap items-center gap-2 text-foreground-muted">
            <Route className="size-3.5 shrink-0" aria-hidden="true" />
            <span className="font-medium text-foreground-secondary">
              {t("observedPath")}
            </span>
          </div>
          <Select
            value={observationKey(data.selectedSource)}
            onValueChange={state.chooseSource}
          >
            <SelectTrigger
              className="h-7 max-w-full text-xs"
              aria-label={t("observedPath")}
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {data.sources.map((item) => {
                const dns = item.method === "passive_dns";
                const scope =
                  dns &&
                  (item.id === "forwarded_dns" ||
                    item.id === "client_to_router")
                    ? t(item.id)
                    : null;
                const index =
                  dns || item.method === "passive_tcp"
                    ? /^if-([0-9]+)$/.exec(item.path)?.[1]
                    : undefined;
                const path = index
                  ? item.interface_name || t("interfaceIndex", { index })
                  : item.path || t("defaultRoute");
                const method =
                  item.method === "availability"
                    ? t("wanAvailability")
                    : dns
                      ? t("passive_dns")
                      : t("passive_tcp");
                return (
                  <SelectItem
                    key={observationKey(item)}
                    value={observationKey(item)}
                  >
                    {[scope, method, item.family.toUpperCase(), path]
                      .filter(Boolean)
                      .join(" · ")}
                  </SelectItem>
                );
              })}
            </SelectContent>
          </Select>
        </div>
      )}
      {data.focus && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-surface px-3.5 py-2.5 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1.5 text-foreground-muted">
              <Crosshair className="size-3.5 shrink-0" aria-hidden="true" />
              <span>{t("chartTarget")}</span>
            </span>
            <strong className="font-semibold text-foreground">
              {targets?.get(data.focus.id)?.label ||
                data.focus.label ||
                data.focus.id}
            </strong>
            <span className="inline-flex items-center rounded border border-border bg-surface-subtle px-1.5 py-0.5 font-mono text-[11px] font-medium text-foreground-secondary">
              {[
                data.focus.method.toUpperCase(),
                data.focus.family.toUpperCase(),
                data.focus.path || t("defaultRoute"),
              ].join(" · ")}
            </span>
          </div>
          <span className="text-[11px] text-foreground-muted">
            {t("latestSource")}
          </span>
        </div>
      )}
      {data.focus?.results?.local_error && !data.focus.attempts ? (
        <div className="flex items-start gap-2.5 rounded-lg border border-warning/30 bg-warning-soft/80 px-3.5 py-2.5 text-xs leading-relaxed text-warning">
          <AlertTriangle
            className="mt-0.5 size-3.5 shrink-0"
            aria-hidden="true"
          />
          <p role="status">
            {t(
              preset === "gatewayPreset"
                ? "gatewayProbeError"
                : preset === "dnsPreset"
                  ? "dnsProbeError"
                  : "localProbeError",
            )}
          </p>
        </div>
      ) : null}
      {(locked || disabled) && (
        <Card className="flex flex-col items-center justify-center gap-3 rounded-lg border-dashed bg-surface p-8 text-center">
          <div className="flex size-10 items-center justify-center rounded-full border border-border bg-surface-subtle text-foreground-muted">
            <LockKeyhole className="size-4.5" aria-hidden="true" />
          </div>
          <p className="max-w-md text-xs leading-relaxed text-foreground-secondary">
            {t(locked ? "locked" : "disabled")}
          </p>
          {locked && isDemo && (
            <div className="flex flex-wrap items-center justify-center gap-2 pt-1">
              <Button
                type="button"
                size="sm"
                onClick={() => setDemoEdition("pro")}
                className="h-7 gap-1.5 text-xs"
              >
                <ArrowLeftRight className="size-3" aria-hidden="true" />
                <span>{tDemo("switchToPro")}</span>
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => openUpgradeModal("quality_locked")}
                className="h-7 gap-1 text-xs"
              >
                <Sparkles className="size-3" aria-hidden="true" />
                <span>{tDemo("viewProPlans")}</span>
              </Button>
            </div>
          )}
          {detail && (
            <Link
              href="/network-quality"
              className="inline-flex h-7 items-center gap-1.5 rounded-md border border-border bg-surface-subtle px-3 text-xs font-medium text-accent transition-colors hover:bg-surface-hover"
            >
              {t("title")}
            </Link>
          )}
        </Card>
      )}
      {data.overview && (
        <>
          <SummaryCards
            overview={data.overview}
            measurements={measurements}
            method={method}
          />
          {!locked && !disabled && (
            <Trends data={data} measurements={measurements} method={method} />
          )}
        </>
      )}
      {tab === "connectivity" && (
        <Observations
          kind="targets"
          targets={targets}
          rows={rows.filter(
            (row) =>
              (!scope.target_id || row.id === scope.target_id) &&
              (!scope.method || row.method === scope.method),
          )}
          onSelect={selectTarget}
        />
      )}
      {tab === "overview" && <InterfaceHealth data={data} />}
      {tab === "clients" && !status.pro && !detail && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border/80 bg-surface-subtle/50 px-3.5 py-2 text-xs text-foreground-muted">
          <div className="flex items-center gap-2">
            <LockKeyhole className="size-3.5 shrink-0" aria-hidden="true" />
            <p>{t("basic")}</p>
          </div>
          {isDemo && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setDemoEdition("pro")}
              className="h-6 gap-1 text-[11px]"
            >
              <ArrowLeftRight className="size-3" aria-hidden="true" />
              <span>{tDemo("switchToPro")}</span>
            </Button>
          )}
        </div>
      )}
      {!locked && !disabled && (
        <>
          {!detail && tab === "clients" && (
            <Observations rows={rows} kind="clients" clients={clients} />
          )}
          {!detail && tab === "applications" && (
            <Observations
              rows={rows}
              kind="applications"
              applications={applications}
            />
          )}
          {tab === "events" && (
            <Events
              key={status.gateway_id}
              gateway={status.gateway_id}
              events={data.events}
              clients={clients}
              applications={applications}
              targets={targets}
            />
          )}
          {tab === "congestion" && (
            <>
              <Trends data={data} congested />
              <InterfaceHealth data={data} />
            </>
          )}
        </>
      )}
    </>
  );
}

export function QualityDetail({
  clientId,
  applicationId,
  range = "24h",
  from,
  to,
}: {
  clientId?: number;
  applicationId?: string;
  range?: TimeRangeValue;
  from?: string;
  to?: string;
}) {
  const scope: Scope = {
    tab: clientId ? "clients" : "applications",
    measurements: "passive",
    range,
    from,
    to,
    client_id: clientId,
    application_id: applicationId,
  };
  const state = useQuality(scope);
  const t = useTranslations("quality");
  return (
    <div className="space-y-4">
      {clientId && (
        <div className="flex items-start gap-2 rounded-lg border border-border bg-surface-subtle/60 px-3.5 py-2 text-xs text-foreground-secondary">
          <Info
            className="mt-0.5 size-3.5 shrink-0 text-foreground-muted"
            aria-hidden="true"
          />
          <p>{t("clientScope")}</p>
        </div>
      )}
      <Results scope={scope} state={state} />
    </div>
  );
}

function DefaultTargetButton({
  storageKey,
  target,
  configured,
  onChange,
}: {
  storageKey: string;
  target: string;
  configured: boolean;
  onChange: () => void;
}) {
  const t = useTranslations("quality");
  const [saved, setSaved] = useState(() => readTargetPreference(storageKey));
  const [failed, setFailed] = useState(false);
  const current = !!target && target === saved;
  const clear = current || !target;
  const label = t(clear && saved ? "clearDefaultTarget" : "setDefaultTarget");
  return (
    <>
      <Button
        type="button"
        variant="outline"
        size="sm"
        className="h-8 text-xs"
        disabled={clear ? !saved : !configured}
        onClick={() => {
          try {
            if (clear) localStorage.removeItem(storageKey);
            else localStorage.setItem(storageKey, target);
            setSaved(clear ? "" : target);
            setFailed(false);
            onChange();
          } catch {
            setFailed(true);
          }
        }}
      >
        <Star
          aria-hidden="true"
          className={current ? "fill-current text-amber-500" : undefined}
        />
        {label}
      </Button>
      {failed && (
        <span className="text-xs text-destructive" role="alert">
          {t("defaultTargetError")}
        </span>
      )}
    </>
  );
}

export function NetworkQualityDashboard() {
  const username = useAuthUser();
  const t = useTranslations("quality");
  const { demoEdition } = useRuntimeMode();

  const [params, setParams] = useSearchParams();
  const [pagination, setPagination] = useState<{
    key: string;
    history: string[];
  }>({ key: "", history: [] });
  const tab = tabs.find((key) => key === params.get("tab")) ?? "overview";
  const [range, setRange] = useState<TimeRangeValue>("24h");
  const [custom, setCustom] = useState<CustomDateRange>();
  const [settings, open] = useState(false);
  // Undefined requests the saved default. An empty string explicitly shows all.
  const [manualTarget, selectTarget] = useState<string>();
  const [previousTab, setPreviousTab] = useState(tab);
  const [method, selectMethod] = useState("");
  const [manualSource, selectSource] = useState("passive_tcp");
  if (previousTab !== tab) {
    setPreviousTab(tab);
    selectTarget(undefined);
    selectMethod("");
    selectSource("passive_tcp");
  }
  const [listSource, selectListSource] = useState("");
  const observationList = tab === "clients" || tab === "applications";
  const selectMethodFilter = observationList
    ? selectListSource
    : tab === "overview"
      ? selectSource
      : selectMethod;
  const activeOverview =
    tab === "overview" &&
    !manualSource.startsWith("passive_") &&
    manualSource !== "wan";
  const requestScope: Scope = {
    tab,
    range,
    ...custom,
    ...(tab === "overview"
      ? {
          measurements:
            manualSource === "wan"
              ? "wan"
              : manualSource.startsWith("passive_")
                ? "passive"
                : "active",
          method:
            manualSource === "wan" || manualSource === "active"
              ? ""
              : manualSource,
        }
      : {}),

    ...(activeOverview || tab === "connectivity" || tab === "congestion"
      ? { target_id: manualTarget, measurements: "active" }
      : {}),
    ...(tab === "connectivity" ? { method } : {}),
    ...(observationList ? { method: listSource } : {}),
  };
  const key = JSON.stringify(requestScope);
  const history = pagination.key === key ? pagination.history : [];
  const page = history.length + 1;
  const state = useQuality(
    {
      ...requestScope,
      ...(tab === "events"
        ? { cursor: history.at(-1) }
        : page > 1
          ? { page }
          : {}),
    },
    manualTarget === undefined ? username : undefined,
  );
  const { data, gateway, reload } = state;
  const target = manualTarget ?? data?.defaultTarget ?? "";
  const source =
    data?.defaultTarget && tab === "overview" ? "active" : manualSource;
  const scope: Scope = data?.defaultTarget
    ? { ...requestScope, target_id: target, measurements: "active", method: "" }
    : requestScope;
  const { clients, applications } = useQualityEntities(tab, range, custom);
  const targetMap = useMemo(
    () => buildTargetMap(gateway?.config),
    [gateway?.config],
  );
  const chooseTarget = (id: string) => {
    selectTarget(id);
    if (tab === "overview" && source === "active") selectSource("active");
    if (
      tab === "overview" &&
      id &&
      source !== "active" &&
      targetMap.get(id)?.method !== source
    )
      selectSource("active");
    if (
      tab === "connectivity" &&
      id &&
      method &&
      targetMap.get(id)?.method !== method
    )
      selectMethod("");
  };
  const chooseMethod = (value: string) => {
    selectMethodFilter(value);
    if (manualTarget === undefined) selectTarget(target);
    if (
      (tab === "connectivity" ||
        (tab === "overview" && methods.some((m) => m === value))) &&
      value &&
      target &&
      targetMap.get(target)?.method !== value
    )
      selectTarget("");
  };
  const showPassiveMethods =
    tab === "clients" ||
    (tab === "applications" &&
      gateway?.status.pro &&
      gateway.config.effective?.enabled &&
      gateway.config.effective.deep_enabled);
  const targetOptions = new Map(
    [
      ...(target ? [{ id: target, label: target }] : []),
      ...(data?.observedTargets ?? []),
      ...(gateway?.config.desired.targets ?? []),
      ...(gateway?.config.effective?.targets ?? []),
    ].map((row) => {
      const meta = targetMap.get(row.id);
      const label = meta?.label || row.label || row.id;
      return [row.id, label] as const;
    }),
  );
  const preferenceKey =
    gateway && targetPreferenceKey(username, gateway.status.gateway_id, tab);
  const targetPlaceholder = t(
    tab === "connectivity" ? "allTargets" : "autoTarget",
  );
  const showFilters =
    tab === "overview" ||
    tab === "connectivity" ||
    (tab === "congestion" && Boolean(data && !data.locked && !data.disabled));
  return (
    <AppLayout
      username={username}
      title={t("title")}
      subtitle={t("subtitle")}
      toolbar={
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex min-w-0 flex-wrap items-center gap-2">
            <Tabs
              variant="pill"
              className="w-auto"
              value={tab}
              onValueChange={(value) => setParams({ tab: value })}
            >
              <TabsList
                data-quality-tabs=""
                className="min-h-8 h-auto flex-wrap border border-border bg-surface-subtle/80 p-0.5"
              >
                {tabs.map((key) => {
                  const TabIcon = TAB_ICONS[key];
                  const isProTab = [
                    "applications",
                    "congestion",
                    "events",
                  ].includes(key);
                  return (
                    <TabsTrigger
                      className="h-7 gap-1 px-2.5 text-xs font-medium transform-none!"
                      key={key}
                      value={key}
                    >
                      <TabIcon
                        className="size-3.5 shrink-0 opacity-75"
                        aria-hidden="true"
                      />
                      {isProTab ? (
                        <span
                          className={
                            gateway?.status.pro
                              ? ""
                              : "relative inline-flex items-center pr-4"
                          }
                        >
                          {t(key)}
                          {gateway?.status.pro === false && (
                            <LockKeyhole
                              className="absolute right-0 size-3"
                              aria-label="Pro"
                            />
                          )}
                        </span>
                      ) : (
                        t(key)
                      )}
                    </TabsTrigger>
                  );
                })}
              </TabsList>
            </Tabs>
            {showFilters &&
              (tab !== "overview" || scope.measurements === "active") && (
                <>
                  <Select
                    className="min-w-0 max-w-full"
                    value={target}
                    onValueChange={chooseTarget}
                  >
                    <SelectTrigger
                      aria-label={t("targets")}
                      className="h-8 w-48 max-w-full text-xs"
                    >
                      <SelectValue>
                        {targetOptions.get(target) ?? targetPlaceholder}
                      </SelectValue>
                    </SelectTrigger>
                    <SelectContent className="max-w-80">
                      <SelectItem value="">{targetPlaceholder}</SelectItem>
                      {Array.from(targetOptions, ([id, label]) => (
                        <SelectItem key={id} value={id}>
                          {label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  {preferenceKey && (
                    <DefaultTargetButton
                      key={preferenceKey}
                      storageKey={preferenceKey}
                      target={target}
                      configured={targetMap.has(target)}
                      onChange={() => chooseTarget(target)}
                    />
                  )}
                </>
              )}
            {((showFilters && tab !== "congestion") || showPassiveMethods) && (
              <Select
                value={
                  tab === "overview"
                    ? source
                    : observationList
                      ? listSource
                      : method
                }
                onValueChange={chooseMethod}
              >
                <SelectTrigger
                  aria-label={t(
                    tab === "overview" ? "measurementSource" : "method",
                  )}
                  className="h-8 min-w-32 text-xs"
                >
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {tab !== "overview" && (
                    <SelectItem value="">
                      {t(observationList ? "allPassiveMethods" : "allMethods")}
                    </SelectItem>
                  )}
                  {(tab === "overview" || observationList) &&
                    (["passive_tcp", "passive_dns"] as const).map((m) => (
                      <SelectItem key={m} value={m}>
                        {t(m)}
                      </SelectItem>
                    ))}
                  {tab === "overview" && (
                    <>
                      <SelectItem value="active">
                        {t("activeProbeSummary")}
                      </SelectItem>
                      <SelectItem value="wan">
                        {t("wanAvailability")}
                      </SelectItem>
                    </>
                  )}
                  {!observationList &&
                    methods.map((m) => (
                      <SelectItem key={m} value={m}>
                        {tab === "overview"
                          ? t("activeMethod", { method: m.toUpperCase() })
                          : m.toUpperCase()}
                      </SelectItem>
                    ))}
                </SelectContent>
              </Select>
            )}
          </div>
          <TimeRangePicker
            value={range}
            customRange={custom}
            onChange={(v, c) => {
              setRange(v);
              setCustom(c);
            }}
          />
        </div>
      }
    >
      <DemoComparisonBanner context="quality" />
      {gateway && <GatewaySummary {...gateway} onSettings={() => open(true)} />}
      <Results
        state={state}
        scope={scope}
        selectTarget={chooseTarget}
        targets={targetMap}
        clients={clients}
        applications={applications}
      />
      {(page > 1 || data?.hasMore) && (
        <div className="flex items-center justify-end gap-3 rounded-lg border border-border bg-surface px-4 py-2 text-xs text-foreground-muted">
          <span
            aria-live="polite"
            className="font-mono font-medium tabular-nums text-foreground-secondary"
          >
            {page}
          </span>
          <PaginationButtons
            hasPrevious={page > 1}
            hasNext={!!data?.hasMore && page < 10000}
            onPreviousPage={() =>
              setPagination({ key, history: history.slice(0, -1) })
            }
            onNextPage={() =>
              setPagination({
                key,
                history: [...history, data?.nextCursor ?? ""],
              })
            }
          />
        </div>
      )}
      {settings && gateway && (
        <QualitySettings
          key={`${gateway.status.gateway_id}-${demoEdition}`}
          data={gateway}
          onClose={() => open(false)}
          onSaved={(targets) => {
            setPagination({ key: "", history: [] });
            if (!target) return;
            const saved = targets.get(target);
            selectTarget(saved?.id ?? "");
            if (saved && method && method !== saved.method) selectMethod("");
            if (
              saved &&
              methods.some((m) => m === source) &&
              source !== saved.method
            )
              selectSource("active");
          }}
          reload={reload}
        />
      )}
    </AppLayout>
  );
}
