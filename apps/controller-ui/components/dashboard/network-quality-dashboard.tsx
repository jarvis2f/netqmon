import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router";
import { useTranslations } from "use-intl";
import {
  AlertTriangle,
  Boxes,
  CircleHelp,
  Clock,
  Gauge,
  GitCommitHorizontal,
  Globe2,
  HardDrive,
  LayoutDashboard,
  LockKeyhole,
  MonitorSmartphone,
  Router,
  Settings2,
} from "lucide-react";
import { AppLayout } from "@/components/app-shell/app-layout";
import { useGatewayStatus } from "@/components/app-shell/gateway-status-provider";
import { useAuthUser } from "@/components/auth-guard";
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
  buildTargetMap,
  loadQuality,
  methods,
  QualityError,
  tabs,
  type QualityData,
  type Scope,
  type Tab,
  type Target,
} from "@/lib/quality";
import { Events, InterfaceHealth, Observations } from "./quality/observations";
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

function useQuality(scope: Scope) {
  const [attempt, retry] = useState(0);
  const key = JSON.stringify(scope);
  const [result, setResult] = useState<{
    key: string;
    data?: QualityData;
    error?: string;
  }>();
  useEffect(() => {
    let timer: number | undefined;
    let active: AbortController | undefined;
    async function refresh() {
      window.clearTimeout(timer);
      active?.abort();
      if (document.hidden) return;
      const controller = new AbortController();
      active = controller;
      const { signal } = controller;
      try {
        const data = await loadQuality(JSON.parse(key), signal);
        if (!signal.aborted) setResult({ key, data });
      } catch (error) {
        if (!signal.aborted) {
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
        if (!signal.aborted) timer = window.setTimeout(refresh, 20000);
      }
    }
    void refresh();
    document.addEventListener("visibilitychange", refresh);
    return () => {
      active?.abort();
      window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", refresh);
    };
  }, [key, attempt]);
  return {
    ...(result?.key === key ? result : {}),
    // Gateway metadata is shared across tabs. Keep observations scoped to the current request.
    gateway: result?.data && {
      status: result.data.status,
      config: result.data.config,
    },
    reload: () => retry((n) => n + 1),
  };
}

function useQualityEntities(
  tab: Tab,
  range: TimeRangeValue,
  custom?: CustomDateRange,
) {
  const [clients, setClients] = useState<Map<string, ClientSummary>>(
    () => new Map(),
  );
  const [applications, setApplications] = useState<
    Map<string, ApplicationSummary>
  >(() => new Map());

  useEffect(() => {
    if (tab !== "clients") return;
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
        }
        setClients(map);
      })
      .catch(() => {});
    return () => controller.abort();
  }, [tab]);

  useEffect(() => {
    if (tab !== "applications") return;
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
  }, [tab, range, custom?.from, custom?.to]);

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
  const displayName = gatewayName || status.gateway_id;
  const showGatewayId =
    Boolean(gatewayName) &&
    Boolean(status.gateway_id) &&
    gatewayName !== status.gateway_id;
  const statusLabel =
    /^[a-z_]+$/.test(status.status) && t.has(`statusLabels.${status.status}`)
      ? t(`statusLabels.${status.status}`)
      : status.status;
  return (
    <Card size="sm" className="gap-3 px-4 py-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex min-w-0 flex-1 basis-56 items-center gap-3">
          <div className="hidden size-9 shrink-0 items-center justify-center rounded-md border border-border bg-surface-subtle text-foreground-secondary sm:flex">
            <Router className="size-4" />
          </div>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <strong className="break-words text-sm font-semibold text-foreground">
                {displayName}
              </strong>
              <StatusBadge
                status={qualityBadgeStatus(status.status)}
                label={statusLabel}
              />
              {showGatewayId && (
                <span className="rounded border border-border bg-surface-subtle px-1.5 py-0.5 font-mono text-[10px] text-foreground-muted">
                  {status.gateway_id}
                </span>
              )}
            </div>
            <div className="mt-1 flex flex-wrap gap-x-4 gap-y-1 text-xs text-foreground-muted">
              <span className="inline-flex items-center gap-1">
                <Clock className="size-3 shrink-0" aria-hidden="true" />
                {t("lastSeen")}{" "}
                {formatTimestamp(status.last_seen_ms, "relative")}
              </span>
              <span className="inline-flex items-center gap-1">
                <HardDrive className="size-3 shrink-0" aria-hidden="true" />
                {t("storage")}{" "}
                {formatBytes(status.physical_bytes ?? status.storage_bytes)}
              </span>
              <span className="inline-flex items-center gap-1">
                <GitCommitHorizontal
                  className="size-3 shrink-0"
                  aria-hidden="true"
                />
                {t("revision", {
                  revision: config.revision,
                  ack: config.ack_status,
                })}
              </span>
            </div>
          </div>
        </div>
        <div className="flex w-full items-center gap-2 sm:w-auto">
          <Button
            className="flex-1 sm:flex-none"
            variant="outline"
            onClick={onSettings}
          >
            <Settings2 className="size-4" />
            {t("settings")}
          </Button>
        </div>
      </div>
      <div
        data-quality-diagnostics=""
        className="border-t border-border pt-2.5 text-xs text-foreground-muted"
      >
        <div className="mb-2 text-[11px] font-medium text-foreground-muted">
          {t("diagnostics")}
        </div>
        <dl className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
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
            <div key={label}>
              <div className="flex items-center gap-0.5">
                <dt>{t(label)}</dt>
                <DiagnosticHelp field={label} />
              </div>
              <dd className="mt-1 font-mono font-medium tabular-nums text-foreground">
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
  const { data, error, reload } = state;
  const { tab, client_id, application_id } = scope;
  const detail = !!client_id || !!application_id;
  const problem = error && (
    <ErrorState title={t("title")} message={t(error)} onRetry={reload} />
  );
  if (!data) return problem || <SkeletonBox className="h-56" />;
  const { status, locked, disabled, rows } = data;
  const measurements = scope.measurements ?? "passive";
  const method = scope.method || targets?.get(scope.target_id ?? "")?.method;
  return (
    <>
      {problem}
      {status.reason_codes.length > 0 && (
        <div className="flex items-start gap-2 rounded-md border border-warning/25 bg-warning-soft p-3 text-xs text-warning">
          <AlertTriangle
            className="mt-0.5 size-3.5 shrink-0"
            aria-hidden="true"
          />
          <p className="break-words">
            {t("reasons")} · {status.reason_codes.join(" · ")}
          </p>
        </div>
      )}
      {(locked || disabled) && (
        <Card className="flex-row items-center gap-3 p-4 text-sm">
          <LockKeyhole className="size-4 shrink-0 text-foreground-muted" />
          <span>{t(locked ? "locked" : "disabled")}</span>
          {detail && (
            <Link href="/network-quality" className="text-accent">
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
          targetRevision={
            data.config.ack_status === "applied"
              ? String(data.config.revision)
              : undefined
          }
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
        <p className="text-xs text-foreground-muted">{t("basic")}</p>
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
    <>
      {clientId && (
        <p className="text-xs text-foreground-muted">{t("clientScope")}</p>
      )}
      <Results scope={scope} state={state} />
    </>
  );
}

export function NetworkQualityDashboard() {
  const username = useAuthUser();
  const t = useTranslations("quality");
  const pager = useTranslations("common.pagination");
  const [params, setParams] = useSearchParams();
  const [pagination, setPagination] = useState<{
    key: string;
    history: string[];
  }>({ key: "", history: [] });
  const tab = tabs.find((key) => key === params.get("tab")) ?? "overview";
  const [range, setRange] = useState<TimeRangeValue>("24h");
  const [custom, setCustom] = useState<CustomDateRange>();
  const [settings, open] = useState(false);
  const [target, selectTarget] = useState("");
  const [method, selectMethod] = useState("");
  const [source, selectSource] = useState("passive_tcp");
  const [listSource, selectListSource] = useState("");
  const observationList = tab === "clients" || tab === "applications";
  const selectMethodFilter = observationList
    ? selectListSource
    : tab === "overview"
      ? selectSource
      : selectMethod;
  const scope: Scope = {
    tab,
    range,
    ...custom,
    ...(tab === "overview"
      ? {
          measurements:
            source === "wan"
              ? "wan"
              : source.startsWith("passive_")
                ? "passive"
                : "active",
          method: source === "wan" || source === "active" ? "" : source,
        }
      : {}),
    ...(tab === "connectivity" || tab === "congestion"
      ? { target_id: target, measurements: "active" }
      : {}),
    ...(tab === "connectivity" ? { method } : {}),
    ...(observationList ? { method: listSource } : {}),
  };
  const key = JSON.stringify(scope);
  const history = pagination.key === key ? pagination.history : [];
  const page = history.length + 1;
  const state = useQuality({
    ...scope,
    ...(tab === "events"
      ? { cursor: history.at(-1) }
      : page > 1
        ? { page }
        : {}),
  });
  const { data, gateway, reload } = state;
  const { clients, applications } = useQualityEntities(tab, range, custom);
  const targetMap = useMemo(
    () => buildTargetMap(gateway?.config),
    [gateway?.config],
  );
  const chooseTarget = (id: string) => {
    selectTarget(id);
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
    if (
      tab === "connectivity" &&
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
      ...(tab === "connectivity" ? (data?.rows ?? []) : []),
      ...(gateway?.config.desired.targets ?? []),
      ...(gateway?.config.effective?.targets ?? []),
    ].map((row) => {
      const meta = targetMap.get(row.id);
      const label = meta?.label || row.label || row.id;
      return [row.id, label] as const;
    }),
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
            {showFilters && tab !== "overview" && (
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
                    {targetOptions.get(target) ?? t("allTargets")}
                  </SelectValue>
                </SelectTrigger>
                <SelectContent className="max-w-80">
                  <SelectItem value="">{t("allTargets")}</SelectItem>
                  {Array.from(targetOptions, ([id, label]) => (
                    <SelectItem key={id} value={id}>
                      {label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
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
        <div className="flex items-center justify-end gap-3 text-xs">
          <Button
            variant="outline"
            size="sm"
            disabled={page === 1}
            onClick={() =>
              setPagination({ key, history: history.slice(0, -1) })
            }
          >
            {pager("previous")}
          </Button>
          <span aria-live="polite">{page}</span>
          <Button
            variant="outline"
            size="sm"
            disabled={!data?.hasMore || page >= 10000}
            onClick={() =>
              setPagination({
                key,
                history: [...history, data?.nextCursor ?? ""],
              })
            }
          >
            {pager("next")}
          </Button>
        </div>
      )}
      {settings && gateway && (
        <QualitySettings
          key={gateway.status.gateway_id}
          data={gateway}
          onClose={() => open(false)}
          reload={reload}
        />
      )}
    </AppLayout>
  );
}
