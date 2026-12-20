import { useEffect, useState } from "react";
import { useSearchParams } from "react-router";
import { useTranslations } from "use-intl";
import { Router, LockKeyhole, RefreshCw, Settings2 } from "lucide-react";
import { AppLayout } from "@/components/app-shell/app-layout";
import { useAuthUser } from "@/components/auth-guard";
import {
  TimeRangePicker,
  type TimeRangeValue,
  type CustomDateRange,
} from "@/components/data/time-range-picker";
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
import { formatBytes, formatTimestamp } from "@/lib/formatters";
import { Link } from "@/lib/navigation";
import {
  loadQuality,
  methods,
  QualityError,
  tabs,
  type QualityData,
  type Scope,
} from "@/lib/quality";
import { Events, Observations } from "./quality/observations";
import { QualitySettings } from "./quality/settings";
import { SummaryCards, Trends } from "./quality/trends";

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

function GatewaySummary({
  status,
  config,
  reload,
  onSettings,
}: Pick<QualityData, "status" | "config"> & {
  reload: () => void;
  onSettings: () => void;
}) {
  const t = useTranslations("quality");
  const a = useTranslations("common.actions");
  return (
    <Card size="sm" className="gap-2 px-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex min-w-0 flex-1 basis-56 items-center gap-3">
          <div className="hidden size-9 shrink-0 items-center justify-center rounded-md bg-surface-subtle text-foreground-secondary sm:flex">
            <Router className="size-4" />
          </div>
          <div className="min-w-0">
            <strong className="break-words text-sm font-medium">
              {status.gateway_id} · {status.status}
            </strong>
            <div className="mt-1 flex flex-wrap gap-x-4 gap-y-1 text-xs text-foreground-muted">
              <span>
                {t("lastSeen")}{" "}
                {formatTimestamp(status.last_seen_ms, "relative")}
              </span>
              <span>
                {t("storage")}{" "}
                {formatBytes(status.physical_bytes ?? status.storage_bytes)}
              </span>
              <span>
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
            variant="outline"
            size="icon"
            aria-label={a("refresh")}
            onClick={reload}
          >
            <RefreshCw />
          </Button>
          <Button
            className="flex-1 sm:flex-none"
            variant="outline"
            onClick={onSettings}
          >
            <Settings2 />
            {t("settings")}
          </Button>
        </div>
      </div>
      <details className="border-t border-border pt-2 text-xs text-foreground-muted">
        <summary className="w-fit cursor-pointer hover:text-foreground">
          {t("diagnostics")}
        </summary>
        <dl className="mt-2 grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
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
              <dt>{t(label)}</dt>
              <dd className="mt-1 font-medium text-foreground">{value}</dd>
            </div>
          ))}
        </dl>
      </details>
    </Card>
  );
}

function Results({
  state,
  scope,
  selectTarget,
}: {
  state: ReturnType<typeof useQuality>;
  scope: Scope;
  selectTarget?: (id: string) => void;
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
  return (
    <>
      {problem}
      {status.reason_codes.length > 0 && (
        <p className="break-words rounded-md bg-warning-soft p-3 text-xs text-warning">
          {t("reasons")} · {status.reason_codes.join(" · ")}
        </p>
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
          <SummaryCards overview={data.overview} />
          {!locked && !disabled && <Trends data={data} />}
        </>
      )}
      {tab === "connectivity" && (
        <Observations
          kind="targets"
          rows={rows.filter(
            (row) =>
              (!scope.target_id || row.id === scope.target_id) &&
              (!scope.method || row.method === scope.method),
          )}
          onSelect={selectTarget}
        />
      )}
      {tab === "overview" && (
        <Observations rows={data.interfaces} kind="interfaces" />
      )}
      {tab === "clients" && !status.pro && !detail && (
        <p className="text-xs text-foreground-muted">{t("basic")}</p>
      )}
      {!locked && !disabled && (
        <>
          {!detail && (tab === "clients" || tab === "applications") && (
            <Observations rows={rows} kind={tab} />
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
              <Observations rows={data.interfaces} kind="interfaces" />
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
  const [source, selectSource] = useState("");
  const scope: Scope = {
    tab,
    range,
    ...custom,
    ...(tab === "overview" ? { method: source } : {}),
    ...(tab === "connectivity" || tab === "congestion"
      ? { target_id: target }
      : {}),
    ...(tab === "connectivity" ? { method } : {}),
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
  const targetOptions = new Map(
    [
      ...(target ? [{ id: target, label: target }] : []),
      ...(tab === "connectivity" ? (data?.rows ?? []) : []),
      ...(gateway?.config.desired.targets ?? []),
      ...(gateway?.config.effective?.targets ?? []),
    ].map((row) => [row.id, row.label || row.id]),
  );
  return (
    <AppLayout
      username={username}
      title={t("title")}
      subtitle={t("subtitle")}
      toolbar={
        <div className="flex flex-wrap items-center justify-between gap-2">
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
              {tabs.map((key) => (
                <TabsTrigger
                  className="h-7 px-3 text-xs font-medium transform-none!"
                  key={key}
                  value={key}
                >
                  {["applications", "congestion", "events"].includes(key) ? (
                    <span
                      className={
                        gateway?.status.pro
                          ? "px-2"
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
              ))}
            </TabsList>
          </Tabs>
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
      {gateway && (
        <GatewaySummary
          {...gateway}
          reload={reload}
          onSettings={() => open(true)}
        />
      )}
      {(tab === "overview" ||
        tab === "connectivity" ||
        (tab === "congestion" && data && !data.locked && !data.disabled)) && (
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          {tab !== "overview" && (
            <Select
              className="min-w-0 max-w-full"
              value={target}
              onValueChange={selectTarget}
            >
              <SelectTrigger
                aria-label={t("targets")}
                className="w-44 max-w-full"
              >
                <SelectValue>
                  {targetOptions.get(target) ?? t("allTargets")}
                </SelectValue>
              </SelectTrigger>
              <SelectContent className="max-w-72">
                <SelectItem value="">{t("allTargets")}</SelectItem>
                {Array.from(targetOptions, ([id, label]) => (
                  <SelectItem key={id} value={id}>
                    {label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          )}
          {tab !== "congestion" && (
            <Select
              value={tab === "overview" ? source : method}
              onValueChange={tab === "overview" ? selectSource : selectMethod}
            >
              <SelectTrigger aria-label={t("method")} className="min-w-32">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="">{t("allMethods")}</SelectItem>
                {tab === "overview" && (
                  <SelectItem value="passive_tcp">
                    {t("passive_tcp")}
                  </SelectItem>
                )}
                {tab === "overview" && (
                  <SelectItem value="passive_dns">
                    {t("passive_dns")}
                  </SelectItem>
                )}
                {methods.map((m) => (
                  <SelectItem key={m} value={m}>
                    {m.toUpperCase()}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          )}
        </div>
      )}
      <Results state={state} scope={scope} selectTarget={selectTarget} />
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
