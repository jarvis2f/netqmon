"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useRouter } from "@/lib/navigation";
import { subscribeVisibleEventSource } from "@/lib/visible-event-source";
import { Activity, ArrowDown, ArrowUp, CircleAlert, Users } from "lucide-react";
import { useLocale, useTranslations } from "use-intl";
import { AppLayout } from "@/components/app-shell/app-layout";
import { useGatewayStatus } from "@/components/app-shell/gateway-status-provider";
import { DemoComparisonBanner } from "@/components/demo/demo-comparison-banner";
import { useRuntimeMode } from "@/components/runtime-mode-provider";
import { MetricCard } from "@/components/data/metric-card";
import { RankList, type RankItem } from "@/components/data/rank-list";
import { LookupValue } from "@/components/network/lookup-value";
import { SimpleTooltip } from "@/components/ui/tooltip";
import {
  CategoryDistribution,
  type CategoryItem,
} from "@/components/data/category-distribution";
import {
  GatewayHealth,
  type GatewayHealthData,
} from "@/components/dashboard/gateway-health";
import {
  formatCompactionIssue,
  formatIngestRejection,
  readApiErrorMessage,
} from "@/lib/operational-diagnostics";
import { OverviewBehaviorsCard } from "@/components/dashboard/behavior-summary-section";
import { ApplicationIcon } from "@/components/icons/application-icon";
import { ClientDeviceIcon } from "@/components/icons/client-device-icon";
import { CountryFlag } from "@/components/icons/country-flag";
import {
  TrafficChart,
  type TrafficDataPoint,
} from "@/components/data/traffic-chart";
import { formatIdentifier, splitBitrate } from "@/lib/formatters";
import type {
  IconMetadata,
  InsightsBehaviorsSummaryPayload,
} from "@/lib/network-types";

const MAX_REALTIME_POINTS = 900;

interface Throughput {
  upload_bytes_per_second: number;
  download_bytes_per_second: number;
}

interface RealtimePoint extends Throughput {
  timestamp: number;
}

interface RealtimeSnapshot {
  generated_at: number;
  total: Throughput;
  internet: Throughput;
  internal: Throughput;
  tunnel: Throughput;
  unknown: Throughput;
  clients?: Record<string, Throughput>;
  applications?: Record<string, Throughput>;
  active_flows?: Array<{ scope?: string }>;
  active_client_count?: number;
  active_internet_flow_count?: number;
  history_complete?: boolean;
  history: RealtimePoint[];
  gateway_health?: {
    observed_at: number;
    dropped_batches: number;
    dns_dropped_events: number;
    protocol_probe_dropped_events: number;
    agent_version: string;
    kernel_version: string;
    openwrt_version: string;
    hardware_flow_offload: "enabled" | "disabled" | "unknown";
    capture_interface: string;
    capture_interfaces?: string[];
    interface_delta_bytes: number;
    flow_delta_bytes: number;
    interface_counter_sanity: "ok" | "degraded" | "unknown" | "disabled";
  } | null;
}

interface OverviewData {
  gateway_status: string;
  realtime: RealtimeSnapshot;
  device_count: number;
  gateway: GatewayHealthData | null;
}

interface ApiEnvelope<T> {
  schema_version: number;
  data: T;
}

type RankingResource = "applications" | "clients" | "destinations";

interface SummaryItem {
  application_id?: string;
  category_id?: string;
  remote_ip?: string;
  id?: number;
  name?: string;
  mac?: string;
  country_code?: string | null;
  country_name?: string | null;
  domain?: string | null;
  icon?: IconMetadata | null;
  upload_bytes: number;
  download_bytes: number;
}

interface CategoryBreakdownItem {
  id?: string;
  name?: string;
  upload_bytes: number;
  download_bytes: number;
}

const EMPTY_SNAPSHOT: RealtimeSnapshot = {
  generated_at: 0,
  total: { upload_bytes_per_second: 0, download_bytes_per_second: 0 },
  internet: { upload_bytes_per_second: 0, download_bytes_per_second: 0 },
  internal: { upload_bytes_per_second: 0, download_bytes_per_second: 0 },
  tunnel: { upload_bytes_per_second: 0, download_bytes_per_second: 0 },
  unknown: { upload_bytes_per_second: 0, download_bytes_per_second: 0 },
  clients: {},
  applications: {},
  active_flows: [],
  history: [],
  gateway_health: null,
};

function metricRate(bytesPerSecond: number, available: boolean) {
  return available
    ? splitBitrate(bytesPerSecond * 8)
    : { value: "—", unit: "" };
}

export function OverviewDashboard({ username }: { username: string }) {
  const t = useTranslations("overview");
  const tDiag = useTranslations("overview.diagnosticsAlerts");
  const tNav = useTranslations("navigation");
  const { ingestRejection, compactionHealth } = useGatewayStatus();
  const locale = useLocale();
  const router = useRouter();
  const { demoEdition } = useRuntimeMode();
  const prevEditionRef = useRef(demoEdition);

  const [snapshot, setSnapshot] = useState<RealtimeSnapshot>(EMPTY_SNAPSHOT);
  const [deviceCount, setDeviceCount] = useState<number | null>(null);
  const [gatewayStatus, setGatewayStatus] = useState<
    "online" | "offline" | "degraded" | "loading"
  >("loading");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [topApplications, setTopApplications] = useState<RankItem[]>([]);
  const [topClients, setTopClients] = useState<RankItem[]>([]);
  const [topDestinations, setTopDestinations] = useState<RankItem[]>([]);
  const [categories, setCategories] = useState<CategoryItem[]>([]);
  const [categoriesLoading, setCategoriesLoading] = useState(true);
  const [categoriesError, setCategoriesError] = useState<string | undefined>(
    undefined,
  );
  const [rankLoading, setRankLoading] = useState({
    applications: true,
    clients: true,
    destinations: true,
  });
  const [rankErrors, setRankErrors] = useState<
    Partial<Record<RankingResource, string>>
  >({});
  const [gateway, setGateway] = useState<GatewayHealthData | null>(null);
  const [behaviorSummary, setBehaviorSummary] =
    useState<InsightsBehaviorsSummaryPayload | null>(null);
  const mounted = useRef(true);

  const rankItems = useCallback(
    (
      items: SummaryItem[],
      kind: "application" | "client" | "destination",
    ): RankItem[] => {
      const total = items.reduce(
        (sum, item) => sum + item.upload_bytes + item.download_bytes,
        0,
      );
      return items.map((item) => {
        const value = item.upload_bytes + item.download_bytes;
        if (kind === "application") {
          const id = item.application_id ?? "unknown";
          return {
            id,
            name: item.name || formatIdentifier(id),
            subtitle: item.category_id ?? t("other"),
            value,
            percentage: total ? value / total : 0,
            icon: <ApplicationIcon applicationId={id} icon={item.icon} />,
          };
        }
        if (kind === "client") {
          const id = String(item.id ?? item.mac ?? "unknown");
          return {
            id,
            name: item.name || item.mac || t("unknownClient"),
            subtitle: item.mac,
            value,
            percentage: total ? value / total : 0,
            icon: (
              <ClientDeviceIcon
                client={{ name: item.name ?? item.mac, mac: item.mac }}
              />
            ),
          };
        }
        const id = item.remote_ip ?? "unknown";
        const country = item.country_name || item.country_code;
        return {
          id,
          name: item.domain || id,
          subtitle: country || t("destination"),
          value,
          percentage: total ? value / total : 0,
          icon: <CountryFlag code={item.country_code} />,
        };
      });
    },
    [t],
  );

  const categoryItems = useCallback(
    (items: CategoryBreakdownItem[]): CategoryItem[] => {
      const totals = new Map<string, number>();
      for (const item of items) {
        const value = item.upload_bytes + item.download_bytes;
        if (value <= 0) continue;
        const category = item.id || "unknown";
        totals.set(category, (totals.get(category) ?? 0) + value);
      }
      const sorted = [...totals.entries()].sort(
        (left, right) => right[1] - left[1],
      );
      if (sorted.length <= 6) {
        return sorted.map(([id, value]) => ({
          id,
          name: id === "other" ? t("other") : formatIdentifier(id),
          value,
        }));
      }
      const nonOther = sorted.filter(([id]) => id !== "other");
      const visible = nonOther
        .slice(0, 5)
        .map(([id, value]) => ({ id, name: formatIdentifier(id), value }));
      const remaining =
        nonOther.slice(5).reduce((sum, [, value]) => sum + value, 0) +
        (totals.get("other") ?? 0);
      if (remaining > 0) {
        visible.push({
          id: "other",
          name: t("other"),
          value: remaining,
        });
      }
      return visible;
    },
    [t],
  );

  const recentRankingTitle = (label: string) => (
    <span className="inline-flex items-center gap-1.5">
      {label}
      <SimpleTooltip content={t("recent24HoursHint")}>
        <button
          type="button"
          aria-label={t("recent24HoursHint")}
          className="inline-flex text-foreground-muted hover:text-foreground"
        >
          <CircleAlert className="size-3.5" />
        </button>
      </SimpleTooltip>
    </span>
  );

  const applySnapshot = useCallback(
    (next: RealtimeSnapshot) => {
      setSnapshot((current) => {
        if (next.generated_at < current.generated_at) return current;
        const history =
          next.history_complete === false
            ? [
                ...new Map(
                  [...current.history, ...next.history].map((point) => [
                    point.timestamp,
                    point,
                  ]),
                ).values(),
              ]
            : [...next.history];
        return {
          ...next,
          history: history
            .sort((a, b) => a.timestamp - b.timestamp)
            .slice(-MAX_REALTIME_POINTS),
        };
      });
      if (next.generated_at) {
        setGateway((current) => {
          if (!current) return current;
          const online =
            Date.now() - next.generated_at <= current.offline_after_ms;
          const nextStatus = online ? "online" : "offline";
          setGatewayStatus(nextStatus);
          const health = next.gateway_health;
          const captureReasons = health
            ? [
                ...(health.hardware_flow_offload === "enabled"
                  ? [t("captureDegradedHfo")]
                  : []),
                ...(health.dropped_batches
                  ? [
                      t("captureDegradedBatches", {
                        count: health.dropped_batches,
                      }),
                    ]
                  : []),
                ...(health.dns_dropped_events
                  ? [
                      t("captureDegradedDns", {
                        count: health.dns_dropped_events,
                      }),
                    ]
                  : []),
                ...(health.protocol_probe_dropped_events
                  ? [
                      t("captureDegradedProbes", {
                        count: health.protocol_probe_dropped_events,
                      }),
                    ]
                  : []),
                ...(health.interface_counter_sanity === "degraded"
                  ? [
                      t("captureDegradedCounters", {
                        interfaceDelta: health.interface_delta_bytes,
                        flowDelta: health.flow_delta_bytes,
                      }),
                    ]
                  : []),
              ]
            : [];
          return {
            ...current,
            status: online ? "online" : "offline",
            last_seen: next.generated_at,
            agent_version:
              next.gateway_health?.agent_version || current.agent_version,
            kernel_version:
              next.gateway_health?.kernel_version || current.kernel_version,
            openwrt_version:
              next.gateway_health?.openwrt_version || current.openwrt_version,
            offloading_status:
              health?.hardware_flow_offload || current.offloading_status,
            capture_interface:
              health?.capture_interface || current.capture_interface,
            capture_interfaces: health?.capture_interfaces?.length
              ? health.capture_interfaces
              : current.capture_interfaces,
            interface_counter_sanity:
              health?.interface_counter_sanity ||
              current.interface_counter_sanity,
            interface_delta_bytes:
              health?.interface_delta_bytes ?? current.interface_delta_bytes,
            flow_delta_bytes:
              health?.flow_delta_bytes ?? current.flow_delta_bytes,
            capture_warning: online
              ? health
                ? captureReasons.length
                  ? t("captureDegradedPrefix", {
                      reasons: captureReasons.join("; "),
                    })
                  : null
                : t("captureNoTelemetry")
              : t("offlineThreshold"),
          };
        });
      }
    },
    [t],
  );

  useEffect(() => {
    mounted.current = true;
    const controller = new AbortController();
    const editionChanged = prevEditionRef.current !== demoEdition;
    if (editionChanged) {
      prevEditionRef.current = demoEdition;
    }

    const active = () => mounted.current && !controller.signal.aborted;
    async function loadOverview() {
      try {
        const response = await fetch("/api/overview?summary=true", {
          signal: controller.signal,
        });
        if (!response.ok) throw new Error("Overview request failed");
        const payload = (await response.json()) as ApiEnvelope<OverviewData>;
        if (active() && payload.data) {
          setGateway(payload.data.gateway);
          const status = payload.data.gateway_status;
          setGatewayStatus(
            status === "online" || status === "degraded" ? status : "offline",
          );
          applySnapshot(payload.data.realtime);
          setDeviceCount(payload.data.device_count);
        }
      } catch (err) {
        if ((err as Error).name !== "AbortError" && active()) {
          setError(t("loadError"));
        }
      } finally {
        if (active()) setLoading(false);
      }
    }

    const to = Date.now();
    const from = to - 24 * 60 * 60 * 1_000;
    const summaryParams = new URLSearchParams({
      limit: "5",
      from: String(from),
      to: String(to),
    });
    async function loadCategories() {
      setCategoriesLoading(true);
      setCategoriesError(undefined);
      try {
        const params = new URLSearchParams({
          group_by: "category",
          include_points: "false",
          limit: "200",
          from: String(from),
          to: String(to),
        });
        const response = await fetch(`/api/traffic?${params}`, {
          signal: controller.signal,
        });
        if (!response.ok) {
          const message = await readApiErrorMessage(
            response,
            t("loadError"),
            tDiag,
          );
          if (active()) setCategoriesError(message);
          return;
        }
        const payload = (await response.json()) as ApiEnvelope<{
          breakdown?: CategoryBreakdownItem[];
        }>;
        if (!active()) return;
        setCategories(categoryItems(payload.data?.breakdown ?? []));
      } catch (err) {
        if ((err as Error).name !== "AbortError" && active()) {
          setCategoriesError(t("loadError"));
        }
      } finally {
        if (active()) setCategoriesLoading(false);
      }
    }
    async function loadRank(resource: RankingResource) {
      if (!editionChanged) {
        setRankLoading((current) => ({ ...current, [resource]: true }));
      }
      setRankErrors((current) => ({ ...current, [resource]: undefined }));
      try {
        const params = new URLSearchParams(summaryParams);
        if (resource === "applications") params.set("summary", "true");
        if (resource === "destinations") params.set("lang", locale);
        const response = await fetch(`/api/${resource}?${params}`, {
          signal: controller.signal,
        });
        if (!response.ok) {
          const message = await readApiErrorMessage(
            response,
            t("loadError"),
            tDiag,
          );
          if (active()) {
            setRankErrors((current) => ({
              ...current,
              [resource]: message,
            }));
          }
          return;
        }
        const payload = (await response.json()) as ApiEnvelope<
          { items?: SummaryItem[] } | SummaryItem[]
        >;
        const items = Array.isArray(payload.data)
          ? payload.data
          : (payload.data?.items ?? []);
        if (!active()) return;
        if (resource === "applications") {
          setTopApplications(rankItems(items, "application"));
        } else if (resource === "clients") {
          setTopClients(rankItems(items, "client"));
        } else {
          setTopDestinations(rankItems(items, "destination"));
        }
      } catch (err) {
        if ((err as Error).name !== "AbortError" && active()) {
          setRankErrors((current) => ({
            ...current,
            [resource]: t("loadError"),
          }));
        }
      } finally {
        if (active())
          setRankLoading((current) => ({ ...current, [resource]: false }));
      }
    }

    async function loadBehaviorSummary() {
      try {
        const response = await fetch("/api/insights/behaviors", {
          cache: "no-store",
          signal: controller.signal,
        });
        if (!response.ok) return;
        const payload =
          (await response.json()) as ApiEnvelope<InsightsBehaviorsSummaryPayload>;
        if (active() && payload.data) {
          setBehaviorSummary(payload.data);
        }
      } catch {
        // Optional neutral observation strip: keep Overview untouched on error.
      }
    }

    void loadOverview();
    void loadCategories();
    void loadRank("applications");
    void loadRank("clients");
    void loadRank("destinations");
    void loadBehaviorSummary();
    const stopRealtime = subscribeVisibleEventSource(
      "/api/realtime?summary=true",
      (events) => {
        events.onopen = () => {
          if (!mounted.current) return;
          setError(null);
        };
        events.addEventListener("snapshot", (event) => {
          if (!mounted.current) return;
          try {
            applySnapshot(JSON.parse(event.data) as RealtimeSnapshot);
          } catch {
            setError(t("decodeError"));
          }
        });
        events.addEventListener("gateway_status", (event) => {
          if (!mounted.current) return;
          try {
            const status = (JSON.parse(event.data) as { status?: string })
              .status;
            const nextStatus =
              status === "online" || status === "offline" ? status : "degraded";
            setGatewayStatus(nextStatus);
            setGateway((current) =>
              current
                ? {
                    ...current,
                    status: nextStatus,
                  }
                : current,
            );
          } catch {
            setGatewayStatus("degraded");
          }
        });
      },
    );
    return () => {
      mounted.current = false;
      controller.abort();
      stopRealtime();
    };
  }, [applySnapshot, categoryItems, demoEdition, locale, rankItems, t, tDiag]);

  useEffect(() => {
    const timer = window.setInterval(() => {
      setGateway((current) => {
        if (
          !current ||
          !current.last_seen ||
          Date.now() - current.last_seen <= current.offline_after_ms
        )
          return current;
        setGatewayStatus("offline");
        const warning = t("offlineThreshold");
        return current.status === "offline" &&
          current.capture_warning === warning
          ? current
          : { ...current, status: "offline", capture_warning: warning };
      });
    }, 5_000);
    return () => window.clearInterval(timer);
  }, [t]);

  const dataAvailable = gatewayStatus === "online" && snapshot.generated_at > 0;
  const download = metricRate(
    snapshot.internet.download_bytes_per_second,
    dataAvailable,
  );
  const upload = metricRate(
    snapshot.internet.upload_bytes_per_second,
    dataAvailable,
  );
  const activeInternetFlows =
    snapshot.active_internet_flow_count ??
    snapshot.active_flows?.filter((flow) => flow.scope === "internet").length ??
    0;
  const trafficData: TrafficDataPoint[] = snapshot.history.map((point) => ({
    timestamp: point.timestamp,
    downloadBps: point.download_bytes_per_second * 8,
    uploadBps: point.upload_bytes_per_second * 8,
  }));

  const operationalBannerText = ingestRejection
    ? formatIngestRejection(ingestRejection, tDiag)
    : compactionHealth
      ? formatCompactionIssue(compactionHealth, tDiag)
      : null;
  const warningBanner = error ? (
    error
  ) : operationalBannerText ? (
    <span>
      {operationalBannerText}{" "}
      <Link
        href="/settings#section-diagnostics"
        className="underline underline-offset-2 hover:opacity-80"
      >
        {tDiag("viewDiagnostics")}
      </Link>
    </span>
  ) : undefined;

  return (
    <AppLayout
      title={tNav("overview")}
      subtitle={t("subtitle")}
      username={username}
      warningBanner={warningBanner}
    >
      <DemoComparisonBanner context="overview" className="mb-3" />
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <MetricCard
          label={t("download")}
          value={download.value}
          unit={download.unit}
          icon={ArrowDown}
          loading={loading}
          subtext={dataAvailable ? t("realtime") : t("waitingTelemetry")}
        />
        <MetricCard
          label={t("upload")}
          value={upload.value}
          unit={upload.unit}
          icon={ArrowUp}
          loading={loading}
          subtext={dataAvailable ? t("realtime") : t("waitingTelemetry")}
        />
        <MetricCard
          label={t("activeFlows")}
          value={dataAvailable ? activeInternetFlows.toLocaleString() : "—"}
          icon={Activity}
          loading={loading}
          subtext={t("currentTrackedSessions")}
        />
        <MetricCard
          label={t("onlineClients")}
          value={
            dataAvailable
              ? (
                  snapshot.active_client_count ??
                  Object.keys(snapshot.clients ?? {}).length
                ).toLocaleString()
              : "—"
          }
          icon={Users}
          loading={loading}
          subtext={
            dataAvailable
              ? t("seenLatestInterval")
              : deviceCount === null
                ? t("waitingTelemetry")
                : t("knownClients", { count: deviceCount })
          }
        />
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,2fr)_minmax(320px,1fr)]">
        <TrafficChart
          data={trafficData}
          title={t("trafficLast15m")}
          height={300}
          loading={loading}
          emptyMessage={
            gatewayStatus === "online"
              ? t("waitingTraffic")
              : t("gatewayOffline")
          }
          className="min-w-0"
        />
        <CategoryDistribution
          variant="category"
          items={categories}
          loading={categoriesLoading}
          emptyMessage={categoriesError}
          className="min-w-0 xl:min-h-[364px]"
        />
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <RankList
          title={recentRankingTitle(t("topApplications"))}
          items={topApplications}
          loading={rankLoading.applications}
          emptyMessage={rankErrors.applications}
          viewAllHref="/applications"
          onItemClick={(item) =>
            router.push(`/applications?id=${encodeURIComponent(item.id)}`)
          }
        />
        <RankList
          title={recentRankingTitle(t("topClients"))}
          items={topClients}
          loading={rankLoading.clients}
          emptyMessage={rankErrors.clients}
          viewAllHref="/clients"
          onItemClick={(item) =>
            router.push(`/clients?id=${encodeURIComponent(item.id)}`)
          }
        />
        <RankList
          title={recentRankingTitle(t("topDestinations"))}
          items={topDestinations}
          loading={rankLoading.destinations}
          emptyMessage={rankErrors.destinations}
          viewAllHref="/destinations"
          renderName={(item) => {
            if (item.name !== item.id) {
              return <LookupValue value={item.name} kind="domain" />;
            }
            return item.id === "unknown" ? null : (
              <LookupValue value={item.id} kind="ip" />
            );
          }}
          onItemClick={(item) =>
            router.push(`/destinations?id=${encodeURIComponent(item.id)}`)
          }
        />
      </div>

      <OverviewBehaviorsCard summary={behaviorSummary} />

      <GatewayHealth
        gateway={gateway}
        ingestRejection={ingestRejection}
        compactionHealth={compactionHealth}
      />
    </AppLayout>
  );
}
