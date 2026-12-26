"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router";
import {
  Activity,
  ChevronRight,
  CircleHelp,
  Info,
  Laptop,
  Link2,
  Network,
  Radio,
  RefreshCw,
  Router,
  SearchX,
  Share2,
  ShieldAlert,
  ShieldCheck,
  Upload,
} from "lucide-react";
import { useTranslations } from "use-intl";
import { AppLayout } from "@/components/app-shell/app-layout";
import {
  InsightsBehaviorsSection,
  formatBehaviorMetricsSummary,
  isFanoutBehaviorOverlap,
} from "@/components/dashboard/behavior-summary-section";
import { DemoComparisonBanner } from "@/components/demo/demo-comparison-banner";
import { useRuntimeMode } from "@/components/runtime-mode-provider";
import { PropertyRow, SidePanel } from "@/components/overlays/side-panel";
import { EmptyState } from "@/components/states/empty-state";
import { ErrorState } from "@/components/states/error-state";
import { SkeletonBox } from "@/components/states/loading-state";
import { formatBytes, formatPercent, formatTimestamp } from "@/lib/formatters";
import { Link } from "@/lib/navigation";
import type {
  ApiEnvelope,
  BehaviorHistoryWindowPreset,
  Insight,
  InsightCategory,
  InsightsBehaviorHistoryPayload,
  InsightsBehaviorSummaryItem,
  InsightsBehaviorsSummaryPayload,
} from "@/lib/network-types";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { cn } from "@/lib/utils";

type Filter =
  | "all"
  | "devices"
  | "traffic"
  | "security"
  | "quality"
  | "system"
  | "behaviors";

const VALID_FILTERS = new Set<Filter>([
  "all",
  "devices",
  "traffic",
  "security",
  "quality",
  "system",
  "behaviors",
]);

function resolveInsightsFilter(value: string | null): Filter {
  if (value && VALID_FILTERS.has(value as Filter)) {
    return value as Filter;
  }
  return "all";
}
type TranslationFn = (
  key: string,
  values?: Record<string, string | number | boolean | Date>,
) => string;
interface TranslationObject {
  has?: (key: string) => boolean;
}

const categoryIcons: Record<string, typeof Activity> = {
  device: Laptop,
  traffic: Upload,
  classification: SearchX,
  dns: ShieldAlert,
  protocol: ShieldCheck,
  destination: Share2,
  capture: Router,
  network_quality: Network,
  connectivity: Radio,
};

const categoryAccents: Record<string, string> = {
  device: "text-accent bg-accent-soft",
  traffic: "text-warning bg-warning-soft",
  classification: "text-warning bg-warning-soft",
  dns: "text-accent bg-accent-soft",
  protocol: "text-accent bg-accent-soft",
  destination: "text-warning bg-warning-soft",
  capture: "text-warning bg-warning-soft",
  network_quality: "text-accent bg-accent-soft",
  connectivity: "text-accent bg-accent-soft",
};

function labelFor(key: string) {
  return key
    .replaceAll("_", " ")
    .replace(/\b\w/g, (letter) => letter.toUpperCase());
}

function evidenceValue(
  key: string,
  value: unknown,
  translate: TranslationFn,
): string {
  if (value === null) return translate("evidenceValues.notVisible");
  if (typeof value === "boolean")
    return value
      ? translate("evidenceValues.yes")
      : translate("evidenceValues.no");
  if (typeof value === "number") {
    if (key.endsWith("_bytes") || key === "bytes" || key.endsWith("_delta")) {
      return formatBytes(value);
    }
    if (key === "ratio") {
      return value > 1.0 ? `${value.toFixed(1)}x` : formatPercent(value);
    }
    if (key === "threshold") {
      return formatPercent(value);
    }
    if (
      key.endsWith("_time") ||
      key.endsWith("_at") ||
      key.startsWith("window_") ||
      key === "first_seen" ||
      key === "last_seen" ||
      key === "last_observed"
    ) {
      return formatTimestamp(value, "tooltip");
    }
    if (key.endsWith("_ms")) {
      return `${value.toLocaleString()} ms`;
    }
    return value.toLocaleString();
  }
  if (typeof value === "string") return value.replaceAll("_", " ");
  try {
    return JSON.stringify(value) ?? String(value);
  } catch {
    return String(value);
  }
}

const COMMON_PARAM_KEYS = [
  "name",
  "client",
  "mac",
  "ip",
  "remote_ip",
  "remote_port",
  "provider",
  "protocol",
  "protocol_name",
  "application",
  "application_name",
  "bytes",
  "upload_bytes",
  "download_bytes",
  "tx_bytes",
  "rx_bytes",
  "total_bytes",
  "unknown_bytes",
  "baseline_bytes",
  "current_bytes",
  "ratio",
  "threshold",
  "threshold_bytes",
  "threshold_ms",
  "multiplier",
  "tracker_flows",
  "peer_flows",
  "count",
  "destination_count",
  "flow_count",
  "interface_delta",
  "flow_delta",
  "lag_ms",
];

function resolveInsightText(
  item: Insight,
  t: ReturnType<typeof useTranslations<"insights">>,
): { title: string; reason: string } {
  const [category, subcode] = item.code.split(".");
  const titleKey = `events.${category}.${subcode}.title`;
  const reasonKey = `events.${category}.${subcode}.reason`;
  const translate = t as unknown as TranslationFn;
  const tObj = t as unknown as TranslationObject;

  const formattedParams: Record<string, string | number> = {};
  for (const [k, v] of Object.entries(item.params ?? {})) {
    if (v === null || v === undefined) {
      formattedParams[k] = "—";
    } else if (typeof v === "number") {
      if (k === "ratio") {
        formattedParams[k] = v > 1.0 ? `${v.toFixed(1)}x` : formatPercent(v);
      } else if (k === "threshold") {
        formattedParams[k] = formatPercent(v);
      } else if (
        k.endsWith("_bytes") ||
        k === "bytes" ||
        k.endsWith("_delta")
      ) {
        formattedParams[k] = formatBytes(v);
      } else if (k.endsWith("_count") || k === "count") {
        formattedParams[k] = v.toLocaleString();
      } else {
        formattedParams[k] = v;
      }
    } else {
      formattedParams[k] = String(v);
    }
  }

  const clientName = (item.params?.name ??
    item.params?.client ??
    item.affected_client?.name ??
    "Unknown client") as string;
  if (!("name" in formattedParams)) formattedParams.name = clientName;
  if (!("client" in formattedParams)) formattedParams.client = clientName;
  if (!("remote_ip" in formattedParams) && item.params?.remote_ip)
    formattedParams.remote_ip = String(item.params.remote_ip);
  if (!("protocol" in formattedParams) && item.params?.protocol)
    formattedParams.protocol = String(item.params.protocol);
  if (!("provider" in formattedParams) && item.params?.provider)
    formattedParams.provider = String(item.params.provider);
  if (!("protocol_name" in formattedParams))
    formattedParams.protocol_name = (item.params?.protocol_name ??
      item.params?.protocol ??
      "—") as string;
  if (!("application_name" in formattedParams))
    formattedParams.application_name = (item.params?.application_name ??
      item.params?.application ??
      "—") as string;
  if (!("destination_count" in formattedParams))
    formattedParams.destination_count = formattedParams.count ?? "—";
  if (!("upload_bytes" in formattedParams))
    formattedParams.upload_bytes =
      formattedParams.bytes ?? formattedParams.tx_bytes ?? "—";
  if (!("bytes" in formattedParams))
    formattedParams.bytes =
      formattedParams.upload_bytes ?? formattedParams.current_bytes ?? "—";
  if (!("ratio" in formattedParams))
    formattedParams.ratio = formattedParams.multiplier ?? "—";

  // Wrap in Proxy to guarantee that no missing ICU context variable will ever trigger FORMATTING_ERROR
  const safeParams = new Proxy(formattedParams, {
    has: () => true,
    get: (target, prop) =>
      typeof prop === "string" && prop in target ? target[prop] : "—",
    ownKeys: (target) =>
      Array.from(new Set([...Reflect.ownKeys(target), ...COMMON_PARAM_KEYS])),
    getOwnPropertyDescriptor: (target, prop) => ({
      value: typeof prop === "string" && prop in target ? target[prop] : "—",
      writable: true,
      enumerable: true,
      configurable: true,
    }),
  });

  let title = item.code;
  let reason = item.source;

  try {
    if (typeof tObj.has === "function" && tObj.has(titleKey)) {
      title = translate(
        titleKey,
        safeParams as Record<string, string | number>,
      );
    }
  } catch {
    title = item.code;
  }

  try {
    if (typeof tObj.has === "function" && tObj.has(reasonKey)) {
      reason = translate(
        reasonKey,
        safeParams as Record<string, string | number>,
      );
    }
  } catch {
    reason = item.source;
  }

  return { title, reason };
}

export function InsightsDashboard({ username }: { username: string }) {
  const t = useTranslations("insights");
  const tNav = useTranslations("navigation");
  const tStatus = useTranslations("common.status");

  const translate = t as unknown as TranslationFn;
  const tObj = t as unknown as TranslationObject;

  const [searchParams, setSearchParams] = useSearchParams();
  const filter = resolveInsightsFilter(searchParams.get("tab"));

  const [items, setItems] = useState<Insight[]>([]);
  const [behaviorSummary, setBehaviorSummary] =
    useState<InsightsBehaviorsSummaryPayload | null>(null);
  const [behaviorSummaryLoading, setBehaviorSummaryLoading] = useState(true);
  const [behaviorHistoryWindow, setBehaviorHistoryWindow] =
    useState<BehaviorHistoryWindowPreset>("24h");
  const [behaviorHistory, setBehaviorHistory] =
    useState<InsightsBehaviorHistoryPayload | null>(null);
  const [behaviorHistoryLoading, setBehaviorHistoryLoading] = useState(false);
  const [selected, setSelected] = useState<Insight | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);
  const { demoEdition } = useRuntimeMode();
  const hasLoadedRef = useRef(false);

  const handleFilterChange = (next: Filter) => {
    const updated = new URLSearchParams(searchParams);
    if (next === "all") {
      updated.delete("tab");
    } else {
      updated.set("tab", next);
    }
    setSearchParams(updated, { replace: true });
  };

  const metaFor = (category: InsightCategory) => {
    const Icon = categoryIcons[category] ?? Activity;
    const accent =
      categoryAccents[category] ??
      "text-foreground-secondary bg-surface-subtle";
    const categoryKey = `categories.${category}`;
    const label =
      typeof tObj.has === "function" && tObj.has(categoryKey)
        ? translate(categoryKey)
        : category;
    return { label, icon: Icon, accent };
  };

  const filters: Array<{ id: Filter; label: string }> = [
    { id: "all", label: t("filters.all") },
    { id: "devices", label: t("filters.devices") },
    { id: "traffic", label: t("filters.traffic") },
    { id: "security", label: t("filters.security") },
    { id: "quality", label: t("filters.quality") },
    { id: "system", label: t("filters.system") },
    { id: "behaviors", label: t("filters.behaviors") },
  ];

  useEffect(() => {
    const controller = new AbortController();
    async function load() {
      if (!hasLoadedRef.current) setLoading(true);
      try {
        const response = await fetch("/api/insights?limit=100", {
          cache: "no-store",
          signal: controller.signal,
        });
        const envelope = (await response.json()) as ApiEnvelope<Insight[]>;
        if (!response.ok)
          throw new Error(
            envelope.error?.message ??
              `Insights request failed (${response.status})`,
          );
        setItems(envelope.data);
        setError(null);
        hasLoadedRef.current = true;
      } catch (loadError) {
        if (!controller.signal.aborted) {
          setError(
            loadError instanceof Error ? loadError.message : t("unavailable"),
          );
        }
      } finally {
        if (!controller.signal.aborted) setLoading(false);
      }
    }
    void load();
    return () => controller.abort();
  }, [demoEdition, reloadKey, t]);

  useEffect(() => {
    const controller = new AbortController();
    async function loadBehaviors() {
      setBehaviorSummaryLoading(true);
      try {
        const response = await fetch("/api/insights/behaviors", {
          cache: "no-store",
          signal: controller.signal,
        });
        if (!response.ok) {
          if (!controller.signal.aborted) setBehaviorSummary(null);
          return;
        }
        const envelope =
          (await response.json()) as ApiEnvelope<InsightsBehaviorsSummaryPayload>;
        if (!controller.signal.aborted) {
          setBehaviorSummary(envelope.data ?? null);
        }
      } catch {
        if (!controller.signal.aborted) setBehaviorSummary(null);
      } finally {
        if (!controller.signal.aborted) setBehaviorSummaryLoading(false);
      }
    }
    void loadBehaviors();
    return () => controller.abort();
  }, [reloadKey]);

  useEffect(() => {
    if (filter !== "behaviors") {
      return;
    }
    const controller = new AbortController();
    async function loadBehaviorHistory() {
      setBehaviorHistoryLoading(true);
      try {
        const response = await fetch(
          `/api/insights/behavior-history?window=${behaviorHistoryWindow}&limit=50`,
          {
            cache: "no-store",
            signal: controller.signal,
          },
        );
        if (!response.ok) {
          if (!controller.signal.aborted) setBehaviorHistory(null);
          return;
        }
        const envelope =
          (await response.json()) as ApiEnvelope<InsightsBehaviorHistoryPayload>;
        if (!controller.signal.aborted) {
          setBehaviorHistory(envelope.data ?? null);
        }
      } catch {
        if (!controller.signal.aborted) setBehaviorHistory(null);
      } finally {
        if (!controller.signal.aborted) setBehaviorHistoryLoading(false);
      }
    }
    void loadBehaviorHistory();
    return () => controller.abort();
  }, [behaviorHistoryWindow, filter, reloadKey]);

  const visible = useMemo(
    () =>
      items.filter((item) => {
        if (filter === "devices") return item.category === "device";
        if (filter === "traffic") return item.category === "traffic";
        if (filter === "security")
          return item.category === "protocol" || item.category === "dns";
        if (filter === "quality")
          return ["classification", "network_quality", "connectivity"].includes(
            item.category,
          );
        if (filter === "system") return item.category === "capture";
        return true;
      }),
    [filter, items],
  );

  const captureWarnings = useMemo(
    () => items.filter((item) => item.category === "capture"),
    [items],
  );
  const unknownInsight = useMemo(
    () =>
      items.find((item) => item.code === "classification.unknown_ratio_high"),
    [items],
  );

  const selectedText = useMemo(
    () => (selected ? resolveInsightText(selected, t) : null),
    [selected, t],
  );

  const overlappingBehaviorsByInsightId = useMemo(() => {
    const map = new Map<string, InsightsBehaviorSummaryItem[]>();
    if (
      !behaviorSummary ||
      behaviorSummary.availability_state !== "ready" ||
      behaviorSummary.items.length === 0
    ) {
      return map;
    }
    for (const insight of items) {
      if (insight.code !== "destination.fanout_spike") continue;
      const matches = behaviorSummary.items.filter((behavior) =>
        isFanoutBehaviorOverlap(insight, behavior),
      );
      if (matches.length > 0) {
        map.set(insight.id, matches);
      }
    }
    return map;
  }, [behaviorSummary, items]);

  const selectedMatchedBehaviors = selected
    ? overlappingBehaviorsByInsightId.get(selected.id)
    : undefined;

  return (
    <AppLayout
      title={tNav("insights")}
      subtitle={t("subtitle")}
      username={username}
      warningBanner={
        captureWarnings.length
          ? t("captureWarningBanner", { count: captureWarnings.length })
          : undefined
      }
      headerActions={
        <button
          type="button"
          onClick={() => setReloadKey((value) => value + 1)}
          className="flex size-8 items-center justify-center rounded-md border border-border bg-surface text-foreground-secondary transition-colors hover:bg-surface-hover hover:text-foreground cursor-pointer"
          aria-label={t("refreshAria")}
          title={t("refreshAria")}
        >
          <RefreshCw className={cn("size-3.5", loading && "animate-spin")} />
        </button>
      }
    >
      <DemoComparisonBanner context="insights" className="mb-3" />
      <section
        className="overflow-hidden rounded-md border border-border bg-surface"
        aria-label="Insight summary"
      >
        <div className="grid grid-cols-1 divide-y divide-border sm:grid-cols-3 sm:divide-x sm:divide-y-0">
          <SummaryCell
            label={t("observed24h")}
            value={items.length.toLocaleString()}
            detail={t("findingsDetail")}
          />
          <SummaryCell
            label={t("unknownTraffic")}
            value={
              unknownInsight?.evidence.ratio !== undefined
                ? formatPercent(Number(unknownInsight.evidence.ratio))
                : "0.0%"
            }
            detail={t("coverageDetail")}
            warning={Boolean(unknownInsight)}
          />
          <SummaryCell
            label={t("captureQuality")}
            value={
              captureWarnings.length ? tStatus("review") : tStatus("clear")
            }
            detail={
              captureWarnings.length
                ? t("conditionsDetail", { count: captureWarnings.length })
                : t("noDegradation")
            }
            warning={captureWarnings.length > 0}
          />
        </div>
      </section>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <Tabs
          value={filter}
          onValueChange={(val) => handleFilterChange(val as Filter)}
          variant="pill"
          className="w-auto"
        >
          <TabsList className="min-h-8 h-auto flex-wrap p-0.5 bg-surface-subtle/80 border border-border">
            {filters.map((item) => {
              const activeBehaviorCount =
                item.id === "behaviors" &&
                behaviorSummary?.availability_state === "ready"
                  ? behaviorSummary.active_count
                  : 0;
              return (
                <TabsTrigger
                  key={item.id}
                  value={item.id}
                  data-testid={
                    item.id === "behaviors"
                      ? "insights-tab-behaviors"
                      : undefined
                  }
                  className="h-7 px-3 text-xs font-medium"
                >
                  <span>{item.label}</span>
                  {activeBehaviorCount > 0 && (
                    <span
                      data-testid="insights-tab-behaviors-count"
                      className="ml-1.5 rounded-full bg-accent-soft px-1.5 py-0.2 font-mono text-[10px] font-semibold text-accent"
                    >
                      {activeBehaviorCount}
                    </span>
                  )}
                </TabsTrigger>
              );
            })}
          </TabsList>
        </Tabs>
        {filter === "behaviors" ? (
          behaviorSummary?.availability_state === "ready" && (
            <span className="px-2 font-mono text-[11px] text-foreground-muted">
              {t("matchesCount", { count: behaviorSummary.items.length })}
            </span>
          )
        ) : (
          <span className="px-2 font-mono text-[11px] text-foreground-muted">
            {t("matchesCount", { count: visible.length })}
          </span>
        )}
      </div>

      {filter === "behaviors" ? (
        <InsightsBehaviorsSection
          summary={behaviorSummary}
          loading={behaviorSummaryLoading}
          history={behaviorHistory}
          historyLoading={behaviorHistoryLoading}
          historyWindow={behaviorHistoryWindow}
          onHistoryWindowChange={setBehaviorHistoryWindow}
          insights={items}
          onInspectInsight={setSelected}
        />
      ) : error ? (
        <ErrorState
          title={t("unavailable")}
          message={error}
          affectedScope={t("observationsScope")}
          onRetry={() => setReloadKey((value) => value + 1)}
        />
      ) : !loading && visible.length === 0 ? (
        <EmptyState title={t("noMatching")} description={t("noMatchingDesc")} />
      ) : (
        <section
          className="overflow-hidden rounded-md border border-border bg-surface"
          aria-label="Insight evidence ledger"
          aria-busy={loading || undefined}
        >
          <div className="grid grid-cols-[40px_minmax(0,1fr)_auto] border-b border-border bg-surface-subtle/50 px-3 py-2 text-[10px] font-semibold uppercase tracking-[0.12em] text-foreground-muted">
            <span aria-hidden="true" />
            <span>{t("observationReason")}</span>
            <span className="pr-8">{t("time")}</span>
          </div>
          <div className="divide-y divide-border">
            {loading
              ? Array.from({ length: 6 }).map((_, index) => (
                  <div
                    key={index}
                    className="grid w-full grid-cols-[40px_minmax(0,1fr)_auto] items-start gap-0 px-3 py-3"
                  >
                    <SkeletonBox className="mt-0.5 size-7 rounded-[5px]" />
                    <div className="min-w-0 space-y-2 pr-5">
                      <div className="flex flex-wrap items-center gap-2">
                        <SkeletonBox className="h-3.5 w-32" />
                        <SkeletonBox className="h-4 w-14" />
                      </div>
                      <SkeletonBox className="h-3 w-full max-w-md" />
                      <SkeletonBox className="h-2.5 w-28" />
                    </div>
                    <div className="flex items-center gap-3 pl-3">
                      <SkeletonBox className="h-3 w-12" />
                      <SkeletonBox className="size-3.5" />
                    </div>
                  </div>
                ))
              : visible.map((item) => {
                  const meta = metaFor(item.category);
                  const Icon = meta.icon;
                  const { title, reason } = resolveInsightText(item, t);
                  const sourceKey = `sources.${item.source}`;
                  const sourceLabel =
                    typeof tObj.has === "function" && tObj.has(sourceKey)
                      ? translate(sourceKey)
                      : item.source;
                  const matchedBehaviors = overlappingBehaviorsByInsightId.get(
                    item.id,
                  );

                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => setSelected(item)}
                      className="group grid w-full grid-cols-[40px_minmax(0,1fr)_auto] items-start gap-0 px-3 py-3 text-left outline-none transition-colors hover:bg-surface-hover focus-visible:bg-surface-hover focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring cursor-pointer"
                      aria-label={t("inspectAria", { title })}
                    >
                      <span
                        className={cn(
                          "mt-0.5 flex size-7 items-center justify-center rounded-[5px]",
                          meta.accent,
                        )}
                      >
                        <Icon className="size-3.5" aria-hidden="true" />
                      </span>
                      <span className="min-w-0 pr-5">
                        <span className="flex flex-wrap items-center gap-2">
                          <span className="text-xs font-semibold text-foreground">
                            {title}
                          </span>
                          <span className="rounded border border-border bg-surface-subtle px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-wider text-foreground-muted">
                            {meta.label}
                          </span>
                          {matchedBehaviors && matchedBehaviors.length > 0 && (
                            <span
                              data-testid="insight-fanout-behavior-badge"
                              className="inline-flex items-center gap-1 rounded border border-accent/35 bg-accent-soft px-1.5 py-0.5 text-[10px] font-medium text-accent"
                            >
                              <Link2 className="size-2.5" aria-hidden="true" />
                              {t("behaviors.alsoInMultiPeerBadge")}
                            </span>
                          )}
                        </span>
                        <span className="mt-1 block max-w-4xl text-[11px] leading-5 text-foreground-secondary">
                          {reason}
                        </span>
                        <span className="mt-1 block font-mono text-[9px] uppercase tracking-wider text-foreground-muted">
                          {sourceLabel}
                          {item.affected_client
                            ? ` · ${item.affected_client.name}`
                            : ""}
                        </span>
                      </span>
                      <span
                        className="flex items-center gap-3 whitespace-nowrap pl-3 text-[10px] text-foreground-muted"
                        title={formatTimestamp(item.time, "tooltip")}
                      >
                        {formatTimestamp(item.time, "relative")}
                        <ChevronRight
                          className="size-3.5 transition-transform group-hover:translate-x-0.5"
                          aria-hidden="true"
                        />
                      </span>
                    </button>
                  );
                })}
          </div>
        </section>
      )}

      <SidePanel
        open={Boolean(selected)}
        onClose={() => setSelected(null)}
        title={selectedText?.title ?? tNav("insights")}
        subtitle={
          selected
            ? `${metaFor(selected.category).label} · ${formatTimestamp(selected.time, "date")}`
            : undefined
        }
        width="md"
      >
        {selected && (
          <>
            <section className="rounded-md border border-border bg-surface-subtle/50 p-3">
              <div className="flex items-center gap-2 text-[10px] font-semibold uppercase tracking-[0.12em] text-foreground-muted">
                <CircleHelp className="size-3.5" />
                {t("whyAppeared")}
              </div>
              <p className="mt-2 text-xs leading-5 text-foreground-secondary">
                {selectedText?.reason}
              </p>
            </section>
            <section>
              <h3 className="mb-2 text-[10px] font-semibold uppercase tracking-[0.12em] text-foreground-muted">
                {t("provenance")}
              </h3>
              <PropertyRow
                label={t("ruleSource")}
                value={
                  typeof tObj.has === "function" &&
                  tObj.has(`sources.${selected.source}`)
                    ? translate(`sources.${selected.source}`)
                    : selected.source
                }
                mono
              />
              <PropertyRow
                label={t("observedAt")}
                value={formatTimestamp(selected.time, "tooltip")}
                mono
              />
              <PropertyRow
                label={t("severity")}
                value={
                  typeof tObj.has === "function" &&
                  tObj.has(`severities.${selected.severity}`)
                    ? translate(`severities.${selected.severity}`)
                    : selected.severity
                }
              />
              {selected.affected_client && (
                <PropertyRow
                  label={t("affectedClient")}
                  value={selected.affected_client.name}
                />
              )}
              {selected.affected_client?.ip && (
                <PropertyRow
                  label={t("clientIp")}
                  value={selected.affected_client.ip}
                  copyable
                  mono
                />
              )}
              {selected.affected_client?.mac && (
                <PropertyRow
                  label={t("clientMac")}
                  value={selected.affected_client.mac}
                  copyable
                  mono
                />
              )}
            </section>
            <section>
              <h3 className="mb-2 text-[10px] font-semibold uppercase tracking-[0.12em] text-foreground-muted">
                {t("evidence")}
              </h3>
              {Object.entries(selected.evidence).map(([key, value]) => {
                const labelKey = `evidenceLabels.${key}`;
                const label =
                  typeof tObj.has === "function" && tObj.has(labelKey)
                    ? translate(labelKey)
                    : labelFor(key);
                return (
                  <PropertyRow
                    key={key}
                    label={label}
                    value={evidenceValue(key, value, translate)}
                    mono={
                      typeof value === "number" ||
                      key.includes("ip") ||
                      key.includes("mac")
                    }
                  />
                );
              })}
            </section>
            {["classification", "network_quality", "connectivity"].includes(
              selected.category,
            ) && (
              <Link
                href="/network-quality"
                className="inline-flex items-center gap-2 text-xs font-medium text-accent hover:underline"
              >
                <Link2 className="size-3" />
                {tNav("quality")}
              </Link>
            )}
            {selectedMatchedBehaviors &&
              selectedMatchedBehaviors.length > 0 && (
                <section
                  data-testid="sidepanel-fanout-coexistence"
                  className="rounded-md border border-accent/35 bg-accent-soft/30 p-3 space-y-2"
                >
                  <div className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-[0.12em] text-accent">
                    <Link2 className="size-3.5" aria-hidden="true" />
                    {t("behaviors.sidePanelCoexistenceTitle")}
                  </div>
                  <p className="text-xs leading-5 text-foreground-secondary">
                    {t("behaviors.sidePanelCoexistenceDesc", {
                      summary: formatBehaviorMetricsSummary(
                        selectedMatchedBehaviors[0],
                        {
                          remoteIps: (count) =>
                            t("behaviors.remoteIps", { count }),
                          activeMinutes: (active, total) =>
                            t("behaviors.activeMinutes", { active, total }),
                          uploadMetric: (bytes) =>
                            t("behaviors.uploadMetric", { bytes }),
                          downloadMetric: (bytes) =>
                            t("behaviors.downloadMetric", { bytes }),
                        },
                      ),
                    })}
                  </p>
                  <p className="flex items-start gap-1.5 text-[11px] leading-relaxed text-foreground-muted">
                    <Info
                      className="mt-0.5 size-3 shrink-0"
                      aria-hidden="true"
                    />
                    <span>{t("behaviors.scopeDistinctionNote")}</span>
                  </p>
                  <div>
                    <Link
                      href={`/clients/${selectedMatchedBehaviors[0].client.id}?tab=behaviors`}
                      className="inline-flex items-center gap-1 rounded border border-accent/35 bg-surface px-2.5 py-1 text-[11px] font-medium text-accent transition-colors hover:bg-surface-hover"
                    >
                      <span>{t("behaviors.openClient")}</span>
                      <ChevronRight className="size-3" aria-hidden="true" />
                    </Link>
                  </div>
                </section>
              )}
            {selected.category === "dns" && (
              <p className="rounded-md border border-border bg-surface-subtle p-3 text-[11px] leading-5 text-foreground-muted">
                {t("encryptedDnsDisclaimer")}
              </p>
            )}
          </>
        )}
      </SidePanel>
    </AppLayout>
  );
}

function SummaryCell({
  label,
  value,
  detail,
  warning = false,
}: {
  label: string;
  value: string;
  detail: string;
  warning?: boolean;
}) {
  return (
    <div className="px-4 py-3">
      <div className="text-[9px] font-semibold uppercase tracking-[0.14em] text-foreground-muted">
        {label}
      </div>
      <div
        className={cn(
          "mt-1 font-mono text-lg font-semibold tracking-tight",
          warning ? "text-warning" : "text-foreground",
        )}
      >
        {value}
      </div>
      <div className="mt-0.5 text-[10px] text-foreground-muted">{detail}</div>
    </div>
  );
}
