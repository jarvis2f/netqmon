"use client";

import {
  Activity,
  AlertTriangle,
  ArrowLeftRight,
  CheckCircle2,
  ChevronRight,
  Clock,
  Database,
  Download,
  Globe,
  Info,
  Link2,
  PowerOff,
  Share2,
  Upload,
} from "lucide-react";
import { useTranslations } from "use-intl";
import { EmptyState } from "@/components/states/empty-state";
import { SkeletonBox } from "@/components/states/loading-state";
import {
  formatBytes,
  formatIdentifier,
  formatTimestamp,
} from "@/lib/formatters";
import { Link } from "@/lib/navigation";
import type {
  BehaviorCompleteness,
  BehaviorCoverage,
  BehaviorHistoryWindowPreset,
  BehaviorLifecycleState,
  BehaviorReasonCode,
  BehaviorWindowBounds,
  Insight,
  InsightsBehaviorHistoryPayload,
  InsightsBehaviorSummaryItem,
  InsightsBehaviorsSummaryPayload,
} from "@/lib/network-types";
import { cn } from "@/lib/utils";

const MAX_OVERVIEW_ITEMS = 5;

const KNOWN_BEHAVIOR_IDS = new Set([
  "multi_peer_upload",
  "sustained_upload",
  "sustained_download",
  "sustained_bidirectional",
  "device_multi_peer_upload",
]);

const KNOWN_REASON_CODES = new Set([
  "invalid_window",
  "unaligned_window",
  "parse_session_id_failed",
  "missing_dictionary_entry",
  "dropped_contributions",
  "detail_loss_overlap",
  "retention_clipped",
  "history_unconfirmed",
  "scan_partial",
  "budget_rows_exceeded",
  "budget_memory_exceeded",
  "budget_time_exceeded",
  "budget_candidates_exceeded",
  "budget_groups_exceeded",
  "budget_peers_exceeded",
  "counter_overflow",
  "snapshot_inconsistent",
  "unsupported_backend",
  "not_ready",
  "cancelled",
]);

function pad2(value: number): string {
  return String(value).padStart(2, "0");
}

function formatWindowLocal(bounds: BehaviorWindowBounds): string {
  const start = new Date(bounds.from_ms);
  const end = new Date(bounds.to_ms);
  if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) return "—";
  const sameDay =
    start.getFullYear() === end.getFullYear() &&
    start.getMonth() === end.getMonth() &&
    start.getDate() === end.getDate();
  const startLabel = formatTimestamp(bounds.from_ms, "date");
  const endLabel = sameDay
    ? `${pad2(end.getHours())}:${pad2(end.getMinutes())}`
    : formatTimestamp(bounds.to_ms, "date");
  return `${startLabel} – ${endLabel}`;
}

function formatWindowUtc(bounds: BehaviorWindowBounds): string {
  const start = new Date(bounds.from_ms);
  const end = new Date(bounds.to_ms);
  if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) return "—";
  const startDate = `${start.getUTCFullYear()}-${pad2(start.getUTCMonth() + 1)}-${pad2(start.getUTCDate())}`;
  const endDate = `${end.getUTCFullYear()}-${pad2(end.getUTCMonth() + 1)}-${pad2(end.getUTCDate())}`;
  const startTime = `${pad2(start.getUTCHours())}:${pad2(start.getUTCMinutes())}`;
  const endTime = `${pad2(end.getUTCHours())}:${pad2(end.getUTCMinutes())}`;
  return startDate === endDate
    ? `${startDate} ${startTime}–${endTime} UTC`
    : `${startDate} ${startTime} – ${endDate} ${endTime} UTC`;
}

function transportLabel(protocol: number): string {
  if (protocol === 6) return "TCP";
  if (protocol === 17) return "UDP";
  if (protocol === 1) return "ICMP";
  if (protocol === 58) return "ICMPv6";
  return `IP ${protocol}`;
}

function windowMinutes(bounds: BehaviorWindowBounds): number {
  const duration = bounds.to_ms - bounds.from_ms;
  if (!Number.isFinite(duration) || duration <= 0) return 10;
  return Math.max(1, Math.round(duration / 60_000));
}

function behaviorIcon(behaviorId: string) {
  if (
    behaviorId === "multi_peer_upload" ||
    behaviorId === "device_multi_peer_upload"
  ) {
    return Share2;
  }
  if (behaviorId === "sustained_upload") return Upload;
  if (behaviorId === "sustained_download") return Download;
  if (behaviorId === "sustained_bidirectional") return ArrowLeftRight;
  return Activity;
}

function neutralStateBadgeStyle(state: BehaviorLifecycleState): string {
  switch (state) {
    case "active":
      return "border-accent/35 bg-accent-soft text-accent";
    case "observing":
      return "border-border bg-surface-subtle text-foreground-secondary";
    case "resolved":
      return "border-border bg-surface-subtle text-foreground-muted";
    case "stale":
      return "border-warning/35 bg-surface-subtle text-warning";
  }
}

function coverageNeedsNotice(coverage: BehaviorCoverage): boolean {
  return (
    !coverage.complete ||
    coverage.completeness === "partial" ||
    coverage.completeness === "stale" ||
    coverage.reason_codes.length > 0 ||
    coverage.scan_partial ||
    coverage.retention_clipped ||
    coverage.detail_loss.overlaps_window
  );
}

function completenessBadgeStyle(completeness: BehaviorCompleteness): string {
  switch (completeness) {
    case "complete":
      return "border-border bg-surface-subtle text-foreground-secondary";
    case "partial":
    case "stale":
      return "border-warning/35 bg-warning-soft text-warning";
    case "unavailable":
      return "border-border bg-surface-subtle text-foreground-muted";
  }
}

export function isFanoutBehaviorOverlap(
  insight: Insight,
  behavior: InsightsBehaviorSummaryItem,
): boolean {
  if (
    insight.code !== "destination.fanout_spike" ||
    (behavior.behavior_id !== "multi_peer_upload" &&
      behavior.behavior_id !== "device_multi_peer_upload")
  ) {
    return false;
  }
  const insightClientId = insight.affected_client?.id;
  if (typeof insightClientId === "number") {
    return insightClientId === behavior.client.id;
  }
  const insightMac = insight.affected_client?.mac?.trim().toLowerCase();
  const behaviorMac = behavior.client.mac?.trim().toLowerCase();
  if (insightMac && behaviorMac) {
    return insightMac === behaviorMac;
  }
  const insightIp =
    insight.affected_client?.ip?.trim() ||
    (typeof insight.evidence?.client_ip === "string"
      ? insight.evidence.client_ip.trim()
      : "");
  const behaviorIp =
    behavior.group.kind === "port"
      ? behavior.group.client_ip.trim()
      : (behavior.client.ip?.trim() ?? "");
  return Boolean(insightIp && behaviorIp && insightIp === behaviorIp);
}

export function formatBehaviorMetricsSummary(
  item: InsightsBehaviorSummaryItem,
  labels: {
    remoteIps: (count: string) => string;
    activeMinutes: (active: number, total: number) => string;
    uploadMetric: (bytes: string) => string;
    downloadMetric: (bytes: string) => string;
  },
): string {
  const parts: string[] = [];
  if (item.group.kind === "port") {
    parts.push(
      `${transportLabel(item.group.protocol)} :${item.group.client_port}`,
    );
  }
  const metricsEvidence = item.evidence ?? item.last_hit_evidence ?? null;
  const metricsWindow = item.evidence
    ? item.window
    : (item.last_hit_window ?? item.window);
  if (metricsEvidence) {
    const totalMin = windowMinutes(metricsWindow);
    if (
      item.behavior_id === "multi_peer_upload" ||
      item.behavior_id === "device_multi_peer_upload"
    ) {
      parts.push(
        labels.remoteIps(metricsEvidence.distinct_remote_ips.toLocaleString()),
      );
      parts.push(
        labels.uploadMetric(formatBytes(metricsEvidence.upload_bytes)),
      );
    } else if (item.behavior_id === "sustained_bidirectional") {
      parts.push(
        labels.uploadMetric(formatBytes(metricsEvidence.upload_bytes)),
      );
      parts.push(
        labels.downloadMetric(formatBytes(metricsEvidence.download_bytes)),
      );
      parts.push(
        labels.activeMinutes(
          Math.min(
            metricsEvidence.active_upload_minutes,
            metricsEvidence.active_download_minutes,
          ),
          totalMin,
        ),
      );
    } else if (item.behavior_id === "sustained_download") {
      parts.push(
        labels.downloadMetric(formatBytes(metricsEvidence.download_bytes)),
      );
      parts.push(
        labels.activeMinutes(metricsEvidence.active_download_minutes, totalMin),
      );
    } else {
      parts.push(
        labels.uploadMetric(formatBytes(metricsEvidence.upload_bytes)),
      );
      parts.push(
        labels.activeMinutes(metricsEvidence.active_upload_minutes, totalMin),
      );
    }
  }
  return parts.join(" · ");
}

function itemStableKey(item: InsightsBehaviorSummaryItem): string {
  return `${item.client.id}:${item.behavior_id}:${item.stable_group_id}:${item.rule_version}`;
}

export function OverviewBehaviorsCard({
  summary,
}: {
  summary: InsightsBehaviorsSummaryPayload | null;
}) {
  const t = useTranslations("overview");
  const tClients = useTranslations("clients");

  if (
    !summary ||
    summary.availability_state !== "ready" ||
    summary.items.length === 0
  ) {
    return null;
  }

  const visibleItems = summary.items.slice(0, MAX_OVERVIEW_ITEMS);
  const hiddenCount = Math.max(0, summary.items.length - visibleItems.length);
  const showMoreBadge = hiddenCount > 0 || summary.truncated;
  const showCoverage = coverageNeedsNotice(summary.coverage);

  const behaviorName = (behaviorId: string): string =>
    KNOWN_BEHAVIOR_IDS.has(behaviorId)
      ? tClients(`detail.behaviors.rules.${behaviorId}.name`)
      : formatIdentifier(behaviorId);

  const reasonLabel = (code: BehaviorReasonCode): string =>
    KNOWN_REASON_CODES.has(code)
      ? tClients(`detail.behaviors.reasons.${code}`)
      : formatIdentifier(code);

  return (
    <section
      data-testid="overview-behaviors-card"
      aria-label={t("behaviors.title")}
      className="overflow-hidden rounded-md border border-border bg-surface"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-surface-subtle/40 px-4 py-2.5">
        <div className="flex flex-wrap items-center gap-2 min-w-0">
          <h2 className="text-xs font-semibold tracking-tight text-foreground">
            {t("behaviors.title")}
          </h2>
          <span className="inline-flex items-center gap-1 rounded border border-border bg-surface px-1.5 py-0.5 text-[10px] font-medium text-foreground-secondary">
            <Globe
              className="size-3 text-foreground-muted"
              aria-hidden="true"
            />
            {t("behaviors.badge")}
          </span>
          {summary.active_count > 0 && (
            <span
              data-testid="overview-behaviors-active-count"
              className="rounded border border-accent/30 bg-accent-soft px-1.5 py-0.5 font-mono text-[10px] font-medium text-accent"
            >
              {t("behaviors.activeCount", { count: summary.active_count })}
            </span>
          )}
          {showMoreBadge && (
            <span
              data-testid="overview-behaviors-more-badge"
              className="rounded border border-border bg-surface px-1.5 py-0.5 font-mono text-[10px] text-foreground-muted"
            >
              {hiddenCount > 0
                ? summary.truncated
                  ? t("behaviors.moreTruncated", { count: hiddenCount })
                  : t("behaviors.moreCount", { count: hiddenCount })
                : t("behaviors.truncatedBadge")}
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2 text-[11px]">
          {summary.window && (
            <span
              className="font-mono text-[10px] text-foreground-muted"
              title={formatWindowUtc(summary.window)}
            >
              {formatWindowLocal(summary.window)}
            </span>
          )}
          <Link
            href="/insights?tab=behaviors"
            className="text-[11px] font-medium text-accent hover:underline focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring rounded px-1"
          >
            {t("behaviors.viewInInsights")}
          </Link>
        </div>
      </div>

      {showCoverage && (
        <div
          role="status"
          data-testid="overview-behaviors-coverage-notice"
          className="flex flex-wrap items-center gap-2 border-b border-border bg-warning-soft/40 px-4 py-2 text-[11px] text-foreground-secondary"
        >
          <AlertTriangle
            className="size-3.5 shrink-0 text-warning"
            aria-hidden="true"
          />
          <span
            className={cn(
              "inline-flex items-center rounded border px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide",
              completenessBadgeStyle(summary.coverage.completeness),
            )}
          >
            {tClients(
              `detail.behaviors.completeness.${summary.coverage.completeness}`,
            )}
          </span>
          <span>
            {t("behaviors.coverageNotice", {
              completeness: tClients(
                `detail.behaviors.completeness.${summary.coverage.completeness}`,
              ),
            })}
          </span>
          {summary.coverage.reason_codes.map((code) => (
            <span
              key={code}
              data-testid={`overview-behavior-reason-${code}`}
              className="inline-flex items-center rounded border border-warning/30 bg-surface px-1.5 py-0.5 text-[10px] text-foreground-secondary"
            >
              {reasonLabel(code)}
            </span>
          ))}
        </div>
      )}

      <div className="divide-y divide-border">
        {visibleItems.map((item) => {
          const Icon = behaviorIcon(item.behavior_id);
          const ruleLabel = behaviorName(item.behavior_id);
          const metricsSummary = formatBehaviorMetricsSummary(item, {
            remoteIps: (count) => t("behaviors.remoteIps", { count }),
            activeMinutes: (active, total) =>
              t("behaviors.activeMinutes", { active, total }),
            uploadMetric: (bytes) => t("behaviors.uploadMetric", { bytes }),
            downloadMetric: (bytes) => t("behaviors.downloadMetric", { bytes }),
          });

          return (
            <Link
              key={itemStableKey(item)}
              href={`/clients/${item.client.id}?tab=behaviors`}
              data-testid="overview-behavior-item"
              aria-label={t("behaviors.openClientAria", {
                client: item.client.name,
                behavior: ruleLabel,
              })}
              className="group flex items-center justify-between gap-3 px-4 py-2.5 text-left transition-colors hover:bg-surface-hover focus-visible:bg-surface-hover focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring"
            >
              <div className="flex min-w-0 items-center gap-2.5">
                <span className="flex size-7 shrink-0 items-center justify-center rounded-[5px] bg-surface-subtle text-foreground-secondary">
                  <Icon className="size-3.5" aria-hidden="true" />
                </span>
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="truncate text-xs font-semibold text-foreground">
                      {item.client.name}
                    </span>
                    <span className="text-[11px] text-foreground-secondary">
                      · {ruleLabel}
                    </span>
                    <span
                      className={cn(
                        "rounded border px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-wider",
                        neutralStateBadgeStyle(item.state),
                      )}
                    >
                      {tClients(`detail.behaviors.states.${item.state}`)}
                    </span>
                  </div>
                  {metricsSummary && (
                    <div className="mt-0.5 truncate font-mono text-[10px] text-foreground-muted">
                      {metricsSummary}
                    </div>
                  )}
                </div>
              </div>
              <ChevronRight
                className="size-3.5 shrink-0 text-foreground-muted transition-transform group-hover:translate-x-0.5"
                aria-hidden="true"
              />
            </Link>
          );
        })}
      </div>

      <div className="flex items-start gap-1.5 border-t border-border bg-surface-subtle/30 px-4 py-2 text-[11px] text-foreground-muted">
        <Info className="mt-0.5 size-3 shrink-0" aria-hidden="true" />
        <span>{t("behaviors.footerNote")}</span>
      </div>
    </section>
  );
}

const HISTORY_WINDOWS: BehaviorHistoryWindowPreset[] = ["24h", "7d", "30d"];

export function InsightsBehaviorsSection({
  summary,
  loading = false,
  history = null,
  historyLoading = false,
  historyWindow = "24h",
  onHistoryWindowChange,
  insights,
  onInspectInsight,
}: {
  summary: InsightsBehaviorsSummaryPayload | null;
  loading?: boolean;
  history?: InsightsBehaviorHistoryPayload | null;
  historyLoading?: boolean;
  historyWindow?: BehaviorHistoryWindowPreset;
  onHistoryWindowChange?: (window: BehaviorHistoryWindowPreset) => void;
  insights: Insight[];
  onInspectInsight: (insight: Insight) => void;
}) {
  const t = useTranslations("insights");
  const tClients = useTranslations("clients");

  if (loading && !summary) {
    return (
      <section
        data-testid="insights-behaviors-section"
        aria-label={t("behaviors.title")}
        aria-busy="true"
        className="overflow-hidden rounded-md border border-border bg-surface p-4 space-y-3"
      >
        <div className="flex items-center justify-between gap-2">
          <SkeletonBox className="h-4 w-52" />
          <SkeletonBox className="h-3.5 w-28" />
        </div>
        <SkeletonBox className="h-12 w-full" />
        <SkeletonBox className="h-12 w-full" />
      </section>
    );
  }

  const availability = summary?.availability_state ?? "not_ready";
  const hasLiveSummary =
    Boolean(summary) &&
    summary!.availability_state === "ready" &&
    summary!.items.length > 0;
  const historyReady =
    Boolean(history) && history!.availability_state === "ready";
  const showHistoryBlock = historyReady || historyLoading;

  const fanoutInsights = insights.filter(
    (insight) => insight.code === "destination.fanout_spike",
  );

  const nonOverlappingItems: InsightsBehaviorSummaryItem[] = [];
  const overlappingPairs: Array<{
    behavior: InsightsBehaviorSummaryItem;
    insight: Insight;
  }> = [];

  for (const behavior of hasLiveSummary ? summary!.items : []) {
    const matchedInsight = fanoutInsights.find((insight) =>
      isFanoutBehaviorOverlap(insight, behavior),
    );
    if (matchedInsight) {
      overlappingPairs.push({ behavior, insight: matchedInsight });
    } else {
      nonOverlappingItems.push(behavior);
    }
  }

  const showCoverage =
    Boolean(summary) &&
    (summary!.availability_state === "ready" ||
      summary!.availability_state === "not_ready") &&
    coverageNeedsNotice(summary!.coverage);

  const isCompleteCoverage =
    Boolean(summary) &&
    summary!.coverage.complete &&
    summary!.coverage.completeness === "complete";

  const behaviorName = (behaviorId: string): string =>
    KNOWN_BEHAVIOR_IDS.has(behaviorId)
      ? tClients(`detail.behaviors.rules.${behaviorId}.name`)
      : formatIdentifier(behaviorId);

  const reasonLabel = (code: BehaviorReasonCode): string =>
    KNOWN_REASON_CODES.has(code)
      ? tClients(`detail.behaviors.reasons.${code}`)
      : formatIdentifier(code);

  const formatMetrics = (item: InsightsBehaviorSummaryItem) =>
    formatBehaviorMetricsSummary(item, {
      remoteIps: (count) => t("behaviors.remoteIps", { count }),
      activeMinutes: (active, total) =>
        t("behaviors.activeMinutes", { active, total }),
      uploadMetric: (bytes) => t("behaviors.uploadMetric", { bytes }),
      downloadMetric: (bytes) => t("behaviors.downloadMetric", { bytes }),
    });

  return (
    <section
      data-testid="insights-behaviors-section"
      aria-label={t("behaviors.title")}
      className="overflow-hidden rounded-md border border-border bg-surface"
    >
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-border bg-surface-subtle/40 px-4 py-3">
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-xs font-semibold tracking-tight text-foreground">
              {t("behaviors.title")}
            </h2>
            <span className="inline-flex items-center gap-1 rounded border border-border bg-surface px-1.5 py-0.5 text-[10px] font-medium text-foreground-secondary">
              <Globe
                className="size-3 text-foreground-muted"
                aria-hidden="true"
              />
              {t("behaviors.neutralBadge")}
            </span>
            {hasLiveSummary && summary && summary.active_count > 0 && (
              <span className="rounded border border-accent/30 bg-accent-soft px-1.5 py-0.5 font-mono text-[10px] font-medium text-accent">
                {t("behaviors.activeCount", { count: summary.active_count })}
              </span>
            )}
            {hasLiveSummary && summary && summary.truncated && (
              <span
                data-testid="insights-behaviors-truncated"
                className="rounded border border-border bg-surface px-1.5 py-0.5 font-mono text-[10px] text-foreground-muted"
              >
                {t("behaviors.truncatedBadge", { shown: summary.items.length })}
              </span>
            )}
          </div>
          <p className="text-[11px] text-foreground-muted">
            {t("behaviors.subtitle")}
          </p>
        </div>

        {summary?.window && (
          <span
            className="shrink-0 font-mono text-[10px] text-foreground-muted"
            title={formatWindowUtc(summary.window)}
          >
            {formatWindowLocal(summary.window)}
          </span>
        )}
      </div>

      {showCoverage && summary && (
        <div
          role="status"
          data-testid="insights-behaviors-coverage-notice"
          className="flex flex-wrap items-center gap-2 border-b border-border bg-warning-soft/40 px-4 py-2 text-[11px] text-foreground-secondary"
        >
          <AlertTriangle
            className="size-3.5 shrink-0 text-warning"
            aria-hidden="true"
          />
          <span
            className={cn(
              "inline-flex items-center rounded border px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide",
              completenessBadgeStyle(summary.coverage.completeness),
            )}
          >
            {tClients(
              `detail.behaviors.completeness.${summary.coverage.completeness}`,
            )}
          </span>
          {summary.coverage.reason_codes.map((code) => (
            <span
              key={code}
              data-testid={`insights-behavior-reason-${code}`}
              className="inline-flex items-center rounded border border-warning/30 bg-surface px-1.5 py-0.5 text-[10px] text-foreground-secondary"
            >
              {reasonLabel(code)}
            </span>
          ))}
        </div>
      )}

      {overlappingPairs.length > 0 && (
        <div
          data-testid="fanout-coexistence-banner"
          className="border-b border-border bg-accent-soft/25 px-4 py-3 space-y-2.5"
        >
          <div className="flex items-start gap-2">
            <Link2
              className="mt-0.5 size-3.5 shrink-0 text-accent"
              aria-hidden="true"
            />
            <div className="min-w-0 flex-1 space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs font-semibold text-foreground">
                  {t("behaviors.coexistenceHeading")}
                </span>
                <span className="rounded border border-accent/30 bg-accent-soft px-1.5 py-0.5 text-[10px] font-medium text-accent">
                  {t("behaviors.alsoInMultiPeerBadge")}
                </span>
              </div>
              <p className="text-[11px] leading-relaxed text-foreground-secondary">
                {t("behaviors.coexistenceDescription")}
              </p>
            </div>
          </div>

          <div className="divide-y divide-border rounded-md border border-border bg-surface">
            {overlappingPairs.map(({ behavior, insight }) => {
              const ruleLabel = behaviorName(behavior.behavior_id);
              const metricsSummary = formatMetrics(behavior);
              return (
                <div
                  key={itemStableKey(behavior)}
                  data-testid="fanout-coexistence-item"
                  className="flex flex-wrap items-center justify-between gap-2 px-3 py-2.5"
                >
                  <div className="flex min-w-0 items-center gap-2.5">
                    <span className="flex size-7 shrink-0 items-center justify-center rounded-[5px] bg-accent-soft text-accent">
                      <Share2 className="size-3.5" aria-hidden="true" />
                    </span>
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-xs font-semibold text-foreground">
                          {behavior.client.name}
                        </span>
                        <span className="text-[11px] text-foreground-secondary">
                          · {ruleLabel}
                        </span>
                        <span
                          className={cn(
                            "rounded border px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-wider",
                            neutralStateBadgeStyle(behavior.state),
                          )}
                        >
                          {tClients(
                            `detail.behaviors.states.${behavior.state}`,
                          )}
                        </span>
                      </div>
                      {metricsSummary && (
                        <div className="mt-0.5 font-mono text-[10px] text-foreground-muted">
                          {metricsSummary}
                        </div>
                      )}
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => onInspectInsight(insight)}
                      className="rounded border border-border bg-surface-subtle px-2 py-1 text-[11px] font-medium text-foreground-secondary transition-colors hover:bg-surface-hover hover:text-foreground cursor-pointer focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                    >
                      {t("behaviors.inspectFanoutInsight")}
                    </button>
                    <Link
                      href={`/clients/${behavior.client.id}?tab=behaviors`}
                      aria-label={t("behaviors.openClientAria", {
                        client: behavior.client.name,
                        behavior: ruleLabel,
                      })}
                      className="inline-flex items-center gap-1 rounded border border-accent/35 bg-accent-soft px-2 py-1 text-[11px] font-medium text-accent transition-colors hover:bg-accent-soft/80 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                    >
                      <span>{t("behaviors.openClient")}</span>
                      <ChevronRight className="size-3" aria-hidden="true" />
                    </Link>
                  </div>
                </div>
              );
            })}
          </div>

          <div
            data-testid="fanout-scope-distinction-note"
            className="flex items-start gap-2 rounded-md border border-border bg-surface/90 px-3 py-2 text-[11px] leading-relaxed text-foreground-secondary"
          >
            <Info
              className="mt-0.5 size-3.5 shrink-0 text-foreground-muted"
              aria-hidden="true"
            />
            <p>
              <strong className="font-semibold text-foreground">
                {t("behaviors.scopeDistinctionTitle")}:{" "}
              </strong>
              {t("behaviors.scopeDistinctionNote")}
            </p>
          </div>
        </div>
      )}

      {nonOverlappingItems.length > 0 && (
        <div className="divide-y divide-border">
          {nonOverlappingItems.map((item) => {
            const Icon = behaviorIcon(item.behavior_id);
            const ruleLabel = behaviorName(item.behavior_id);
            const metricsSummary = formatMetrics(item);

            return (
              <Link
                key={itemStableKey(item)}
                href={`/clients/${item.client.id}?tab=behaviors`}
                data-testid="insights-behavior-item"
                aria-label={t("behaviors.openClientAria", {
                  client: item.client.name,
                  behavior: ruleLabel,
                })}
                className="group flex items-center justify-between gap-3 px-4 py-2.5 text-left transition-colors hover:bg-surface-hover focus-visible:bg-surface-hover focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring"
              >
                <div className="flex min-w-0 items-center gap-2.5">
                  <span className="flex size-7 shrink-0 items-center justify-center rounded-[5px] bg-surface-subtle text-foreground-secondary">
                    <Icon className="size-3.5" aria-hidden="true" />
                  </span>
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="truncate text-xs font-semibold text-foreground">
                        {item.client.name}
                      </span>
                      <span className="text-[11px] text-foreground-secondary">
                        · {ruleLabel}
                      </span>
                      <span
                        className={cn(
                          "rounded border px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-wider",
                          neutralStateBadgeStyle(item.state),
                        )}
                      >
                        {tClients(`detail.behaviors.states.${item.state}`)}
                      </span>
                    </div>
                    {metricsSummary && (
                      <div className="mt-0.5 truncate font-mono text-[10px] text-foreground-muted">
                        {metricsSummary}
                      </div>
                    )}
                  </div>
                </div>
                <ChevronRight
                  className="size-3.5 shrink-0 text-foreground-muted transition-transform group-hover:translate-x-0.5"
                  aria-hidden="true"
                />
              </Link>
            );
          })}
        </div>
      )}

      {availability === "disabled" ? (
        <div className="p-4" data-testid="insights-behaviors-disabled">
          <EmptyState
            icon={PowerOff}
            title={tClients("detail.behaviors.availability.disabledTitle")}
            description={tClients("detail.behaviors.availability.disabledDesc")}
          />
        </div>
      ) : availability === "unsupported_backend" ? (
        <div className="p-4" data-testid="insights-behaviors-unsupported">
          <EmptyState
            icon={Database}
            title={tClients("detail.behaviors.availability.unsupportedTitle")}
            description={tClients(
              "detail.behaviors.availability.unsupportedDesc",
            )}
          />
        </div>
      ) : availability === "not_ready" ? (
        <div className="p-4" data-testid="insights-behaviors-not-ready">
          <EmptyState
            icon={Clock}
            title={tClients("detail.behaviors.availability.notReadyTitle")}
            description={tClients("detail.behaviors.availability.notReadyDesc")}
          />
        </div>
      ) : !hasLiveSummary ? (
        <div className="p-4" data-testid="insights-behaviors-empty">
          <EmptyState
            icon={isCompleteCoverage ? CheckCircle2 : AlertTriangle}
            title={tClients(
              isCompleteCoverage
                ? "detail.behaviors.empty.completeTitle"
                : "detail.behaviors.empty.incompleteTitle",
            )}
            description={tClients(
              isCompleteCoverage
                ? "detail.behaviors.empty.completeDesc"
                : "detail.behaviors.empty.incompleteDesc",
            )}
          />
        </div>
      ) : null}

      {showHistoryBlock &&
        availability !== "disabled" &&
        availability !== "unsupported_backend" && (
          <div
            data-testid="insights-behavior-history"
            className="border-t border-border"
          >
            <div className="flex flex-wrap items-center justify-between gap-2 bg-surface-subtle/30 px-4 py-2">
              <div className="flex items-center gap-2">
                <span className="text-[11px] font-semibold text-foreground">
                  {t("behaviors.historyTitle")}
                </span>
                {history && (
                  <span className="rounded border border-border bg-surface px-1.5 py-0.5 font-mono text-[10px] text-foreground-muted">
                    {t("behaviors.historyRetention", {
                      days: history.retention_days,
                    })}
                  </span>
                )}
              </div>
              {onHistoryWindowChange && (
                <div className="inline-flex items-center rounded border border-border bg-surface p-0.5">
                  {HISTORY_WINDOWS.map((preset) => (
                    <button
                      key={preset}
                      type="button"
                      data-testid={`insights-history-window-${preset}`}
                      onClick={() => onHistoryWindowChange(preset)}
                      className={cn(
                        "rounded px-1.5 py-0.5 text-[10px] font-medium transition-colors cursor-pointer",
                        historyWindow === preset
                          ? "bg-accent-soft text-accent"
                          : "text-foreground-muted hover:text-foreground",
                      )}
                    >
                      {tClients(`detail.behaviors.history.windows.${preset}`)}
                    </button>
                  ))}
                </div>
              )}
            </div>
            {historyLoading ? (
              <div className="space-y-2 p-4">
                <SkeletonBox className="h-10 w-full" />
                <SkeletonBox className="h-10 w-full" />
              </div>
            ) : !history || history.items.length === 0 ? (
              <div
                data-testid="insights-behavior-history-empty"
                className="px-4 py-4 text-xs text-foreground-muted"
              >
                {tClients("detail.behaviors.history.empty")}
              </div>
            ) : (
              <div className="divide-y divide-border">
                {history.items.slice(0, 10).map((ep) => {
                  const Icon = behaviorIcon(ep.behavior_id);
                  const ruleLabel = behaviorName(ep.behavior_id);
                  const ev = ep.peak_evidence;
                  const bits: string[] = [];
                  if (
                    ep.group.kind === "port" &&
                    ep.group.protocol !== undefined &&
                    ep.group.client_port !== undefined
                  ) {
                    bits.push(
                      `${transportLabel(ep.group.protocol)} :${ep.group.client_port}`,
                    );
                  }
                  if (ev) {
                    const totalMin = windowMinutes(ep.peak_window);
                    if (
                      ep.behavior_id === "multi_peer_upload" ||
                      ep.behavior_id === "device_multi_peer_upload"
                    ) {
                      bits.push(
                        t("behaviors.remoteIps", {
                          count: ev.distinct_remote_ips.toLocaleString(),
                        }),
                      );
                      bits.push(
                        t("behaviors.uploadMetric", {
                          bytes: formatBytes(ev.upload_bytes),
                        }),
                      );
                    } else if (ep.behavior_id === "sustained_bidirectional") {
                      bits.push(
                        t("behaviors.uploadMetric", {
                          bytes: formatBytes(ev.upload_bytes),
                        }),
                      );
                      bits.push(
                        t("behaviors.downloadMetric", {
                          bytes: formatBytes(ev.download_bytes),
                        }),
                      );
                      bits.push(
                        t("behaviors.activeMinutes", {
                          active: Math.min(
                            ev.active_upload_minutes,
                            ev.active_download_minutes,
                          ),
                          total: totalMin,
                        }),
                      );
                    } else if (ep.behavior_id === "sustained_download") {
                      bits.push(
                        t("behaviors.downloadMetric", {
                          bytes: formatBytes(ev.download_bytes),
                        }),
                      );
                      bits.push(
                        t("behaviors.activeMinutes", {
                          active: ev.active_download_minutes,
                          total: totalMin,
                        }),
                      );
                    } else {
                      bits.push(
                        t("behaviors.uploadMetric", {
                          bytes: formatBytes(ev.upload_bytes),
                        }),
                      );
                      bits.push(
                        t("behaviors.activeMinutes", {
                          active: ev.active_upload_minutes,
                          total: totalMin,
                        }),
                      );
                    }
                  }
                  const knownState =
                    ep.state === "active" ||
                    ep.state === "observing" ||
                    ep.state === "resolved" ||
                    ep.state === "stale";
                  return (
                    <Link
                      key={`${ep.client.id}:${ep.behavior_id}:${ep.stable_group_id}:${ep.active_since_window_end_ms}`}
                      href={`/clients/${ep.client.id}?tab=behaviors`}
                      data-testid="insights-behavior-history-item"
                      className="group flex items-center justify-between gap-3 px-4 py-2.5 text-left transition-colors hover:bg-surface-hover"
                    >
                      <div className="flex min-w-0 items-center gap-2.5">
                        <span className="flex size-7 shrink-0 items-center justify-center rounded-[5px] bg-surface-subtle text-foreground-secondary">
                          <Icon className="size-3.5" aria-hidden="true" />
                        </span>
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="truncate text-xs font-semibold text-foreground">
                              {ep.client.name}
                            </span>
                            <span className="text-[11px] text-foreground-secondary">
                              · {ruleLabel}
                            </span>
                            {knownState && (
                              <span
                                className={cn(
                                  "rounded border px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-wider",
                                  neutralStateBadgeStyle(
                                    ep.state as BehaviorLifecycleState,
                                  ),
                                )}
                              >
                                {tClients(
                                  `detail.behaviors.states.${ep.state}`,
                                )}
                              </span>
                            )}
                            <span className="font-mono text-[10px] text-foreground-muted">
                              {t("behaviors.historyPeakHits", {
                                count: ep.peak_consecutive_hits,
                              })}
                            </span>
                          </div>
                          <div className="mt-0.5 truncate font-mono text-[10px] text-foreground-muted">
                            {formatTimestamp(ep.started_at_ms, "date")} –{" "}
                            {ep.ended_at_ms !== null
                              ? formatTimestamp(ep.ended_at_ms, "date")
                              : t("behaviors.historyOngoing")}
                            {bits.length > 0 ? ` · ${bits.join(" · ")}` : ""}
                          </div>
                        </div>
                      </div>
                      <ChevronRight
                        className="size-3.5 shrink-0 text-foreground-muted transition-transform group-hover:translate-x-0.5"
                        aria-hidden="true"
                      />
                    </Link>
                  );
                })}
              </div>
            )}
          </div>
        )}

      <div className="flex items-start gap-1.5 border-t border-border bg-surface-subtle/30 px-4 py-2 text-[11px] text-foreground-muted">
        <Info className="mt-0.5 size-3 shrink-0" aria-hidden="true" />
        <span>{t("behaviors.footerNote")}</span>
      </div>
    </section>
  );
}
