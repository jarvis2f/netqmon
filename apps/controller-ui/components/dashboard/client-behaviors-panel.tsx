"use client";

import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowLeftRight,
  ArrowUp,
  CheckCircle2,
  Clock,
  Database,
  Download,
  ExternalLink,
  Globe,
  Info,
  Laptop,
  Network,
  PowerOff,
  Share2,
  Upload,
} from "lucide-react";
import { useTranslations } from "use-intl";
import { EmptyState } from "@/components/states/empty-state";
import { ErrorState } from "@/components/states/error-state";
import { SkeletonBox } from "@/components/states/loading-state";
import { buttonVariants } from "@/components/ui/button";
import {
  formatBytes,
  formatIdentifier,
  formatPackets,
  formatPercent,
  formatTimestamp,
} from "@/lib/formatters";
import { Link } from "@/lib/navigation";
import type {
  BehaviorCompleteness,
  BehaviorCoverage,
  BehaviorEpisode,
  BehaviorHistoryWindowPreset,
  BehaviorItem,
  BehaviorReasonCode,
  BehaviorWindowBounds,
  ClientBehaviorHistoryPayload,
  ClientBehaviorsPayload,
} from "@/lib/network-types";
import { cn } from "@/lib/utils";

type ClientDetailScope = "internet" | "internal" | "tunnel" | "all";

interface ClientBehaviorsPanelProps {
  clientId: number;
  clientMac?: string | null;
  clientIp?: string | null;
  selectedScope: ClientDetailScope;
  payload: ClientBehaviorsPayload | null;
  loading: boolean;
  error: string | null;
  onRetry: () => void;
  historyPayload?: ClientBehaviorHistoryPayload | null;
  historyWindow?: BehaviorHistoryWindowPreset;
  historyLoading?: boolean;
  historyError?: string | null;
  onHistoryWindowChange?: (window: BehaviorHistoryWindowPreset) => void;
  onHistoryRetry?: () => void;
}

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

function pad2(n: number): string {
  return String(n).padStart(2, "0");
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

function formatEndpoint(ip: string, port: number): string {
  return ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`;
}

function safeShare(numerator: number, denominator: number): string {
  if (
    !Number.isFinite(numerator) ||
    !Number.isFinite(denominator) ||
    denominator <= 0
  ) {
    return "—";
  }
  return formatPercent(numerator / denominator, 1, true);
}

function windowMinutes(bounds: BehaviorWindowBounds): number {
  const duration = bounds.to_ms - bounds.from_ms;
  if (!Number.isFinite(duration) || duration <= 0) return 10;
  return Math.max(1, Math.round(duration / 60_000));
}

function buildFlowsDrilldownHref(
  item: BehaviorItem,
  clientMac?: string | null,
  clientIp?: string | null,
  windowOverride?: BehaviorWindowBounds,
): string {
  const params = new URLSearchParams();
  const clientFilter =
    clientMac ||
    (item.group.kind === "port" ? item.group.client_ip : clientIp) ||
    "";
  if (clientFilter) params.set("client", clientFilter);
  params.set("scope", "internet");
  params.set("range", "custom");
  const targetWindow = windowOverride ?? item.window;
  params.set("from", new Date(targetWindow.from_ms).toISOString());
  params.set("to", new Date(targetWindow.to_ms).toISOString());
  return `/flows?${params.toString()}`;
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

const HISTORY_WINDOWS: BehaviorHistoryWindowPreset[] = ["24h", "7d", "30d"];

function buildEpisodeFlowsHref(
  episode: BehaviorEpisode,
  clientMac?: string | null,
  clientIp?: string | null,
): string {
  const params = new URLSearchParams();
  const clientFilter =
    clientMac ||
    (episode.group.kind === "port" ? episode.group.client_ip : clientIp) ||
    "";
  if (clientFilter) params.set("client", clientFilter);
  params.set("scope", "internet");
  params.set("range", "custom");
  params.set("from", new Date(episode.peak_window.from_ms).toISOString());
  params.set("to", new Date(episode.peak_window.to_ms).toISOString());
  return `/flows?${params.toString()}`;
}

function lifecycleBadgeStyle(state: string): string {
  switch (state) {
    case "active":
      return "border-warning/40 bg-warning-soft text-warning";
    case "observing":
      return "border-accent/40 bg-accent-soft text-accent";
    case "resolved":
      return "border-success/35 bg-success-soft text-success";
    case "stale":
      return "border-warning/35 bg-surface-subtle text-warning";
    default:
      return "border-border bg-surface-subtle text-foreground-secondary";
  }
}

function completenessBadgeStyle(completeness: BehaviorCompleteness): string {
  switch (completeness) {
    case "complete":
      return "border-success/35 bg-success-soft text-success";
    case "partial":
    case "stale":
      return "border-warning/35 bg-warning-soft text-warning";
    case "unavailable":
      return "border-border bg-surface-subtle text-foreground-muted";
  }
}

function hasCoverageIssues(coverage: BehaviorCoverage): boolean {
  return (
    !coverage.complete ||
    coverage.completeness !== "complete" ||
    coverage.reason_codes.length > 0 ||
    coverage.retention_clipped ||
    coverage.history_unconfirmed ||
    coverage.scan_partial ||
    coverage.detail_loss.overlaps_window ||
    coverage.detail_loss.rows > 0 ||
    !coverage.detail_loss.known
  );
}

function BehaviorsLoadingSkeleton() {
  return (
    <div
      role="status"
      aria-live="polite"
      data-testid="behaviors-loading"
      className="space-y-3"
    >
      <div className="rounded-md border border-border bg-surface p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <SkeletonBox className="h-4 w-56" />
          <div className="flex items-center gap-2">
            <SkeletonBox className="h-5 w-20" />
            <SkeletonBox className="h-5 w-24" />
          </div>
        </div>
        <SkeletonBox className="mt-2 h-3 w-72" />
      </div>
      {[0, 1].map((idx) => (
        <div
          key={idx}
          className="rounded-md border border-border bg-surface p-4 space-y-3"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <SkeletonBox className="size-8 rounded-md" />
              <div className="space-y-1.5">
                <SkeletonBox className="h-4 w-36" />
                <SkeletonBox className="h-3 w-48" />
              </div>
            </div>
            <SkeletonBox className="h-5 w-16" />
          </div>
          <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
            {Array.from({ length: 4 }).map((_, metricIdx) => (
              <div
                key={metricIdx}
                className="rounded border border-border bg-surface-subtle/50 p-2.5 space-y-1.5"
              >
                <SkeletonBox className="h-2.5 w-20" />
                <SkeletonBox className="h-4 w-24" />
              </div>
            ))}
          </div>
        </div>
      ))}
    </div>
  );
}

export function ClientBehaviorsPanel({
  clientId,
  clientMac,
  clientIp,
  selectedScope,
  payload,
  loading,
  error,
  onRetry,
  historyPayload = null,
  historyWindow = "24h",
  historyLoading = false,
  historyError = null,
  onHistoryWindowChange,
  onHistoryRetry,
}: ClientBehaviorsPanelProps) {
  const t = useTranslations("clients");

  const behaviorName = (behaviorId: string): string =>
    KNOWN_BEHAVIOR_IDS.has(behaviorId)
      ? t(`detail.behaviors.rules.${behaviorId}.name`)
      : formatIdentifier(behaviorId);

  const behaviorSummary = (behaviorId: string): string | null =>
    KNOWN_BEHAVIOR_IDS.has(behaviorId)
      ? t(`detail.behaviors.rules.${behaviorId}.summary`)
      : null;

  const reasonLabel = (code: BehaviorReasonCode): string =>
    KNOWN_REASON_CODES.has(code)
      ? t(`detail.behaviors.reasons.${code}`)
      : formatIdentifier(code);

  const renderCoverageDetails = (
    coverage: BehaviorCoverage,
    testId: string,
    compact = false,
  ) => {
    const messages: string[] = [];
    if (
      coverage.retention_clipped &&
      coverage.requested &&
      coverage.effective
    ) {
      messages.push(
        t("detail.coverage.retention", {
          requestedFrom: formatTimestamp(coverage.requested.from_ms, "table"),
          requestedTo: formatTimestamp(coverage.requested.to_ms, "table"),
          effectiveFrom: formatTimestamp(coverage.effective.from_ms, "table"),
          effectiveTo: formatTimestamp(coverage.effective.to_ms, "table"),
        }),
      );
    }
    if (!coverage.detail_loss.known) {
      messages.push(t("detail.coverage.unconfirmed"));
    } else {
      if (coverage.history_unconfirmed && coverage.confirmed_from !== null) {
        messages.push(
          t("detail.coverage.historyUnconfirmed", {
            from: formatTimestamp(coverage.confirmed_from, "table"),
          }),
        );
      }
      if (coverage.detail_loss.rows > 0) {
        messages.push(
          t("detail.coverage.detailLoss", {
            rows: coverage.detail_loss.rows.toLocaleString(),
            bytes: formatBytes(coverage.detail_loss.bytes),
          }),
        );
      }
    }
    if (coverage.scan_partial) {
      messages.push(t("detail.behaviors.coverage.scanPartial"));
    }
    if (
      messages.length === 0 &&
      coverage.reason_codes.length === 0 &&
      coverage.complete &&
      coverage.completeness === "complete"
    ) {
      return null;
    }

    return (
      <div
        role="status"
        data-testid={testId}
        className={cn(
          "flex items-start gap-2 rounded-md border border-warning/35 bg-warning-soft/50 text-xs text-foreground-secondary",
          compact ? "px-3 py-2" : "px-3.5 py-2.5",
        )}
      >
        <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-warning" />
        <div className="min-w-0 flex-1 space-y-1.5">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-medium text-foreground">
              {t(`detail.behaviors.coverage.heading.${coverage.completeness}`)}
            </span>
            <span
              className={cn(
                "inline-flex items-center rounded border px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide",
                completenessBadgeStyle(coverage.completeness),
              )}
            >
              {t(`detail.behaviors.completeness.${coverage.completeness}`)}
            </span>
          </div>
          {messages.map((message) => (
            <p key={message} className="text-foreground-muted leading-relaxed">
              {message}
            </p>
          ))}
          {coverage.reason_codes.length > 0 && (
            <div className="flex flex-wrap gap-1.5 pt-0.5">
              {coverage.reason_codes.map((code) => (
                <span
                  key={code}
                  data-testid={`behavior-reason-${code}`}
                  className="inline-flex items-center rounded border border-warning/30 bg-surface/80 px-2 py-0.5 text-[11px] text-foreground-secondary"
                >
                  {reasonLabel(code)}
                </span>
              ))}
            </div>
          )}
        </div>
      </div>
    );
  };

  const scopeNotice =
    selectedScope !== "internet" ? (
      <div
        role="status"
        data-testid="behaviors-scope-notice"
        className="flex items-start gap-2.5 rounded-md border border-accent/35 bg-accent-soft/60 px-3.5 py-2.5 text-xs text-foreground-secondary"
      >
        <Info className="mt-0.5 size-4 shrink-0 text-accent" />
        <div className="min-w-0 space-y-0.5">
          <p className="font-medium text-foreground">
            {t("detail.behaviors.scopeNotice.title")}
          </p>
          <p className="text-foreground-secondary leading-relaxed">
            {t("detail.behaviors.scopeNotice.description", {
              selectedScope: t(`detail.scopes.${selectedScope}`),
            })}
          </p>
        </div>
      </div>
    ) : null;

  const methodologyNotice = (
    <section
      aria-label={t("detail.behaviors.methodology.title")}
      data-testid="behaviors-methodology-notice"
      className="rounded-md border border-border bg-surface-subtle/50 px-3.5 py-3 text-xs text-foreground-secondary"
    >
      <div className="flex items-center gap-1.5 font-medium text-foreground mb-1.5">
        <Info className="size-3.5 shrink-0 text-foreground-muted" />
        <span>{t("detail.behaviors.methodology.title")}</span>
      </div>
      <ul className="grid gap-1 sm:grid-cols-2 text-[11px] leading-relaxed text-foreground-muted list-disc pl-4">
        <li>{t("detail.behaviors.methodology.notClassification")}</li>
        <li>{t("detail.behaviors.methodology.overlappingTraffic")}</li>
        <li>{t("detail.behaviors.methodology.directedSessions")}</li>
        <li>{t("detail.behaviors.methodology.notCompleteMap")}</li>
      </ul>
    </section>
  );

  const headerCard = (
    <div
      data-testid="behaviors-header"
      className="rounded-md border border-border bg-surface px-4 py-3"
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-xs font-semibold text-foreground tracking-tight">
              {t("detail.behaviors.title")}
            </h2>
            <span className="inline-flex items-center gap-1 rounded border border-accent/30 bg-accent-soft px-1.5 py-0.5 text-[10px] font-medium text-accent">
              <Globe className="size-3" />
              {t("detail.scopes.internet")}
            </span>
          </div>
          <p className="text-xs text-foreground-muted">
            {t("detail.behaviors.subtitle")}
          </p>
        </div>
        {payload && (
          <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
            <span
              data-testid="behaviors-coverage-badge"
              className={cn(
                "inline-flex items-center rounded border px-2 py-0.5 font-medium",
                completenessBadgeStyle(payload.coverage.completeness),
              )}
            >
              {t(
                `detail.behaviors.completeness.${payload.coverage.completeness}`,
              )}
            </span>
          </div>
        )}
      </div>

      {payload && (payload.window || payload.computed_at_ms !== null) && (
        <div className="mt-2.5 flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-border/70 pt-2 text-[11px] text-foreground-muted">
          {payload.window && (
            <span
              data-testid="behaviors-window-range"
              title={formatWindowUtc(payload.window)}
              className="inline-flex flex-wrap items-center gap-x-1.5 gap-y-0.5 font-mono text-foreground-secondary"
            >
              <Clock className="size-3 shrink-0 text-foreground-muted" />
              <span className="whitespace-nowrap">
                {formatWindowLocal(payload.window)}
              </span>
              <span className="whitespace-nowrap text-foreground-muted">
                ({formatWindowUtc(payload.window)})
              </span>
            </span>
          )}
          {payload.computed_at_ms !== null && (
            <span
              data-testid="behaviors-computed-at"
              title={formatTimestamp(payload.computed_at_ms, "tooltip")}
            >
              {t("detail.behaviors.computedAt", {
                time: formatTimestamp(payload.computed_at_ms, "date"),
              })}
            </span>
          )}
        </div>
      )}
    </div>
  );

  const renderCard = (item: BehaviorItem) => {
    const Icon = behaviorIcon(item.behavior_id);
    const summary = behaviorSummary(item.behavior_id);
    const evidence = item.evidence ?? item.last_hit_evidence ?? null;
    const isFallbackEvidence =
      !item.evidence && Boolean(item.last_hit_evidence);
    const evidenceWindow =
      isFallbackEvidence && item.last_hit_window
        ? item.last_hit_window
        : item.window;
    const drilldownHref = buildFlowsDrilldownHref(
      item,
      clientMac,
      clientIp,
      evidenceWindow,
    );
    const totalBytes = evidence
      ? evidence.upload_bytes + evidence.download_bytes
      : 0;
    const totalMinutes = windowMinutes(evidenceWindow);
    const itemCoverageNeedsNotice = hasCoverageIssues(item.coverage);

    return (
      <article
        key={`${item.behavior_id}:${item.stable_group_id}:${item.rule_version}`}
        data-testid={`behavior-card-${item.behavior_id}`}
        data-behavior-state={item.state}
        className="rounded-md border border-border bg-surface p-4 space-y-3"
      >
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="flex items-start gap-2.5 min-w-0">
            <div className="flex size-8 shrink-0 items-center justify-center rounded-md border border-border bg-surface-subtle text-accent">
              <Icon className="size-4" />
            </div>
            <div className="min-w-0 space-y-0.5">
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-sm font-semibold text-foreground tracking-tight">
                  {behaviorName(item.behavior_id)}
                </h3>
                <span
                  data-testid="behavior-state-badge"
                  className={cn(
                    "inline-flex items-center rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide",
                    lifecycleBadgeStyle(item.state),
                  )}
                >
                  {t(`detail.behaviors.states.${item.state}`)}
                </span>
                <span className="inline-flex items-center rounded border border-border bg-surface-subtle px-1.5 py-0.5 font-mono text-[10px] text-foreground-muted">
                  {item.rule_version}
                </span>
              </div>
              {summary && (
                <p className="text-xs text-foreground-muted leading-relaxed">
                  {summary}
                </p>
              )}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-foreground-muted">
            {item.group.kind === "port" ? (
              <span
                data-testid="behavior-group-meta"
                className="inline-flex items-center gap-1.5 rounded border border-border bg-surface-subtle px-2 py-0.5 font-mono text-foreground-secondary"
              >
                <Network className="size-3 shrink-0 text-foreground-muted" />
                <span>{t("detail.behaviors.group.port")}</span>
                <span className="text-foreground-muted">·</span>
                <span>{transportLabel(item.group.protocol)}</span>
                <span className="text-foreground">
                  {formatEndpoint(item.group.client_ip, item.group.client_port)}
                </span>
              </span>
            ) : (
              <span
                data-testid="behavior-group-meta"
                className="inline-flex items-center gap-1.5 rounded border border-border bg-surface-subtle px-2 py-0.5 text-foreground-secondary"
              >
                <Laptop className="size-3 shrink-0 text-foreground-muted" />
                <span>{t("detail.behaviors.group.device")}</span>
              </span>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-foreground-muted border-y border-border/70 py-2">
          <span
            title={formatWindowUtc(item.window)}
            className="inline-flex items-center gap-1 font-mono text-foreground-secondary"
          >
            <Clock className="size-3 shrink-0 text-foreground-muted" />
            {formatWindowLocal(item.window)}
          </span>
          <span className="font-mono text-foreground-muted">
            {formatWindowUtc(item.window)}
          </span>
          {item.consecutive_hits > 0 && (
            <span>
              {t("detail.behaviors.lifecycle.consecutiveHits", {
                count: item.consecutive_hits,
              })}
            </span>
          )}
          {item.consecutive_misses > 0 && (
            <span>
              {t("detail.behaviors.lifecycle.consecutiveMisses", {
                count: item.consecutive_misses,
              })}
            </span>
          )}
          {item.active_since_window_end_ms !== null && (
            <span
              title={formatTimestamp(
                item.active_since_window_end_ms,
                "tooltip",
              )}
            >
              {t("detail.behaviors.lifecycle.activeSince", {
                time: formatTimestamp(item.active_since_window_end_ms, "date"),
              })}
            </span>
          )}
        </div>

        {evidence ? (
          <div className="space-y-2">
            {isFallbackEvidence && (
              <div
                data-testid="behavior-last-hit-notice"
                className="flex items-center gap-1.5 rounded border border-border bg-surface-subtle/60 px-2.5 py-1.5 text-[11px] text-foreground-muted"
              >
                <Clock className="size-3 shrink-0" aria-hidden="true" />
                <span>
                  {t("detail.behaviors.lastHitEvidenceNotice", {
                    window: formatWindowLocal(evidenceWindow),
                  })}
                </span>
              </div>
            )}
            <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3 lg:grid-cols-4">
              <div className="rounded border border-border bg-surface-subtle/50 px-3 py-2 min-w-0">
                <div className="flex items-center gap-1 text-[10px] uppercase tracking-wider text-foreground-muted">
                  <ArrowUp className="size-3 shrink-0 text-chart-upload" />
                  <span className="truncate">
                    {t("detail.behaviors.metrics.upload")}
                  </span>
                </div>
                <div className="mt-1 font-mono text-sm font-semibold text-foreground tabular-nums">
                  {formatBytes(evidence.upload_bytes)}
                </div>
                <div className="text-[11px] text-foreground-muted tabular-nums">
                  {t("detail.behaviors.metrics.shareOfTraffic", {
                    share: safeShare(evidence.upload_bytes, totalBytes),
                  })}
                </div>
              </div>

              <div className="rounded border border-border bg-surface-subtle/50 px-3 py-2 min-w-0">
                <div className="flex items-center gap-1 text-[10px] uppercase tracking-wider text-foreground-muted">
                  <ArrowDown className="size-3 shrink-0 text-chart-download" />
                  <span className="truncate">
                    {t("detail.behaviors.metrics.download")}
                  </span>
                </div>
                <div className="mt-1 font-mono text-sm font-semibold text-foreground tabular-nums">
                  {formatBytes(evidence.download_bytes)}
                </div>
                <div className="text-[11px] text-foreground-muted tabular-nums">
                  {t("detail.behaviors.metrics.shareOfTraffic", {
                    share: safeShare(evidence.download_bytes, totalBytes),
                  })}
                </div>
              </div>

              <div className="rounded border border-border bg-surface-subtle/50 px-3 py-2 min-w-0">
                <div className="truncate text-[10px] uppercase tracking-wider text-foreground-muted">
                  {t("detail.behaviors.metrics.distinctRemoteIps")}
                </div>
                <div className="mt-1 font-mono text-sm font-semibold text-foreground tabular-nums">
                  {formatPackets(evidence.distinct_remote_ips)}
                </div>
                <div className="text-[11px] text-foreground-muted tabular-nums">
                  {t("detail.behaviors.metrics.distinctRemotePorts", {
                    count: formatPackets(evidence.distinct_remote_ports),
                  })}
                </div>
              </div>

              <div className="rounded border border-border bg-surface-subtle/50 px-3 py-2 min-w-0">
                <div className="truncate text-[10px] uppercase tracking-wider text-foreground-muted">
                  {t("detail.behaviors.metrics.directedSessions")}
                </div>
                <div className="mt-1 font-mono text-sm font-semibold text-foreground tabular-nums">
                  {formatPackets(evidence.unique_sessions)}
                </div>
                <div className="text-[11px] text-foreground-muted tabular-nums">
                  {t("detail.behaviors.metrics.bidirectionalPeers", {
                    count: formatPackets(evidence.bidirectional_peers),
                  })}
                </div>
              </div>

              <div className="rounded border border-border bg-surface-subtle/50 px-3 py-2 min-w-0">
                <div className="truncate text-[10px] uppercase tracking-wider text-foreground-muted">
                  {t("detail.behaviors.metrics.activeUploadMinutes")}
                </div>
                <div className="mt-1 font-mono text-sm font-semibold text-foreground tabular-nums">
                  {t("detail.behaviors.metrics.minutesRatio", {
                    active: evidence.active_upload_minutes,
                    total: totalMinutes,
                  })}
                </div>
                <div className="text-[11px] text-foreground-muted tabular-nums">
                  {t("detail.behaviors.metrics.activeDownloadMinutesShort", {
                    active: evidence.active_download_minutes,
                    total: totalMinutes,
                  })}
                </div>
              </div>

              <div className="rounded border border-border bg-surface-subtle/50 px-3 py-2 min-w-0">
                <div className="truncate text-[10px] uppercase tracking-wider text-foreground-muted">
                  {t("detail.behaviors.metrics.top10PeerUploadShare")}
                </div>
                <div className="mt-1 font-mono text-sm font-semibold text-foreground tabular-nums">
                  {safeShare(
                    evidence.top10_peer_upload_bytes,
                    evidence.upload_bytes,
                  )}
                </div>
                <div className="text-[11px] text-foreground-muted tabular-nums">
                  {formatBytes(evidence.top10_peer_upload_bytes)}
                </div>
              </div>

              <div className="rounded border border-border bg-surface-subtle/50 px-3 py-2 min-w-0">
                <div className="truncate text-[10px] uppercase tracking-wider text-foreground-muted">
                  {t("detail.behaviors.metrics.unknownBytesShare")}
                </div>
                <div className="mt-1 font-mono text-sm font-semibold text-foreground tabular-nums">
                  {safeShare(evidence.unknown_bytes, totalBytes)}
                </div>
                <div className="text-[11px] text-foreground-muted tabular-nums">
                  {formatBytes(evidence.unknown_bytes)}
                </div>
              </div>

              <div className="rounded border border-border bg-surface-subtle/50 px-3 py-2 min-w-0">
                <div className="truncate text-[10px] uppercase tracking-wider text-foreground-muted">
                  {t("detail.behaviors.metrics.bidirectionalShare")}
                </div>
                <div className="mt-1 font-mono text-sm font-semibold text-foreground tabular-nums">
                  {safeShare(
                    evidence.bidirectional_peers,
                    evidence.distinct_remote_ips,
                  )}
                </div>
                <div className="text-[11px] text-foreground-muted tabular-nums">
                  {formatPackets(evidence.bidirectional_peers)} /{" "}
                  {formatPackets(evidence.distinct_remote_ips)}
                </div>
              </div>
            </div>
          </div>
        ) : (
          <div className="rounded border border-dashed border-border bg-surface-subtle/40 px-3 py-2 text-xs text-foreground-muted">
            {t("detail.behaviors.evidenceUnavailable")}
          </div>
        )}

        {itemCoverageNeedsNotice &&
          renderCoverageDetails(
            item.coverage,
            `behavior-item-coverage-${item.behavior_id}`,
            true,
          )}

        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border/70 pt-2.5">
          <p className="text-[11px] text-foreground-muted leading-relaxed">
            {t("detail.behaviors.drilldownHint")}
          </p>
          <Link
            href={drilldownHref}
            data-testid="behavior-drilldown-link"
            className={cn(
              buttonVariants({ variant: "outline", size: "sm" }),
              "shrink-0 gap-1.5 text-xs",
            )}
          >
            <span>{t("detail.behaviors.drilldownLabel")}</span>
            <ExternalLink className="size-3.5" />
          </Link>
        </div>
      </article>
    );
  };

  if (error) {
    return (
      <div className="space-y-3" data-testid="behaviors-error">
        {scopeNotice}
        <ErrorState
          title={t("detail.tabErrorTitle")}
          message={error}
          affectedScope={`Client ${clientId}`}
          onRetry={onRetry}
        />
      </div>
    );
  }

  if (loading || !payload) {
    return (
      <div className="space-y-3">
        {scopeNotice}
        <BehaviorsLoadingSkeleton />
      </div>
    );
  }

  if (payload.availability_state === "disabled") {
    return (
      <div className="space-y-3" data-testid="behaviors-state-disabled">
        {headerCard}
        {scopeNotice}
        <EmptyState
          icon={PowerOff}
          title={t("detail.behaviors.availability.disabledTitle")}
          description={t("detail.behaviors.availability.disabledDesc")}
        />
      </div>
    );
  }

  if (payload.availability_state === "unsupported_backend") {
    return (
      <div className="space-y-3" data-testid="behaviors-state-unsupported">
        {headerCard}
        {scopeNotice}
        <EmptyState
          icon={Database}
          title={t("detail.behaviors.availability.unsupportedTitle")}
          description={t("detail.behaviors.availability.unsupportedDesc")}
        />
      </div>
    );
  }

  const renderHistorySection = () => {
    if (!onHistoryWindowChange && !historyPayload) return null;
    if (
      historyPayload &&
      (historyPayload.availability_state === "disabled" ||
        historyPayload.availability_state === "unsupported_backend")
    ) {
      return null;
    }
    const retentionDays = historyPayload?.retention_days ?? 30;
    const episodes = historyPayload?.items ?? [];

    return (
      <section
        data-testid="behavior-history-section"
        aria-label={t("detail.behaviors.history.title")}
        className="overflow-hidden rounded-md border border-border bg-surface"
      >
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-surface-subtle/40 px-4 py-2.5">
          <div className="min-w-0">
            <h3 className="text-xs font-semibold tracking-tight text-foreground">
              {t("detail.behaviors.history.title")}
            </h3>
            <p className="text-[11px] text-foreground-muted">
              {t("detail.behaviors.history.subtitle", { days: retentionDays })}
            </p>
          </div>
          {onHistoryWindowChange && (
            <div
              role="group"
              aria-label={t("detail.behaviors.history.title")}
              className="inline-flex items-center rounded border border-border bg-surface p-0.5"
            >
              {HISTORY_WINDOWS.map((preset) => (
                <button
                  key={preset}
                  type="button"
                  data-testid={`behavior-history-window-${preset}`}
                  onClick={() => onHistoryWindowChange(preset)}
                  className={cn(
                    "rounded px-2 py-0.5 text-[11px] font-medium transition-colors cursor-pointer",
                    historyWindow === preset
                      ? "bg-accent-soft text-accent"
                      : "text-foreground-muted hover:text-foreground",
                  )}
                >
                  {t(`detail.behaviors.history.windows.${preset}`)}
                </button>
              ))}
            </div>
          )}
        </div>

        {historyError ? (
          <div className="flex items-center justify-between gap-2 px-4 py-3 text-xs text-foreground-secondary">
            <span>
              {historyError || t("detail.behaviors.history.loadError")}
            </span>
            {onHistoryRetry && (
              <button
                type="button"
                onClick={onHistoryRetry}
                className="rounded border border-border bg-surface-subtle px-2 py-1 text-[11px] font-medium text-foreground hover:bg-surface-hover cursor-pointer"
              >
                {t("detail.behaviors.drilldownLabel")}
              </button>
            )}
          </div>
        ) : historyLoading ? (
          <div className="space-y-2 p-4" data-testid="behavior-history-loading">
            <SkeletonBox className="h-10 w-full" />
            <SkeletonBox className="h-10 w-full" />
          </div>
        ) : episodes.length === 0 ? (
          <div
            data-testid="behavior-history-empty"
            className="px-4 py-4 text-xs text-foreground-muted"
          >
            {t("detail.behaviors.history.empty")}
          </div>
        ) : (
          <div
            className="divide-y divide-border"
            data-testid="behavior-history-list"
          >
            {episodes.map((episode) => {
              const Icon = behaviorIcon(episode.behavior_id);
              const evidence = episode.peak_evidence;
              const peakTotalMin = windowMinutes(episode.peak_window);
              const knownState =
                episode.state === "active" ||
                episode.state === "observing" ||
                episode.state === "resolved" ||
                episode.state === "stale";
              const metricBits: string[] = [];
              if (
                episode.group.kind === "port" &&
                episode.group.protocol !== undefined &&
                episode.group.client_port !== undefined
              ) {
                metricBits.push(
                  `${transportLabel(episode.group.protocol)} :${episode.group.client_port}`,
                );
              }
              if (evidence) {
                if (
                  episode.behavior_id === "multi_peer_upload" ||
                  episode.behavior_id === "device_multi_peer_upload"
                ) {
                  metricBits.push(
                    `${formatPackets(evidence.distinct_remote_ips)} IPs`,
                  );
                  metricBits.push(
                    `${t("detail.behaviors.metrics.upload")} ${formatBytes(evidence.upload_bytes)}`,
                  );
                } else if (episode.behavior_id === "sustained_bidirectional") {
                  metricBits.push(
                    `${t("detail.behaviors.metrics.upload")} ${formatBytes(evidence.upload_bytes)}`,
                  );
                  metricBits.push(
                    `${t("detail.behaviors.metrics.download")} ${formatBytes(evidence.download_bytes)}`,
                  );
                  metricBits.push(
                    t("detail.behaviors.metrics.minutesRatio", {
                      active: Math.min(
                        evidence.active_upload_minutes,
                        evidence.active_download_minutes,
                      ),
                      total: peakTotalMin,
                    }),
                  );
                } else if (episode.behavior_id === "sustained_download") {
                  metricBits.push(
                    `${t("detail.behaviors.metrics.download")} ${formatBytes(evidence.download_bytes)}`,
                  );
                  metricBits.push(
                    t("detail.behaviors.metrics.minutesRatio", {
                      active: evidence.active_download_minutes,
                      total: peakTotalMin,
                    }),
                  );
                } else {
                  metricBits.push(
                    `${t("detail.behaviors.metrics.upload")} ${formatBytes(evidence.upload_bytes)}`,
                  );
                  metricBits.push(
                    t("detail.behaviors.metrics.minutesRatio", {
                      active: evidence.active_upload_minutes,
                      total: peakTotalMin,
                    }),
                  );
                }
              }

              return (
                <div
                  key={`${episode.behavior_id}:${episode.stable_group_id}:${episode.rule_version}:${episode.active_since_window_end_ms}`}
                  data-testid="behavior-history-item"
                  className="flex flex-wrap items-center justify-between gap-3 px-4 py-3"
                >
                  <div className="flex min-w-0 items-start gap-2.5">
                    <span className="mt-0.5 flex size-7 shrink-0 items-center justify-center rounded-md border border-border bg-surface-subtle text-foreground-secondary">
                      <Icon className="size-3.5" aria-hidden="true" />
                    </span>
                    <div className="min-w-0 space-y-0.5">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-xs font-semibold text-foreground">
                          {behaviorName(episode.behavior_id)}
                        </span>
                        <span
                          className={cn(
                            "rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide",
                            lifecycleBadgeStyle(episode.state),
                          )}
                        >
                          {knownState
                            ? t(`detail.behaviors.states.${episode.state}`)
                            : formatIdentifier(episode.state)}
                        </span>
                        <span className="font-mono text-[10px] text-foreground-muted">
                          {t("detail.behaviors.history.peakHits", {
                            count: episode.peak_consecutive_hits,
                          })}
                        </span>
                      </div>
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 font-mono text-[11px] text-foreground-secondary">
                        <span>
                          {formatTimestamp(episode.started_at_ms, "date")} –{" "}
                          {episode.ended_at_ms !== null
                            ? formatTimestamp(episode.ended_at_ms, "date")
                            : t("detail.behaviors.history.ongoing")}
                        </span>
                      </div>
                      {metricBits.length > 0 && (
                        <div className="font-mono text-[11px] text-foreground-muted">
                          {t("detail.behaviors.history.peakWindowLabel")}:{" "}
                          {metricBits.join(" · ")}
                        </div>
                      )}
                    </div>
                  </div>
                  <Link
                    href={buildEpisodeFlowsHref(episode, clientMac, clientIp)}
                    data-testid="behavior-history-drilldown"
                    className={cn(
                      buttonVariants({ variant: "outline", size: "sm" }),
                      "shrink-0 gap-1.5 text-xs",
                    )}
                  >
                    <span>{t("detail.behaviors.history.drilldownPeak")}</span>
                    <ExternalLink className="size-3.5" />
                  </Link>
                </div>
              );
            })}
          </div>
        )}
        {historyPayload?.truncated && (
          <div className="border-t border-border bg-surface-subtle/30 px-4 py-1.5 text-[11px] text-foreground-muted">
            {t("detail.behaviors.history.truncated", {
              count: episodes.length,
            })}
          </div>
        )}
      </section>
    );
  };

  if (payload.availability_state === "not_ready") {
    return (
      <div className="space-y-3" data-testid="behaviors-state-not-ready">
        {headerCard}
        {scopeNotice}
        {renderCoverageDetails(payload.coverage, "behaviors-coverage-notice")}
        <EmptyState
          icon={Clock}
          title={t("detail.behaviors.availability.notReadyTitle")}
          description={t("detail.behaviors.availability.notReadyDesc")}
        />
        {renderHistorySection()}
        {methodologyNotice}
      </div>
    );
  }

  const isCompleteCoverage =
    payload.coverage.complete && payload.coverage.completeness === "complete";

  return (
    <div className="space-y-3" data-testid="behaviors-panel-ready">
      {headerCard}
      {scopeNotice}
      {hasCoverageIssues(payload.coverage) &&
        renderCoverageDetails(payload.coverage, "behaviors-coverage-notice")}
      {payload.truncated && (
        <div
          role="status"
          data-testid="behaviors-truncated-notice"
          className="flex items-start gap-2 rounded-md border border-warning/35 bg-warning-soft/50 px-3.5 py-2.5 text-xs text-foreground-secondary"
        >
          <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-warning" />
          <div className="space-y-0.5">
            <p className="font-medium text-foreground">
              {t("detail.behaviors.truncated.title")}
            </p>
            <p className="text-foreground-muted">
              {t("detail.behaviors.truncated.description")}
            </p>
          </div>
        </div>
      )}

      {payload.items.length === 0 ? (
        isCompleteCoverage ? (
          <div data-testid="behaviors-state-empty-complete">
            <EmptyState
              icon={CheckCircle2}
              title={t("detail.behaviors.empty.completeTitle")}
              description={t("detail.behaviors.empty.completeDesc")}
            />
          </div>
        ) : (
          <div data-testid="behaviors-state-empty-incomplete">
            <EmptyState
              icon={AlertTriangle}
              title={t("detail.behaviors.empty.incompleteTitle")}
              description={t("detail.behaviors.empty.incompleteDesc")}
            />
          </div>
        )
      ) : (
        <div className="space-y-3" data-testid="behaviors-card-list">
          {payload.items.map(renderCard)}
        </div>
      )}

      {renderHistorySection()}

      {methodologyNotice}
    </div>
  );
}
