import { useState } from "react";
import { useTranslations } from "use-intl";
import {
  Activity,
  AlertTriangle,
  BarChart3,
  CheckCircle2,
  Gauge,
  Layers,
  Radar,
  Timer,
} from "lucide-react";
import { MetricCard } from "@/components/data/metric-card";
import { Card } from "@/components/ui/card";
import { formatBytes, formatTimestamp } from "@/lib/formatters";
import {
  metrics,
  phases,
  percentiles,
  type Measurements,
  type Metric,
  type Point,
  type QualityData,
} from "@/lib/quality";

const METRIC_ICONS = {
  latency_ms: Timer,
  jitter_ms: Activity,
  loss_pct: AlertTriangle,
  availability_pct: CheckCircle2,
  coverage_pct: Radar,
  attempts: BarChart3,
} as const;

export function reading(
  key: keyof Point | "qlen",
  value: number | null | undefined,
) {
  if (value == null) return "—";
  if (key === "backlog_bytes") return formatBytes(value);
  return (
    value.toLocaleString(undefined, { maximumFractionDigits: 2 }) +
    (key.endsWith("_pct") ? "%" : key.endsWith("_ms") ? " ms" : "")
  );
}
const PERCENTILE_BAR_TONE = {
  latency_p50_ms: "bg-success/80",
  latency_p95_ms: "bg-warning/85",
  latency_p99_ms: "bg-danger/80",
} as const;

const PHASE_SEGMENTS = [
  { key: "dns", bar: "bg-sky-500/85", dot: "bg-sky-500" },
  { key: "connect", bar: "bg-indigo-500/85", dot: "bg-indigo-500" },
  { key: "tls", bar: "bg-violet-500/85", dot: "bg-violet-500" },
  { key: "ttfb", bar: "bg-emerald-500/85", dot: "bg-emerald-500" },
] as const;

export function qualityMetricLabel(key: Metric, measurements: Measurements) {
  if (key !== "availability_pct") return key;
  return measurements === "wan" ? "wanAvailability" : "measurementSuccess";
}

export function SummaryCards({
  overview,
  measurements,
  method,
}: Pick<QualityData, "overview"> & {
  measurements: Measurements;
  method?: string;
}) {
  const t = useTranslations("quality");
  if (!overview) return null;
  if (
    overview.source_status === "empty" ||
    (measurements === "wan" &&
      overview.availability_pct == null &&
      overview.source_status !== "mixed")
  ) {
    return (
      <Card className="gap-2 p-4">
        <h2 className="text-sm font-semibold">{t("measurementSummary")}</h2>
        <p className="text-sm text-foreground-muted">
          {t(
            measurements === "active"
              ? "emptyActiveSummary"
              : measurements === "wan"
                ? "emptyWanSummary"
                : "empty",
          )}
        </p>
      </Card>
    );
  }
  const activePercentiles = percentiles.filter((key) => overview[key] != null);
  const activePhases = phases.filter((key) => overview.phase_ms?.[key] != null);
  const maxPercentile = Math.max(
    1,
    ...activePercentiles.map((key) => overview[key] ?? 0),
  );
  const segmentSum = PHASE_SEGMENTS.reduce(
    (sum, seg) => sum + Math.max(0, overview.phase_ms?.[seg.key] ?? 0),
    0,
  );
  const phaseDenominator = Math.max(
    segmentSum,
    overview.phase_ms?.total ?? 0,
    0.01,
  );
  const hasBoth = activePercentiles.length > 0 && activePhases.length > 0;
  const visibleMetrics = metrics.filter((key) => {
    if (measurements === "wan") return key === "availability_pct";
    if (overview.source_status === "mixed" && overview[key] == null)
      return false;
    if (key === "loss_pct")
      return (
        measurements === "active" &&
        (method === "icmp" || overview.loss_pct != null)
      );
    if (key === "jitter_ms" && measurements === "passive") return false;
    if (key === "coverage_pct" && measurements === "passive")
      return overview.coverage_pct != null;
    return true;
  });
  return (
    <>
      <div>
        <h2 className="text-sm font-semibold">{t("measurementSummary")}</h2>
        {overview.source_status === "mixed" && (
          <p className="mt-1 text-xs text-foreground-muted">
            {t(
              measurements === "active"
                ? "mixedActiveSummary"
                : measurements === "wan"
                  ? "mixedTrend"
                  : "mixedPassiveSummary",
            )}
          </p>
        )}
      </div>
      <div className="grid grid-cols-[repeat(auto-fit,minmax(9rem,1fr))] gap-3">
        {visibleMetrics.map((key) => (
          <MetricCard
            key={key}
            label={t(qualityMetricLabel(key, measurements))}
            icon={METRIC_ICONS[key]}
            value={reading(key, overview[key])}
            subtext={
              key === "attempts"
                ? t("outcomes", {
                    success: overview.successes ?? "—",
                    timeouts: overview.timeouts ?? "—",
                  })
                : undefined
            }
          />
        ))}
      </div>
      {(activePercentiles.length > 0 || activePhases.length > 0) && (
        <Card size="sm" className="overflow-hidden p-0">
          <div
            className={
              hasBoth
                ? "grid grid-cols-1 divide-y divide-border lg:grid-cols-[minmax(0,2fr)_minmax(0,3fr)] lg:divide-x lg:divide-y-0"
                : "grid grid-cols-1"
            }
          >
            {activePercentiles.length > 0 && (
              <div className="space-y-3 p-4">
                <div className="flex items-center gap-1.5 text-xs font-medium text-foreground-secondary">
                  <Timer
                    className="size-3.5 text-foreground-muted"
                    aria-hidden="true"
                  />
                  <span>{t("latencyDistribution")}</span>
                </div>
                <dl className="grid grid-cols-3 gap-2.5">
                  {activePercentiles.map((key) => {
                    const value = overview[key] ?? 0;
                    const pct = Math.max(
                      6,
                      Math.min(100, (value / maxPercentile) * 100),
                    );
                    return (
                      <div
                        key={key}
                        className="rounded-md border border-border/70 bg-surface-subtle/50 px-3 py-2"
                      >
                        <dt className="text-[11px] text-foreground-muted">
                          {t(key)}
                        </dt>
                        <dd className="mt-1 font-mono text-sm font-semibold tabular-nums text-foreground">
                          {reading(key, value)}
                        </dd>
                        <div className="mt-2 h-1 w-full overflow-hidden rounded-full bg-border/60">
                          <div
                            className={`h-full rounded-full ${PERCENTILE_BAR_TONE[key]}`}
                            style={{ width: `${pct}%` }}
                          />
                        </div>
                      </div>
                    );
                  })}
                </dl>
              </div>
            )}
            {activePhases.length > 0 && (
              <div className="space-y-3 p-4">
                <div className="flex items-center justify-between gap-2 text-xs font-medium text-foreground-secondary">
                  <span className="inline-flex items-center gap-1.5">
                    <Layers
                      className="size-3.5 text-foreground-muted"
                      aria-hidden="true"
                    />
                    <span>{t("probePhases")}</span>
                  </span>
                  {overview.phase_ms?.total != null && (
                    <span className="font-mono text-[11px] tabular-nums text-foreground-muted">
                      {reading("latency_ms", overview.phase_ms.total)}
                    </span>
                  )}
                </div>
                {segmentSum > 0 && (
                  <div
                    className="flex h-2 w-full overflow-hidden rounded-full bg-surface-subtle"
                    aria-hidden="true"
                  >
                    {PHASE_SEGMENTS.map((seg) => {
                      const val = overview.phase_ms?.[seg.key];
                      if (val == null || val <= 0) return null;
                      return (
                        <div
                          key={seg.key}
                          className={`h-full ${seg.bar} first:rounded-l-full last:rounded-r-full`}
                          style={{
                            width: `${(val / phaseDenominator) * 100}%`,
                          }}
                        />
                      );
                    })}
                  </div>
                )}
                <dl className="grid grid-cols-2 gap-2.5 sm:grid-cols-3 xl:grid-cols-5">
                  {activePhases.map((key) => {
                    const seg = PHASE_SEGMENTS.find((s) => s.key === key);
                    return (
                      <div
                        key={key}
                        className="rounded-md border border-border/70 bg-surface-subtle/50 px-2.5 py-2"
                      >
                        <dt className="flex items-center gap-1.5 text-[11px] text-foreground-muted">
                          {seg && (
                            <span
                              className={`size-1.5 shrink-0 rounded-full ${seg.dot}`}
                              aria-hidden="true"
                            />
                          )}
                          <span className="truncate">{t(`phase_${key}`)}</span>
                        </dt>
                        <dd className="mt-1 font-mono text-xs font-semibold tabular-nums text-foreground">
                          {reading("latency_ms", overview.phase_ms?.[key])}
                        </dd>
                      </div>
                    );
                  })}
                </dl>
              </div>
            )}
          </div>
        </Card>
      )}
    </>
  );
}

const connectivity = ["latency_ms", "loss_pct", "availability_pct"] as const;
const congestion = [
  "utilization_pct",
  "latency_ms",
  "backlog_bytes",
  "drops",
  "retransmission_pct",
] as const;
export function Trends({
  data,
  congested = false,
  measurements = "active",
  method,
}: {
  data: QualityData;
  congested?: boolean;
  measurements?: Measurements;
  method?: string;
}) {
  const t = useTranslations("quality");
  const [cursor, setCursor] = useState<number | null>(null);
  const { points, start, end, step } = data;
  const x = (time: number) => (1000 * (time - start)) / (end - start);
  const selected =
    cursor === null
      ? points.at(-1)
      : points.reduce<Point | undefined>(
          (nearest, p) =>
            !nearest ||
            Math.abs(x(p.at_ms) - cursor) < Math.abs(x(nearest.at_ms) - cursor)
              ? p
              : nearest,
          undefined,
        );
  const keys = congested
    ? congestion.filter(
        (key) =>
          key !== "retransmission_pct" ||
          data.config.effective?.retransmission_enabled,
      )
    : connectivity.filter((key) => {
        if (measurements === "wan") return key === "availability_pct";
        if (key !== "loss_pct") return true;
        return (
          measurements === "active" &&
          (method === "icmp" || points.some((point) => point.loss_pct != null))
        );
      });
  const TrendIcon = congested ? Gauge : Activity;
  return (
    <Card className="gap-3 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="flex items-center gap-2 text-sm font-semibold">
          <TrendIcon
            className="size-4 shrink-0 text-foreground-muted"
            aria-hidden="true"
          />
          {t(congested ? "congestion" : "trend")}
        </h2>
        <span className="font-mono text-xs tabular-nums text-foreground-muted">
          {formatTimestamp(selected?.at_ms, "tooltip")}
        </span>
      </div>
      <div
        onPointerLeave={() => setCursor(null)}
        onPointerMove={(e) => {
          const box = e.currentTarget.getBoundingClientRect();
          setCursor((1000 * (e.clientX - box.left)) / box.width);
        }}
        className="space-y-3"
      >
        {keys.map((key) => {
          const values = points.flatMap((p) =>
            p[key] == null ? [] : [p[key]],
          );
          const max = Math.max(key.endsWith("_pct") ? 100 : 1, ...values);
          const strip = key === "loss_pct" || key === "availability_pct";
          let path = "";
          let last: number | undefined;
          for (const point of points) {
            const value = point[key];
            if (value == null) {
              last = undefined;
              continue;
            }
            const connected = last !== undefined && point.at_ms - last <= step;
            path += `${connected ? "L" : "M"}${x(point.at_ms)},${98 - (value * 96) / max} `;
            last = point.at_ms;
          }
          return (
            <div key={key}>
              <div className="mb-1 flex items-baseline justify-between gap-2 text-xs">
                <span className="font-medium">
                  {t(
                    key === "availability_pct"
                      ? qualityMetricLabel(key, measurements)
                      : key,
                  )}
                </span>
                <span className="font-mono">
                  {reading(key, selected?.[key])}
                </span>
              </div>
              {!values.length ? (
                <div className="rounded bg-surface-subtle py-3 text-center text-xs text-foreground-muted">
                  {t(
                    points.some((point) => point.source_status === "mixed")
                      ? "mixedTrend"
                      : "empty",
                  )}
                </div>
              ) : (
                <div className="relative">
                  <svg
                    role="img"
                    aria-label={t(
                      key === "availability_pct"
                        ? qualityMetricLabel(key, measurements)
                        : key,
                    )}
                    viewBox="0 0 1000 100"
                    preserveAspectRatio="none"
                    className={
                      strip
                        ? "h-3 w-full rounded bg-surface-subtle"
                        : "h-32 w-full text-accent"
                    }
                  >
                    {strip ? (
                      points.map((p, i) => {
                        const v = p[key];
                        if (v == null) return null;
                        const bad = key === "loss_pct" ? v : 100 - v;
                        return (
                          <rect
                            key={p.at_ms}
                            x={x(p.at_ms)}
                            width={Math.max(
                              1,
                              x(
                                Math.min(
                                  points[i + 1]?.at_ms ?? end,
                                  p.at_ms + step,
                                ),
                              ) -
                                x(p.at_ms) -
                                0.5,
                            )}
                            height="100"
                            className={
                              bad === 0 ? "fill-success" : "fill-warning"
                            }
                          />
                        );
                      })
                    ) : (
                      <>
                        {[2, 50, 98].map((y) => (
                          <line
                            key={y}
                            x2="1000"
                            y1={y}
                            y2={y}
                            className="stroke-border"
                            vectorEffect="non-scaling-stroke"
                            strokeDasharray="3 4"
                          />
                        ))}
                        <path
                          d={path}
                          fill="none"
                          stroke="currentColor"
                          strokeWidth="2"
                          vectorEffect="non-scaling-stroke"
                        />
                        {points.map((p, i) =>
                          p[key] != null &&
                          (points[i - 1]?.[key] == null ||
                            p.at_ms - points[i - 1].at_ms > step) &&
                          (points[i + 1]?.[key] == null ||
                            points[i + 1].at_ms - p.at_ms > step) ? (
                            <circle
                              key={p.at_ms}
                              cx={x(p.at_ms)}
                              cy={98 - (p[key] * 96) / max}
                              r="3"
                              fill="currentColor"
                            />
                          ) : null,
                        )}
                      </>
                    )}
                    {selected && cursor !== null && (
                      <line
                        x1={x(selected.at_ms)}
                        x2={x(selected.at_ms)}
                        y2="100"
                        vectorEffect="non-scaling-stroke"
                        className="stroke-foreground"
                      />
                    )}
                  </svg>
                  {!strip && (
                    <span className="absolute top-0 left-0 bg-surface/80 text-[10px] text-foreground-muted">
                      {reading(key, max)}
                    </span>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>
      <div className="flex justify-between text-[10px] text-foreground-muted">
        <span>{formatTimestamp(start, "date")}</span>
        <span>{formatTimestamp(end, "date")}</span>
      </div>
      <p className="text-xs text-foreground-muted">
        {t(
          congested
            ? "missing"
            : measurements === "wan"
              ? "wanTrendHint"
              : measurements === "passive"
                ? "passiveTrendHint"
                : "legend",
        )}
      </p>
    </Card>
  );
}
