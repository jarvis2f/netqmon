import { useId, useState } from "react";
import { useTranslations } from "use-intl";
import {
  Activity,
  AlertTriangle,
  BarChart3,
  CheckCircle2,
  Clock,
  Gauge,
  Info,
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
import { cn } from "@/lib/utils";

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

function formattedMetricValue(key: Metric, value: number | null | undefined) {
  if (value == null) return "—";
  const num = value.toLocaleString(undefined, { maximumFractionDigits: 2 });
  if (key.endsWith("_pct")) {
    return (
      <>
        {num}
        <span className="text-sm font-medium text-foreground-secondary">%</span>
      </>
    );
  }
  if (key.endsWith("_ms")) {
    return (
      <>
        {num}{" "}
        <span className="text-sm font-medium text-foreground-secondary">
          ms
        </span>
      </>
    );
  }
  return num;
}

function metricStatusDot(key: Metric, value: number | null | undefined) {
  if (value == null) return null;
  if (key === "loss_pct") {
    const tone =
      value >= 5 ? "bg-danger" : value > 0 ? "bg-warning" : "bg-success";
    return (
      <span className={cn("size-2 rounded-full", tone)} aria-hidden="true" />
    );
  }
  if (key === "availability_pct") {
    const tone =
      value < 95 ? "bg-danger" : value < 100 ? "bg-warning" : "bg-success";
    return (
      <span className={cn("size-2 rounded-full", tone)} aria-hidden="true" />
    );
  }
  if (key === "coverage_pct") {
    const tone = value < 80 ? "bg-warning" : "bg-success";
    return (
      <span className={cn("size-2 rounded-full", tone)} aria-hidden="true" />
    );
  }
  return null;
}

const PERCENTILE_BAR_TONE = {
  latency_p50_ms: "bg-success",
  latency_p95_ms: "bg-warning",
  latency_p99_ms: "bg-danger",
} as const;

const PERCENTILE_DOT_TONE = {
  latency_p50_ms: "bg-success",
  latency_p95_ms: "bg-warning",
  latency_p99_ms: "bg-danger",
} as const;

const PHASE_SEGMENTS = [
  { key: "dns", bar: "bg-[var(--chart-1)]", dot: "bg-[var(--chart-1)]" },
  { key: "connect", bar: "bg-[var(--chart-3)]", dot: "bg-[var(--chart-3)]" },
  { key: "tls", bar: "bg-[var(--chart-2)]", dot: "bg-[var(--chart-2)]" },
  { key: "ttfb", bar: "bg-[var(--chart-4)]", dot: "bg-[var(--chart-4)]" },
] as const;

const SERIES_COLOR: Record<string, string> = {
  latency_ms: "var(--chart-1)",
  utilization_pct: "var(--chart-2)",
  backlog_bytes: "var(--chart-3)",
  drops: "var(--chart-4)",
  retransmission_pct: "var(--chart-5)",
  availability_pct: "var(--success)",
  loss_pct: "var(--warning)",
};

function calculateNiceMax(rawPeak: number, isPercent: boolean): number {
  if (isPercent) return 100;
  if (rawPeak <= 0) return 1;
  const effectiveMax = rawPeak * 1.1;
  const rawStep = effectiveMax / 2;
  const exp = Math.floor(Math.log10(rawStep));
  const frac = rawStep / Math.pow(10, exp);
  let niceFrac: number;
  if (frac <= 1.2) niceFrac = 1;
  else if (frac <= 2.2) niceFrac = 2;
  else if (frac <= 3.5) niceFrac = 2.5;
  else if (frac <= 7.5) niceFrac = 5;
  else niceFrac = 10;
  const step = niceFrac * Math.pow(10, exp);
  return Math.max(step * 2, Math.ceil(effectiveMax / step) * step);
}

function formatAxisTick(key: keyof Point, value: number): string {
  if (value === 0) {
    if (key.endsWith("_pct")) return "0%";
    if (key.endsWith("_ms")) return "0 ms";
    if (key === "backlog_bytes") return "0 B";
    return "0";
  }
  if (key === "backlog_bytes") return formatBytes(value);
  const rounded =
    value >= 100
      ? Math.round(value).toLocaleString()
      : value % 1 === 0
        ? value.toLocaleString()
        : value.toLocaleString(undefined, { maximumFractionDigits: 1 });
  return `${rounded}${key.endsWith("_pct") ? "%" : key.endsWith("_ms") ? " ms" : ""}`;
}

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
      <Card className="gap-3 p-4">
        <div className="flex items-center gap-2">
          <BarChart3
            className="size-4 shrink-0 text-foreground-muted"
            aria-hidden="true"
          />
          <h2 className="text-xs font-semibold tracking-tight text-foreground">
            {t("measurementSummary")}
          </h2>
        </div>
        <div className="flex items-center justify-center rounded-md border border-dashed border-border bg-surface-subtle/40 px-4 py-7 text-center text-xs text-foreground-muted">
          {t(
            measurements === "active"
              ? "emptyActiveSummary"
              : measurements === "wan"
                ? "emptyWanSummary"
                : "empty",
          )}
        </div>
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
  const metricGridClass =
    visibleMetrics.length <= 2
      ? "grid grid-cols-1 gap-3 sm:grid-cols-2"
      : visibleMetrics.length === 3
        ? "grid grid-cols-1 gap-3 sm:grid-cols-3"
        : visibleMetrics.length === 4
          ? "grid grid-cols-2 gap-3 lg:grid-cols-4"
          : "grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-[repeat(auto-fit,minmax(10.5rem,1fr))]";

  return (
    <section className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-foreground-muted">
            {t("measurementSummary")}
          </h2>
        </div>
        {overview.source_status === "mixed" && (
          <p className="inline-flex items-center gap-1.5 text-xs text-foreground-secondary">
            <Info
              className="size-3.5 shrink-0 text-foreground-muted"
              aria-hidden="true"
            />
            <span>
              {t(
                measurements === "active"
                  ? "mixedActiveSummary"
                  : measurements === "wan"
                    ? "mixedTrend"
                    : "mixedPassiveSummary",
              )}
            </span>
          </p>
        )}
      </div>
      <div className={metricGridClass}>
        {visibleMetrics.map((key) => (
          <MetricCard
            key={key}
            label={t(qualityMetricLabel(key, measurements))}
            icon={METRIC_ICONS[key]}
            badge={metricStatusDot(key, overview[key])}
            value={formattedMetricValue(key, overview[key])}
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
              <div className="flex flex-col justify-between gap-3.5 p-4">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 text-xs font-semibold tracking-tight text-foreground">
                    <Timer
                      className="size-3.5 text-foreground-muted"
                      aria-hidden="true"
                    />
                    <span>{t("latencyDistribution")}</span>
                  </div>
                </div>
                <dl className="grid grid-cols-3 gap-4">
                  {activePercentiles.map((key) => {
                    const value = overview[key] ?? 0;
                    const pct = Math.max(
                      6,
                      Math.min(100, (value / maxPercentile) * 100),
                    );
                    return (
                      <div key={key} className="min-w-0">
                        <dt className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-foreground-muted">
                          <span
                            className={`size-1.5 shrink-0 rounded-full ${PERCENTILE_DOT_TONE[key]}`}
                            aria-hidden="true"
                          />
                          <span className="truncate">{t(key)}</span>
                        </dt>
                        <dd className="mt-1 font-mono text-sm font-semibold tabular-nums text-foreground">
                          {reading(key, value)}
                        </dd>
                        <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-surface-subtle">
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
              <div className="flex flex-col justify-between gap-3.5 p-4">
                <div className="flex items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1.5 text-xs font-semibold tracking-tight text-foreground">
                    <Layers
                      className="size-3.5 text-foreground-muted"
                      aria-hidden="true"
                    />
                    <span>{t("probePhases")}</span>
                  </span>
                  {overview.phase_ms?.total != null && (
                    <span className="rounded border border-border bg-surface-subtle px-2 py-0.5 font-mono text-[11px] font-medium tabular-nums text-foreground-secondary">
                      {reading("latency_ms", overview.phase_ms.total)}
                    </span>
                  )}
                </div>
                {segmentSum > 0 && (
                  <div
                    className="flex h-2.5 w-full gap-0.5 overflow-hidden rounded-full bg-surface-subtle p-0.5"
                    aria-hidden="true"
                  >
                    {PHASE_SEGMENTS.map((seg) => {
                      const val = overview.phase_ms?.[seg.key];
                      if (val == null || val <= 0) return null;
                      return (
                        <div
                          key={seg.key}
                          className={`h-full rounded-full ${seg.bar}`}
                          style={{
                            width: `${(val / phaseDenominator) * 100}%`,
                          }}
                        />
                      );
                    })}
                  </div>
                )}
                <dl className="grid grid-cols-2 gap-x-4 gap-y-2.5 sm:grid-cols-3 xl:grid-cols-5">
                  {activePhases.map((key) => {
                    const seg = PHASE_SEGMENTS.find((s) => s.key === key);
                    const val = overview.phase_ms?.[key];
                    const share =
                      seg && val != null && segmentSum > 0
                        ? Math.round((val / phaseDenominator) * 100)
                        : null;
                    return (
                      <div key={key} className="min-w-0">
                        <dt className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-foreground-muted">
                          {seg && (
                            <span
                              className={`size-1.5 shrink-0 rounded-full ${seg.dot}`}
                              aria-hidden="true"
                            />
                          )}
                          <span className="truncate">{t(`phase_${key}`)}</span>
                        </dt>
                        <dd className="mt-1 font-mono text-xs font-semibold tabular-nums text-foreground">
                          {reading("latency_ms", val)}
                        </dd>
                        {share != null && (
                          <span className="mt-0.5 block font-mono text-[10px] tabular-nums text-foreground-muted">
                            {share}%
                          </span>
                        )}
                      </div>
                    );
                  })}
                </dl>
              </div>
            )}
          </div>
        </Card>
      )}
    </section>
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
  const gradientPrefix = useId().replaceAll(":", "");
  const [cursor, setCursor] = useState<number | null>(null);
  const { points, start, end, step } = data;
  const span = Math.max(1, end - start);
  const x = (time: number) => (1000 * (time - start)) / span;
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
  const hasStripChart = keys.some(
    (key) => key === "loss_pct" || key === "availability_pct",
  );
  const TrendIcon = congested ? Gauge : Activity;

  const xTickFormat = span > 12 * 3_600_000 ? "date" : "table";
  const xTicks = [0, 0.25, 0.5, 0.75, 1].map((ratio) => ({
    ratio,
    label: formatTimestamp(start + span * ratio, xTickFormat),
  }));

  return (
    <Card className="gap-4 p-4 select-none">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-3">
        <h2 className="flex items-center gap-2 text-xs font-semibold tracking-tight text-foreground">
          <TrendIcon
            className="size-4 shrink-0 text-foreground-muted"
            aria-hidden="true"
          />
          {t(congested ? "congestion" : "trend")}
        </h2>
        <span className="inline-flex items-center gap-1.5 rounded-md border border-border bg-surface-subtle px-2 py-0.5 font-mono text-[11px] tabular-nums text-foreground-secondary">
          <Clock
            className="size-3 shrink-0 text-foreground-muted"
            aria-hidden="true"
          />
          {formatTimestamp(selected?.at_ms, "tooltip")}
        </span>
      </div>
      <div
        onPointerLeave={() => setCursor(null)}
        onPointerMove={(e) => {
          const plot = e.currentTarget.querySelector<HTMLElement>(
            "[data-quality-plot]",
          );
          const box = (plot ?? e.currentTarget).getBoundingClientRect();
          if (box.width <= 0) return;
          const clamped = Math.max(
            0,
            Math.min(1000, (1000 * (e.clientX - box.left)) / box.width),
          );
          setCursor(clamped);
        }}
        className="space-y-4"
      >
        {keys.map((key) => {
          const values = points.flatMap((p) =>
            p[key] == null ? [] : [p[key]],
          );
          const isPercent = key.endsWith("_pct");
          const rawMax = values.length ? Math.max(...values) : 1;
          const max = calculateNiceMax(rawMax, isPercent);
          const strip = key === "loss_pct" || key === "availability_pct";
          const color = SERIES_COLOR[key] ?? "var(--accent)";
          const labelText = t(
            key === "availability_pct"
              ? qualityMetricLabel(key, measurements)
              : key,
          );

          let path = "";
          let last: number | undefined;
          const areaSegments: string[] = [];
          let currentSegment: Array<[number, number]> = [];
          const flushSegment = () => {
            if (currentSegment.length >= 2) {
              const firstX = currentSegment[0][0];
              const lastX = currentSegment[currentSegment.length - 1][0];
              const pts = [
                ...currentSegment.map(
                  ([px, py]) => `${px.toFixed(1)},${py.toFixed(1)}`,
                ),
                `${lastX.toFixed(1)},98`,
                `${firstX.toFixed(1)},98`,
              ].join(" ");
              areaSegments.push(pts);
            }
            currentSegment = [];
          };

          for (const [index, point] of points.entries()) {
            const value = point[key];
            if (value == null) {
              flushSegment();
              last = undefined;
              continue;
            }
            const px = x(point.at_ms);
            const py = 98 - (value * 94) / max;
            const connected = last !== undefined && point.at_ms - last <= step;
            if (!connected) flushSegment();
            path += `${connected ? "L" : "M"}${px},${py} `;
            currentSegment.push([px, py]);
            const next = points[index + 1];
            if (
              !connected &&
              (next?.[key] == null || next.at_ms - point.at_ms > step)
            ) {
              // An isolated sample needs a visible stroke without bridging a gap.
              path += `h${px > 996 ? -4 : 4} `;
            }
            last = point.at_ms;
          }
          flushSegment();

          const selectedValue = selected?.[key];
          const selectedX = selected ? x(selected.at_ms) : null;
          const selectedY =
            selectedValue != null ? 98 - (selectedValue * 94) / max : null;

          const yTicks = [
            { y: 4, label: formatAxisTick(key, max) },
            { y: 51, label: formatAxisTick(key, max / 2) },
            { y: 98, label: formatAxisTick(key, 0) },
          ];

          const valueColorClass =
            selectedValue == null
              ? "text-foreground-muted"
              : key === "loss_pct"
                ? selectedValue >= 5
                  ? "text-danger"
                  : selectedValue > 0
                    ? "text-warning"
                    : "text-success"
                : key === "availability_pct"
                  ? selectedValue < 95
                    ? "text-danger"
                    : selectedValue < 100
                      ? "text-warning"
                      : "text-success"
                  : "text-foreground";

          const dotColor = !strip
            ? color
            : selectedValue == null
              ? "var(--foreground-muted)"
              : key === "loss_pct"
                ? selectedValue >= 5
                  ? "var(--danger)"
                  : selectedValue > 0
                    ? "var(--warning)"
                    : "var(--success)"
                : selectedValue < 95
                  ? "var(--danger)"
                  : selectedValue < 100
                    ? "var(--warning)"
                    : "var(--success)";

          return (
            <div key={key} className="space-y-1.5">
              <div className="flex items-center justify-between gap-2 text-xs">
                <span className="inline-flex items-center gap-1.5 font-medium text-foreground-secondary">
                  <span
                    className="size-2 shrink-0 rounded-full"
                    style={{ backgroundColor: dotColor }}
                    aria-hidden="true"
                  />
                  {labelText}
                </span>
                <span
                  className={cn(
                    "font-mono text-xs font-semibold tabular-nums",
                    valueColorClass,
                  )}
                >
                  {reading(key, selectedValue)}
                </span>
              </div>
              {!values.length ? (
                <div className="rounded-md border border-dashed border-border bg-surface-subtle/40 py-4 text-center text-xs text-foreground-muted">
                  {t(
                    points.some((point) => point.source_status === "mixed")
                      ? "mixedTrend"
                      : "empty",
                  )}
                </div>
              ) : (
                <div className="relative w-full min-w-0">
                  <div
                    data-quality-plot=""
                    className={cn(
                      "relative w-full min-w-0",
                      strip &&
                        "overflow-hidden rounded-md border border-border/70 bg-surface-subtle/60 p-1",
                    )}
                  >
                    <svg
                      role="img"
                      aria-label={labelText}
                      viewBox="0 0 1000 100"
                      preserveAspectRatio="none"
                      className={
                        strip
                          ? "block h-4 w-full cursor-crosshair"
                          : "block h-28 w-full cursor-crosshair"
                      }
                    >
                      {!strip && (
                        <defs>
                          <linearGradient
                            id={`${gradientPrefix}-${key}`}
                            x1="0"
                            y1="0"
                            x2="0"
                            y2="1"
                          >
                            <stop
                              offset="0%"
                              stopColor={color}
                              stopOpacity="0.18"
                            />
                            <stop
                              offset="100%"
                              stopColor={color}
                              stopOpacity="0.0"
                            />
                          </linearGradient>
                        </defs>
                      )}
                      {strip ? (
                        points.map((p, i) => {
                          const v = p[key];
                          if (v == null) return null;
                          const bad = key === "loss_pct" ? v : 100 - v;
                          const fillClass =
                            bad === 0
                              ? "fill-success"
                              : bad >= 5
                                ? "fill-danger"
                                : "fill-warning";
                          return (
                            <rect
                              key={p.at_ms}
                              x={x(p.at_ms)}
                              y={4}
                              rx={2}
                              width={Math.max(
                                1.5,
                                x(
                                  Math.min(
                                    points[i + 1]?.at_ms ?? end,
                                    p.at_ms + step,
                                  ),
                                ) -
                                  x(p.at_ms) -
                                  1.2,
                              )}
                              height={92}
                              className={fillClass}
                            />
                          );
                        })
                      ) : (
                        <>
                          {yTicks.map((tick) => (
                            <line
                              key={tick.y}
                              x1="0"
                              x2="1000"
                              y1={tick.y}
                              y2={tick.y}
                              stroke="var(--chart-grid)"
                              strokeWidth="1"
                              vectorEffect="non-scaling-stroke"
                              strokeDasharray="3 3"
                            />
                          ))}
                          {areaSegments.map((pts, idx) => (
                            <polygon
                              key={idx}
                              points={pts}
                              fill={`url(#${gradientPrefix}-${key})`}
                            />
                          ))}
                          <path
                            d={path}
                            fill="none"
                            stroke={color}
                            strokeWidth="1.85"
                            strokeLinejoin="round"
                            strokeLinecap="round"
                            vectorEffect="non-scaling-stroke"
                          />
                        </>
                      )}
                      {selected && cursor !== null && (
                        <line
                          x1={x(selected.at_ms)}
                          x2={x(selected.at_ms)}
                          y1="0"
                          y2="100"
                          vectorEffect="non-scaling-stroke"
                          className="stroke-foreground-muted"
                          strokeWidth="1"
                          strokeDasharray="2 2"
                        />
                      )}
                    </svg>
                    {!strip && (
                      <div
                        className="pointer-events-none absolute inset-y-0 left-0"
                        aria-hidden="true"
                      >
                        <span className="absolute top-1.5 left-1 whitespace-nowrap rounded-xs bg-surface/85 px-1 font-mono text-[10px] leading-none font-medium tabular-nums text-foreground-muted">
                          {yTicks[0].label}
                        </span>
                        <span className="absolute top-1/2 left-1 -translate-y-full whitespace-nowrap rounded-xs bg-surface/85 px-1 pb-0.5 font-mono text-[10px] leading-none font-medium tabular-nums text-foreground-muted">
                          {yTicks[1].label}
                        </span>
                        <span className="absolute bottom-1.5 left-1 whitespace-nowrap rounded-xs bg-surface/85 px-1 font-mono text-[10px] leading-none font-medium tabular-nums text-foreground-muted">
                          {yTicks[2].label}
                        </span>
                      </div>
                    )}
                    {!strip &&
                      cursor !== null &&
                      selectedX !== null &&
                      selectedY !== null && (
                        <span
                          className="pointer-events-none absolute size-2.5 -translate-x-1/2 -translate-y-1/2 rounded-full border-2 border-surface shadow-xs"
                          style={{
                            left: `${Math.max(0, Math.min(100, selectedX / 10))}%`,
                            top: `${Math.max(0, Math.min(100, selectedY))}%`,
                            backgroundColor: color,
                          }}
                          aria-hidden="true"
                        />
                      )}
                  </div>
                </div>
              )}
            </div>
          );
        })}
      </div>
      <div className="flex items-center justify-between font-mono text-[10px] tabular-nums text-foreground-muted">
        {xTicks.map((tick, idx) => (
          <span
            key={idx}
            className={cn(
              idx > 0 && idx < xTicks.length - 1 && "hidden sm:inline",
            )}
          >
            {tick.label}
          </span>
        ))}
      </div>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-border pt-2.5 text-[11px] text-foreground-muted">
        {hasStripChart && !congested && (
          <span
            className="inline-flex items-center gap-2 shrink-0"
            aria-hidden="true"
          >
            <span className="size-2 rounded-full bg-success" />
            <span className="size-2 rounded-full bg-warning" />
            <span className="size-2 rounded-full bg-danger" />
            <span className="size-2 rounded-full border border-border bg-surface-subtle" />
          </span>
        )}
        <p className="leading-relaxed">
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
      </div>
    </Card>
  );
}
