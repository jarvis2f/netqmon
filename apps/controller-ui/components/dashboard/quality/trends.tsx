import { useState } from "react";
import { useTranslations } from "use-intl";
import { MetricCard } from "@/components/data/metric-card";
import { Card } from "@/components/ui/card";
import { formatBytes, formatTimestamp } from "@/lib/formatters";
import {
  metrics,
  phases,
  percentiles,
  type Point,
  type QualityData,
} from "@/lib/quality";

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
export function SummaryCards({ overview }: Pick<QualityData, "overview">) {
  const t = useTranslations("quality");
  if (!overview) return null;
  return (
    <>
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 2xl:grid-cols-6">
        {metrics.map((key) => (
          <MetricCard
            key={key}
            label={t(key)}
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
      {(percentiles.some((key) => overview[key] != null) ||
        phases.some((key) => overview.phase_ms?.[key] != null)) && (
        <dl className="flex flex-wrap gap-x-6 gap-y-2 rounded-lg border border-border px-4 py-3 text-xs">
          {percentiles.map(
            (key) =>
              overview[key] != null && (
                <div key={key}>
                  <dt className="text-foreground-muted">{t(key)}</dt>
                  <dd className="font-mono">{reading(key, overview[key])}</dd>
                </div>
              ),
          )}
          {phases.map(
            (key) =>
              overview.phase_ms?.[key] != null && (
                <div key={key}>
                  <dt className="text-foreground-muted">{t(`phase_${key}`)}</dt>
                  <dd className="font-mono">
                    {reading("latency_ms", overview.phase_ms[key])}
                  </dd>
                </div>
              ),
          )}
        </dl>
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
}: {
  data: QualityData;
  congested?: boolean;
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
    : connectivity;
  return (
    <Card className="gap-3 p-4">
      <div className="flex flex-wrap justify-between gap-2">
        <h2 className="text-sm font-semibold">
          {t(congested ? "congestion" : "trend")}
        </h2>
        <span className="text-xs text-foreground-muted">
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
                <span className="font-medium">{t(key)}</span>
                <span className="font-mono">
                  {reading(key, selected?.[key])}
                </span>
              </div>
              {!values.length ? (
                <div className="rounded bg-surface-subtle py-3 text-center text-xs text-foreground-muted">
                  {t("empty")}
                </div>
              ) : (
                <div className="relative">
                  <svg
                    role="img"
                    aria-label={t(key)}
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
        {t(congested ? "missing" : "legend")}
      </p>
    </Card>
  );
}
