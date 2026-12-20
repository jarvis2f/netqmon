import { useEffect, useState } from "react";
import { useTranslations } from "use-intl";
import { ChevronRight } from "lucide-react";
import { DataTable, type ColumnDef } from "@/components/data/data-table";
import { SidePanel, PropertyRow } from "@/components/overlays/side-panel";
import { Card } from "@/components/ui/card";
import { formatBitrate, formatTimestamp } from "@/lib/formatters";
import { Link } from "@/lib/navigation";
import {
  qualityRequest,
  QualityError,
  metrics,
  type Row,
  type QualityEvent,
} from "@/lib/quality";
import { reading } from "./trends";

export function Observations({
  rows,
  kind,
  onSelect,
}: {
  rows: Row[];
  kind: "clients" | "applications" | "interfaces" | "targets";
  onSelect?: (id: string) => void;
}) {
  const t = useTranslations("quality");
  const columns: ColumnDef<Row>[] = [
    {
      id: "label",
      header: t(kind),
      cell: (row) => {
        const name =
          kind === "interfaces" && row.path
            ? `${row.path} · ${row.id}`
            : row.label || row.id;
        if (kind === "targets")
          return (
            <button
              className="cursor-pointer text-accent hover:underline"
              onClick={() => onSelect?.(row.id)}
            >
              {name}
            </button>
          );
        if (
          kind === "interfaces" ||
          (kind === "clients" && !/^\d+$/.test(row.id)) ||
          ["unattributed", "other"].includes(row.id)
        )
          return name;
        return (
          <Link
            className="text-accent hover:underline"
            href={`/${kind}/${encodeURIComponent(row.id)}?tab=quality`}
          >
            {name}
          </Link>
        );
      },
    },
  ];
  if (kind === "targets")
    for (const key of ["method", "family", "path"] as const)
      columns.push({
        id: key,
        header: t(key),
        cell: (row) =>
          key === "path" ? row.path || "—" : row[key]?.toUpperCase() || "—",
      });
  if (kind === "interfaces") {
    for (const key of [
      "rx_bps",
      "tx_bps",
      "backlog_bytes",
      "qlen",
      "drops",
    ] as const)
      columns.push({
        id: key,
        header: t(key),
        align: "right",
        cell: (row) =>
          row[key] == null
            ? "—"
            : key === "rx_bps" || key === "tx_bps"
              ? formatBitrate(row[key])
              : reading(key, row[key]),
      });
  } else
    for (const key of [...metrics, "successes", "timeouts"] as const)
      columns.push({
        id: key,
        header: t(key),
        align: "right",
        cell: (row) => reading(key, row[key]),
      });
  return (
    <section className="min-w-0 space-y-2">
      <h2 className="text-sm font-semibold">{t(kind)}</h2>
      <div className="overflow-x-auto">
        <DataTable
          columns={columns}
          data={rows}
          keyExtractor={(row, i) =>
            [row.id, row.method, row.family, row.path, i].join("/")
          }
          emptyState={
            <p className="p-5 text-xs text-foreground-muted">{t("empty")}</p>
          }
        />
      </div>
    </section>
  );
}

function Evidence({ value }: { value: unknown }) {
  const t = useTranslations("quality");
  if (
    value == null ||
    (typeof value === "object" && !Object.keys(value).length)
  )
    return <p className="text-foreground-muted">{t("empty")}</p>;
  if (typeof value !== "object")
    return <span className="break-all">{String(value)}</span>;
  return (
    <dl className="space-y-2">
      {Object.entries(value).map(([key, item]) => (
        <div key={key} className="border-l border-border pl-3">
          {!Array.isArray(value) && (
            <dt className="mb-1 break-all text-foreground-muted">
              {/^[a-z_]+$/.test(key) && t.has(key)
                ? t(key)
                : key.replaceAll("_", " ")}
            </dt>
          )}
          <dd>
            <Evidence value={item} />
          </dd>
        </div>
      ))}
    </dl>
  );
}
export function Events({
  events,
  gateway,
}: {
  events: QualityEvent[];
  gateway: string;
}) {
  const t = useTranslations("quality");
  const [id, select] = useState<string | null>(null);
  const row = events.find((e) => e.id === id);
  const [detail, setDetail] = useState<QualityEvent | null>(null);
  const [error, setError] = useState<"denied" | "loadError" | null>(null);
  useEffect(() => {
    if (!row) return;
    const controller = new AbortController();
    const { signal } = controller;
    qualityRequest<QualityEvent>(
      `events/${encodeURIComponent(row.id)}`,
      new URLSearchParams({ gateway_id: gateway }),
      { signal },
    )
      .then((value) => {
        if (signal.aborted) return;
        if (value.id !== row.id) throw new QualityError(502);
        setError(null);
        setDetail(value);
      })
      .catch((e: unknown) => {
        if (!signal.aborted)
          setError(
            e instanceof QualityError && e.status === 403
              ? "denied"
              : "loadError",
          );
      });
    return () => controller.abort();
  }, [row, gateway]);
  const selected = row && detail?.id === row.id ? detail : row;
  return (
    <Card className="gap-3 p-4">
      <h2 className="text-sm font-semibold">{t("events")}</h2>
      <p className="text-xs text-foreground-muted">{t("source")}</p>
      {!events.length && (
        <p className="py-6 text-center text-xs">{t("empty")}</p>
      )}
      <ol className="ml-1 border-l border-border">
        {events.map((event) => (
          <li key={event.id} className="relative pl-3">
            <span className="absolute top-5 -left-1 size-2 rounded-full bg-accent" />
            <button
              className="flex w-full cursor-pointer items-center justify-between gap-2 rounded-md p-2 text-left text-xs hover:bg-surface-hover"
              onClick={() => {
                setDetail(null);
                setError(null);
                select(event.id);
              }}
            >
              <span>
                <span className="block font-semibold">
                  {event.kind} · {event.state}
                </span>
                <span className="text-foreground-muted">
                  {formatTimestamp(event.started_at_ms, "date")} –{" "}
                  {event.state === "uncertain"
                    ? t("uncertain")
                    : event.ended_at_ms == null
                      ? t("ongoing")
                      : formatTimestamp(event.ended_at_ms, "date")}
                </span>
              </span>
              <span className="flex items-center gap-2">
                {t("confidence")} {event.confidence ?? "—"}
                <ChevronRight className="size-4" />
              </span>
            </button>
          </li>
        ))}
      </ol>
      {selected && (
        <SidePanel
          open
          onClose={() => select(null)}
          title={selected.kind}
          subtitle={selected.state}
        >
          <PropertyRow label={t("confidence")} value={selected.confidence} />
          <PropertyRow
            label={t("started")}
            value={formatTimestamp(selected.started_at_ms, "tooltip")}
          />
          <PropertyRow
            label={t("ended")}
            value={
              selected.state === "uncertain"
                ? t("uncertain")
                : selected.ended_at_ms == null
                  ? t("ongoing")
                  : formatTimestamp(selected.ended_at_ms, "tooltip")
            }
          />
          {error && <p role="alert">{t(error)}</p>}
          {!error &&
            detail &&
            (["evidence", "contributors"] as const).map((key) => (
              <section key={key}>
                <h3 className="mb-2 font-semibold">{t(key)}</h3>
                {key === "contributors" &&
                  selected.contributor_scope === "gateway_wide" && (
                    <p className="mb-2 text-xs text-foreground-muted">
                      {t("gatewayScope")}
                    </p>
                  )}
                <Evidence value={selected[key]} />
              </section>
            ))}
        </SidePanel>
      )}
    </Card>
  );
}
