"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useRouter } from "@/lib/navigation";
import { Search, ShieldCheck, X } from "lucide-react";
import { useTranslations } from "use-intl";
import { AppLayout } from "@/components/app-shell/app-layout";
import { DataTable, type ColumnDef } from "@/components/data/data-table";
import {
  TimeRangePicker,
  type CustomDateRange,
  type TimeRangeValue,
} from "@/components/data/time-range-picker";
import { ApplicationIdentity } from "@/components/network/application-identity";
import { protocolApplicationName } from "@/lib/application-identity";
import { PropertyRow, SidePanel } from "@/components/overlays/side-panel";
import { EmptyState } from "@/components/states/empty-state";
import { ErrorState } from "@/components/states/error-state";
import { buttonVariants } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  formatBytes,
  formatIdentifier,
  formatPackets,
  formatTimestamp,
} from "@/lib/formatters";
import { extractApiError } from "@/lib/operational-diagnostics";
import {
  buildPolicyCreateHref,
  countActivePoliciesForApplication,
  isPolicyTargetableApplication,
  useActivePoliciesSummary,
} from "@/lib/policy-links";
import type { ApiEnvelope, ApplicationSummary } from "@/lib/network-types";

const RANGE_MS: Record<Exclude<TimeRangeValue, "custom" | "15m">, number> = {
  "1h": 60 * 60 * 1_000,
  "24h": 24 * 60 * 60 * 1_000,
  "7d": 7 * 24 * 60 * 60 * 1_000,
  "30d": 30 * 24 * 60 * 60 * 1_000,
};

function rangeBounds(range: TimeRangeValue, from?: string, to?: string) {
  const end = range === "custom" && to ? Date.parse(to) : Date.now();
  const start =
    range === "custom" && from
      ? Date.parse(from)
      : end - (RANGE_MS[range as keyof typeof RANGE_MS] || RANGE_MS["24h"]);
  return { from: start, to: end };
}

export function ApplicationsDashboard({
  username,
  initialSearch,
  initialSelectedId,
  initialSelectedCategory,
  initialRange,
  initialFrom,
  initialTo,
}: {
  username: string;
  initialSearch: string;
  initialSelectedId?: string;
  initialSelectedCategory?: string;
  initialRange: TimeRangeValue;
  initialFrom?: string;
  initialTo?: string;
}) {
  const t = useTranslations("applications");
  const tPolicies = useTranslations("policies");
  const tNav = useTranslations("navigation");
  const { policies: activePolicies } = useActivePoliciesSummary();
  const tStatus = useTranslations("common.status");
  const tA11y = useTranslations("accessibility");
  const router = useRouter();
  const searchRef = useRef<HTMLInputElement>(null);

  const [items, setItems] = useState<ApplicationSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState(initialSearch);
  const [reloadKey, setReloadKey] = useState(0);
  const selected =
    items.find(
      (item) =>
        item.application_id === initialSelectedId &&
        (!initialSelectedCategory ||
          item.category_id === initialSelectedCategory),
    ) ?? null;

  useEffect(() => {
    const controller = new AbortController();
    async function load() {
      setLoading(true);
      try {
        const bounds = rangeBounds(initialRange, initialFrom, initialTo);
        const params = new URLSearchParams({
          limit: "200",
          from: String(bounds.from),
          to: String(bounds.to),
        });
        const response = await fetch(`/api/applications?${params.toString()}`, {
          cache: "no-store",
          signal: controller.signal,
        });
        const envelope = (await response.json()) as ApiEnvelope<
          ApplicationSummary[]
        >;
        if (!response.ok)
          throw new Error(
            extractApiError(
              envelope,
              response.status,
              `Applications request failed (${response.status})`,
            ).message,
          );
        setItems(envelope.data);
        setError(null);
      } catch (loadError) {
        if (!controller.signal.aborted)
          setError(
            loadError instanceof Error ? loadError.message : t("unavailable"),
          );
      } finally {
        if (!controller.signal.aborted) setLoading(false);
      }
    }
    void load();
    return () => controller.abort();
  }, [initialFrom, initialRange, initialTo, reloadKey, t]);

  useEffect(() => {
    const handleShortcut = (event: KeyboardEvent) => {
      if (event.key === "/" && !(event.target instanceof HTMLInputElement)) {
        event.preventDefault();
        searchRef.current?.focus();
      }
    };
    window.addEventListener("keydown", handleShortcut);
    return () => window.removeEventListener("keydown", handleShortcut);
  }, []);

  const replaceQuery = (next: {
    search?: string;
    id?: string;
    category?: string;
  }) => {
    const params = new URLSearchParams(window.location.search);
    if (next.search !== undefined) {
      if (next.search) params.set("search", next.search);
      else params.delete("search");
    }
    if (next.id !== undefined) {
      if (next.id) params.set("id", next.id);
      else params.delete("id");
    }
    if (next.category !== undefined) {
      if (next.category) params.set("category", next.category);
      else params.delete("category");
    }
    router.replace(`/applications${params.size ? `?${params}` : ""}`, {
      scroll: false,
    });
  };

  const handleRange = (range: TimeRangeValue, custom?: CustomDateRange) => {
    const params = new URLSearchParams(window.location.search);
    params.set("range", range);
    if (range === "custom" && custom) {
      params.set("from", custom.from);
      params.set("to", custom.to);
    } else {
      params.delete("from");
      params.delete("to");
    }
    router.replace(`/applications?${params.toString()}`, { scroll: false });
  };

  const fullDetailsHref = (application: ApplicationSummary) => {
    const params = new URLSearchParams({
      category: application.category_id,
      range: initialRange,
    });
    if (initialRange === "custom" && initialFrom && initialTo) {
      params.set("from", initialFrom);
      params.set("to", initialTo);
    }
    return `/applications/${encodeURIComponent(application.application_id)}?${params.toString()}`;
  };

  const filtered = useMemo(() => {
    const query = search.trim().toLowerCase();
    if (!query) return items;
    return items.filter(
      (item) =>
        item.application_id.toLowerCase().includes(query) ||
        (item.name ?? "").toLowerCase().includes(query) ||
        item.category_id.toLowerCase().includes(query) ||
        (item.organization_id ?? "").toLowerCase().includes(query) ||
        (item.organization_name ?? "").toLowerCase().includes(query),
    );
  }, [items, search]);

  const columns: ColumnDef<ApplicationSummary>[] = [
    {
      id: "application",
      header: t("columns.application"),
      cell: (row) => {
        const policyCount = countActivePoliciesForApplication(
          activePolicies,
          row.application_id,
          row.category_id,
        );
        return (
          <div className="flex items-center gap-2">
            <ApplicationIdentity
              id={row.application_id}
              name={row.name}
              category={row.category_id}
              icon={row.icon}
              showProtocolDescription={false}
              hideUnknownCategory
              unknownUsesCategory
            />
            {policyCount > 0 && (
              <Link
                href="/policies"
                onClick={(event) => event.stopPropagation()}
                title={tPolicies("crossPage.activePolicies", {
                  count: policyCount,
                })}
                className="inline-flex shrink-0 items-center gap-0.5 rounded-full border border-accent/30 bg-accent-soft px-1.5 py-0.5 text-[10px] font-semibold text-accent hover:opacity-80"
              >
                <ShieldCheck className="size-3" aria-hidden="true" />
                {policyCount}
              </Link>
            )}
          </div>
        );
      },
    },
    {
      id: "organization",
      header: t("columns.organization"),
      cell: (row) =>
        row.organization_id && row.organization_id !== "unknown"
          ? row.organization_name || formatIdentifier(row.organization_id)
          : tStatus("unknown"),
    },
    {
      id: "category",
      header: t("columns.trafficClass"),
      accessorKey: "category_id",
    },
    {
      id: "download",
      header: t("columns.download"),
      align: "right",
      cell: (row) => formatBytes(row.download_bytes),
    },
    {
      id: "upload",
      header: t("columns.upload"),
      align: "right",
      cell: (row) => formatBytes(row.upload_bytes),
    },
    {
      id: "total",
      header: t("columns.total"),
      align: "right",
      cell: (row) => formatBytes(row.download_bytes + row.upload_bytes),
    },
    {
      id: "clients",
      header: t("columns.clients"),
      align: "right",
      cell: (row) => formatPackets(row.client_count),
    },
    {
      id: "flows",
      header: t("columns.flows"),
      align: "right",
      cell: (row) => formatPackets(row.flow_count),
    },
    {
      id: "last_seen",
      header: t("columns.lastSeen"),
      align: "right",
      cell: (row) => formatTimestamp(row.last_seen, "relative"),
    },
  ];

  const toolbar = (
    <div className="flex flex-col gap-3 xl:flex-row xl:items-center xl:justify-between">
      <div className="flex items-center justify-between gap-3">
        <div className="w-full max-w-sm">
          <Input
            ref={searchRef}
            type="search"
            value={search}
            onChange={(event) => setSearch(event.target.value)}
            onBlur={() => replaceQuery({ search })}
            onKeyDown={(event) => {
              if (event.key === "Enter") replaceQuery({ search });
            }}
            placeholder={t("searchPlaceholder")}
            aria-label={t("searchAria")}
            leftIcon={<Search className="size-3.5" />}
            rightIcon={
              search ? (
                <button
                  type="button"
                  onMouseDown={(event) => event.preventDefault()}
                  onClick={() => {
                    setSearch("");
                    replaceQuery({ search: "" });
                    searchRef.current?.focus();
                  }}
                  aria-label={tA11y("search.clear")}
                  className="flex size-5 items-center justify-center rounded-sm text-foreground-muted transition-colors hover:bg-surface-hover hover:text-foreground"
                >
                  <X className="size-3.5" />
                </button>
              ) : (
                <kbd className="pointer-events-none rounded border border-border bg-surface-subtle px-1.5 py-0.5 font-mono text-[10px] leading-none text-foreground-muted">
                  /
                </kbd>
              )
            }
            classNames={{ rightIcon: "right-2" }}
          />
        </div>
        <span className="shrink-0 text-[11px] text-foreground-muted">
          {t("applicationsCount", { count: filtered.length })}
        </span>
      </div>
      <TimeRangePicker
        value={initialRange}
        onChange={handleRange}
        customRange={
          initialFrom && initialTo
            ? { from: initialFrom, to: initialTo }
            : undefined
        }
        className="shrink-0 self-end xl:self-auto"
      />
    </div>
  );

  return (
    <AppLayout
      title={tNav("applications")}
      subtitle={t("subtitle")}
      username={username}
      toolbar={toolbar}
    >
      {error ? (
        <ErrorState
          title={t("unavailable")}
          message={error}
          affectedScope={t("summariesScope")}
          onRetry={() => setReloadKey((value) => value + 1)}
        />
      ) : (
        <DataTable
          columns={columns}
          data={filtered}
          keyExtractor={(row) => `${row.application_id}:${row.category_id}`}
          loading={loading}
          onRowClick={(row) =>
            replaceQuery({ id: row.application_id, category: row.category_id })
          }
          emptyState={
            <EmptyState
              title={t("notFound")}
              description={search ? t("notFoundSearch") : t("notFoundEmpty")}
              className="border-0 bg-transparent"
            />
          }
        />
      )}

      <SidePanel
        open={Boolean(selected)}
        onClose={() => replaceQuery({ id: "", category: "" })}
        title={
          selected?.application_id === "unknown"
            ? tStatus("unknown")
            : selected?.application_id
              ? protocolApplicationName(selected.application_id) ||
                selected.name ||
                formatIdentifier(selected.application_id)
              : selected?.name || t("columns.application")
        }
        subtitle={
          selected?.application_id?.startsWith("protocol:")
            ? undefined
            : selected?.category_id
              ? `${t("columns.trafficClass")}: ${selected.category_id}`
              : undefined
        }
        footerActions={
          selected && (
            <div className="ml-auto flex flex-wrap items-center gap-2">
              {isPolicyTargetableApplication(selected.application_id) && (
                <Link
                  href={buildPolicyCreateHref({
                    application: selected.application_id,
                    action: "limit",
                    name: `${selected.name || formatIdentifier(selected.application_id)} limit`,
                  })}
                  className={buttonVariants({ variant: "outline", size: "sm" })}
                >
                  <ShieldCheck className="mr-1 size-3.5" />
                  {tPolicies("crossPage.limitOrBlock")}
                </Link>
              )}
              <Link
                href={fullDetailsHref(selected)}
                className={buttonVariants({ size: "sm" })}
              >
                {t("openFullDetails")}
              </Link>
            </div>
          )
        }
      >
        {selected && (
          <>
            <div className="grid grid-cols-2 gap-2">
              <div className="rounded-md border border-border bg-surface-subtle p-3">
                <div className="text-[10px] text-foreground-muted">
                  {t("columns.download")}
                </div>
                <div className="mt-1 font-mono text-sm font-semibold">
                  {formatBytes(selected.download_bytes)}
                </div>
              </div>
              <div className="rounded-md border border-border bg-surface-subtle p-3">
                <div className="text-[10px] text-foreground-muted">
                  {t("columns.upload")}
                </div>
                <div className="mt-1 font-mono text-sm font-semibold">
                  {formatBytes(selected.upload_bytes)}
                </div>
              </div>
            </div>
            <section>
              <h3 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-foreground-muted">
                {t("properties.properties")}
              </h3>
              <PropertyRow
                label={t("properties.organization")}
                value={
                  selected.organization_id &&
                  selected.organization_id !== "unknown"
                    ? selected.organization_name ||
                      formatIdentifier(selected.organization_id)
                    : tStatus("unknown")
                }
              />
              <PropertyRow
                label={t("properties.trafficClass")}
                value={selected.category_id || tStatus("unknown")}
              />
              <PropertyRow
                label={t("properties.clients")}
                value={formatPackets(selected.client_count)}
                mono
              />
              <PropertyRow
                label={t("properties.flows")}
                value={formatPackets(selected.flow_count)}
                mono
              />
              <PropertyRow
                label={t("properties.packets")}
                value={formatPackets(selected.packets)}
                mono
              />
              <PropertyRow
                label={t("properties.lastSeen")}
                value={formatTimestamp(selected.last_seen, "date")}
              />
            </section>
          </>
        )}
      </SidePanel>
    </AppLayout>
  );
}
