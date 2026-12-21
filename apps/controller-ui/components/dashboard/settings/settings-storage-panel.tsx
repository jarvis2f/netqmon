"use client";

import { useState } from "react";
import { motion, useReducedMotion } from "motion/react";
import {
  AlertTriangle,
  Check,
  Globe,
  HardDrive,
  Loader2,
  Play,
  RefreshCw,
  Save,
  Sliders,
} from "lucide-react";
import { useTranslations } from "use-intl";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { SPRING_LAYOUT, SPRING_PRESS } from "@/lib/ease";
import { formatBytes } from "@/lib/formatters";
import type {
  DiagnosticsInfo,
  IconCacheStats,
  RetentionPolicy,
} from "@/lib/network-types";
import { cn } from "@/lib/utils";
import { SettingsSectionHeader, StatTile } from "./settings-shared";

export type RetentionPreset = "compact" | "standard" | "extended";

interface SettingsStoragePanelProps {
  diagnostics: DiagnosticsInfo | null;
  diagnosticsLoading: boolean;
  retention: RetentionPolicy | null;
  retentionLoading: boolean;
  retentionSaving: boolean;
  retentionRunning: boolean;
  retentionMessage: { type: "success" | "error"; text: string } | null;
  onUpdateRetentionField: (field: keyof RetentionPolicy, value: string) => void;
  onApplyPreset: (preset: RetentionPreset) => void;
  onSaveRetention: (e: React.FormEvent) => void;
  onRunRetention: () => void;
  iconCache: IconCacheStats | null;
  iconCacheLoading: boolean;
  iconCacheClearing: boolean;
  iconCacheMessage: { type: "success" | "error"; text: string } | null;
  onClearIconCache: () => Promise<void>;
}

export const RETENTION_PRESETS: Record<
  RetentionPreset,
  Pick<
    RetentionPolicy,
    "flow_sessions_days" | "dns_days" | "minute_days" | "hour_days" | "day_days"
  >
> = {
  compact: {
    flow_sessions_days: 3,
    dns_days: 0,
    minute_days: 1,
    hour_days: 7,
    day_days: 30,
  },
  standard: {
    flow_sessions_days: 7,
    dns_days: 0,
    minute_days: 1,
    hour_days: 7,
    day_days: 30,
  },
  extended: {
    flow_sessions_days: 14,
    dns_days: 0,
    minute_days: 3,
    hour_days: 30,
    day_days: 180,
  },
};

function detectActivePreset(
  retention: RetentionPolicy | null,
): RetentionPreset | null {
  if (!retention) return null;
  for (const [preset, target] of Object.entries(RETENTION_PRESETS) as [
    RetentionPreset,
    (typeof RETENTION_PRESETS)[RetentionPreset],
  ][]) {
    if (
      retention.flow_sessions_days === target.flow_sessions_days &&
      retention.dns_days === target.dns_days &&
      retention.minute_days === target.minute_days &&
      retention.hour_days === target.hour_days &&
      retention.day_days === target.day_days
    ) {
      return preset;
    }
  }
  return null;
}

export function SettingsStoragePanel({
  diagnostics,
  diagnosticsLoading,
  retention,
  retentionLoading,
  retentionSaving,
  retentionRunning,
  retentionMessage,
  onUpdateRetentionField,
  onApplyPreset,
  onSaveRetention,
  onRunRetention,
  iconCache,
  iconCacheLoading,
  iconCacheClearing,
  iconCacheMessage,
  onClearIconCache,
}: SettingsStoragePanelProps) {
  const t = useTranslations("settings");
  const tCommon = useTranslations("common");
  const reduceMotion = useReducedMotion();
  const [confirmClearOpen, setConfirmClearOpen] = useState(false);

  const activePreset = detectActivePreset(retention);

  const formatTtl = (seconds?: number) => {
    if (seconds === undefined) return "—";
    if (seconds % 86_400 === 0)
      return t("iconCache.ttlDays", { count: seconds / 86_400 });
    if (seconds % 3_600 === 0)
      return t("iconCache.ttlHours", { count: seconds / 3_600 });
    return t("iconCache.ttlSeconds", { count: seconds });
  };

  const cacheUsagePercent =
    iconCache && iconCache.capacity_bytes > 0
      ? Math.min(
          100,
          Math.round(
            (iconCache.weighted_size_bytes / iconCache.capacity_bytes) * 100,
          ),
        )
      : 0;

  const rawRows: Array<{
    field: keyof RetentionPolicy;
    label: string;
    hint: string;
    min: number;
  }> = [
    {
      field: "flow_sessions_days",
      label: t("retention.flowSessions"),
      hint: t("retention.flowSessionsMin"),
      min: 1,
    },
    {
      field: "dns_days",
      label: t("retention.dnsObservations"),
      hint: t("retention.dnsObservationsMin"),
      min: 0,
    },
  ];

  const rollupRows: Array<{
    field: keyof RetentionPolicy;
    label: string;
    hint: string;
    min: number;
  }> = [
    {
      field: "minute_days",
      label: t("retention.minuteRollups"),
      hint: t("retention.minuteRollupsMin"),
      min: 1,
    },
    {
      field: "hour_days",
      label: t("retention.hourRollups"),
      hint: t("retention.hourRollupsMin"),
      min: 0,
    },
    {
      field: "day_days",
      label: t("retention.dayRollups"),
      hint: t("retention.dayRollupsMin"),
      min: 0,
    },
  ];

  const renderRetentionRow = (row: {
    field: keyof RetentionPolicy;
    label: string;
    hint: string;
    min: number;
  }) => {
    if (!retention) return null;
    const inputId = `retention-${row.field}`;
    return (
      <div
        key={row.field}
        className="flex items-center justify-between gap-4 py-3 first:pt-1 last:pb-1"
      >
        <Label
          htmlFor={inputId}
          className="flex min-w-0 flex-col items-start gap-0.5 text-xs font-medium text-foreground"
        >
          <span>{row.label}</span>
          <span className="text-[11px] font-normal text-foreground-muted">
            {row.hint}
          </span>
        </Label>
        <div className="flex w-32 shrink-0 items-center gap-1.5">
          <Input
            id={inputId}
            type="number"
            min={row.min}
            required
            value={retention[row.field]}
            onChange={(e) => onUpdateRetentionField(row.field, e.target.value)}
            className="h-8 text-right font-mono tabular-nums"
          />
          <span className="shrink-0 text-xs font-medium text-foreground-muted">
            {t("retention.daysUnit")}
          </span>
        </div>
      </div>
    );
  };

  const storageUsage = diagnostics?.storage_usage ?? null;
  const clickhouse = storageUsage?.clickhouse_bytes;
  const breakdown: [string, number | null | undefined][] = [];
  if (storageUsage) {
    if ("policy_bytes" in storageUsage) {
      if (clickhouse == null)
        breakdown.push([
          t("storageUsage.controlPlane"),
          storageUsage.control_plane_bytes,
        ]);
      breakdown.push(
        [t("storageUsage.policy"), storageUsage.policy_bytes],
        [t("storageUsage.quality"), storageUsage.quality_bytes],
      );
    }
    if (clickhouse == null)
      breakdown.push(
        [t("storageUsage.trafficArchive"), storageUsage.traffic_archive_bytes],
        [t("storageUsage.sessionArchive"), storageUsage.session_archive_bytes],
        [t("storageUsage.contribArchive"), storageUsage.contrib_archive_bytes],
      );
  }
  const totalStorageBytes =
    storageUsage?.total_bytes ?? diagnostics?.db_size_bytes ?? 0;

  return (
    <div className="space-y-6">
      <SettingsSectionHeader
        title={t("tabs.storage")}
        description={t("sections.storageDescription")}
      />

      <Card id="section-storage-usage">
        <CardHeader className="border-b border-border/50">
          <div className="flex items-start gap-2.5">
            <div className="mt-0.5 shrink-0 rounded-md bg-accent-soft p-1.5 text-accent">
              <HardDrive className="size-4" />
            </div>
            <div className="min-w-0">
              <CardTitle className="text-sm">
                <h3>{t("storageUsage.title")}</h3>
              </CardTitle>
              <CardDescription className="mt-0.5 text-xs leading-relaxed">
                {t("storageUsage.description")}
              </CardDescription>
            </div>
          </div>
        </CardHeader>

        <CardContent className="space-y-3">
          {diagnosticsLoading && !diagnostics ? (
            <div className="flex h-20 items-center justify-center">
              <Loader2 className="size-5 animate-spin text-foreground-muted" />
            </div>
          ) : storageUsage ? (
            <>
              <div
                className={
                  clickhouse == null
                    ? "grid grid-cols-2 gap-2.5 sm:grid-cols-4"
                    : "grid gap-2.5 sm:grid-cols-3"
                }
              >
                <StatTile
                  label={t("storageUsage.total")}
                  value={formatBytes(storageUsage.total_bytes)}
                />
                <StatTile
                  label={t("storageUsage.sqlite")}
                  value={formatBytes(storageUsage.sqlite_bytes)}
                  subtext={t("storageUsage.sqliteSubtext")}
                />
                {clickhouse != null ? (
                  <StatTile
                    label="ClickHouse"
                    value={formatBytes(clickhouse)}
                  />
                ) : (
                  <>
                    <StatTile
                      label={t("storageUsage.parquet")}
                      value={formatBytes(storageUsage.parquet_bytes)}
                      subtext={t("storageUsage.parquetSubtext")}
                    />
                    <StatTile
                      label={t("storageUsage.journal")}
                      value={formatBytes(storageUsage.journal_bytes)}
                      subtext={t("storageUsage.journalSubtext")}
                    />
                  </>
                )}
              </div>
              <dl
                className={cn(
                  "grid grid-cols-1 gap-3 rounded-lg border border-border/60 bg-surface-subtle/30 px-3.5 py-2.5 text-xs",
                  clickhouse == null ? "sm:grid-cols-3" : "sm:grid-cols-2",
                )}
              >
                {breakdown.map(([label, bytes]) => (
                  <div
                    key={label}
                    className="flex items-center justify-between gap-2 sm:flex-col sm:items-start sm:gap-0.5"
                  >
                    <dt className="text-[11px] text-foreground-muted">
                      {label}
                    </dt>
                    <dd className="font-mono font-medium text-foreground tabular-nums">
                      {bytes == null ? "—" : formatBytes(bytes)}
                    </dd>
                  </div>
                ))}
              </dl>
            </>
          ) : diagnostics ? (
            <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
              <StatTile
                label={t("diagnostics.dbSize")}
                value={formatBytes(totalStorageBytes)}
                subtext={diagnostics.db_backend.toUpperCase()}
              />
            </div>
          ) : (
            <div className="py-4 text-xs text-foreground-muted">
              {t("storageUsage.unavailable")}
            </div>
          )}
        </CardContent>
      </Card>

      <Card id="section-retention">
        <CardHeader className="space-y-3 border-b border-border/50">
          <div className="flex items-start gap-2.5">
            <div className="mt-0.5 shrink-0 rounded-md bg-accent-soft p-1.5 text-accent">
              <HardDrive className="size-4" />
            </div>
            <div className="min-w-0">
              <CardTitle className="text-sm">
                <h3>{t("retention.title")}</h3>
              </CardTitle>
              <CardDescription className="mt-0.5 text-xs leading-relaxed">
                {t("retention.description")}
              </CardDescription>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
            <span className="mr-1 inline-flex items-center gap-1 text-[11px] font-medium text-foreground-muted">
              <Sliders className="size-3" />
              {t("retention.presets")}:
            </span>
            <div className="inline-flex flex-wrap items-center gap-1 rounded-lg border border-border/70 bg-surface-subtle p-0.5">
              {(
                [
                  ["compact", t("retention.presetCompact")],
                  ["standard", t("retention.presetStandard")],
                  ["extended", t("retention.presetExtended")],
                ] as const
              ).map(([preset, label]) => {
                const isSelected = activePreset === preset;
                return (
                  <motion.button
                    key={preset}
                    type="button"
                    whileTap={reduceMotion ? undefined : { scale: 0.97 }}
                    transition={SPRING_PRESS}
                    onClick={() => onApplyPreset(preset)}
                    className={cn(
                      "relative isolate rounded-md px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer",
                      isSelected
                        ? "text-accent"
                        : "text-foreground-secondary hover:text-foreground",
                    )}
                  >
                    {isSelected ? (
                      <motion.span
                        layoutId="settings-retention-preset-pill"
                        transition={
                          reduceMotion ? { duration: 0 } : SPRING_LAYOUT
                        }
                        className="pointer-events-none absolute inset-0 rounded-md bg-surface shadow-2xs ring-1 ring-accent/35"
                      />
                    ) : null}
                    <span className="relative z-10">{label}</span>
                  </motion.button>
                );
              })}
            </div>
          </div>
        </CardHeader>

        {retentionLoading ? (
          <div className="flex items-center justify-center p-10">
            <Loader2 className="size-5 animate-spin text-foreground-muted" />
          </div>
        ) : retention ? (
          <form onSubmit={onSaveRetention}>
            <CardContent className="space-y-5 pb-4">
              <div>
                <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-foreground-muted">
                  {t("retention.rawDataGroup")}
                </div>
                <div className="divide-y divide-border/50 rounded-lg border border-border/60 bg-surface-subtle/30 px-3.5 py-1">
                  {rawRows.map(renderRetentionRow)}
                </div>
              </div>

              <div>
                <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-foreground-muted">
                  {t("retention.rollupGroup")}
                </div>
                <div className="divide-y divide-border/50 rounded-lg border border-border/60 bg-surface-subtle/30 px-3.5 py-1">
                  {rollupRows.map(renderRetentionRow)}
                </div>
              </div>

              {retentionMessage && (
                <div
                  role={retentionMessage.type === "error" ? "alert" : "status"}
                  className={cn(
                    "flex items-center gap-2 rounded-md border p-3 text-xs",
                    retentionMessage.type === "success"
                      ? "border-success/30 bg-success-soft text-success"
                      : "border-danger/30 bg-danger-soft text-danger",
                  )}
                >
                  {retentionMessage.type === "success" ? (
                    <Check className="size-4 shrink-0" />
                  ) : (
                    <AlertTriangle className="size-4 shrink-0" />
                  )}
                  <span>{retentionMessage.text}</span>
                </div>
              )}
            </CardContent>

            <CardFooter className="flex flex-col items-stretch justify-end gap-2.5 border-t border-border/50 bg-surface-subtle/30 sm:flex-row sm:items-center">
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={onRunRetention}
                disabled={retentionRunning}
                className="gap-1.5"
              >
                {retentionRunning ? (
                  <Loader2 className="size-3.5 animate-spin" />
                ) : (
                  <Play className="size-3.5 text-accent" />
                )}
                <span>
                  {retentionRunning
                    ? t("retention.running")
                    : t("retention.runNow")}
                </span>
              </Button>
              <Button
                type="submit"
                variant="default"
                size="sm"
                disabled={retentionSaving}
                className="gap-1.5 shadow-xs"
              >
                {retentionSaving ? (
                  <Loader2 className="size-3.5 animate-spin" />
                ) : (
                  <Save className="size-3.5" />
                )}
                <span>
                  {retentionSaving
                    ? t("retention.saving")
                    : t("retention.save")}
                </span>
              </Button>
            </CardFooter>
          </form>
        ) : (
          <CardContent className="py-6 text-xs text-foreground-muted">
            {t("retention.loadError")}
          </CardContent>
        )}
      </Card>

      <Card id="section-icon-cache">
        <CardHeader className="border-b border-border/50">
          <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
            <div className="flex items-center gap-2.5">
              <div className="rounded-md bg-accent-soft p-1.5 text-accent">
                <Globe className="size-4" />
              </div>
              <div>
                <CardTitle className="text-sm">
                  <h3>{t("iconCache.title")}</h3>
                </CardTitle>
                <CardDescription className="text-xs">
                  {t("iconCache.description")}
                </CardDescription>
              </div>
            </div>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setConfirmClearOpen(true)}
              disabled={iconCacheClearing || iconCacheLoading}
              className="shrink-0 gap-1.5 self-start sm:self-auto"
            >
              {iconCacheClearing ? (
                <Loader2 className="size-3.5 animate-spin" />
              ) : (
                <RefreshCw className="size-3.5" />
              )}
              <span>{t("iconCache.clear")}</span>
            </Button>
          </div>
        </CardHeader>

        <CardContent className="space-y-3">
          {iconCacheLoading ? (
            <div className="flex h-20 items-center justify-center">
              <Loader2 className="size-5 animate-spin text-foreground-muted" />
            </div>
          ) : (
            <>
              <div
                className={
                  clickhouse == null
                    ? "grid grid-cols-2 gap-2.5 sm:grid-cols-4"
                    : "grid gap-2.5 sm:grid-cols-3"
                }
              >
                <StatTile
                  label={t("iconCache.cachedRemoteIcons")}
                  value={(iconCache?.entry_count ?? 0).toLocaleString()}
                />
                <StatTile
                  label={t("iconCache.cacheSize")}
                  value={formatBytes(iconCache?.weighted_size_bytes ?? 0)}
                  subtext={`${t("iconCache.capacity")}: ${formatBytes(iconCache?.capacity_bytes ?? 0)}`}
                />
                <StatTile
                  label={t("iconCache.positiveTtl")}
                  value={formatTtl(iconCache?.positive_ttl_seconds)}
                />
                <StatTile
                  label={t("iconCache.negativeTtl")}
                  value={formatTtl(iconCache?.negative_ttl_seconds)}
                />
              </div>

              {iconCache && iconCache.capacity_bytes > 0 && (
                <div className="space-y-1">
                  <div className="flex items-center justify-between text-[11px] text-foreground-muted">
                    <span>{t("iconCache.usage")}</span>
                    <span className="font-mono tabular-nums">
                      {cacheUsagePercent}%
                    </span>
                  </div>
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-surface-subtle">
                    <div
                      className="h-full rounded-full bg-accent transition-all duration-300"
                      style={{ width: `${cacheUsagePercent}%` }}
                    />
                  </div>
                </div>
              )}
            </>
          )}

          {iconCacheMessage && (
            <div
              role={iconCacheMessage.type === "error" ? "alert" : "status"}
              className={cn(
                "rounded-md border px-3 py-2 text-xs",
                iconCacheMessage.type === "success"
                  ? "border-success/30 bg-success-soft text-success"
                  : "border-danger/30 bg-danger-soft text-danger",
              )}
            >
              {iconCacheMessage.text}
            </div>
          )}
        </CardContent>
      </Card>

      <Dialog open={confirmClearOpen} onOpenChange={setConfirmClearOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("iconCache.confirmTitle")}</DialogTitle>
            <DialogDescription className="whitespace-pre-line">
              {t("iconCache.confirmClear")}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setConfirmClearOpen(false)}
            >
              {tCommon("actions.cancel")}
            </Button>
            <Button
              type="button"
              variant="destructive"
              size="sm"
              disabled={iconCacheClearing}
              onClick={async () => {
                setConfirmClearOpen(false);
                await onClearIconCache();
              }}
            >
              {t("iconCache.confirmAction")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
