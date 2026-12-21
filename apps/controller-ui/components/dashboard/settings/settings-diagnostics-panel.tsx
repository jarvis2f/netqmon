"use client";

import { useState } from "react";
import {
  Check,
  ChevronDown,
  Copy,
  Database,
  Loader2,
  Server,
  Terminal,
} from "lucide-react";
import { AnimatePresence, motion, useReducedMotion } from "motion/react";
import { useFormatter, useTranslations } from "use-intl";
import { StatusBadge } from "@/components/network/status-badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { SimpleTooltip } from "@/components/ui/tooltip";
import { EASE_OUT } from "@/lib/ease";
import { formatBytes, formatPercent } from "@/lib/formatters";
import type { DiagnosticsInfo } from "@/lib/network-types";
import { MetricRow, SettingsSectionHeader, StatTile } from "./settings-shared";

interface SettingsDiagnosticsPanelProps {
  diagnostics: DiagnosticsInfo | null;
  diagnosticsLoading: boolean;
  copiedDiag: boolean;
  onCopyDiagnostics: () => void;
}

export function SettingsDiagnosticsPanel({
  diagnostics,
  diagnosticsLoading,
  copiedDiag,
  onCopyDiagnostics,
}: SettingsDiagnosticsPanelProps) {
  const t = useTranslations("settings");
  const reduceMotion = useReducedMotion();
  const [showRawDiag, setShowRawDiag] = useState(false);

  return (
    <section id="section-diagnostics" className="space-y-4">
      <SettingsSectionHeader
        title={t("diagnostics.title")}
        description={t("diagnostics.description")}
        actions={
          <SimpleTooltip content={t("diagnostics.copy")}>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={onCopyDiagnostics}
              disabled={!diagnostics || diagnosticsLoading}
              className="gap-1.5 text-xs"
            >
              {copiedDiag ? (
                <Check className="size-3.5 text-success" />
              ) : (
                <Copy className="size-3.5" />
              )}
              <span>
                {copiedDiag ? t("diagnostics.copied") : t("diagnostics.copy")}
              </span>
            </Button>
          </SimpleTooltip>
        }
      />

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <Card>
          <CardHeader className="border-b border-border/50">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <div className="rounded-md bg-accent-soft p-1.5 text-accent">
                  <Server className="size-4" />
                </div>
                <div>
                  <CardTitle className="text-sm">
                    <h3>{t("diagnostics.gatewayInfo")}</h3>
                  </CardTitle>
                  <CardDescription className="text-xs">
                    {t("diagnostics.gatewayDescription")}
                  </CardDescription>
                </div>
              </div>
              {diagnostics?.gateway ? (
                <StatusBadge status="online" label={t("diagnostics.online")} />
              ) : (
                <StatusBadge
                  status="offline"
                  label={t("diagnostics.notConnected")}
                />
              )}
            </div>
          </CardHeader>
          <CardContent className="pt-1">
            {diagnostics?.gateway ? (
              <>
                <MetricRow
                  label={t("diagnostics.gatewayName")}
                  value={diagnostics.gateway.name}
                />
                <MetricRow
                  label={t("diagnostics.gatewayId")}
                  value={diagnostics.gateway.id}
                  mono
                  copyable
                />
                <MetricRow
                  label={t("diagnostics.agentVersion")}
                  value={diagnostics.gateway.agent_version}
                  mono
                />
                <MetricRow
                  label={t("diagnostics.kernel")}
                  value={diagnostics.gateway.kernel_version}
                  mono
                />
              </>
            ) : (
              <div className="py-6 text-center text-xs text-foreground-muted">
                {diagnosticsLoading ? (
                  <Loader2 className="mx-auto size-5 animate-spin" />
                ) : (
                  t("diagnostics.notConnected")
                )}
              </div>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="border-b border-border/50">
            <div className="flex items-center gap-2.5">
              <div className="rounded-md bg-accent-soft p-1.5 text-accent">
                <Database className="size-4" />
              </div>
              <div>
                <CardTitle className="text-sm">
                  <h3>{t("diagnostics.collectorTitle")}</h3>
                </CardTitle>
                <CardDescription className="text-xs">
                  {t("diagnostics.collectorDescription")}
                </CardDescription>
              </div>
            </div>
          </CardHeader>
          <CardContent className="pt-1">
            {diagnostics ? (
              <>
                <MetricRow
                  label={t("diagnostics.collectorVersion")}
                  value={diagnostics.collector_version}
                  mono
                />
                <MetricRow
                  label={t("diagnostics.dbBackend")}
                  value={diagnostics.db_backend.toUpperCase()}
                  mono
                />
                <MetricRow
                  label={t("diagnostics.dbSize")}
                  value={formatBytes(diagnostics.db_size_bytes)}
                  mono
                />
                {diagnostics.storage_usage && (
                  <>
                    {diagnostics.storage_usage.clickhouse_bytes == null && (
                      <MetricRow
                        label={t("diagnostics.parquetSize")}
                        value={formatBytes(
                          diagnostics.storage_usage.parquet_bytes,
                        )}
                        mono
                      />
                    )}
                    <MetricRow
                      label={t("diagnostics.totalStorageSize")}
                      value={formatBytes(diagnostics.storage_usage.total_bytes)}
                      mono
                    />
                  </>
                )}
                <MetricRow
                  label={t("diagnostics.activeFlows")}
                  value={diagnostics.active_flows.toLocaleString()}
                  mono
                />
                <MetricRow
                  label={t("diagnostics.unknownRatio")}
                  value={formatPercent(diagnostics.unknown_ratio)}
                  mono
                />
                <MetricRow
                  label={t("diagnostics.geoDb")}
                  value={
                    diagnostics.geo_enabled ? (
                      <span className="inline-flex items-center gap-1 text-xs font-medium text-success">
                        <span className="size-1.5 rounded-full bg-success" />
                        {t("diagnostics.enabled")}
                      </span>
                    ) : (
                      <span className="text-xs text-foreground-muted">
                        {t("diagnostics.disabled")}
                      </span>
                    )
                  }
                />
              </>
            ) : (
              <div className="py-6 text-center text-xs text-foreground-muted">
                {diagnosticsLoading ? (
                  <Loader2 className="mx-auto size-5 animate-spin" />
                ) : (
                  t("diagnostics.failed")
                )}
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      <SamplingPanel sampling={diagnostics?.sampling} />

      {diagnostics && (
        <Card className="overflow-hidden border-dashed py-0">
          <button
            type="button"
            onClick={() => setShowRawDiag((prev) => !prev)}
            aria-expanded={showRawDiag}
            className="flex w-full items-center justify-between px-4 py-3 text-xs font-medium text-foreground-secondary transition-colors hover:bg-surface-hover/50 hover:text-foreground cursor-pointer"
          >
            <span className="flex items-center gap-2">
              <Terminal className="size-3.5 text-foreground-muted" />
              <span>{t("diagnostics.rawPayload")}</span>
            </span>
            <motion.span
              animate={{ rotate: showRawDiag ? 180 : 0 }}
              transition={
                reduceMotion
                  ? { duration: 0 }
                  : { duration: 0.2, ease: EASE_OUT }
              }
              className="inline-flex"
            >
              <ChevronDown className="size-4" />
            </motion.span>
          </button>
          <AnimatePresence initial={false}>
            {showRawDiag && (
              <motion.div
                key="raw-diag-content"
                initial={reduceMotion ? false : { height: 0, opacity: 0 }}
                animate={{ height: "auto", opacity: 1 }}
                exit={reduceMotion ? { opacity: 0 } : { height: 0, opacity: 0 }}
                transition={
                  reduceMotion
                    ? { duration: 0 }
                    : { duration: 0.22, ease: EASE_OUT }
                }
                className="overflow-hidden"
              >
                <CardContent className="border-t border-border/50 pb-4 pt-3">
                  <pre className="max-h-72 overflow-x-auto rounded-md border border-border/60 bg-surface-subtle p-3 font-mono text-[11px] text-foreground-secondary">
                    {JSON.stringify(diagnostics, null, 2)}
                  </pre>
                </CardContent>
              </motion.div>
            )}
          </AnimatePresence>
        </Card>
      )}
    </section>
  );
}

function SamplingPanel({
  sampling,
}: {
  sampling: DiagnosticsInfo["sampling"];
}) {
  const t = useTranslations("settings.sampling");
  const formatter = useFormatter();
  const reduceMotion = useReducedMotion();
  const [expanded, setExpanded] = useState(false);

  const number = (value: number) =>
    formatter.number(value, { maximumFractionDigits: 2 });
  const state = (enabled: boolean) => (enabled ? t("enabled") : t("disabled"));

  return (
    <Card>
      <CardHeader className="border-b border-border/50">
        <div className="flex flex-col justify-between gap-2 sm:flex-row sm:items-center">
          <div>
            <CardTitle className="text-sm">
              <h3>{t("title")}</h3>
            </CardTitle>
            <CardDescription className="text-xs">
              {sampling
                ? t("window", {
                    minutes: Math.max(
                      1,
                      Math.round(sampling.window_seconds / 60),
                    ),
                  })
                : t("unavailable")}
            </CardDescription>
          </div>
          {sampling && (
            <StatusBadge
              status={
                sampling.enabled && sampling.available ? "online" : "offline"
              }
              label={`${sampling.engine} · ${state(sampling.enabled)}`}
            />
          )}
        </div>
      </CardHeader>

      {sampling && (
        <CardContent className="space-y-4">
          <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
            <StatTile
              label={t("engineStatus")}
              value={sampling.engine}
              subtext={sampling.available ? t("available") : t("unavailable")}
            />
            <StatTile
              label={t("sampledFlows")}
              value={number(sampling.sampled_flows)}
              subtext={formatBytes(sampling.sample_bytes)}
            />
            <StatTile
              label={t("success")}
              value={
                sampling.sampled_flows
                  ? formatPercent(sampling.dpi_success_rate)
                  : "—"
              }
              subtext={`${t("drops")}: ${number(sampling.sample_drops)}`}
            />
            <StatTile
              label={t("impact")}
              value={sampling.impact ? t(sampling.impact) : "—"}
              subtext={`${number(sampling.bandwidth_kbps)} Kbps`}
              mono={false}
            />
          </div>

          <button
            type="button"
            onClick={() => setExpanded((prev) => !prev)}
            aria-expanded={expanded}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-accent hover:text-accent-hover cursor-pointer"
          >
            <motion.span
              animate={{ rotate: expanded ? 180 : 0 }}
              transition={
                reduceMotion
                  ? { duration: 0 }
                  : { duration: 0.2, ease: EASE_OUT }
              }
              className="inline-flex"
            >
              <ChevronDown className="size-3.5" />
            </motion.span>
            <span>{expanded ? t("hideDetails") : t("showDetails")}</span>
          </button>

          <AnimatePresence initial={false}>
            {expanded && (
              <motion.div
                key="sampling-details"
                initial={reduceMotion ? false : { height: 0, opacity: 0 }}
                animate={{ height: "auto", opacity: 1 }}
                exit={reduceMotion ? { opacity: 0 } : { height: 0, opacity: 0 }}
                transition={
                  reduceMotion
                    ? { duration: 0 }
                    : { duration: 0.22, ease: EASE_OUT }
                }
                className="overflow-hidden"
              >
                <div className="grid gap-6 border-t border-border/50 pt-4 lg:grid-cols-3">
                  <div className="min-w-0">
                    <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-foreground-muted">
                      {t("configuration")}
                    </h4>
                    <MetricRow
                      label={t("engine")}
                      value={sampling.engine}
                      mono
                    />
                    <MetricRow
                      label={t("dpiEnabled")}
                      value={state(sampling.enabled)}
                    />
                    <MetricRow
                      label={t("engineAvailable")}
                      value={
                        sampling.available ? t("available") : t("unavailable")
                      }
                    />
                    {sampling.configs.length === 0 && (
                      <p className="py-2 text-xs text-foreground-muted">
                        {t("waiting")}
                      </p>
                    )}
                    {sampling.configs.map((config) => (
                      <div
                        key={config.gateway_id}
                        className="flex flex-col gap-0.5 pt-2"
                      >
                        {sampling.configs.length > 1 && (
                          <p className="break-all font-mono text-xs">
                            {config.gateway_id}
                          </p>
                        )}
                        <MetricRow
                          label={t("sampleEnabled")}
                          value={state(config.enabled)}
                        />
                        <MetricRow
                          label={t("bytesFlow")}
                          value={formatBytes(config.max_bytes_per_flow)}
                          mono
                        />
                        <MetricRow
                          label={t("packetsDirection")}
                          value={number(config.max_packets_per_direction)}
                          mono
                        />
                        <MetricRow
                          label={t("bytesPacket")}
                          value={formatBytes(config.max_bytes_per_packet)}
                          mono
                        />
                      </div>
                    ))}
                  </div>

                  <div className="min-w-0">
                    <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-foreground-muted">
                      {t("observations")}
                    </h4>
                    <MetricRow
                      label={t("sampleCount")}
                      value={number(sampling.sample_count)}
                      mono
                    />
                    <MetricRow
                      label={t("sampledFlows")}
                      value={number(sampling.sampled_flows)}
                      mono
                    />
                    <MetricRow
                      label={t("bytes")}
                      value={formatBytes(sampling.sample_bytes)}
                      mono
                    />
                    <MetricRow
                      label={t("average")}
                      value={formatBytes(sampling.average_sample_bytes)}
                      mono
                    />
                    <MetricRow
                      label={t("p95")}
                      value={formatBytes(sampling.p95_sample_bytes)}
                      mono
                    />
                    <MetricRow
                      label={t("maximum")}
                      value={formatBytes(sampling.max_sample_bytes)}
                      mono
                    />
                    <MetricRow
                      label={t("success")}
                      value={
                        sampling.sampled_flows
                          ? formatPercent(sampling.dpi_success_rate)
                          : "—"
                      }
                      mono
                    />
                    <MetricRow
                      label={t("drops")}
                      value={number(sampling.sample_drops)}
                      mono
                    />
                  </div>

                  <div className="min-w-0">
                    <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-foreground-muted">
                      {t("impactTitle")}
                    </h4>
                    <MetricRow
                      label={t("impact")}
                      value={sampling.impact ? t(sampling.impact) : "—"}
                    />
                    <MetricRow
                      label={t("bandwidth")}
                      value={`${number(sampling.bandwidth_kbps)} Kbps`}
                      mono
                    />
                    <MetricRow
                      label={t("ratio")}
                      value={
                        sampling.traffic_ratio === null
                          ? "—"
                          : formatter.number(sampling.traffic_ratio, {
                              style: "percent",
                              maximumFractionDigits: 2,
                            })
                      }
                      mono
                    />
                    <MetricRow
                      label={t("newFlows")}
                      value={number(sampling.new_flows)}
                      mono
                    />
                    <MetricRow
                      label={t("flowRate")}
                      value={`${number(sampling.new_flows_per_second)} / s`}
                      mono
                    />
                    <MetricRow
                      label={t("dropRate")}
                      value={formatter.number(sampling.sample_drop_rate, {
                        style: "percent",
                        maximumFractionDigits: 2,
                      })}
                      mono
                    />
                    <MetricRow
                      label={t("theoretical")}
                      value={`${number(sampling.theoretical_max_kbps)} Kbps`}
                      mono
                    />
                    <p className="pt-3 text-[11px] leading-relaxed text-foreground-muted">
                      {t("basis")}
                    </p>
                  </div>
                </div>
              </motion.div>
            )}
          </AnimatePresence>
        </CardContent>
      )}

      <CardFooter className="bg-surface-subtle/30">
        <p className="text-[11px] leading-relaxed text-foreground-muted">
          {t("privacy")}
        </p>
      </CardFooter>
    </Card>
  );
}
