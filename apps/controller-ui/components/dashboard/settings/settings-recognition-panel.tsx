"use client";

import {
  AlertTriangle,
  Check,
  ExternalLink,
  Globe,
  Loader2,
  RefreshCw,
  Shield,
} from "lucide-react";
import { useTranslations } from "use-intl";
import { RecognitionReportingPanel } from "@/components/dashboard/recognition-reporting-panel";
import type { ToastInput } from "@/components/motion/animated-toast-stack";
import { StatusBadge } from "@/components/network/status-badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { CopyValueButton } from "@/components/ui/copy-value-button";
import { formatBytes, formatTimestamp } from "@/lib/formatters";
import type {
  DiagnosticsInfo,
  GeoDatabaseStatus,
  RuleReloadResult,
} from "@/lib/network-types";
import { cn } from "@/lib/utils";
import { MetricRow, SettingsSectionHeader, StatTile } from "./settings-shared";

const CLASSIFIER_AVAILABILITY_KEYS: Record<string, string> = {
  ready: "classification.availability.ready",
  unavailable: "classification.availability.unavailable",
  connecting: "classification.availability.connecting",
};

const classifierAvailabilityKey = (availability: string) =>
  CLASSIFIER_AVAILABILITY_KEYS[availability] ??
  CLASSIFIER_AVAILABILITY_KEYS.unavailable;

interface SettingsRecognitionPanelProps {
  diagnostics: DiagnosticsInfo | null;
  diagnosticsLoading: boolean;
  reloadingRules: boolean;
  rulesResult: RuleReloadResult | null;
  rulesError: string | null;
  onReloadRules: () => void;
  geoStatus: GeoDatabaseStatus | null;
  geoLoading: boolean;
  geoUpdating: boolean;
  geoMessage: { type: "success" | "error"; text: string } | null;
  onGeoUpdate: () => void;
  onToast: (toast: ToastInput) => string;
}

export function SettingsRecognitionPanel({
  diagnostics,
  diagnosticsLoading,
  reloadingRules,
  rulesResult,
  rulesError,
  onReloadRules,
  geoStatus,
  geoLoading,
  geoUpdating,
  geoMessage,
  onGeoUpdate,
  onToast,
}: SettingsRecognitionPanelProps) {
  const t = useTranslations("settings");
  const classification = diagnostics?.classification;

  return (
    <div className="space-y-6">
      <SettingsSectionHeader
        title={t("tabs.recognition")}
        description={t("sections.recognitionDescription")}
      />

      <Card id="section-classification">
        <CardHeader className="border-b border-border/50">
          <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
            <div className="flex items-center gap-2.5">
              <div className="rounded-md bg-accent-soft p-1.5 text-accent">
                <Shield className="size-4" />
              </div>
              <div>
                <CardTitle className="text-sm">
                  <h3>{t("classification.title")}</h3>
                </CardTitle>
                <CardDescription className="text-xs">
                  {t("classification.description")}
                </CardDescription>
              </div>
            </div>

            <div className="flex shrink-0 items-center gap-2">
              {classification && (
                <StatusBadge
                  status={
                    classification.availability === "ready"
                      ? "online"
                      : classification.availability === "connecting"
                        ? "degraded"
                        : "offline"
                  }
                  label={t(
                    classifierAvailabilityKey(classification.availability),
                  )}
                />
              )}
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={onReloadRules}
                disabled={reloadingRules}
                className="gap-1.5"
              >
                {reloadingRules ? (
                  <Loader2 className="size-3.5 animate-spin" />
                ) : (
                  <RefreshCw className="size-3.5" />
                )}
                <span>
                  {reloadingRules
                    ? t("classification.reloading")
                    : t("classification.reloadButton")}
                </span>
              </Button>
            </div>
          </div>
        </CardHeader>

        <CardContent className="space-y-4">
          {rulesError && (
            <div
              role="alert"
              className="flex items-center gap-2 rounded-md border border-danger/30 bg-danger-soft p-2.5 text-xs text-danger"
            >
              <AlertTriangle className="size-4 shrink-0" />
              <span>{rulesError}</span>
            </div>
          )}

          {rulesResult && (
            <div
              role="status"
              className="space-y-1 rounded-md border border-success/30 bg-success-soft/60 p-3 text-xs"
            >
              <div className="flex items-center gap-1.5 font-medium text-success">
                <Check className="size-3.5" />
                <span>{t("classification.success")}</span>
              </div>
              <div className="flex flex-wrap gap-x-4 gap-y-0.5 text-[11px] text-foreground-secondary">
                <span>
                  {t("classification.loadedApps", {
                    count: rulesResult.application_count,
                  })}
                </span>
                <span>
                  {t("classification.loadedSelfhostApps", {
                    count: rulesResult.selfhost_application_count,
                  })}
                </span>
                <span>
                  {t("classification.reloadedAt", {
                    time: formatTimestamp(rulesResult.reloaded_at, "tooltip"),
                  })}
                </span>
              </div>
            </div>
          )}

          {classification ? (
            <>
              <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                <StatTile
                  label={t("classification.applications")}
                  value={(
                    classification.stats?.application_count ?? 0
                  ).toLocaleString()}
                />
                <StatTile
                  label={t("classification.selfhostApplications")}
                  value={(
                    classification.stats?.selfhost_application_count ?? 0
                  ).toLocaleString()}
                />
                <StatTile
                  label={t("classification.clients")}
                  value={(
                    classification.stats?.client_count ?? 0
                  ).toLocaleString()}
                />
                <StatTile
                  label={t("classification.protocols")}
                  value={(
                    classification.stats?.protocol_count ?? 0
                  ).toLocaleString()}
                />
              </div>

              <div className="grid grid-cols-1 gap-x-8 sm:grid-cols-2">
                <MetricRow
                  label={t("classification.classifierdVersion")}
                  value={classification.classifier_version ?? "—"}
                  mono
                />
                <MetricRow
                  label={t("classification.statsRuleVersion")}
                  value={classification.stats?.rule_version ?? "—"}
                  mono
                />
                <MetricRow
                  label={t("classification.classifierdStatus")}
                  value={t(
                    classifierAvailabilityKey(classification.availability),
                  )}
                />
                <MetricRow
                  label={t("classification.updatedAt")}
                  value={
                    classification.stats?.updated_at_unix_ms
                      ? formatTimestamp(
                          classification.stats.updated_at_unix_ms,
                          "tooltip",
                        )
                      : "—"
                  }
                />
              </div>

              {classification.last_error && (
                <p
                  role="alert"
                  className="rounded-md border border-danger/30 bg-danger-soft px-3 py-2 text-xs text-danger"
                >
                  {classification.last_error}
                </p>
              )}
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

      <Card id="section-geo">
        <CardHeader className="border-b border-border/50">
          <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
            <div className="flex items-center gap-2.5">
              <div className="rounded-md bg-accent-soft p-1.5 text-accent">
                <Globe className="size-4" />
              </div>
              <div>
                <CardTitle className="text-sm">
                  <h3>{t("geo.title")}</h3>
                </CardTitle>
                <CardDescription className="text-xs">
                  {t("geo.autoSourceNotice")}
                </CardDescription>
              </div>
            </div>

            <div className="flex shrink-0 items-center gap-2">
              <StatusBadge
                status={geoStatus?.enabled ? "online" : "offline"}
                label={
                  geoStatus?.enabled ? t("geo.enabled") : t("geo.disabled")
                }
              />
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={onGeoUpdate}
                disabled={geoUpdating}
                className="gap-1.5"
              >
                {geoUpdating ? (
                  <Loader2 className="size-3.5 animate-spin" />
                ) : (
                  <RefreshCw className="size-3.5" />
                )}
                <span>
                  {geoUpdating ? t("geo.updating") : t("geo.updateNow")}
                </span>
              </Button>
            </div>
          </div>
        </CardHeader>

        <CardContent className="space-y-4">
          {geoMessage && (
            <div
              role={geoMessage.type === "error" ? "alert" : "status"}
              className={cn(
                "flex items-center gap-2 rounded-md border p-3 text-xs",
                geoMessage.type === "success"
                  ? "border-success/30 bg-success-soft text-success"
                  : "border-danger/30 bg-danger-soft text-danger",
              )}
            >
              {geoMessage.type === "success" ? (
                <Check className="size-4 shrink-0" />
              ) : (
                <AlertTriangle className="size-4 shrink-0" />
              )}
              <span>{geoMessage.text}</span>
            </div>
          )}

          <div className="flex flex-col gap-1.5 rounded-lg border border-border/70 bg-surface-subtle/50 px-3 py-2 sm:flex-row sm:items-center sm:justify-between">
            <span className="shrink-0 text-xs font-medium text-foreground-secondary">
              {t("geo.directory")}
            </span>
            <div className="flex min-w-0 items-center gap-2">
              <span
                className="truncate font-mono text-[11px] text-foreground select-all"
                title={geoStatus?.directory}
              >
                {geoStatus?.directory ?? "—"}
              </span>
              {geoStatus?.directory && (
                <CopyValueButton
                  value={geoStatus.directory}
                  label={t("geo.directory")}
                />
              )}
            </div>
          </div>

          {geoLoading ? (
            <div className="flex items-center justify-center py-8">
              <Loader2 className="size-5 animate-spin text-accent" />
            </div>
          ) : geoStatus && geoStatus.databases.length > 0 ? (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              {geoStatus.databases.map((db) => (
                <div
                  key={db.filename}
                  className="flex flex-col justify-between rounded-lg border border-border/70 bg-surface-subtle/35 p-3.5"
                >
                  <div>
                    <div className="flex items-start justify-between gap-2 pb-2.5">
                      <div className="min-w-0">
                        <div
                          className="truncate font-mono text-xs font-semibold text-foreground"
                          title={db.filename}
                        >
                          {db.filename}
                        </div>
                        <div className="mt-0.5 text-[11px] text-foreground-muted">
                          {db.database_type ||
                            (db.filename.includes("Country")
                              ? "IP to Country Lite"
                              : "IP to ASN Lite")}
                        </div>
                      </div>
                      <StatusBadge
                        status={db.installed ? "online" : "offline"}
                        label={
                          db.installed
                            ? t("geo.installed")
                            : t("geo.notInstalled")
                        }
                      />
                    </div>

                    <div className="border-t border-border/50 pt-1">
                      <MetricRow
                        label={t("geo.buildDate")}
                        value={
                          db.build_date ||
                          (db.build_epoch
                            ? new Date(
                                db.build_epoch * 1000,
                              ).toLocaleDateString()
                            : "—")
                        }
                        mono
                      />
                      <MetricRow
                        label={t("geo.fileSize")}
                        value={
                          db.installed ? formatBytes(db.file_size_bytes) : "—"
                        }
                        mono
                      />
                      <MetricRow
                        label={t("geo.lastModified")}
                        value={
                          db.last_modified_unix_s
                            ? new Date(
                                db.last_modified_unix_s * 1000,
                              ).toLocaleString()
                            : "—"
                        }
                      />
                      {db.record_count != null && (
                        <MetricRow
                          label={t("geo.records")}
                          value={db.record_count.toLocaleString()}
                          mono
                        />
                      )}
                    </div>
                  </div>

                  <div className="mt-2 flex items-center justify-between gap-2 border-t border-border/50 pt-2 text-[11px] text-foreground-muted">
                    <span className="shrink-0">{t("geo.sourceLabel")}</span>
                    <a
                      href={
                        db.source_url.startsWith("http")
                          ? db.source_url
                          : undefined
                      }
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex min-w-0 items-center gap-1 font-mono text-accent hover:underline"
                    >
                      <span className="truncate">
                        {db.source_url.replace(
                          "https://db-ip.com/db/download/",
                          "",
                        )}
                      </span>
                      <ExternalLink className="size-3 shrink-0" />
                    </a>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="py-6 text-center text-xs text-foreground-muted">
              {t("geo.loadError")}
            </div>
          )}
        </CardContent>
      </Card>

      <RecognitionReportingPanel onToast={onToast} />
    </div>
  );
}
