"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router";
import { motion, useReducedMotion } from "motion/react";
import {
  Activity,
  AlertTriangle,
  HardDrive,
  KeyRound,
  Network,
  Server,
  Shield,
  Sliders,
} from "lucide-react";
import { useTranslations } from "use-intl";
import { AppLayout } from "@/components/app-shell/app-layout";
import {
  AnimatedToastStack,
  useAnimatedToastStack,
} from "@/components/motion/animated-toast-stack";
import type { ButtonState } from "@/components/motion/button/stateful";
import { copyText } from "@/lib/clipboard";
import { EASE_OUT, SPRING_LAYOUT, SPRING_PRESS } from "@/lib/ease";
import { formatBytes } from "@/lib/formatters";
import type {
  ApiEnvelope,
  DiagnosticsInfo,
  GeoDatabaseStatus,
  IconCacheStats,
  LicenseStatus,
  RetentionPolicy,
  RuleReloadResult,
} from "@/lib/network-types";
import { cn } from "@/lib/utils";
import { SettingsDiagnosticsPanel } from "./settings/settings-diagnostics-panel";
import { SettingsGeneralPanel } from "./settings/settings-general-panel";
import { SettingsLicensePanel } from "./settings/settings-license-panel";
import { SettingsNetworkPanel } from "./settings/settings-network-panel";
import { SettingsRecognitionPanel } from "./settings/settings-recognition-panel";
import {
  resolveSettingsTab,
  type SettingsTabId,
} from "./settings/settings-shared";
import {
  RETENTION_PRESETS,
  SettingsStoragePanel,
  type RetentionPreset,
} from "./settings/settings-storage-panel";

export function SettingsDashboard({ username }: { username: string }) {
  const t = useTranslations("settings");
  const tNav = useTranslations("navigation");
  const reduceMotion = useReducedMotion();
  const [searchParams, setSearchParams] = useSearchParams();
  const { toasts, showToast, dismissToast } = useAnimatedToastStack();
  const tablistRef = useRef<HTMLDivElement>(null);

  const activeTab = resolveSettingsTab(searchParams.get("tab"));

  const selectTab = useCallback(
    (next: SettingsTabId) => {
      setSearchParams(
        (prev) => {
          const updated = new URLSearchParams(prev);
          if (next === "general") {
            updated.delete("tab");
          } else {
            updated.set("tab", next);
          }
          return updated;
        },
        { replace: true },
      );
    },
    [setSearchParams],
  );

  const [license, setLicense] = useState<LicenseStatus | null>(null);
  const [licenseKey, setLicenseKey] = useState("");
  const [licenseLoading, setLicenseLoading] = useState(true);
  const [activateState, setActivateState] = useState<ButtonState>("idle");
  const [checkState, setCheckState] = useState<ButtonState>("idle");

  const [retention, setRetention] = useState<RetentionPolicy | null>(null);
  const [retentionLoading, setRetentionLoading] = useState(true);
  const [retentionSaving, setRetentionSaving] = useState(false);
  const [retentionMessage, setRetentionMessage] = useState<{
    type: "success" | "error";
    text: string;
  } | null>(null);
  const [retentionRunning, setRetentionRunning] = useState(false);

  const [diagnostics, setDiagnostics] = useState<DiagnosticsInfo | null>(null);
  const [diagnosticsLoading, setDiagnosticsLoading] = useState(true);
  const [copiedDiag, setCopiedDiag] = useState(false);

  const [reloadingRules, setReloadingRules] = useState(false);
  const [rulesResult, setRulesResult] = useState<RuleReloadResult | null>(null);
  const [rulesError, setRulesError] = useState<string | null>(null);

  const [geoStatus, setGeoStatus] = useState<GeoDatabaseStatus | null>(null);
  const [geoLoading, setGeoLoading] = useState(true);
  const [geoUpdating, setGeoUpdating] = useState(false);
  const [geoMessage, setGeoMessage] = useState<{
    type: "success" | "error";
    text: string;
  } | null>(null);

  const [iconCache, setIconCache] = useState<IconCacheStats | null>(null);
  const [iconCacheLoading, setIconCacheLoading] = useState(true);
  const [iconCacheClearing, setIconCacheClearing] = useState(false);
  const [iconCacheMessage, setIconCacheMessage] = useState<{
    type: "success" | "error";
    text: string;
  } | null>(null);

  const refreshDiagnostics = useCallback(async () => {
    try {
      const diagRes = await fetch("/api/settings/diagnostics");
      if (diagRes.ok) {
        const diagData: ApiEnvelope<DiagnosticsInfo> = await diagRes.json();
        setDiagnostics(diagData.data);
      }
    } catch {}
  }, []);

  useEffect(() => {
    let mounted = true;

    async function fetchRetention() {
      try {
        const res = await fetch("/api/settings/retention");
        if (!res.ok) throw new Error("Failed to load retention");
        const data: ApiEnvelope<RetentionPolicy> = await res.json();
        if (mounted) setRetention(data.data);
      } catch {
        if (mounted)
          setRetentionMessage({
            type: "error",
            text: t("retention.loadError"),
          });
      } finally {
        if (mounted) setRetentionLoading(false);
      }
    }

    async function fetchDiagnostics() {
      try {
        const res = await fetch("/api/settings/diagnostics");
        if (!res.ok) throw new Error("Failed to load diagnostics");
        const data: ApiEnvelope<DiagnosticsInfo> = await res.json();
        if (mounted) setDiagnostics(data.data);
      } catch {
      } finally {
        if (mounted) setDiagnosticsLoading(false);
      }
    }

    async function fetchGeo() {
      try {
        const res = await fetch("/api/settings/geo");
        if (!res.ok) throw new Error("Failed to load geo");
        const data: ApiEnvelope<GeoDatabaseStatus> = await res.json();
        if (mounted) setGeoStatus(data.data);
      } catch {
      } finally {
        if (mounted) setGeoLoading(false);
      }
    }

    async function fetchIconCache() {
      try {
        const res = await fetch("/api/settings/icon-cache");
        if (!res.ok) throw new Error("Failed to load icon cache");
        const data: IconCacheStats = await res.json();
        if (mounted) setIconCache(data);
      } catch {
        if (mounted)
          setIconCacheMessage({
            type: "error",
            text: t("iconCache.loadError"),
          });
      } finally {
        if (mounted) setIconCacheLoading(false);
      }
    }

    async function fetchLicense() {
      try {
        const res = await fetch("/api/settings/license");
        if (!res.ok) throw new Error("Failed to load license");
        const data: ApiEnvelope<LicenseStatus> = await res.json();
        if (mounted) setLicense(data.data);
      } catch {
        if (mounted)
          showToast({ title: t("license.loadError"), status: "error" });
      } finally {
        if (mounted) setLicenseLoading(false);
      }
    }

    void fetchRetention();
    void fetchDiagnostics();
    void fetchGeo();
    void fetchIconCache();
    void fetchLicense();

    return () => {
      mounted = false;
    };
  }, [showToast, t]);

  const runLicenseAction = async (mode: "activate" | "check") => {
    const setState = mode === "activate" ? setActivateState : setCheckState;
    setState("loading");
    try {
      const response = await fetch(`/api/settings/license/${mode}`, {
        method: "POST",
        headers:
          mode === "activate"
            ? { "Content-Type": "application/json" }
            : undefined,
        body:
          mode === "activate"
            ? JSON.stringify({ license_key: licenseKey.trim() })
            : undefined,
      });
      const payload = await response.json();
      if (!response.ok)
        throw new Error(payload?.error?.message ?? t("license.actionError"));
      setLicense((payload as ApiEnvelope<LicenseStatus>).data);
      if (mode === "activate") setLicenseKey("");
      setState("success");
      showToast({
        title: t(
          mode === "activate"
            ? "license.activateSuccess"
            : "license.checkSuccess",
        ),
        status: "success",
      });
      setTimeout(() => setState("idle"), 1400);
    } catch (reason) {
      setState("error");
      showToast({
        title: t("license.actionError"),
        description: reason instanceof Error ? reason.message : undefined,
        status: "error",
      });
      setTimeout(() => setState("idle"), 1800);
    }
  };

  const handleRetentionSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!retention) return;

    setRetentionSaving(true);
    setRetentionMessage(null);

    if (retention.flow_sessions_days < 1 || retention.minute_days < 1) {
      setRetentionMessage({
        type: "error",
        text: t("retention.validationMin1"),
      });
      setRetentionSaving(false);
      return;
    }
    if (
      retention.dns_days < 0 ||
      retention.hour_days < 0 ||
      retention.day_days < 0
    ) {
      setRetentionMessage({
        type: "error",
        text: t("retention.validationNonNegative"),
      });
      setRetentionSaving(false);
      return;
    }

    try {
      const res = await fetch("/api/settings/retention", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(retention),
      });
      if (!res.ok) throw new Error("Failed to save");
      setRetentionMessage({
        type: "success",
        text: t("retention.saveSuccess"),
      });
      await refreshDiagnostics();
    } catch {
      setRetentionMessage({ type: "error", text: t("retention.saveError") });
    } finally {
      setRetentionSaving(false);
    }
  };

  const handleRetentionRun = async () => {
    setRetentionRunning(true);
    setRetentionMessage(null);
    try {
      const res = await fetch("/api/settings/retention/run", {
        method: "POST",
      });
      if (!res.ok) throw new Error("Failed to run");
      setRetentionMessage({ type: "success", text: t("retention.runSuccess") });
      await refreshDiagnostics();
    } catch {
      setRetentionMessage({ type: "error", text: t("retention.runError") });
    } finally {
      setRetentionRunning(false);
    }
  };

  const handleReloadRules = async () => {
    setReloadingRules(true);
    setRulesError(null);
    setRulesResult(null);
    try {
      const res = await fetch("/api/settings/rules/reload", { method: "POST" });
      if (!res.ok) throw new Error("Failed to reload rules");
      const data: ApiEnvelope<RuleReloadResult> = await res.json();
      setRulesResult(data.data);
      await refreshDiagnostics();
    } catch {
      setRulesError(t("classification.error"));
    } finally {
      setReloadingRules(false);
    }
  };

  const handleGeoUpdate = async () => {
    setGeoUpdating(true);
    setGeoMessage(null);
    try {
      const res = await fetch("/api/settings/geo/update", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok || !data) {
        throw new Error(
          data?.error?.message || data?.error || t("geo.updateError"),
        );
      }
      if (data?.data?.status) {
        setGeoStatus(data.data.status);
      }
      setGeoMessage({ type: "success", text: t("geo.updateSuccess") });
      await refreshDiagnostics();
    } catch (err: unknown) {
      const errorMsg =
        err instanceof Error ? err.message : t("geo.updateError");
      setGeoMessage({ type: "error", text: errorMsg });
    } finally {
      setGeoUpdating(false);
    }
  };

  const handleClearIconCache = async () => {
    setIconCacheClearing(true);
    setIconCacheMessage(null);
    try {
      const res = await fetch("/api/settings/icon-cache/clear", {
        method: "POST",
      });
      if (!res.ok) throw new Error("Failed to clear icon cache");
      const data: IconCacheStats = await res.json();
      setIconCache(data);
      setIconCacheMessage({
        type: "success",
        text: t("iconCache.clearSuccess"),
      });
    } catch {
      setIconCacheMessage({ type: "error", text: t("iconCache.clearError") });
    } finally {
      setIconCacheClearing(false);
    }
  };

  const copyDiagnostics = async () => {
    if (!diagnostics) return;
    setCopiedDiag(false);

    const copied = await copyText(JSON.stringify(diagnostics, null, 2));
    if (!copied) {
      showToast({ title: t("diagnostics.copyError"), status: "error" });
      return;
    }
    setCopiedDiag(true);
    setTimeout(() => setCopiedDiag(false), 2000);
  };

  const updateRetentionField = (
    field: keyof RetentionPolicy,
    value: string,
  ) => {
    if (!retention) return;
    const num = parseInt(value, 10);
    setRetention({ ...retention, [field]: isNaN(num) ? 0 : num });
  };

  const applyRetentionPreset = (preset: RetentionPreset) => {
    if (!retention) return;
    setRetention({
      ...retention,
      ...RETENTION_PRESETS[preset],
    });
  };

  const topologyWarningsCount =
    diagnostics?.topology?.topology_warnings.length ?? 0;
  const classifierAvailability = diagnostics?.classification?.availability;

  const configNavItems: Array<{
    id: SettingsTabId;
    label: string;
    icon: React.ComponentType<{ className?: string }>;
    badge?: React.ReactNode;
  }> = [
    {
      id: "general",
      label: t("tabs.general"),
      icon: Sliders,
    },
    {
      id: "license",
      label: t("tabs.license"),
      icon: KeyRound,
      badge:
        license?.edition === "pro" ? (
          <span className="rounded bg-success-soft px-1.5 py-0.5 text-[10px] font-semibold text-success">
            Pro
          </span>
        ) : undefined,
    },
    {
      id: "storage",
      label: t("tabs.storage"),
      icon: HardDrive,
    },
    {
      id: "recognition",
      label: t("tabs.recognition"),
      icon: Shield,
      badge:
        classifierAvailability === "unavailable" ? (
          <span
            className="size-1.5 rounded-full bg-danger"
            aria-hidden="true"
          />
        ) : undefined,
    },
  ];

  const systemNavItems: Array<{
    id: SettingsTabId;
    label: string;
    icon: React.ComponentType<{ className?: string }>;
    badge?: React.ReactNode;
  }> = [
    {
      id: "network",
      label: t("tabs.networkDataplane"),
      icon: Network,
      badge:
        topologyWarningsCount > 0 ? (
          <span className="rounded-full bg-warning-soft px-1.5 py-0.5 font-mono text-[10px] font-semibold tabular-nums text-warning">
            {topologyWarningsCount}
          </span>
        ) : undefined,
    },
    {
      id: "diagnostics",
      label: t("tabs.diagnostics"),
      icon: Activity,
    },
  ];

  const handleTabListKeyDown = (event: React.KeyboardEvent<HTMLDivElement>) => {
    const keys = [
      "ArrowRight",
      "ArrowLeft",
      "ArrowDown",
      "ArrowUp",
      "Home",
      "End",
    ];
    if (!keys.includes(event.key)) return;
    const tabs = Array.from(
      event.currentTarget.querySelectorAll<HTMLButtonElement>(
        '[role="tab"]:not(:disabled)',
      ),
    );
    if (tabs.length === 0) return;
    const currentIndex = tabs.indexOf(
      document.activeElement as HTMLButtonElement,
    );
    if (currentIndex === -1) return;

    let nextIndex = currentIndex;
    if (event.key === "ArrowRight" || event.key === "ArrowDown") {
      nextIndex = (currentIndex + 1) % tabs.length;
    } else if (event.key === "ArrowLeft" || event.key === "ArrowUp") {
      nextIndex = (currentIndex - 1 + tabs.length) % tabs.length;
    } else if (event.key === "Home") {
      nextIndex = 0;
    } else if (event.key === "End") {
      nextIndex = tabs.length - 1;
    }

    event.preventDefault();
    tabs[nextIndex]?.focus();
  };

  const summaryItems: Array<{
    key: string;
    target: SettingsTabId;
    activeMatch: SettingsTabId[];
    label: string;
    value: string;
    subtext: string;
    dotColor: string;
    icon: React.ComponentType<{ className?: string }>;
    highlightWarning?: boolean;
  }> = [
    {
      key: "license",
      target: "license",
      activeMatch: ["license"],
      label: t("summary.license"),
      value: licenseLoading
        ? "—"
        : license?.edition === "pro"
          ? t("summary.pro")
          : t("summary.community"),
      subtext: license?.license_status ?? "—",
      dotColor: license?.last_error
        ? "bg-danger"
        : license?.edition === "pro"
          ? "bg-success"
          : "bg-foreground-muted",
      icon: KeyRound,
    },
    {
      key: "storage",
      target: "storage",
      activeMatch: ["storage"],
      label: t("summary.storage"),
      value: diagnostics
        ? formatBytes(
            diagnostics.storage_usage?.total_bytes ?? diagnostics.db_size_bytes,
          )
        : "—",
      subtext: diagnostics?.storage_usage
        ? diagnostics.storage_usage.clickhouse_bytes != null
          ? `SQLite ${formatBytes(diagnostics.storage_usage.sqlite_bytes)} · ClickHouse ${formatBytes(diagnostics.storage_usage.clickhouse_bytes)}`
          : `SQLite ${formatBytes(diagnostics.storage_usage.sqlite_bytes)} · Parquet ${formatBytes(diagnostics.storage_usage.parquet_bytes)}`
        : diagnostics?.db_backend
          ? diagnostics.db_backend.toUpperCase()
          : t("summary.database"),
      dotColor: diagnostics ? "bg-accent" : "bg-foreground-muted",
      icon: HardDrive,
    },
    {
      key: "recognition",
      target: "recognition",
      activeMatch: ["recognition"],
      label: t("summary.recognition"),
      value: classifierAvailability
        ? t(
            classifierAvailability === "ready"
              ? "classification.availability.ready"
              : classifierAvailability === "connecting"
                ? "classification.availability.connecting"
                : "classification.availability.unavailable",
          )
        : geoStatus?.enabled
          ? t("geo.enabled")
          : t("geo.disabled"),
      subtext: geoStatus?.enabled ? t("summary.geoOn") : t("summary.geoOff"),
      dotColor:
        classifierAvailability === "unavailable"
          ? "bg-danger"
          : classifierAvailability === "ready" || geoStatus?.enabled
            ? "bg-success"
            : "bg-foreground-muted",
      icon: Shield,
    },
    {
      key: "gateway",
      target: topologyWarningsCount > 0 ? "network" : "diagnostics",
      activeMatch: ["network", "diagnostics"],
      label: t("summary.gateway"),
      value: diagnostics?.gateway
        ? diagnostics.gateway.name
        : t("diagnostics.notConnected"),
      subtext:
        topologyWarningsCount > 0
          ? t("summary.warningsCount", { count: topologyWarningsCount })
          : diagnostics?.gateway?.agent_version
            ? `v${diagnostics.gateway.agent_version}`
            : diagnostics?.topology
              ? t("summary.healthy")
              : "—",
      dotColor:
        topologyWarningsCount > 0
          ? "bg-warning"
          : diagnostics?.gateway
            ? "bg-success"
            : "bg-foreground-muted",
      icon: topologyWarningsCount > 0 ? AlertTriangle : Server,
      highlightWarning: topologyWarningsCount > 0,
    },
  ];

  const renderNavItem = (item: (typeof configNavItems)[number]) => {
    const Icon = item.icon;
    const isActive = activeTab === item.id;
    return (
      <motion.button
        key={item.id}
        id={`settings-tab-${item.id}`}
        type="button"
        role="tab"
        aria-selected={isActive}
        aria-controls={`settings-panel-${item.id}`}
        onClick={() => selectTab(item.id)}
        whileTap={reduceMotion ? undefined : { scale: 0.98 }}
        transition={SPRING_PRESS}
        className={cn(
          "group relative isolate flex h-9 shrink-0 items-center justify-between gap-2 rounded-lg px-2.5 text-xs transition-colors duration-150 outline-none focus-visible:ring-2 focus-visible:ring-ring/60 cursor-pointer whitespace-nowrap lg:w-full",
          isActive
            ? "font-semibold text-accent"
            : "font-medium text-foreground-secondary hover:bg-surface-hover/50 hover:text-foreground",
        )}
      >
        {isActive ? (
          <motion.span
            layoutId="settings-nav-active-indicator"
            transition={reduceMotion ? { duration: 0 } : SPRING_LAYOUT}
            className="pointer-events-none absolute inset-0 rounded-lg bg-accent-soft shadow-2xs"
          />
        ) : null}
        <span className="relative z-10 flex min-w-0 items-center gap-2.5">
          <Icon
            className={cn(
              "size-4 shrink-0 transition-colors",
              isActive
                ? "text-accent"
                : "text-foreground-muted group-hover:text-foreground",
            )}
          />
          <span className="truncate">{item.label}</span>
        </span>
        {item.badge ? (
          <span className="relative z-10">{item.badge}</span>
        ) : null}
      </motion.button>
    );
  };

  return (
    <AppLayout
      title={tNav("settings")}
      subtitle={t("subtitle")}
      username={username}
    >
      <div className="w-full space-y-4 pb-10">
        <div
          aria-label={t("title")}
          className="grid grid-cols-2 gap-2.5 lg:grid-cols-4"
        >
          {summaryItems.map((item) => {
            const Icon = item.icon;
            const isCurrent = item.activeMatch.includes(activeTab);
            return (
              <motion.button
                key={item.key}
                type="button"
                onClick={() => selectTab(item.target)}
                whileHover={reduceMotion ? undefined : { y: -1.5 }}
                whileTap={reduceMotion ? undefined : { scale: 0.99 }}
                transition={SPRING_PRESS}
                className={cn(
                  "group relative isolate flex items-start justify-between gap-2 rounded-lg border bg-surface px-3.5 py-2.5 text-left transition-colors cursor-pointer",
                  item.highlightWarning
                    ? "border-warning/40 bg-warning-soft/30 hover:border-warning/60"
                    : isCurrent
                      ? "border-transparent bg-accent-soft/15"
                      : "border-border hover:border-border-strong hover:bg-surface-subtle/60",
                )}
              >
                {isCurrent && !item.highlightWarning ? (
                  <motion.span
                    layoutId="settings-summary-active-ring"
                    transition={reduceMotion ? { duration: 0 } : SPRING_LAYOUT}
                    className="pointer-events-none absolute inset-0 rounded-lg border border-accent/50 bg-accent-soft/15 shadow-2xs"
                  />
                ) : null}
                <div className="relative z-10 min-w-0">
                  <div className="truncate text-[11px] font-medium text-foreground-muted">
                    {item.label}
                  </div>
                  <div className="mt-1 flex items-center gap-1.5">
                    <span
                      className={cn(
                        "size-1.5 shrink-0 rounded-full",
                        item.dotColor,
                      )}
                    />
                    <span className="truncate text-xs font-semibold text-foreground tabular-nums">
                      {item.value}
                    </span>
                  </div>
                  <div
                    className={cn(
                      "mt-0.5 truncate font-mono text-[11px]",
                      item.highlightWarning
                        ? "font-medium text-warning"
                        : "text-foreground-muted",
                    )}
                  >
                    {item.subtext}
                  </div>
                </div>
                <Icon
                  className={cn(
                    "relative z-10 mt-0.5 size-4 shrink-0 transition-colors",
                    item.highlightWarning
                      ? "text-warning"
                      : isCurrent
                        ? "text-accent"
                        : "text-foreground-muted group-hover:text-foreground-secondary",
                  )}
                />
              </motion.button>
            );
          })}
        </div>

        <div className="flex flex-col items-start gap-5 lg:flex-row">
          <nav
            aria-label={t("title")}
            className="w-full shrink-0 lg:sticky lg:top-[68px] lg:w-52"
          >
            <div
              ref={tablistRef}
              role="tablist"
              onKeyDown={handleTabListKeyDown}
              className="flex flex-row items-center gap-1 overflow-x-auto border-b border-border/60 pb-2 lg:flex-col lg:items-stretch lg:overflow-visible lg:border-b-0 lg:pb-0"
            >
              <div className="hidden px-2.5 pb-1 text-[11px] font-semibold uppercase tracking-wider text-foreground-muted lg:block">
                {t("groups.configuration")}
              </div>
              {configNavItems.map(renderNavItem)}

              <div
                aria-hidden="true"
                className="mx-1 h-4 w-px shrink-0 bg-border/80 lg:mx-0 lg:my-2.5 lg:h-px lg:w-full"
              />

              <div className="hidden px-2.5 pb-1 text-[11px] font-semibold uppercase tracking-wider text-foreground-muted lg:block">
                {t("groups.system")}
              </div>
              {systemNavItems.map(renderNavItem)}
            </div>
          </nav>

          <div
            role="tabpanel"
            id={`settings-panel-${activeTab}`}
            aria-labelledby={`settings-tab-${activeTab}`}
            className="w-full min-w-0 flex-1"
          >
            <motion.div
              key={activeTab}
              initial={reduceMotion ? false : { opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              transition={
                reduceMotion
                  ? { duration: 0 }
                  : { duration: 0.18, ease: EASE_OUT }
              }
            >
              {activeTab === "general" && (
                <SettingsGeneralPanel username={username} />
              )}

              {activeTab === "license" && (
                <SettingsLicensePanel
                  license={license}
                  licenseLoading={licenseLoading}
                  licenseKey={licenseKey}
                  onLicenseKeyChange={setLicenseKey}
                  activateState={activateState}
                  checkState={checkState}
                  onActivate={() => void runLicenseAction("activate")}
                  onCheck={() => void runLicenseAction("check")}
                />
              )}

              {activeTab === "storage" && (
                <SettingsStoragePanel
                  diagnostics={diagnostics}
                  diagnosticsLoading={diagnosticsLoading}
                  retention={retention}
                  retentionLoading={retentionLoading}
                  retentionSaving={retentionSaving}
                  retentionRunning={retentionRunning}
                  retentionMessage={retentionMessage}
                  onUpdateRetentionField={updateRetentionField}
                  onApplyPreset={applyRetentionPreset}
                  onSaveRetention={handleRetentionSave}
                  onRunRetention={() => void handleRetentionRun()}
                  iconCache={iconCache}
                  iconCacheLoading={iconCacheLoading}
                  iconCacheClearing={iconCacheClearing}
                  iconCacheMessage={iconCacheMessage}
                  onClearIconCache={handleClearIconCache}
                />
              )}

              {activeTab === "recognition" && (
                <SettingsRecognitionPanel
                  diagnostics={diagnostics}
                  diagnosticsLoading={diagnosticsLoading}
                  reloadingRules={reloadingRules}
                  rulesResult={rulesResult}
                  rulesError={rulesError}
                  onReloadRules={() => void handleReloadRules()}
                  geoStatus={geoStatus}
                  geoLoading={geoLoading}
                  geoUpdating={geoUpdating}
                  geoMessage={geoMessage}
                  onGeoUpdate={() => void handleGeoUpdate()}
                  onToast={showToast}
                />
              )}

              {activeTab === "network" && (
                <SettingsNetworkPanel diagnostics={diagnostics} />
              )}

              {activeTab === "diagnostics" && (
                <SettingsDiagnosticsPanel
                  diagnostics={diagnostics}
                  diagnosticsLoading={diagnosticsLoading}
                  copiedDiag={copiedDiag}
                  onCopyDiagnostics={() => void copyDiagnostics()}
                />
              )}
            </motion.div>
          </div>
        </div>
      </div>

      <AnimatedToastStack toasts={toasts} onDismiss={dismissToast} fixed />
    </AppLayout>
  );
}
