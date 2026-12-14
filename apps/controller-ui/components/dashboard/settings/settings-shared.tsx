"use client";

import React from "react";
import { CopyValueButton } from "@/components/ui/copy-value-button";
import { cn } from "@/lib/utils";

export type SettingsTabId =
  "general" | "license" | "storage" | "recognition" | "network" | "diagnostics";

export const VALID_SETTINGS_TABS = new Set<SettingsTabId>([
  "general",
  "license",
  "storage",
  "recognition",
  "network",
  "diagnostics",
]);

const LEGACY_TAB_ALIASES: Record<string, SettingsTabId> = {
  retention: "storage",
  "icon-cache": "storage",
  classification: "recognition",
  geo: "recognition",
  "network-dataplane": "network",
};

export function resolveSettingsTab(raw: string | null): SettingsTabId {
  if (!raw) return "general";
  if (VALID_SETTINGS_TABS.has(raw as SettingsTabId)) {
    return raw as SettingsTabId;
  }
  return LEGACY_TAB_ALIASES[raw] ?? "general";
}

export interface MetricRowProps {
  label: string;
  value: React.ReactNode;
  subtext?: string;
  mono?: boolean;
  copyable?: boolean;
}

export function MetricRow({
  label,
  value,
  subtext,
  mono = false,
  copyable = false,
}: MetricRowProps) {
  return (
    <div className="flex items-center justify-between gap-3 border-b border-border/50 py-2 text-xs last:border-0">
      <div className="flex shrink-0 flex-col pr-2">
        <span className="whitespace-nowrap font-medium text-foreground-secondary">
          {label}
        </span>
        {subtext && (
          <span className="text-[11px] text-foreground-muted">{subtext}</span>
        )}
      </div>
      <div className="flex min-w-0 items-center gap-1.5 text-right font-medium text-foreground">
        <span
          className={cn(
            "truncate",
            mono && "font-mono tabular-nums",
            copyable && "select-text",
          )}
        >
          {value ?? "—"}
        </span>
        {copyable && typeof value === "string" && value !== "—" && (
          <CopyValueButton value={value} label={label} />
        )}
      </div>
    </div>
  );
}

export function SettingsSectionHeader({
  title,
  description,
  actions,
}: {
  title: string;
  description?: string;
  actions?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
      <div className="min-w-0">
        <h2 className="text-base font-semibold tracking-tight text-foreground">
          {title}
        </h2>
        {description && (
          <p className="mt-0.5 text-xs leading-relaxed text-foreground-muted">
            {description}
          </p>
        )}
      </div>
      {actions && (
        <div className="flex shrink-0 items-center gap-2">{actions}</div>
      )}
    </div>
  );
}

export function StatTile({
  label,
  value,
  subtext,
  mono = true,
  className,
}: {
  label: string;
  value: React.ReactNode;
  subtext?: React.ReactNode;
  mono?: boolean;
  className?: string;
}) {
  return (
    <div
      className={cn(
        "min-w-0 rounded-lg border border-border/70 bg-surface-subtle/60 px-3 py-2.5",
        className,
      )}
    >
      <div className="truncate text-[11px] font-medium text-foreground-muted">
        {label}
      </div>
      <div
        className={cn(
          "mt-1 truncate text-sm font-semibold text-foreground",
          mono && "font-mono tabular-nums",
        )}
      >
        {value}
      </div>
      {subtext && (
        <div className="mt-0.5 truncate text-[11px] text-foreground-muted">
          {subtext}
        </div>
      )}
    </div>
  );
}
