"use client";

import { KeyRound, Loader2 } from "lucide-react";
import { useTranslations } from "use-intl";
import {
  StatefulButton,
  type ButtonState,
} from "@/components/motion/button/stateful";
import { Input as MotionInput } from "@/components/motion/input";
import { StatusBadge } from "@/components/network/status-badge";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import type { LicenseStatus } from "@/lib/network-types";
import { MetricRow, SettingsSectionHeader } from "./settings-shared";

interface SettingsLicensePanelProps {
  license: LicenseStatus | null;
  licenseLoading: boolean;
  licenseKey: string;
  onLicenseKeyChange: (value: string) => void;
  activateState: ButtonState;
  checkState: ButtonState;
  onActivate: () => void;
  onCheck: () => void;
}

export function SettingsLicensePanel({
  license,
  licenseLoading,
  licenseKey,
  onLicenseKeyChange,
  activateState,
  checkState,
  onActivate,
  onCheck,
}: SettingsLicensePanelProps) {
  const t = useTranslations("settings");

  return (
    <section id="section-license" className="space-y-4">
      <SettingsSectionHeader
        title={t("license.title")}
        description={t("license.description")}
        actions={
          <StatusBadge
            status={license?.edition === "pro" ? "online" : "unknown"}
            label={license?.edition === "pro" ? "Pro" : "Community"}
          />
        }
      />

      <Card>
        <CardHeader className="border-b border-border/50">
          <div className="flex items-center gap-2.5">
            <div className="rounded-md bg-accent-soft p-1.5 text-accent">
              <KeyRound className="size-4" />
            </div>
            <div>
              <CardTitle className="text-sm">
                {t("license.cardTitle")}
              </CardTitle>
              <CardDescription className="text-xs">
                {t("license.cardDescription")}
              </CardDescription>
            </div>
          </div>
        </CardHeader>

        <CardContent className="space-y-5">
          {licenseLoading ? (
            <div className="flex h-24 items-center justify-center">
              <Loader2 className="size-5 animate-spin text-foreground-muted" />
            </div>
          ) : (
            <>
              <div className="grid grid-cols-1 gap-x-8 md:grid-cols-2">
                <MetricRow
                  label={t("license.edition")}
                  value={license?.edition === "pro" ? "Pro" : "Community"}
                />
                <MetricRow
                  label={t("license.status")}
                  value={license?.license_status ?? "—"}
                  mono
                />
                <MetricRow
                  label={t("license.installationId")}
                  value={license?.installation_id ?? "—"}
                  mono
                  copyable
                />
                <MetricRow
                  label={t("license.ruleVersion")}
                  value={license?.rule_version ?? "—"}
                  mono
                />
                <MetricRow
                  label={t("license.lastCheck")}
                  value={
                    license?.last_success_at
                      ? new Date(
                          license.last_success_at * 1000,
                        ).toLocaleString()
                      : "—"
                  }
                />
                <MetricRow
                  label={t("license.leaseUntil")}
                  value={
                    license?.lease_valid_until
                      ? new Date(
                          license.lease_valid_until * 1000,
                        ).toLocaleString()
                      : "—"
                  }
                />
              </div>

              {license?.last_error && (
                <p
                  role="alert"
                  className="rounded-md border border-danger/30 bg-danger-soft px-3 py-2 text-xs text-danger"
                >
                  {license.last_error}
                </p>
              )}

              <div className="space-y-3 rounded-lg border border-border/70 bg-surface-subtle/50 p-3.5">
                <div className="grid grid-cols-1 items-start gap-2.5 sm:grid-cols-[minmax(0,1fr)_auto_auto]">
                  <MotionInput
                    aria-label={t("license.keyLabel")}
                    placeholder={t("license.keyPlaceholder")}
                    value={licenseKey}
                    onChange={onLicenseKeyChange}
                    leftIcon={<KeyRound />}
                    autoComplete="off"
                    spellCheck={false}
                  />
                  <StatefulButton
                    state={activateState}
                    disabled={!licenseKey.trim()}
                    onClick={onActivate}
                    loadingText={t("license.activating")}
                    successText={t("license.activated")}
                    errorText={t("license.retry")}
                  >
                    {t("license.activate")}
                  </StatefulButton>
                  <StatefulButton
                    variant="outline"
                    state={checkState}
                    disabled={!license?.activated}
                    onClick={onCheck}
                    loadingText={t("license.checking")}
                    successText={t("license.checked")}
                    errorText={t("license.retry")}
                  >
                    {t("license.checkNow")}
                  </StatefulButton>
                </div>
                <p className="text-[11px] leading-relaxed text-foreground-muted">
                  {t("license.keyNotice")}
                </p>
              </div>
            </>
          )}
        </CardContent>
      </Card>
    </section>
  );
}
