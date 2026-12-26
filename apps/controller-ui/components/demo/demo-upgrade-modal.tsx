"use client";

import { useEffect } from "react";
import {
  ArrowLeftRight,
  Check,
  ExternalLink,
  ShieldCheck,
  Sparkles,
  X,
} from "lucide-react";
import { useLocale, useTranslations } from "use-intl";
import {
  buildPricingUrl,
  useRuntimeMode,
} from "@/components/runtime-mode-provider";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

export function DemoUpgradeModal() {
  const t = useTranslations("common.demoEdition.modal");
  const tEdition = useTranslations("common.demoEdition");
  const locale = useLocale();
  const {
    isDemo,
    demoEdition,
    demoComparison,
    setDemoEdition,
    upgradeModalOpen,
    upgradeSource,
    closeUpgradeModal,
  } = useRuntimeMode();

  useEffect(() => {
    if (!upgradeModalOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") closeUpgradeModal();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [upgradeModalOpen, closeUpgradeModal]);

  if (!isDemo || !upgradeModalOpen) return null;

  const proPct = demoComparison?.pro_recognized_pct ?? 98;
  const commPct = demoComparison?.community_recognized_pct ?? 62;
  const proApps = demoComparison?.pro_app_count ?? 29;
  const commApps = demoComparison?.community_app_count ?? 12;
  const proDevices = demoComparison?.pro_detailed_devices ?? 12;
  const commDevices = demoComparison?.community_detailed_devices ?? 6;
  const totalDevices = demoComparison?.total_devices ?? 12;

  const plans = [
    {
      key: "monthly" as const,
      price: "$3.99",
      period: t("plans.monthly.period"),
      title: t("plans.monthly.title"),
      badge: null,
      note: t("plans.monthly.note"),
      highlighted: false,
    },
    {
      key: "annual" as const,
      price: "$29.99",
      period: t("plans.annual.period"),
      title: t("plans.annual.title"),
      badge: t("plans.annual.badge"),
      note: t("plans.annual.note"),
      highlighted: true,
    },
    {
      key: "lifetime" as const,
      price: "$69.99",
      period: t("plans.lifetime.period"),
      title: t("plans.lifetime.title"),
      badge: t("plans.lifetime.badge"),
      note: t("plans.lifetime.note"),
      highlighted: false,
    },
  ];

  const targetEdition = demoEdition === "pro" ? "community" : "pro";

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/55 p-4 backdrop-blur-[2px]"
      onClick={closeUpgradeModal}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="demo-upgrade-modal-title"
        className="relative max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-xl border border-border bg-surface p-5 shadow-2xl sm:p-6"
        onClick={(e) => e.stopPropagation()}
      >
        <button
          type="button"
          onClick={closeUpgradeModal}
          aria-label={t("close")}
          className="absolute right-4 top-4 rounded-md p-1.5 text-foreground-muted hover:bg-surface-hover hover:text-foreground transition-colors cursor-pointer"
        >
          <X className="size-4" />
        </button>

        <div className="pr-8">
          <div className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/35 bg-amber-500/10 px-2.5 py-0.5 text-[11px] font-semibold text-amber-700 dark:text-amber-300">
            <Sparkles className="size-3" />
            <span>{t("badge")}</span>
          </div>
          <h2
            id="demo-upgrade-modal-title"
            className="mt-2 text-lg font-semibold tracking-tight text-foreground"
          >
            {t("title")}
          </h2>
          <p className="mt-1 text-xs text-foreground-muted leading-relaxed">
            {t("honestPromise")}
          </p>
        </div>

        {/* Live Demo Measured Comparison */}
        <div className="mt-4 rounded-lg border border-border bg-surface-subtle p-3.5">
          <div className="text-[11px] font-semibold uppercase tracking-wide text-foreground-muted">
            {t("liveMetricsHeading")}
          </div>
          <div className="mt-2.5 grid grid-cols-1 gap-2.5 sm:grid-cols-3">
            <div className="rounded-md border border-border bg-surface p-3">
              <div className="text-[11px] text-foreground-muted">
                {t("metrics.coverage")}
              </div>
              <div className="mt-1 flex items-baseline gap-1.5 font-mono">
                <span className="text-xs text-foreground-muted line-through">
                  {commPct}%
                </span>
                <span className="text-base font-bold text-amber-600 dark:text-amber-400">
                  {proPct}%
                </span>
              </div>
            </div>
            <div className="rounded-md border border-border bg-surface p-3">
              <div className="text-[11px] text-foreground-muted">
                {t("metrics.applications")}
              </div>
              <div className="mt-1 flex items-baseline gap-1.5 font-mono">
                <span className="text-xs text-foreground-muted line-through">
                  {commApps}
                </span>
                <span className="text-base font-bold text-amber-600 dark:text-amber-400">
                  {proApps}
                </span>
              </div>
            </div>
            <div className="rounded-md border border-border bg-surface p-3">
              <div className="text-[11px] text-foreground-muted">
                {t("metrics.devices")}
              </div>
              <div className="mt-1 flex items-baseline gap-1.5 font-mono">
                <span className="text-xs text-foreground-muted line-through">
                  {commDevices}/{totalDevices}
                </span>
                <span className="text-base font-bold text-amber-600 dark:text-amber-400">
                  {proDevices}/{totalDevices}
                </span>
              </div>
            </div>
          </div>

          <div className="mt-3 grid grid-cols-1 gap-1.5 text-xs text-foreground-secondary sm:grid-cols-2">
            {(
              [
                "rules",
                "devices",
                "quality",
                "congestion",
                "policies",
                "updates",
              ] as const
            ).map((key) => (
              <div key={key} className="flex items-start gap-1.5">
                <Check className="mt-0.5 size-3.5 shrink-0 text-emerald-500" />
                <span>{t(`highlights.${key}`)}</span>
              </div>
            ))}
          </div>
        </div>

        {/* Pricing Tiers */}
        <div className="mt-4 grid grid-cols-1 gap-2.5 sm:grid-cols-3">
          {plans.map((plan) => (
            <a
              key={plan.key}
              href={buildPricingUrl(
                locale,
                `modal_${upgradeSource}`,
                demoEdition,
                plan.key,
              )}
              target="_blank"
              rel="noopener noreferrer"
              className={cn(
                "group flex flex-col justify-between rounded-lg border p-3.5 transition-all hover:border-amber-500/60",
                plan.highlighted
                  ? "border-amber-500/50 bg-amber-500/[0.06] shadow-xs"
                  : "border-border bg-surface hover:bg-surface-subtle",
              )}
            >
              <div>
                <div className="flex items-center justify-between gap-1">
                  <span className="text-xs font-semibold text-foreground">
                    {plan.title}
                  </span>
                  {plan.badge && (
                    <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-amber-700 dark:text-amber-300">
                      {plan.badge}
                    </span>
                  )}
                </div>
                <div className="mt-2 flex items-baseline gap-1">
                  <span className="font-mono text-xl font-bold text-foreground">
                    {plan.price}
                  </span>
                  <span className="text-[11px] text-foreground-muted">
                    {plan.period}
                  </span>
                </div>
                <p className="mt-1.5 text-[11px] text-foreground-muted leading-snug">
                  {plan.note}
                </p>
              </div>
              <div className="mt-3 inline-flex items-center gap-1 text-xs font-medium text-amber-700 dark:text-amber-400 group-hover:underline">
                <span>{t("selectPlan")}</span>
                <ExternalLink className="size-3" />
              </div>
            </a>
          ))}
        </div>

        {/* Trust & Actions */}
        <div className="mt-4 flex flex-col gap-3 border-t border-border pt-3.5 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-center gap-1.5 text-[11px] text-foreground-muted">
            <ShieldCheck className="size-3.5 shrink-0 text-emerald-500" />
            <span>{t("trustNote")}</span>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => {
                closeUpgradeModal();
                setDemoEdition(targetEdition);
              }}
              className="gap-1.5 text-xs"
            >
              <ArrowLeftRight className="size-3.5" />
              <span>
                {targetEdition === "community"
                  ? tEdition("compareCommunity")
                  : tEdition("switchToPro")}
              </span>
            </Button>
            <a
              href={buildPricingUrl(
                locale,
                `modal_${upgradeSource}`,
                demoEdition,
              )}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex h-8 items-center gap-1.5 rounded-md bg-amber-600 px-3.5 text-xs font-semibold text-white hover:bg-amber-500 transition-colors"
            >
              <span>{t("primaryCta")}</span>
              <ExternalLink className="size-3.5" />
            </a>
          </div>
        </div>
      </div>
    </div>
  );
}
