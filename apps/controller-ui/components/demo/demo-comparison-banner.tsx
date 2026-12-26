"use client";

import { useState } from "react";
import { ArrowLeftRight, Sparkles, X } from "lucide-react";
import { useTranslations } from "use-intl";
import { useRuntimeMode } from "@/components/runtime-mode-provider";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

export type DemoBannerContext =
  "overview" | "applications" | "insights" | "policies" | "quality";

export function DemoComparisonBanner({
  context,
  className,
}: {
  context: DemoBannerContext;
  className?: string;
}) {
  const t = useTranslations("common.demoEdition");
  const {
    isDemo,
    demoEdition,
    demoComparison,
    setDemoEdition,
    openUpgradeModal,
  } = useRuntimeMode();
  const storageKey = `netqmon_demo_banner_dismissed_${context}`;
  const [dismissed, setDismissed] = useState(() => {
    if (typeof window === "undefined") return false;
    try {
      return window.sessionStorage.getItem(storageKey) === "1";
    } catch {
      return false;
    }
  });

  if (!isDemo || dismissed) return null;

  const proPct = demoComparison?.pro_recognized_pct ?? 98;
  const commPct = demoComparison?.community_recognized_pct ?? 62;
  const proApps = demoComparison?.pro_app_count ?? 29;
  const commApps = demoComparison?.community_app_count ?? 12;
  const unrecPct = Math.max(0, 100 - commPct);
  const isPro = demoEdition === "pro";

  const handleDismiss = () => {
    setDismissed(true);
    try {
      window.sessionStorage.setItem(storageKey, "1");
    } catch {}
  };

  const title = isPro
    ? t(`banner.${context}.proTitle`, { proPct, commPct, proApps, commApps })
    : t(`banner.${context}.communityTitle`, {
        proPct,
        commPct,
        unrecPct,
        proApps,
        commApps,
      });

  const description = isPro
    ? t(`banner.${context}.proDesc`, { proPct, commPct, proApps, commApps })
    : t(`banner.${context}.communityDesc`, {
        proPct,
        commPct,
        unrecPct,
        proApps,
        commApps,
      });

  return (
    <div
      data-testid="demo-comparison-banner"
      className={cn(
        "relative flex min-h-[60px] flex-col gap-3 rounded-lg border px-3.5 py-2.5 transition-colors sm:flex-row sm:items-center sm:justify-between",
        isPro
          ? "border-amber-500/30 bg-amber-500/[0.06]"
          : "border-primary/30 bg-primary/[0.06]",
        className,
      )}
    >
      <div className="flex items-start gap-2.5 pr-6 sm:pr-0">
        <span
          className={cn(
            "mt-0.5 inline-flex size-6 shrink-0 items-center justify-center rounded-md",
            isPro
              ? "bg-amber-500/15 text-amber-600 dark:text-amber-400"
              : "bg-primary/15 text-primary",
          )}
        >
          <Sparkles className="size-3.5" />
        </span>
        <div className="min-w-0">
          <div className="text-xs font-semibold text-foreground">{title}</div>
          <p className="mt-0.5 text-xs text-foreground-muted leading-relaxed">
            {description}
          </p>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2 shrink-0">
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => setDemoEdition(isPro ? "community" : "pro")}
          className="h-7 gap-1.5 text-xs"
        >
          <ArrowLeftRight className="size-3" />
          <span>{isPro ? t("compareCommunity") : t("switchToPro")}</span>
        </Button>
        <Button
          type="button"
          size="sm"
          onClick={() => openUpgradeModal(`banner_${context}`)}
          className="h-7 gap-1 text-xs"
        >
          <Sparkles className="size-3" />
          <span>{isPro ? t("viewProPlans") : t("upgradeCta")}</span>
        </Button>
        <button
          type="button"
          onClick={handleDismiss}
          aria-label={t("dismissBanner")}
          className="absolute right-2 top-2 rounded p-1 text-foreground-muted hover:bg-surface-hover hover:text-foreground transition-colors sm:static cursor-pointer"
        >
          <X className="size-3.5" />
        </button>
      </div>
    </div>
  );
}
