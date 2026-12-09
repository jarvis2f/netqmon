"use client";

import { Sparkles } from "lucide-react";
import { useTranslations } from "use-intl";
import { useRuntimeMode } from "@/components/runtime-mode-provider";
import { cn } from "@/lib/utils";

export function DemoEditionControls() {
  const t = useTranslations("common.demoEdition");
  const { isDemo, demoEdition, setDemoEdition, openUpgradeModal } =
    useRuntimeMode();

  if (!isDemo) return null;

  return (
    <div className="flex items-center gap-1.5">
      <div
        role="group"
        aria-label={t("switcherAria")}
        className="inline-flex items-center rounded-md border border-border bg-surface-subtle p-0.5 text-[11px] font-medium"
      >
        <button
          type="button"
          onClick={() => setDemoEdition("community")}
          aria-pressed={demoEdition === "community"}
          className={cn(
            "rounded px-2 py-0.5 transition-colors cursor-pointer",
            demoEdition === "community"
              ? "bg-surface text-foreground shadow-xs font-semibold"
              : "text-foreground-muted hover:text-foreground",
          )}
        >
          {t("community")}
        </button>
        <button
          type="button"
          onClick={() => setDemoEdition("pro")}
          aria-pressed={demoEdition === "pro"}
          className={cn(
            "inline-flex items-center gap-1 rounded px-2 py-0.5 transition-colors cursor-pointer",
            demoEdition === "pro"
              ? "bg-amber-500/15 text-amber-600 dark:text-amber-400 shadow-xs font-semibold"
              : "text-foreground-muted hover:text-foreground",
          )}
        >
          <Sparkles className="size-3" />
          <span>{t("pro")}</span>
        </button>
      </div>

      <button
        type="button"
        onClick={() => openUpgradeModal("header")}
        className="hidden sm:inline-flex items-center gap-1 rounded-md border border-amber-500/40 bg-amber-500/10 px-2 py-1 text-[11px] font-semibold text-amber-700 dark:text-amber-300 hover:bg-amber-500/20 transition-colors cursor-pointer"
      >
        <Sparkles className="size-3" />
        <span>{t("upgradeCta")}</span>
      </button>
    </div>
  );
}
