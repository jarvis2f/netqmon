"use client";

import React, { createContext, useCallback, useContext, useState } from "react";

export type DemoEdition = "pro" | "community";

export const DEMO_EDITION_COOKIE = "netqmon_demo_edition";

export interface DemoComparisonSummary {
  pro_recognized_pct: number;
  community_recognized_pct: number;
  pro_app_count: number;
  community_app_count: number;
  pro_detailed_devices: number;
  community_detailed_devices: number;
  total_devices: number;
}

interface RuntimeModeContextValue {
  isDemo: boolean;
  demoEdition: DemoEdition;
  demoComparison: DemoComparisonSummary | null;
  setDemoEdition: (edition: DemoEdition) => void;
  upgradeModalOpen: boolean;
  upgradeSource: string;
  openUpgradeModal: (source?: string) => void;
  closeUpgradeModal: () => void;
}

const RuntimeModeContext = createContext<RuntimeModeContextValue>({
  isDemo: false,
  demoEdition: "pro",
  demoComparison: null,
  setDemoEdition: () => {},
  upgradeModalOpen: false,
  upgradeSource: "header",
  openUpgradeModal: () => {},
  closeUpgradeModal: () => {},
});

export function writeDemoEditionCookie(edition: DemoEdition) {
  if (typeof document === "undefined") return;
  document.cookie = `${DEMO_EDITION_COOKIE}=${edition}; path=/; max-age=2592000; samesite=lax`;
}

export function buildPricingUrl(
  locale: string,
  medium: string,
  edition: DemoEdition,
  plan?: "monthly" | "annual" | "lifetime",
): string {
  const base = locale.toLowerCase().startsWith("zh")
    ? "https://netqmon.com/zh-CN"
    : "https://netqmon.com/";
  const params = new URLSearchParams({
    utm_source: "demo",
    utm_medium: medium,
    utm_content: plan ? `${edition}_${plan}` : edition,
  });
  return `${base}?${params.toString()}#pricing`;
}

export function RuntimeModeProvider({
  isDemo,
  demoEdition: initialDemoEdition = "pro",
  demoComparison = null,
  children,
}: {
  isDemo: boolean;
  demoEdition?: DemoEdition;
  demoComparison?: DemoComparisonSummary | null;
  children: React.ReactNode;
}) {
  const [demoEdition, setDemoEditionState] =
    useState<DemoEdition>(initialDemoEdition);
  const [upgradeModalOpen, setUpgradeModalOpen] = useState(false);
  const [upgradeSource, setUpgradeSource] = useState("header");

  const setDemoEdition = useCallback(
    (nextEdition: DemoEdition) => {
      if (!isDemo || nextEdition === demoEdition) return;
      writeDemoEditionCookie(nextEdition);
      if (typeof window !== "undefined") {
        const url = new URL(window.location.href);
        if (url.searchParams.has("edition")) {
          url.searchParams.set("edition", nextEdition);
          window.history.replaceState(window.history.state, "", url.toString());
        }
      }
      setDemoEditionState(nextEdition);
    },
    [isDemo, demoEdition],
  );

  const openUpgradeModal = useCallback((source = "header") => {
    setUpgradeSource(source);
    setUpgradeModalOpen(true);
  }, []);

  const closeUpgradeModal = useCallback(() => {
    setUpgradeModalOpen(false);
  }, []);

  return (
    <RuntimeModeContext.Provider
      value={{
        isDemo,
        demoEdition,
        demoComparison,
        setDemoEdition,
        upgradeModalOpen,
        upgradeSource,
        openUpgradeModal,
        closeUpgradeModal,
      }}
    >
      {children}
    </RuntimeModeContext.Provider>
  );
}

export function useRuntimeMode() {
  return useContext(RuntimeModeContext);
}
