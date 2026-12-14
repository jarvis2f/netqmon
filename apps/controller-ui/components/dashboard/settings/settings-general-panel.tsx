"use client";

import { Laptop, Moon, Sun, UserCheck } from "lucide-react";
import { motion, useReducedMotion } from "motion/react";
import { useTranslations } from "use-intl";
import { LanguageSwitcher } from "@/components/app-shell/language-switcher";
import { StatusBadge } from "@/components/network/status-badge";
import { useTheme } from "@/components/theme-provider";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { SPRING_LAYOUT, SPRING_PRESS } from "@/lib/ease";
import { cn } from "@/lib/utils";
import { MetricRow, SettingsSectionHeader } from "./settings-shared";

export function SettingsGeneralPanel({ username }: { username: string }) {
  const t = useTranslations("settings");
  const { theme, setTheme } = useTheme();
  const reduceMotion = useReducedMotion();

  const themeOptions = [
    { id: "light" as const, label: t("interface.themeLight"), icon: Sun },
    { id: "dark" as const, label: t("interface.themeDark"), icon: Moon },
    { id: "system" as const, label: t("interface.themeSystem"), icon: Laptop },
  ];

  return (
    <section id="section-general" className="space-y-4">
      <SettingsSectionHeader
        title={t("interface.title")}
        description={t("interface.description")}
      />

      <Card className="py-0">
        <CardContent className="divide-y divide-border/50">
          <div className="flex flex-col gap-3 py-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="min-w-0 pr-4">
              <div className="text-xs font-medium text-foreground">
                {t("interface.language")}
              </div>
              <p className="mt-0.5 text-[11px] leading-relaxed text-foreground-muted">
                {t("interface.languageDescription")}
              </p>
            </div>
            <div className="shrink-0">
              <LanguageSwitcher variant="select" />
            </div>
          </div>

          <div className="flex flex-col gap-3 py-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="min-w-0 pr-4">
              <div className="text-xs font-medium text-foreground">
                {t("interface.theme")}
              </div>
              <p className="mt-0.5 text-[11px] leading-relaxed text-foreground-muted">
                {t("interface.themeDescription")}
              </p>
            </div>
            <div
              role="radiogroup"
              aria-label={t("interface.theme")}
              className="grid shrink-0 grid-cols-3 gap-1 rounded-lg border border-border/70 bg-surface-subtle p-1"
            >
              {themeOptions.map(({ id, label, icon: Icon }) => {
                const active = theme === id;
                return (
                  <motion.button
                    key={id}
                    type="button"
                    role="radio"
                    aria-checked={active}
                    onClick={() => setTheme(id)}
                    whileTap={reduceMotion ? undefined : { scale: 0.97 }}
                    transition={SPRING_PRESS}
                    className={cn(
                      "relative isolate inline-flex items-center justify-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors cursor-pointer",
                      active
                        ? "text-accent"
                        : "text-foreground-secondary hover:text-foreground",
                    )}
                  >
                    {active ? (
                      <motion.span
                        layoutId="settings-theme-pill"
                        transition={
                          reduceMotion ? { duration: 0 } : SPRING_LAYOUT
                        }
                        className="pointer-events-none absolute inset-0 rounded-md bg-surface shadow-2xs ring-1 ring-border/70"
                      />
                    ) : null}
                    <Icon className="relative z-10 size-3.5 shrink-0" />
                    <span className="relative z-10 whitespace-nowrap">
                      {label}
                    </span>
                  </motion.button>
                );
              })}
            </div>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="border-b border-border/50">
          <div className="flex items-center gap-2.5">
            <div className="rounded-md bg-success-soft p-1.5 text-success">
              <UserCheck className="size-4" />
            </div>
            <div>
              <CardTitle className="text-sm">
                <h3>{t("interface.account")}</h3>
              </CardTitle>
              <CardDescription className="text-xs">
                {t("interface.accountDescription")}
              </CardDescription>
            </div>
          </div>
        </CardHeader>
        <CardContent className="pt-1">
          <MetricRow label={t("interface.account")} value={username} mono />
          <MetricRow
            label={t("interface.role")}
            value={
              <StatusBadge status="online" label={t("interface.adminRole")} />
            }
          />
          <MetricRow
            label={t("interface.sessionStatus")}
            value={
              <span className="inline-flex items-center gap-1.5 text-xs text-success">
                <span className="size-1.5 rounded-full bg-success" />
                {t("interface.authenticated")}
              </span>
            }
          />
        </CardContent>
      </Card>
    </section>
  );
}
