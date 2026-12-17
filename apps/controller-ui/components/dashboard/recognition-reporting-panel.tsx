"use client";

import { Send } from "lucide-react";
import { useEffect, useState } from "react";
import { useTranslations } from "use-intl";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Switch } from "@/components/ui/switch";
import {
  useAnimatedToastStack,
  type ToastInput,
} from "@/components/motion/animated-toast-stack";
import type {
  ApiEnvelope,
  RecognitionReportingStatus,
} from "@/lib/network-types";

async function fetchReportingStatus(): Promise<RecognitionReportingStatus> {
  const response = await fetch("/api/settings/reporting");
  if (!response.ok) throw new Error("status");
  const payload: ApiEnvelope<RecognitionReportingStatus> =
    await response.json();
  return payload.data;
}

export function RecognitionReportingPanel({
  onToast,
}: {
  onToast?: (toast: ToastInput) => string;
} = {}) {
  const t = useTranslations("settings.diagnostics.recognitionReporting");
  const localToastStack = useAnimatedToastStack();
  const showToast = onToast ?? localToastStack.showToast;
  const [status, setStatus] = useState<RecognitionReportingStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const refresh = async () => {
    const next = await fetchReportingStatus();
    setStatus(next);
    return next;
  };
  useEffect(() => {
    let active = true;
    fetchReportingStatus()
      .then((next) => {
        if (active) setStatus(next);
      })
      .catch(() => undefined);
    return () => {
      active = false;
    };
  }, []);
  const toggle = async (enabled: boolean) => {
    if (!status) return;
    const prior = status;
    setStatus({ ...status, enabled });
    try {
      const response = await fetch("/api/settings/reporting", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ enabled }),
      });
      if (!response.ok) throw new Error();
      await refresh();
    } catch {
      setStatus(prior);
      showToast({ title: t("reportError"), status: "error" });
    }
  };
  const run = async () => {
    setBusy(true);
    try {
      const response = await fetch("/api/settings/reporting/run", {
        method: "POST",
      });
      if (response.status === 409) {
        showToast({ title: t("reporting"), status: "neutral" });
        return;
      }
      if (!response.ok) throw new Error("request");
      let latest = await refresh();
      while (latest.running) {
        await new Promise((resolve) => setTimeout(resolve, 1000));
        latest = await refresh();
      }
      if (latest.last_result === "sent")
        showToast({ title: t("sent"), status: "success" });
      else if (latest.last_result === "empty")
        showToast({ title: t("empty"), status: "neutral" });
      else
        showToast({
          title: latest.last_error || t("reportError"),
          status: "error",
        });
    } catch (error) {
      showToast({
        title: error instanceof Error ? error.message : t("reportError"),
        status: "error",
      });
    } finally {
      setBusy(false);
    }
  };

  const metrics = [
    {
      label: t("lastResult"),
      value: status?.running
        ? t("reporting")
        : t(status?.last_result ?? "never"),
    },
    {
      label: t("lastSuccess"),
      value: status?.last_success_at
        ? new Date(status.last_success_at).toLocaleString()
        : "—",
    },
    {
      label: t("nextRun"),
      value: status?.next_run_at
        ? new Date(status.next_run_at).toLocaleString()
        : "—",
    },
    {
      label: t("dedupEntries"),
      value: (status?.reported_domains ?? 0) + (status?.reported_ndpi ?? 0),
    },
  ];

  return (
    <Card>
      <CardHeader className="border-b border-border/50">
        <div className="flex items-center gap-2.5">
          <span className="shrink-0 rounded-md bg-accent-soft p-1.5 text-accent">
            <Send aria-hidden="true" className="size-4" />
          </span>
          <div>
            <CardTitle className="text-sm">
              <h3>{t("title")}</h3>
            </CardTitle>
            <CardDescription className="text-xs">
              {t("description")}
            </CardDescription>
          </div>
        </div>
      </CardHeader>
      <CardContent className="flex flex-col gap-2">
        <dl className="grid grid-cols-2 gap-2 lg:grid-cols-4">
          {metrics.map(({ label, value }) => (
            <div
              key={label}
              className="min-w-0 rounded-lg border border-border bg-surface-subtle px-3 py-2"
            >
              <dt className="text-xs text-foreground-muted">{label}</dt>
              <dd className="mt-0.5 text-sm font-medium tabular-nums">
                {value}
              </dd>
            </div>
          ))}
        </dl>
        {status?.last_error && (
          <p className="wrap-anywhere text-xs text-destructive">
            {status.last_error}
          </p>
        )}
      </CardContent>
      <CardFooter className="flex-col items-stretch gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-center justify-between gap-4">
          <div>
            <div className="text-sm font-medium">{t("autoReport")}</div>
            <p className="text-xs text-foreground-muted">
              {t("autoReportDescription")}
            </p>
          </div>
          <Switch
            aria-label={t("autoReport")}
            className="shrink-0"
            checked={status?.enabled ?? false}
            disabled={!status}
            onCheckedChange={toggle}
          />
        </div>
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="shrink-0 self-start sm:self-auto"
          onClick={run}
          disabled={busy || !status || status.running}
        >
          {busy ? t("reporting") : t("reportNow")}
        </Button>
      </CardFooter>
    </Card>
  );
}
