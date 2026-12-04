"use client";

import { useEffect, useState } from "react";
import { useTranslations } from "use-intl";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Switch } from "@/components/ui/switch";
import { useAnimatedToastStack } from "@/components/motion/animated-toast-stack";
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

export function RecognitionReportingPanel() {
  const t = useTranslations("settings.diagnostics.recognitionReporting");
  const { showToast } = useAnimatedToastStack();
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
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("title")}</CardTitle>
        <CardDescription>{t("description")}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="flex items-center justify-between">
          <div>
            <div>{t("autoReport")}</div>
            <div className="text-xs text-foreground-muted">
              {t("autoReportDescription")}
            </div>
          </div>
          <Switch
            aria-label={t("autoReport")}
            checked={status?.enabled ?? false}
            disabled={!status}
            onCheckedChange={toggle}
          />
        </div>
        <div className="text-xs text-foreground-secondary">
          {status?.running
            ? t("reporting")
            : `${t("lastResult")}: ${t(status?.last_result ?? "never")}`}
          <br />
          {t("lastSuccess")}:{" "}
          {status?.last_success_at
            ? new Date(status.last_success_at).toLocaleString()
            : "—"}
          <br />
          {t("nextRun")}:{" "}
          {status?.next_run_at
            ? new Date(status.next_run_at).toLocaleString()
            : "—"}
          <br />
          {t("dedupEntries")}:{" "}
          {(status?.reported_domains ?? 0) + (status?.reported_ndpi ?? 0)}
        </div>
        {status?.last_error && (
          <div className="text-destructive text-xs">{status.last_error}</div>
        )}
        <Button onClick={run} disabled={busy || !status || status.running}>
          {busy ? t("reporting") : t("reportNow")}
        </Button>
      </CardContent>
    </Card>
  );
}
