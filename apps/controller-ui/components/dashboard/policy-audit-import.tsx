"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  Check,
  ChevronLeft,
  ChevronRight,
  Download,
  History,
  Upload,
} from "lucide-react";
import { useTranslations } from "use-intl";
import { SidePanel } from "@/components/overlays/side-panel";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  formatPolicyYaml,
  formatPolicyYamlBatch,
  parsePolicyYamlBatch,
  PolicyYamlError,
} from "@/lib/policy-yaml";
import type {
  PolicyEventPage,
  PolicySpecV1,
  PolicyValidation,
} from "@/lib/network-types";

const FALLBACK_TIMEZONES = [
  "UTC",
  "Africa/Cairo",
  "Africa/Johannesburg",
  "America/Chicago",
  "America/Denver",
  "America/Los_Angeles",
  "America/New_York",
  "America/Sao_Paulo",
  "America/Toronto",
  "Asia/Bangkok",
  "Asia/Dubai",
  "Asia/Hong_Kong",
  "Asia/Jakarta",
  "Asia/Kolkata",
  "Asia/Seoul",
  "Asia/Shanghai",
  "Asia/Singapore",
  "Asia/Taipei",
  "Asia/Tokyo",
  "Australia/Melbourne",
  "Australia/Sydney",
  "Europe/Amsterdam",
  "Europe/Berlin",
  "Europe/London",
  "Europe/Madrid",
  "Europe/Moscow",
  "Europe/Paris",
  "Europe/Warsaw",
  "Pacific/Auckland",
];

let cachedTimezones: string[] | null = null;

export function getIanaTimezones(): string[] {
  if (cachedTimezones) return cachedTimezones;
  try {
    const intl = Intl as unknown as {
      supportedValuesOf?: (key: string) => string[];
    };
    const values = intl.supportedValuesOf?.("timeZone");
    if (Array.isArray(values) && values.length > 0) {
      cachedTimezones = values.includes("UTC") ? values : ["UTC", ...values];
      return cachedTimezones;
    }
  } catch {
    // Fallback to static curated list.
  }
  cachedTimezones = FALLBACK_TIMEZONES;
  return cachedTimezones;
}

export function downloadPolicyYamlFile(
  specs: PolicySpecV1[],
  filename: string,
) {
  const content =
    specs.length === 1
      ? formatPolicyYaml(specs[0])
      : formatPolicyYamlBatch(specs);
  const blob = new Blob([content], { type: "application/yaml;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

type TranslateFn = {
  (key: string, values?: Record<string, string | number>): string;
  has: (key: string) => boolean;
};

export function localizeYamlError(
  error: PolicyYamlError,
  t: TranslateFn,
): string {
  const localizedBody =
    error.code && error.code !== "syntax" && t.has(`yaml.errors.${error.code}`)
      ? t(`yaml.errors.${error.code}`, error.params)
      : error.message;
  if (error.line) {
    return t("yaml.lineError", {
      line: error.line,
      column: error.column ?? 1,
      message: localizedBody,
    });
  }
  return localizedBody;
}

export function GatewayAuditPanel({
  open,
  gatewayId,
  requestData,
  onClose,
}: {
  open: boolean;
  gatewayId: string;
  requestData: <T>(url: string, init?: RequestInit) => Promise<T>;
  onClose: () => void;
}) {
  const t = useTranslations("policies") as unknown as TranslateFn;
  const common = useTranslations("common");
  const [page, setPage] = useState(1);
  const [data, setData] = useState<PolicyEventPage | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const requestSeqRef = useRef(0);
  const prevOpenRef = useRef(false);
  const prevGatewayRef = useRef(gatewayId);
  const pageSize = 25;

  const load = useCallback(
    async (targetPage: number) => {
      if (!gatewayId) return;
      const requestId = ++requestSeqRef.current;
      setLoading(true);
      setError(null);
      try {
        const result = await requestData<PolicyEventPage>(
          `/api/policies/events?gateway_id=${encodeURIComponent(gatewayId)}&page=${targetPage}&page_size=${pageSize}`,
        );
        if (requestId !== requestSeqRef.current) return;
        setData(result);
      } catch (err) {
        if (requestId !== requestSeqRef.current) return;
        setError(err instanceof Error ? err.message : String(err));
      } finally {
        if (requestId === requestSeqRef.current) {
          setLoading(false);
        }
      }
    },
    [gatewayId, requestData],
  );

  useEffect(() => {
    if (!open || !gatewayId) {
      prevOpenRef.current = false;
      requestSeqRef.current += 1;
      return;
    }
    const reopened = !prevOpenRef.current;
    const gatewayChanged = prevGatewayRef.current !== gatewayId;
    prevOpenRef.current = true;
    prevGatewayRef.current = gatewayId;
    const timer = window.setTimeout(() => {
      if (reopened || gatewayChanged) {
        setData(null);
        setError(null);
        if (page !== 1) {
          setPage(1);
          return;
        }
      }
      void load(page);
    }, 0);
    return () => window.clearTimeout(timer);
  }, [open, gatewayId, page, load]);

  const totalPages = Math.max(1, Math.ceil((data?.total ?? 0) / pageSize));

  return (
    <SidePanel
      open={open}
      onClose={onClose}
      title={t("gatewayAudit.title")}
      subtitle={t("gatewayAudit.subtitle")}
      width="lg"
      footerActions={
        <div className="flex w-full items-center justify-between gap-3">
          <Button variant="outline" onClick={onClose}>
            {common("actions.close")}
          </Button>
          {data && data.total > pageSize && (
            <div className="flex items-center gap-2 text-xs text-foreground-muted">
              <button
                type="button"
                disabled={page <= 1 || loading}
                onClick={() => setPage((current) => Math.max(1, current - 1))}
                className="inline-flex h-8 items-center gap-1 rounded-md border border-border px-2.5 disabled:opacity-40"
              >
                <ChevronLeft className="size-3.5" />
                {common("pagination.previous")}
              </button>
              <span className="tabular-nums">
                {page} / {totalPages}
              </span>
              <button
                type="button"
                disabled={page >= totalPages || loading}
                onClick={() =>
                  setPage((current) => Math.min(totalPages, current + 1))
                }
                className="inline-flex h-8 items-center gap-1 rounded-md border border-border px-2.5 disabled:opacity-40"
              >
                {common("pagination.next")}
                <ChevronRight className="size-3.5" />
              </button>
            </div>
          )}
        </div>
      }
    >
      <div className="space-y-4">
        <div className="flex items-center justify-between gap-2 rounded-lg border border-border bg-surface-subtle px-3 py-2 text-xs text-foreground-muted">
          <span className="inline-flex items-center gap-1.5 font-mono">
            <History className="size-3.5" />
            {gatewayId}
          </span>
          <span>
            {t("gatewayAudit.totalEvents", { count: data?.total ?? 0 })}
          </span>
        </div>
        {error && (
          <div
            className="rounded-lg border border-danger/30 bg-danger-soft p-3 text-xs text-danger"
            role="alert"
          >
            {error}
          </div>
        )}
        {loading ? (
          <div className="space-y-3">
            <div className="h-14 animate-pulse rounded-lg bg-surface-subtle" />
            <div className="h-14 animate-pulse rounded-lg bg-surface-subtle" />
            <div className="h-14 animate-pulse rounded-lg bg-surface-subtle" />
          </div>
        ) : data && data.items.length > 0 ? (
          <ol className="space-y-3 border-l border-border pl-4">
            {data.items.map((event) => {
              const policyName =
                event.after?.name ?? event.before?.name ?? null;
              const actionLabel = t.has(`audit.${event.action}`)
                ? t(`audit.${event.action}`)
                : event.action;
              return (
                <li
                  key={event.event_id}
                  className="relative rounded-lg border border-border bg-surface p-3"
                >
                  <span className="absolute -left-[21px] top-4 size-2.5 rounded-full border-2 border-surface bg-accent" />
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p className="text-xs font-semibold text-foreground">
                      {actionLabel}
                      {policyName ? ` · ${policyName}` : ""}
                    </p>
                    <span className="font-mono text-[10px] text-foreground-muted">
                      {t("detail.revision", { revision: event.revision })}
                    </span>
                  </div>
                  <p className="mt-1 text-[11px] text-foreground-muted">
                    {new Date(event.created_at_ms).toLocaleString()} ·{" "}
                    {event.actor_user_id}
                    {event.policy_id ? (
                      <span className="ml-1.5 font-mono text-[10px]">
                        ({event.policy_id.slice(0, 8)})
                      </span>
                    ) : null}
                  </p>
                  {event.before && (
                    <details className="mt-2">
                      <summary className="cursor-pointer text-[11px] text-accent">
                        {t("detail.beforeSnapshot")}
                      </summary>
                      <pre className="mt-2 max-h-36 overflow-auto rounded bg-surface-subtle p-2 text-[10px] leading-4">
                        {JSON.stringify(event.before, null, 2)}
                      </pre>
                    </details>
                  )}
                  {event.after && (
                    <details className="mt-2">
                      <summary className="cursor-pointer text-[11px] text-accent">
                        {t("detail.afterSnapshot")}
                      </summary>
                      <pre className="mt-2 max-h-36 overflow-auto rounded bg-surface-subtle p-2 text-[10px] leading-4">
                        {JSON.stringify(event.after, null, 2)}
                      </pre>
                    </details>
                  )}
                </li>
              );
            })}
          </ol>
        ) : (
          <p className="py-8 text-center text-xs text-foreground-muted">
            {t("detail.noAudit")}
          </p>
        )}
      </div>
    </SidePanel>
  );
}

interface ImportEntry {
  index: number;
  name: string;
  spec: PolicySpecV1 | null;
  valid: boolean;
  errors: string[];
}

export function PolicyImportDialog({
  open,
  gatewayId,
  desiredRevision,
  isValidPolicySpec,
  requestData,
  onClose,
  onRefresh,
  onImported,
}: {
  open: boolean;
  gatewayId: string;
  desiredRevision: number;
  isValidPolicySpec: (value: unknown) => value is PolicySpecV1;
  requestData: <T>(url: string, init?: RequestInit) => Promise<T>;
  onClose: () => void;
  onRefresh: () => Promise<void>;
  onImported: (message: string) => Promise<void>;
}) {
  const t = useTranslations("policies") as unknown as TranslateFn;
  const common = useTranslations("common.actions");
  const fileInputRef = useRef<HTMLInputElement>(null);
  const prevOpenRef = useRef(false);
  const [yamlText, setYamlText] = useState("");
  const [parseError, setParseError] = useState<string | null>(null);
  const [entries, setEntries] = useState<ImportEntry[]>([]);
  const [validating, setValidating] = useState(false);
  const [importing, setImporting] = useState(false);
  const [importError, setImportError] = useState<string | null>(null);

  const reset = useCallback(() => {
    setYamlText("");
    setParseError(null);
    setEntries([]);
    setImportError(null);
  }, []);

  useEffect(() => {
    const opening = open && !prevOpenRef.current;
    prevOpenRef.current = open;
    if (!opening) return;
    const timer = window.setTimeout(() => reset(), 0);
    return () => window.clearTimeout(timer);
  }, [open, reset]);

  const handleClose = () => {
    if (importing || validating) return;
    reset();
    onClose();
  };

  const handleFile = async (file: File | undefined) => {
    if (!file) return;
    const text = await file.text();
    setYamlText(text);
    setEntries([]);
    setParseError(null);
    setImportError(null);
  };

  const validateAll = async () => {
    setParseError(null);
    setImportError(null);
    setEntries([]);
    let docs: unknown[];
    try {
      docs = parsePolicyYamlBatch(yamlText);
    } catch (error) {
      setParseError(
        error instanceof PolicyYamlError
          ? localizeYamlError(error, t)
          : error instanceof Error
            ? error.message
            : String(error),
      );
      return;
    }
    if (docs.length === 0) {
      setParseError(t("importExport.emptyInput"));
      return;
    }
    setValidating(true);
    try {
      const checked: ImportEntry[] = [];
      for (const [index, raw] of docs.entries()) {
        const candidate =
          raw && typeof raw === "object" && !Array.isArray(raw)
            ? { ...(raw as Record<string, unknown>), gateway_id: gatewayId }
            : raw;
        if (!isValidPolicySpec(candidate)) {
          checked.push({
            index,
            name: `#${index + 1}`,
            spec: null,
            valid: false,
            errors: [t("yaml.invalidShape")],
          });
          continue;
        }
        try {
          const result = await requestData<PolicyValidation>(
            "/api/policies/validate",
            {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({ spec: candidate }),
            },
          );
          checked.push({
            index,
            name: candidate.name || `#${index + 1}`,
            spec: result.normalized_spec,
            valid: result.valid && Boolean(result.normalized_spec),
            errors: result.errors.map(
              (issue) => `${issue.path}: ${issue.message}`,
            ),
          });
        } catch (err) {
          checked.push({
            index,
            name: candidate.name || `#${index + 1}`,
            spec: null,
            valid: false,
            errors: [err instanceof Error ? err.message : String(err)],
          });
        }
      }
      setEntries(checked);
    } finally {
      setValidating(false);
    }
  };

  const validEntries = entries.filter((entry) => entry.valid && entry.spec);

  const runImport = async () => {
    if (!validEntries.length || importing) return;
    setImporting(true);
    setImportError(null);
    let currentRev = desiredRevision;
    let createdCount = 0;
    try {
      for (const entry of validEntries) {
        if (!entry.spec) continue;
        const created = await requestData<{ desired_revision: number }>(
          "/api/policies",
          {
            method: "POST",
            headers: {
              "content-type": "application/json",
              "if-match": `"rev:${currentRev}"`,
            },
            body: JSON.stringify(entry.spec),
          },
        );
        currentRev = created.desired_revision;
        createdCount += 1;
      }
      reset();
      await onImported(t("importExport.imported", { count: createdCount }));
    } catch (err) {
      const errorCode =
        err &&
        typeof err === "object" &&
        "code" in err &&
        typeof (err as { code?: unknown }).code === "string"
          ? (err as { code: string }).code
          : null;
      const baseReason = err instanceof Error ? err.message : String(err);
      const reason =
        errorCode && !baseReason.includes(errorCode)
          ? `${errorCode}: ${baseReason}`
          : baseReason;
      setImportError(
        t("importExport.partialFailure", {
          imported: createdCount,
          reason,
        }),
      );
      if (createdCount > 0) {
        await onRefresh().catch(() => undefined);
      }
    } finally {
      setImporting(false);
    }
  };

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next) handleClose();
      }}
    >
      <DialogContent className="max-w-2xl">
        <DialogHeader>
          <DialogTitle>{t("importExport.importTitle")}</DialogTitle>
          <DialogDescription>
            {t("importExport.importDescription")}
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <input
              ref={fileInputRef}
              type="file"
              accept=".yaml,.yml,application/yaml,text/yaml"
              className="hidden"
              onChange={(event) => {
                void handleFile(event.target.files?.[0]);
                event.target.value = "";
              }}
            />
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="gap-1.5"
              onClick={() => fileInputRef.current?.click()}
            >
              <Upload className="size-3.5" />
              {t("importExport.chooseFile")}
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="gap-1.5"
              disabled={!yamlText.trim() || validating || importing}
              onClick={() => void validateAll()}
            >
              <Check className="size-3.5" />
              {validating ? t("editor.working") : t("importExport.validateAll")}
            </Button>
          </div>
          <textarea
            value={yamlText}
            onChange={(event) => {
              setYamlText(event.target.value);
              setEntries([]);
              setParseError(null);
            }}
            placeholder={t("importExport.pastePlaceholder")}
            rows={10}
            spellCheck={false}
            aria-label={t("importExport.textareaLabel")}
            className="w-full resize-y rounded-lg border border-border bg-[#101820] px-3 py-3 font-mono text-xs leading-5 text-[#d8e7e7] outline-none focus-visible:ring-2 focus-visible:ring-ring"
          />
          {parseError && (
            <p
              className="rounded-md border border-danger/30 bg-danger-soft px-3 py-2 text-xs text-danger"
              role="alert"
            >
              {parseError}
            </p>
          )}
          {importError && (
            <p
              className="rounded-md border border-danger/30 bg-danger-soft px-3 py-2 text-xs text-danger"
              role="alert"
            >
              {importError}
            </p>
          )}
          {entries.length > 0 && (
            <div className="max-h-48 space-y-2 overflow-auto rounded-lg border border-border bg-surface-subtle p-3 text-xs">
              {entries.map((entry) => (
                <div
                  key={entry.index}
                  className="flex items-start justify-between gap-2 rounded-md border border-border bg-surface p-2"
                >
                  <div className="min-w-0">
                    <p className="truncate font-medium">{entry.name}</p>
                    {entry.errors.length > 0 && (
                      <p className="mt-1 whitespace-pre-wrap text-[11px] text-danger">
                        {entry.errors.join("\n")}
                      </p>
                    )}
                  </div>
                  <span
                    className={
                      entry.valid
                        ? "inline-flex shrink-0 items-center gap-1 rounded-full bg-success-soft px-2 py-0.5 text-[10px] font-semibold text-success"
                        : "inline-flex shrink-0 items-center gap-1 rounded-full bg-danger-soft px-2 py-0.5 text-[10px] font-semibold text-danger"
                    }
                  >
                    {entry.valid ? (
                      <>
                        <Check className="size-3" />
                        {t("importExport.validBadge")}
                      </>
                    ) : (
                      <>
                        <AlertTriangle className="size-3" />
                        {t("importExport.invalidBadge")}
                      </>
                    )}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
        <DialogFooter>
          <Button
            variant="outline"
            onClick={handleClose}
            disabled={importing || validating}
          >
            {common("cancel")}
          </Button>
          <Button
            onClick={() => void runImport()}
            disabled={!validEntries.length || importing || validating}
            className="gap-1.5"
          >
            <Download className="size-3.5" />
            {importing
              ? t("editor.working")
              : t("importExport.importAction", { count: validEntries.length })}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
