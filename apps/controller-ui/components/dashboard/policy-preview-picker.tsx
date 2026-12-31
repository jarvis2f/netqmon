"use client";

import { useEffect, useId, useState } from "react";
import { Search, ShieldCheck, X } from "lucide-react";
import { useTranslations } from "use-intl";
import { SidePanel } from "@/components/overlays/side-panel";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { cn } from "@/lib/utils";
import type {
  PolicyOption,
  PolicyPreviewRequest,
  PolicyPreviewResult,
  PolicySpecV1,
} from "@/lib/network-types";

export type PolicyTranslate = {
  (key: string, values?: Record<string, string | number>): string;
  has: (key: string) => boolean;
};

export function policyReasonText(
  code: string | null,
  message: string | null,
  t: PolicyTranslate,
) {
  const key = `reasons.${code}`;
  const description = code && t.has(key) ? t(key) : message;
  if (!description) return code;
  return code ? `${code}: ${description}` : description;
}

export function formatMbps(value: number) {
  return `${(value / 1_000_000).toFixed(value % 1_000_000 === 0 ? 0 : 3).replace(/\.000$/, "")} Mbps`;
}

export function OptionPicker({
  kind,
  gatewayId,
  selected,
  requestData,
  onChange,
}: {
  kind: "clients" | "applications" | "categories";
  gatewayId: string;
  selected: string[];
  requestData: <T>(url: string, init?: RequestInit) => Promise<T>;
  onChange: (values: string[]) => void;
}) {
  const t = useTranslations("policies") as unknown as PolicyTranslate;
  const tA11y = useTranslations("accessibility");
  const [query, setQuery] = useState("");
  const [items, setItems] = useState<PolicyOption[]>([]);
  const [knownOptions, setKnownOptions] = useState<
    Record<string, PolicyOption>
  >({});
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    const timeout = setTimeout(() => {
      setLoading(true);
      requestData<{ items: PolicyOption[]; total: number }>(
        `/api/policies/options?gateway_id=${encodeURIComponent(gatewayId)}&kind=${kind}&q=${encodeURIComponent(query)}&page=1&page_size=100`,
      )
        .then((result) => {
          if (!active) return;
          setItems(result.items);
          setTotal(result.total);
          setKnownOptions((previous) => {
            const next = { ...previous };
            for (const item of result.items) {
              next[item.id] = item;
            }
            return next;
          });
          setError(null);
        })
        .catch((reason) => {
          if (active)
            setError(reason instanceof Error ? reason.message : String(reason));
        })
        .finally(() => {
          if (active) setLoading(false);
        });
    }, 180);
    return () => {
      active = false;
      clearTimeout(timeout);
    };
  }, [gatewayId, kind, query, requestData]);

  const labels: Record<typeof kind, string> = {
    clients: t("fields.clients"),
    applications: t("fields.applications"),
    categories: t("fields.categories"),
  };
  const help: Record<typeof kind, string> = {
    clients: t("fields.clientsHelp"),
    applications: t("fields.applicationsHelp"),
    categories: t("fields.categoriesHelp"),
  };
  const selectedLabels = selected.map((id) => {
    const item = items.find((option) => option.id === id) ?? knownOptions[id];
    return {
      id,
      label: item
        ? `${item.name}${item.mac && item.mac !== item.name ? ` · ${item.mac}` : ""}`
        : id,
    };
  });

  const toggle = (id: string) =>
    onChange(
      selected.includes(id)
        ? selected.filter((item) => item !== id)
        : [...selected, id],
    );

  return (
    <div className="space-y-2 rounded-lg border border-border bg-surface-subtle/40 p-3">
      <div>
        <p className="text-xs font-semibold text-foreground">{labels[kind]}</p>
        <p className="mt-1 text-[11px] leading-4 text-foreground-muted">
          {help[kind]}
        </p>
      </div>
      <label className="block">
        <span className="sr-only">
          {t("fields.searchOption", { name: labels[kind] })}
        </span>
        <Input
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder={t("fields.searchOptionPlaceholder")}
          leftIcon={<Search className="size-3.5" />}
          rightIcon={
            query ? (
              <button
                type="button"
                onMouseDown={(event) => event.preventDefault()}
                onClick={() => setQuery("")}
                aria-label={tA11y("search.clear")}
                className="flex size-5 items-center justify-center rounded-sm text-foreground-muted transition-colors hover:bg-surface-hover hover:text-foreground"
              >
                <X className="size-3.5" />
              </button>
            ) : undefined
          }
          className="h-9 text-xs"
          classNames={{ rightIcon: "right-2" }}
        />
      </label>
      {selectedLabels.length > 0 && (
        <div className="flex flex-wrap gap-1.5">
          {selectedLabels.map(({ id, label }) => (
            <span
              key={id}
              className="inline-flex max-w-full items-center gap-1 rounded-full border border-accent/25 bg-accent-soft px-2 py-1 text-[10px] font-medium text-accent"
            >
              <span className="truncate">{label}</span>
              <button
                type="button"
                aria-label={t("fields.removeOption", { name: label })}
                onClick={() => toggle(id)}
                className="rounded-full hover:bg-accent/10"
              >
                <X className="size-3" />
              </button>
            </span>
          ))}
        </div>
      )}
      <div
        className="max-h-36 space-y-1 overflow-auto rounded-md border border-border bg-surface p-1.5"
        role="group"
        aria-label={labels[kind]}
      >
        {loading ? (
          <p className="px-2 py-3 text-center text-[11px] text-foreground-muted">
            {t("loadingOptions")}
          </p>
        ) : error ? (
          <p className="px-2 py-3 text-center text-[11px] text-danger">
            {error}
          </p>
        ) : items.length ? (
          items.map((item) => (
            <label
              key={item.id}
              className="flex cursor-pointer items-center gap-2 rounded px-2 py-1.5 text-xs hover:bg-surface-hover"
            >
              <input
                type="checkbox"
                checked={selected.includes(item.id)}
                onChange={() => toggle(item.id)}
                className="size-3.5 accent-accent"
              />
              <span className="min-w-0 flex-1 truncate">{item.name}</span>
              {item.mac && (
                <span className="font-mono text-[10px] text-foreground-muted">
                  {item.mac}
                </span>
              )}
            </label>
          ))
        ) : (
          <p className="px-2 py-3 text-center text-[11px] text-foreground-muted">
            {t("fields.noOptions")}
          </p>
        )}
      </div>
      {total > items.length && (
        <p className="text-[10px] text-foreground-muted">
          {t("fields.optionsCapped", { shown: items.length, total })}
        </p>
      )}
    </div>
  );
}

export type PolicyPreviewInput = Omit<
  PolicyPreviewRequest,
  "gateway_id" | "scope" | "at_ms" | "draft_spec" | "draft_policy_id"
> & {
  mode: "application" | "client";
  use_now: boolean;
  custom_at_local: string;
};

function toLocalDateTimeValue(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

export function defaultPreviewInput(): PolicyPreviewInput {
  return {
    mode: "application",
    client_mac: "",
    application_id: "",
    category_id: "unknown",
    application_confidence: 0.85,
    use_now: true,
    custom_at_local: toLocalDateTimeValue(new Date()),
  };
}

export function PolicyPreviewPanel({
  open,
  gatewayId,
  input,
  draftSpec,
  result,
  loading,
  error,
  requestData,
  onInputChange,
  onRun,
  onClose,
}: {
  open: boolean;
  gatewayId: string;
  input: PolicyPreviewInput;
  draftSpec?: PolicySpecV1 | null;
  result: PolicyPreviewResult | null;
  loading: boolean;
  error: string | null;
  requestData: <T>(url: string, init?: RequestInit) => Promise<T>;
  onInputChange: <K extends keyof PolicyPreviewInput>(
    field: K,
    value: PolicyPreviewInput[K],
  ) => void;
  onRun: () => void;
  onClose: () => void;
}) {
  const t = useTranslations("policies") as unknown as PolicyTranslate;
  const common = useTranslations("common.actions");
  const clientListId = useId();
  const appListId = useId();
  const catListId = useId();
  const [clientOptions, setClientOptions] = useState<PolicyOption[]>([]);
  const [appOptions, setAppOptions] = useState<PolicyOption[]>([]);
  const [catOptions, setCatOptions] = useState<PolicyOption[]>([]);

  useEffect(() => {
    if (!open || !gatewayId) return;
    let active = true;
    const fetchKind = (kind: string) =>
      requestData<{ items: PolicyOption[] }>(
        `/api/policies/options?gateway_id=${encodeURIComponent(gatewayId)}&kind=${kind}&page=1&page_size=100`,
      ).catch(() => ({ items: [] as PolicyOption[] }));
    void Promise.all([
      fetchKind("clients"),
      fetchKind("applications"),
      fetchKind("categories"),
    ]).then(([clients, apps, cats]) => {
      if (!active) return;
      setClientOptions(clients.items);
      setAppOptions(apps.items);
      setCatOptions(cats.items);
    });
    return () => {
      active = false;
    };
  }, [open, gatewayId, requestData]);

  const explanationText =
    result &&
    result.explanation_code &&
    t.has(`preview.explanations.${result.explanation_code}`)
      ? t(`preview.explanations.${result.explanation_code}`)
      : (result?.explanation ?? "");

  const canRun =
    !loading &&
    Boolean(gatewayId) &&
    Boolean(input.client_mac.trim()) &&
    (input.mode === "client" || Boolean(input.application_id.trim()));

  return (
    <SidePanel
      open={open}
      onClose={onClose}
      title={t("preview.title")}
      subtitle={t("preview.subtitle")}
      width="lg"
      footerActions={
        <div className="flex w-full justify-between gap-3">
          <Button variant="outline" onClick={onClose}>
            {common("close")}
          </Button>
          <Button onClick={onRun} disabled={!canRun} className="gap-2">
            <ShieldCheck className={cn("size-4", loading && "animate-pulse")} />
            {loading ? t("preview.running") : t("preview.run")}
          </Button>
        </div>
      }
    >
      <div className="space-y-5">
        <div className="rounded-lg border border-accent/20 bg-accent/5 p-3 text-xs leading-5 text-foreground-muted">
          {t("preview.readOnly")}
          <p className="mt-1 font-mono text-[10px]">{gatewayId}</p>
        </div>
        {draftSpec && (
          <div className="rounded-lg border border-accent/35 bg-accent-soft/40 p-3 text-xs text-accent">
            <p className="font-semibold">
              {t("preview.draftBannerTitle", {
                name: draftSpec.name || t("preview.unnamedDraft"),
              })}
            </p>
            <p className="mt-1 text-[11px] opacity-90">
              {t("preview.draftBannerHelp")}
            </p>
          </div>
        )}
        <div
          className="inline-flex rounded-lg border border-border bg-surface-subtle p-1"
          role="tablist"
          aria-label={t("preview.modeLabel")}
        >
          <button
            type="button"
            role="tab"
            aria-selected={input.mode === "application"}
            onClick={() => onInputChange("mode", "application")}
            className={cn(
              "rounded-md px-3 py-1.5 text-xs font-semibold transition-colors",
              input.mode === "application"
                ? "bg-surface text-foreground shadow-sm"
                : "text-foreground-muted hover:text-foreground",
            )}
          >
            {t("preview.applicationMode")}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={input.mode === "client"}
            onClick={() => onInputChange("mode", "client")}
            className={cn(
              "rounded-md px-3 py-1.5 text-xs font-semibold transition-colors",
              input.mode === "client"
                ? "bg-surface text-foreground shadow-sm"
                : "text-foreground-muted hover:text-foreground",
            )}
          >
            {t("preview.clientMode")}
          </button>
        </div>
        <div className="grid gap-4 sm:grid-cols-2">
          <div className="space-y-1.5">
            <label className="block space-y-1.5 text-xs font-medium">
              <span>{t("preview.clientMac")}</span>
              <Input
                list={clientListId}
                value={input.client_mac}
                placeholder="AA:BB:CC:DD:EE:FF"
                onChange={(event) =>
                  onInputChange("client_mac", event.target.value)
                }
              />
            </label>
            <datalist id={clientListId}>
              {clientOptions.map((opt) => (
                <option key={opt.id} value={opt.mac ?? opt.id}>
                  {opt.name}
                </option>
              ))}
            </datalist>
          </div>
          {input.mode === "application" && (
            <>
              <div className="space-y-1.5">
                <label className="block space-y-1.5 text-xs font-medium">
                  <span>{t("preview.applicationId")}</span>
                  <Input
                    list={appListId}
                    value={input.application_id}
                    placeholder="youtube"
                    onChange={(event) =>
                      onInputChange("application_id", event.target.value)
                    }
                  />
                </label>
                <datalist id={appListId}>
                  {appOptions.map((opt) => (
                    <option key={opt.id} value={opt.id}>
                      {opt.name}
                    </option>
                  ))}
                </datalist>
              </div>
              <div className="space-y-1.5">
                <label className="block space-y-1.5 text-xs font-medium">
                  <span>{t("preview.categoryId")}</span>
                  <Input
                    list={catListId}
                    value={input.category_id}
                    placeholder="streaming"
                    onChange={(event) =>
                      onInputChange("category_id", event.target.value)
                    }
                  />
                </label>
                <datalist id={catListId}>
                  {catOptions.map((opt) => (
                    <option key={opt.id} value={opt.id}>
                      {opt.name}
                    </option>
                  ))}
                </datalist>
              </div>
              <label className="space-y-1.5 text-xs font-medium">
                <span>{t("preview.confidence")}</span>
                <Input
                  type="number"
                  min={0}
                  max={1}
                  step={0.01}
                  value={input.application_confidence}
                  onChange={(event) =>
                    onInputChange(
                      "application_confidence",
                      Number(event.target.value),
                    )
                  }
                />
              </label>
            </>
          )}
          <div className="space-y-1.5 sm:col-span-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-medium">
                {t("preview.testTime")}
              </span>
              <label className="inline-flex cursor-pointer items-center gap-1.5 text-xs text-foreground-muted">
                <input
                  type="checkbox"
                  checked={input.use_now}
                  onChange={(event) =>
                    onInputChange("use_now", event.target.checked)
                  }
                  className="size-3.5 accent-accent"
                />
                {t("preview.useCurrentTime")}
              </label>
            </div>
            {!input.use_now && (
              <Input
                type="datetime-local"
                aria-label={t("preview.testTime")}
                value={input.custom_at_local}
                onChange={(event) =>
                  onInputChange("custom_at_local", event.target.value)
                }
              />
            )}
          </div>
        </div>
        {error && (
          <div
            className="rounded-lg border border-danger/30 bg-danger-soft p-3 text-xs text-danger"
            role="alert"
          >
            {error}
          </div>
        )}
        {result && (
          <section className="space-y-4 rounded-xl border border-border bg-surface-subtle p-4">
            {input.mode === "application" && (
              <div>
                <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-foreground-muted">
                  {t("preview.verdict")}
                </p>
                <p className="mt-1 text-sm font-semibold">
                  {t(`preview.verdicts.${result.selected_block_verdict}`)}
                </p>
                <p className="mt-2 text-xs leading-5 text-foreground-muted">
                  {explanationText}
                </p>
              </div>
            )}
            {input.mode === "client" && (
              <div>
                <p className="text-[10px] font-semibold uppercase tracking-[0.14em] text-foreground-muted">
                  {t("preview.clientVerdict")}
                </p>
                <p className="mt-1 text-sm font-semibold">
                  {t(
                    `preview.verdicts.${result.selected_client_verdict ?? "none"}`,
                  )}
                </p>
                <p className="mt-2 text-xs leading-5 text-foreground-muted">
                  {explanationText}
                </p>
              </div>
            )}
            {input.mode === "application" && (
              <div className="space-y-2">
                <h3 className="text-xs font-semibold">
                  {t("preview.matches")}
                </h3>
                {result.matched_policies.length ? (
                  <ul className="space-y-2">
                    {result.matched_policies.map((policy) => (
                      <li
                        key={policy.policy_id}
                        className="flex items-center justify-between gap-3 rounded-lg border border-border bg-surface p-3 text-xs"
                      >
                        <span className="min-w-0">
                          <span className="block truncate font-medium">
                            {policy.name}
                            {policy.policy_id === "__draft__"
                              ? ` (${t("preview.draftTag")})`
                              : ""}
                          </span>
                          <span className="text-foreground-muted">
                            {t(`actions.${policy.action}`)} ·{" "}
                            {t("columns.priority")} {policy.priority}
                          </span>
                        </span>
                        {policy.selected && (
                          <span className="shrink-0 rounded-full bg-accent/10 px-2 py-1 text-[10px] font-semibold text-accent">
                            {t("preview.selected")}
                          </span>
                        )}
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-xs text-foreground-muted">
                    {t("preview.noMatches")}
                  </p>
                )}
              </div>
            )}
            {result.active_limits.length > 0 && (
              <div className="space-y-2">
                <h3 className="text-xs font-semibold">{t("preview.limits")}</h3>
                {result.active_limits.map((limit) => (
                  <div
                    key={limit.policy_id}
                    className="rounded-lg border border-border bg-surface p-3 text-xs"
                  >
                    <p className="font-medium">{limit.name}</p>
                    <p className="mt-1 text-foreground-muted">
                      {t("download")}:{" "}
                      {limit.download_bps === null
                        ? t("unlimited")
                        : formatMbps(limit.download_bps)}
                      {" · "}
                      {t("upload")}:{" "}
                      {limit.upload_bps === null
                        ? t("unlimited")
                        : formatMbps(limit.upload_bps)}
                    </p>
                    <p className="mt-1 text-[10px] text-warning">
                      {t.has(`capabilityStatus.${limit.status}`)
                        ? t(`capabilityStatus.${limit.status}`)
                        : limit.status}
                      {limit.reason_code
                        ? ` · ${policyReasonText(limit.reason_code, null, t)}`
                        : ""}
                    </p>
                  </div>
                ))}
              </div>
            )}
            {(result.client_matched_policies?.length ?? 0) > 0 && (
              <div className="space-y-2 border-t border-border pt-3">
                <h3 className="text-xs font-semibold">
                  {t("preview.clientMatches")}
                </h3>
                <ul className="space-y-2">
                  {result.client_matched_policies?.map((policy) => (
                    <li
                      key={policy.policy_id}
                      className="flex items-center justify-between gap-3 rounded-lg border border-border bg-surface p-3 text-xs"
                    >
                      <span className="min-w-0">
                        <span className="block truncate font-medium">
                          {policy.name}
                          {policy.policy_id === "__draft__"
                            ? ` (${t("preview.draftTag")})`
                            : ""}
                        </span>
                        <span className="text-foreground-muted">
                          {t(`actions.${policy.action}`)} ·{" "}
                          {t("columns.priority")} {policy.priority}
                        </span>
                      </span>
                      {policy.selected && (
                        <span className="shrink-0 rounded-full bg-accent/10 px-2 py-1 text-[10px] font-semibold text-accent">
                          {t("preview.selected")}
                        </span>
                      )}
                    </li>
                  ))}
                </ul>
              </div>
            )}
            {(result.active_client_limits?.length ?? 0) > 0 && (
              <div className="space-y-2">
                <h3 className="text-xs font-semibold">
                  {t("preview.clientLimits")}
                </h3>
                {result.active_client_limits?.map((limit) => (
                  <div
                    key={limit.policy_id}
                    className="rounded-lg border border-border bg-surface p-3 text-xs"
                  >
                    <p className="font-medium">{limit.name}</p>
                    <p className="mt-1 text-foreground-muted">
                      {t("download")}:{" "}
                      {limit.download_bps === null
                        ? t("unlimited")
                        : formatMbps(limit.download_bps)}
                      {" · "}
                      {t("upload")}:{" "}
                      {limit.upload_bps === null
                        ? t("unlimited")
                        : formatMbps(limit.upload_bps)}
                    </p>
                    <p className="mt-1 text-[10px] text-warning">
                      {t.has(`capabilityStatus.${limit.status}`)
                        ? t(`capabilityStatus.${limit.status}`)
                        : limit.status}
                      {limit.reason_code
                        ? ` · ${policyReasonText(limit.reason_code, null, t)}`
                        : ""}
                    </p>
                  </div>
                ))}
              </div>
            )}
            {result.unsupported_reasons.length > 0 && (
              <div className="space-y-1 border-t border-border pt-3">
                <h3 className="text-xs font-semibold">
                  {t("preview.unsupported")}
                </h3>
                {result.unsupported_reasons.map((reason) => (
                  <p key={reason} className="text-[11px] text-warning">
                    {policyReasonText(reason, null, t)}
                  </p>
                ))}
              </div>
            )}
          </section>
        )}
      </div>
    </SidePanel>
  );
}
