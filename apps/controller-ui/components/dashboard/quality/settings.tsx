import {
  AlertTriangle,
  CircleHelp,
  Crosshair,
  Plus,
  Trash2,
} from "lucide-react";
import { formatBitrate } from "@/lib/formatters";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";
import { useEffect, useId, useState } from "react";
import { useTranslations } from "use-intl";
import { SidePanel } from "@/components/overlays/side-panel";
import { useRuntimeMode } from "@/components/runtime-mode-provider";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import {
  automaticTargetKind,
  formatTargetEndpoint,
  methods,
  switches,
  QualityError,
  qualityRequest,
  type QualityData,
  type Target,
} from "@/lib/quality";

type HelpKey =
  | (typeof switches)[number]
  | "desired"
  | "upload_bps"
  | "download_bps"
  | "targetEnabled"
  | "confirm"
  | Exclude<keyof Target, "enabled" | "confirmed" | "id">;

function SettingHelp({ field, name }: { field: HelpKey; name?: string }) {
  const t = useTranslations("quality");
  const [open, setOpen] = useState(false);
  const id = useId();
  const text = t(`help.${field}`);
  useEffect(() => {
    if (!open) return;
    const dismiss = () => setOpen(false);
    function onEscape(event: KeyboardEvent) {
      if (event.key === "Escape") {
        event.preventDefault();
        dismiss();
      }
    }
    document.addEventListener("keydown", onEscape, true);
    window.addEventListener("scroll", dismiss, true);
    return () => {
      document.removeEventListener("keydown", onEscape, true);
      window.removeEventListener("scroll", dismiss, true);
    };
  }, [open]);
  return (
    <Tooltip open={open} onOpenChange={setOpen}>
      <TooltipTrigger>
        <button
          type="button"
          aria-describedby={id}
          onClick={(event) => {
            event.currentTarget.focus({ preventScroll: true });
            setOpen(true);
          }}
          className="inline-flex size-6 shrink-0 items-center justify-center rounded text-foreground-muted hover:bg-surface-hover hover:text-foreground focus-visible:ring-2 focus-visible:ring-accent"
        >
          <CircleHelp className="size-3.5" />
          <span className="sr-only">
            {t("about", { name: name ?? t(field) })}
          </span>
        </button>
      </TooltipTrigger>
      <span hidden id={id}>
        {text}
      </span>
      <TooltipContent
        align="end"
        className="max-w-[min(17rem,calc(100vw-1rem))] px-3 py-2 text-xs font-normal leading-relaxed"
      >
        {text}
      </TooltipContent>
    </Tooltip>
  );
}

function FieldLabel({
  field,
  id,
}: {
  field: Exclude<HelpKey, "targetEnabled">;
  id?: string;
}) {
  const t = useTranslations("quality");
  return (
    <div className="flex items-center gap-0.5 font-medium">
      {id ? <label htmlFor={id}>{t(field)}</label> : <span>{t(field)}</span>}
      <SettingHelp field={field} />
    </div>
  );
}

const BANDWIDTH_UNITS = {
  bps: 1,
  Kbps: 1_000,
  Mbps: 1_000_000,
  Gbps: 1_000_000_000,
} as const;
type BandwidthUnit = keyof typeof BANDWIDTH_UNITS;
const BANDWIDTH_UNIT_LIST: BandwidthUnit[] = ["Mbps", "Gbps", "Kbps", "bps"];

function decomposeBandwidth(bps: number | null): {
  amount: string;
  unit: BandwidthUnit;
} {
  if (bps == null || bps <= 0) {
    return { amount: bps === 0 ? "0" : "", unit: "Mbps" };
  }
  if (bps >= 1_000_000_000 && bps % 100_000_000 === 0) {
    return { amount: String(bps / 1_000_000_000), unit: "Gbps" };
  }
  if (bps >= 1_000_000 && bps % 100_000 === 0) {
    return { amount: String(bps / 1_000_000), unit: "Mbps" };
  }
  if (bps >= 1_000 && bps % 100 === 0) {
    return { amount: String(bps / 1_000), unit: "Kbps" };
  }
  return { amount: String(bps), unit: "bps" };
}

function CapacityInput({
  field,
  value,
  effective,
  disabled,
  onChange,
}: {
  field: "upload_bps" | "download_bps";
  value: number | null;
  effective: number | null | undefined;
  disabled: boolean;
  onChange: (bps: number | null) => void;
}) {
  const t = useTranslations("quality");
  const initial = decomposeBandwidth(value);
  const [amount, setAmount] = useState(initial.amount);
  const [unit, setUnit] = useState<BandwidthUnit>(initial.unit);

  const commit = (nextAmount: string, nextUnit: BandwidthUnit) => {
    const trimmed = nextAmount.trim();
    if (!trimmed) {
      onChange(null);
      return;
    }
    const parsed = Number(trimmed);
    if (Number.isFinite(parsed) && parsed >= 0) {
      onChange(Math.round(parsed * BANDWIDTH_UNITS[nextUnit]));
    }
  };

  return (
    <div className="flex min-w-0 flex-col justify-end gap-1">
      <FieldLabel field={field} id={field} />
      <div className="flex items-center gap-1.5">
        <Input
          id={field}
          type="number"
          min={0}
          step="any"
          disabled={disabled}
          value={amount}
          onChange={(e) => {
            const next = e.target.value;
            setAmount(next);
            commit(next, unit);
          }}
          classNames={{ root: "min-w-0 flex-1" }}
        />
        <Select
          disabled={disabled}
          value={unit}
          onValueChange={(next) => {
            const nextUnit = next as BandwidthUnit;
            setUnit(nextUnit);
            commit(amount, nextUnit);
          }}
        >
          <SelectTrigger
            aria-label={t("bandwidthUnit", { field: t(field) })}
            className="w-20 shrink-0"
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {BANDWIDTH_UNIT_LIST.map((u) => (
              <SelectItem key={u} value={u}>
                {u}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
      <p className="font-mono text-[11px] tabular-nums text-foreground-muted">
        {t("effective")} · {effective ? formatBitrate(effective) : "—"}
      </p>
    </div>
  );
}

const limits = {
  port: { min: 1, max: 65535 },
  interval_seconds: { min: 10, max: 86400 },
  timeout_ms: { min: 200, max: 10000 },
};
const ports = { icmp: 0, tcp: 443, dns: 53, https: 443 };
function targetId() {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (n) =>
    n.toString(16).padStart(2, "0"),
  ).join("");
}
type TargetPreset = Pick<Target, "host" | "method"> & { label?: string };
const targetPresets: TargetPreset[] = [
  { host: "1.1.1.1", method: "icmp" },
  { host: "8.8.8.8", method: "icmp" },
  { host: "www.google.com", method: "https", label: "Google HTTPS" },
  { host: "www.google.com", method: "tcp", label: "Google TCP" },
  { host: "upstream-gateway.invalid", method: "icmp" },
  { host: "system-dns.invalid", method: "dns" },
];

function newTarget({ host, method, label }: TargetPreset): Target {
  return {
    id: targetId(),
    label: label ?? host,
    host,
    family: "ipv4",
    method,
    port: ports[method],
    path: null,
    interval_seconds: method === "icmp" ? 5 : 30,
    timeout_ms: 2000,
    enabled: true,
    confirmed: false,
  };
}
export function QualitySettings({
  data,
  onClose,
  onSaved,
  reload,
}: {
  data: Pick<QualityData, "status" | "config">;
  onClose: () => void;
  onSaved: (targets: Map<string, Target>) => void;
  reload: () => void;
}) {
  const t = useTranslations("quality");
  const a = useTranslations("common.actions");
  const tDemo = useTranslations("common.demoEdition");
  const { isDemo } = useRuntimeMode();
  const [base, setBase] = useState(data.config);
  const [draft, setDraft] = useState(base.desired);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const { config, status } = data;
  const locked =
    !status.gateway_id ||
    [...config.reasons, ...status.reason_codes, config.ack_status].some(
      (code) => /local.*lock|lock.*local|local_override/i.test(code),
    );
  const conflict =
    error === "conflict" ||
    JSON.stringify(base.desired) !== JSON.stringify(config.desired);
  const readOnly = isDemo || locked || saving || conflict;
  const confirmed = draft.targets.some(
    (target) => target.enabled && target.confirmed,
  );
  const invalid =
    draft.targets.some((target) => target.enabled && !target.confirmed) ||
    (draft.active_enabled && !confirmed) ||
    (draft.congestion_enabled && (!draft.active_enabled || !confirmed));
  const update = (i: number, patch: Partial<Target>) =>
    setDraft({
      ...draft,
      targets: draft.targets.map((item, index) =>
        index === i ? { ...item, confirmed: false, ...patch } : item,
      ),
    });
  function addTarget(input: TargetPreset = { host: "", method: "icmp" }) {
    const target = newTarget(input);
    const preset = automaticTargetKind(target.host);
    if (preset) target.label = t(preset);
    setDraft({ ...draft, targets: [...draft.targets, target] });
    requestAnimationFrame(() => {
      document
        .getElementById(`target-${target.id}`)
        ?.scrollIntoView({ block: "nearest" });
    });
  }
  const query = new URLSearchParams({ gateway_id: status.gateway_id });
  async function save() {
    setSaving(true);
    setError("");
    try {
      // A replacement endpoint must not inherit the old host's measurements.
      const targets = draft.targets.map((target) => {
        const saved = base.desired.targets.find(
          (item) => item.id === target.id,
        );
        if (saved && (saved.host !== target.host || saved.port !== target.port))
          return { ...target, id: targetId() };
        return target;
      });
      await qualityRequest("config", query, {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ ...draft, targets, previous: base.desired }),
      });
      onSaved(new Map(targets.map((item, i) => [draft.targets[i].id, item])));
      reload();
      onClose();
    } catch (err) {
      setError(
        err instanceof QualityError && err.code === "settings_changed"
          ? "conflict"
          : err instanceof QualityError && err.status === 403
            ? "denied"
            : "saveError",
      );
    } finally {
      setSaving(false);
    }
  }
  async function reset() {
    setSaving(true);
    try {
      const fresh = await qualityRequest<typeof config>("config", query, {});
      setBase(fresh);
      setDraft(fresh.desired);
      setError("");
      reload();
    } catch {
      setError("loadError");
    } finally {
      setSaving(false);
    }
  }
  return (
    <SidePanel
      open
      width="lg"
      onClose={() => {
        if (!saving) onClose();
      }}
      title={t("settings")}
      subtitle={t("gatewayAck", { ack: config.ack_status })}
      footerActions={
        <div className="w-full space-y-2.5">
          {(isDemo || locked || conflict || error || invalid) && (
            <div className="flex items-start gap-2 rounded-md border border-warning/30 bg-warning-soft/80 px-3 py-2 text-xs text-warning">
              <AlertTriangle
                className="mt-0.5 size-3.5 shrink-0"
                aria-hidden="true"
              />
              <p role="alert" className="leading-relaxed">
                {isDemo
                  ? tDemo("qualityReadOnly")
                  : t(
                      locked
                        ? status.gateway_id
                          ? "local"
                          : "notEnrolled"
                        : conflict
                          ? "conflict"
                          : error || "confirmRequired",
                    )}
              </p>
            </div>
          )}
          <div className="flex justify-end gap-2">
            <Button variant="outline" disabled={saving} onClick={onClose}>
              {a("cancel")}
            </Button>
            {conflict && !isDemo ? (
              <Button disabled={saving} onClick={reset}>
                {t("reload")}
              </Button>
            ) : (
              <Button
                type="submit"
                form="quality-settings"
                disabled={isDemo || saving || locked || invalid}
              >
                {a("saveChanges")}
              </Button>
            )}
          </div>
        </div>
      }
    >
      <form
        id="quality-settings"
        onSubmit={(e) => {
          e.preventDefault();
          if (!isDemo && !saving && !locked && !conflict && !invalid)
            void save();
        }}
      >
        <fieldset className="min-w-0 space-y-5 text-xs">
          {config.reasons.length > 0 && (
            <div className="flex items-start gap-2 rounded-md border border-warning/30 bg-warning-soft/80 px-3 py-2 text-warning">
              <AlertTriangle
                className="mt-0.5 size-3.5 shrink-0"
                aria-hidden="true"
              />
              <p className="break-words">{config.reasons.join(" · ")}</p>
            </div>
          )}
          <section className="overflow-hidden rounded-lg border border-border bg-surface">
            <div className="grid grid-cols-[minmax(0,1fr)_4.5rem_4.5rem] items-center bg-surface-subtle/80 px-3.5 py-2.5 text-center text-[10px] font-semibold uppercase tracking-wider text-foreground-muted">
              <h3 className="text-left text-xs font-semibold normal-case tracking-tight text-foreground">
                {t("monitoringOptions")}
              </h3>
              <div className="flex justify-center">
                <FieldLabel field="desired" />
              </div>
              <span>{t("effective")}</span>
            </div>
            {switches.map((key) => {
              const pro =
                [
                  "deep_enabled",
                  "retransmission_enabled",
                  "congestion_enabled",
                ].includes(key) && !status.pro;
              const effective = config.effective?.[key];
              return (
                <div
                  key={key}
                  className="grid grid-cols-[minmax(0,1fr)_4.5rem_4.5rem] items-center border-t border-border px-3.5 py-2.5 transition-colors hover:bg-surface-hover/40"
                >
                  <div className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5">
                    <FieldLabel field={key} />
                    {pro && (
                      <span className="rounded border border-purple/25 bg-purple-soft px-1.5 py-0.5 text-[10px] font-semibold text-purple">
                        · Pro
                      </span>
                    )}
                  </div>
                  <Switch
                    className="justify-self-center"
                    aria-label={t(key)}
                    checked={draft[key]}
                    disabled={readOnly || pro}
                    onCheckedChange={(checked) =>
                      setDraft({ ...draft, [key]: checked })
                    }
                  />
                  <span
                    className={
                      effective
                        ? "inline-flex items-center gap-1 justify-self-center rounded border border-success/20 bg-success-soft px-2 py-0.5 text-[11px] font-medium text-success"
                        : "justify-self-center text-[11px] text-foreground-muted"
                    }
                  >
                    {effective && (
                      <span
                        className="size-1.5 rounded-full bg-success"
                        aria-hidden="true"
                      />
                    )}
                    {effective == null ? "—" : t(effective ? "on" : "off")}
                  </span>
                </div>
              );
            })}
          </section>
          <section className="space-y-3 rounded-lg border border-border bg-surface-subtle/30 p-3.5">
            <h3 className="text-xs font-semibold tracking-tight text-foreground">
              {t("capacity")}
            </h3>
            <div className="grid grid-cols-1 items-end gap-3 sm:grid-cols-2">
              {(["upload_bps", "download_bps"] as const).map((key) => (
                <CapacityInput
                  key={key + "-" + base.desired[key]}
                  field={key}
                  value={draft[key]}
                  effective={config.effective?.[key]}
                  disabled={readOnly || !status.pro}
                  onChange={(bps) => setDraft({ ...draft, [key]: bps })}
                />
              ))}
            </div>
          </section>
          <div className="space-y-1 border-t border-border pt-4">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-sm font-semibold">{t("targets")}</h3>
              <Button size="sm" disabled={readOnly} onClick={() => addTarget()}>
                <Plus />
                {t("add")}
              </Button>
            </div>
            <p className="leading-relaxed text-foreground-muted">
              {t("consent")}
            </p>
            {draft.targets.some((target) =>
              automaticTargetKind(target.host),
            ) && (
              <p className="leading-relaxed text-foreground-muted">
                {t("automaticPolicyHelp")}
              </p>
            )}
          </div>
          <div className="flex flex-wrap gap-2">
            {targetPresets.map((input) => {
              const preset = automaticTargetKind(input.host);
              return (
                <Button
                  key={`${input.method}-${input.host}`}
                  disabled={readOnly}
                  variant="outline"
                  size="sm"
                  onClick={() => addTarget(input)}
                >
                  {preset
                    ? t("addAutomaticPreset", { name: t(preset) })
                    : t("preset", { host: input.label ?? input.host })}
                </Button>
              );
            })}
          </div>
          <details className="rounded-lg border border-border p-3">
            <summary className="cursor-pointer font-medium">
              {t("effective")} · {t("targets")}
              {config.effective?.targets?.length
                ? ` (${config.effective.targets.length})`
                : ""}
            </summary>
            {config.effective?.targets?.length ? (
              <div className="mt-2.5 divide-y divide-border rounded-md border border-border bg-surface-subtle/40">
                {config.effective.targets.map((target) => {
                  const preset = automaticTargetKind(target.host);
                  return (
                    <div
                      key={target.id}
                      className="flex flex-wrap items-center justify-between gap-2 px-2.5 py-2 text-xs"
                    >
                      <div className="min-w-0">
                        <div className="truncate font-medium text-foreground">
                          {target.label && target.label !== target.host
                            ? target.label
                            : preset
                              ? t(preset)
                              : target.host}
                        </div>
                        <div className="truncate text-[11px] text-foreground-muted">
                          {preset
                            ? t("automaticTarget", { name: t(preset) })
                            : formatTargetEndpoint(target)}{" "}
                          · {target.path || t("defaultRoute")}
                        </div>
                      </div>
                      <div className="flex shrink-0 items-center gap-1.5">
                        <span className="rounded border border-border bg-surface px-1.5 py-0.5 text-[11px] text-foreground-secondary">
                          {target.method.toUpperCase()}
                        </span>
                        <span className="rounded border border-border bg-surface px-1.5 py-0.5 text-[11px] text-foreground-muted">
                          {target.family.toUpperCase()}
                        </span>
                        <span
                          className={
                            target.enabled
                              ? "rounded bg-success-soft px-1.5 py-0.5 text-[11px] text-success"
                              : "rounded bg-surface-subtle px-1.5 py-0.5 text-[11px] text-foreground-muted"
                          }
                        >
                          {t(target.enabled ? "on" : "off")}
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            ) : (
              <p className="mt-2 text-foreground-muted">—</p>
            )}
          </details>
          {draft.targets.map((target, i) => {
            const preset = automaticTargetKind(target.host);
            const label =
              preset && target.label === target.host ? t(preset) : target.label;
            return (
              <div
                key={target.id}
                id={`target-${target.id}`}
                className="scroll-my-3 space-y-3 rounded-lg border border-border p-3"
              >
                <div className="-mx-3 -mt-3 flex rounded-t-lg items-center justify-between gap-2 border-b border-border bg-surface-subtle px-3 py-2">
                  <div className="flex min-w-0 items-center gap-2">
                    <Switch
                      aria-label={t("targetEnabled", {
                        name: label || String(i + 1),
                      })}
                      disabled={readOnly}
                      checked={target.enabled}
                      onCheckedChange={(enabled) => update(i, { enabled })}
                    />
                    <Crosshair className="size-3.5 shrink-0 text-foreground-muted" />
                    <span className="truncate font-medium">
                      {label || t("targetNumber", { number: i + 1 })}
                    </span>
                    <SettingHelp
                      field="targetEnabled"
                      name={t("targetEnabled", {
                        name: label || String(i + 1),
                      })}
                    />
                  </div>
                  <Button
                    disabled={readOnly}
                    variant="ghost"
                    className="text-destructive"
                    size="xs"
                    onClick={() =>
                      setDraft({
                        ...draft,
                        targets: draft.targets.filter(
                          (item) => item !== target,
                        ),
                      })
                    }
                  >
                    <Trash2 />
                    {t("remove")}
                  </Button>
                </div>
                <div className="grid grid-cols-2 items-end gap-3">
                  {preset && (
                    <div className="col-span-2 space-y-1 rounded-md bg-surface-subtle p-2">
                      <p className="font-medium">
                        {t("automaticTarget", { name: t(preset) })}
                      </p>
                      <p className="text-foreground-muted">
                        {t(
                          preset === "gatewayPreset"
                            ? "automaticGatewayHelp"
                            : "automaticDnsHelp",
                        )}
                      </p>
                    </div>
                  )}
                  {(["label", "host", "path"] as const)
                    .filter((key) => !preset || key !== "host")
                    .map((key) => (
                      <div key={key} className="min-w-0">
                        <FieldLabel field={key} id={target.id + "-" + key} />
                        <Input
                          id={target.id + "-" + key}
                          disabled={readOnly}
                          required={key !== "path"}
                          value={key === "label" ? label : (target[key] ?? "")}
                          onChange={(e) =>
                            update(i, {
                              [key]:
                                e.target.value || (key === "path" ? null : ""),
                            })
                          }
                        />
                      </div>
                    ))}
                  {(["family", "method"] as const).map((key) => (
                    <div key={key} className="min-w-0">
                      <FieldLabel field={key} />
                      <Select
                        className="block w-full"
                        disabled={readOnly || (key === "method" && !!preset)}
                        value={target[key]}
                        onValueChange={(value) => {
                          if (key === "family") {
                            update(i, { family: value as Target["family"] });
                            return;
                          }
                          const method = value as Target["method"];
                          update(i, {
                            method,
                            port: ports[method],
                            interval_seconds: method === "icmp" ? 5 : 30,
                          });
                        }}
                      >
                        <SelectTrigger
                          className="w-full"
                          aria-label={t(key)}
                          onKeyDown={(event) => {
                            if (
                              event.key === "Escape" &&
                              event.currentTarget.getAttribute(
                                "aria-expanded",
                              ) === "true"
                            ) {
                              event.preventDefault();
                            }
                          }}
                        >
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          {(key === "method" ? methods : ["ipv4", "ipv6"]).map(
                            (v) => (
                              <SelectItem value={v} key={v}>
                                {v.toUpperCase()}
                              </SelectItem>
                            ),
                          )}
                        </SelectContent>
                      </Select>
                    </div>
                  ))}
                  {(["port", "interval_seconds", "timeout_ms"] as const).map(
                    (key) => (
                      <div key={key} className="min-w-0">
                        <FieldLabel field={key} id={target.id + "-" + key} />
                        <Input
                          required
                          id={target.id + "-" + key}
                          disabled={
                            readOnly ||
                            (key === "port" &&
                              (target.method === "icmp" || !!preset))
                          }
                          type="number"
                          min={
                            key === "interval_seconds" &&
                            target.method === "icmp"
                              ? 2
                              : limits[key].min
                          }
                          max={limits[key].max}
                          value={target[key] || ""}
                          onChange={(e) =>
                            update(i, { [key]: Number(e.target.value) })
                          }
                        />
                      </div>
                    ),
                  )}
                </div>
                <div
                  className={
                    target.enabled && !target.confirmed
                      ? "-mx-3 -mb-3 flex items-center rounded-b-lg border-t border-warning/25 bg-warning-soft/50 px-3 py-2.5"
                      : "flex items-center border-t border-border pt-2.5"
                  }
                >
                  <label className="flex cursor-pointer items-center gap-2 font-medium text-foreground">
                    <input
                      disabled={readOnly}
                      className="accent-accent"
                      type="checkbox"
                      checked={target.confirmed}
                      onChange={(e) =>
                        update(i, { confirmed: e.target.checked })
                      }
                    />
                    {t("confirm")}
                  </label>
                  <SettingHelp field="confirm" />
                </div>
              </div>
            );
          })}
        </fieldset>
      </form>
    </SidePanel>
  );
}
