import type { ApiEnvelope } from "@/lib/network-types";
import type { TimeRangeValue } from "@/components/data/time-range-picker";

export const tabs = [
  "overview",
  "connectivity",
  "clients",
  "applications",
  "congestion",
  "events",
] as const;
export type Tab = (typeof tabs)[number];
export type Measurements = "active" | "passive" | "wan";
export const methods = ["icmp", "tcp", "dns", "https"] as const;
export interface Target {
  id: string;
  label: string;
  host: string;
  family: "ipv4" | "ipv6";
  method: (typeof methods)[number];
  port: number;
  path: string | null;
  interval_seconds: number;
  timeout_ms: number;
  enabled: boolean;
  confirmed: boolean;
}
export const switches = [
  "enabled",
  "passive_enabled",
  "active_enabled",
  "deep_enabled",
  "retransmission_enabled",
  "congestion_enabled",
] as const;
export type Desired = Record<(typeof switches)[number], boolean> & {
  upload_bps: number | null;
  download_bps: number | null;
  targets: Target[];
};
export interface Config {
  desired: Desired;
  effective: Desired | null;
  ack_status: string;
  reasons: string[];
}
interface Status {
  gateway_id: string;
  status: string;
  pro: boolean;
  reason_codes: string[];
  last_seen_ms: number | null;
  storage_bytes: number;
  physical_bytes?: number | null;
  wal_bytes?: number | null;
  retained_days?: number | null;
  sampling_level?: number | null;
  attribution_pending?: number | null;
  attribution_drops?: number | null;
  dropped_windows?: number | null;
  rule_lag_ms?: number | null;
}
export const metrics = [
  "latency_ms",
  "jitter_ms",
  "loss_pct",
  "availability_pct",
  "coverage_pct",
  "attempts",
] as const;
export type Metric = (typeof metrics)[number] | "successes" | "timeouts";
export const phases = ["dns", "connect", "tls", "ttfb", "total"] as const;
export const percentiles = [
  "latency_p50_ms",
  "latency_p95_ms",
  "latency_p99_ms",
] as const;
type ObservationSource = {
  interface_name?: string;
  id: string;
  method: string;
  family: string;
  path: string;
};
export function observationKey(source: ObservationSource) {
  return JSON.stringify([source.method, source.family, source.path, source.id]);
}
export type Summary = Record<Metric, number | null> &
  Partial<Record<(typeof percentiles)[number], number | null>> & {
    phase_ms?: Partial<Record<(typeof phases)[number], number | null>> | null;
    sample_count?: number;
    source_options?: ObservationSource[];
    source_status?: "empty" | "mixed" | "single";
  };
export type Point = Summary & { at_ms: number } & Partial<
    Record<
      "utilization_pct" | "backlog_bytes" | "drops" | "retransmission_pct",
      number | null
    >
  >;
export type Row = Summary & {
  id: string;
  label: string;
  method: string;
  family: string;
  path: string | null;
  kind?: string;
  handle?: number;
  parent?: number;
  rx_bps: number | null;
  tx_bps: number | null;
  drops: number | null;
  backlog_bytes: number | null;
  qlen?: number | null;
  results?: Record<string, number>;
};

export function buildTargetMap(config?: Config | null): Map<string, Target> {
  const map = new Map<string, Target>();
  for (const target of config?.desired.targets ?? []) {
    map.set(target.id, target);
  }
  for (const target of config?.effective?.targets ?? []) {
    map.set(target.id, target);
  }
  return map;
}

export function formatTargetEndpoint(target: Target): string {
  if (target.method === "icmp" || !target.port) return target.host;
  return target.host.includes(":")
    ? `[${target.host}]:${target.port}`
    : `${target.host}:${target.port}`;
}
export function automaticTargetKind(host: string) {
  if (host === "upstream-gateway.invalid") return "gatewayPreset";
  if (host === "system-dns.invalid") return "dnsPreset";
}
export interface QualityEvent {
  id: string;
  kind: string;
  state: string;
  confidence: string | number;
  started_at_ms: number;
  ended_at_ms: number | null;
  evidence: unknown;
  contributors: unknown;
  contributor_scope?: string;
  updated_at_ms?: number;
  path?: string;
  family?: string;
  direction?: string;
}
export interface Scope {
  measurements?: Measurements;
  page?: number;
  cursor?: string;
  tab: Tab;
  range: TimeRangeValue;
  from?: string;
  to?: string;
  target_id?: string;
  method?: string;
  client_id?: number;
  application_id?: string;
}
export class QualityError extends Error {
  constructor(
    public status: number,
    public code?: string,
  ) {
    super(String(status));
  }
}
export async function qualityRequest<T>(
  resource: string,
  query: URLSearchParams,
  init: RequestInit,
): Promise<T> {
  const response = await fetch(`/api/quality/${resource}?${query}`, {
    cache: "no-store",
    ...init,
  });
  if (!response.ok) {
    const failure = await response.json().catch(() => null);
    throw new QualityError(response.status, failure?.code ?? failure?.error);
  }
  const payload: ApiEnvelope<T> = await response.json();
  if (
    payload.error ||
    payload.data === undefined ||
    (payload.data === null && resource !== "overview")
  )
    throw new QualityError(response.status);
  return payload.data;
}

export function targetPreferenceKey(user: string, gateway: string, tab: Tab) {
  return "netqmon.quality.target:" + JSON.stringify([user, gateway, tab]);
}

export function readTargetPreference(key: string) {
  try {
    return localStorage.getItem(key) ?? "";
  } catch {
    return "";
  }
}

export interface CachedGateway {
  status: Status;
  config: Config;
  fetchedAt: number;
}

const minutes = { "15m": 15, "1h": 60, "24h": 1440, "7d": 10080, "30d": 43200 };
export async function loadQuality(
  scope: Scope,
  signal: AbortSignal,
  preferredSource = "",
  defaultUser?: string,
  cachedGateway?: CachedGateway,
) {
  const { tab, range, from, to, measurements: requested, ...filters } = scope;
  let measurements = requested;
  const end = range === "custom" ? Date.parse(to ?? "") : Date.now();
  const start =
    range === "custom" ? Date.parse(from ?? "") : end - minutes[range] * 60000;
  if (!(end > start && end - start <= 90 * 86400000))
    throw new QualityError(422);
  let status: Status;
  let config: Config;
  if (cachedGateway) {
    status = cachedGateway.status;
    config = cachedGateway.config;
  } else {
    const empty = new URLSearchParams();
    const [fetchedStatus, fetchedConfig] = await Promise.all([
      qualityRequest<Status>("status", empty, { signal }),
      qualityRequest<Config>("config", empty, { signal }).catch(() => null),
    ]);
    if (fetchedStatus.status === "unavailable") throw new QualityError(503);
    status = fetchedStatus;
    config =
      fetchedConfig ??
      (await qualityRequest<Config>(
        "config",
        new URLSearchParams({ gateway_id: status.gateway_id }),
        { signal },
      ));
  }
  if (status.status === "unavailable") throw new QualityError(503);
  const gateway = new URLSearchParams({ gateway_id: status.gateway_id });
  const query = new URLSearchParams(gateway);
  query.set("from_ms", String(start));
  query.set("to_ms", String(end));
  const get = <T>(resource: string, params = query) =>
    qualityRequest<T>(resource, params, { signal });
  const { effective } = config;
  // Resolve the preference against the current gateway before fetching metrics.
  let defaultTarget = "";
  if (
    defaultUser !== undefined &&
    (tab === "overview" || tab === "connectivity" || tab === "congestion")
  ) {
    const saved = readTargetPreference(
      targetPreferenceKey(defaultUser, status.gateway_id, tab),
    );
    if (saved && buildTargetMap(config).has(saved)) {
      defaultTarget = saved;
      measurements = "active";
      filters.target_id = saved;
      filters.method = "";
    }
  }
  for (const [key, value] of Object.entries(filters))
    if (value) query.set(key, String(value));
  const deep = tab === "applications" || !!scope.client_id;
  const restricted = deep || tab === "congestion" || tab === "events";
  const locked = restricted && !status.pro;
  const hasActiveTarget =
    effective?.active_enabled &&
    effective.targets?.some((target) => target.enabled && target.confirmed);
  const disabled =
    restricted &&
    !locked &&
    (!effective?.enabled ||
      (deep
        ? !effective.deep_enabled
        : !effective.congestion_enabled || !hasActiveTarget));
  const show = !locked && !disabled;
  const summary =
    show &&
    (tab === "overview" ||
      tab === "connectivity" ||
      !!scope.client_id ||
      !!scope.application_id);
  const list = tab === "connectivity" ? "targets" : tab;
  const loadRows =
    list === "clients"
      ? !scope.client_id || !show
      : show &&
        !scope.application_id &&
        (list === "targets" || list === "applications");
  const interfaceQuery = new URLSearchParams(query);
  interfaceQuery.delete("method");
  interfaceQuery.delete("target_id");
  interfaceQuery.set("group_by", "path");
  const listQuery = new URLSearchParams(query);
  const summaryQuery = new URLSearchParams(query);
  if (measurements) summaryQuery.set("measurements", measurements);
  if (list === "clients" || list === "applications")
    listQuery.set("group_by", "id");
  // Choose a single observed source before requesting either chart or totals.
  // Current settings may describe a different endpoint than historical data.
  const active = show && measurements === "active";
  const probes = new URLSearchParams(query);
  probes.set("group_by", "latest");
  if (tab !== "connectivity") probes.delete("page");
  const needInterfaces = tab === "overview" || (show && tab === "congestion");
  const interfacesPromise = needInterfaces
    ? get<{ items: Row[]; has_more?: boolean }>("interfaces", interfaceQuery)
    : Promise.resolve(null);
  const speculativeSeries =
    summary && !active && !preferredSource
      ? get<{ points: Point[]; step_ms?: number }>("series", summaryQuery)
      : null;
  const [targets, initial] = await Promise.all([
    active
      ? get<{ items: Row[]; has_more?: boolean }>("targets", probes)
      : Promise.resolve(null),
    summary && !active
      ? get<Summary | null>("overview", summaryQuery)
      : Promise.resolve(null),
  ]);
  const focus = targets?.items.find(
    (row) =>
      (!filters.target_id || row.id === filters.target_id) &&
      (!filters.method || row.method === filters.method),
  );
  if (focus) {
    summaryQuery.set("target_id", focus.id);
    summaryQuery.set("method", focus.method);
    summaryQuery.set("family", focus.family);
    summaryQuery.set("path", focus.path ?? "");
  }
  // A mixed passive or WAN window can span IP families, interfaces or DNS scopes.
  // Resolve it once for the whole period so the chart never switches mid-line.
  const sources = initial?.source_options ?? [];
  const selectedSource =
    sources.find((item) => observationKey(item) === preferredSource) ??
    sources[0];
  if (selectedSource) {
    for (const field of ["method", "family", "path", "id"] as const)
      summaryQuery.set(field, selectedSource[field]);
  }
  const [overview, series, rows, interfaces, events] = await Promise.all([
    summary && (active || selectedSource)
      ? get<Summary | null>("overview", summaryQuery)
      : initial,
    summary || (show && tab === "congestion")
      ? speculativeSeries && !selectedSource
        ? speculativeSeries
        : get<{ points: Point[]; step_ms?: number }>(
            tab === "congestion" ? "congestion" : "series",
            summaryQuery,
          )
      : null,
    list === "targets"
      ? targets
      : loadRows
        ? get<{ items: Row[]; has_more?: boolean }>(list, listQuery)
        : null,
    interfacesPromise,
    show && tab === "events"
      ? get<{ items: QualityEvent[]; next_cursor?: string | null }>("events")
      : null,
  ]);
  return {
    status,
    defaultTarget,
    focus,
    sources,
    selectedSource,
    observedTargets: targets?.items ?? [],
    config,
    locked,
    disabled,
    overview:
      overview ??
      rows?.items.find(
        (row) => scope.client_id && String(row.id) === String(scope.client_id),
      ) ??
      null,
    points: series?.points ?? [],
    step: series?.step_ms ?? end - start,
    rows: rows?.items ?? [],
    interfaces: interfaces?.items ?? [],
    events: events?.items ?? [],
    nextCursor: events?.next_cursor ?? undefined,
    hasMore: !!(rows?.has_more || interfaces?.has_more || events?.next_cursor),
    start,
    end,
  };
}
export type QualityData = Awaited<ReturnType<typeof loadQuality>>;
