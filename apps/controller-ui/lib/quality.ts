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
  revision: number;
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
export type Summary = Record<Metric, number | null> &
  Partial<Record<(typeof percentiles)[number], number | null>> & {
    phase_ms?: Partial<Record<(typeof phases)[number], number | null>> | null;
    sample_count?: number;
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
  rx_bps: number | null;
  tx_bps: number | null;
  drops: number | null;
  backlog_bytes: number | null;
  qlen?: number | null;
  qdiscs?: string[];
};

const INTERFACE_ENTITY_RE = /^(\d+)-(\d+)-([^-]*)-(\d+)-(\d+)$/;

/**
 * Merges raw agent interface rows (which split link counters and qdisc counters
 * and increment generation on restarts, e.g. `13-1--0-0` + `13-1-noqueue-0-4294967295`)
 * into a single coherent row per interface. Non-composite IDs are kept as-is.
 */
export function aggregateInterfaceRows(rows: Row[]): Row[] {
  const result: Row[] = [];
  const groups = new Map<
    string,
    {
      base: Row;
      rxSum: number;
      rxCount: number;
      txSum: number;
      txCount: number;
      drops: number | null;
      backlog: number | null;
      qlen: number | null;
      latestGen: number;
      qdiscsByGen: Map<number, Set<string>>;
    }
  >();

  for (const row of rows) {
    const match = INTERFACE_ENTITY_RE.exec(row.id);
    if (!match) {
      result.push(row);
      continue;
    }
    const [, ifindex, genStr, qdiscKind] = match;
    const gen = Number(genStr);
    const name = row.path || `if-${ifindex}`;
    const key = row.path ? `path:${row.path}` : `ifindex:${ifindex}`;
    let group = groups.get(key);
    if (!group) {
      group = {
        base: {
          ...row,
          id: name,
          label: name,
          path: row.path || name,
        },
        rxSum: 0,
        rxCount: 0,
        txSum: 0,
        txCount: 0,
        drops: null,
        backlog: null,
        qlen: null,
        latestGen: gen,
        qdiscsByGen: new Map(),
      };
      groups.set(key, group);
    }
    if (gen > group.latestGen) group.latestGen = gen;
    if (qdiscKind) {
      let set = group.qdiscsByGen.get(gen);
      if (!set) {
        set = new Set();
        group.qdiscsByGen.set(gen, set);
      }
      set.add(qdiscKind);
    }
    if (row.rx_bps != null) {
      group.rxSum += row.rx_bps;
      group.rxCount += 1;
    }
    if (row.tx_bps != null) {
      group.txSum += row.tx_bps;
      group.txCount += 1;
    }
    if (row.drops != null) {
      group.drops = (group.drops ?? 0) + row.drops;
    }
    if (row.backlog_bytes != null) {
      group.backlog =
        group.backlog == null
          ? row.backlog_bytes
          : Math.max(group.backlog, row.backlog_bytes);
    }
    if (row.qlen != null) {
      group.qlen =
        group.qlen == null ? row.qlen : Math.max(group.qlen, row.qlen);
    }
  }

  for (const group of groups.values()) {
    const latestQdiscs = group.qdiscsByGen.get(group.latestGen);
    const allQdiscs = new Set<string>();
    if (latestQdiscs && latestQdiscs.size > 0) {
      for (const q of latestQdiscs) allQdiscs.add(q);
    } else {
      for (const set of group.qdiscsByGen.values()) {
        for (const q of set) allQdiscs.add(q);
      }
    }
    result.push({
      ...group.base,
      rx_bps: group.rxCount > 0 ? group.rxSum / group.rxCount : null,
      tx_bps: group.txCount > 0 ? group.txSum / group.txCount : null,
      drops: group.drops,
      backlog_bytes: group.backlog,
      qlen: group.qlen,
      qdiscs: Array.from(allQdiscs),
    });
  }

  return result;
}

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
}
export interface Scope {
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
  constructor(public status: number) {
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
  if (!response.ok) throw new QualityError(response.status);
  const payload: ApiEnvelope<T> = await response.json();
  if (
    payload.error ||
    payload.data === undefined ||
    (payload.data === null && resource !== "overview")
  )
    throw new QualityError(response.status);
  return payload.data;
}

const minutes = { "15m": 15, "1h": 60, "24h": 1440, "7d": 10080, "30d": 43200 };
export async function loadQuality(scope: Scope, signal: AbortSignal) {
  const { tab, range, from, to, ...filters } = scope;
  const end = range === "custom" ? Date.parse(to ?? "") : Date.now();
  const start =
    range === "custom" ? Date.parse(from ?? "") : end - minutes[range] * 60000;
  if (!(end > start && end - start <= 90 * 86400000))
    throw new QualityError(422);
  const status = await qualityRequest<Status>("status", new URLSearchParams(), {
    signal,
  });
  if (status.status === "unavailable") throw new QualityError(503);
  const gateway = new URLSearchParams({ gateway_id: status.gateway_id });
  const query = new URLSearchParams(gateway);
  query.set("from_ms", String(start));
  query.set("to_ms", String(end));
  for (const [key, value] of Object.entries(filters))
    if (value) query.set(key, String(value));
  const get = <T>(resource: string, params = query) =>
    qualityRequest<T>(resource, params, { signal });
  const config = await get<Config>("config", gateway);
  const { effective } = config;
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
  const [overview, series, rows, interfaces, events] = await Promise.all([
    summary ? get<Summary | null>("overview") : null,
    summary || (show && tab === "congestion")
      ? get<{ points: Point[]; step_ms?: number }>(
          tab === "congestion" ? "congestion" : "series",
        )
      : null,
    loadRows ? get<{ items: Row[]; has_more?: boolean }>(list) : null,
    tab === "overview" || (show && tab === "congestion")
      ? get<{ items: Row[]; has_more?: boolean }>("interfaces", interfaceQuery)
      : null,
    show && tab === "events"
      ? get<{ items: QualityEvent[]; next_cursor?: string | null }>("events")
      : null,
  ]);
  return {
    status,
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
