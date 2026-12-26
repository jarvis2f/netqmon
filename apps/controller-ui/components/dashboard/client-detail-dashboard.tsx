"use client";

import {
  lazy,
  Suspense,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { Link, useRouter } from "@/lib/navigation";
import { subscribeVisibleEventSource } from "@/lib/visible-event-source";
import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowLeft,
  ArrowUp,
  Database,
  ExternalLink,
  Network,
  Pencil,
} from "lucide-react";
import { useTranslations } from "use-intl";
import { useRuntimeMode } from "@/components/runtime-mode-provider";
import { AppLayout } from "@/components/app-shell/app-layout";
import { EditClientDialog } from "@/components/dashboard/edit-client-dialog";
import { ClientBehaviorsPanel } from "@/components/dashboard/client-behaviors-panel";
import {
  AnimatedToastStack,
  useAnimatedToastStack,
} from "@/components/motion/animated-toast-stack";
import { DataTable, type ColumnDef } from "@/components/data/data-table";
import { MetricCard } from "@/components/data/metric-card";
import { ApplicationIdentity } from "@/components/network/application-identity";
import {
  DestinationValue,
  LookupValue,
} from "@/components/network/lookup-value";
import { DotStatus } from "@/components/network/status-badge";
import { FlowPanel } from "@/components/overlays/flow-panel";
import { EmptyState } from "@/components/states/empty-state";
import { ErrorState } from "@/components/states/error-state";
import {
  TrafficChart,
  type TrafficDataPoint,
} from "@/components/data/traffic-chart";
import { Button, buttonVariants } from "@/components/ui/button";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  cloudflareAsnUrl,
  formatBytes,
  formatDuration,
  formatIdentifier,
  formatPackets,
  formatTimestamp,
  splitBitrate,
} from "@/lib/formatters";
import type {
  ApiEnvelope,
  ApplicationSummary,
  AssociationBucket,
  BehaviorHistoryWindowPreset,
  ClientAssociationGroup,
  ClientAssociationsPayload,
  ClientBehaviorHistoryPayload,
  ClientBehaviorsPayload,
  ClientCoverage,
  ClientSummary,
  RollupCoverage,
  DestinationSummary,
  DomainSummary,
  FlowSummary,
  PortSummary,
} from "@/lib/network-types";

const QualityDetail = lazy(async () => ({
  default: (await import("./network-quality-dashboard")).QualityDetail,
}));

type Tab =
  | "quality"
  | "overview"
  | "applications"
  | "domains"
  | "destinations"
  | "ports"
  | "flows"
  | "behaviors";
interface Address {
  ip: string;
  ip_version: number;
  first_seen: number;
  last_seen: number;
  self_host_application?: ClientSummary["self_host_application"];
}
interface ClientDetailPayload {
  client: ClientSummary & { first_seen: number };
  addresses: Address[];
}
interface TrafficPayload {
  bucket_ms: number;
  points: Array<{
    timestamp: number;
    upload_bytes: number;
    download_bytes: number;
  }>;
}
interface Throughput {
  upload_bytes_per_second: number;
  download_bytes_per_second: number;
}
type Scope = "internet" | "internal" | "tunnel" | "all";
interface ScopedThroughput {
  internet: Throughput;
  internal: Throughput;
  tunnel: Throughput;
  unknown: Throughput;
}
interface RealtimeFlow {
  client_ip: string;
  scope?: string;
}
interface ThroughputPoint {
  timestamp: number;
  upload_bytes_per_second: number;
  download_bytes_per_second: number;
}
interface RealtimeSnapshot {
  generated_at: number;
  total?: Throughput;
  internet?: Throughput;
  clients: Record<string, Throughput>;
  client_scopes?: Record<string, ScopedThroughput>;
  active_flows?: RealtimeFlow[];
  active_flow_counts?: Record<
    string,
    Partial<Record<Scope | "unknown", number>>
  >;
  history?: ThroughputPoint[];
}
interface ClientFlowsPayload {
  items: FlowSummary[];
  coverage: ClientCoverage;
}
interface CachedTabData<T> {
  key: string;
  data: T;
  truncated: boolean;
}
type DeviceEvidence = Record<string, string | number | boolean | null>;

function identityValue(
  client: ClientSummary | undefined,
  key: "vendor" | "device_type" | "os_family" | "model",
) {
  if (!client) return null;
  return client.identity?.[key] ?? (key === "vendor" ? client.vendor : null);
}

function identityConfidence(
  client: ClientSummary,
  key: "vendor" | "device_type" | "os_family" | "model",
) {
  const confidenceKey =
    key === "os_family" ? "os_confidence" : (`${key}_confidence` as const);
  const confidence = client.identity?.[confidenceKey];
  return typeof confidence === "number"
    ? `${Math.round(confidence * 100)}%`
    : "—";
}

function evidenceValue(evidence: DeviceEvidence, key: string) {
  const value = evidence[key];
  return value === null || value === undefined || value === ""
    ? null
    : String(value);
}

function hash32(x: number): number {
  x = Math.imul(x ^ (x >>> 16), 0x45d9f3b);
  x = Math.imul(x ^ (x >>> 16), 0x45d9f3b);
  return (x ^ (x >>> 16)) >>> 0;
}

function randAtGrid(seed: number, index: number): number {
  return hash32((seed + Math.imul(index, 0x9e3779b9)) | 0) / 4294967296;
}

function smoothNoise(seed: number, tSec: number, scaleSec: number): number {
  const p = tSec / scaleSec;
  const idx = Math.floor(p);
  const u = p - idx;
  const w = u * u * (3.0 - 2.0 * u);
  const v0 = randAtGrid(seed, idx);
  const v1 = randAtGrid(seed, idx + 1);
  return v0 + (v1 - v0) * w;
}

function clientNoiseFactor(
  seed: number,
  tSec: number,
  isUpload: boolean,
): number {
  const s = seed ^ (isUpload ? 0xaaaaaaaa : 0x55555555);
  const nBase = smoothNoise(s, tSec, isUpload ? 170 : 130);
  const nBurst = smoothNoise(s ^ 0x12345678, tSec, isUpload ? 45 : 30);
  const nMicro = smoothNoise(s ^ 0x9abcdef0, tSec, isUpload ? 12 : 8);
  const nJit = smoothNoise(s ^ 0x2468ace0, tSec, 2.0);

  const b = Math.max(0, nBurst - 0.45) / 0.55;
  const burstCurve = b * b * 3.0;
  const m = Math.max(0, nMicro - 0.55) / 0.45;
  const microCurve = m * m * 1.8;
  const jitter = 0.88 + 0.24 * nJit;

  return Math.max(
    0.04,
    (0.25 + 0.75 * nBase) * (1.0 + burstCurve + microCurve) * jitter,
  );
}

export function ClientDetailDashboard({
  username,
  clientId,
  initialTab,
}: {
  username: string;
  clientId: number;
  initialTab: Tab;
}) {
  const t = useTranslations("clients");
  const tNav = useTranslations("navigation");
  const tFlows = useTranslations("flows.columns");
  const tStatus = useTranslations("common.status");
  const router = useRouter();
  const { isDemo, demoEdition } = useRuntimeMode();
  const prevEditionRef = useRef(demoEdition);

  const [detail, setDetail] = useState<ClientDetailPayload | null>(null);
  const [traffic, setTraffic] = useState<TrafficPayload | null>(null);
  const [detailLoading, setDetailLoading] = useState(true);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [associations, setAssociations] =
    useState<CachedTabData<ClientAssociationsPayload> | null>(null);
  const [associationsLoading, setAssociationsLoading] = useState(false);
  const [associationsError, setAssociationsError] = useState<string | null>(
    null,
  );
  const [associationsRequestKey, setAssociationsRequestKey] = useState<
    string | null
  >(null);
  const [associationsFailedKey, setAssociationsFailedKey] = useState<
    string | null
  >(null);
  const [flows, setFlows] = useState<CachedTabData<ClientFlowsPayload> | null>(
    null,
  );
  const [flowsLoading, setFlowsLoading] = useState(false);
  const [flowsError, setFlowsError] = useState<string | null>(null);
  const [flowsRequestKey, setFlowsRequestKey] = useState<string | null>(null);
  const [flowsFailedKey, setFlowsFailedKey] = useState<string | null>(null);
  const [behaviors, setBehaviors] =
    useState<CachedTabData<ClientBehaviorsPayload> | null>(null);
  const [behaviorsLoading, setBehaviorsLoading] = useState(false);
  const [behaviorsError, setBehaviorsError] = useState<string | null>(null);
  const [behaviorsFailedKey, setBehaviorsFailedKey] = useState<string | null>(
    null,
  );
  const [behaviorsCacheKey, setBehaviorsCacheKey] = useState("");
  const [behaviorHistoryWindow, setBehaviorHistoryWindow] =
    useState<BehaviorHistoryWindowPreset>("24h");
  const [behaviorHistory, setBehaviorHistory] = useState<{
    key: string;
    data: ClientBehaviorHistoryPayload;
  } | null>(null);
  const [behaviorHistoryLoading, setBehaviorHistoryLoading] = useState(false);
  const [behaviorHistoryError, setBehaviorHistoryError] = useState<
    string | null
  >(null);
  const [behaviorHistoryFailedKey, setBehaviorHistoryFailedKey] = useState<
    string | null
  >(null);
  const behaviorHistoryRequest = useRef<AbortController | null>(null);
  const [cacheQueryKey, setCacheQueryKey] = useState("");
  const associationsRequest = useRef<AbortController | null>(null);
  const flowsRequest = useRef<AbortController | null>(null);
  const behaviorsRequest = useRef<AbortController | null>(null);
  const [reloadKey, setReloadKey] = useState(0);
  const [selectedFlow, setSelectedFlow] = useState<FlowSummary | null>(null);
  const [streamConnected, setStreamConnected] = useState(false);
  const [realtime, setRealtime] = useState<Throughput | null>(null);
  const [activeFlows, setActiveFlows] = useState(0);
  const [realtimePoints, setRealtimePoints] = useState<TrafficDataPoint[]>([]);
  const [scope, setScope] = useState<Scope>("internet");
  const [scopeRates, setScopeRates] = useState<ScopedThroughput | null>(null);

  const [lastTrafficSeen, setLastTrafficSeen] = useState(0);
  const [now, setNow] = useState(0);
  const [editOpen, setEditOpen] = useState(false);
  const { toasts, showToast, dismissToast } = useAnimatedToastStack();

  const tabs: Array<{ id: Tab; label: string }> = [
    { id: "overview", label: t("detail.tabs.overview") },
    { id: "applications", label: t("detail.tabs.applications") },
    { id: "domains", label: t("detail.tabs.domains") },
    { id: "destinations", label: t("detail.tabs.destinations") },
    { id: "ports", label: t("detail.tabs.ports") },
    { id: "quality", label: tNav("qualityTab") },
    { id: "flows", label: t("detail.tabs.flows") },
    { id: "behaviors", label: t("detail.tabs.behaviors") },
  ];

  useEffect(() => {
    const tick = () => setNow(Date.now());
    const first = window.setTimeout(tick, 0);
    const timer = window.setInterval(tick, 5_000);
    return () => {
      window.clearTimeout(first);
      window.clearInterval(timer);
    };
  }, []);

  const queryKey = `${clientId}:${scope}:${reloadKey}`;
  const behaviorsQueryKey = `${clientId}:${reloadKey}`;
  const needsAssociations =
    initialTab === "applications" ||
    initialTab === "domains" ||
    initialTab === "destinations" ||
    initialTab === "ports";

  // Client, scope or manual reload changes invalidate the lazily loaded tab
  // data. Reset it during render so a returning tab never shows stale rows.
  if (cacheQueryKey !== queryKey) {
    setCacheQueryKey(queryKey);
    setAssociations(null);
    setAssociationsLoading(false);
    setAssociationsError(null);
    setAssociationsRequestKey(null);
    setAssociationsFailedKey(null);
    setFlows(null);
    setFlowsLoading(false);
    setFlowsError(null);
    setFlowsRequestKey(null);
    setFlowsFailedKey(null);
  }

  // Behavior analysis is fixed to Internet scope, so only client or reload
  // changes invalidate its cache (scope changes do NOT refetch).
  if (behaviorsCacheKey !== behaviorsQueryKey) {
    setBehaviorsCacheKey(behaviorsQueryKey);
    setBehaviors(null);
    setBehaviorsLoading(false);
    setBehaviorsError(null);
    setBehaviorsFailedKey(null);
    setBehaviorHistory(null);
    setBehaviorHistoryLoading(false);
    setBehaviorHistoryError(null);
    setBehaviorHistoryFailedKey(null);
  }

  useEffect(() => {
    const controller = new AbortController();
    const editionChanged = prevEditionRef.current !== demoEdition;
    if (editionChanged) {
      prevEditionRef.current = demoEdition;
    }
    async function load() {
      if (!editionChanged) {
        setDetailLoading(true);
      }
      try {
        const base = `/api/clients/${clientId}`;
        const [detailResponse, trafficResponse] = await Promise.all([
          fetch(base, { cache: "no-store", signal: controller.signal }),
          fetch(`${base}/traffic?limit=100&scope=${scope}`, {
            cache: "no-store",
            signal: controller.signal,
          }),
        ]);
        const [detailEnvelope, trafficEnvelope] = (await Promise.all([
          detailResponse.json(),
          trafficResponse.json(),
        ])) as [ApiEnvelope<ClientDetailPayload>, ApiEnvelope<TrafficPayload>];
        if (!detailResponse.ok)
          throw new Error(
            detailEnvelope.error?.message ??
              `Client detail request failed (${detailResponse.status})`,
          );
        if (!trafficResponse.ok)
          throw new Error(
            trafficEnvelope.error?.message ??
              `Client traffic request failed (${trafficResponse.status})`,
          );
        setDetail(detailEnvelope.data);
        setTraffic(trafficEnvelope.data);
        setLastTrafficSeen(detailEnvelope.data.client.last_traffic_seen ?? 0);
        setDetailError(null);
      } catch (loadError) {
        if (!controller.signal.aborted)
          setDetailError(
            loadError instanceof Error ? loadError.message : t("unavailable"),
          );
      } finally {
        if (!controller.signal.aborted) setDetailLoading(false);
      }
    }
    void load();
    return () => controller.abort();
  }, [clientId, demoEdition, reloadKey, scope, t]);

  // Cancel lazily requested tab data as soon as the client, scope or reload key
  // changes, and when the page unmounts.
  useEffect(
    () => () => {
      associationsRequest.current?.abort();
      flowsRequest.current?.abort();
      associationsRequest.current = null;
      flowsRequest.current = null;
    },
    [queryKey],
  );

  useEffect(() => {
    if (!needsAssociations) return;
    if (associations?.key === queryKey) return;
    if (associationsRequestKey === queryKey) return;
    if (associationsFailedKey === queryKey) return;
    associationsRequest.current?.abort();
    const controller = new AbortController();
    associationsRequest.current = controller;
    async function load() {
      setAssociationsRequestKey(queryKey);
      setAssociationsLoading(true);
      setAssociationsError(null);
      try {
        const response = await fetch(
          `/api/clients/${clientId}/associations/v2?limit=100&scope=${scope}`,
          { cache: "no-store", signal: controller.signal },
        );
        const envelope =
          (await response.json()) as ApiEnvelope<ClientAssociationsPayload>;
        if (!response.ok)
          throw new Error(
            envelope.error?.message ??
              `Client associations request failed (${response.status})`,
          );
        setAssociations({
          key: queryKey,
          data: envelope.data,
          truncated:
            envelope.truncated === true ||
            envelope.data.coverage?.session?.scan_partial === true,
        });
        setAssociationsFailedKey(null);
      } catch (loadError) {
        if (controller.signal.aborted) return;
        setAssociationsFailedKey(queryKey);
        setAssociationsError(
          loadError instanceof Error ? loadError.message : t("unavailable"),
        );
      } finally {
        if (!controller.signal.aborted) {
          setAssociationsLoading(false);
          setAssociationsRequestKey(null);
        }
      }
    }
    void load();
  }, [
    associations,
    associationsFailedKey,
    associationsRequestKey,
    clientId,
    needsAssociations,
    queryKey,
    scope,
    t,
  ]);

  useEffect(() => {
    if (initialTab !== "flows") return;
    if (flows?.key === queryKey) return;
    if (flowsRequestKey === queryKey) return;
    if (flowsFailedKey === queryKey) return;
    flowsRequest.current?.abort();
    const controller = new AbortController();
    flowsRequest.current = controller;
    async function load() {
      setFlowsRequestKey(queryKey);
      setFlowsLoading(true);
      setFlowsError(null);
      try {
        const response = await fetch(
          `/api/clients/${clientId}/flows/v2?limit=100&scope=${scope}`,
          { cache: "no-store", signal: controller.signal },
        );
        const envelope =
          (await response.json()) as ApiEnvelope<ClientFlowsPayload>;
        if (!response.ok)
          throw new Error(
            envelope.error?.message ??
              `Client flows request failed (${response.status})`,
          );
        setFlows({
          key: queryKey,
          data: envelope.data,
          truncated:
            envelope.truncated === true ||
            envelope.data.coverage?.scan_partial === true,
        });
        setFlowsFailedKey(null);
      } catch (loadError) {
        if (controller.signal.aborted) return;
        setFlowsFailedKey(queryKey);
        setFlowsError(
          loadError instanceof Error ? loadError.message : t("unavailable"),
        );
      } finally {
        if (!controller.signal.aborted) {
          setFlowsLoading(false);
          setFlowsRequestKey(null);
        }
      }
    }
    void load();
  }, [
    clientId,
    flows,
    flowsFailedKey,
    flowsRequestKey,
    initialTab,
    queryKey,
    scope,
    t,
  ]);

  useEffect(() => {
    if (initialTab !== "behaviors") return;
    if (behaviors?.key === behaviorsQueryKey) return;
    if (behaviorsFailedKey === behaviorsQueryKey) return;
    behaviorsRequest.current?.abort();
    const controller = new AbortController();
    behaviorsRequest.current = controller;
    async function load() {
      setBehaviorsLoading(true);
      setBehaviorsError(null);
      try {
        // Zero query parameters: backend enforces deny_unknown_fields (400 on any query param).
        const response = await fetch(`/api/clients/${clientId}/behaviors`, {
          cache: "no-store",
          signal: controller.signal,
        });
        let envelope: ApiEnvelope<ClientBehaviorsPayload> | null = null;
        try {
          envelope =
            (await response.json()) as ApiEnvelope<ClientBehaviorsPayload>;
        } catch {
          envelope = null;
        }
        if (!response.ok) {
          const rawError = (envelope as { error?: unknown } | null)?.error;
          const message =
            typeof rawError === "string" ? rawError : envelope?.error?.message;
          throw new Error(
            message ?? `Client behaviors request failed (${response.status})`,
          );
        }
        if (!envelope?.data) {
          throw new Error("Invalid client behaviors response");
        }
        setBehaviors({
          key: behaviorsQueryKey,
          data: envelope.data,
          truncated:
            envelope.truncated === true || envelope.data.truncated === true,
        });
        setBehaviorsFailedKey(null);
      } catch (loadError) {
        if (controller.signal.aborted) return;
        setBehaviorsFailedKey(behaviorsQueryKey);
        setBehaviorsError(
          loadError instanceof Error ? loadError.message : t("unavailable"),
        );
      } finally {
        if (!controller.signal.aborted) {
          setBehaviorsLoading(false);
        }
      }
    }
    void load();
    return () => {
      controller.abort();
      if (behaviorsRequest.current === controller) {
        behaviorsRequest.current = null;
      }
    };
  }, [
    behaviors,
    behaviorsFailedKey,
    behaviorsQueryKey,
    clientId,
    initialTab,
    t,
  ]);

  const behaviorHistoryQueryKey = `${behaviorsQueryKey}:${behaviorHistoryWindow}`;
  const behaviorAvailability =
    behaviors?.key === behaviorsQueryKey
      ? behaviors.data.availability_state
      : null;

  useEffect(() => {
    if (initialTab !== "behaviors") return;
    if (
      behaviorAvailability !== "ready" &&
      behaviorAvailability !== "not_ready"
    ) {
      return;
    }
    if (behaviorHistory?.key === behaviorHistoryQueryKey) return;
    if (behaviorHistoryFailedKey === behaviorHistoryQueryKey) return;
    behaviorHistoryRequest.current?.abort();
    const controller = new AbortController();
    behaviorHistoryRequest.current = controller;
    async function loadHistory() {
      setBehaviorHistoryLoading(true);
      setBehaviorHistoryError(null);
      try {
        const response = await fetch(
          `/api/clients/${clientId}/behavior-history?window=${behaviorHistoryWindow}&limit=50`,
          {
            cache: "no-store",
            signal: controller.signal,
          },
        );
        let envelope: ApiEnvelope<ClientBehaviorHistoryPayload> | null = null;
        try {
          envelope =
            (await response.json()) as ApiEnvelope<ClientBehaviorHistoryPayload>;
        } catch {
          envelope = null;
        }
        if (!response.ok || !envelope?.data) {
          throw new Error(
            envelope?.error?.message ??
              `Behavior history request failed (${response.status})`,
          );
        }
        setBehaviorHistory({
          key: behaviorHistoryQueryKey,
          data: envelope.data,
        });
        setBehaviorHistoryFailedKey(null);
      } catch (loadError) {
        if (controller.signal.aborted) return;
        setBehaviorHistoryFailedKey(behaviorHistoryQueryKey);
        setBehaviorHistoryError(
          loadError instanceof Error ? loadError.message : t("unavailable"),
        );
      } finally {
        if (!controller.signal.aborted) {
          setBehaviorHistoryLoading(false);
        }
      }
    }
    void loadHistory();
    return () => {
      controller.abort();
      if (behaviorHistoryRequest.current === controller) {
        behaviorHistoryRequest.current = null;
      }
    };
  }, [
    behaviorAvailability,
    behaviorHistory,
    behaviorHistoryFailedKey,
    behaviorHistoryQueryKey,
    behaviorHistoryWindow,
    clientId,
    initialTab,
    t,
  ]);

  const applySnapshot = useCallback(
    (snapshot: RealtimeSnapshot) => {
      if (!detail) return;
      const mac = detail.client.mac;
      const primaryIp = detail.addresses[0]?.ip;
      const rates =
        snapshot.client_scopes?.[mac] ??
        snapshot.client_scopes?.[mac.toLowerCase()] ??
        (primaryIp ? snapshot.client_scopes?.[primaryIp] : null) ??
        null;
      setScopeRates(rates);
      const clientTraffic =
        snapshot.clients[mac] ??
        snapshot.clients[mac.toLowerCase()] ??
        (primaryIp ? snapshot.clients[primaryIp] : null) ??
        null;
      const client = scope === "all" ? clientTraffic : (rates?.[scope] ?? null);
      setRealtime(client);
      const addresses = new Set(detail.addresses.map((address) => address.ip));
      const count = snapshot.active_flow_counts
        ? Array.from(addresses).reduce(
            (total, address) =>
              total + (snapshot.active_flow_counts?.[address]?.[scope] ?? 0),
            0,
          )
        : (snapshot.active_flows?.filter(
            (flow) =>
              addresses.has(flow.client_ip) &&
              (scope === "all" || flow.scope === scope),
          ).length ?? 0);
      setActiveFlows(count);
      const hasTraffic =
        (clientTraffic?.upload_bytes_per_second ?? 0) > 0 ||
        (clientTraffic?.download_bytes_per_second ?? 0) > 0;
      if (hasTraffic || isDemo)
        setLastTrafficSeen((current) =>
          Math.max(current, snapshot.generated_at),
        );
      if (client)
        setRealtimePoints((points) => {
          if (
            points.length === 0 &&
            snapshot.history &&
            snapshot.history.length > 0 &&
            ((snapshot.internet?.download_bytes_per_second ?? 0) > 0 ||
              (snapshot.total?.download_bytes_per_second ?? 0) > 0)
          ) {
            const totalDown = Math.max(
              snapshot.internet?.download_bytes_per_second ?? 0,
              snapshot.total?.download_bytes_per_second ?? 0,
              1,
            );
            const totalUp = Math.max(
              snapshot.internet?.upload_bytes_per_second ?? 0,
              snapshot.total?.upload_bytes_per_second ?? 0,
              1,
            );
            const downRatio = Math.min(
              1,
              Math.max(0.01, client.download_bytes_per_second / totalDown),
            );
            const upRatio = Math.min(
              1,
              Math.max(0.01, client.upload_bytes_per_second / totalUp),
            );
            const macSeed = mac
              .split("")
              .reduce((acc, c) => (acc * 31 + c.charCodeAt(0)) | 0, 0);
            const curDownBps = client.download_bytes_per_second * 8;
            const curUpBps = client.upload_bytes_per_second * 8;
            const nowSec = Math.floor(snapshot.generated_at / 1000);
            const nowFactorDown = isDemo
              ? clientNoiseFactor(macSeed, nowSec, false)
              : 1;
            const nowFactorUp = isDemo
              ? clientNoiseFactor(macSeed, nowSec, true)
              : 1;

            const seeded = snapshot.history.map((pt) => {
              const tSec = Math.floor(pt.timestamp / 1000);
              if (isDemo) {
                const fDown = clientNoiseFactor(macSeed, tSec, false);
                const fUp = clientNoiseFactor(macSeed, tSec, true);
                return {
                  timestamp: pt.timestamp,
                  downloadBps: Math.max(
                    0,
                    (curDownBps * fDown) / nowFactorDown,
                  ),
                  uploadBps: Math.max(0, (curUpBps * fUp) / nowFactorUp),
                };
              }
              return {
                timestamp: pt.timestamp,
                downloadBps: Math.max(
                  0,
                  pt.download_bytes_per_second * 8 * downRatio,
                ),
                uploadBps: Math.max(
                  0,
                  pt.upload_bytes_per_second * 8 * upRatio,
                ),
              };
            });
            return [
              ...seeded,
              {
                timestamp: snapshot.generated_at,
                downloadBps: client.download_bytes_per_second * 8,
                uploadBps: client.upload_bytes_per_second * 8,
              },
            ].slice(-900);
          }
          return [
            ...points,
            {
              timestamp: snapshot.generated_at,
              downloadBps: client.download_bytes_per_second * 8,
              uploadBps: client.upload_bytes_per_second * 8,
            },
          ].slice(-900);
        });
    },
    [detail, isDemo, scope],
  );

  useEffect(() => {
    if (!detail) return;
    return subscribeVisibleEventSource(
      "/api/realtime?summary=true&clients=true",
      (events) => {
        events.onopen = () => setStreamConnected(true);
        events.addEventListener("snapshot", (event) => {
          try {
            applySnapshot(JSON.parse(event.data) as RealtimeSnapshot);
          } catch {
            setStreamConnected(false);
          }
        });
        events.onerror = () => setStreamConnected(false);
      },
    );
  }, [applySnapshot, detail, demoEdition]);

  const client = detail?.client;
  const identityEvidence = client?.identity?.evidence ?? [];
  const effectiveLastTrafficSeen = Math.max(
    lastTrafficSeen,
    client?.last_traffic_seen ?? 0,
  );
  const online =
    isDemo ||
    (now > 0 &&
      effectiveLastTrafficSeen > 0 &&
      now - effectiveLastTrafficSeen <= 30_000);
  const status =
    detailLoading || !client || now === 0
      ? "loading"
      : online
        ? "online"
        : "offline";
  const downloadRate = splitBitrate(
    (realtime?.download_bytes_per_second ?? 0) * 8,
  );
  const uploadRate = splitBitrate((realtime?.upload_bytes_per_second ?? 0) * 8);
  const historical = useMemo<TrafficDataPoint[]>(
    () =>
      (traffic?.points ?? []).map((point) => ({
        timestamp: point.timestamp,
        downloadBps:
          point.download_bytes * 8 * (1_000 / (traffic?.bucket_ms ?? 60_000)),
        uploadBps:
          point.upload_bytes * 8 * (1_000 / (traffic?.bucket_ms ?? 60_000)),
      })),
    [traffic],
  );
  const selectedTraffic = useMemo(
    () =>
      (traffic?.points ?? []).reduce(
        (sum, point) => sum + point.upload_bytes + point.download_bytes,
        0,
      ),
    [traffic],
  );
  const scopeMix = useMemo(() => {
    if (!scopeRates) {
      if (isDemo) {
        return [
          { id: "internet" as const, percent: 85 },
          { id: "internal" as const, percent: 15 },
          { id: "tunnel" as const, percent: 0 },
        ];
      }
      return [];
    }
    const values = (["internet", "internal", "tunnel"] as const).map((id) => ({
      id,
      bytes:
        scopeRates[id].upload_bytes_per_second +
        scopeRates[id].download_bytes_per_second,
    }));
    const total = values.reduce((sum, item) => sum + item.bytes, 0);
    return values.map((item) => ({
      ...item,
      percent: total > 0 ? Math.round((item.bytes * 100) / total) : 0,
    }));
  }, [isDemo, scopeRates]);
  const setTab = (tab: Tab) =>
    router.replace(`/clients/${clientId}?tab=${tab}`, { scroll: false });

  const bucketBytes = (bucket: AssociationBucket) =>
    bucket.upload_bytes + bucket.download_bytes;

  const transportName = (protocol: number) =>
    protocol === 6 ? "TCP" : protocol === 17 ? "UDP" : `IP ${protocol}`;

  const renderRollupCoverage = (coverage: RollupCoverage) => {
    const messages: string[] = [];
    if (!coverage.complete) {
      messages.push(t("detail.coverage.rollupIncomplete"));
    }
    if (coverage.precision) {
      messages.push(
        t("detail.coverage.rollupPrecision", {
          tier: coverage.precision.tier,
          bucket:
            coverage.precision.bucket_ms !== null
              ? formatDuration(coverage.precision.bucket_ms / 1_000)
              : "—",
        }),
      );
    }
    if (messages.length === 0) return null;
    return (
      <div
        role="status"
        data-testid="client-rollup-coverage-notice"
        className="mb-3 flex items-start gap-2 rounded-md border border-border bg-surface-subtle/40 px-3 py-2 text-xs text-foreground-secondary"
      >
        <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-foreground-muted" />
        <div className="space-y-0.5">
          <p className="font-medium text-foreground">
            {t("detail.coverage.rollupTitle")}
          </p>
          {messages.map((message) => (
            <p key={message} className="text-foreground-muted">
              {message}
            </p>
          ))}
        </div>
      </div>
    );
  };

  const renderSessionCoverage = (coverage: ClientCoverage) => {
    const messages: string[] = [];
    if (coverage.retention_clipped) {
      messages.push(
        t("detail.coverage.retention", {
          requestedFrom: formatTimestamp(coverage.requested.from, "table"),
          requestedTo: formatTimestamp(coverage.requested.to, "table"),
          effectiveFrom: formatTimestamp(coverage.effective.from, "table"),
          effectiveTo: formatTimestamp(coverage.effective.to, "table"),
        }),
      );
    }
    if (coverage.detail_loss.known === false) {
      messages.push(t("detail.coverage.unconfirmed"));
    } else {
      if (coverage.history_unconfirmed && coverage.confirmed_from) {
        messages.push(
          t("detail.coverage.historyUnconfirmed", {
            from: formatTimestamp(coverage.confirmed_from, "table"),
          }),
        );
      }
      if (coverage.detail_loss.rows > 0) {
        messages.push(
          t("detail.coverage.detailLoss", {
            rows: coverage.detail_loss.rows.toLocaleString(),
            bytes: formatBytes(coverage.detail_loss.bytes),
          }),
        );
      }
    }
    if (coverage.scan_partial) messages.push(t("detail.coverage.partial"));
    if (coverage.page_truncated)
      messages.push(t("detail.coverage.pageTruncated"));
    if (messages.length === 0 && coverage.complete) return null;
    return (
      <div
        role="status"
        data-testid="client-coverage-notice"
        className="mb-3 flex items-start gap-2 rounded-md border border-warning/30 bg-warning-soft/50 px-3 py-2 text-xs text-foreground-secondary"
      >
        <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-warning" />
        <div className="space-y-0.5">
          <p className="font-medium text-foreground">
            {t("detail.coverage.title")}
          </p>
          {messages.map((message) => (
            <p key={message} className="text-foreground-muted">
              {message}
            </p>
          ))}
        </div>
      </div>
    );
  };

  const renderAssociationFootprint = (
    group: ClientAssociationGroup<unknown>,
    testId: string,
  ) => {
    const unknown = group.unattributed.unknown;
    const other = group.unattributed.other;
    return (
      <div
        data-testid={`client-unattributed-${testId}`}
        className="mb-3 flex flex-wrap items-center gap-x-4 gap-y-1 rounded-md border border-border bg-surface-subtle/40 px-3 py-2 text-[10px] text-foreground-muted"
      >
        <span className="font-semibold uppercase tracking-wider">
          {t("detail.unattributed.title")}
        </span>
        <span>{t(`detail.basis.${group.basis}`)}</span>
        <span>
          {t("detail.unattributed.unknown")}:{" "}
          <span className="font-mono text-foreground">
            {formatBytes(bucketBytes(unknown))}
          </span>
          {unknown.flow_count > 0 ? ` · ${unknown.flow_count} flows` : ""}
        </span>
        <span>
          {t("detail.unattributed.other")}:{" "}
          <span className="font-mono text-foreground">
            {formatBytes(bucketBytes(other))}
          </span>
          {other.flow_count > 0 ? ` · ${other.flow_count} flows` : ""}
        </span>
        <span>
          {t("detail.unattributed.total")}:{" "}
          <span className="font-mono text-foreground">
            {formatBytes(bucketBytes(group.total))}
          </span>
        </span>
        {group.partial && (
          <span className="text-warning">
            {t("detail.unattributed.partial")}
          </span>
        )}
        {group.truncated && (
          <span className="text-warning">{t("detail.unattributed.page")}</span>
        )}
      </div>
    );
  };

  const applicationColumns: ColumnDef<ApplicationSummary>[] = [
    {
      id: "application",
      header: t("columns.name"),
      cell: (row) => (
        <ApplicationIdentity
          id={row.application_id}
          name={row.name}
          category={row.category_id}
          icon={row.icon}
        />
      ),
    },
    {
      id: "download",
      header: t("columns.download"),
      align: "right",
      cell: (row) => formatBytes(row.download_bytes),
    },
    {
      id: "upload",
      header: t("columns.upload"),
      align: "right",
      cell: (row) => formatBytes(row.upload_bytes),
    },
    {
      id: "flows",
      header: t("columns.flows"),
      align: "right",
      cell: (row) => formatPackets(row.flow_count),
    },
    {
      id: "last_seen",
      header: t("columns.lastSeen"),
      align: "right",
      cell: (row) => formatTimestamp(row.last_seen, "relative"),
    },
  ];
  const domainColumns: ColumnDef<DomainSummary>[] = [
    {
      id: "domain",
      header: "Domain",
      cell: (row) => (
        <LookupValue value={row.domain} kind="domain" className="font-medium" />
      ),
    },
    {
      id: "download",
      header: t("columns.download"),
      align: "right",
      cell: (row) => formatBytes(row.download_bytes),
    },
    {
      id: "upload",
      header: t("columns.upload"),
      align: "right",
      cell: (row) => formatBytes(row.upload_bytes),
    },
    {
      id: "flows",
      header: t("columns.flows"),
      align: "right",
      cell: (row) => formatPackets(row.flow_count),
    },
    {
      id: "last_seen",
      header: t("columns.lastSeen"),
      align: "right",
      cell: (row) => formatTimestamp(row.last_seen, "relative"),
    },
  ];
  const destinationColumns: ColumnDef<DestinationSummary>[] = [
    {
      id: "destination",
      header: "Destination",
      cell: (row) => (
        <DestinationValue
          domain={row.domain}
          ip={row.remote_ip}
          className="max-w-64 font-medium"
        />
      ),
    },
    {
      id: "asn",
      header: "ASN / ISP",
      cell: (row) =>
        row.asn || row.isp ? (
          <div className="min-w-0">
            {row.asn ? (
              <a
                href={cloudflareAsnUrl(row.asn)}
                target="_blank"
                rel="noopener noreferrer"
                className="group inline-flex items-center gap-1 font-mono text-xs text-foreground hover:text-accent hover:underline"
              >
                <span>AS{row.asn}</span>
                <ExternalLink className="size-3 shrink-0 opacity-0 group-hover:opacity-70 transition-opacity" />
              </a>
            ) : null}
            {row.isp && (
              <div className="truncate text-[10px] text-foreground-muted">
                {row.isp}
              </div>
            )}
          </div>
        ) : (
          <span className="text-foreground-muted">—</span>
        ),
    },
    {
      id: "download",
      header: t("columns.download"),
      align: "right",
      cell: (row) => formatBytes(row.download_bytes),
    },
    {
      id: "upload",
      header: t("columns.upload"),
      align: "right",
      cell: (row) => formatBytes(row.upload_bytes),
    },
    {
      id: "flows",
      header: t("columns.flows"),
      align: "right",
      cell: (row) => formatPackets(row.flow_count),
    },
    {
      id: "last_seen",
      header: t("columns.lastSeen"),
      align: "right",
      cell: (row) => formatTimestamp(row.last_seen, "relative"),
    },
  ];
  const portColumns: ColumnDef<PortSummary>[] = [
    {
      id: "port",
      header: t("detail.ports.port"),
      cell: (row) => (
        <div className="flex items-center gap-2 font-mono text-xs">
          <Network className="size-3 text-foreground-muted" />
          <span>
            {transportName(row.protocol)} · {row.port}
          </span>
        </div>
      ),
    },
    {
      id: "first_seen",
      header: t("detail.ports.firstSeen"),
      align: "right",
      cell: (row) =>
        row.first_seen ? formatTimestamp(row.first_seen, "relative") : "—",
    },
    {
      id: "last_seen",
      header: t("detail.ports.lastSeen"),
      align: "right",
      cell: (row) =>
        row.last_seen ? formatTimestamp(row.last_seen, "relative") : "—",
    },
    {
      id: "download",
      header: t("columns.download"),
      align: "right",
      cell: (row) => formatBytes(row.download_bytes),
    },
    {
      id: "upload",
      header: t("columns.upload"),
      align: "right",
      cell: (row) => formatBytes(row.upload_bytes),
    },
    {
      id: "flows",
      header: t("columns.flows"),
      align: "right",
      cell: (row) => formatPackets(row.flow_count),
    },
  ];
  const flowColumns: ColumnDef<FlowSummary>[] = [
    {
      id: "time",
      header: tFlows("time"),
      cell: (row) => formatTimestamp(row.last_seen, "table"),
    },
    {
      id: "application",
      header: tFlows("classification"),
      cell: (row) =>
        row.application === "unknown"
          ? tStatus("unknown")
          : row.application_name || formatIdentifier(row.application),
    },
    {
      id: "destination",
      header: tFlows("destination"),
      cell: (row) => (
        <DestinationValue
          domain={row.domain}
          ip={row.remote_ip}
          className="max-w-64"
        />
      ),
    },
    {
      id: "protocol",
      header: tFlows("transport"),
      cell: (row) =>
        row.protocol === 6
          ? "TCP"
          : row.protocol === 17
            ? "UDP"
            : String(row.protocol),
    },
    {
      id: "download",
      header: t("columns.download"),
      align: "right",
      cell: (row) => formatBytes(row.download_bytes),
    },
    {
      id: "upload",
      header: t("columns.upload"),
      align: "right",
      cell: (row) => formatBytes(row.upload_bytes),
    },
  ];

  const associationsReady = associations?.key === queryKey;
  const flowsReady = flows?.key === queryKey;
  const behaviorsReady = behaviors?.key === behaviorsQueryKey;
  const truncationNotice = (visible: boolean) =>
    visible ? (
      <div
        role="status"
        data-testid="client-detail-truncated"
        className="mb-3 flex items-start gap-2 rounded-md border border-warning/30 bg-warning-soft/50 px-3 py-2 text-xs text-foreground-secondary"
      >
        <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-warning" />
        <div className="space-y-0.5">
          <p className="font-medium text-foreground">
            {t("detail.truncated.title")}
          </p>
          <p className="text-foreground-muted">
            {t("detail.truncated.description")}
          </p>
        </div>
      </div>
    ) : null;
  const tabErrorState = (message: string, onRetry: () => void) => (
    <ErrorState
      title={t("detail.tabErrorTitle")}
      message={message}
      affectedScope={`Client ${clientId}`}
      onRetry={onRetry}
    />
  );
  const retryAssociations = () => setAssociationsFailedKey(null);
  const retryFlows = () => setFlowsFailedKey(null);
  const retryBehaviors = () => {
    setBehaviorsError(null);
    setBehaviorsFailedKey(null);
  };
  const retryBehaviorHistory = () => {
    setBehaviorHistoryError(null);
    setBehaviorHistoryFailedKey(null);
  };

  const tabContent = () => {
    if (initialTab === "behaviors") {
      return (
        <ClientBehaviorsPanel
          clientId={clientId}
          clientMac={client?.mac}
          clientIp={detail?.addresses[0]?.ip ?? client?.ip ?? null}
          selectedScope={scope}
          payload={behaviorsReady && behaviors ? behaviors.data : null}
          loading={behaviorsLoading || !behaviorsReady}
          error={behaviorsError}
          onRetry={retryBehaviors}
          historyPayload={
            behaviorHistory?.key === behaviorHistoryQueryKey
              ? behaviorHistory.data
              : null
          }
          historyWindow={behaviorHistoryWindow}
          historyLoading={behaviorHistoryLoading}
          historyError={behaviorHistoryError}
          onHistoryWindowChange={setBehaviorHistoryWindow}
          onHistoryRetry={retryBehaviorHistory}
        />
      );
    }
    if (initialTab === "flows") {
      const tabLoading = flowsLoading || !flowsReady;
      if (flowsError) return tabErrorState(flowsError, retryFlows);
      return (
        <>
          {flowsReady && flows && renderSessionCoverage(flows.data.coverage)}
          {truncationNotice(flowsReady && Boolean(flows?.truncated))}
          <DataTable
            columns={flowColumns}
            data={flowsReady && flows ? flows.data.items : []}
            keyExtractor={(row) => row.id}
            loading={detailLoading || tabLoading}
            onRowClick={setSelectedFlow}
            emptyState={
              <EmptyState
                title={t("detail.empty.noFlows")}
                description={t("detail.empty.noFlowsDesc")}
                className="border-0 bg-transparent"
              />
            }
          />
        </>
      );
    }
    if (initialTab === "overview") return null;
    const tabLoading = associationsLoading || !associationsReady;
    if (associationsError)
      return tabErrorState(associationsError, retryAssociations);
    const payload =
      associationsReady && associations ? associations.data : null;
    const notice = truncationNotice(
      associationsReady &&
        Boolean(associations?.truncated) &&
        !payload?.coverage.session.scan_partial,
    );
    if (initialTab === "applications")
      return (
        <>
          {payload && renderRollupCoverage(payload.coverage.rollup)}
          {notice}
          <DataTable
            columns={applicationColumns}
            data={payload?.applications.items ?? []}
            keyExtractor={(row) => row.application_id}
            loading={detailLoading || tabLoading}
            onRowClick={(row) =>
              router.push(
                `/applications?id=${encodeURIComponent(row.application_id)}`,
              )
            }
            emptyState={
              <EmptyState
                title={t("detail.empty.noApps")}
                description={t("detail.empty.noAppsDesc")}
                className="border-0 bg-transparent"
              />
            }
          />
          {payload &&
            renderAssociationFootprint(payload.applications, "applications")}
        </>
      );
    if (initialTab === "domains")
      return (
        <>
          {payload && renderRollupCoverage(payload.coverage.rollup)}
          {notice}
          <DataTable
            columns={domainColumns}
            data={payload?.domains.items ?? []}
            keyExtractor={(row) => row.domain}
            loading={detailLoading || tabLoading}
            emptyState={
              <EmptyState
                title={t("detail.empty.noDomains")}
                description={t("detail.empty.noDomainsDesc")}
                className="border-0 bg-transparent"
              />
            }
          />
          {payload && renderAssociationFootprint(payload.domains, "domains")}
        </>
      );
    if (initialTab === "ports")
      return (
        <>
          {payload && renderSessionCoverage(payload.coverage.session)}
          {notice}
          <DataTable
            columns={portColumns}
            data={payload?.ports.items ?? []}
            keyExtractor={(row) => `${row.protocol}:${row.port}`}
            loading={detailLoading || tabLoading}
            onRowClick={(row) => {
              const params = new URLSearchParams();
              params.set("client", client?.mac ?? "");
              params.set("port", String(row.port));
              params.set("protocol", String(row.protocol));
              if (scope !== "all") params.set("scope", scope);
              const requested = payload?.coverage.session.requested;
              if (requested) {
                params.set("range", "custom");
                params.set("from", new Date(requested.from).toISOString());
                params.set("to", new Date(requested.to).toISOString());
              }
              router.push(`/flows?${params.toString()}`);
            }}
            emptyState={
              <EmptyState
                title={t("detail.empty.noPorts")}
                description={t("detail.empty.noPortsDesc")}
                className="border-0 bg-transparent"
              />
            }
          />
          {payload && renderAssociationFootprint(payload.ports, "ports")}
        </>
      );
    return (
      <>
        {payload && (
          <>
            {renderRollupCoverage(payload.coverage.rollup)}
            {renderSessionCoverage(payload.coverage.session)}
          </>
        )}
        {notice}
        <DataTable
          columns={destinationColumns}
          data={payload?.destinations.items ?? []}
          keyExtractor={(row) => row.remote_ip}
          loading={detailLoading || tabLoading}
          emptyState={
            <EmptyState
              title={t("detail.empty.noDestinations")}
              description={t("detail.empty.noDestinationsDesc")}
              className="border-0 bg-transparent"
            />
          }
        />
        {payload &&
          renderAssociationFootprint(payload.destinations, "destinations")}
      </>
    );
  };

  return (
    <AppLayout
      title={
        client?.self_host_application
          ? formatIdentifier(client.self_host_application.application_id)
          : client?.name || t("detail.title")
      }
      subtitle={
        client
          ? `${detail?.addresses[0]?.ip || "IP unknown"} · ${client.mac} · ${identityValue(client, "vendor") || tStatus("unknown")}`
          : t("detail.fallbackSubtitle")
      }
      username={username}
      headerActions={
        <div className="flex items-center gap-2">
          {client && (
            <Button
              variant="outline"
              size="sm"
              onClick={() => setEditOpen(true)}
            >
              <Pencil className="size-3.5 mr-1" />
              {t("editClient")}
            </Button>
          )}
          <Link
            href="/clients"
            className={buttonVariants({ variant: "outline", size: "sm" })}
          >
            <ArrowLeft /> {tNav("clients")}
          </Link>
        </div>
      }
      toolbar={
        <nav
          className="flex min-w-max items-center gap-1"
          aria-label={t("detail.fallbackSubtitle")}
        >
          <DotStatus status={status} />
          <div className="mx-2 h-5 w-px bg-border" />
          <Select
            value={scope}
            onValueChange={(value) => {
              setScope(value as Scope);
              setRealtimePoints([]);
            }}
          >
            <SelectTrigger className="h-8 w-32 text-xs">
              <SelectValue>{t(`detail.scopes.${scope}`)}</SelectValue>
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="internet">
                {t("detail.scopes.internet")}
              </SelectItem>
              <SelectItem value="internal">
                {t("detail.scopes.internal")}
              </SelectItem>
              <SelectItem value="tunnel">
                {t("detail.scopes.tunnel")}
              </SelectItem>
              <SelectItem value="all">{t("detail.scopes.all")}</SelectItem>
            </SelectContent>
          </Select>
          <Tabs
            value={initialTab}
            onValueChange={(val) => setTab(val as Tab)}
            variant="pill"
          >
            <TabsList className="h-8 p-0.5 bg-surface-subtle/80">
              {tabs.map((tab) => (
                <TabsTrigger
                  key={tab.id}
                  value={tab.id}
                  className="h-7 px-2.5 text-xs"
                >
                  {tab.label}
                </TabsTrigger>
              ))}
            </TabsList>
          </Tabs>
        </nav>
      }
    >
      {detailError ? (
        <ErrorState
          title={t("unavailable")}
          message={detailError}
          affectedScope={`Client ${clientId}`}
          onRetry={() => setReloadKey((value) => value + 1)}
        />
      ) : initialTab === "quality" ? (
        <Suspense
          fallback={
            <div className="h-40 animate-pulse rounded bg-surface-subtle" />
          }
        >
          <QualityDetail clientId={clientId} />
        </Suspense>
      ) : initialTab === "overview" ? (
        <>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <MetricCard
              label={t("detail.realtimeDownload", {
                scope: t(`detail.scopes.${scope}`),
              })}
              value={online && realtime ? downloadRate.value : "—"}
              unit={online && realtime ? downloadRate.unit : ""}
              icon={ArrowDown}
              loading={detailLoading}
              subtext={
                streamConnected
                  ? t("detail.latestInterval")
                  : t("detail.realtimeUnavailable")
              }
            />
            <MetricCard
              label={t("detail.realtimeUpload", {
                scope: t(`detail.scopes.${scope}`),
              })}
              value={online && realtime ? uploadRate.value : "—"}
              unit={online && realtime ? uploadRate.unit : ""}
              icon={ArrowUp}
              loading={detailLoading}
              subtext={
                streamConnected
                  ? t("detail.latestInterval")
                  : t("detail.realtimeUnavailable")
              }
            />
            <MetricCard
              label={t("detail.activeFlows")}
              value={streamConnected ? activeFlows.toLocaleString() : "—"}
              icon={Activity}
              loading={detailLoading}
              subtext={t("detail.currentSessions")}
            />
            <MetricCard
              label={t("detail.totalToday")}
              value={formatBytes(selectedTraffic)}
              icon={Database}
              loading={detailLoading}
              subtext={t("detail.recordedTraffic", {
                scope: t(`detail.scopes.${scope}`),
              })}
            />
          </div>
          <div className="rounded-md border border-border bg-surface p-4">
            <div className="mb-3 text-xs font-semibold">
              {t("detail.scopeMix")}
            </div>
            <div className="grid gap-3 sm:grid-cols-3">
              {scopeMix.map((item) => (
                <div key={item.id}>
                  <div className="flex items-center justify-between text-xs">
                    <span>{t(`detail.scopes.${item.id}`)}</span>
                    <span className="font-mono font-semibold">
                      {item.percent}%
                    </span>
                  </div>
                  <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-surface-subtle">
                    <div
                      className="h-full rounded-full bg-accent"
                      style={{ width: `${item.percent}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>
          <TrafficChart
            data={realtimePoints}
            title={t("detail.realtimeTraffic15m")}
            height={270}
            loading={detailLoading}
            maxPoints={900}
            emptyMessage={
              online ? t("detail.waitingTraffic") : t("detail.clientOffline")
            }
          />
          <TrafficChart
            data={historical}
            title={t("detail.trafficHistory24h")}
            height={270}
            loading={detailLoading}
            maxPoints={200}
          />
          {client && (
            <div className="rounded-md border border-border bg-surface p-4">
              <h2 className="mb-3 text-xs font-semibold">
                {t("detail.identity")}
              </h2>
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
                {[
                  [
                    t("properties.vendor"),
                    identityValue(client, "vendor"),
                    identityConfidence(client, "vendor"),
                  ],
                  [
                    t("properties.deviceType"),
                    identityValue(client, "device_type"),
                    identityConfidence(client, "device_type"),
                  ],
                  [
                    t("properties.osFamily"),
                    identityValue(client, "os_family"),
                    identityConfidence(client, "os_family"),
                  ],
                  [
                    t("properties.model"),
                    identityValue(client, "model"),
                    identityConfidence(client, "model"),
                  ],
                  [
                    t("properties.privateMac"),
                    client.identity?.private_mac
                      ? t("properties.yes")
                      : t("properties.no"),
                    client.identity?.confidence,
                  ],
                ].map(([label, value, confidence]) => (
                  <div key={label} className="min-w-0">
                    <div className="text-[10px] uppercase tracking-wider text-foreground-muted">
                      {label}
                    </div>
                    <div className="mt-1 truncate text-sm font-medium">
                      {value || tStatus("unknown")}
                    </div>
                    <div className="mt-0.5 font-mono text-[10px] text-foreground-muted">
                      {confidence || tStatus("unknown")}
                    </div>
                  </div>
                ))}
              </div>
              {identityEvidence.length > 0 && (
                <div className="mt-4 overflow-x-auto rounded border border-border">
                  <div className="grid min-w-[760px] grid-cols-[1fr_1fr_1.4fr_0.8fr_0.7fr_1.2fr] gap-2 border-b border-border bg-surface-subtle px-3 py-2 text-[10px] font-semibold uppercase tracking-wider text-foreground-muted">
                    <span>{t("detail.evidence.source")}</span>
                    <span>{t("detail.evidence.field")}</span>
                    <span>{t("detail.evidence.value")}</span>
                    <span>{t("detail.evidence.confidence")}</span>
                    <span>{t("detail.evidence.hitCount")}</span>
                    <span>{t("detail.evidence.observedAt")}</span>
                  </div>
                  {identityEvidence.map((evidence, index) => {
                    const observedAt = Number(
                      evidence.last_seen ?? evidence.observed_at ?? 0,
                    );
                    return (
                      <div
                        key={`${evidenceValue(evidence, "source")}-${evidenceValue(evidence, "field")}-${index}`}
                        className="grid min-w-[760px] grid-cols-[1fr_1fr_1.4fr_0.8fr_0.7fr_1.2fr] gap-2 border-b border-border px-3 py-2 text-xs last:border-b-0"
                      >
                        <span className="truncate text-foreground-secondary">
                          {evidenceValue(evidence, "source") ||
                            tStatus("unknown")}
                        </span>
                        <span className="truncate font-mono text-[11px]">
                          {evidenceValue(evidence, "field") ||
                            tStatus("unknown")}
                        </span>
                        <span className="truncate font-medium">
                          {evidenceValue(evidence, "value") ||
                            tStatus("unknown")}
                        </span>
                        <span className="font-mono text-[11px]">
                          {evidenceValue(evidence, "confidence") ||
                            tStatus("unknown")}
                        </span>
                        <span className="font-mono text-[11px]">
                          {evidenceValue(evidence, "hit_count") || "1"}
                        </span>
                        <span className="truncate text-foreground-muted">
                          {observedAt > 0
                            ? formatTimestamp(observedAt, "date")
                            : tStatus("unknown")}
                        </span>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}
          {detail && (
            <div className="rounded-md border border-border bg-surface p-4">
              <h2 className="mb-2 text-xs font-semibold">
                {t("detail.knownAddresses")}
              </h2>
              <div className="flex flex-wrap gap-2">
                {detail.addresses.map((address) => (
                  <span
                    key={address.ip}
                    className="rounded border border-border bg-surface-subtle px-2 py-1 font-mono text-[11px]"
                  >
                    IPv{address.ip_version} · {address.ip}
                    {address.self_host_application
                      ? ` · ${formatIdentifier(address.self_host_application.application_id)} (${Math.round(address.self_host_application.confidence * 100)}%)`
                      : ""}
                  </span>
                ))}
              </div>
            </div>
          )}
        </>
      ) : (
        tabContent()
      )}
      <FlowPanel flow={selectedFlow} onClose={() => setSelectedFlow(null)} />

      {client && (
        <EditClientDialog
          client={client}
          open={editOpen}
          onOpenChange={setEditOpen}
          showToast={showToast}
          onSuccess={(updated) => {
            setDetail((prev) =>
              prev
                ? {
                    ...prev,
                    client: {
                      ...prev.client,
                      ...updated,
                      identity: updated.identity ?? prev.client.identity,
                    },
                  }
                : prev,
            );
          }}
        />
      )}

      <AnimatedToastStack toasts={toasts} onDismiss={dismissToast} fixed />
    </AppLayout>
  );
}
