"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link, useRouter } from "@/lib/navigation";
import { subscribeVisibleEventSource } from "@/lib/visible-event-source";
import { Network, Search, Pencil, ShieldCheck, X } from "lucide-react";
import { useTranslations } from "use-intl";
import { AppLayout } from "@/components/app-shell/app-layout";
import { useGatewayStatus } from "@/components/app-shell/gateway-status-provider";
import { ClientDeviceIcon } from "@/components/icons/client-device-icon";
import {
  ClientTrafficFlowMap,
  type ThroughputRate,
} from "@/components/dashboard/client-traffic-flow-map";
import { EditClientDialog } from "@/components/dashboard/edit-client-dialog";
import { BulkClientNamesDialog } from "@/components/dashboard/bulk-client-names-dialog";
import {
  AnimatedToastStack,
  useAnimatedToastStack,
} from "@/components/motion/animated-toast-stack";
import { DataTable, type ColumnDef } from "@/components/data/data-table";
import { DotStatus } from "@/components/network/status-badge";
import { PropertyRow, SidePanel } from "@/components/overlays/side-panel";
import { EmptyState } from "@/components/states/empty-state";
import { ErrorState } from "@/components/states/error-state";
import { Button, buttonVariants } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  formatBytes,
  formatIdentifier,
  formatPackets,
  formatTimestamp,
} from "@/lib/formatters";
import { extractApiError } from "@/lib/operational-diagnostics";
import {
  buildPolicyCreateHref,
  countActivePoliciesForClient,
  useActivePoliciesSummary,
} from "@/lib/policy-links";
import type {
  ApiEnvelope,
  ClientSummary,
  TopologySummary,
} from "@/lib/network-types";

interface RealtimeSnapshot {
  generated_at: number;
  total: ThroughputRate;
  internet: ThroughputRate;
  clients: Record<string, ThroughputRate>;
  active_flows?: Array<{ scope?: string }>;
  active_internet_flow_count?: number;
  gateway_health?: { topology?: TopologySummary | null } | null;
}

interface DeviceSeenEvent {
  mac?: string;
  ip?: string;
  observed_at?: number;
}

function online(client: ClientSummary, now: number) {
  const lastTrafficSeen = client.last_traffic_seen ?? 0;
  return now > 0 && lastTrafficSeen > 0 && now - lastTrafficSeen <= 30_000;
}

function clientStatus(
  client: ClientSummary,
  loading: boolean,
  now: number,
): "loading" | "online" | "offline" {
  if (loading || now === 0) return "loading";
  return online(client, now) ? "online" : "offline";
}

function clientName(client: ClientSummary) {
  return client.self_host_application
    ? formatIdentifier(client.self_host_application.application_id)
    : client.name;
}

function identityValue(
  client: ClientSummary,
  key: "vendor" | "device_type" | "os_family" | "model",
) {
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

export function ClientsDashboard({
  username,
  initialSearch,
  initialSelectedId,
}: {
  username: string;
  initialSearch: string;
  initialSelectedId?: number;
}) {
  const t = useTranslations("clients");
  const tPolicies = useTranslations("policies");
  const tNav = useTranslations("navigation");
  const tStatus = useTranslations("common.status");
  const tA11y = useTranslations("accessibility");
  const router = useRouter();
  const { gatewayPublicAddress } = useGatewayStatus();
  const searchRef = useRef<HTMLInputElement>(null);

  const [items, setItems] = useState<ClientSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState(initialSearch);
  const [reloadKey, setReloadKey] = useState(0);
  const [now, setNow] = useState(0);
  const [showTopology, setShowTopology] = useState(true);
  const [bulkNamesOpen, setBulkNamesOpen] = useState(false);
  const [streamConnected, setStreamConnected] = useState(false);
  const [totalThroughput, setTotalThroughput] = useState<ThroughputRate>({
    upload_bytes_per_second: 0,
    download_bytes_per_second: 0,
  });
  const [activeFlowCount, setActiveFlowCount] = useState(0);
  const [realtimeRates, setRealtimeRates] = useState<
    Record<string, ThroughputRate>
  >({});
  const [agentName, setAgentName] = useState(
    t("logicalTopology.agentFallback"),
  );
  const [topology, setTopology] = useState<TopologySummary | null>(null);
  const { toasts, showToast, dismissToast } = useAnimatedToastStack();
  const [editingClient, setEditingClient] = useState<ClientSummary | null>(
    null,
  );
  const { policies: activePolicies } = useActivePoliciesSummary();

  const selected = items.find((item) => item.id === initialSelectedId) ?? null;

  useEffect(() => {
    const controller = new AbortController();
    async function load() {
      setLoading(true);
      try {
        const [clientsRes, overviewRes] = await Promise.all([
          fetch("/api/clients?limit=200", {
            cache: "no-store",
            signal: controller.signal,
          }),
          fetch("/api/overview?summary=true", {
            cache: "no-store",
            signal: controller.signal,
          }).catch(() => null),
        ]);

        const envelope = (await clientsRes.json()) as ApiEnvelope<
          ClientSummary[]
        >;
        if (!clientsRes.ok) {
          throw new Error(
            extractApiError(
              envelope,
              clientsRes.status,
              `Clients request failed (${clientsRes.status})`,
            ).message,
          );
        }
        setItems(envelope.data);
        setError(null);

        if (overviewRes && overviewRes.ok) {
          const overviewData = (await overviewRes.json()) as ApiEnvelope<{
            gateway?: { name?: string; ip?: string } | null;
          }>;
          if (overviewData.data?.gateway?.name) {
            setAgentName(overviewData.data.gateway.name);
          }
        }
      } catch (loadError) {
        if (!controller.signal.aborted) {
          setError(
            loadError instanceof Error ? loadError.message : t("unavailable"),
          );
        }
      } finally {
        if (!controller.signal.aborted) setLoading(false);
      }
    }
    void load();
    return () => controller.abort();
  }, [reloadKey, t]);

  const applySnapshot = useCallback((snapshot: RealtimeSnapshot) => {
    setTotalThroughput(
      snapshot.internet || {
        upload_bytes_per_second: 0,
        download_bytes_per_second: 0,
      },
    );
    setActiveFlowCount(
      snapshot.active_internet_flow_count ??
        snapshot.active_flows?.filter((flow) => flow.scope === "internet")
          .length ??
        0,
    );
    setRealtimeRates(snapshot.clients ?? {});
    setTopology(snapshot.gateway_health?.topology ?? null);
    setItems((current) =>
      current.map((client) => {
        const rate =
          snapshot.clients?.[client.mac] ??
          snapshot.clients?.[client.mac.toLowerCase()] ??
          (client.ip ? snapshot.clients?.[client.ip] : undefined);
        const hasTraffic =
          (rate?.upload_bytes_per_second ?? 0) > 0 ||
          (rate?.download_bytes_per_second ?? 0) > 0;
        return hasTraffic
          ? {
              ...client,
              last_traffic_seen: Math.max(
                client.last_traffic_seen ?? 0,
                snapshot.generated_at,
              ),
            }
          : client;
      }),
    );
  }, []);

  useEffect(() => {
    return subscribeVisibleEventSource(
      "/api/realtime?summary=true&clients=true",
      (events) => {
        events.onopen = () => setStreamConnected(true);
        events.addEventListener("snapshot", (event) => {
          try {
            applySnapshot(JSON.parse(event.data) as RealtimeSnapshot);
          } catch {}
        });
        events.addEventListener("device_seen", (event) => {
          try {
            const seen = JSON.parse(event.data) as DeviceSeenEvent;
            const observedAt = seen.observed_at;
            if (!seen.mac || typeof observedAt !== "number") return;
            const mac = seen.mac.toLowerCase();
            setItems((current) =>
              current.map((client) =>
                client.mac.toLowerCase() === mac &&
                observedAt > client.last_seen
                  ? {
                      ...client,
                      ip: client.ip || seen.ip || null,
                      last_seen: observedAt,
                    }
                  : client,
              ),
            );
          } catch {}
        });
        events.onerror = () => setStreamConnected(false);
      },
    );
  }, [applySnapshot]);

  useEffect(() => {
    const tick = () => setNow(Date.now());
    const first = window.setTimeout(tick, 0);
    const timer = window.setInterval(tick, 5_000);
    return () => {
      window.clearTimeout(first);
      window.clearInterval(timer);
    };
  }, []);

  useEffect(() => {
    const shortcut = (event: KeyboardEvent) => {
      if (event.key !== "/") return;
      const target = event.target as HTMLElement | null;
      if (
        target instanceof HTMLInputElement ||
        target instanceof HTMLTextAreaElement ||
        target instanceof HTMLSelectElement ||
        target?.isContentEditable ||
        target?.closest?.('[role="dialog"]') ||
        target?.closest?.('[data-slot="dialog-content"]') ||
        target?.closest?.('[data-slot="select-root"]') ||
        target?.closest?.('[data-slot="select-content"]')
      ) {
        return;
      }
      event.preventDefault();
      searchRef.current?.focus();
    };
    window.addEventListener("keydown", shortcut);
    return () => window.removeEventListener("keydown", shortcut);
  }, []);

  const replaceQuery = (next: { search?: string; id?: string }) => {
    const params = new URLSearchParams(window.location.search);
    if (next.search !== undefined) {
      if (next.search) params.set("search", next.search);
      else params.delete("search");
    }
    if (next.id !== undefined) {
      if (next.id) params.set("id", next.id);
      else params.delete("id");
    }
    router.replace(`/clients${params.size ? `?${params}` : ""}`, {
      scroll: false,
    });
  };

  const filtered = useMemo(() => {
    const query = search.trim().toLowerCase();
    if (!query) return items;
    return items.filter((item) =>
      [
        item.name,
        item.ip,
        item.mac,
        item.vendor,
        item.identity?.device_type,
        item.identity?.os_family,
        item.identity?.model,
        item.self_host_application?.application_id,
      ].some((value) => value?.toLowerCase().includes(query)),
    );
  }, [items, search]);
  const onlineClientCount = loading
    ? 0
    : items.filter((client) => online(client, now)).length;

  const columns: ColumnDef<ClientSummary>[] = [
    {
      id: "status",
      header: t("columns.status"),
      cell: (row) => <DotStatus status={clientStatus(row, loading, now)} />,
    },
    {
      id: "name",
      header: t("columns.name"),
      cell: (row) => {
        const policyCount = countActivePoliciesForClient(
          activePolicies,
          row.mac,
        );
        return (
          <div className="flex min-w-0 items-center gap-2">
            <ClientDeviceIcon client={row} size="md" />
            <span className="truncate font-medium">
              {clientName(row) || tStatus("unknown")}
            </span>
            {policyCount > 0 && (
              <Link
                href="/policies"
                onClick={(event) => event.stopPropagation()}
                title={tPolicies("crossPage.activePolicies", {
                  count: policyCount,
                })}
                className="inline-flex shrink-0 items-center gap-0.5 rounded-full border border-accent/30 bg-accent-soft px-1.5 py-0.5 text-[10px] font-semibold text-accent hover:opacity-80"
              >
                <ShieldCheck className="size-3" aria-hidden="true" />
                {policyCount}
              </Link>
            )}
          </div>
        );
      },
    },
    {
      id: "ip",
      header: t("columns.ip"),
      cell: (row) => <span className="font-mono">{row.ip || "—"}</span>,
    },
    {
      id: "mac",
      header: t("columns.mac"),
      cell: (row) => (
        <span className="font-mono text-foreground-secondary">{row.mac}</span>
      ),
    },
    {
      id: "vendor",
      header: t("columns.vendor"),
      cell: (row) => identityValue(row, "vendor") || tStatus("unknown"),
    },
    {
      id: "type",
      header: t("columns.deviceType"),
      cell: (row) => identityValue(row, "device_type") || tStatus("unknown"),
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
    {
      id: "last_traffic_seen",
      header: t("columns.lastTrafficSeen"),
      align: "right",
      cell: (row) =>
        row.last_traffic_seen
          ? formatTimestamp(row.last_traffic_seen, "relative")
          : tStatus("unknown"),
    },
  ];

  const toolbar = (
    <div className="flex min-w-max items-center justify-between gap-3">
      <div className="w-64 shrink-0 sm:w-80 lg:w-96">
        <Input
          ref={searchRef}
          type="search"
          value={search}
          onChange={(event) => setSearch(event.target.value)}
          onBlur={() => replaceQuery({ search })}
          onKeyDown={(event) => {
            if (event.key === "Enter") replaceQuery({ search });
          }}
          placeholder={t("searchPlaceholder")}
          aria-label={t("searchAria")}
          leftIcon={<Search className="size-3.5" />}
          rightIcon={
            search ? (
              <button
                type="button"
                onMouseDown={(event) => event.preventDefault()}
                onClick={() => {
                  setSearch("");
                  replaceQuery({ search: "" });
                  searchRef.current?.focus();
                }}
                aria-label={tA11y("search.clear")}
                className="flex size-5 items-center justify-center rounded-sm text-foreground-muted transition-colors hover:bg-surface-hover hover:text-foreground"
              >
                <X className="size-3.5" />
              </button>
            ) : (
              <kbd className="pointer-events-none rounded border border-border bg-surface-subtle px-1.5 py-0.5 font-mono text-[10px] leading-none text-foreground-muted">
                /
              </kbd>
            )
          }
          classNames={{ rightIcon: "right-2" }}
        />
      </div>
      <div className="flex shrink-0 items-center gap-3">
        <Button
          variant="outline"
          size="sm"
          onClick={() => setBulkNamesOpen(true)}
          className="gap-1.5"
        >
          <Pencil data-icon="inline-start" />
          {t("bulkNames.open")}
        </Button>
        <Button
          variant="outline"
          size="sm"
          onClick={() => setShowTopology((prev) => !prev)}
          className="hidden sm:inline-flex items-center gap-1.5 text-xs text-foreground-secondary hover:text-foreground"
        >
          <Network className="size-3.5 text-accent" />
          {showTopology ? t("topology.hideFlow") : t("topology.showFlow")}
        </Button>
        <span className="shrink-0 text-[11px] text-foreground-muted">
          {t("clientsCount", { count: filtered.length })}
        </span>
      </div>
    </div>
  );

  return (
    <AppLayout
      title={tNav("clients")}
      subtitle={t("subtitle")}
      username={username}
      toolbar={toolbar}
    >
      {error ? (
        <ErrorState
          title={t("unavailable")}
          message={error}
          affectedScope={t("inventoryScope")}
          onRetry={() => setReloadKey((value) => value + 1)}
        />
      ) : (
        <div className="flex flex-col gap-6">
          {showTopology && (
            <ClientTrafficFlowMap
              clients={filtered}
              topology={topology}
              agentName={agentName}
              publicAddress={gatewayPublicAddress}
              internet={totalThroughput}
              realtimeRates={realtimeRates}
              activeInternetFlows={activeFlowCount}
              onlineClientCount={onlineClientCount}
              selectedClientId={selected?.id}
              isLive={streamConnected}
              onSelectClient={(clientId) =>
                replaceQuery({ id: String(clientId) })
              }
            />
          )}

          <DataTable
            columns={columns}
            data={filtered}
            keyExtractor={(row) => row.id}
            loading={loading}
            onRowClick={(row) => replaceQuery({ id: String(row.id) })}
            emptyState={
              <EmptyState
                title={t("notFound")}
                description={search ? t("notFoundSearch") : t("notFoundEmpty")}
                className="border-0 bg-transparent"
              />
            }
          />
        </div>
      )}

      <SidePanel
        open={Boolean(selected)}
        activeModal={Boolean(editingClient)}
        onClose={() => replaceQuery({ id: "" })}
        title={
          selected
            ? clientName(selected) || tStatus("unknown")
            : tStatus("unknown")
        }
        subtitle={selected?.ip || selected?.mac}
        statusBadge={
          selected && (
            <DotStatus status={clientStatus(selected, loading, now)} />
          )
        }
        footerActions={
          selected && (
            <div className="ml-auto flex flex-wrap items-center gap-2">
              <Link
                href={buildPolicyCreateHref({
                  client: selected.mac,
                  action: "limit",
                  name: `${clientName(selected) || selected.mac} limit`,
                })}
                className={buttonVariants({ variant: "outline", size: "sm" })}
              >
                <ShieldCheck className="mr-1 size-3.5" />
                {tPolicies("crossPage.limitOrBlock")}
              </Link>
              <Button
                variant="outline"
                size="sm"
                onClick={() => setEditingClient(selected)}
              >
                <Pencil className="mr-1 size-3.5" />
                {t("editClient")}
              </Button>
              <Link
                href={`/clients/${selected.id}`}
                className={buttonVariants({ size: "sm" })}
              >
                {t("openClientDetails")}
              </Link>
            </div>
          )
        }
      >
        {selected && (
          <>
            <div className="grid grid-cols-2 gap-2">
              <div className="rounded-md border border-border bg-surface-subtle p-3">
                <div className="text-[10px] text-foreground-muted">
                  {t("columns.download")}
                </div>
                <div className="mt-1 font-mono text-sm font-semibold">
                  {formatBytes(selected.download_bytes)}
                </div>
              </div>
              <div className="rounded-md border border-border bg-surface-subtle p-3">
                <div className="text-[10px] text-foreground-muted">
                  {t("columns.upload")}
                </div>
                <div className="mt-1 font-mono text-sm font-semibold">
                  {formatBytes(selected.upload_bytes)}
                </div>
              </div>
            </div>
            <section>
              <h3 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-foreground-muted">
                {t("properties.identity")}
              </h3>
              <PropertyRow
                label={t("properties.ip")}
                value={selected.ip || tStatus("unknown")}
                copyable={Boolean(selected.ip)}
                mono
              />
              <PropertyRow
                label={t("properties.mac")}
                value={selected.mac}
                copyable
                mono
              />
              {selected.self_host_application && (
                <PropertyRow
                  label={t("properties.serverApplication")}
                  value={`${formatIdentifier(selected.self_host_application.application_id)} · ${Math.round(selected.self_host_application.confidence * 100)}%`}
                />
              )}
              <PropertyRow
                label={t("properties.vendor")}
                value={`${identityValue(selected, "vendor") || tStatus("unknown")} · ${identityConfidence(selected, "vendor")}`}
              />
              <PropertyRow
                label={t("properties.deviceType")}
                value={`${identityValue(selected, "device_type") || tStatus("unknown")} · ${identityConfidence(selected, "device_type")}`}
              />
              <PropertyRow
                label={t("properties.osFamily")}
                value={`${identityValue(selected, "os_family") || tStatus("unknown")} · ${identityConfidence(selected, "os_family")}`}
              />
              <PropertyRow
                label={t("properties.model")}
                value={`${identityValue(selected, "model") || tStatus("unknown")} · ${identityConfidence(selected, "model")}`}
              />
              <PropertyRow
                label={t("properties.confidence")}
                value={selected.identity?.confidence || tStatus("unknown")}
              />
              <PropertyRow
                label={t("properties.privateMac")}
                value={
                  selected.identity?.private_mac
                    ? t("properties.yes")
                    : t("properties.no")
                }
              />
              <PropertyRow
                label={t("properties.flows")}
                value={formatPackets(selected.flow_count)}
                mono
              />
              <PropertyRow
                label={t("properties.lastSeen")}
                value={formatTimestamp(selected.last_seen, "date")}
              />
              <PropertyRow
                label={t("properties.lastTrafficSeen")}
                value={
                  selected.last_traffic_seen
                    ? formatTimestamp(selected.last_traffic_seen, "date")
                    : tStatus("unknown")
                }
              />
            </section>
          </>
        )}
      </SidePanel>

      <BulkClientNamesDialog
        open={bulkNamesOpen}
        onOpenChange={setBulkNamesOpen}
        onUpdated={(updates) => {
          const names = new Map(
            updates.map((update) => [update.id, update.name]),
          );
          setItems((current) =>
            current.map((item) =>
              names.has(item.id)
                ? { ...item, name: names.get(item.id)! }
                : item,
            ),
          );
        }}
        onSuccess={(count) =>
          showToast({
            title: t("bulkNames.success", { count }),
            status: "success",
          })
        }
      />

      <EditClientDialog
        client={editingClient}
        open={Boolean(editingClient)}
        onOpenChange={(open) => {
          if (!open) setEditingClient(null);
        }}
        showToast={showToast}
        onSuccess={(updated) => {
          setItems((prev) =>
            prev.map((item) =>
              item.id === updated.id ? { ...item, ...updated } : item,
            ),
          );
        }}
      />

      <AnimatedToastStack toasts={toasts} onDismiss={dismissToast} fixed />
    </AppLayout>
  );
}
