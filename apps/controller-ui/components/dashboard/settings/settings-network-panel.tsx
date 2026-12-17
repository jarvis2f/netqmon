"use client";

import { Activity, AlertTriangle, Network } from "lucide-react";
import { useTranslations } from "use-intl";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { useTopologyLabels } from "@/hooks/use-topology-labels";
import type { DiagnosticsInfo } from "@/lib/network-types";
import { MetricRow, SettingsSectionHeader } from "./settings-shared";

interface SettingsNetworkPanelProps {
  diagnostics: DiagnosticsInfo | null;
}

export function SettingsNetworkPanel({
  diagnostics,
}: SettingsNetworkPanelProps) {
  const t = useTranslations("settings");
  const topologyLabels = useTopologyLabels();
  const topology = diagnostics?.topology;

  return (
    <section id="section-network-dataplane" className="space-y-4">
      <SettingsSectionHeader
        title={t("networkDataplane.title")}
        description={t("networkDataplane.description")}
      />

      {topology?.topology_warnings.length ? (
        <div
          role="alert"
          className="rounded-lg border border-warning/40 bg-warning-soft p-4 text-xs text-warning"
        >
          <div className="mb-1.5 flex items-center gap-2 font-semibold">
            <AlertTriangle className="size-4 shrink-0" />
            <span>{t("networkDataplane.warnings")}</span>
          </div>
          <ul className="list-disc space-y-1 pl-5 text-foreground">
            {topology.topology_warnings.map((warning) => (
              <li key={warning}>{topologyLabels.warning(warning)}</li>
            ))}
          </ul>
        </div>
      ) : null}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader className="border-b border-border/50">
            <div className="flex items-center gap-2.5">
              <span className="rounded-md bg-accent-soft p-1.5 text-accent">
                <Network className="size-4" />
              </span>
              <CardTitle className="text-sm">
                <h3>{t("networkDataplane.logicalTopology")}</h3>
              </CardTitle>
            </div>
          </CardHeader>
          <CardContent className="pt-1">
            <MetricRow
              label={t("networkDataplane.topologyMode")}
              value={topologyLabels.value("mode", topology?.topology_mode)}
            />
            <MetricRow
              label={t("networkDataplane.agentAddress")}
              value={topology?.agent_addresses.join(", ")}
              mono
              copyable
            />
            <MetricRow
              label={t("networkDataplane.captureInterface")}
              value={topology?.capture_interface}
              mono
            />
            <MetricRow
              label={t("networkDataplane.upstreamGateway")}
              value={topology?.upstream_gateway}
              mono
              copyable
            />
            <MetricRow
              label={t("networkDataplane.nat")}
              value={topologyLabels.value("nat", topology?.nat_status)}
            />
            <MetricRow
              label={t("networkDataplane.confidence")}
              value={topology ? `${topology.confidence}%` : undefined}
              mono
            />
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="border-b border-border/50">
            <div className="flex items-center gap-2.5">
              <span className="rounded-md bg-accent-soft p-1.5 text-accent">
                <Activity className="size-4" />
              </span>
              <CardTitle className="text-sm">
                <h3>{t("networkDataplane.dataplaneHealth")}</h3>
              </CardTitle>
            </div>
          </CardHeader>
          <CardContent className="pt-1">
            <MetricRow
              label={t("networkDataplane.attachBackend")}
              value={topologyLabels.value("backend", topology?.attach_backend)}
              mono
            />
            <MetricRow
              label={t("networkDataplane.attachOrder")}
              value={topologyLabels.value("order", topology?.attach_order)}
              mono
            />
            <MetricRow
              label={t("networkDataplane.ipv4Coverage")}
              value={topologyLabels.value("coverage", topology?.ipv4_coverage)}
            />
            <MetricRow
              label={t("networkDataplane.ipv6Coverage")}
              value={topologyLabels.value("coverage", topology?.ipv6_coverage)}
            />
            <MetricRow
              label={t("networkDataplane.icmpRedirect")}
              value={topologyLabels.value("status", topology?.icmp_redirect)}
            />
            <MetricRow
              label={t("networkDataplane.softwareOffload")}
              value={topologyLabels.value(
                "status",
                topology?.software_flow_offload,
              )}
            />
            <MetricRow
              label={t("networkDataplane.hardwareOffload")}
              value={topologyLabels.value(
                "status",
                topology?.hardware_flow_offload,
              )}
            />
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader className="border-b border-border/50">
          <CardTitle className="text-sm">
            <h3>{t("networkDataplane.networks")}</h3>
          </CardTitle>
        </CardHeader>
        <CardContent className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
          {topology?.segments.length ? (
            topology.segments.map((segment) => (
              <div
                key={`${segment.interface}-${segment.subnet}`}
                className="rounded-lg border border-border/70 bg-surface-subtle/60 px-3 py-2"
              >
                <div className="font-mono text-xs font-semibold text-foreground">
                  {segment.subnet}
                </div>
                <div className="mt-0.5 text-[11px] uppercase tracking-wide text-foreground-muted">
                  {topologyLabels.value("role", segment.role)} ·{" "}
                  {segment.interface || "—"}
                </div>
              </div>
            ))
          ) : (
            <span className="text-xs text-foreground-muted">
              {t("networkDataplane.unavailable")}
            </span>
          )}
        </CardContent>
      </Card>
    </section>
  );
}
