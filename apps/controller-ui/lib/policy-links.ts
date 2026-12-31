import { useEffect, useState } from "react";
import type {
  ApiEnvelope,
  PolicyActionKind,
  PolicyDeployment,
  PolicyOption,
  PolicyPage,
  PolicyRecord,
} from "@/lib/network-types";

export interface PolicyCreateLinkParams {
  client?: string | null;
  application?: string | null;
  category?: string | null;
  action?: PolicyActionKind;
  name?: string | null;
}

export function isPolicyTargetableApplication(id?: string | null): boolean {
  if (!id) return false;
  const trimmed = id.trim();
  return (
    trimmed.length > 0 &&
    trimmed !== "unknown" &&
    !trimmed.startsWith("protocol:")
  );
}

export function buildPolicyCreateHref(params: PolicyCreateLinkParams): string {
  const search = new URLSearchParams();
  search.set("create", "1");
  if (params.action) search.set("action", params.action);
  if (params.client) search.set("client", params.client.toUpperCase());
  if (isPolicyTargetableApplication(params.application)) {
    search.set("application", params.application!.trim());
  }
  if (params.category && params.category !== "unknown") {
    search.set("category", params.category.trim());
  }
  if (params.name) search.set("name", params.name.trim());
  return `/policies?${search.toString()}`;
}

export function useActivePoliciesSummary(): {
  policies: PolicyRecord[];
  deployment: PolicyDeployment | null;
} {
  const [policies, setPolicies] = useState<PolicyRecord[]>([]);
  const [deployment, setDeployment] = useState<PolicyDeployment | null>(null);

  useEffect(() => {
    let active = true;
    const controller = new AbortController();
    async function load() {
      try {
        const gwRes = await fetch(
          "/api/policies/options?kind=gateways&page=1&page_size=10",
          { cache: "no-store", signal: controller.signal },
        );
        if (!gwRes.ok) return;
        const gwJson = (await gwRes.json()) as ApiEnvelope<{
          items: PolicyOption[];
        }>;
        const gatewayId = gwJson.data?.items?.[0]?.id;
        if (!gatewayId || !active) return;
        const [policiesRes, deployRes] = await Promise.all([
          fetch(
            `/api/policies?gateway_id=${encodeURIComponent(gatewayId)}&page=1&page_size=100`,
            { cache: "no-store", signal: controller.signal },
          ),
          fetch(
            `/api/policies/deployment?gateway_id=${encodeURIComponent(gatewayId)}`,
            { cache: "no-store", signal: controller.signal },
          ),
        ]);
        if (!active) return;
        if (policiesRes.ok) {
          const page = (await policiesRes.json()) as ApiEnvelope<PolicyPage>;
          setPolicies(page.data?.items ?? []);
        }
        if (deployRes.ok) {
          const dep = (await deployRes.json()) as ApiEnvelope<PolicyDeployment>;
          setDeployment(dep.data ?? null);
        }
      } catch {
        // Silent fallback: policy indicators are supplementary on traffic pages.
      }
    }
    void load();
    return () => {
      active = false;
      controller.abort();
    };
  }, []);

  return { policies, deployment };
}

export function countActivePoliciesForClient(
  policies: PolicyRecord[],
  mac?: string | null,
): number {
  if (!mac) return 0;
  const upper = mac.toUpperCase();
  return policies.filter(
    (record) =>
      record.spec.enabled &&
      record.spec.selectors.clients.some(
        (client) => client.toUpperCase() === upper,
      ),
  ).length;
}

export function countActivePoliciesForApplication(
  policies: PolicyRecord[],
  applicationId?: string | null,
  categoryId?: string | null,
): number {
  if (!isPolicyTargetableApplication(applicationId)) return 0;
  return policies.filter(
    (record) =>
      record.spec.enabled &&
      (record.spec.selectors.applications.includes(applicationId!) ||
        (Boolean(categoryId) &&
          categoryId !== "unknown" &&
          record.spec.selectors.categories.includes(categoryId!))),
  ).length;
}
