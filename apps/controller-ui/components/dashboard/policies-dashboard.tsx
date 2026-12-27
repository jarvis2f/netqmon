"use client";

import {
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import {
  AlertTriangle,
  ArrowUpDown,
  Check,
  ChevronLeft,
  ChevronRight,
  Clock3,
  Copy,
  Download,
  FileCode2,
  History,
  Info,
  Plus,
  RefreshCw,
  Search,
  ShieldCheck,
  SlidersHorizontal,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import { useTranslations } from "use-intl";
import { AppLayout } from "@/components/app-shell/app-layout";
import {
  downloadPolicyYamlFile,
  GatewayAuditPanel,
  getIanaTimezones,
  localizeYamlError,
  PolicyImportDialog,
} from "@/components/dashboard/policy-audit-import";
import {
  defaultPreviewInput,
  formatMbps,
  OptionPicker,
  PolicyPreviewPanel,
  policyReasonText,
  type PolicyPreviewInput,
  type PolicyTranslate,
} from "@/components/dashboard/policy-preview-picker";
import { SidePanel } from "@/components/overlays/side-panel";
import { EmptyState } from "@/components/states/empty-state";
import { ErrorState } from "@/components/states/error-state";
import { SkeletonBox } from "@/components/states/loading-state";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { SimpleTooltip } from "@/components/ui/tooltip";
import { copyText } from "@/lib/clipboard";
import { useRouter } from "@/lib/navigation";
import { extractApiError } from "@/lib/operational-diagnostics";
import {
  formatPolicyYaml,
  parsePolicyYaml,
  PolicyYamlError,
} from "@/lib/policy-yaml";
import { cn } from "@/lib/utils";
import type {
  ApiEnvelope,
  PolicyActionKind,
  PolicyDetail,
  PolicyDeployment,
  PolicyOption,
  PolicyPage,
  PolicyPreviewRequest,
  PolicyPreviewResult,
  PolicyRecord,
  PolicyScheduleWindow,
  PolicySpecV1,
  PolicyTrafficMetrics,
  PolicyValidation,
  PolicyWeekday,
} from "@/lib/network-types";

const PAGE_SIZE = 10;
const FETCH_PAGE_SIZE = 100;
const EMERGENCY_RECOVERY_COMMAND = "rm -f /etc/netqmon/policy.disabled";
const WEEKDAYS: PolicyWeekday[] = [
  "mon",
  "tue",
  "wed",
  "thu",
  "fri",
  "sat",
  "sun",
];
const ACTIONS: PolicyActionKind[] = ["block", "allow", "limit"];
const EXECUTION_FILTERS = [
  "all",
  "applied",
  "failed",
  "degraded",
  "unsupported",
  "partial",
  "pending",
  "offline",
  "disabled",
] as const;
const CAPABILITY_KEYS = [
  "client_block",
  "client_limit",
  "client_total_limit",
  "application_block",
  "application_limit",
] as const;

type SortField = "priority" | "name" | "updated";
type SortOrder = "asc" | "desc";
type DashboardConfirmation =
  | { kind: "toggle" | "delete"; record: PolicyRecord }
  | { kind: "republish" }
  | {
      kind: "batch";
      operation: "enable" | "disable" | "delete";
      records: PolicyRecord[];
    };

export interface PolicyInitialCreate {
  client?: string;
  application?: string;
  category?: string;
  action?: PolicyActionKind;
  name?: string;
}

class PolicyRequestError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code?: string,
    readonly details?: unknown,
  ) {
    super(message);
  }
}

async function requestData<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, { cache: "no-store", ...init });
  if (response.status === 204) return undefined as T;
  let payload: ApiEnvelope<T>;
  try {
    payload = (await response.json()) as ApiEnvelope<T>;
  } catch {
    throw new PolicyRequestError(
      "Unexpected response from Collector",
      response.status,
    );
  }
  if (!response.ok) {
    const normalized = extractApiError(payload, response.status);
    throw new PolicyRequestError(
      normalized.message,
      response.status,
      normalized.code,
      normalized.details,
    );
  }
  return payload.data;
}

function defaultSpec(gatewayId: string): PolicySpecV1 {
  return {
    schema_version: 1,
    gateway_id: gatewayId,
    name: "",
    description: "",
    enabled: false,
    priority: 500,
    selectors: {
      clients: [],
      applications: [],
      categories: [],
      min_application_confidence: 0.8,
    },
    network: { scope: "internet", direction: "both" },
    action: { type: "block", download_bps: null, upload_bps: null },
    schedule: null,
  };
}

function buildPrefilledSpec(
  gatewayId: string,
  prefill: PolicyInitialCreate,
): PolicySpecV1 {
  const base = defaultSpec(gatewayId);
  const actionType = prefill.action ?? "limit";
  return {
    ...base,
    name: prefill.name?.trim() ?? "",
    selectors: {
      ...base.selectors,
      clients: prefill.client ? [prefill.client.trim().toUpperCase()] : [],
      applications: prefill.application ? [prefill.application.trim()] : [],
      categories: prefill.category ? [prefill.category.trim()] : [],
    },
    action: {
      type: actionType,
      download_bps: actionType === "limit" ? 10_000_000 : null,
      upload_bps: null,
    },
  };
}

function apiErrorText(error: unknown) {
  return error instanceof Error ? error.message : String(error);
}

function selectorSummary(spec: PolicySpecV1, t: (key: string) => string) {
  const parts = [
    ...spec.selectors.clients,
    ...spec.selectors.applications.map((id) => `app:${id}`),
    ...spec.selectors.categories.map((id) => `category:${id}`),
  ];
  return parts.length ? parts.join(", ") : t("anySelector");
}

function actionSummary(spec: PolicySpecV1, t: (key: string) => string) {
  if (spec.action.type !== "limit") return t(`actions.${spec.action.type}`);
  const rates = [
    spec.action.download_bps !== null
      ? `${t("download")} ${formatMbps(spec.action.download_bps)}`
      : null,
    spec.action.upload_bps !== null
      ? `${t("upload")} ${formatMbps(spec.action.upload_bps)}`
      : null,
  ].filter(Boolean);
  return `${t("actions.limit")} · ${rates.join(" / ")}`;
}

function formatBytes(value: number) {
  if (value < 1_000) return `${value} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let scaled = value / 1_000;
  let unit = units[0];
  for (let index = 1; scaled >= 1_000 && index < units.length; index += 1) {
    scaled /= 1_000;
    unit = units[index];
  }
  return `${scaled.toFixed(scaled >= 100 ? 0 : 1)} ${unit}`;
}

function formatTimestamp(timestamp: number | null | undefined) {
  return timestamp === null || timestamp === undefined
    ? null
    : new Date(timestamp).toLocaleString();
}

function statusClass(status: string) {
  if (status === "applied") {
    return "border-success/30 bg-success-soft text-success";
  }
  if (status === "failed") {
    return "border-danger/30 bg-danger-soft text-danger";
  }
  if (
    ["unsupported", "degraded", "partial", "pending", "offline"].includes(
      status,
    )
  ) {
    return "border-warning/30 bg-warning-soft text-warning";
  }
  return "border-border bg-surface-subtle text-foreground-muted";
}

function isOvernightWindow(window: PolicyScheduleWindow): boolean {
  if (!window.start || !window.end || window.end === "24:00") return false;
  return window.start > window.end;
}

function visualUnsupportedPath(value: unknown): string | null {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return "spec";
  }
  const spec = value as Record<string, unknown>;
  const allowedTop = new Set([
    "schema_version",
    "gateway_id",
    "name",
    "description",
    "enabled",
    "priority",
    "selectors",
    "network",
    "action",
    "schedule",
  ]);
  const extraTop = Object.keys(spec).find((key) => !allowedTop.has(key));
  if (extraTop) return extraTop;
  const selectors = spec.selectors as Record<string, unknown> | undefined;
  if (!selectors || typeof selectors !== "object" || Array.isArray(selectors))
    return "selectors";
  const selectorKey = Object.keys(selectors).find(
    (key) =>
      ![
        "clients",
        "applications",
        "categories",
        "min_application_confidence",
      ].includes(key),
  );
  if (selectorKey) return `selectors.${selectorKey}`;
  const network = spec.network as Record<string, unknown> | undefined;
  if (!network || typeof network !== "object" || Array.isArray(network))
    return "network";
  const networkKey = Object.keys(network).find(
    (key) => !["scope", "direction"].includes(key),
  );
  if (networkKey) return `network.${networkKey}`;
  const action = spec.action as Record<string, unknown> | undefined;
  if (!action || typeof action !== "object" || Array.isArray(action))
    return "action";
  const actionKey = Object.keys(action).find(
    (key) => !["type", "download_bps", "upload_bps"].includes(key),
  );
  if (actionKey) return `action.${actionKey}`;
  if (spec.schedule !== null && spec.schedule !== undefined) {
    const schedule = spec.schedule as Record<string, unknown> | undefined;
    if (!schedule || typeof schedule !== "object" || Array.isArray(schedule))
      return "schedule";
    const scheduleKey = Object.keys(schedule).find(
      (key) => !["timezone", "windows"].includes(key),
    );
    if (scheduleKey) return `schedule.${scheduleKey}`;
    if (Array.isArray(schedule.windows)) {
      if (schedule.windows.length > 32) return "schedule.windows";
      for (const [index, rawWindow] of schedule.windows.entries()) {
        if (
          !rawWindow ||
          typeof rawWindow !== "object" ||
          Array.isArray(rawWindow)
        )
          return `schedule.windows[${index}]`;
        const window = rawWindow as Record<string, unknown>;
        const windowKey = Object.keys(window).find(
          (key) => !["days", "start", "end"].includes(key),
        );
        if (windowKey) return `schedule.windows[${index}].${windowKey}`;
      }
    }
  }
  return null;
}

function isPolicySpec(value: unknown): value is PolicySpecV1 {
  if (visualUnsupportedPath(value)) return false;
  const spec = value as PolicySpecV1;
  return (
    spec.schema_version === 1 &&
    typeof spec.gateway_id === "string" &&
    typeof spec.name === "string" &&
    typeof spec.description === "string" &&
    typeof spec.enabled === "boolean" &&
    Number.isInteger(spec.priority) &&
    Array.isArray(spec.selectors.clients) &&
    Array.isArray(spec.selectors.applications) &&
    Array.isArray(spec.selectors.categories) &&
    typeof spec.selectors.min_application_confidence === "number" &&
    (spec.network?.scope === "internet" ||
      (spec.network?.scope === "agent" && isClientTotalLimit(spec))) &&
    spec.network?.direction === "both" &&
    ACTIONS.includes(spec.action?.type) &&
    (spec.schedule === null ||
      (typeof spec.schedule.timezone === "string" &&
        Array.isArray(spec.schedule.windows) &&
        spec.schedule.windows.every(
          (window) =>
            Array.isArray(window.days) &&
            typeof window.start === "string" &&
            typeof window.end === "string",
        )))
  );
}

function isClientTotalLimit(spec: PolicySpecV1) {
  return (
    spec.action?.type === "limit" &&
    spec.selectors.clients.length > 0 &&
    spec.selectors.applications.length === 0 &&
    spec.selectors.categories.length === 0
  );
}

function withVisualScope(spec: PolicySpecV1): PolicySpecV1 {
  return {
    ...spec,
    network: {
      ...spec.network,
      scope: isClientTotalLimit(spec) ? spec.network.scope : "internet",
    },
  };
}

export function PoliciesDashboard({
  username,
  initialCreate,
}: {
  username: string;
  initialCreate?: PolicyInitialCreate;
}) {
  const t = useTranslations("policies") as unknown as PolicyTranslate;
  const common = useTranslations("common");
  const tA11y = useTranslations("accessibility");
  const router = useRouter();
  const [gatewayOptions, setGatewayOptions] = useState<PolicyOption[]>([]);
  const [gatewayId, setGatewayId] = useState("");
  const [pageData, setPageData] = useState<PolicyPage | null>(null);
  const [deployment, setDeployment] = useState<PolicyDeployment | null>(null);
  const [policies, setPolicies] = useState<PolicyRecord[]>([]);
  const [loadingGateways, setLoadingGateways] = useState(true);
  const [gatewaysReady, setGatewaysReady] = useState(false);
  const [loading, setLoading] = useState(false);
  const gatewayRequestSeq = useRef(0);
  const policiesRequestSeq = useRef(0);
  const loadedPoliciesRevisionRef = useRef<number | null>(null);
  const latestDeploymentRevisionRef = useRef<number | null>(null);
  const detailFetchedAtRef = useRef(0);
  const prevEditorOpenRef = useRef(false);
  const consumedInitialCreateRef = useRef(false);
  const [pageError, setPageError] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [actionFilter, setActionFilter] = useState("all");
  const [stateFilter, setStateFilter] = useState("all");
  const [executionFilter, setExecutionFilter] = useState("all");
  const [sortField, setSortField] = useState<SortField>("priority");
  const [sortOrder, setSortOrder] = useState<SortOrder>("asc");
  const [page, setPage] = useState(1);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [editor, setEditor] = useState<{
    record: PolicyRecord | null;
    initialSpec?: PolicySpecV1;
  } | null>(null);
  const [detail, setDetail] = useState<PolicyDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [auditOpen, setAuditOpen] = useState(false);
  const [importOpen, setImportOpen] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [copiedCommand, setCopiedCommand] = useState(false);
  const [confirmation, setConfirmation] =
    useState<DashboardConfirmation | null>(null);
  const [confirmationPending, setConfirmationPending] = useState(false);
  const [republishing, setRepublishing] = useState(false);
  const [previewOpen, setPreviewOpen] = useState(false);
  const [previewDraft, setPreviewDraft] = useState<{
    spec: PolicySpecV1;
    policyId?: string;
  } | null>(null);
  const [previewInput, setPreviewInput] = useState<PolicyPreviewInput>(() =>
    defaultPreviewInput(),
  );
  const [previewResult, setPreviewResult] =
    useState<PolicyPreviewResult | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewError, setPreviewError] = useState<string | null>(null);

  const editorOpenRef = useRef(false);
  useEffect(() => {
    editorOpenRef.current = editor !== null;
  }, [editor]);

  const runPolicyPreview = async () => {
    if (!gatewayId) return;
    setPreviewLoading(true);
    setPreviewError(null);
    setPreviewResult(null);
    const parsedTime = previewInput.use_now
      ? Date.now()
      : Date.parse(previewInput.custom_at_local);
    const atMs =
      Number.isFinite(parsedTime) && parsedTime >= 0 ? parsedTime : Date.now();
    try {
      const payload: PolicyPreviewRequest = {
        gateway_id: gatewayId,
        client_mac: previewInput.client_mac,
        application_id:
          previewInput.mode === "client" ? "" : previewInput.application_id,
        category_id:
          previewInput.mode === "client" ? "unknown" : previewInput.category_id,
        application_confidence: previewInput.application_confidence,
        scope: "internet",
        at_ms: atMs,
        ...(previewDraft
          ? {
              draft_spec: previewDraft.spec,
              draft_policy_id: previewDraft.policyId ?? null,
            }
          : {}),
      };
      const result = await requestData<PolicyPreviewResult>(
        "/api/policies/preview",
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(payload),
        },
      );
      setPreviewResult(result);
    } catch (error) {
      setPreviewError(apiErrorText(error));
    } finally {
      setPreviewLoading(false);
    }
  };

  const openDraftPreview = (spec: PolicySpecV1, policyId?: string) => {
    const isClientOnly =
      spec.selectors.applications.length === 0 &&
      spec.selectors.categories.length === 0;
    setPreviewDraft({ spec, policyId });
    setPreviewInput((current) => ({
      ...current,
      mode: isClientOnly ? "client" : "application",
      client_mac: spec.selectors.clients[0] ?? "",
      application_id: spec.selectors.applications[0] ?? "",
      category_id: spec.selectors.categories[0] ?? "unknown",
      application_confidence: spec.selectors.min_application_confidence,
    }));
    setPreviewResult(null);
    setPreviewError(null);
    setPreviewOpen(true);
  };

  const loadGateways = useCallback(async () => {
    const requestId = ++gatewayRequestSeq.current;
    setLoadingGateways(true);
    setGatewaysReady(false);
    setPageError(null);
    try {
      const result = await requestData<{ items: PolicyOption[] }>(
        "/api/policies/options?kind=gateways&page=1&page_size=100",
      );
      if (requestId !== gatewayRequestSeq.current) return;
      setGatewayOptions(result.items);
      const nextGatewayId = result.items[0]?.id || "";
      setGatewayId((current) =>
        result.items.some((item) => item.id === current)
          ? current
          : nextGatewayId,
      );
      if (nextGatewayId) {
        setLoading(true);
      }
      setGatewaysReady(true);
    } catch (error) {
      if (requestId !== gatewayRequestSeq.current) return;
      setPageError(apiErrorText(error));
    } finally {
      if (requestId === gatewayRequestSeq.current) {
        setLoadingGateways(false);
      }
    }
  }, []);

  const loadPolicies = useCallback(async () => {
    const requestId = ++policiesRequestSeq.current;
    if (!gatewayId) {
      loadedPoliciesRevisionRef.current = null;
      latestDeploymentRevisionRef.current = null;
      setPolicies([]);
      setPageData(null);
      setDeployment(null);
      setLoading(false);
      return;
    }
    setLoading(true);
    setPageError(null);
    try {
      const fetchPage = (pageNumber: number) =>
        requestData<PolicyPage>(
          `/api/policies?gateway_id=${encodeURIComponent(gatewayId)}&page=${pageNumber}&page_size=${FETCH_PAGE_SIZE}`,
        );
      const [first, status] = await Promise.all([
        fetchPage(1),
        requestData<PolicyDeployment>(
          `/api/policies/deployment?gateway_id=${encodeURIComponent(gatewayId)}`,
        ),
      ]);
      if (requestId !== policiesRequestSeq.current) return;
      const pages = Math.ceil(first.total / FETCH_PAGE_SIZE);
      const additional = await Promise.all(
        Array.from({ length: Math.max(0, pages - 1) }, (_, index) =>
          fetchPage(index + 2),
        ),
      );
      if (requestId !== policiesRequestSeq.current) return;
      const allPages = [first, ...additional];
      if (
        allPages.some(
          (result) => result.desired_revision !== first.desired_revision,
        )
      ) {
        throw new PolicyRequestError(
          t("listChangedRetry"),
          409,
          "revision_conflict",
        );
      }
      const nextItems = allPages.flatMap((result) => result.items);
      loadedPoliciesRevisionRef.current = first.desired_revision;
      latestDeploymentRevisionRef.current = status.desired_revision;
      setPolicies(nextItems);
      setPageData(first);
      setDeployment(status);
      setSelectedIds((current) =>
        current.filter((id) => nextItems.some((item) => item.id === id)),
      );
      setPage(1);
    } catch (error) {
      if (requestId !== policiesRequestSeq.current) return;
      setPageError(apiErrorText(error));
    } finally {
      if (requestId === policiesRequestSeq.current) {
        setLoading(false);
      }
    }
  }, [gatewayId, t]);

  useEffect(() => {
    const timer = window.setTimeout(() => void loadGateways(), 0);
    return () => window.clearTimeout(timer);
  }, [loadGateways]);

  useEffect(() => {
    if (loadingGateways || !gatewaysReady) return;
    const timer = window.setTimeout(() => void loadPolicies(), 0);
    return () => window.clearTimeout(timer);
  }, [loadingGateways, gatewaysReady, loadPolicies]);

  useEffect(() => {
    if (
      !initialCreate ||
      consumedInitialCreateRef.current ||
      !gatewayId ||
      loadingGateways
    ) {
      return;
    }
    consumedInitialCreateRef.current = true;
    setEditor({
      record: null,
      initialSpec: buildPrefilledSpec(gatewayId, initialCreate),
    });
    router.replace("/policies", { scroll: false });
  }, [gatewayId, initialCreate, loadingGateways, router]);

  // Reload list if a remote desired_revision bump arrived while the editor was open.
  useEffect(() => {
    const isOpen = editor !== null;
    const wasOpen = prevEditorOpenRef.current;
    prevEditorOpenRef.current = isOpen;
    if (
      wasOpen &&
      !isOpen &&
      latestDeploymentRevisionRef.current !== null &&
      loadedPoliciesRevisionRef.current !== null &&
      latestDeploymentRevisionRef.current !== loadedPoliciesRevisionRef.current
    ) {
      const timer = window.setTimeout(() => void loadPolicies(), 0);
      return () => window.clearTimeout(timer);
    }
  }, [editor, loadPolicies]);

  // 5-second live deployment poll merged into policies, anomaly stats, desired revision, and open detail drawer.
  useEffect(() => {
    if (!gatewayId) return;
    let active = true;
    const refreshDeployment = async () => {
      if (typeof document !== "undefined" && document.hidden) return;
      const pollStartedAt = Date.now();
      try {
        const status = await requestData<PolicyDeployment>(
          `/api/policies/deployment?gateway_id=${encodeURIComponent(gatewayId)}`,
        );
        if (!active) return;
        latestDeploymentRevisionRef.current = status.desired_revision;
        setDeployment(status);
        setPageData((current) =>
          current
            ? {
                ...current,
                desired_revision: status.desired_revision,
                applied_revision: status.applied_revision,
                capabilities: status.capabilities,
              }
            : current,
        );
        const byId = new Map(
          (status.policies ?? []).map((item) => [item.policy_id, item]),
        );
        if (byId.size > 0) {
          setPolicies((current) =>
            current.map((record) => {
              const live = byId.get(record.id);
              if (!live) return record;
              return {
                ...record,
                execution_status: live.status ?? record.execution_status,
                execution_reason_code:
                  live.reason_code !== undefined
                    ? live.reason_code
                    : record.execution_reason_code,
                execution_message:
                  live.message !== undefined
                    ? live.message
                    : record.execution_message,
                execution_details:
                  live.details !== undefined
                    ? live.details
                    : record.execution_details,
              };
            }),
          );
        }
        if (pollStartedAt >= detailFetchedAtRef.current) {
          setDetail((current) => {
            if (!current) return current;
            const live = byId.get(current.policy.id);
            return {
              ...current,
              desired_revision: status.desired_revision,
              applied_revision: status.applied_revision,
              policy: live
                ? {
                    ...current.policy,
                    execution_status:
                      live.status ?? current.policy.execution_status,
                    execution_reason_code:
                      live.reason_code !== undefined
                        ? live.reason_code
                        : current.policy.execution_reason_code,
                    execution_message:
                      live.message !== undefined
                        ? live.message
                        : current.policy.execution_message,
                    execution_details:
                      live.details !== undefined
                        ? live.details
                        : current.policy.execution_details,
                  }
                : current.policy,
            };
          });
        }
        if (
          loadedPoliciesRevisionRef.current !== null &&
          status.desired_revision !== loadedPoliciesRevisionRef.current &&
          !editorOpenRef.current
        ) {
          void loadPolicies();
        }
      } catch {}
    };
    const handleVisibilityChange = () => {
      if (!document.hidden) void refreshDeployment();
    };
    const timer = window.setInterval(() => void refreshDeployment(), 5_000);
    document.addEventListener("visibilitychange", handleVisibilityChange);
    return () => {
      active = false;
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", handleVisibilityChange);
    };
  }, [gatewayId, loadPolicies]);

  const mergedPolicies = policies;
  const liveDetail = detail;

  const effectiveDesiredRevision =
    deployment?.desired_revision ?? pageData?.desired_revision ?? 0;

  const filteredPolicies = useMemo(() => {
    const normalizedQuery = query.trim().toLocaleLowerCase();
    const list = mergedPolicies.filter((record) => {
      const searchText = [
        record.spec.name,
        record.spec.description,
        ...record.spec.selectors.clients,
        ...record.spec.selectors.applications,
        ...record.spec.selectors.categories,
      ]
        .join(" ")
        .toLocaleLowerCase();
      const effectiveExec = record.spec.enabled
        ? record.execution_status
        : "disabled";
      return (
        (!normalizedQuery || searchText.includes(normalizedQuery)) &&
        (actionFilter === "all" || record.spec.action.type === actionFilter) &&
        (stateFilter === "all" ||
          (stateFilter === "enabled" && record.spec.enabled) ||
          (stateFilter === "disabled" && !record.spec.enabled)) &&
        (executionFilter === "all" || effectiveExec === executionFilter)
      );
    });
    const direction = sortOrder === "asc" ? 1 : -1;
    return [...list].sort((left, right) => {
      if (sortField === "name") {
        return (
          left.spec.name.localeCompare(right.spec.name) * direction ||
          left.id.localeCompare(right.id)
        );
      }
      if (sortField === "updated") {
        return (
          (left.updated_at_ms - right.updated_at_ms) * direction ||
          left.id.localeCompare(right.id)
        );
      }
      return (
        (left.spec.priority - right.spec.priority) * direction ||
        left.id.localeCompare(right.id)
      );
    });
  }, [
    mergedPolicies,
    query,
    actionFilter,
    stateFilter,
    executionFilter,
    sortField,
    sortOrder,
  ]);

  const toggleSort = (field: SortField) => {
    if (sortField === field) {
      setSortOrder((current) => (current === "asc" ? "desc" : "asc"));
    } else {
      setSortField(field);
      setSortOrder(field === "updated" ? "desc" : "asc");
    }
    setPage(1);
  };

  const pageCount = Math.max(1, Math.ceil(filteredPolicies.length / PAGE_SIZE));
  const visiblePolicies = filteredPolicies.slice(
    (page - 1) * PAGE_SIZE,
    page * PAGE_SIZE,
  );
  const allVisibleSelected =
    visiblePolicies.length > 0 &&
    visiblePolicies.every((record) => selectedIds.includes(record.id));
  const selectedRecords = useMemo(
    () => mergedPolicies.filter((record) => selectedIds.includes(record.id)),
    [mergedPolicies, selectedIds],
  );

  const openDetail = useCallback(async (record: PolicyRecord) => {
    setDetailLoading(true);
    setDetail(null);
    const fetchedAt = Date.now();
    try {
      const next = await requestData<PolicyDetail>(
        `/api/policies/${encodeURIComponent(record.id)}`,
      );
      detailFetchedAtRef.current = fetchedAt;
      setDetail(next);
    } catch (error) {
      setNotice(apiErrorText(error));
    } finally {
      setDetailLoading(false);
    }
  }, []);

  const handleDomainOrConflictError = async (error: unknown) => {
    if (error instanceof PolicyRequestError && error.status === 409) {
      if (error.code === "revision_conflict") {
        setNotice(t("messages.conflict"));
        await loadPolicies();
        return;
      }
      setNotice(
        policyReasonText(error.code ?? null, error.message, t) ?? error.message,
      );
      return;
    }
    setNotice(apiErrorText(error));
  };

  const mutateEnabled = async (record: PolicyRecord) => {
    const nextEnabled = !record.spec.enabled;
    try {
      await requestData(
        `/api/policies/${encodeURIComponent(record.id)}/enabled`,
        {
          method: "PATCH",
          headers: {
            "content-type": "application/json",
            "if-match": `"rev:${effectiveDesiredRevision}"`,
            "x-expected-policy-version": String(record.version),
          },
          body: JSON.stringify({ enabled: nextEnabled }),
        },
      );
      setNotice(t(nextEnabled ? "messages.enabled" : "messages.disabled"));
      await loadPolicies();
    } catch (error) {
      await handleDomainOrConflictError(error);
    }
  };

  const removePolicy = async (record: PolicyRecord) => {
    try {
      await requestData(`/api/policies/${encodeURIComponent(record.id)}`, {
        method: "DELETE",
        headers: { "if-match": `"rev:${effectiveDesiredRevision}"` },
      });
      setNotice(t("messages.deleted"));
      await loadPolicies();
    } catch (error) {
      await handleDomainOrConflictError(error);
    }
  };

  const runBatchMutation = async (
    operation: "enable" | "disable" | "delete",
    records: PolicyRecord[],
  ) => {
    let currentRev = effectiveDesiredRevision;
    let completed = 0;
    try {
      for (const record of records) {
        if (operation === "delete") {
          await requestData(`/api/policies/${encodeURIComponent(record.id)}`, {
            method: "DELETE",
            headers: { "if-match": `"rev:${currentRev}"` },
          });
          currentRev += 1;
          completed += 1;
        } else {
          const nextEnabled = operation === "enable";
          if (record.spec.enabled === nextEnabled) continue;
          const updated = await requestData<{ desired_revision: number }>(
            `/api/policies/${encodeURIComponent(record.id)}/enabled`,
            {
              method: "PATCH",
              headers: {
                "content-type": "application/json",
                "if-match": `"rev:${currentRev}"`,
                "x-expected-policy-version": String(record.version),
              },
              body: JSON.stringify({ enabled: nextEnabled }),
            },
          );
          currentRev = updated.desired_revision;
          completed += 1;
        }
      }
      setSelectedIds([]);
      setNotice(t(`batch.completed.${operation}`, { count: completed }));
      await loadPolicies();
    } catch (error) {
      await handleDomainOrConflictError(error);
      if (completed > 0) await loadPolicies();
    }
  };

  const republishPolicies = async () => {
    if (!gatewayId || republishing) return;
    setRepublishing(true);
    try {
      await requestData(
        `/api/policies/republish?gateway_id=${encodeURIComponent(gatewayId)}`,
        {
          method: "POST",
        },
      );
      setNotice(t("messages.republished"));
      await loadPolicies();
    } catch (error) {
      setNotice(apiErrorText(error));
    } finally {
      setRepublishing(false);
    }
  };

  const confirmAction = async () => {
    if (!confirmation || confirmationPending) return;
    setConfirmationPending(true);
    try {
      if (confirmation.kind === "toggle")
        await mutateEnabled(confirmation.record);
      else if (confirmation.kind === "delete")
        await removePolicy(confirmation.record);
      else if (confirmation.kind === "batch")
        await runBatchMutation(confirmation.operation, confirmation.records);
      else await republishPolicies();
    } finally {
      setConfirmationPending(false);
      setConfirmation(null);
    }
  };

  const confirmationAction =
    confirmation?.kind === "toggle"
      ? confirmation.record.spec.enabled
        ? "disable"
        : "enable"
      : confirmation?.kind === "batch"
        ? confirmation.operation
        : confirmation?.kind;

  const deploymentStatus = deployment?.status ?? "not_deployed";
  const isEmergencyDisabled =
    deployment?.last_error_code === "emergency_disabled";
  const isRevisionRollback =
    deployment?.last_error_code === "revision_rollback_detected";
  const hasCapabilityIssue = Boolean(
    deployment &&
    !isEmergencyDisabled &&
    !isRevisionRollback &&
    ((deployment.agent_connected &&
      (!deployment.capabilities.enforcement_supported ||
        deployment.capabilities.status === "degraded")) ||
      (!deployment.agent_connected &&
        mergedPolicies.some((record) => record.spec.enabled))),
  );
  const flowStats = deployment?.flow_enforcement ?? null;
  const showFlowStats = Boolean(
    flowStats &&
    (flowStats.active_enforced_flows > 0 ||
      flowStats.in_flight_commands > 0 ||
      flowStats.ack_applied > 0 ||
      flowStats.ack_partial > 0 ||
      flowStats.ack_unsupported > 0 ||
      flowStats.ack_failed > 0 ||
      flowStats.ack_expired > 0 ||
      flowStats.partial_alias_coverage_count > 0),
  );

  const duplicatePolicy = (record: PolicyRecord) => {
    const cloned: PolicySpecV1 = {
      ...structuredClone(record.spec),
      name: `${record.spec.name} (${t("copySuffix")})`.slice(0, 100),
      enabled: false,
    };
    setEditor({ record: null, initialSpec: cloned });
  };

  return (
    <AppLayout
      title={t("title")}
      subtitle={t("subtitle")}
      username={username}
      toolbar={
        <div className="flex w-full flex-col gap-2 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex flex-1 flex-wrap items-center gap-2">
            <label className="min-w-[180px] flex-1 sm:max-w-xs">
              <span className="sr-only">{t("search")}</span>
              <Input
                value={query}
                onChange={(event) => {
                  setQuery(event.target.value);
                  setPage(1);
                }}
                placeholder={t("searchPlaceholder")}
                leftIcon={<Search className="size-3.5" />}
                rightIcon={
                  query ? (
                    <button
                      type="button"
                      onMouseDown={(event) => event.preventDefault()}
                      onClick={() => {
                        setQuery("");
                        setPage(1);
                      }}
                      aria-label={tA11y("search.clear")}
                      className="flex size-5 items-center justify-center rounded-sm text-foreground-muted transition-colors hover:bg-surface-hover hover:text-foreground"
                    >
                      <X className="size-3.5" />
                    </button>
                  ) : undefined
                }
                classNames={{ rightIcon: "right-2" }}
              />
            </label>
            <Select
              value={actionFilter}
              onValueChange={(value) => {
                setActionFilter(value);
                setPage(1);
              }}
            >
              <SelectTrigger
                className="h-8 w-[124px] sm:w-32"
                aria-label={t("actionFilter")}
              >
                <SelectValue>
                  {actionFilter === "all"
                    ? t("allActions")
                    : t(`actions.${actionFilter}`)}
                </SelectValue>
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">{t("allActions")}</SelectItem>
                {ACTIONS.map((action) => (
                  <SelectItem key={action} value={action}>
                    {t(`actions.${action}`)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Select
              value={stateFilter}
              onValueChange={(value) => {
                setStateFilter(value);
                setPage(1);
              }}
            >
              <SelectTrigger
                className="h-8 w-[124px] sm:w-32"
                aria-label={t("stateFilter")}
              >
                <SelectValue>
                  {stateFilter === "all"
                    ? t("allStates")
                    : stateFilter === "enabled"
                      ? t("enabled")
                      : t("disabled")}
                </SelectValue>
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">{t("allStates")}</SelectItem>
                <SelectItem value="enabled">{t("enabled")}</SelectItem>
                <SelectItem value="disabled">{t("disabled")}</SelectItem>
              </SelectContent>
            </Select>
            <Select
              value={executionFilter}
              onValueChange={(value) => {
                setExecutionFilter(value);
                setPage(1);
              }}
            >
              <SelectTrigger
                className="h-8 w-[136px] sm:w-36"
                aria-label={t("executionFilter")}
              >
                <SelectValue>
                  {executionFilter === "all"
                    ? t("allExecutionStates")
                    : executionFilter === "disabled"
                      ? t("disabled")
                      : t(`execution.${executionFilter}`)}
                </SelectValue>
              </SelectTrigger>
              <SelectContent>
                {EXECUTION_FILTERS.map((status) => (
                  <SelectItem key={status} value={status}>
                    {status === "all"
                      ? t("allExecutionStates")
                      : status === "disabled"
                        ? t("disabled")
                        : t(`execution.${status}`)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Button
              variant="outline"
              onClick={() => void loadPolicies()}
              disabled={loading}
              className="gap-2"
            >
              <RefreshCw className={cn("size-4", loading && "animate-spin")} />{" "}
              {common("actions.refresh")}
            </Button>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="outline"
              onClick={() => setAuditOpen(true)}
              disabled={!gatewayId}
              className="gap-1.5"
            >
              <History className="size-4" />
              {t("gatewayAudit.open")}
            </Button>
            <Button
              variant="outline"
              onClick={() => setImportOpen(true)}
              disabled={!gatewayId}
              className="gap-1.5"
            >
              <Upload className="size-4" />
              {t("importExport.import")}
            </Button>
            {filteredPolicies.length > 0 && (
              <Button
                variant="outline"
                onClick={() =>
                  downloadPolicyYamlFile(
                    filteredPolicies.map((item) => item.spec),
                    `${gatewayId || "policies"}-policies.yaml`,
                  )
                }
                className="gap-1.5"
              >
                <Download className="size-4" />
                {t("importExport.export")}
              </Button>
            )}
            <Button
              variant="outline"
              onClick={() => {
                setPreviewDraft(null);
                setPreviewResult(null);
                setPreviewError(null);
                setPreviewOpen(true);
              }}
              disabled={!gatewayId}
              className="gap-2"
            >
              <ShieldCheck className="size-4" /> {t("preview.open")}
            </Button>
            <Button
              onClick={() => setEditor({ record: null })}
              disabled={!gatewayId}
              className="gap-2"
              aria-label={t("create")}
            >
              <Plus className="size-4" /> {t("create")}
            </Button>
          </div>
        </div>
      }
    >
      <div className="w-full min-w-0 space-y-4 pb-6">
        <section
          className="grid auto-rows-fr items-stretch gap-3 sm:grid-cols-2 xl:grid-cols-4"
          aria-label={t("overview")}
        >
          <StatCard
            label={t("totalPolicies")}
            value={pageData?.total ?? mergedPolicies.length}
            hint={t("totalPoliciesHint")}
            icon={<SlidersHorizontal className="size-4" />}
          />
          <StatCard
            label={t("enabledPolicies")}
            value={
              mergedPolicies.filter((record) => record.spec.enabled).length
            }
            hint={t("desiredOnly")}
            icon={<ShieldCheck className="size-4" />}
          />
          <StatCard
            label={t("notDeployedPolicies")}
            value={
              mergedPolicies.filter(
                (record) =>
                  record.spec.enabled &&
                  ["unsupported", "failed", "partial", "degraded"].includes(
                    record.execution_status,
                  ),
              ).length
            }
            hint={t("neverShowActive")}
            icon={<Clock3 className="size-4" />}
          />
          <div
            className="h-full min-h-40 min-w-0 rounded-lg border border-border bg-surface p-3"
            role="group"
            aria-label={t("deployment")}
          >
            <div className="flex h-full flex-col justify-between gap-2">
              <div className="flex min-w-0 items-center justify-between gap-2">
                <p className="min-w-0 truncate text-xs font-medium text-foreground-muted">
                  {t("deployment")}
                </p>
                <div className="flex shrink-0 items-center gap-1.5">
                  <SimpleTooltip
                    content={
                      <div className="max-w-xs space-y-1 whitespace-normal text-left text-[11px] font-normal leading-4">
                        <p>{t(`deploymentStatusHint.${deploymentStatus}`)}</p>
                        {deployment?.last_error_code && (
                          <p className="text-warning">
                            {policyReasonText(
                              deployment.last_error_code,
                              deployment.last_error_message,
                              t,
                            )}
                          </p>
                        )}
                        {deployment?.capabilities && (
                          <div className="border-t border-background/20 pt-1">
                            {CAPABILITY_KEYS.map((capability) => (
                              <p key={capability}>
                                {t(`capabilities.${capability}`)}:{" "}
                                {t(
                                  `capabilityStatus.${deployment.capabilities[capability] ?? "unknown"}`,
                                )}
                              </p>
                            ))}
                          </div>
                        )}
                        <p className="border-t border-background/20 pt-1">
                          {t("lastAck", {
                            time:
                              formatTimestamp(
                                deployment?.last_reported_at_ms,
                              ) ?? t("never"),
                          })}
                          <br />
                          {t("lastHeartbeat", {
                            time:
                              formatTimestamp(
                                deployment?.last_heartbeat_at_ms,
                              ) ?? t("never"),
                          })}
                        </p>
                      </div>
                    }
                  >
                    <span
                      role="status"
                      tabIndex={0}
                      className={cn(
                        "inline-flex max-w-full items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-semibold focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-ring",
                        deploymentStatusClasses(deploymentStatus),
                      )}
                      aria-label={`${t(`deploymentStatus.${deploymentStatus}`)}: ${t(`deploymentStatusHint.${deploymentStatus}`)}`}
                    >
                      <span
                        className="size-1.5 shrink-0 rounded-full bg-current"
                        aria-hidden="true"
                      />
                      <span className="truncate">
                        {t(`deploymentStatus.${deploymentStatus}`)}
                      </span>
                    </span>
                  </SimpleTooltip>
                  <SimpleTooltip
                    content={republishing ? t("republishing") : t("republish")}
                  >
                    <button
                      type="button"
                      onClick={() => setConfirmation({ kind: "republish" })}
                      disabled={!gatewayId || republishing}
                      className="flex size-7 items-center justify-center rounded-md border border-border text-foreground-muted hover:bg-surface-hover hover:text-foreground disabled:cursor-not-allowed disabled:opacity-50"
                      aria-label={
                        republishing ? t("republishing") : t("republish")
                      }
                    >
                      <RefreshCw
                        className={cn(
                          "size-3.5",
                          republishing && "animate-spin",
                        )}
                      />
                    </button>
                  </SimpleTooltip>
                </div>
              </div>
              <div className="grid grid-cols-2 gap-2 border-t border-border/70 pt-2">
                {[
                  {
                    key: "desired",
                    label: t("desiredStage"),
                    revision: effectiveDesiredRevision,
                    tip: t("desiredStageTip"),
                  },
                  {
                    key: "delivered",
                    label: t("deliveredStage"),
                    revision: deployment?.delivered_revision ?? 0,
                    tip: t("deliveredStageTip"),
                  },
                  {
                    key: "acknowledged",
                    label: t("acknowledgedStage"),
                    revision: deployment?.acknowledged_revision ?? 0,
                    tip: t("acknowledgedStageTip"),
                  },
                  {
                    key: "applied",
                    label: t("appliedStage"),
                    revision: deployment?.applied_revision ?? 0,
                    tip: t("appliedStageTip"),
                  },
                ].map((stage) => (
                  <SimpleTooltip key={stage.key} content={stage.tip}>
                    <div
                      role="group"
                      tabIndex={0}
                      aria-label={`${stage.label}: r${stage.revision}. ${stage.tip}`}
                      className="flex min-w-0 items-center justify-between gap-2 rounded-md border border-border bg-surface-subtle px-2 py-1 focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-ring"
                    >
                      <span className="truncate text-[10px] leading-4 text-foreground-muted">
                        {stage.label}
                      </span>
                      <span className="shrink-0 font-mono text-xs leading-4">
                        r{stage.revision}
                      </span>
                    </div>
                  </SimpleTooltip>
                ))}
              </div>
            </div>
          </div>
        </section>

        {(isEmergencyDisabled || isRevisionRollback || hasCapabilityIssue) && (
          <section
            aria-label={t("banners.regionLabel")}
            data-testid="policy-anomaly-banner"
            className={cn(
              "space-y-3 rounded-lg border p-4 text-xs leading-5",
              isEmergencyDisabled || isRevisionRollback
                ? "border-danger/35 bg-danger-soft/60 text-danger"
                : "border-warning/35 bg-warning-soft/60 text-warning",
            )}
          >
            {isEmergencyDisabled && (
              <div className="space-y-2">
                <div className="flex items-start gap-2">
                  <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                  <div className="min-w-0 flex-1">
                    <p className="font-semibold">
                      {t("banners.emergencyDisabledTitle")}
                    </p>
                    <p className="mt-1">
                      {t("banners.emergencyDisabledDescription")}
                    </p>
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2 rounded-md border border-danger/25 bg-surface px-3 py-2 text-foreground">
                  <code className="flex-1 break-all font-mono text-[11px]">
                    {EMERGENCY_RECOVERY_COMMAND}
                  </code>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    className="h-7 gap-1.5 text-[11px]"
                    onClick={() => {
                      void copyText(EMERGENCY_RECOVERY_COMMAND).then((ok) => {
                        if (ok) {
                          setCopiedCommand(true);
                          window.setTimeout(
                            () => setCopiedCommand(false),
                            2_000,
                          );
                        }
                      });
                    }}
                  >
                    {copiedCommand ? (
                      <>
                        <Check className="size-3" />
                        {t("banners.copied")}
                      </>
                    ) : (
                      <>
                        <Copy className="size-3" />
                        {t("banners.copyCommand")}
                      </>
                    )}
                  </Button>
                </div>
              </div>
            )}
            {isRevisionRollback && (
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="flex items-start gap-2">
                  <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                  <div>
                    <p className="font-semibold">
                      {t("banners.rollbackTitle")}
                    </p>
                    <p className="mt-1">{t("banners.rollbackDescription")}</p>
                  </div>
                </div>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={!gatewayId || republishing}
                  onClick={() => setConfirmation({ kind: "republish" })}
                  className="gap-1.5 border-danger/40 bg-surface text-foreground"
                >
                  <RefreshCw
                    className={cn("size-3.5", republishing && "animate-spin")}
                  />
                  {republishing ? t("republishing") : t("republish")}
                </Button>
              </div>
            )}
            {hasCapabilityIssue && deployment && (
              <div className="space-y-2">
                <div className="flex items-start gap-2">
                  <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                  <div>
                    <p className="font-semibold">
                      {deployment.agent_connected
                        ? t("banners.capabilityTitle")
                        : t("banners.agentOfflineTitle")}
                    </p>
                    <p className="mt-1">
                      {policyReasonText(
                        deployment.capabilities.reason,
                        t(`deploymentStatusHint.${deploymentStatus}`),
                        t,
                      )}
                    </p>
                  </div>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {CAPABILITY_KEYS.map((capability) => {
                    const capStatus =
                      deployment.capabilities[capability] ?? "unknown";
                    return (
                      <span
                        key={capability}
                        className={cn(
                          "inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-medium",
                          capStatus === "supported"
                            ? "border-success/30 bg-success-soft text-success"
                            : capStatus === "degraded"
                              ? "border-warning/30 bg-warning-soft text-warning"
                              : "border-border bg-surface text-foreground-muted",
                        )}
                      >
                        {t(`capabilities.${capability}`)}:{" "}
                        {t(`capabilityStatus.${capStatus}`)}
                      </span>
                    );
                  })}
                </div>
              </div>
            )}
          </section>
        )}

        {showFlowStats && flowStats && (
          <section
            aria-label={t("flowEnforcement.title")}
            data-testid="policy-flow-enforcement-stats"
            className="rounded-lg border border-border bg-surface p-3 text-xs"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-semibold text-foreground">
                <ShieldCheck className="size-4 text-accent" />
                <span>{t("flowEnforcement.title")}</span>
              </div>
              {flowStats.last_flow_ack_at_ms && (
                <span className="text-[11px] text-foreground-muted">
                  {t("flowEnforcement.lastAck", {
                    time: formatTimestamp(flowStats.last_flow_ack_at_ms) ?? "—",
                  })}
                </span>
              )}
            </div>
            <div className="mt-2.5 grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
              <div className="rounded-md border border-border bg-surface-subtle px-2.5 py-1.5">
                <p className="text-[10px] text-foreground-muted">
                  {t("flowEnforcement.activeFlows")}
                </p>
                <p className="mt-0.5 font-mono text-sm font-semibold tabular-nums">
                  {flowStats.active_enforced_flows}
                </p>
              </div>
              <div className="rounded-md border border-border bg-surface-subtle px-2.5 py-1.5">
                <p className="text-[10px] text-foreground-muted">
                  {t("flowEnforcement.appliedAcks")}
                </p>
                <p className="mt-0.5 font-mono text-sm font-semibold tabular-nums text-success">
                  {flowStats.ack_applied}
                </p>
              </div>
              <div className="rounded-md border border-border bg-surface-subtle px-2.5 py-1.5">
                <p className="text-[10px] text-foreground-muted">
                  {t("flowEnforcement.partialAlias")}
                </p>
                <p className="mt-0.5 font-mono text-sm font-semibold tabular-nums text-warning">
                  {flowStats.partial_alias_coverage_count}
                </p>
              </div>
              <div className="rounded-md border border-border bg-surface-subtle px-2.5 py-1.5">
                <p className="text-[10px] text-foreground-muted">
                  {t("flowEnforcement.failedAcks")}
                </p>
                <p className="mt-0.5 font-mono text-sm font-semibold tabular-nums text-danger">
                  {flowStats.ack_failed + flowStats.ack_unsupported}
                </p>
              </div>
              <div className="rounded-md border border-border bg-surface-subtle px-2.5 py-1.5">
                <p className="text-[10px] text-foreground-muted">
                  {t("flowEnforcement.expiredAcks")}
                </p>
                <p className="mt-0.5 font-mono text-sm font-semibold tabular-nums">
                  {flowStats.ack_expired}
                </p>
              </div>
              <div className="rounded-md border border-border bg-surface-subtle px-2.5 py-1.5">
                <p className="text-[10px] text-foreground-muted">
                  {t("flowEnforcement.inFlight")}
                </p>
                <p className="mt-0.5 font-mono text-sm font-semibold tabular-nums">
                  {flowStats.in_flight_commands}
                </p>
              </div>
            </div>
            {Object.keys(flowStats.failure_breakdown).length > 0 && (
              <div className="mt-2.5 flex flex-wrap items-center gap-1.5 border-t border-border/70 pt-2">
                <span className="text-[11px] font-medium text-foreground-muted">
                  {t("flowEnforcement.failureBreakdown")}:
                </span>
                {Object.entries(flowStats.failure_breakdown).map(
                  ([code, count]) => (
                    <SimpleTooltip
                      key={code}
                      content={policyReasonText(code, null, t)}
                    >
                      <span className="inline-flex items-center gap-1 rounded-full border border-warning/30 bg-warning-soft px-2 py-0.5 font-mono text-[10px] text-warning">
                        {code}: {count}
                      </span>
                    </SimpleTooltip>
                  ),
                )}
              </div>
            )}
          </section>
        )}

        <section
          className="overflow-hidden rounded-lg border border-border bg-surface"
          aria-labelledby="policy-list-title"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border p-4">
            <h2
              id="policy-list-title"
              className="text-base font-semibold tracking-tight"
            >
              {t("listTitle")}
            </h2>
            {selectedRecords.length > 0 && (
              <div
                className="flex flex-wrap items-center gap-1.5 text-xs"
                role="region"
                aria-label={t("batch.barLabel")}
              >
                <span className="font-medium text-foreground-muted">
                  {t("batch.selectedCount", { count: selectedRecords.length })}
                </span>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() =>
                    setConfirmation({
                      kind: "batch",
                      operation: "enable",
                      records: selectedRecords,
                    })
                  }
                >
                  {t("enable")}
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() =>
                    setConfirmation({
                      kind: "batch",
                      operation: "disable",
                      records: selectedRecords,
                    })
                  }
                >
                  {t("disable")}
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() =>
                    downloadPolicyYamlFile(
                      selectedRecords.map((item) => item.spec),
                      `${gatewayId || "policies"}-selected.yaml`,
                    )
                  }
                >
                  <Download className="mr-1 size-3.5" />
                  {t("importExport.export")}
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="destructive"
                  onClick={() =>
                    setConfirmation({
                      kind: "batch",
                      operation: "delete",
                      records: selectedRecords,
                    })
                  }
                >
                  {t("delete")}
                </Button>
                <button
                  type="button"
                  onClick={() => setSelectedIds([])}
                  className="rounded-md px-2 py-1 text-xs text-foreground-muted hover:bg-surface-hover hover:text-foreground"
                >
                  {t("batch.clear")}
                </button>
              </div>
            )}
          </div>

          {notice && (
            <div
              className="flex items-start justify-between gap-3 border-b border-border bg-surface-subtle px-5 py-3 text-sm"
              role="status"
              aria-live="polite"
            >
              <span>{notice}</span>
              <button
                type="button"
                className="rounded p-1 text-foreground-muted hover:bg-surface-hover"
                onClick={() => setNotice(null)}
                aria-label={common("actions.close")}
              >
                <X className="size-4" />
              </button>
            </div>
          )}

          {pageError ? (
            <div className="p-5">
              <ErrorState
                message={pageError}
                onRetry={() => {
                  void loadGateways();
                }}
              />
            </div>
          ) : !(loading || loadingGateways) && !gatewayOptions.length ? (
            <EmptyState
              icon={SlidersHorizontal}
              title={t("noGatewayTitle")}
              description={t("noGatewayDescription")}
            />
          ) : !(loading || loadingGateways) && !mergedPolicies.length ? (
            <EmptyState
              icon={Check}
              title={t("emptyTitle")}
              description={t("emptyDescription")}
              action={
                <Button onClick={() => setEditor({ record: null })}>
                  <Plus className="mr-2 size-4" />
                  {t("create")}
                </Button>
              }
            />
          ) : !(loading || loadingGateways) && !filteredPolicies.length ? (
            <EmptyState
              icon={Search}
              title={t("noResultsTitle")}
              description={t("noResultsDescription")}
            />
          ) : (
            <>
              <div className="overflow-x-auto">
                <table
                  className="w-full min-w-[980px] text-left text-sm"
                  aria-busy={loading || loadingGateways || undefined}
                >
                  <thead className="bg-surface-subtle text-[11px] font-semibold uppercase tracking-[0.12em] text-foreground-muted">
                    <tr>
                      <th
                        className="px-5 py-3"
                        aria-sort={
                          sortField === "name"
                            ? sortOrder === "asc"
                              ? "ascending"
                              : "descending"
                            : "none"
                        }
                      >
                        <div className="flex items-center gap-2">
                          <input
                            type="checkbox"
                            aria-label={t("batch.selectAll")}
                            checked={allVisibleSelected}
                            onChange={(event) => {
                              if (event.target.checked) {
                                setSelectedIds((current) => [
                                  ...new Set([
                                    ...current,
                                    ...visiblePolicies.map((item) => item.id),
                                  ]),
                                ]);
                              } else {
                                const visibleSet = new Set(
                                  visiblePolicies.map((item) => item.id),
                                );
                                setSelectedIds((current) =>
                                  current.filter((id) => !visibleSet.has(id)),
                                );
                              }
                            }}
                            className="size-3.5 accent-accent"
                          />
                          <button
                            type="button"
                            onClick={() => toggleSort("name")}
                            className="inline-flex items-center gap-1 uppercase hover:text-foreground"
                          >
                            {t("columns.policy")}
                            <ArrowUpDown
                              className="size-3 opacity-60"
                              aria-hidden="true"
                            />
                          </button>
                        </div>
                      </th>
                      <th className="px-4 py-3">{t("columns.matches")}</th>
                      <th className="px-4 py-3">{t("columns.action")}</th>
                      <th className="px-4 py-3">{t("columns.schedule")}</th>
                      <th className="px-4 py-3">{t("columns.state")}</th>
                      <th
                        className="px-4 py-3"
                        aria-sort={
                          sortField === "priority"
                            ? sortOrder === "asc"
                              ? "ascending"
                              : "descending"
                            : "none"
                        }
                      >
                        <button
                          type="button"
                          onClick={() => toggleSort("priority")}
                          className="inline-flex items-center gap-1 uppercase hover:text-foreground"
                        >
                          {t("columns.priority")}
                          <ArrowUpDown
                            className="size-3 opacity-60"
                            aria-hidden="true"
                          />
                        </button>
                      </th>
                      <th
                        className="px-4 py-3"
                        aria-sort={
                          sortField === "updated"
                            ? sortOrder === "asc"
                              ? "ascending"
                              : "descending"
                            : "none"
                        }
                      >
                        <button
                          type="button"
                          onClick={() => toggleSort("updated")}
                          className="inline-flex items-center gap-1 uppercase hover:text-foreground"
                        >
                          {t("columns.updated")}
                          <ArrowUpDown
                            className="size-3 opacity-60"
                            aria-hidden="true"
                          />
                        </button>
                      </th>
                      <th className="px-5 py-3 text-right">
                        {t("columns.actions")}
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border/70">
                    {loading || loadingGateways
                      ? Array.from({ length: 5 }).map((_, index) => (
                          <tr key={index}>
                            <td className="max-w-[250px] px-5 py-4 align-top">
                              <SkeletonBox className="h-4 w-32" />
                              <SkeletonBox className="mt-2 h-3 w-44" />
                            </td>
                            <td className="max-w-[260px] px-4 py-4 align-top">
                              <SkeletonBox className="h-3.5 w-36" />
                            </td>
                            <td className="max-w-[190px] px-4 py-4 align-top">
                              <SkeletonBox className="h-3.5 w-20" />
                            </td>
                            <td className="px-4 py-4 align-top">
                              <SkeletonBox className="h-3.5 w-24" />
                            </td>
                            <td className="px-4 py-4 align-top">
                              <SkeletonBox className="h-5 w-20 rounded-full" />
                            </td>
                            <td className="px-4 py-4 align-top">
                              <SkeletonBox className="h-3.5 w-8" />
                            </td>
                            <td className="px-4 py-4 align-top">
                              <SkeletonBox className="h-3.5 w-20" />
                            </td>
                            <td className="px-5 py-4 align-top">
                              <SkeletonBox className="ml-auto h-3.5 w-24" />
                            </td>
                          </tr>
                        ))
                      : visiblePolicies.map((record) => (
                          <tr
                            key={record.id}
                            className="group transition-colors hover:bg-surface-hover/55"
                          >
                            <td className="max-w-[260px] px-5 py-4 align-top">
                              <div className="flex items-start gap-2">
                                <input
                                  type="checkbox"
                                  aria-label={t("batch.selectPolicy", {
                                    name: record.spec.name,
                                  })}
                                  checked={selectedIds.includes(record.id)}
                                  onChange={(event) => {
                                    setSelectedIds((current) =>
                                      event.target.checked
                                        ? [...current, record.id]
                                        : current.filter(
                                            (id) => id !== record.id,
                                          ),
                                    );
                                  }}
                                  className="mt-1 size-3.5 shrink-0 accent-accent"
                                />
                                <button
                                  type="button"
                                  onClick={() => void openDetail(record)}
                                  className="min-w-0 flex-1 rounded-sm text-left focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-ring"
                                >
                                  <span className="block truncate font-semibold text-foreground group-hover:text-accent">
                                    {record.spec.name}
                                  </span>
                                  <span className="mt-1 block line-clamp-2 text-xs leading-5 text-foreground-muted">
                                    {record.spec.description ||
                                      t("noDescription")}
                                  </span>
                                </button>
                              </div>
                            </td>
                            <td className="max-w-[260px] px-4 py-4 align-top">
                              <span
                                className="line-clamp-2 text-xs leading-5 text-foreground-muted"
                                title={selectorSummary(record.spec, t)}
                              >
                                {selectorSummary(record.spec, t)}
                              </span>
                            </td>
                            <td className="max-w-[190px] px-4 py-4 align-top">
                              <div className="space-y-1">
                                <span className="inline-flex items-center gap-1.5 text-xs font-medium">
                                  <ActionMark
                                    action={record.spec.action.type}
                                  />
                                  {actionSummary(record.spec, t)}
                                </span>
                                {record.spec.action.type === "limit" &&
                                record.execution_details?.clients.length ? (
                                  <p className="text-[10px] leading-4 text-foreground-muted">
                                    {t("detail.effectiveRates", {
                                      count:
                                        record.execution_details.clients.length,
                                    })}
                                  </p>
                                ) : null}
                              </div>
                            </td>
                            <td className="px-4 py-4 align-top text-xs text-foreground-muted">
                              {record.spec.schedule
                                ? `${record.spec.schedule.timezone} · ${record.spec.schedule.windows.length} ${t("windows")}`
                                : t("permanent")}
                            </td>
                            <td className="px-4 py-4 align-top">
                              <SimpleTooltip
                                content={
                                  record.execution_message ||
                                  record.execution_reason_code ? (
                                    <p className="max-w-xs whitespace-normal text-left leading-4">
                                      {policyReasonText(
                                        record.execution_reason_code,
                                        record.execution_message,
                                        t,
                                      )}
                                    </p>
                                  ) : null
                                }
                              >
                                <span
                                  tabIndex={
                                    record.execution_message ||
                                    record.execution_reason_code
                                      ? 0
                                      : undefined
                                  }
                                  className={cn(
                                    "inline-flex whitespace-nowrap rounded-full border px-2.5 py-1 text-[11px] font-semibold focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-ring",
                                    record.spec.enabled
                                      ? statusClass(record.execution_status)
                                      : statusClass("disabled"),
                                  )}
                                >
                                  {record.spec.enabled
                                    ? t(`execution.${record.execution_status}`)
                                    : t("disabled")}
                                </span>
                              </SimpleTooltip>
                            </td>
                            <td className="px-4 py-4 align-top font-mono text-xs tabular-nums text-foreground-muted">
                              {record.spec.priority}
                            </td>
                            <td className="whitespace-nowrap px-4 py-4 align-top text-xs text-foreground-muted">
                              {new Date(
                                record.updated_at_ms,
                              ).toLocaleDateString()}
                            </td>
                            <td className="px-5 py-4 align-top">
                              <div className="flex justify-end gap-1.5">
                                <button
                                  type="button"
                                  className="rounded-md px-2 py-1.5 text-xs font-medium text-foreground-muted hover:bg-surface-hover hover:text-foreground"
                                  onClick={() => setEditor({ record })}
                                >
                                  {t("edit")}
                                </button>
                                <button
                                  type="button"
                                  className="rounded-md px-2 py-1.5 text-xs font-medium text-foreground-muted hover:bg-surface-hover hover:text-foreground"
                                  onClick={() => duplicatePolicy(record)}
                                >
                                  {t("duplicate")}
                                </button>
                                <button
                                  type="button"
                                  className="rounded-md px-2 py-1.5 text-xs font-medium text-foreground-muted hover:bg-surface-hover hover:text-foreground"
                                  onClick={() =>
                                    setConfirmation({ kind: "toggle", record })
                                  }
                                >
                                  {record.spec.enabled
                                    ? t("disable")
                                    : t("enable")}
                                </button>
                                <button
                                  type="button"
                                  className="rounded-md px-2 py-1.5 text-xs font-medium text-danger hover:bg-danger-soft"
                                  onClick={() =>
                                    setConfirmation({ kind: "delete", record })
                                  }
                                >
                                  {t("delete")}
                                </button>
                              </div>
                            </td>
                          </tr>
                        ))}
                  </tbody>
                </table>
              </div>
              {!(loading || loadingGateways) && (
                <div className="flex flex-col gap-3 border-t border-border px-5 py-3 text-xs text-foreground-muted sm:flex-row sm:items-center sm:justify-between">
                  <span>
                    {t("pagination", {
                      from: (page - 1) * PAGE_SIZE + 1,
                      to: Math.min(page * PAGE_SIZE, filteredPolicies.length),
                      total: filteredPolicies.length,
                    })}
                  </span>
                  <div className="flex items-center justify-end gap-2">
                    <button
                      type="button"
                      onClick={() =>
                        setPage((current) => Math.max(1, current - 1))
                      }
                      disabled={page <= 1}
                      className="inline-flex h-8 items-center gap-1 rounded-md border border-border px-2.5 disabled:opacity-40"
                    >
                      <ChevronLeft className="size-3.5" />
                      {common("pagination.previous")}
                    </button>
                    <span className="min-w-16 text-center tabular-nums">
                      {page} / {pageCount}
                    </span>
                    <button
                      type="button"
                      onClick={() =>
                        setPage((current) => Math.min(pageCount, current + 1))
                      }
                      disabled={page >= pageCount}
                      className="inline-flex h-8 items-center gap-1 rounded-md border border-border px-2.5 disabled:opacity-40"
                    >
                      {common("pagination.next")}
                      <ChevronRight className="size-3.5" />
                    </button>
                  </div>
                </div>
              )}
            </>
          )}
        </section>
      </div>

      {editor && (
        <PolicyEditor
          key={editor.record?.id ?? `create-${editor.initialSpec?.name ?? ""}`}
          record={editor.record}
          initialSpec={editor.initialSpec}
          gatewayId={gatewayId}
          internetLimitCapability={
            deployment?.capabilities.client_limit ?? "unknown"
          }
          totalLimitCapability={
            deployment?.capabilities.client_total_limit ?? "unknown"
          }
          revision={effectiveDesiredRevision}
          onPreviewDraft={(spec, policyId) => openDraftPreview(spec, policyId)}
          onClose={() => setEditor(null)}
          onSaved={async (message) => {
            setEditor(null);
            setNotice(message);
            await loadPolicies();
          }}
        />
      )}
      <PolicyDetailPanel
        detail={liveDetail}
        loading={detailLoading}
        trafficMetrics={
          deployment?.policies.find(
            (item) => item.policy_id === liveDetail?.policy.id,
          )?.traffic_metrics ?? []
        }
        onClose={() => setDetail(null)}
        onEdit={(record) => {
          setDetail(null);
          setEditor({ record });
        }}
      />
      <PolicyPreviewPanel
        open={previewOpen}
        gatewayId={gatewayId}
        input={previewInput}
        draftSpec={previewDraft?.spec ?? null}
        result={previewResult}
        loading={previewLoading}
        error={previewError}
        requestData={requestData}
        onInputChange={(field, value) =>
          setPreviewInput((current) => ({ ...current, [field]: value }))
        }
        onRun={() => void runPolicyPreview()}
        onClose={() => setPreviewOpen(false)}
      />
      <GatewayAuditPanel
        open={auditOpen}
        gatewayId={gatewayId}
        requestData={requestData}
        onClose={() => setAuditOpen(false)}
      />
      <PolicyImportDialog
        open={importOpen}
        gatewayId={gatewayId}
        desiredRevision={effectiveDesiredRevision}
        isValidPolicySpec={isPolicySpec}
        requestData={requestData}
        onClose={() => setImportOpen(false)}
        onRefresh={loadPolicies}
        onImported={async (message) => {
          setImportOpen(false);
          setNotice(message);
          await loadPolicies();
        }}
      />
      <PolicyConfirmationDialog
        open={confirmation !== null}
        title={
          confirmation?.kind === "batch"
            ? t(`batch.confirmTitle.${confirmation.operation}`, {
                count: confirmation.records.length,
              })
            : confirmationAction
              ? t(`confirm.${confirmationAction}Title`)
              : ""
        }
        description={
          confirmation?.kind === "batch"
            ? t(`batch.confirmDescription.${confirmation.operation}`, {
                count: confirmation.records.length,
              })
            : confirmation?.kind === "delete"
              ? t("confirm.deleteRisk", { name: confirmation.record.spec.name })
              : confirmationAction === "republish"
                ? t("confirm.republish")
                : confirmationAction
                  ? t(`confirm.${confirmationAction}Risk`)
                  : ""
        }
        confirmLabel={
          confirmationAction === "republish"
            ? t("confirm.republishAction")
            : confirmationAction
              ? t(confirmationAction)
              : ""
        }
        destructive={confirmationAction === "delete"}
        pending={confirmationPending}
        onCancel={() => setConfirmation(null)}
        onConfirm={() => void confirmAction()}
      />
    </AppLayout>
  );
}

function PolicyConfirmationDialog({
  open,
  title,
  description,
  confirmLabel,
  pending = false,
  destructive = false,
  onCancel,
  onConfirm,
}: {
  open: boolean;
  title: string;
  description: string;
  confirmLabel: string;
  pending?: boolean;
  destructive?: boolean;
  onCancel: () => void;
  onConfirm: () => void;
}) {
  const t = useTranslations("policies");
  const common = useTranslations("common.actions");
  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next && !pending) onCancel();
      }}
    >
      <DialogContent showCloseButton={false}>
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="outline" onClick={onCancel} disabled={pending}>
            {common("cancel")}
          </Button>
          <Button
            variant={destructive ? "destructive" : "default"}
            onClick={onConfirm}
            disabled={pending}
            aria-busy={pending}
          >
            {pending ? t("editor.working") : confirmLabel}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function deploymentStatusClasses(status: string) {
  if (status === "applied") {
    return "border-success/30 bg-success-soft text-success";
  }
  if (status === "failed") {
    return "border-danger/30 bg-danger-soft text-danger";
  }
  if (
    [
      "pending",
      "delivered",
      "offline",
      "partial",
      "degraded",
      "unsupported",
    ].includes(status)
  ) {
    return "border-warning/30 bg-warning-soft text-warning";
  }
  return "border-border bg-surface-subtle text-foreground-muted";
}

function StatCard({
  label,
  value,
  hint,
  icon,
}: {
  label: string;
  value: number;
  hint: string;
  icon: ReactNode;
}) {
  return (
    <div className="h-full min-h-40 rounded-lg border border-border bg-surface p-3">
      <div className="flex h-full flex-col justify-between gap-3">
        <div className="flex items-start justify-between gap-4">
          <div>
            <p className="text-xs font-medium text-foreground-muted">{label}</p>
            <p className="mt-2 font-heading text-2xl font-semibold tracking-tight tabular-nums">
              {value.toLocaleString()}
            </p>
          </div>
          <span className="rounded-lg border border-border bg-surface-subtle p-2 text-foreground-muted">
            {icon}
          </span>
        </div>
        <p className="mt-auto text-xs text-foreground-muted">{hint}</p>
      </div>
    </div>
  );
}

function ActionMark({ action }: { action: PolicyActionKind }) {
  if (action === "block")
    return (
      <span className="size-2 rounded-full bg-danger" aria-hidden="true" />
    );
  if (action === "allow")
    return (
      <span className="size-2 rounded-full bg-accent" aria-hidden="true" />
    );
  return <span className="size-2 rounded-full bg-warning" aria-hidden="true" />;
}

function PolicyEditor({
  record,
  initialSpec,
  gatewayId,
  internetLimitCapability,
  totalLimitCapability,
  revision,
  onPreviewDraft,
  onClose,
  onSaved,
}: {
  record: PolicyRecord | null;
  initialSpec?: PolicySpecV1;
  gatewayId: string;
  internetLimitCapability: string;
  totalLimitCapability: string;
  revision: number;
  onPreviewDraft: (spec: PolicySpecV1, policyId?: string) => void;
  onClose: () => void;
  onSaved: (message: string) => Promise<void>;
}) {
  const t = useTranslations("policies") as unknown as PolicyTranslate;
  const common = useTranslations("common.actions");
  const tzListId = useId();
  const timezones = useMemo(() => getIanaTimezones(), []);

  const startingSpec = useMemo(
    () => record?.spec ?? initialSpec ?? defaultSpec(gatewayId),
    [record, initialSpec, gatewayId],
  );
  const [baselineSnapshot, setBaselineSnapshot] = useState(() =>
    JSON.stringify(startingSpec),
  );
  const [currentRevision, setCurrentRevision] = useState(revision);
  const [currentVersion, setCurrentVersion] = useState<number | null>(
    record?.version ?? null,
  );
  const [draft, setDraft] = useState<PolicySpecV1>(() => startingSpec);
  const [priorityInput, setPriorityInput] = useState(() =>
    String(startingSpec.priority),
  );
  const [confidenceInput, setConfidenceInput] = useState(() =>
    String(startingSpec.selectors.min_application_confidence),
  );
  const [rateUnit, setRateUnit] = useState<"Mbps" | "Kbps">("Mbps");
  const [mode, setMode] = useState<"visual" | "yaml">(() =>
    record && visualUnsupportedPath(record.spec) ? "yaml" : "visual",
  );
  const [yaml, setYaml] = useState(() => formatPolicyYaml(startingSpec));
  const [yamlError, setYamlError] = useState<PolicyYamlError | null>(null);
  const [conversionError, setConversionError] = useState<string | null>(null);
  const [validation, setValidation] = useState<PolicyValidation | null>(null);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [confirmation, setConfirmation] = useState<
    "save" | "reload" | "discard" | null
  >(null);
  const [pendingSaveSpec, setPendingSaveSpec] = useState<PolicySpecV1 | null>(
    null,
  );
  const [conflict, setConflict] = useState<{
    current: PolicyRecord | null;
    local: PolicySpecV1;
    revision?: number;
  } | null>(null);
  const [conflictLoading, setConflictLoading] = useState(false);

  const isDirty = useMemo(() => {
    if (mode === "visual") {
      const hasAppOrCat =
        draft.selectors.applications.length > 0 ||
        draft.selectors.categories.length > 0;
      return (
        JSON.stringify(withVisualScope(draft)) !== baselineSnapshot ||
        priorityInput.trim() !== String(draft.priority) ||
        (hasAppOrCat &&
          confidenceInput.trim() !==
            String(draft.selectors.min_application_confidence))
      );
    }
    try {
      const parsed = parsePolicyYaml(yaml);
      return JSON.stringify(parsed) !== baselineSnapshot;
    } catch {
      return true;
    }
  }, [baselineSnapshot, confidenceInput, draft, mode, priorityInput, yaml]);

  const requestClose = () => {
    if (saving) return;
    if (isDirty) {
      setConfirmation("discard");
      return;
    }
    onClose();
  };

  const setVisual = (update: (current: PolicySpecV1) => PolicySpecV1) => {
    setDraft((current) => withVisualScope(update(current)));
    setValidation(null);
    setValidationError(null);
  };

  const switchToYaml = () => {
    if (mode === "visual") {
      setYaml(formatPolicyYaml(withVisualScope(draft)));
      setYamlError(null);
      setConversionError(null);
      setMode("yaml");
    }
  };

  const switchToVisual = () => {
    if (mode === "yaml") {
      try {
        const parsed = parsePolicyYaml(yaml);
        const unsupported = visualUnsupportedPath(parsed);
        if (unsupported) {
          setConversionError(
            t("yaml.visualUnsupported", { path: unsupported }),
          );
          return;
        }
        if (!isPolicySpec(parsed)) {
          setConversionError(t("yaml.visualUnsupported", { path: "spec" }));
          return;
        }
        const normalized = withVisualScope(parsed);
        setDraft(normalized);
        setPriorityInput(String(normalized.priority));
        setConfidenceInput(
          String(normalized.selectors.min_application_confidence),
        );
        setYamlError(null);
        setValidation(null);
        setConversionError(null);
        setMode("visual");
      } catch (error) {
        setYamlError(
          error instanceof PolicyYamlError
            ? error
            : new PolicyYamlError(apiErrorText(error)),
        );
      }
    }
  };

  const currentSpec = (): PolicySpecV1 | null => {
    if (mode === "visual") {
      const trimmedPriority = priorityInput.trim();
      if (trimmedPriority === "") {
        setValidationError(t("fields.priorityRequired"));
        return null;
      }
      const parsedPriority = Number(trimmedPriority);
      if (
        !Number.isInteger(parsedPriority) ||
        parsedPriority < 0 ||
        parsedPriority > 1000
      ) {
        setValidationError(t("fields.priorityRangeError"));
        return null;
      }
      let nextConfidence = draft.selectors.min_application_confidence;
      if (
        draft.selectors.applications.length > 0 ||
        draft.selectors.categories.length > 0
      ) {
        const trimmedConfidence = confidenceInput.trim();
        const parsedConfidence = Number(trimmedConfidence);
        if (
          trimmedConfidence === "" ||
          !Number.isFinite(parsedConfidence) ||
          parsedConfidence < 0.8 ||
          parsedConfidence > 1
        ) {
          setValidationError(t("fields.confidenceRangeError"));
          return null;
        }
        nextConfidence = parsedConfidence;
      }
      return withVisualScope({
        ...draft,
        priority: parsedPriority,
        selectors: {
          ...draft.selectors,
          min_application_confidence: nextConfidence,
        },
      });
    }
    try {
      const parsed = parsePolicyYaml(yaml);
      if (!isPolicySpec(parsed))
        throw new PolicyYamlError(t("yaml.invalidShape"));
      setYamlError(null);
      return parsed;
    } catch (error) {
      setYamlError(
        error instanceof PolicyYamlError
          ? error
          : new PolicyYamlError(apiErrorText(error)),
      );
      return null;
    }
  };

  const formatValidationIssues = (errors: PolicyValidation["errors"]): string =>
    errors
      .map((issue) => {
        const localized =
          issue.code && t.has(`reasons.${issue.code}`)
            ? t(`reasons.${issue.code}`)
            : issue.message;
        return `${issue.path}: ${localized}`;
      })
      .join("\n");

  const runValidate = async (): Promise<PolicySpecV1 | null> => {
    const spec = currentSpec();
    if (!spec) return null;
    setSaving(true);
    setValidationError(null);
    try {
      const result = await requestData<PolicyValidation>(
        "/api/policies/validate",
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            spec,
            ...(record ? { policy_id: record.id } : {}),
          }),
        },
      );
      setValidation(result);
      if (result.normalized_spec) {
        setDraft(result.normalized_spec);
        setPriorityInput(String(result.normalized_spec.priority));
        setConfidenceInput(
          String(result.normalized_spec.selectors.min_application_confidence),
        );
      }
      if (mode === "yaml" && result.normalized_spec)
        setYaml(formatPolicyYaml(result.normalized_spec));
      setValidationError(
        result.valid ? null : formatValidationIssues(result.errors),
      );
      return result.valid ? result.normalized_spec : null;
    } catch (error) {
      setValidationError(apiErrorText(error));
      return null;
    } finally {
      setSaving(false);
    }
  };

  const executeSave = async (
    normalizedSpec: PolicySpecV1,
    overrideRevision?: number,
  ) => {
    if (saving) return;
    setSaving(true);
    setValidationError(null);
    const useRevision = overrideRevision ?? currentRevision;
    try {
      const updated = await requestData<{
        policy: PolicyRecord;
        desired_revision: number;
      }>(
        record
          ? `/api/policies/${encodeURIComponent(record.id)}`
          : "/api/policies",
        {
          method: record ? "PUT" : "POST",
          headers: {
            "content-type": "application/json",
            "if-match": `"rev:${useRevision}"`,
            ...(record
              ? {
                  "x-expected-policy-version": String(
                    currentVersion ?? record.version,
                  ),
                }
              : {}),
          },
          body: JSON.stringify(normalizedSpec),
        },
      );
      setConflict(null);
      await onSaved(
        record
          ? t("messages.updated")
          : t("messages.created", { name: updated.policy.spec.name }),
      );
    } catch (error) {
      if (error instanceof PolicyRequestError && error.status === 409) {
        // Distinguish concurrent revision conflicts from domain 409s like limit_overlap_unsupported.
        if (error.code !== "revision_conflict") {
          setConflict(null);
          setValidationError(
            policyReasonText(error.code ?? null, error.message, t) ??
              error.message,
          );
          return;
        }
        const details = error.details as
          | { current_revision?: number; current_policy_version?: number }
          | undefined;
        let latestRevision = details?.current_revision;
        if (!record && latestRevision === undefined) {
          try {
            const dep = await requestData<PolicyDeployment>(
              `/api/policies/deployment?gateway_id=${encodeURIComponent(gatewayId)}`,
            );
            latestRevision = dep.desired_revision;
          } catch {}
        }
        if (typeof latestRevision === "number") {
          setCurrentRevision(latestRevision);
        }
        setConflict({
          current: null,
          local: normalizedSpec,
          revision: latestRevision,
        });
        setConflictLoading(Boolean(record));
        if (record) {
          try {
            const remote = await requestData<PolicyDetail>(
              `/api/policies/${encodeURIComponent(record.id)}`,
            );
            setConflict({
              current: remote.policy,
              local: normalizedSpec,
              revision: remote.desired_revision,
            });
          } catch {
            setConflict({
              current: null,
              local: normalizedSpec,
              revision: latestRevision,
            });
          }
        }
        setValidationError(t("messages.conflict"));
      } else {
        setValidationError(apiErrorText(error));
      }
    } finally {
      setConflictLoading(false);
      setSaving(false);
    }
  };

  const save = async () => {
    const spec = pendingSaveSpec ?? validation?.normalized_spec ?? null;
    if (!spec) return;
    await executeSave(spec);
  };

  const validateAndSave = async () => {
    if (saving) return;
    const normalized = await runValidate();
    if (!normalized) return;
    if (record) {
      setPendingSaveSpec(normalized);
      setConfirmation("save");
    } else {
      await executeSave(normalized);
    }
  };

  const reloadRemote = () => {
    if (!conflict?.current) return;
    const remoteSpec = conflict.current.spec;
    setDraft(remoteSpec);
    setPriorityInput(String(remoteSpec.priority));
    setConfidenceInput(String(remoteSpec.selectors.min_application_confidence));
    setYaml(formatPolicyYaml(remoteSpec));
    setBaselineSnapshot(JSON.stringify(remoteSpec));
    if (typeof conflict.revision === "number") {
      setCurrentRevision(conflict.revision);
    }
    setCurrentVersion(conflict.current.version);
    setValidation(null);
    setValidationError(null);
    setConflict(null);
  };

  const rateDivisor = rateUnit === "Kbps" ? 1_000 : 1_000_000;
  const formatRateInputValue = (bps: number | null) => {
    if (bps === null) return "";
    return bps / rateDivisor;
  };
  const updateRate = (
    direction: "download_bps" | "upload_bps",
    value: string,
  ) => {
    const bps =
      value.trim() === "" ? null : Math.round(Number(value) * rateDivisor);
    setVisual((current) => ({
      ...current,
      action: { ...current.action, [direction]: bps },
    }));
  };

  const changeMode = (next: "visual" | "yaml") => {
    setConversionError(null);
    if (next === "yaml") switchToYaml();
    else switchToVisual();
  };

  const hasAppOrCategorySelectors =
    draft.selectors.applications.length > 0 ||
    draft.selectors.categories.length > 0;
  const warningText = t("editor.notAppliedWarning");
  const editorScope = useMemo(() => {
    if (mode === "visual") return withVisualScope(draft).network.scope;
    try {
      const parsed = parsePolicyYaml(yaml);
      return isPolicySpec(parsed) ? parsed.network.scope : null;
    } catch {
      return null;
    }
  }, [draft, mode, yaml]);

  const updateWindow = (
    index: number,
    updater: (window: PolicyScheduleWindow) => PolicyScheduleWindow,
  ) => {
    setVisual((current) => {
      if (!current.schedule) return current;
      const windows = current.schedule.windows.map((item, idx) =>
        idx === index ? updater(item) : item,
      );
      return {
        ...current,
        schedule: { ...current.schedule, windows },
      };
    });
  };

  return (
    <SidePanel
      open
      onClose={requestClose}
      title={record ? t("editor.editTitle") : t("editor.createTitle")}
      subtitle={
        record
          ? t("editor.editSubtitle", {
              version: currentVersion ?? record.version,
            })
          : t("editor.createSubtitle")
      }
      width="lg"
      footerActions={
        <div className="flex w-full flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Button variant="outline" onClick={requestClose} disabled={saving}>
              {common("cancel")}
            </Button>
            <Button
              type="button"
              variant="outline"
              disabled={saving}
              className="gap-1.5"
              onClick={() => {
                const spec = currentSpec();
                if (spec) onPreviewDraft(spec, record?.id);
              }}
            >
              <ShieldCheck className="size-3.5" />
              {t("editor.previewDraft")}
            </Button>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="outline"
              onClick={() => void runValidate()}
              disabled={saving}
              className="gap-1.5"
            >
              <Check className="size-4" />
              {t("editor.validate")}
            </Button>
            {!validation?.valid && (
              <Button
                variant="outline"
                onClick={() => void validateAndSave()}
                disabled={saving}
                className="gap-1.5"
              >
                {saving ? t("editor.working") : t("editor.validateAndSave")}
              </Button>
            )}
            <Button
              onClick={() => {
                if (record) {
                  setPendingSaveSpec(validation?.normalized_spec ?? null);
                  setConfirmation("save");
                } else {
                  void save();
                }
              }}
              disabled={saving || !validation?.valid}
              className="gap-2"
            >
              {saving
                ? t("editor.working")
                : record
                  ? common("saveChanges")
                  : common("save")}
            </Button>
          </div>
        </div>
      }
    >
      <div className="space-y-5">
        <div className="flex items-start gap-3 rounded-lg border border-warning/30 bg-warning-soft/60 p-3 text-xs leading-5 text-warning">
          <Info className="mt-0.5 size-4 shrink-0" />
          <p>{warningText}</p>
        </div>
        <div className="flex items-center justify-between gap-3 rounded-lg border border-border bg-surface-subtle p-3">
          <div>
            <p className="text-xs font-semibold text-foreground">
              {t("editor.gateway")}
            </p>
            <p className="mt-1 font-mono text-xs text-foreground-muted">
              {gatewayId}
            </p>
          </div>
          {editorScope && (
            <span className="rounded-full border border-border bg-surface px-2.5 py-1 text-[11px] font-semibold text-foreground-muted">
              {t(editorScope === "agent" ? "scopeAgent" : "scopeInternet")}
            </span>
          )}
        </div>
        <div
          className="inline-flex rounded-lg border border-border bg-surface-subtle p-1"
          role="tablist"
          aria-label={t("editor.modeLabel")}
        >
          <button
            type="button"
            role="tab"
            aria-selected={mode === "visual"}
            onClick={() => changeMode("visual")}
            className={cn(
              "rounded-md px-3 py-2 text-xs font-semibold transition-colors",
              mode === "visual"
                ? "bg-surface text-foreground shadow-sm"
                : "text-foreground-muted hover:text-foreground",
            )}
          >
            {t("editor.visualTab")}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === "yaml"}
            onClick={() => changeMode("yaml")}
            className={cn(
              "inline-flex items-center gap-1.5 rounded-md px-3 py-2 text-xs font-semibold transition-colors",
              mode === "yaml"
                ? "bg-surface text-foreground shadow-sm"
                : "text-foreground-muted hover:text-foreground",
            )}
          >
            <FileCode2 className="size-3.5" />
            {t("editor.yamlTab")}
          </button>
        </div>

        {mode === "visual" ? (
          <div className="space-y-5">
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label={t("fields.name")} required>
                <Input
                  value={draft.name}
                  maxLength={100}
                  onChange={(event) =>
                    setVisual((current) => ({
                      ...current,
                      name: event.target.value,
                    }))
                  }
                />
              </Field>
              <Field
                label={t("fields.priority")}
                help={
                  priorityInput.trim() === ""
                    ? t("fields.priorityRequired")
                    : t("fields.priorityHelp")
                }
              >
                <Input
                  type="number"
                  min={0}
                  max={1000}
                  step={1}
                  value={priorityInput}
                  onChange={(event) => {
                    const nextRaw = event.target.value;
                    setPriorityInput(nextRaw);
                    setValidation(null);
                    setValidationError(null);
                    if (nextRaw.trim() !== "") {
                      const parsed = Number(nextRaw);
                      if (
                        Number.isInteger(parsed) &&
                        parsed >= 0 &&
                        parsed <= 1000
                      ) {
                        setDraft((current) =>
                          withVisualScope({ ...current, priority: parsed }),
                        );
                      }
                    }
                  }}
                />
              </Field>
              <Field label={t("fields.description")} className="sm:col-span-2">
                <textarea
                  value={draft.description}
                  maxLength={500}
                  rows={2}
                  onChange={(event) =>
                    setVisual((current) => ({
                      ...current,
                      description: event.target.value,
                    }))
                  }
                  className="w-full resize-y rounded-md border border-border bg-surface px-3 py-2 text-sm text-foreground outline-none focus-visible:ring-2 focus-visible:ring-ring"
                />
              </Field>
            </div>

            <div className="space-y-3 rounded-xl border border-border p-4">
              <div className="flex items-center justify-between gap-4">
                <div>
                  <h3 className="text-sm font-semibold">
                    {t("fields.matching")}
                  </h3>
                  <p className="mt-1 text-xs text-foreground-muted">
                    {t("fields.matchingHelp")}
                  </p>
                </div>
                <span className="text-[11px] font-semibold uppercase tracking-wider text-foreground-muted">
                  {t("fields.logicClientAndApp")}
                </span>
              </div>
              <OptionPicker
                kind="clients"
                gatewayId={gatewayId}
                selected={draft.selectors.clients}
                requestData={requestData}
                onChange={(clients) =>
                  setVisual((current) => ({
                    ...current,
                    selectors: { ...current.selectors, clients },
                  }))
                }
              />
              <div className="grid gap-3 md:grid-cols-2">
                <OptionPicker
                  kind="applications"
                  gatewayId={gatewayId}
                  selected={draft.selectors.applications}
                  requestData={requestData}
                  onChange={(applications) =>
                    setVisual((current) => ({
                      ...current,
                      selectors: { ...current.selectors, applications },
                    }))
                  }
                />
                <OptionPicker
                  kind="categories"
                  gatewayId={gatewayId}
                  selected={draft.selectors.categories}
                  requestData={requestData}
                  onChange={(categories) =>
                    setVisual((current) => ({
                      ...current,
                      selectors: { ...current.selectors, categories },
                    }))
                  }
                />
              </div>
              {hasAppOrCategorySelectors && (
                <Field
                  label={t("fields.minApplicationConfidence")}
                  help={t("fields.minApplicationConfidenceHelp")}
                >
                  <Input
                    type="number"
                    min={0.8}
                    max={1}
                    step={0.01}
                    value={confidenceInput}
                    onChange={(event) => {
                      const raw = event.target.value;
                      setConfidenceInput(raw);
                      setValidation(null);
                      setValidationError(null);
                      const trimmed = raw.trim();
                      const val = Number(trimmed);
                      if (
                        trimmed !== "" &&
                        Number.isFinite(val) &&
                        val >= 0.8 &&
                        val <= 1
                      ) {
                        setDraft((current) =>
                          withVisualScope({
                            ...current,
                            selectors: {
                              ...current.selectors,
                              min_application_confidence: val,
                            },
                          }),
                        );
                      }
                    }}
                  />
                </Field>
              )}
            </div>

            <div className="grid gap-4 rounded-xl border border-border p-4 sm:grid-cols-2">
              <div className="space-y-1.5">
                <p className="text-xs font-semibold text-foreground">
                  {t("fields.action")}
                </p>
                <Select
                  value={draft.action.type}
                  onValueChange={(value) =>
                    setVisual((current) => ({
                      ...current,
                      action: {
                        type: value as PolicyActionKind,
                        download_bps: null,
                        upload_bps: null,
                      },
                    }))
                  }
                >
                  <SelectTrigger
                    className="h-10 w-full text-sm"
                    aria-label={t("fields.action")}
                  >
                    <SelectValue>
                      {t(`actions.${draft.action.type}`)}
                    </SelectValue>
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      {ACTIONS.map((action) => (
                        <SelectItem key={action} value={action}>
                          {t(`actions.${action}`)}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </div>
              <Field label={t("fields.direction")}>
                <div className="flex h-10 items-center rounded-md border border-border bg-surface-subtle px-3 text-sm text-foreground-muted">
                  {t("fields.bothDirections")}
                </div>
              </Field>
              {draft.action.type === "limit" && (
                <>
                  {isClientTotalLimit(draft) && (
                    <div className="space-y-1.5 sm:col-span-2">
                      <p className="text-xs font-semibold text-foreground">
                        {t("fields.limitScope")}
                      </p>
                      <Select
                        value={draft.network.scope}
                        onValueChange={(scope) =>
                          setVisual((current) => ({
                            ...current,
                            network: {
                              ...current.network,
                              scope: scope as "internet" | "agent",
                            },
                          }))
                        }
                      >
                        <SelectTrigger
                          className="h-10 w-full text-sm"
                          aria-label={t("fields.limitScope")}
                        >
                          <SelectValue>
                            {t(
                              draft.network.scope === "agent"
                                ? "scopeAgent"
                                : "scopeInternet",
                            )}
                          </SelectValue>
                        </SelectTrigger>
                        <SelectContent>
                          <SelectGroup>
                            <SelectItem value="internet">
                              {t("scopeInternet")}
                            </SelectItem>
                            <SelectItem value="agent">
                              {t("scopeAgent")}
                            </SelectItem>
                          </SelectGroup>
                        </SelectContent>
                      </Select>
                      <p className="text-xs text-foreground-muted">
                        {t(
                          draft.network.scope === "agent"
                            ? "fields.clientTotalHelp"
                            : "fields.internetLimitHelp",
                        )}
                      </p>
                    </div>
                  )}
                  {editorScope === "agent" &&
                    totalLimitCapability !== "supported" && (
                      <p className="text-xs text-warning sm:col-span-2">
                        {t(
                          totalLimitCapability === "unsupported"
                            ? "fields.clientTotalBackendUnsupported"
                            : "fields.clientTotalBackendWarning",
                        )}
                      </p>
                    )}
                  {isClientTotalLimit(draft) &&
                    editorScope === "internet" &&
                    totalLimitCapability !== "unknown" &&
                    internetLimitCapability === "unsupported" && (
                      <p className="text-xs text-warning sm:col-span-2">
                        {t("fields.internetLimitUnsupported")}
                      </p>
                    )}
                  <div className="flex items-center justify-between gap-2 sm:col-span-2">
                    <span className="text-xs font-semibold text-foreground">
                      {t("fields.rateUnit")}
                    </span>
                    <div
                      className="inline-flex rounded-md border border-border bg-surface-subtle p-0.5 text-xs"
                      role="group"
                      aria-label={t("fields.rateUnit")}
                    >
                      {(["Mbps", "Kbps"] as const).map((unit) => (
                        <button
                          key={unit}
                          type="button"
                          onClick={() => setRateUnit(unit)}
                          aria-pressed={rateUnit === unit}
                          className={cn(
                            "rounded px-2.5 py-1 font-medium transition-colors",
                            rateUnit === unit
                              ? "bg-surface text-foreground shadow-xs"
                              : "text-foreground-muted hover:text-foreground",
                          )}
                        >
                          {unit}
                        </button>
                      ))}
                    </div>
                  </div>
                  <Field
                    label={t("fields.downloadLimit")}
                    help={
                      rateUnit === "Kbps"
                        ? t("fields.kbpsHelp")
                        : t("fields.mbpsHelp")
                    }
                  >
                    <div className="relative">
                      <Input
                        type="number"
                        min={rateUnit === "Kbps" ? 64 : 0.064}
                        max={rateUnit === "Kbps" ? 1_000_000 : 1_000}
                        step={rateUnit === "Kbps" ? 1 : 0.001}
                        value={formatRateInputValue(draft.action.download_bps)}
                        onChange={(event) =>
                          updateRate("download_bps", event.target.value)
                        }
                        placeholder="—"
                        className="pr-14"
                      />
                      <span className="pointer-events-none absolute right-3 top-1/2 -translate-y-1/2 text-xs text-foreground-muted">
                        {rateUnit}
                      </span>
                    </div>
                  </Field>
                  <Field
                    label={t("fields.uploadLimit")}
                    help={
                      rateUnit === "Kbps"
                        ? t("fields.kbpsHelp")
                        : t("fields.mbpsHelp")
                    }
                  >
                    <div className="relative">
                      <Input
                        type="number"
                        min={rateUnit === "Kbps" ? 64 : 0.064}
                        max={rateUnit === "Kbps" ? 1_000_000 : 1_000}
                        step={rateUnit === "Kbps" ? 1 : 0.001}
                        value={formatRateInputValue(draft.action.upload_bps)}
                        onChange={(event) =>
                          updateRate("upload_bps", event.target.value)
                        }
                        placeholder="—"
                        className="pr-14"
                      />
                      <span className="pointer-events-none absolute right-3 top-1/2 -translate-y-1/2 text-xs text-foreground-muted">
                        {rateUnit}
                      </span>
                    </div>
                  </Field>
                </>
              )}
              <div className="flex items-center gap-2 rounded-md bg-surface-subtle px-3 py-2 text-xs text-foreground-muted sm:col-span-2">
                <Info className="size-3.5 shrink-0" />
                <span>{t("fields.allowHelp")}</span>
              </div>
            </div>

            <div className="space-y-4 rounded-xl border border-border p-4">
              <div className="flex items-center justify-between gap-4">
                <div>
                  <h3 className="text-sm font-semibold">
                    {t("fields.schedule")}
                  </h3>
                  <p className="mt-1 text-xs text-foreground-muted">
                    {t("fields.scheduleHelp")}
                  </p>
                </div>
                <label className="inline-flex items-center gap-2 text-xs font-medium">
                  <input
                    type="checkbox"
                    checked={draft.schedule !== null}
                    onChange={(event) =>
                      setVisual((current) => ({
                        ...current,
                        schedule: event.target.checked
                          ? {
                              timezone:
                                Intl.DateTimeFormat().resolvedOptions()
                                  .timeZone || "UTC",
                              windows: [
                                {
                                  days: ["mon", "tue", "wed", "thu", "fri"],
                                  start: "18:00",
                                  end: "23:00",
                                },
                              ],
                            }
                          : null,
                      }))
                    }
                    className="size-4 rounded border-border accent-accent"
                  />
                  {t("fields.useSchedule")}
                </label>
              </div>
              {draft.schedule && (
                <>
                  <Field
                    label={t("fields.timezone")}
                    help={t("fields.timezoneHelp")}
                  >
                    <Input
                      list={tzListId}
                      value={draft.schedule.timezone}
                      onChange={(event) =>
                        setVisual((current) =>
                          current.schedule
                            ? {
                                ...current,
                                schedule: {
                                  ...current.schedule,
                                  timezone: event.target.value,
                                },
                              }
                            : current,
                        )
                      }
                    />
                  </Field>
                  <datalist id={tzListId}>
                    {timezones.map((tz) => (
                      <option key={tz} value={tz} />
                    ))}
                  </datalist>
                  <div className="space-y-3">
                    {draft.schedule.windows.map((window, windowIndex) => {
                      const isEndOfDay = window.end === "24:00";
                      const overnight = isOvernightWindow(window);
                      return (
                        <div
                          key={windowIndex}
                          className="space-y-3 rounded-lg border border-border bg-surface-subtle/50 p-3"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <div className="flex items-center gap-2">
                              <span className="text-xs font-semibold text-foreground">
                                {t("fields.windowNumber", {
                                  index: windowIndex + 1,
                                })}
                              </span>
                              {overnight && (
                                <span className="rounded-full border border-accent/30 bg-accent-soft px-2 py-0.5 text-[10px] font-medium text-accent">
                                  {t("fields.overnightBadge", {
                                    end: window.end,
                                  })}
                                </span>
                              )}
                            </div>
                            {draft.schedule &&
                              draft.schedule.windows.length > 1 && (
                                <button
                                  type="button"
                                  onClick={() =>
                                    setVisual((current) =>
                                      current.schedule
                                        ? {
                                            ...current,
                                            schedule: {
                                              ...current.schedule,
                                              windows:
                                                current.schedule.windows.filter(
                                                  (_, idx) =>
                                                    idx !== windowIndex,
                                                ),
                                            },
                                          }
                                        : current,
                                    )
                                  }
                                  className="inline-flex items-center gap-1 rounded px-2 py-1 text-[11px] font-medium text-danger hover:bg-danger-soft"
                                >
                                  <Trash2 className="size-3" />
                                  {t("fields.removeWindow")}
                                </button>
                              )}
                          </div>
                          <div>
                            <p className="mb-2 text-xs font-medium text-foreground">
                              {t("fields.days")}
                            </p>
                            <div className="flex flex-wrap gap-2">
                              {WEEKDAYS.map((day) => (
                                <label
                                  key={day}
                                  className={cn(
                                    "inline-flex cursor-pointer items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs",
                                    window.days.includes(day)
                                      ? "border-accent/40 bg-accent-soft text-accent"
                                      : "border-border bg-surface text-foreground-muted",
                                  )}
                                >
                                  <input
                                    type="checkbox"
                                    checked={window.days.includes(day)}
                                    onChange={(event) =>
                                      updateWindow(windowIndex, (current) => ({
                                        ...current,
                                        days: event.target.checked
                                          ? [...current.days, day]
                                          : current.days.filter(
                                              (value) => value !== day,
                                            ),
                                      }))
                                    }
                                    className="sr-only"
                                  />
                                  {t(`weekdays.${day}`)}
                                </label>
                              ))}
                            </div>
                          </div>
                          <div className="grid gap-3 sm:grid-cols-2">
                            <Field label={t("fields.start")}>
                              <Input
                                type="time"
                                value={window.start}
                                onChange={(event) =>
                                  updateWindow(windowIndex, (current) => ({
                                    ...current,
                                    start: event.target.value,
                                  }))
                                }
                              />
                            </Field>
                            <div className="space-y-1.5">
                              <Field label={t("fields.end")}>
                                {isEndOfDay ? (
                                  <Input
                                    type="text"
                                    readOnly
                                    value="24:00"
                                    className="font-mono"
                                  />
                                ) : (
                                  <Input
                                    type="time"
                                    value={window.end}
                                    onChange={(event) =>
                                      updateWindow(windowIndex, (current) => ({
                                        ...current,
                                        end: event.target.value,
                                      }))
                                    }
                                  />
                                )}
                              </Field>
                              <label className="inline-flex cursor-pointer items-center gap-1.5 text-[11px] text-foreground-muted">
                                <input
                                  type="checkbox"
                                  checked={isEndOfDay}
                                  onChange={(event) =>
                                    updateWindow(windowIndex, (current) => ({
                                      ...current,
                                      end: event.target.checked
                                        ? "24:00"
                                        : "23:00",
                                    }))
                                  }
                                  className="size-3.5 accent-accent"
                                />
                                {t("fields.endOfDay")}
                              </label>
                            </div>
                          </div>
                        </div>
                      );
                    })}
                    {draft.schedule.windows.length < 32 && (
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        className="gap-1.5"
                        onClick={() =>
                          setVisual((current) =>
                            current.schedule
                              ? {
                                  ...current,
                                  schedule: {
                                    ...current.schedule,
                                    windows: [
                                      ...current.schedule.windows,
                                      {
                                        days: ["sat", "sun"],
                                        start: "09:00",
                                        end: "18:00",
                                      },
                                    ],
                                  },
                                }
                              : current,
                          )
                        }
                      >
                        <Plus className="size-3.5" />
                        {t("fields.addWindow")}
                      </Button>
                    )}
                  </div>
                  <p className="text-xs text-foreground-muted">
                    {t("fields.crossMidnightHelp")}
                  </p>
                </>
              )}
            </div>

            <label className="flex cursor-pointer items-start gap-3 rounded-lg border border-border bg-surface-subtle p-3">
              <input
                type="checkbox"
                checked={draft.enabled}
                onChange={(event) =>
                  setVisual((current) => ({
                    ...current,
                    enabled: event.target.checked,
                  }))
                }
                className="mt-0.5 size-4 accent-accent"
              />
              <span>
                <span className="block text-sm font-semibold">
                  {t("fields.desiredEnabled")}
                </span>
                <span className="mt-1 block text-xs leading-5 text-foreground-muted">
                  {t("fields.desiredEnabledHelp")}
                </span>
              </span>
            </label>
          </div>
        ) : (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <p className="text-xs font-semibold text-foreground">
                  {t("yaml.title")}
                </p>
                <p className="mt-1 text-xs text-foreground-muted">
                  {t("yaml.help")}
                </p>
              </div>
              <Button
                variant="outline"
                size="sm"
                onClick={() => {
                  const parsed = currentSpec();
                  if (parsed) setYaml(formatPolicyYaml(parsed));
                }}
                className="gap-1.5"
              >
                <RefreshCw className="size-3.5" />
                {t("yaml.format")}
              </Button>
            </div>
            <textarea
              value={yaml}
              onChange={(event) => {
                setYaml(event.target.value);
                setValidation(null);
                setValidationError(null);
                setConversionError(null);
                try {
                  parsePolicyYaml(event.target.value);
                  setYamlError(null);
                } catch (error) {
                  setYamlError(
                    error instanceof PolicyYamlError
                      ? error
                      : new PolicyYamlError(apiErrorText(error)),
                  );
                }
              }}
              spellCheck={false}
              aria-label={t("yaml.editorLabel")}
              className="min-h-[440px] w-full resize-y rounded-lg border border-border bg-[#101820] px-4 py-4 font-mono text-xs leading-6 text-[#d8e7e7] outline-none focus-visible:ring-2 focus-visible:ring-ring"
            />
            {yamlError && (
              <p
                className="rounded-md border border-danger/30 bg-danger-soft px-3 py-2 text-xs text-danger"
                role="alert"
              >
                {localizeYamlError(yamlError, t)}
              </p>
            )}
            <div className="flex flex-wrap items-start gap-2 rounded-md border border-border bg-surface-subtle p-3 text-xs leading-5 text-foreground-muted">
              <Info className="mt-0.5 size-3.5 shrink-0" />
              <span>{t("yaml.safety")}</span>
            </div>
          </div>
        )}

        {conversionError && (
          <p
            className="rounded-md border border-warning/30 bg-warning-soft px-3 py-2 text-xs text-warning"
            role="alert"
          >
            {conversionError}
          </p>
        )}
        {validationError && (
          <pre
            className="whitespace-pre-wrap rounded-md border border-danger/30 bg-danger-soft px-3 py-2 text-xs leading-5 text-danger"
            role="alert"
          >
            {validationError}
          </pre>
        )}
        {validation?.valid && validation.normalized_spec && (
          <div
            className="space-y-3 rounded-xl border border-accent/25 bg-accent-soft/30 p-4"
            aria-live="polite"
          >
            <div className="flex items-center gap-2 text-sm font-semibold text-accent">
              <Check className="size-4" />
              {t("validation.validTitle")}
            </div>
            <div className="grid gap-3 text-xs sm:grid-cols-2">
              <SummaryLine
                label={t("columns.matches")}
                value={selectorSummary(validation.normalized_spec, t)}
              />
              <SummaryLine
                label={t("columns.action")}
                value={actionSummary(validation.normalized_spec, t)}
              />
              <SummaryLine
                label={t("columns.priority")}
                value={String(validation.normalized_spec.priority)}
              />
              <SummaryLine
                label={t("fields.schedule")}
                value={
                  validation.normalized_spec.schedule
                    ? `${validation.normalized_spec.schedule.timezone} · ${validation.normalized_spec.schedule.windows.length} ${t("windows")}`
                    : t("permanent")
                }
              />
            </div>
            {validation.warnings.length > 0 && (
              <ul className="space-y-1 border-t border-accent/15 pt-3 text-xs text-warning">
                {validation.warnings.map((warning) => (
                  <li key={warning} className="flex gap-2">
                    <AlertTriangle className="mt-0.5 size-3.5 shrink-0" />
                    {warning}
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
        {conflict && (
          <div
            className="space-y-3 rounded-xl border border-warning/40 bg-warning-soft/35 p-4"
            role="alert"
          >
            <div className="flex items-start gap-2">
              <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warning" />
              <div>
                <p className="text-sm font-semibold">{t("conflict.title")}</p>
                <p className="mt-1 text-xs leading-5 text-foreground-muted">
                  {t("conflict.description", {
                    revision: conflict.revision ?? "—",
                  })}
                </p>
              </div>
            </div>
            {conflictLoading ? (
              <p className="text-xs text-foreground-muted">
                {t("conflict.loading")}
              </p>
            ) : conflict.current ? (
              <>
                <div className="grid gap-3 md:grid-cols-2">
                  <div>
                    <p className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-foreground-muted">
                      {t("conflict.yourDraft")}
                    </p>
                    <pre className="max-h-36 overflow-auto rounded-md bg-surface p-2 text-[10px] leading-4">
                      {JSON.stringify(conflict.local, null, 2)}
                    </pre>
                  </div>
                  <div>
                    <p className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-foreground-muted">
                      {t("conflict.serverVersion")}
                    </p>
                    <pre className="max-h-36 overflow-auto rounded-md bg-surface p-2 text-[10px] leading-4">
                      {JSON.stringify(conflict.current.spec, null, 2)}
                    </pre>
                  </div>
                </div>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => setConfirmation("reload")}
                >
                  {t("conflict.reload")}
                </Button>
              </>
            ) : !record ? (
              <div className="space-y-2">
                <p className="text-xs text-foreground-muted">
                  {t("conflict.createRetryDescription")}
                </p>
                <Button
                  variant="outline"
                  size="sm"
                  disabled={saving}
                  onClick={() =>
                    void executeSave(conflict.local, conflict.revision)
                  }
                >
                  {t("conflict.retryCreate")}
                </Button>
              </div>
            ) : (
              <p className="text-xs text-foreground-muted">
                {t("conflict.refreshList")}
              </p>
            )}
          </div>
        )}
      </div>
      <PolicyConfirmationDialog
        open={confirmation !== null}
        title={t(
          confirmation === "reload"
            ? "confirm.reloadTitle"
            : confirmation === "discard"
              ? "confirm.discardTitle"
              : "confirm.saveTitle",
        )}
        description={t(
          confirmation === "reload"
            ? "confirm.reloadConflict"
            : confirmation === "discard"
              ? "confirm.discardDescription"
              : "confirm.saveRisk",
        )}
        confirmLabel={
          confirmation === "reload"
            ? t("conflict.reload")
            : confirmation === "discard"
              ? t("confirm.discardAction")
              : common("saveChanges")
        }
        destructive={confirmation === "discard"}
        pending={saving}
        onCancel={() => {
          setConfirmation(null);
          setPendingSaveSpec(null);
        }}
        onConfirm={() => {
          if (saving) return;
          if (confirmation === "reload") {
            reloadRemote();
            setConfirmation(null);
          } else if (confirmation === "discard") {
            setConfirmation(null);
            onClose();
          } else {
            void save().finally(() => {
              setConfirmation(null);
              setPendingSaveSpec(null);
            });
          }
        }}
      />
    </SidePanel>
  );
}

function SummaryLine({ label, value }: { label: string; value: string }) {
  return (
    <div className="min-w-0">
      <p className="text-[10px] font-semibold uppercase tracking-wider text-foreground-muted">
        {label}
      </p>
      <p className="mt-1 break-words font-medium text-foreground">{value}</p>
    </div>
  );
}

function Field({
  label,
  children,
  help,
  required,
  className,
}: {
  label: string;
  children: ReactNode;
  help?: string;
  required?: boolean;
  className?: string;
}) {
  return (
    <div className={cn("space-y-1.5", className)}>
      <label className="block text-xs font-semibold text-foreground">
        {label}
        {required && <span className="ml-1 text-danger">*</span>}
        {children}
      </label>
      {help && (
        <p className="text-[11px] leading-4 text-foreground-muted">{help}</p>
      )}
    </div>
  );
}

function PolicyDetailPanel({
  detail,
  loading,
  trafficMetrics,
  onClose,
  onEdit,
}: {
  detail: PolicyDetail | null;
  loading: boolean;
  trafficMetrics: PolicyTrafficMetrics[];
  onClose: () => void;
  onEdit: (record: PolicyRecord) => void;
}) {
  const t = useTranslations("policies") as unknown as PolicyTranslate;
  const common = useTranslations("common.actions");
  const blockTrafficMetrics = trafficMetrics.filter(
    (metric) => metric.upload?.interface === "policy-block",
  );
  const executionDiagnostic =
    detail &&
    (detail.policy.execution_reason_code || detail.policy.execution_message)
      ? policyReasonText(
          detail.policy.execution_reason_code,
          detail.policy.execution_message,
          t,
        )
      : null;

  return (
    <SidePanel
      open={loading || Boolean(detail)}
      onClose={onClose}
      title={detail?.policy.spec.name ?? t("detail.title")}
      subtitle={
        detail
          ? t("detail.version", { version: detail.policy.version })
          : undefined
      }
      statusBadge={
        detail ? (
          <span
            className={cn(
              "rounded-full border px-2 py-0.5 text-[10px] font-semibold",
              detail.policy.spec.enabled
                ? statusClass(detail.policy.execution_status)
                : statusClass("disabled"),
            )}
          >
            {detail.policy.spec.enabled
              ? t(`execution.${detail.policy.execution_status}`)
              : t("disabled")}
          </span>
        ) : undefined
      }
      footerActions={
        detail ? (
          <div className="flex w-full flex-wrap justify-between gap-2">
            <div className="flex items-center gap-2">
              <Button variant="outline" onClick={onClose}>
                {common("close")}
              </Button>
              <Button
                variant="outline"
                className="gap-1.5"
                onClick={() =>
                  downloadPolicyYamlFile(
                    [detail.policy.spec],
                    `${detail.policy.spec.name.toLowerCase().replace(/[^a-z0-9]+/g, "-") || detail.policy.id}.yaml`,
                  )
                }
              >
                <Download className="size-3.5" />
                {t("importExport.exportYaml")}
              </Button>
            </div>
            <Button onClick={() => onEdit(detail.policy)}>{t("edit")}</Button>
          </div>
        ) : undefined
      }
    >
      {loading ? (
        <div className="space-y-3">
          <div className="h-5 w-1/2 animate-pulse rounded bg-surface-subtle" />
          <div className="h-24 animate-pulse rounded bg-surface-subtle" />
          <div className="h-32 animate-pulse rounded bg-surface-subtle" />
        </div>
      ) : detail ? (
        <div className="space-y-6">
          {executionDiagnostic && (
            <div
              data-testid="policy-detail-diagnostic"
              className={cn(
                "flex items-start gap-2 rounded-lg border p-3 text-xs leading-5",
                detail.policy.execution_status === "failed"
                  ? "border-danger/35 bg-danger-soft/60 text-danger"
                  : "border-warning/35 bg-warning-soft/60 text-warning",
              )}
              role="status"
            >
              <AlertTriangle className="mt-0.5 size-4 shrink-0" />
              <div className="min-w-0 space-y-1">
                <p className="font-semibold">{t("detail.executionReason")}</p>
                <p className="break-words">{executionDiagnostic}</p>
              </div>
            </div>
          )}
          <section className="space-y-3">
            <h3 className="text-xs font-semibold uppercase tracking-[0.15em] text-foreground-muted">
              {t("detail.configuration")}
            </h3>
            <SummaryLine
              label={t("fields.description")}
              value={detail.policy.spec.description || t("noDescription")}
            />
            <SummaryLine
              label={t("columns.matches")}
              value={selectorSummary(detail.policy.spec, t)}
            />
            <SummaryLine
              label={t("columns.action")}
              value={actionSummary(detail.policy.spec, t)}
            />
            <SummaryLine
              label={t("columns.schedule")}
              value={
                detail.policy.spec.schedule
                  ? `${detail.policy.spec.schedule.timezone} · ${detail.policy.spec.schedule.windows.map((window) => `${window.days.map((day) => t(`weekdays.${day}`)).join(",")} ${window.start}–${window.end}`).join("; ")}`
                  : t("permanent")
              }
            />
            <div className="grid grid-cols-2 gap-3">
              <SummaryLine
                label={t("columns.priority")}
                value={String(detail.policy.spec.priority)}
              />
              <SummaryLine
                label={t("detail.gatewayRevision")}
                value={String(detail.desired_revision)}
              />
            </div>
          </section>
          {detail.policy.spec.action.type === "limit" && (
            <section className="space-y-3">
              <h3 className="text-xs font-semibold uppercase tracking-[0.15em] text-foreground-muted">
                {t("detail.limitRuntime")}
              </h3>
              {detail.policy.execution_details?.clients.length ? (
                <div className="space-y-2">
                  {detail.policy.execution_details.clients.map((client) => (
                    <div
                      key={client.mac}
                      className="rounded-lg border border-border bg-surface-subtle p-3"
                    >
                      <p className="font-mono text-xs font-semibold">
                        {client.mac}
                      </p>
                      <p className="mt-1 text-xs text-foreground-muted">
                        {t("upload")}:{" "}
                        {client.effective_upload_bps === null
                          ? t("unlimited")
                          : formatMbps(client.effective_upload_bps)}
                        {" · "}
                        {t("download")}:{" "}
                        {client.effective_download_bps === null
                          ? t("unlimited")
                          : formatMbps(client.effective_download_bps)}
                      </p>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-foreground-muted">
                  {t("detail.noRuntimeRates")}
                </p>
              )}
              {detail.policy.execution_details?.controlled_interfaces.length ? (
                <SummaryLine
                  label={t("detail.interfaces")}
                  value={detail.policy.execution_details.controlled_interfaces.join(
                    ", ",
                  )}
                />
              ) : null}
              {detail.policy.execution_details?.qdisc && (
                <SummaryLine
                  label={t("detail.qdisc")}
                  value={detail.policy.execution_details.qdisc}
                />
              )}
              {detail.policy.execution_details?.mark_conflict_code && (
                <p className="text-xs text-warning">
                  {t("detail.markConflict")}:{" "}
                  {detail.policy.execution_details.mark_conflict_code}
                </p>
              )}
              {trafficMetrics.length > 0 && (
                <div className="space-y-2 border-t border-border pt-3">
                  <p className="text-xs font-medium">
                    {t("detail.trafficCounters")}
                  </p>
                  <p className="text-[10px] leading-4 text-foreground-muted">
                    {t("detail.trafficCountersHelp")}
                  </p>
                  {trafficMetrics.map((metric) => (
                    <div
                      key={metric.mac}
                      className="rounded-lg border border-border p-3 text-[11px]"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <p className="font-semibold">
                          {metric.client_name ? (
                            <>
                              <span>{metric.client_name}</span>{" "}
                              <span className="font-mono text-[10px] font-normal text-foreground-muted">
                                {metric.mac}
                              </span>
                            </>
                          ) : (
                            <span className="font-mono">{metric.mac}</span>
                          )}
                        </p>
                        {metric.sampled_at_ms !== null &&
                          metric.sampled_at_ms !== undefined && (
                            <span className="text-[10px] text-foreground-muted">
                              {t("detail.sampledAt", {
                                time:
                                  formatTimestamp(metric.sampled_at_ms) ?? "—",
                              })}
                            </span>
                          )}
                      </div>
                      <p className="mt-1 text-foreground-muted">
                        {t("upload")}:{" "}
                        {metric.upload?.bytes === null ||
                        metric.upload?.bytes === undefined
                          ? t("unavailable")
                          : formatBytes(metric.upload.bytes)}
                        {" · "}
                        {t("detail.packets")}:{" "}
                        {metric.upload?.packets ?? t("unavailable")}
                        {" · "}
                        {t("detail.drops")}:{" "}
                        {metric.upload?.drops ?? t("unavailable")}
                        {" · "}
                        {t("detail.overlimits")}:{" "}
                        {metric.upload?.overlimits ?? t("unavailable")}
                      </p>
                      <p className="mt-1 text-foreground-muted">
                        {t("download")}:{" "}
                        {metric.download?.bytes === null ||
                        metric.download?.bytes === undefined
                          ? t("unavailable")
                          : formatBytes(metric.download.bytes)}
                        {" · "}
                        {t("detail.packets")}:{" "}
                        {metric.download?.packets ?? t("unavailable")}
                        {" · "}
                        {t("detail.drops")}:{" "}
                        {metric.download?.drops ?? t("unavailable")}
                        {" · "}
                        {t("detail.overlimits")}:{" "}
                        {metric.download?.overlimits ?? t("unavailable")}
                      </p>
                    </div>
                  ))}
                </div>
              )}
            </section>
          )}
          {detail.policy.spec.action.type === "block" &&
            blockTrafficMetrics.length > 0 && (
              <section className="space-y-3">
                <h3 className="text-xs font-semibold uppercase tracking-[0.15em] text-foreground-muted">
                  {t("detail.blockTrafficCounters")}
                </h3>
                <p className="text-[10px] leading-4 text-foreground-muted">
                  {t("detail.blockTrafficCountersHelp")}
                </p>
                {blockTrafficMetrics.map((metric) => (
                  <div
                    key={`${metric.policy_id}:${metric.mac}`}
                    data-testid="policy-block-metric-row"
                    className="rounded-lg border border-border p-3 text-[11px]"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <p className="font-semibold">
                        {metric.client_name ? (
                          <>
                            <span>{metric.client_name}</span>{" "}
                            <span className="font-mono text-[10px] font-normal text-foreground-muted">
                              {metric.mac}
                            </span>
                          </>
                        ) : (
                          <span className="font-mono">{metric.mac}</span>
                        )}
                      </p>
                      {metric.sampled_at_ms !== null &&
                        metric.sampled_at_ms !== undefined && (
                          <span className="text-[10px] text-foreground-muted">
                            {t("detail.sampledAt", {
                              time:
                                formatTimestamp(metric.sampled_at_ms) ?? "—",
                            })}
                          </span>
                        )}
                    </div>
                    <p className="text-foreground-muted">
                      {t("detail.droppedPackets")}:{" "}
                      {metric.upload?.packets ?? t("unavailable")}
                      {" · "}
                      {t("detail.droppedBytes")}:{" "}
                      {metric.upload?.bytes === null ||
                      metric.upload?.bytes === undefined
                        ? t("unavailable")
                        : formatBytes(metric.upload.bytes)}
                    </p>
                  </div>
                ))}
              </section>
            )}
          <div className="rounded-lg border border-warning/30 bg-warning-soft/50 p-3 text-xs leading-5 text-warning">
            <AlertTriangle className="mr-1 inline size-3.5" />
            {t("detail.executionNotice")}
          </div>
          <section className="space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold uppercase tracking-[0.15em] text-foreground-muted">
                {t("detail.auditTitle")}
              </h3>
              <span className="text-[10px] text-foreground-muted">
                {detail.events.length}
              </span>
            </div>
            {detail.events.length ? (
              <ol className="space-y-3 border-l border-border pl-4">
                {detail.events.map((event) => (
                  <li key={event.event_id} className="relative">
                    <span className="absolute -left-[21px] top-1 size-2.5 rounded-full border-2 border-surface bg-accent" />
                    <p className="text-xs font-semibold">
                      {t.has(`audit.${event.action}`)
                        ? t(`audit.${event.action}`)
                        : event.action}
                    </p>
                    <p className="mt-1 text-[11px] text-foreground-muted">
                      {new Date(event.created_at_ms).toLocaleString()} ·{" "}
                      {event.actor_user_id}
                    </p>
                    <p className="mt-1 font-mono text-[10px] text-foreground-muted">
                      {t("detail.revision", { revision: event.revision })}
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
                ))}
              </ol>
            ) : (
              <p className="text-xs text-foreground-muted">
                {t("detail.noAudit")}
              </p>
            )}
          </section>
        </div>
      ) : null}
    </SidePanel>
  );
}
