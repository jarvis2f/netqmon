export interface IngestRejectionInfo {
  code: string;
  http_status: number;
  resource?: string | null;
  env_var?: string | null;
  message: string;
  occurred_at: number;
  consecutive_count: number;
}

export interface CompactionErrorInfo {
  archive: string;
  code: string;
  resource?: string | null;
  env_var?: string | null;
  message: string;
  occurred_at: number;
  consecutive_failures: number;
}

export interface ArchiveCompactionHealth {
  traffic_parts: number;
  session_parts: number;
  contrib_parts: number;
  scan_parts_limit: number;
  parts_pressure: boolean;
  last_compaction_at?: number | null;
  last_error?: CompactionErrorInfo | null;
}

export interface QueryBudgetDetails {
  resource?: string;
  limit?: number;
  env_var?: string;
}

interface ApiErrorObject {
  code?: string;
  message?: string;
  details?: QueryBudgetDetails & Record<string, unknown>;
}

interface ApiErrorPayload {
  error?: string | ApiErrorObject;
}

export interface NormalizedApiError {
  message: string;
  code?: string;
  details?: unknown;
}

export function extractApiError(
  payload: unknown,
  status: number,
  fallback?: string,
): NormalizedApiError {
  const defaultMessage = fallback ?? `Request failed (${status})`;
  if (!payload || typeof payload !== "object") {
    return { message: defaultMessage };
  }
  const rawError = (payload as ApiErrorPayload).error;
  if (typeof rawError === "string") {
    const trimmed = rawError.trim();
    return { message: trimmed || defaultMessage };
  }
  if (rawError && typeof rawError === "object") {
    const message =
      typeof rawError.message === "string" && rawError.message.trim()
        ? rawError.message
        : defaultMessage;
    return {
      message,
      code: typeof rawError.code === "string" ? rawError.code : undefined,
      details: rawError.details,
    };
  }
  return { message: defaultMessage };
}

export type DiagnosticsTranslator = (
  key: string,
  values?: Record<string, string | number>,
) => string;

export function formatIngestRejection(
  rejection: IngestRejectionInfo,
  t: DiagnosticsTranslator,
): string {
  switch (rejection.code) {
    case "invalid_agent_token":
    case "missing_bearer_token":
      return t("ingestAuthRejected", { status: rejection.http_status });
    case "classifier_unavailable":
      return t("ingestClassifierUnavailable");
    case "capacity_exhausted":
      if (rejection.resource === "merge_temp_space") {
        return t("ingestCapacityTempSpace", {
          envVar: rejection.env_var ?? "NETQMON_CONTRIB_TEMP_MAX_BYTES",
        });
      }
      if (rejection.resource === "hot_contrib") {
        return t("ingestCapacityHotContrib", {
          envVar: rejection.env_var ?? "NETQMON_HOT_CONTRIB_MAX_BYTES",
        });
      }
      if (rejection.resource === "cold_disk") {
        return t("ingestCapacityColdDisk", {
          envVar: rejection.env_var ?? "NETQMON_COLD_DISK_MAX_BYTES",
        });
      }
      if (rejection.resource === "filesystem_free_space") {
        return t("ingestCapacityFilesystem");
      }
      return t("ingestCapacityGeneric");
    case "payload_too_large":
    case "invalid_telemetry_batch":
    case "unsupported_content_encoding":
    case "gateway_id_mismatch":
      return t("ingestPayloadRejected", {
        status: rejection.http_status,
        detail: rejection.message,
      });
    default:
      return t("ingestStorageFailed", {
        status: rejection.http_status,
        detail: rejection.message,
      });
  }
}

export function hasBlockingCompactionIssue(
  compaction: ArchiveCompactionHealth | null,
): boolean {
  if (!compaction) return false;
  if (
    compaction.last_error &&
    (compaction.last_error.code !== "pinned" || compaction.parts_pressure)
  ) {
    return true;
  }
  return (
    compaction.scan_parts_limit > 0 &&
    compaction.traffic_parts > compaction.scan_parts_limit
  );
}

export function formatCompactionIssue(
  compaction: ArchiveCompactionHealth,
  t: DiagnosticsTranslator,
): string | null {
  if (
    compaction.last_error &&
    (compaction.last_error.code !== "pinned" || compaction.parts_pressure)
  ) {
    const err = compaction.last_error;
    if (err.code === "capacity_exhausted" && err.env_var) {
      return t("compactionCapacityExceeded", {
        archive: err.archive,
        envVar: err.env_var,
      });
    }
    return t("compactionFailed", {
      archive: err.archive,
      detail: err.message,
    });
  }
  if (
    compaction.scan_parts_limit > 0 &&
    compaction.traffic_parts > compaction.scan_parts_limit
  ) {
    return t("compactionPartsOverLimit", {
      parts: compaction.traffic_parts,
      limit: compaction.scan_parts_limit,
    });
  }
  return null;
}

export async function readApiErrorMessage(
  response: Response,
  fallback: string,
  t: DiagnosticsTranslator,
): Promise<string> {
  try {
    const payload = (await response.json()) as ApiErrorPayload;
    const err = payload?.error;
    // Overview diagnostics intentionally preserve the localized `fallback` for bare string
    // error envelopes (e.g. 503 `{ error: "unavailable" }`); policy/mutation callers use
    // `extractApiError()` to surface string BFF errors directly.
    if (!err || typeof err === "string") return fallback;
    if (err.code === "query_budget_exceeded") {
      const resource = err.details?.resource;
      const limit = err.details?.limit;
      const envVar = err.details?.env_var;
      if (resource === "parquet_parts") {
        return t("queryBudgetParquetParts", {
          limit: limit ?? 1024,
          envVar: envVar ?? "NETQMON_QUERY_SCAN_PARTS",
        });
      }
      if (envVar && typeof limit === "number") {
        return t("queryBudgetWithEnv", {
          resource: err.message ?? resource ?? "query",
          limit,
          envVar,
        });
      }
      if (err.message) {
        return t("queryBudgetGeneric", { resource: err.message });
      }
    }
    return err.message || fallback;
  } catch {
    return fallback;
  }
}
