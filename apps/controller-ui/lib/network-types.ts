export interface ApplicationSummary {
  application_id: string;
  category_id: string;
  name?: string | null;
  organization_id?: string;
  organization_name?: string | null;
  icon?: IconMetadata | null;
  upload_bytes: number;
  download_bytes: number;
  packets: number;
  flow_count: number;
  last_seen: number | null;
  client_count: number;
  confidence?: number;
  classifier_reason?: string;
  domain_count?: number;
  destination_count?: number;
  observed_protocols?: Array<{ id: string; flows: number }>;
}

export interface IconMetadata {
  domain?: string | null;
  fallback_domains?: string[];
  local_fallback?: string | null;
}

export interface ClientSummary {
  id: number;
  mac: string;
  ip?: string | null;
  name: string;
  vendor: string | null;
  identity?: DeviceIdentity | null;
  last_seen: number;
  last_traffic_seen?: number | null;
  upload_bytes: number;
  download_bytes: number;
  flow_count: number;
  self_host_application?: SelfHostApplication | null;
}

export interface SelfHostApplication {
  application_id: string;
  confidence: number;
  source?: string | null;
  last_seen?: number | null;
  role: "server";
}

export interface DeviceIdentity {
  vendor: string | null;
  device_type: string | null;
  device_type_override?: string | null;
  os_family: string | null;
  model: string | null;
  confidence: "unknown" | "low" | "medium" | "high" | (string & {});
  vendor_confidence?: number;
  device_type_confidence?: number;
  os_confidence?: number;
  model_confidence?: number;
  private_mac?: boolean;
  evidence?: Array<Record<string, string | number | boolean | null>>;
}

export interface IconCacheStats {
  entry_count: number;
  weighted_size_bytes: number;
  capacity_bytes: number;
  positive_ttl_seconds: number;
  negative_ttl_seconds: number;
}

export interface DomainSummary {
  domain: string;
  upload_bytes: number;
  download_bytes: number;
  packets: number;
  flow_count: number;
  last_seen: number | null;
}

export interface DestinationSummary {
  remote_ip: string;
  domain: string | null;
  application?: string | null;
  country_code: string | null;
  country_name: string | null;
  region: string | null;
  city: string | null;
  latitude: number | null;
  longitude: number | null;
  asn: number | null;
  /** Geo/ASN organization kept for the existing destination views. */
  organization?: string | null;
  /** ISP from the same MMDB record, separate from application organizations. */
  isp?: string | null;
  upload_bytes: number;
  download_bytes: number;
  packets: number;
  flow_count: number;
  client_count: number;
  first_seen?: number | null;
  last_seen: number | null;
  application_name?: string | null;
}

/** Bytes that are intentionally not represented by a named row. */
export interface AssociationBucket {
  upload_bytes: number;
  download_bytes: number;
  packets: number;
  flow_count: number;
  first_seen: number | null;
  last_seen: number | null;
}

export type AssociationBasis = "rollup_window" | "session_lifetime";

export interface ClientAssociationGroup<T> {
  items: T[];
  unattributed: {
    /** Rows without a usable identity, e.g. sessions without a domain. */
    unknown: AssociationBucket;
    /** Rows outside the returned page; their bytes remain in `total`. */
    other: AssociationBucket;
  };
  /** The session scan stopped at its deadline; totals are a lower bound. */
  partial: boolean;
  /** More group rows exist than this page returned. */
  truncated: boolean;
  total: AssociationBucket;
  total_items: number;
  /** Whether `total` is a rollup window aggregate or session-lifetime bytes. */
  basis: AssociationBasis;
  /** Coverage object this group should be read with. */
  coverage_ref: "coverage.rollup" | "coverage.session";
  /** Destination labels come from session rows even when totals are rollups. */
  labels_basis?: "session_lifetime";
  labels_coverage_ref?: "coverage.session";
}

export interface ClientDetailLoss {
  known: boolean;
  rows: number;
  bytes: number;
  first_ms: number | null;
  last_ms: number | null;
  since_ms: number | null;
  overlaps_window: boolean;
}

export interface RollupCoverage {
  basis: "rollup_window";
  requested: { from: number; to: number };
  effective: { from: number; to: number };
  /** True when the available rollup tiers cover the requested window. */
  complete: boolean;
  precision: {
    tier: string;
    bucket_ms: number | null;
    effective_from: number | null;
    effective_to: number | null;
    slices: Array<{
      tier: string;
      bucket_ms: number | null;
      from: number;
      to: number | null;
    }>;
  } | null;
}

export interface ClientCoverage {
  basis: "session_lifetime";
  requested: { from: number; to: number };
  /** Session range actually available after retention clipping. */
  effective: { from: number; to: number };
  retained_from: number;
  retention_clipped: boolean;
  /** Completeness is durable only from this timestamp onward. */
  confirmed_from: number | null;
  history_unconfirmed: boolean;
  complete: boolean;
  scan_partial: boolean;
  page_truncated: boolean;
  rows_decoded: number;
  rows_matched: number;
  parts_skipped: number;
  detail_loss: ClientDetailLoss;
}

export interface PortSummary {
  /** IPv4/IPv6 transport protocol number, e.g. 6 = TCP, 17 = UDP. */
  protocol: number;
  port: number;
  upload_bytes: number;
  download_bytes: number;
  packets: number;
  flow_count: number;
  first_seen: number | null;
  last_seen: number | null;
}

export interface ClientAssociationsPayload {
  contract: "client-associations-v2";
  applications: ClientAssociationGroup<ApplicationSummary>;
  domains: ClientAssociationGroup<DomainSummary>;
  destinations: ClientAssociationGroup<DestinationSummary>;
  ports: ClientAssociationGroup<PortSummary>;
  /** Session-based cross-checks; the named tabs use the rollup groups above. */
  session: {
    applications: ClientAssociationGroup<ApplicationSummary>;
    domains: ClientAssociationGroup<DomainSummary>;
    destinations: ClientAssociationGroup<DestinationSummary>;
  };
  totals: {
    rollup: AssociationBucket;
    session: AssociationBucket;
  };
  coverage: {
    rollup: RollupCoverage;
    session: ClientCoverage;
  };
}

export type BehaviorAvailabilityState =
  "disabled" | "unsupported_backend" | "not_ready" | "ready";

export type BehaviorScope =
  "internet" | "internal" | "tunnel" | "unknown" | "unspecified";

export type BehaviorRuleId =
  | "multi_peer_upload"
  | "sustained_upload"
  | "sustained_download"
  | "sustained_bidirectional"
  | "device_multi_peer_upload";

export type BehaviorLifecycleState =
  "observing" | "active" | "resolved" | "stale";

export type BehaviorCompleteness =
  "complete" | "partial" | "stale" | "unavailable";

export type BehaviorReasonCode =
  | "invalid_window"
  | "unaligned_window"
  | "parse_session_id_failed"
  | "missing_dictionary_entry"
  | "dropped_contributions"
  | "detail_loss_overlap"
  | "retention_clipped"
  | "history_unconfirmed"
  | "scan_partial"
  | "budget_rows_exceeded"
  | "budget_memory_exceeded"
  | "budget_time_exceeded"
  | "budget_candidates_exceeded"
  | "budget_groups_exceeded"
  | "budget_peers_exceeded"
  | "counter_overflow"
  | "snapshot_inconsistent"
  | "unsupported_backend"
  | "not_ready"
  | "cancelled"
  | (string & {});

export interface BehaviorWindowBounds {
  from_ms: number;
  to_ms: number;
}

export interface BehaviorCoverage {
  basis: "contribution_minute" | (string & {});
  requested: BehaviorWindowBounds | null;
  effective: BehaviorWindowBounds | null;
  retained_from: number | null;
  retention_clipped: boolean;
  confirmed_from: number | null;
  history_unconfirmed: boolean;
  complete: boolean;
  scan_partial: boolean;
  detail_loss: ClientDetailLoss;
  completeness: BehaviorCompleteness;
  reason_codes: BehaviorReasonCode[];
}

export interface BehaviorDeviceGroupKey {
  kind: "device";
  gateway_id: number;
  device_id: number;
  scope: BehaviorScope;
}

export interface BehaviorPortGroupKey {
  kind: "port";
  gateway_id: number;
  device_id: number;
  client_ip: string;
  protocol: number;
  client_port: number;
  scope: BehaviorScope;
}

export type BehaviorGroupKey = BehaviorDeviceGroupKey | BehaviorPortGroupKey;

export interface BehaviorFeatureSummary {
  upload_bytes: number;
  download_bytes: number;
  active_upload_minutes: number;
  active_download_minutes: number;
  distinct_remote_ips: number;
  distinct_remote_ports: number;
  unique_sessions: number;
  bidirectional_peers: number;
  top10_peer_upload_bytes: number;
  unknown_bytes: number;
}

export interface BehaviorItem {
  behavior_id: BehaviorRuleId | (string & {});
  state: BehaviorLifecycleState;
  rule_version: string;
  stable_group_id: string;
  group: BehaviorGroupKey;
  window: BehaviorWindowBounds;
  consecutive_hits: number;
  consecutive_misses: number;
  active_since_window_end_ms: number | null;
  last_evaluated_window_end_ms: number;
  evidence: BehaviorFeatureSummary | null;
  last_hit_window?: BehaviorWindowBounds | null;
  last_hit_evidence?: BehaviorFeatureSummary | null;
  coverage: BehaviorCoverage;
}

export interface ClientBehaviorsPayload {
  contract: "client-behaviors-v1";
  availability_state: BehaviorAvailabilityState;
  scope: BehaviorScope;
  window: BehaviorWindowBounds | null;
  computed_at_ms: number | null;
  coverage: BehaviorCoverage;
  truncated: boolean;
  items: BehaviorItem[];
}

export interface BehaviorSummaryClient {
  id: number;
  name: string;
  mac: string | null;
  ip: string | null;
}

export interface InsightsBehaviorSummaryItem extends BehaviorItem {
  client: BehaviorSummaryClient;
}

export interface InsightsBehaviorsSummaryPayload {
  contract: "insights-behaviors-summary-v1";
  availability_state: BehaviorAvailabilityState;
  scope: BehaviorScope;
  window: BehaviorWindowBounds | null;
  computed_at_ms: number | null;
  coverage: BehaviorCoverage;
  active_count: number;
  truncated: boolean;
  items: InsightsBehaviorSummaryItem[];
}

export type BehaviorHistoryWindowPreset = "24h" | "7d" | "30d";

export interface BehaviorEpisodeGroup {
  kind: "device" | "port";
  client_ip?: string;
  protocol?: number;
  client_port?: number;
}

export interface BehaviorEpisode {
  behavior_id: BehaviorRuleId | (string & {});
  state: BehaviorLifecycleState | (string & {});
  rule_version: string;
  stable_group_id: string;
  group: BehaviorEpisodeGroup;
  started_at_ms: number;
  ended_at_ms: number | null;
  active_since_window_end_ms: number;
  last_evaluated_window_end_ms: number;
  peak_consecutive_hits: number;
  peak_window: BehaviorWindowBounds;
  peak_evidence: BehaviorFeatureSummary | null;
}

export interface ClientBehaviorHistoryPayload {
  contract: "client-behaviors-history-v1";
  availability_state: BehaviorAvailabilityState;
  scope: BehaviorScope;
  window: BehaviorWindowBounds | null;
  retention_days: number;
  truncated: boolean;
  items: BehaviorEpisode[];
}

export interface InsightsBehaviorHistoryItem extends BehaviorEpisode {
  client: BehaviorSummaryClient;
}

export interface InsightsBehaviorHistoryPayload {
  contract: "insights-behaviors-history-v1";
  availability_state: BehaviorAvailabilityState;
  scope: BehaviorScope;
  window: BehaviorWindowBounds | null;
  retention_days: number;
  truncated: boolean;
  items: InsightsBehaviorHistoryItem[];
}

export interface GeoSummary {
  enabled: boolean;
  top_countries: Array<{
    country_code: string;
    country_name: string;
    bytes: number;
  }>;
  top_asns: Array<{ asn: number; organization: string; bytes: number }>;
  country_distribution: Array<{
    country_code: string;
    country_name: string;
    bytes: number;
  }>;
}

export interface FlowSummary {
  id: string;
  client_id?: number | null;
  client_name?: string;
  client_mac?: string | null;
  client_identity?: {
    device_type?: string | null;
    model?: string | null;
    vendor?: string | null;
    os_family?: string | null;
  } | null;
  client_ip: string;
  client_port: number;
  remote_ip: string;
  remote_port: number;
  protocol: number;
  direction: number;
  domain: string | null;
  organization?: string;
  organization_name?: string | null;
  application: string;
  application_name?: string | null;
  icon?: IconMetadata | null;
  category: string;
  traffic_role?: string;
  protocol_id?: string;
  organization_confidence?: number;
  application_confidence?: number;
  protocol_confidence?: number;
  confidence: number;
  reason?: string;
  evidence?: string | null;
  upload_bytes: number;
  download_bytes: number;
  packets: number;
  started_at: number;
  last_seen: number;
  ended_at: number | null;
  scope: "internet" | "internal" | "tunnel" | "unknown";
  path_type: "forwarded" | "internal" | "tunnel" | "unknown";
  nat: "none" | "snat" | "dnat" | "both" | "unknown";
  source_segment: string;
  destination_segment: string;
}

export type InsightCategory =
  | "device"
  | "traffic"
  | "classification"
  | "dns"
  | "protocol"
  | "capture"
  | "destination"
  | "network_quality"
  | "connectivity"
  | "routing"
  | (string & {});

export interface Insight {
  id: string;
  category: InsightCategory;
  code: string;
  severity: "info" | "notice" | "warning";
  time: number;
  source: string;
  affected_client: {
    id: number | null;
    name: string;
    mac?: string | null;
    ip?: string | null;
  } | null;
  params: Record<string, unknown>;
  evidence: Record<string, unknown>;
  fingerprint?: string | null;
  status?: string | null;
  first_seen?: number | null;
  last_seen?: number | null;
  occurrences?: number | null;
  confidence?: number | null;
}

export interface ApiEnvelope<T> {
  schema_version: number;
  data: T;
  /** Set when a list response was cut short by the collector query budget. */
  truncated?: boolean;
  pagination?: {
    limit: number;
    offset?: number;
    total?: number;
    next_cursor?: string | null;
    sort?: string;
    order?: string;
  } | null;
  error?: string | { code?: string; message?: string; details?: unknown };
}

export interface LicenseStatus {
  installation_id: string;
  activated: boolean;
  edition: "community" | "pro" | string;
  license_status: string;
  rule_version?: string | null;
  lease_valid_until?: number | null;
  last_success_at?: number | null;
  last_error?: string | null;
}

export type PolicyActionKind = "block" | "allow" | "limit";
export type PolicyWeekday =
  "mon" | "tue" | "wed" | "thu" | "fri" | "sat" | "sun";

export interface PolicyScheduleWindow {
  days: PolicyWeekday[];
  start: string;
  end: string;
}

export interface PolicySpecV1 {
  schema_version: 1;
  gateway_id: string;
  name: string;
  description: string;
  enabled: boolean;
  priority: number;
  selectors: {
    clients: string[];
    applications: string[];
    categories: string[];
    min_application_confidence: number;
  };
  network: { scope: "internet" | "agent"; direction: "both" };
  action: {
    type: PolicyActionKind;
    download_bps: number | null;
    upload_bps: number | null;
  };
  schedule: null | { timezone: string; windows: PolicyScheduleWindow[] };
}

export interface PolicyRecord {
  id: string;
  created_at_ms: number;
  updated_at_ms: number;
  version: number;
  spec: PolicySpecV1;
  execution_status: "unsupported" | "not_deployed" | string;
  execution_reason_code: string | null;
  execution_message: string | null;
  execution_details?: PolicyResultDetails | null;
}

export interface PolicyResultDetails {
  clients: Array<{
    mac: string;
    effective_upload_bps: number | null;
    effective_download_bps: number | null;
  }>;
  controlled_interfaces: string[];
  qdisc: string | null;
  mark_conflict_code: string | null;
}

export interface PolicyTrafficDirectionMetrics {
  interface: string;
  bytes: number | null;
  packets: number | null;
  drops: number | null;
  overlimits: number | null;
}

export interface PolicyTrafficMetrics {
  policy_id: string;
  mac: string;
  client_name?: string | null;
  sampled_at_ms?: number | null;
  upload: PolicyTrafficDirectionMetrics | null;
  download: PolicyTrafficDirectionMetrics | null;
}

export interface PolicyEvent {
  event_id: number;
  policy_id?: string | null;
  action: string;
  actor_user_id: string;
  before: PolicySpecV1 | null;
  after: PolicySpecV1 | null;
  revision: number;
  created_at_ms: number;
}

export interface PolicyEventPage {
  items: PolicyEvent[];
  total: number;
  page: number;
  page_size: number;
}

export interface PolicyFlowEnforcementStats {
  active_enforced_flows: number;
  in_flight_commands: number;
  pending_commands: number;
  partial_alias_retries: number;
  ack_applied: number;
  ack_partial: number;
  ack_unsupported: number;
  ack_failed: number;
  ack_expired: number;
  partial_alias_coverage_count: number;
  failure_breakdown: Record<string, number>;
  last_flow_ack_at_ms: number | null;
}

export interface PolicyOption {
  id: string;
  name: string;
  mac?: string;
  gateway_id?: string;
}

export interface PolicyPage {
  items: PolicyRecord[];
  total: number;
  desired_revision: number;
  applied_revision: number;
  capabilities: PolicyCapabilities;
}

export interface PolicyDetail {
  policy: PolicyRecord;
  events: PolicyEvent[];
  desired_revision: number;
  applied_revision: number;
}

export interface PolicyDeployment {
  gateway_id: string;
  desired_revision: number;
  delivered_revision?: number;
  delivery_status?: string;
  delivered_at_ms?: number | null;
  acknowledged_revision?: number;
  acknowledged_status?: string | null;
  applied_revision: number;
  status: string;
  capabilities: PolicyCapabilities;
  policies: Array<{
    policy_id: string;
    status: string;
    reason_code: string | null;
    message: string | null;
    details?: PolicyResultDetails | null;
    traffic_metrics?: PolicyTrafficMetrics[];
  }>;
  last_error_code: string | null;
  last_error_message: string | null;
  last_reported_at_ms: number | null;
  last_heartbeat_at_ms: number | null;
  agent_connected: boolean;
  flow_enforcement?: PolicyFlowEnforcementStats | null;
}

export interface PolicyCapabilities {
  enforcement_supported: boolean;
  status: string;
  reason: string;
  client_block: string;
  client_limit: string;
  client_total_limit?: string;
  application_block: string;
  application_limit: string;
}

export interface PolicyPreviewRequest {
  gateway_id: string;
  client_mac: string;
  application_id: string;
  category_id: string;
  application_confidence: number;
  scope: "internet";
  at_ms: number;
  draft_spec?: PolicySpecV1 | null;
  draft_policy_id?: string | null;
}

export interface PolicyPreviewMatch {
  policy_id: string;
  name: string;
  action: PolicyActionKind;
  priority: number;
  selected: boolean;
}

export interface PolicyPreviewLimit {
  policy_id: string;
  name: string;
  download_bps: number | null;
  upload_bps: number | null;
  status: string;
  reason_code: string | null;
}

export interface PolicyPreviewResult {
  matched_policies: PolicyPreviewMatch[];
  selected_block_verdict: string;
  active_limits: PolicyPreviewLimit[];
  explanation: string;
  explanation_code?: string;
  unsupported_reasons: string[];
  client_matched_policies?: PolicyPreviewMatch[];
  selected_client_verdict?: string;
  active_client_limits?: PolicyPreviewLimit[];
  client_unsupported_reasons?: string[];
  draft_included?: boolean;
}

export interface PolicyValidation {
  normalized_spec: PolicySpecV1 | null;
  errors: Array<{ path: string; code: string; message: string }>;
  warnings: string[];
  valid: boolean;
}

export interface RetentionPolicy {
  flow_sessions_days: number;
  dns_days: number;
  minute_days: number;
  hour_days: number;
  day_days: number;
}

export interface StorageUsageBreakdown {
  control_plane_bytes?: number;
  policy_bytes?: number | null;
  quality_bytes?: number | null;
  clickhouse_bytes?: number;
  sqlite_bytes: number;
  parquet_bytes: number;
  traffic_archive_bytes: number;
  session_archive_bytes: number;
  contrib_archive_bytes: number;
  journal_bytes: number;
  total_bytes: number;
}

export interface DiagnosticsInfo {
  collector_version: string;
  db_backend: string;
  db_size_bytes: number;
  storage_usage?: StorageUsageBreakdown | null;
  gateway: {
    id: string;
    name: string;
    agent_version: string;
    kernel_version: string;
    openwrt_version: string;
    last_seen: number;
  } | null;
  active_flows: number;
  unknown_ratio: number;
  retention: RetentionPolicy;
  geo_enabled: boolean;
  classification?: DiagnosticsClassification;
  sampling?: SamplingDiagnostics;
  topology?: TopologySummary | null;
}

export interface TopologySegment {
  subnet: string;
  interface: string;
  role: string;
  confidence: number;
}

export interface TopologySummary {
  topology_mode: string;
  agent_addresses: string[];
  upstream_gateway: string;
  segments: TopologySegment[];
  nat_status: string;
  attach_backend: string;
  attach_order: string;
  ipv4_coverage: string;
  ipv6_coverage: string;
  icmp_redirect: string;
  software_flow_offload: string;
  hardware_flow_offload: string;
  topology_warnings: string[];
  confidence: number;
  capture_interface: string;
}

export interface RuleStats {
  application_count: number;
  selfhost_application_count: number;
  client_count: number;
  protocol_count: number;
  rule_version: string;
  updated_at_unix_ms: number;
}

export interface RuleReloadResult extends RuleStats {
  reloaded_at: number;
}

export interface DiagnosticsClassification {
  classifier_version?: string | null;
  stats?: RuleStats | null;
  availability: string;
  last_error?: string | null;
}

export interface GeoDatabaseItem {
  filename: string;
  installed: boolean;
  database_type?: string | null;
  build_epoch?: number | null;
  build_date?: string | null;
  file_size_bytes: number;
  last_modified_unix_s?: number | null;
  record_count?: number | null;
  source_url: string;
}

export interface GeoDatabaseStatus {
  enabled: boolean;
  directory: string;
  databases: GeoDatabaseItem[];
  attribution: string;
}

export interface GeoUpdateResult {
  success: boolean;
  message: string;
  updated_files: string[];
  status: GeoDatabaseStatus;
}

export interface SamplingDiagnostics {
  engine: string;
  enabled: boolean;
  available: boolean;
  window_seconds: number;
  configs: Array<{
    gateway_id: string;
    enabled: boolean;
    max_bytes_per_flow: number;
    max_packets_per_direction: number;
    max_bytes_per_packet: number;
  }>;
  sample_count: number;
  packet_count: number;
  sampled_flows: number;
  sample_bytes: number;
  average_sample_bytes: number;
  p95_sample_bytes: number;
  max_sample_bytes: number;
  dpi_success_rate: number;
  sample_drops: number;
  sample_drop_rate: number;
  new_flows: number;
  new_flows_per_second: number;
  network_bytes: number;
  bandwidth_kbps: number;
  traffic_ratio: number | null;
  theoretical_max_kbps: number;
  impact: "Low" | "Moderate" | "High" | null;
}

export interface RecognitionReportingStatus {
  enabled: boolean;
  last_attempt_at: number;
  last_success_at: number;
  last_result: "never" | "sent" | "empty" | "error" | "disabled";
  last_error: string | null;
  last_window_start: number;
  last_window_end: number;
  next_run_at: number;
  running: boolean;
  reported_domains: number;
  reported_ndpi: number;
}

export interface RecognitionReportRunResponse {
  status: "running" | "completed";
  report_id?: string;
}
