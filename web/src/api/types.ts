export type UserRole = "admin" | "reviewer" | "viewer";

export interface SessionUser {
  id: number;
  email: string;
  display_name: string;
  role: UserRole;
}

export interface HackathonClaimEntry {
  item_code: string;
  evidence_page: number;
  ref_id?: string | null;
}

export interface HackathonClaimsJson {
  submission_id: string;
  team: string;
  seed_domain: string;
  category_claim: string;
  found_at: string;
  claims: HackathonClaimEntry[];
  cluster_claim: string[];
  tools_used: string[];
  ai_used: string[];
  contact: string;
}

export interface HackathonScoreBreakdown {
  raw_total: number;
  capped_total: number;
  auto_items: number;
  semi_items: number;
  juri_items: number;
  highest_action: string | null;
  has_valid_auto_ticket: boolean;
  has_valid_non_five_item: boolean;
  warnings: string[];
}

export interface ChecklistItemResult {
  code: string;
  label: string;
  passed: boolean;
  severity: string;
  detail: string;
}

export interface HackathonChecklistReport {
  passed: boolean;
  items: ChecklistItemResult[];
  score: HackathonScoreBreakdown;
  pdf_bytes: number;
  has_text_layer: boolean;
}

export interface HackathonDossierResponse {
  submission_id: string;
  claims: HackathonClaimsJson;
  claims_json_pretty: string;
  score: HackathonScoreBreakdown;
  checklist: HackathonChecklistReport;
  forensics: {
    favicon_mmh3?: number | null;
    archive_permalink?: string | null;
    deep_probes?: Array<{ path: string; http_status?: number | null; matched: boolean; note: string }>;
    subpages?: Array<{ path: string; http_status?: number | null; discovered_mirrors: string[] }>;
    abuse_tickets?: Array<{ channel: string; destination: string; ref_id: string; status: string; item_code: string }>;
  };
}

export interface Reason {
  signal: string;
  excerpt: string;
  source: "heuristic" | "llm" | string;
  weight: number;
  line_number?: number | null;
  char_offset?: number | null;
  dom_selector?: string | null;
  verified_in_snapshot?: boolean;
}

export interface CtaLink {
  anchor_text: string;
  href: string;
  resolved_url: string;
  category_hint: string;
  is_external: boolean;
  line_number?: number | null;
}

export interface CloakingSummary {
  is_cloaked: boolean;
  trigger_reasons: string[];
  desktop_snapshot_id: number | null;
  mobile_snapshot_id: number | null;
  desktop_http_status: number | null;
  mobile_http_status: number | null;
  desktop_final_url: string | null;
  mobile_final_url: string | null;
  desktop_score: number | null;
  mobile_score: number | null;
  simhash_distance: number | null;
  checked_at: string;
}

export interface DomainRow {
  id: number;
  site_key: string;
  host_display: string;
  is_shared_host: boolean;
  status: string;
  status_changed_at: string;
  liveness: string;
  category: string;
  risk_score: number | null;
  verdict: string | null;
  review_priority: number;
  latest_analysis_id: number | null;
  latest_snapshot_id: number | null;
  sources_count: number;
  fetch_attempts: number;
  first_seen_at: string;
  last_seen_at: string;
  last_fetched_at: string | null;
  next_recheck_at: string | null;
  cluster_id: number | null;
  is_cloaked?: boolean;
  cloaking_summary?: CloakingSummary | null;
  is_institutional?: boolean;
  institution_kind?: string | null;
}

export interface AnalysisRow {
  id: number;
  domain_id: number;
  snapshot_id: number;
  heuristic_score: number;
  lexicon_version: string | null;
  llm_used: boolean;
  audit_sample: boolean;
  llm_provider: string | null;
  llm_model: string;
  prompt_version: string;
  llm_category: string | null;
  llm_risk: number | null;
  llm_confidence: number | null;
  final_category: string;
  final_score: number;
  verdict: string;
  summary: string | null;
  reasons: Reason[];
  needs_attention: boolean;
  input_tokens: number | null;
  output_tokens: number | null;
  cost_usd: number | null;
  latency_ms: number | null;
  fallback_reason: string | null;
  created_at: string;
}

export interface SnapshotRow {
  id: number;
  domain_id: number;
  fetched_at: string;
  method: string;
  profile: string;
  requested_url: string;
  final_url: string | null;
  http_status: number | null;
  error_code: string | null;
  redirect_chain: string[];
  title: string | null;
  text_content: string | null;
  text_sha256_hex: string | null;
  html_sha256_hex: string | null;
  html_object_key: string | null;
  screenshot_object_key: string | null;
  screenshot_sha256_hex: string | null;
  dns: { a?: string[]; aaaa?: string[]; ns?: string[]; cname?: string[] } | null;
  tls: { issuer?: string; not_before?: string; not_after?: string; san?: string[] } | null;
  bytes_downloaded: number | null;
  duration_ms: number | null;
}

export interface DomainIntelRow {
  domain_id: number;
  registered_at: string | null;
  expires_at: string | null;
  registrar: string | null;
  nameservers: string[] | null;
  fetched_at: string;
}

export interface EntityRow {
  id: number;
  kind: string;
  provider: string;
  value: string;
  strength: number;
  is_known_legit: boolean;
  first_seen_at: string;
  domain_count: number;
}

export interface ReviewRow {
  id: number;
  domain_id: number;
  analysis_id: number;
  reviewer_id: number;
  reviewer_name: string;
  decision: "confirm" | "reject" | "need_info";
  corrected_category: string | null;
  notes: string | null;
  created_at: string;
}

export interface LivenessCheckRow {
  id: number;
  domain_id: number;
  checked_at: string;
  result: string;
  http_status: number | null;
  dns_resolves: boolean | null;
  final_url: string | null;
  simhash_distance: number | null;
  vantage: string;
}

export interface DomainDetailResponse {
  domain: DomainRow;
  latest_analysis: AnalysisRow | null;
  latest_snapshot: SnapshotRow | null;
  intel: DomainIntelRow | null;
  entities: EntityRow[];
  reviews: ReviewRow[];
  liveness_checks: LivenessCheckRow[];
  latest_url: { id: number; url: string; first_seen_at: string } | null;
  cta_links?: CtaLink[];
}

export interface ClusterSummaryRow {
  id: number;
  label: string | null;
  domain_count: number;
  max_risk_score: number | null;
  shared_entity_count: number;
  primary_category: string | null;
  created_at: string;
  updated_at: string;
}

export interface ClusterDetailResponse {
  summary: ClusterSummaryRow;
  domains: DomainRow[];
  entities: EntityRow[];
  edges: { domain_id: number; entity_id: number }[];
}

export interface ReportRow {
  id: number;
  report_no: string;
  title: string;
  channel: string;
  status: string;
  summary: string;
  payload: Record<string, string>;
  external_ref: string | null;
  created_at: string;
  submitted_at: string | null;
  closed_at: string | null;
  item_count: number;
}

export interface ChannelTemplate {
  channel: string;
  display_name: string;
  destination: string;
  fields: { key: string; label: string; required: boolean; placeholder: string }[];
}

export interface ReportDetailResponse {
  report: ReportRow;
  items: {
    domain_id: number;
    site_key: string;
    host_display: string;
    is_shared_host: boolean;
    url: string | null;
    category: string;
    risk_score: number | null;
    verdict: string | null;
    liveness: string;
    cluster_id: number | null;
    html_sha256_hex: string | null;
    text_sha256_hex: string | null;
    analysis_summary: string | null;
    reasons: Reason[];
    first_seen_at: string;
    is_cloaked?: boolean;
    cloaking_summary?: CloakingSummary | null;
    is_institutional?: boolean;
    institution_kind?: string | null;
  }[];
  entities: EntityRow[];
  events: {
    id: number;
    from_status: string | null;
    to_status: string;
    actor_name: string;
    note: string | null;
    created_at: string;
  }[];
  template: ChannelTemplate;
  missing_required_fields: string[];
  copy_block: string;
}

export interface DashboardOverview {
  new_24h: number;
  pending_review: number;
  confirmed: number;
  reported: number;
  resolved: number;
  total_domains: number;
  total_clusters: number;
  reviewer_precision: number | null;
  confirmed_reviews: number;
  rejected_reviews: number;
  reported_down_rate: number | null;
  llm_avoided_rate: number | null;
  dlq_open_count: number;
  cloaked_count?: number;
  institutional_count?: number;
}

export interface TrendPoint {
  day: string;
  online_gambling: number;
  phishing: number;
  online_scam: number;
  other: number;
}

export interface SourcePerfRow {
  source_id: number;
  name: string;
  kind: string;
  is_enabled: boolean;
  consecutive_failures: number;
  candidates_seen: number;
  reached_review: number;
  confirmed: number;
}

export interface CostPoint {
  day: string;
  analyses_total: number;
  llm_used_count: number;
  input_tokens: number;
  output_tokens: number;
  cost_usd: number;
}

export interface FindingEvent {
  id: string;
  event_type: string;
  domain_id: number | null;
  site_key: string | null;
  status: string | null;
  verdict: string | null;
  risk_score: number | null;
  message: string;
  created_at: string;
}

export interface CrawlerSettingsRow {
  id: number;
  is_paused: boolean;
  fetch_concurrency: number;
  per_host_min_interval_secs: number;
  connect_timeout_secs: number;
  total_timeout_secs: number;
  max_redirects: number;
  max_body_kb: number;
  refetch_after_days: number;
  max_attempts: number;
  enable_browser_screenshot: boolean;
  enable_rdap: boolean;
  enable_cloaking_probe: boolean;
  user_agent_contact: string;
  t_llm: number;
  llm_daily_budget_usd: number;
  updated_by: number | null;
  updated_at: string;
}

export interface SourceRow {
  id: number;
  name: string;
  kind: "ct_stream" | "search_api" | "threat_feed" | "link_mining" | "manual" | "redirect";
  config: Record<string, any>;
  interval_secs: number;
  trust_level: number;
  is_enabled: boolean;
  next_run_at: string;
  last_run_at: string | null;
  consecutive_failures: number;
  created_at: string;
}

export interface DiscoveryRunRow {
  id: number;
  source_id: number;
  started_at: string;
  finished_at: string | null;
  status: string;
  candidates_seen: number;
  new_domains: number;
  error: string | null;
}

export interface QueueStats {
  fetch_len: number;
  analyze_len: number;
  recheck_len: number;
  retry_len: number;
  dlq_open: number;
}

export interface CrawlerLogsSnapshot {
  logs: FindingEvent[];
  queues: QueueStats;
  is_paused: boolean;
  sources: SourceRow[];
  discovery_runs: DiscoveryRunRow[];
}
