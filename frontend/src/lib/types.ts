// Strict TypeScript mirrors of ADHIKSHA backend Pydantic/FastAPI contracts.

export type ExecutionMode = "demo" | "live";
export type ProviderMode = "live" | "cache" | "mock" | "demo_fixture" | "unconfigured";
export type ConfidenceLevel = "confirmed" | "high" | "medium" | "unverified";

export type CaseStatus =
  | "created"
  | "queued"
  | "running"
  | "awaiting_approval"
  | "completed"
  | "partial"
  | "failed"
  | "cancelled";

export type CrimeCategory =
  | "fake_govt_utility_apk"
  | "phishing_portal"
  | "investment_task_scam"
  | "digital_arrest_impersonation"
  | "mule_network"
  | "crypto_extortion"
  | "unknown";

export type NodeLabel =
  | "Case"
  | "APK"
  | "SigningCert"
  | "URL"
  | "Domain"
  | "IP"
  | "SSLCert"
  | "FirebaseDB"
  | "TelegramBot"
  | "PhoneNumber"
  | "UPI_ID"
  | "BankAccount"
  | "CryptoWallet"
  | "Alias"
  | "SyndicateCluster";

export type EdgeLabel =
  | "CONTAINS_IOC"
  | "SIGNED_BY"
  | "COMMUNICATES_WITH"
  | "HOSTED_ON"
  | "SHARES_INFRA"
  | "TRANSFERS_TO"
  | "LINKED_TO_CASE";

export interface ErrorEnvelope {
  error_code: string;
  message: string;
  case_id?: string | null;
  details?: Record<string, unknown>;
  trace_id?: string;
}

export interface HealthResponse {
  status: string;
  version: string;
  execution_mode: ExecutionMode;
  llm_provider: string;
  graph_backend: string;
  ledger_valid: boolean;
  ledger_checked_entries: number;
  ledger_anchor_valid?: boolean | null;
  ledger_anchor_reason?: string;
  pdf_renderer_active?: "weasyprint" | "reportlab_fallback";
  ws_fanout_backend?: "memory" | "redis";
  mcp_transport?: "in_process" | "http";
  mcp_circuit_states?: Record<string, string>;
  sandbox_docker_available: boolean;
}

export interface AdapterCapability {
  name: string;
  server: string;
  interface: string;
  provider_mode: ProviderMode;
  configured_keys_present: string[];
  requires_legal_authority: boolean;
}

export type OfficerRole = "viewer" | "investigator" | "supervisor_approver" | "admin";

export interface OfficerProfile {
  officer_id: string;
  username: string;
  full_name: string;
  badge_id: string;
  unit_name: string;
  role: OfficerRole;
  auth_method: "local_jwt" | "oidc_jwt" | "service_api_key" | "unauthenticated_demo";
  ledger_actor_id: string;
}

export interface OfficerAccount {
  officer_id: string;
  username: string;
  full_name: string;
  badge_id: string;
  unit_name: string;
  role: OfficerRole;
  is_active: boolean;
  active: boolean;
  created_at_utc: string;
}

export interface RuntimeConfig {
  adhiksha_env: string;
  execution_mode: ExecutionMode;
  auth_mode?: "optional" | "required";
  auth_enabled: boolean;
  oidc_enabled?: boolean;
  mcp_transport?: "in_process" | "http";
  llm_provider: string;
  llm_model: string;
  graph_backend: string;
  ledger_backend: string;
  ledger_anchor_configured?: boolean;
  ledger_anchor_worm_configured?: boolean;
  ws_fanout_backend?: "memory" | "redis";
  sandbox_runtime: string;
  ocr_backend: string;
  hitl_enabled: boolean;
  hitl_auto_approve_demo: boolean;
  hitl_require_per_hop?: boolean;
  frida_mcp_configured?: boolean;
  apk_max_upload_mb: number;
  image_max_upload_mb: number;
  max_pivot_depth: number;
  max_osint_queries_per_case: number;
}

export interface EvidenceArtifact {
  artifact_id: string;
  case_id: string;
  filename: string;
  artifact_type: string;
  mime_type: string;
  size_bytes: number;
  sha256: string;
  md5: string;
  sha1: string;
  vault_relpath?: string;
  intake_timestamp_utc: string;
  officer_id: string;
  custody_ledger_seq: number;
}

export interface HitlCandidateItem {
  id?: string;
  ioc_id?: string;
  ioc_type?: string;
  type?: string;
  value?: string;
  label?: string;
  recipient?: string;
  legal_basis?: string;
  [key: string]: unknown;
}

export interface HitlGateRecord {
  gate_name: "osint_approval_gate" | "legal_notice_approval_gate";
  status: "pending" | "approved" | "approved_partial" | "skipped";
  requested_at_utc: string;
  candidate_items: HitlCandidateItem[];
  approved_item_ids: string[];
  pivot_depth?: number;
  hop_approval_scope?: "depth_0_only" | "up_to_max_depth" | null;
  decided_by_officer?: string | null;
  decided_at_utc?: string | null;
  decision_note?: string | null;
  ledger_seq_id?: number | null;
}

export interface CaseSummary {
  case_id: string;
  title: string;
  execution_mode: ExecutionMode;
  status: CaseStatus;
  crime_category: CrimeCategory;
  officer_id: string;
  investigating_unit?: string;
  priority?: "critical" | "high" | "normal" | "low";
  primary_syndicate_id: string | null;
  ioc_count: number;
  artifact_count: number;
  attribution_score: number | null;
  pending_hitl_gate: HitlGateRecord | null;
  archived: boolean;
  created_at_utc: string;
  updated_at_utc: string;
}

export interface CaseDetail {
  case_id: string;
  title: string;
  execution_mode: ExecutionMode;
  status: CaseStatus;
  crime_category: CrimeCategory;
  crime_confidence: ConfidenceLevel;
  officer_id: string;
  investigating_unit?: string;
  priority?: "critical" | "high" | "normal" | "low";
  raw_complaint_text: string;
  seed_url: string | null;
  primary_syndicate_id: string | null;
  attribution_score: number | null;
  ioc_count: number;
  artifacts: EvidenceArtifact[];
  pending_hitl_gate: HitlGateRecord | null;
  hitl_decisions: Array<Record<string, unknown>>;
  archived: boolean;
  created_at_utc: string;
  updated_at_utc: string;
  ledger_head_seq: number;
  ledger_head_hash: string;
}

export interface IOCRecord {
  ioc_id: string;
  ioc_type: string;
  normalized_value: string;
  display_value: string;
  raw_value_hash: string;
  source_artifact_id: string | null;
  source_tool_call_id: string;
  discovered_by_agent: string;
  pivot_depth: number;
  confidence: ConfidenceLevel;
  provider_mode: ProviderMode;
  first_seen_utc: string;
  tags: string[];
  metadata: Record<string, unknown>;
}

export interface PermissionRiskItem {
  permission: string;
  risk_level: "critical" | "high" | "medium" | "low";
  category: string;
  rationale: string;
}

export interface APKAnalysisResult {
  artifact_id: string;
  sha256: string;
  package_name: string;
  version_name: string | null;
  version_code: number | null;
  min_sdk: number | null;
  target_sdk: number | null;
  decompiler_used: string;
  permissions: PermissionRiskItem[];
  risk_score: number;
  exported_components: string[];
  signing_cert_sha256: string | null;
  signing_cert_issuer: string | null;
  signing_cert_subject: string | null;
  signing_cert_scheme?: string | null;
  signing_cert_serial?: string | null;
  signing_cert_valid_from: string | null;
  signing_cert_valid_to: string | null;
  hardcoded_urls: string[];
  websocket_urls?: string[];
  hardcoded_ips: string[];
  ioc_provenance?: Array<{
    ioc_type: string;
    value: string;
    source_artifact: string;
    extraction_method: string;
    resource_key?: string;
    token_sha256?: string;
  }>;
  telegram_bots_masked: Array<Record<string, unknown>>;
  firebase_urls: string[];
  embedded_api_keys_masked: Array<Record<string, string>>;
  developer_build_paths: string[];
  obfuscation_markers: string[];
  native_libraries: Array<Record<string, unknown>>;
  yara_matches: Array<Record<string, unknown>>;
  code_fingerprint_sha256: string | null;
  tool_call_ids: string[];
  warnings: string[];
}

export interface RedirectHop {
  hop_index: number;
  url: string;
  status_code: number;
  location: string | null;
  remote_ip: string | null;
}

export interface WebAnalysisResult {
  seed_url: string;
  final_url: string;
  redirect_chain: RedirectHop[];
  http_status: number;
  page_title_sanitized: string;
  dom_snapshot_artifact_id: string | null;
  screenshot_artifact_id: string | null;
  egress_log_artifact_id: string | null;
  intercepted_xhr_endpoints: Array<Record<string, unknown>>;
  js_bundle_findings: Array<Record<string, unknown>>;
  tls_cert: Record<string, unknown> | null;
  favicon_mmh3: string | null;
  tracker_ids: string[];
  yara_matches: Array<Record<string, unknown>>;
  sandbox_container_id_prefix: string | null;
  tool_call_ids: string[];
  warnings: string[];
}

export interface ImageOCRRecord {
  artifact_id: string;
  filename: string;
  engine: string;
  provider_mode: ProviderMode;
  text_sha256: string;
  sanitized_text: string;
  extracted_utrs: string[];
  extracted_upis: string[];
  extracted_phones: string[];
  extracted_urls: string[];
  injection_flags: string[];
  tool_call_id: string;
}

export interface UntrustedWrapperEvent {
  source_id: string;
  tool_call_id: string;
  raw_sha256: string;
  sanitized_text: string;
  wrapped_xml: string;
  truncated: boolean;
  original_bytes: number;
  injection_flags: string[];
  redacted_secret_count: number;
}

export interface REReportResponse {
  case_id: string;
  apk_results: APKAnalysisResult[];
  web_results: WebAnalysisResult[];
  image_ocr_results: ImageOCRRecord[];
  untrusted_firewall_events: UntrustedWrapperEvent[];
}

export interface OSINTPivotResult {
  pivot_id: string;
  pivot_depth: number;
  query_ioc_id: string;
  query_ioc_value: string;
  adapter_name: string;
  tool_name: string;
  provider_mode: ProviderMode;
  tool_call_id: string;
  summary: string;
  discovered_ioc_ids: string[];
  infra_edges: Array<Record<string, unknown>>;
  raw_evidence_sha256: string;
  error_code: string | null;
  duration_ms: number;
}

export interface DataGapItem {
  source: string;
  reason: string;
  impact: "low" | "medium" | "high";
  remediation_hint: string;
}

export interface GraphNode {
  node_id: string;
  label: NodeLabel;
  display_label: string;
  properties: Record<string, unknown>;
  case_ids: string[];
  provider_mode: ProviderMode;
}

export interface GraphEdge {
  edge_id: string;
  source_id: string;
  target_id: string;
  label: EdgeLabel;
  weight: number;
  confidence: ConfidenceLevel;
  source_tool_call_id: string;
  provider_mode: ProviderMode;
  properties: Record<string, unknown>;
}

export interface SyndicateCluster {
  cluster_id: string;
  label: string;
  case_ids: string[];
  case_count: number;
  cohesion_score: number;
  shared_node_ids: string[];
  shared_infra_summary: string[];
  weakest_opsec_node_id: string | null;
  created_at_utc: string;
}

export interface OpsecLink {
  node_id: string;
  node_type: string;
  display_label: string;
  opsec_score: number;
  jurisdiction_tier:
    | "indian_domestic"
    | "friendly_treaty"
    | "offshore_bulletproof"
    | "decentralized";
  uniqueness_score: number;
  linked_case_count: number;
  rationale: string;
  evidence_tool_call_ids: string[];
}

export interface GraphResponse {
  nodes: GraphNode[];
  edges: GraphEdge[];
  clusters: SyndicateCluster[];
  weakest_opsec_links: OpsecLink[];
  excluded_supernodes: string[];
  backend_used: "neo4j" | "sqlite_networkx";
}

export interface NodeDetailResponse {
  node: GraphNode;
  neighbors: GraphNode[];
  edges: GraphEdge[];
  cited_tool_call_ids: string[];
}

export interface AttributionHypothesis {
  statement: string;
  score_0_to_100: number;
  confidence_level: ConfidenceLevel;
  opsec_mistake_summary: string;
  supporting_tool_call_ids: string[];
  contradicting_or_gap_notes: string[];
  uses_simulated_evidence: boolean;
}

export interface RankedLead {
  rank: number;
  target_entity_type: string;
  target_value: string;
  legal_recipient: string;
  legal_basis: string;
  expected_unmasking_value: string;
  confidence: ConfidenceLevel;
  effort_tier: "low_24h" | "medium_3_7d" | "high_mlat";
  cited_tool_call_ids: string[];
  rationale: string;
  provider_mode: ProviderMode;
}

export interface ActionPlanResponse {
  hypothesis: AttributionHypothesis | null;
  ranked_leads: RankedLead[];
  data_gaps: DataGapItem[];
}

export interface DraftLegalNotice {
  notice_id: string;
  case_id: string;
  authority_type: string;
  recipient_category: string;
  recipient_placeholder: string;
  subject: string;
  cited_iocs: string[];
  cited_tool_call_ids: string[];
  body_markdown: string;
  watermark: string;
  approved_by_officer: string | null;
  officer_badge_id: string | null;
  station_name: string | null;
  approved_at_utc: string | null;
}

export interface LedgerEntry {
  seq_id: number;
  case_id: string;
  timestamp_utc: string;
  event_type: string;
  actor_type: string;
  actor_id: string;
  tool_call_id: string;
  input_sha256: string;
  output_sha256: string;
  artifact_sha256: string | null;
  metadata: Record<string, unknown>;
  prev_hash: string;
  entry_hash: string;
}

export interface LedgerVerificationResult {
  valid: boolean;
  checked_entries: number;
  head_hash: string;
  first_tampered_seq: number | null;
  reason: string | null;
}

export interface WSEventEnvelope {
  event_id: string;
  seq: number;
  case_id: string;
  timestamp_utc: string;
  type: string;
  agent: string;
  payload: Record<string, unknown>;
  ledger_entry_hash?: string | null;
}
