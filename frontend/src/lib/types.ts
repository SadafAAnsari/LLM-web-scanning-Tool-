export type Severity = "Critical" | "High" | "Medium" | "Low" | "Informational";
export type ScanStatus = "queued" | "running" | "completed" | "failed" | "cancelled";
export type AiStatus =
  | "pending"
  | "completed"
  | "partial"
  | "failed"
  | "unavailable"
  | "disabled"
  | "skipped";
export type HumanStatus = "unreviewed" | "confirmed" | "false_positive" | "accepted_risk";
export type ScanMode = "passive" | "checks_only";

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  informational: number;
  total: number;
}

export interface Scan {
  id: string;
  target_id: string;
  target_label: string;
  target_url: string;
  target_kind: "bundled" | "custom";
  authorization_confirmed: boolean;
  mode: string;
  depth: ScanDepth;
  status: ScanStatus;
  progress: number;
  stage: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  ai_status: AiStatus;
  ai_model: string | null;
  error_message: string | null;
  warning_message: string | null;
  severity_counts: SeverityCounts;
  findings_total: number;
}

export interface ScanList {
  items: Scan[];
  total: number;
}

export interface FindingSummary {
  id: string;
  scan_id: string;
  source: string;
  rule_id: string;
  title: string;
  category: string;
  endpoint: string;
  method: string | null;
  severity: Severity;
  confidence: string | null;
  human_status: HumanStatus;
  ai_status: AiStatus;
  cwe_id: string | null;
  reference_url: string | null;
  has_remediation: boolean;
}

export interface Analysis {
  id: string;
  finding_id: string;
  status: AiStatus;
  provider: string;
  model: string | null;
  summary: string | null;
  observed_facts: string[];
  assessment: string | null;
  evidence_support: string | null;
  severity_recommendation: Severity | null;
  remediation_steps: string[];
  verification_steps: string[];
  limitations: string[];
  references: Array<{ title: string; url: string }>;
  retrieved_context: Array<{
    id: string;
    title: string;
    source: string;
    url: string;
    excerpt: string;
    score: number;
  }>;
  error_message: string | null;
  duration_ms: number | null;
  created_at: string | null;
  completed_at: string | null;
  prompt_version: string;
}

export interface FindingDetail extends FindingSummary {
  parameter: string | null;
  attack: string | null;
  evidence: string;
  description: string;
  remediation: string;
  wasc_id: string | null;
  zap_plugin_id: string | null;
  human_notes: string | null;
  reviewed_at: string | null;
  created_at: string;
  analysis: Analysis | null;
  remediation_advice: RemediationAdvice | null;
  scan: {
    id: string;
    target_label: string;
    target_url: string;
    mode: string;
    status: ScanStatus;
    created_at: string;
    ai_status: AiStatus;
  } | null;
}

export interface FindingList {
  items: FindingSummary[];
  total: number;
  filtered_total: number;
}

export interface ServiceStatus {
  available: boolean;
  detail: string | null;
  url: string | null;
  model: string | null;
}

export interface Health {
  status: string;
  version: string;
  timestamp: string;
  database: ServiceStatus;
  ai: ServiceStatus;
  zap: ServiceStatus;
}

export interface TargetInfo {
  id: string;
  label: string;
  description: string;
  display_url: string;
  internal_url: string;
  scope_note: string;
  approved_paths: string[];
  kind: "bundled" | "custom";
}

export type ScanDepth = "standard" | "deep";

export interface CreateScanInput {
  target_id: string;
  mode: string;
  depth?: ScanDepth;
  target_url?: string | null;
  authorization_confirmed?: boolean;
  authorization_notes?: string | null;
}

export interface ModeInfo {
  id: ScanMode;
  label: string;
  description: string;
  requires_zap: boolean;
}

export interface AppConfig {
  app_name: string;
  version: string;
  environment: string;
  lab_network_mode: string;
  targets: TargetInfo[];
  modes: ModeInfo[];
  limits: {
    max_requests: number;
    max_duration_seconds: number;
    crawl_depth: number;
    max_concurrency: number;
    request_timeout_seconds: number;
  };
  custom_targets_allowed: boolean;
  private_targets_allowed: boolean;
  ai_enabled: boolean;
  ai_available: boolean;
  ai_model: string;
  ai_provider: string;
  ai_detail: string | null;
  zap_configured: boolean;
  zap_available: boolean;
}

export interface Dashboard {
  totals: {
    scans: number;
    findings: number;
    completed: number;
    running: number;
    queued: number;
    failed: number;
    cancelled: number;
  };
  severity_counts: SeverityCounts;
  severity_by_scan: Array<{
    scan_id: string;
    short_id: string;
    target_label: string;
    created_at: string;
    status: ScanStatus;
    Critical: number;
    High: number;
    Medium: number;
    Low: number;
    Informational: number;
    total: number;
  }>;
  recent_scans: Scan[];
  latest_scan: Scan | null;
  recent_findings: FindingSummary[];
  ai_enabled: boolean;
  ai_available: boolean;
  ai_model: string;
  ai_detail: string | null;
  posture_score: number;
  posture_history: Array<{
    scan_id: string;
    short_id: string;
    created_at: string;
    target: string;
    score: number;
    findings: number;
  }>;
  new_count: number;
  resolved_count: number;
  active_scans: number;
  resources_total: number;
  monitored_targets: number;
}

export interface FindingFilters {
  severities: string[];
  categories: string[];
  sources: string[];
  endpoints: string[];
  verification_statuses: string[];
  ai_statuses: string[];
  scans: Array<{ id: string; label: string; status: ScanStatus; created_at?: string }>;
}

export type RemediationStatus = "pending" | "completed" | "failed" | "unavailable" | "disabled";

export interface RemediationAdvice {
  id: string;
  finding_id: string;
  status: RemediationStatus;
  provider: string;
  model: string | null;
  language: string;
  explanation: string | null;
  root_cause: string | null;
  risk: string | null;
  remediation_steps: string[];
  secure_coding: string[];
  before_code: string | null;
  after_code: string | null;
  testing_steps: string[];
  verification_steps: string[];
  limitations: string[];
  references: Array<{ title: string; url: string }>;
  error_message: string | null;
  prompt_version: string;
  duration_ms: number | null;
  created_at: string;
  completed_at: string | null;
  disclaimer: string;
}

export interface RemediationInput {
  language?: string;
  context?: string | null;
  code_snippet?: string | null;
}

export type ResolutionOrigin = "rule" | "category" | "generic";

export interface ResolutionPhase {
  phase: string;
  title: string;
  actions: string[];
}

export interface ResolutionGuide {
  finding_id: string;
  rule_id: string;
  title: string;
  category: string;
  source: string;
  severity: string;
  confidence: string | null;
  generated_from: ResolutionOrigin;
  summary: string;
  why_it_matters: string;
  effort: "Low" | "Medium" | "High";
  owner: string;
  quick_hints: string[];
  phases: ResolutionPhase[];
  acceptance_criteria: string[];
  verification_steps: string[];
  pitfalls: string[];
  references: Array<{ title: string; url: string }>;
  checklist: string[];
  notice: string;
}

export interface TechnologyFingerprint {
  name: string;
  category: string;
  confidence: number;
  evidence: string;
}

export interface DiscoveredResource {
  id: string;
  url: string;
  method: string;
  kind: string;
  source: string;
  status_code: number | null;
  content_type: string | null;
  auth_required: boolean;
  sensitive: boolean;
  tested: boolean;
  parameters: string[];
  notes: string | null;
}

export interface AttackSurfaceSummary {
  total_endpoints?: number;
  total_resources?: number;
  total_forms?: number;
  total_parameters?: number;
  api_endpoints?: number;
  auth_required?: number;
  sensitive?: number;
  tested?: number;
  untested?: number;
  pages_fetched?: number;
  kinds?: Record<string, number>;
  methods?: Record<string, number>;
  technologies?: number;
}

export interface AttackSurface {
  scan_id: string;
  target: string;
  status: ScanStatus;
  summary: AttackSurfaceSummary;
  technologies: TechnologyFingerprint[];
  items: DiscoveredResource[];
}

export interface ComparisonFinding {
  key: string;
  rule_id: string;
  title: string;
  severity: Severity;
  endpoint: string;
  parameter: string | null;
  source: string;
  previous_severity: Severity | null;
  current_severity: Severity | null;
}

export interface ScanComparison {
  scan_id: string;
  previous_scan_id: string | null;
  target: string;
  current_findings: number;
  previous_findings: number | null;
  new_count: number;
  resolved_count: number;
  persistent_count: number;
  new: ComparisonFinding[];
  resolved: ComparisonFinding[];
  persistent: ComparisonFinding[];
  severity_changes: ComparisonFinding[];
  posture_delta: number | null;
  generated_at: string;
}

export type MonitorFrequency = "daily" | "weekly" | "monthly" | "manual";
export type MonitorStatus = "active" | "paused" | "revoked";

export interface MonitorSchedule {
  id: string;
  label: string;
  target_id: string;
  target_url: string | null;
  mode: string;
  frequency: MonitorFrequency;
  status: MonitorStatus;
  authorization_confirmed: boolean;
  authorization_notes: string | null;
  last_scan_id: string | null;
  last_run_at: string | null;
  next_run_at: string | null;
  last_error: string | null;
  created_at: string;
  updated_at: string;
}

export interface MonitorList {
  items: MonitorSchedule[];
  total: number;
}

export interface CreateMonitorInput {
  label: string;
  target_id: string;
  target_url?: string | null;
  mode: string;
  frequency: MonitorFrequency;
  authorization_confirmed: boolean;
  authorization_notes?: string | null;
}

export interface AuditEntry {
  id: string;
  created_at: string;
  event: string;
  actor: string;
  target: string | null;
  scan_id: string | null;
  detail: Record<string, unknown>;
}

export interface AuditList {
  items: AuditEntry[];
  total: number;
}

export interface EffectiveSettings {
  app_name: string;
  app_full_name: string;
  environment: string;
  version: string;
  scope: {
    allow_custom_targets: boolean;
    allow_private_targets: boolean;
    custom_targets_allowed: boolean;
    lab_network_mode: string;
    max_requests: number;
    max_duration_seconds: number;
    crawl_depth: number;
    request_timeout_seconds: number;
  };
  recon: { enabled: boolean; max_pages: number; max_resources: number };
  monitoring: { enabled: boolean; poll_seconds: number; max_schedules: number };
  ai: { enabled: boolean; provider: string; model: string; max_findings_per_scan: number };
  reports: { author: string; organisation: string };
  secrets_note: string;
}
