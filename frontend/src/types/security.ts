export type Severity = "critical" | "high" | "medium" | "low";
export type FindingStatus = "open" | "suppressed" | "fixed";

export interface HealthResponse {
  status: string;
  version: string;
  engine: string;
  core_version: string;
}

export interface Finding {
  id: number;
  scan_id: number;
  rule_id: string;
  cwe: string;
  severity: Severity;
  category: "secret" | "sast";
  file_path: string;
  line: number;
  column_num: number;
  entropy: number;
  message: string;
  snippet: string;
  status: FindingStatus;
  created_at: string;
}

export interface ScanSummary {
  id: number;
  target: string;
  target_type: string;
  engine: string;
  files_scanned: number;
  total_findings: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  duration_ms: number;
  created_at: string;
}

export interface ScanDetail extends ScanSummary {
  findings: Finding[];
}

export interface HeaderCheck {
  header: string;
  status: "pass" | "warn" | "fail";
  points: number;
  max_points: number;
  value: string;
  remediation: string;
}

export interface HeaderAuditResponse {
  score: number;
  grade: string;
  checks: HeaderCheck[];
  remediations: string[];
}
