export type Severity =
  'critical' | 'high' | 'medium' | 'low' | 'info' | 'unknown';
export const severities: Severity[] = [
  'critical',
  'high',
  'medium',
  'low',
  'info',
  'unknown',
];
export const categories = [
  'semgrep:sast',
  'trivy:dependency',
  'trivy:configuration',
  'gitleaks:secrets',
  'trivy:container',
];
export const categoryNames: Record<string, string> = {
  'semgrep:sast': 'SAST',
  'trivy:dependency': 'Dependencies',
  'trivy:configuration': 'Configuration',
  'gitleaks:secrets': 'Secrets',
  'trivy:container': 'Container',
};
export type Execution = {
  kind: string;
  status: string;
  version: string | null;
  finding_count: number | null;
  error_code: string | null;
};
export type Scan = {
  id: string;
  project_id: string;
  client_run_id: string;
  status: string;
  commit_sha: string | null;
  branch: string | null;
  image_reference: string | null;
  archive_sha256: string | null;
  created_at: string;
  finished_at: string;
  executions: Execution[];
  finding_count: number;
  bundle_sha256: string;
};
export type Finding = {
  id: string;
  fingerprint: string;
  category: string;
  rule_id: string;
  severity: Severity;
  target: string;
  line: number | null;
  package: string | null;
  installed_version: string | null;
  fixed_version: string | null;
  cvss: number | null;
  occurrences: number;
};
export type Assessment = {
  id: string;
  scan_id: string;
  environment: string;
  model_version: string;
  criticality: string;
  exposure: string;
  evidence_state: string;
  coverage: Record<string, string>;
  risk_score: number | null;
  risk_level: string;
  finding_count: number;
  estimated_count: number;
  severity_counts: Record<string, number>;
  risk_counts: Record<string, number>;
  created_at: string;
};
export type Ranked = {
  id: string;
  finding_id: string;
  score: number;
  level: string;
  estimated: boolean;
  rationale: {
    technical_basis: string;
    contributions: Record<string, number>;
    unrounded_score: number;
  };
  finding: Finding;
};
export type Decision = {
  id: string;
  scan_id: string;
  environment: string;
  policy_version: number;
  decision: string;
  risk_score: number | null;
  reasons: {
    code: string;
    action: string;
    count: number;
    sample_fingerprints: string[];
    applied_exception_ids: string[];
  }[];
  coverage: Record<string, string>;
  created_at: string;
  expires_at: string;
  release: Record<string, string | null>;
  policy_snapshot: Record<string, unknown>;
  context: Record<string, unknown>;
};
export type Rules = {
  warn_at: number;
  block_at: number;
  max_age_hours: number;
  require_container: boolean;
  require_sbom?: boolean;
};
export type Policy = {
  project_id: string;
  environment: string;
  version: number;
  rules: Rules;
};
export type Exception = {
  id: string;
  scan_id: string;
  finding_id: string;
  environment: string;
  policy_version: number;
  justification: string;
  created_by: string;
  expires_at: string;
  revoked_at: string | null;
  created_at: string;
};
export type Overview = {
  total_scans: number;
  latest_scan: Scan | null;
  severity_counts: Record<string, number>;
  latest_assessment: Assessment | null;
  latest_decision: Decision | null;
  decision_counts: Record<string, number>;
};
export function date(value: string) {
  // PostgreSQL emits offsets; SQLite stores UTC but may return an offset-less value.
  const d = new Date(/Z$|[+-]\d\d:\d\d$/.test(value) ? value : value + 'Z');
  return Number.isNaN(d.valueOf()) ? 'Unknown date' : d.toLocaleString();
}
export function utcTime(value: string) {
  return new Date(
    /Z$|[+-]\d\d:\d\d$/.test(value) ? value : value + 'Z',
  ).valueOf();
}
export const readable = (value: string) => value.replaceAll('_', ' ');
export function query(values: Record<string, string | number>) {
  return new URLSearchParams(
    Object.entries(values)
      .filter(([, v]) => v !== '')
      .map(([k, v]) => [k, String(v)]),
  ).toString();
}
