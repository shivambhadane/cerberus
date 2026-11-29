/** How much evidence there is that this is actually being exploited, worst first.
 *  Mirrors scoring/exploitability.py - describes exploitability, never provides an exploit. */
export type Exploitability = "actively_exploited" | "public_exploit" | "probable" | "theoretical";

export interface Finding {
  id: string;
  asset_id: string;
  asset: string;
  /** The verified domain this finding sits under. Null for assets discovered before domains
   *  existed - shown as "unattributed" rather than guessed into a domain. */
  domain_id: string | null;
  domain: string | null;
  exploitability: Exploitability;
  cve_id: string;
  cvss_score: number | null;
  kev_listed: boolean;
  epss_score: number | null;
  asset_criticality: string | null;
  risk_score: number | null;
  status: string;
  reasoning: string | null;
  detection_method: string;
  detected_by_tool: string | null;
  detected_at: string;
}

export interface FindingDetection {
  host: string;
  port: number;
  technology: string | null;
  detection_method: string;
  detected_by_tool: string | null;
}

export interface FindingSeverity {
  risk_score: number | null;
  cvss_score: number | null;
  epss_score: number | null;
  kev_listed: boolean;
  asset_criticality: string | null;
}

/** A developer-friendly reading of the same finding, in the order a developer asks the
 * questions. Deterministic, built from stored data only - see scoring/explain.py. */
export interface FindingExplanation {
  what_we_found: string;
  what_is_the_problem: string;
  why_it_matters: string;
  how_it_was_detected: FindingDetection;
  how_serious: FindingSeverity;
  why_this_priority: string | null;
  what_to_do: string;
  how_to_verify: string;
}

// The detail view replaces two of the list fields with richer shapes: the asset becomes an
// object, and exploitability carries the full assessment rather than just the tier name.
export interface FindingDetail extends Omit<Finding, "asset" | "exploitability"> {
  asset: { id: string; hostname: string; port: number };
  asset_criticality_source: "heuristic" | "manual" | null;
  asset_criticality_reason: string | null;
  kev_date_added: string | null;
  has_public_exploit: boolean;
  description: string | null;
  evidence: string | null;
  exploitability: ExploitabilityDetail;
  explanation: FindingExplanation;
}

export type Criticality = "low" | "medium" | "high" | "critical";

export interface Asset {
  id: string;
  domain_id: string | null;
  domain: string | null;
  hostname: string;
  ip_address: string | null;
  port: number;
  protocol: string;
  technology: string | null;
  discovered_by_tool: string | null;
  criticality: Criticality | null;
  criticality_reason: string | null;
  criticality_source: "heuristic" | "manual" | null;
  finding_count: number;
  first_seen_at: string;
  last_seen_at: string;
}

export interface SourceStatus {
  name: string;
  last_refreshed_at: string;
  record_count: number;
}

export interface Observation {
  id: string;
  scan_id: string;
  kind: string;
  target: string;
  source_tool: string;
  source_version: string | null;
  data: Record<string, unknown>;
  observed_at: string;
}

export interface ScanProgress {
  stages: string[];
  completed: string[];
  current: string | null;
  counts: Record<string, number>;
}

export interface Scan {
  scan_id: string;
  target_domain: string;
  profile: string;
  status: string;
  started_at: string;
  completed_at: string | null;
  error: string | null;
  warnings: string[];
  observation_count?: number;
  /** Real per-stage progress; absent for a scan the backend has not written any for yet. */
  progress?: ScanProgress | null;
}

export interface Page<T> {
  total: number;
  items: T[];
}

export interface FindingQuery {
  q?: string;
  status?: string;
  detection?: string;
  assetId?: string;
  domainId?: string;
  exploitability?: string;
  kevOnly?: boolean;
  minRisk?: string;
  sort?: string;
  order?: string;
  page?: number;
  pageSize?: number;
}

export interface Overview {
  findings: {
    active: number;
    actively_exploited: number;
    confirmed: number;
    by_risk_band: Record<string, number>;
    by_detection: Record<string, number>;
  };
  assets: { total: number; by_criticality: Record<string, number> };
  scans_total: number;
  last_scan: Scan | null;
}

export interface User {
  id: string;
  email: string;
  name: string;
  email_verified: boolean;
  created_at: string;
  last_login_at?: string | null;
  /** From the identity provider's verified token (a Google photo). Untrusted until shown with a fallback. */
  picture_url?: string | null;
  /** How the person signed in: "google.com", "github.com" or "password". */
  auth_provider?: string | null;
  /** Read-only visibility into every account's domains, scans and findings (Admin tab). Never
   * settable through any API: only an operator with database access grants it. */
  is_admin?: boolean;
}

// --- admin: read-only cross-tenant visibility --------------------------------------------------

export interface AdminOverview {
  user_count: number;
  domain_counts: Record<string, number>;
  scan_counts: Record<string, number>;
  finding_counts: Record<string, number>;
}

export interface AdminUser {
  id: string;
  email: string;
  name: string;
  is_admin: boolean;
  created_at: string;
  last_login_at: string | null;
  domain_count: number;
  scan_count: number;
}

export interface AdminUserList {
  total: number;
  users: AdminUser[];
}

export interface AdminDomain {
  id: string;
  domain: string;
  owner_email: string;
  verification_status: string;
  verification_method: string;
  created_at: string;
}

export interface AdminDomainList {
  total: number;
  domains: AdminDomain[];
}

export interface AdminScan {
  scan_id: string;
  owner_email: string | null;
  target_domain: string;
  profile: string;
  status: string;
  started_at: string;
  completed_at: string | null;
  finding_count: number;
}

export interface AdminScanList {
  total: number;
  scans: AdminScan[];
}

export interface AuthResult {
  user: User;
  access_token: string;
  token_type: string;
  expires_in: number;
}

export type VerificationStatus = "pending" | "verified" | "failed";

export interface Domain {
  id: string;
  domain: string;
  verification_status: VerificationStatus;
  verification_method: string;
  verified_at: string | null;
  created_at: string;
  /** DNS instructions; null when a platform account (Vercel, Netlify, Cloudflare) proved the target. */
  verification: { method: string; record_type: string; record_name: string; record_value: string } | null;
  provider?: string | null;
  provider_project_id?: string | null;
}

export type ProviderName = "vercel" | "netlify" | "cloudflare";

export interface Connection {
  id: string;
  provider: ProviderName;
  label: string;
  connected_at: string;
  scopes: string[];
  /** How it was connected: the platform's OAuth flow, or an access token the person pasted. */
  method?: "oauth" | "token";
}

export interface ProviderInfo {
  provider: ProviderName;
  label: string;
  /** False until the operator has registered an OAuth app and set its credentials on the server. */
  configured: boolean;
  /** True when an access token can be pasted instead (needs only the server's encryption key). */
  token_paste?: boolean;
  connections: Connection[];
}

export interface PlatformProject {
  id: string;
  name: string;
  /** Platform hostnames (`*.vercel.app` and the like) that can be verified. */
  hostnames: string[];
  verified_hostnames: string[];
}

export interface ProjectList {
  connection: Connection;
  projects: PlatformProject[];
}

export interface VerifyResult {
  verified: boolean;
  reason: "verified" | "record_not_found" | "token_mismatch" | "lookup_failed";
  detail: string;
  domain: Domain;
}

export interface TestbedTarget {
  id: string;
  name: string;
  category: "docker" | "public";
  domain: string;
  url?: string;
  ports?: number[];
  docker_command?: string;
  docker_teardown?: string;
  description: string;
  vulnerabilities: string[];
  tags: string[];
  provider_disclaimer?: string;
  already_added: boolean;
  domain_id?: string | null;
}


// --- attack surface map (GET /api/v1/surface) -------------------------------------------

export interface SurfaceTotals {
  hosts: number; services: number; open_ports: number; findings: number;
  actively_exploited: number; public_exploit: number; probable: number; theoretical: number;
  critical: number; high: number; medium: number; low: number;
}

export interface SurfaceService {
  asset_id: string;
  port: number;
  protocol: string;
  technology: string | null;
  criticality: Criticality | null;
  discovered_by_tool: string | null;
  finding_count: number;
  worst_exploitability: Exploitability | null;
  last_seen_at: string;
}

export interface SurfaceHost {
  hostname: string;
  ip_address: string | null;
  services: SurfaceService[];
  finding_count: number;
  worst_exploitability: Exploitability | null;
}

export interface SurfaceDomain {
  /** Null on the `unattributed` group. */
  id: string | null;
  domain: string | null;
  verification_method: string | null;
  verified_at: string | null;
  provider: string | null;
  totals: SurfaceTotals;
  tech_stack: { name: string; count: number }[];
  hosts: SurfaceHost[];
}

export interface SurfaceMap {
  domains: SurfaceDomain[];
  unattributed: SurfaceDomain | null;
  total_domains: number;
}

export interface ExploitabilityDetail {
  tier: Exploitability;
  label: string;
  summary: string;
  evidence: string;
  impact: string;
  urgency: string;
}
