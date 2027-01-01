export interface BankSummary {
  id: string;
  code: string;
  name: string;
  wallet_address: string;
  status: string;
  description?: string | null;
}

export interface UserProfile {
  id: string;
  email: string;
  full_name: string;
  role: "bank_admin" | "security_analyst" | "auditor" | "platform_admin";
  bank_id: string | null;
  bank: BankSummary | null;
  is_active: boolean;
  created_at: string;
}

export interface TokenResponse {
  access_token: string;
  refresh_token: string;
  token_type: string;
  user: UserProfile;
}

export interface CategoryCount {
  category: string;
  count: number;
}

export interface SeverityCount {
  severity: string;
  count: number;
}

export interface RecentEventItem {
  id: string;
  event_type: string;
  source: string;
  account_id: string | null;
  ip_address: string | null;
  risk_level: string | null;
  risk_score: number | null;
  is_simulated: boolean;
  occurred_at: string;
}

export interface RecentVerificationItem {
  id: string;
  record_type: string;
  record_hash: string;
  transaction_hash: string;
  status: string;
  anchored_at: string;
}

export interface DashboardMetrics {
  bank: BankSummary;
  total_security_events: number;
  total_alerts: number;
  critical_alerts: number;
  active_incidents: number;
  resolved_incidents: number;
  shared_indicators: number;
  participating_banks: number;
  threat_distribution: CategoryCount[];
  severity_distribution: SeverityCount[];
  recent_events: RecentEventItem[];
  recent_verifications: RecentVerificationItem[];
  is_simulated_environment: boolean;
}

export interface AuditLogItem {
  id: string;
  bank_id: string | null;
  user_id: string | null;
  action: string;
  resource_type: string | null;
  resource_id: string | null;
  details: Record<string, unknown>;
  created_at: string;
}
