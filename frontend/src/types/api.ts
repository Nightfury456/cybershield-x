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

export interface SecurityEventSummary {
  id: string;
  bank_id: string;
  event_type: string;
  source: string;
  account_id: string | null;
  ip_address: string | null;
  device_id: string | null;
  domain_or_url: string | null;
  tx_ref: string | null;
  is_simulated: boolean;
  occurred_at: string;
  prediction: string | null;
  risk_score: number | null;
  risk_level: string | null;
}

export interface SecurityEventDetail extends SecurityEventSummary {
  raw_features: Record<string, unknown>;
  model_name: string | null;
  confidence: number | null;
  feature_attributions: Record<string, unknown> | null;
}

export interface TransactionItem {
  id: string;
  bank_id: string;
  account_id: string;
  counterparty_account: string;
  amount: number;
  tx_type: string;
  location: string | null;
  device_id: string | null;
  is_simulated: boolean;
  occurred_at: string;
}

export interface DashboardFilters {
  category?: string;
  severity?: string;
  incident_status?: string;
}

export interface PhishingPredictResponse {
  event_id: string | null;
  detection_id: string | null;
  url: string;
  prediction: string;
  classification_label: string;
  confidence: number;
  risk_score: number;
  risk_level: string;
  model_name: string;
  is_synthetic_model: boolean;
  extracted_features: Record<string, number>;
  top_contributions: Record<string, number>;
}

export interface DetectionResultItem {
  id: string;
  bank_id: string;
  event_id: string;
  event_type: string | null;
  model_name: string;
  prediction: string;
  confidence: number;
  risk_score: number;
  risk_level: string;
  feature_attributions: Record<string, unknown>;
  created_at: string;
}

export interface ModelMetricEntry {
  accuracy: number;
  precision: number;
  recall: number;
  f1_score: number;
  confusion_matrix: number[][];
}

export interface PhishingMetricsResponse {
  task: string;
  dataset_source: string;
  is_synthetic_dataset: boolean;
  total_samples: number;
  train_samples: number;
  test_samples: number;
  selected_model: string;
  models: Record<string, ModelMetricEntry>;
  trained_at: string;
}

export type ModelMetricsResponse = PhishingMetricsResponse;

export interface TransactionPredictResponse {
  event_id: string | null;
  detection_id: string | null;
  transaction_id: string | null;
  prediction: string;
  anomaly_score: number;
  confidence: number;
  risk_score: number;
  risk_level: string;
  model_name: string;
  is_synthetic_model: boolean;
  note: string;
  extracted_features: Record<string, number>;
  top_contributions: Record<string, number>;
}

export interface NetworkPredictResponse {
  event_id: string | null;
  detection_id: string | null;
  prediction: string;
  attack_category: string;
  anomaly_score: number;
  confidence: number;
  risk_score: number;
  risk_level: string;
  model_name: string;
  is_synthetic_model: boolean;
  extracted_features: Record<string, number>;
  top_contributions: Record<string, number>;
}

export interface CorrelationRuleItem {
  rule: string;
  key: string;
  weight: number;
  description: string;
}

export interface CorrelationRulesResponse {
  defaults: {
    window_minutes: number;
    min_score_threshold: number;
  };
  rules: CorrelationRuleItem[];
}

export interface IncidentSummary {
  id: string;
  bank_id: string;
  title: string;
  description: string;
  severity: string;
  status: string;
  correlation_score: number;
  correlation_reasons: string[];
  event_count: number;
  layers: string[];
  created_at: string;
  updated_at: string;
}

export interface TimelineEventItem {
  sequence_order: number;
  event_id: string;
  event_type: string;
  source: string;
  account_id: string | null;
  ip_address: string | null;
  device_id: string | null;
  domain_or_url: string | null;
  occurred_at: string;
  prediction: string | null;
  risk_score: number | null;
  risk_level: string | null;
  model_name: string | null;
  top_contributions: Record<string, number>;
  link_reason: string;
  link_weight: number;
}

export interface IncidentDetail extends IncidentSummary {
  epistemic_note: string;
  timeline: TimelineEventItem[];
}

export interface RetrievedChunk {
  chunk_id: string;
  source_file: string;
  section_title: string;
  similarity_score: number;
  content: string;
}

export interface KnowledgeBaseSummary {
  total_documents: number;
  total_chunks: number;
  documents: { source_file: string; sections: string[]; chunk_count: number }[];
}

export interface InvestigationReportDetail {
  id: string;
  bank_id: string;
  incident_id: string;
  title: string;
  report_hash: string;
  generation_mode: string;
  created_at: string;
  content: string;
  structured_sections: {
    executive_summary: string;
    incident_information: Record<string, unknown>;
    observed_evidence: string[];
    correlated_events: string[];
    potential_attack_classification: string[];
    risk_assessment: string;
    retrieved_knowledge_references: string[];
    recommended_investigation_actions: string[];
    suggested_mitigation_measures: string[];
    limitations_and_uncertainty: string;
  };
  storage_path: string | null;
  retrieved_chunks: RetrievedChunk[];
}

export interface InvestigationReportSummary {
  id: string;
  bank_id: string;
  incident_id: string;
  title: string;
  report_hash: string;
  generation_mode: string;
  created_at: string;
}

export interface AiChatResponse {
  incident_id: string;
  question: string;
  answer: string;
  mode: string;
  observed_event_ids: string[];
  retrieved_chunks: RetrievedChunk[];
  timestamp: string;
}

export interface BlockchainNetworkStatus {
  evm_mode: string;
  connected: boolean;
  chain_id: number;
  latest_block: number;
  contract_address: string;
  owner_wallet: string;
  registered_bank_wallets: Record<string, string>;
}

export interface BlockchainRecordItem {
  id: string;
  bank_id: string;
  record_type: string;
  reference_id: string;
  record_hash: string;
  transaction_hash: string;
  block_number: number | null;
  status: string;
  anchored_at: string;
}

export interface BlockchainVerificationResult {
  record_id: string;
  reference_id: string;
  record_type: string;
  verdict: "VERIFIED" | "INTEGRITY MISMATCH";
  matches: boolean;
  verification_source: string;
  onchain_hash: string;
  candidate_hash: string;
  transaction_hash: string;
  block_number: number | null;
  version: number;
  contract_address: string;
  evm_mode: string;
  epistemic_note: string;
}

export interface ThreatIndicatorItem {
  id: string;
  bank_id: string;
  incident_id: string | null;
  indicator_type: string;
  value: string;
  threat_category: string;
  confidence: number;
  stix_payload: Record<string, unknown>;
  status: string;
  expires_at: string | null;
  created_at: string;
}

export interface ReceivedIntelligenceItem {
  shared_id: string;
  indicator_id: string;
  source_bank_code: string;
  source_bank_name: string;
  target_bank_id: string | null;
  indicator_type: string;
  value: string;
  threat_category: string;
  confidence: number;
  stix_payload: Record<string, unknown>;
  canonical_hash: string;
  blockchain_tx: string | null;
  integrity_verified: boolean;
  verification_label: string;
  is_expired: boolean;
  local_match_count: number;
  intelligence_state: string;
  shared_at: string;
}

export interface MatchResultItem {
  shared_id: string;
  source_bank_code: string;
  indicator_type: string;
  value: string;
  integrity_verified: boolean;
  is_expired: boolean;
  local_match_count: number;
  matched_events: {
    event_id: string;
    event_type: string;
    source: string;
    ip_address: string | null;
    domain_or_url: string | null;
    occurred_at: string;
  }[];
  status: string;
  epistemic_note: string;
}

export interface SystemStatusResponse {
  app_name: string;
  environment: string;
  database_engine: string;
  llm_provider: string;
  llm_configured: boolean;
  blockchain: BlockchainNetworkStatus;
  knowledge_base: KnowledgeBaseSummary;
  models: {
    phishing: string;
    transaction: string;
    network: string;
  };
}

export interface ResearchEvaluationResponse {
  generated_at: string;
  environment_note: string;
  experiments: Record<string, unknown>[];
}








