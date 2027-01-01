import axios from "axios";
import type {
  AiChatResponse,
  AuditLogItem,
  BankSummary,
  BlockchainNetworkStatus,
  BlockchainRecordItem,
  BlockchainVerificationResult,
  CorrelationRulesResponse,
  DashboardFilters,
  DashboardMetrics,
  DetectionResultItem,
  IncidentDetail,
  IncidentSummary,
  InvestigationReportDetail,
  InvestigationReportSummary,
  KnowledgeBaseSummary,
  MatchResultItem,
  ModelMetricsResponse,
  NetworkPredictResponse,
  PhishingMetricsResponse,
  PhishingPredictResponse,
  ReceivedIntelligenceItem,
  ResearchEvaluationResponse,
  SecurityEventDetail,
  SecurityEventSummary,
  SystemStatusResponse,
  ThreatIndicatorItem,
  TokenResponse,
  TransactionItem,
  TransactionPredictResponse,
  UserProfile,
} from "../types/api";

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || "http://localhost:8000";

export const apiClient = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    "Content-Type": "application/json",
  },
});

apiClient.interceptors.request.use((config) => {
  const token = localStorage.getItem("csx_access_token");
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

apiClient.interceptors.response.use(
  (res) => res,
  async (error) => {
    const originalRequest = error.config;
    if (error.response?.status === 401 && !originalRequest._retry) {
      const refreshToken = localStorage.getItem("csx_refresh_token");
      if (refreshToken && !String(originalRequest.url).includes("/api/auth/")) {
        originalRequest._retry = true;
        try {
          const refreshResp = await axios.post<TokenResponse>(`${API_BASE_URL}/api/auth/refresh`, {
            refresh_token: refreshToken,
          });
          localStorage.setItem("csx_access_token", refreshResp.data.access_token);
          localStorage.setItem("csx_refresh_token", refreshResp.data.refresh_token);
          originalRequest.headers.Authorization = `Bearer ${refreshResp.data.access_token}`;
          return apiClient(originalRequest);
        } catch {
          localStorage.removeItem("csx_access_token");
          localStorage.removeItem("csx_refresh_token");
        }
      }
    }
    return Promise.reject(error);
  }
);

export const authApi = {
  login: async (email: string, password: string) => {
    const { data } = await apiClient.post<TokenResponse>("/api/auth/login", { email, password });
    return data;
  },
  me: async () => {
    const { data } = await apiClient.get<UserProfile>("/api/auth/me");
    return data;
  },
};

export const banksApi = {
  list: async () => {
    const { data } = await apiClient.get<BankSummary[]>("/api/banks");
    return data;
  },
  dashboard: async (bankId: string, filters?: DashboardFilters) => {
    const params = new URLSearchParams();
    if (filters?.category) params.set("category", filters.category);
    if (filters?.severity) params.set("severity", filters.severity);
    if (filters?.incident_status) params.set("incident_status", filters.incident_status);
    const qs = params.toString();
    const { data } = await apiClient.get<DashboardMetrics>(
      `/api/banks/${bankId}/dashboard${qs ? `?${qs}` : ""}`
    );
    return data;
  },
  users: async (bankId: string) => {
    const { data } = await apiClient.get<UserProfile[]>(`/api/banks/${bankId}/users`);
    return data;
  },
};

export const auditApi = {
  list: async (limit = 50) => {
    const { data } = await apiClient.get<AuditLogItem[]>(`/api/audit?limit=${limit}`);
    return data;
  },
};

export const eventsApi = {
  list: async (params?: {
    bank_id?: string;
    event_type?: string;
    risk_level?: string;
    prediction?: string;
    search?: string;
    limit?: number;
  }) => {
    const { data } = await apiClient.get<SecurityEventSummary[]>("/api/events", { params });
    return data;
  },
  detail: async (eventId: string) => {
    const { data } = await apiClient.get<SecurityEventDetail>(`/api/events/${eventId}`);
    return data;
  },
  simulate: async (payload: {
    bank_id?: string;
    event_type: string;
    account_id: string;
    ip_address: string;
    suspicious: boolean;
  }) => {
    const { data } = await apiClient.post<SecurityEventDetail>("/api/events/simulate", payload);
    return data;
  },
  streamTick: async (bank_id?: string) => {
    const { data } = await apiClient.post<SecurityEventDetail>("/api/events/stream-tick", null, {
      params: bank_id ? { bank_id } : undefined,
    });
    return data;
  },
};

export const transactionsApi = {
  list: async (params?: {
    bank_id?: string;
    tx_type?: string;
    account_id?: string;
    min_amount?: number;
    limit?: number;
  }) => {
    const { data } = await apiClient.get<TransactionItem[]>("/api/transactions", { params });
    return data;
  },
};

export const detectionApi = {
  analyzePhishing: async (payload: {
    url: string;
    account_id?: string;
    ip_address?: string;
    persist?: boolean;
  }) => {
    const { data } = await apiClient.post<PhishingPredictResponse>("/api/detection/phishing", payload);
    return data;
  },
  listResults: async (params?: {
    prediction?: string;
    risk_level?: string;
    model_name?: string;
    limit?: number;
  }) => {
    const { data } = await apiClient.get<DetectionResultItem[]>("/api/detection/results", { params });
    return data;
  },
  phishingMetrics: async () => {
    const { data } = await apiClient.get<PhishingMetricsResponse>("/api/detection/models/phishing/metrics");
    return data;
  },
  analyzeTransaction: async (payload: Record<string, unknown>) => {
    const { data } = await apiClient.post<TransactionPredictResponse>("/api/detection/transaction", payload);
    return data;
  },
  transactionMetrics: async () => {
    const { data } = await apiClient.get<ModelMetricsResponse>("/api/detection/models/transaction/metrics");
    return data;
  },
  analyzeNetwork: async (payload: Record<string, unknown>) => {
    const { data } = await apiClient.post<NetworkPredictResponse>("/api/detection/network", payload);
    return data;
  },
  networkMetrics: async () => {
    const { data } = await apiClient.get<ModelMetricsResponse>("/api/detection/models/network/metrics");
    return data;
  },
};

export const incidentsApi = {
  list: async (params?: { severity?: string; status?: string; limit?: number }) => {
    const { data } = await apiClient.get<IncidentSummary[]>("/api/incidents", { params });
    return data;
  },
  detail: async (incidentId: string) => {
    const { data } = await apiClient.get<IncidentDetail>(`/api/incidents/${incidentId}`);
    return data;
  },
  updateStatus: async (incidentId: string, status: string) => {
    const { data } = await apiClient.patch<IncidentSummary>(`/api/incidents/${incidentId}/status`, { status });
    return data;
  },
  rules: async () => {
    const { data } = await apiClient.get<CorrelationRulesResponse>("/api/correlation/rules");
    return data;
  },
  runCorrelation: async (payload: { window_minutes: number; min_score_threshold: number }) => {
    const { data } = await apiClient.post<{
      suspicious_events_evaluated: number;
      clusters_found: number;
      incidents_created: number;
      incidents: string[];
    }>("/api/correlation/run", payload);
    return data;
  },
  simulateChain: async (payload: { account_id: string; ip_address: string }) => {
    const { data } = await apiClient.post<{
      simulated_events: number;
      clusters_found: number;
      incidents_created: number;
      incidents: string[];
    }>("/api/correlation/simulate-chain", payload);
    return data;
  },
};

export const aiApi = {
  knowledgeBase: async () => {
    const { data } = await apiClient.get<KnowledgeBaseSummary>("/api/ai/knowledge-base");
    return data;
  },
  investigate: async (incidentId: string) => {
    const { data } = await apiClient.post<InvestigationReportDetail>("/api/ai/investigate", {
      incident_id: incidentId,
    });
    return data;
  },
  chat: async (incidentId: string, question: string) => {
    const { data } = await apiClient.post<AiChatResponse>("/api/ai/chat", {
      incident_id: incidentId,
      question,
    });
    return data;
  },
  listReports: async (incidentId?: string) => {
    const { data } = await apiClient.get<InvestigationReportSummary[]>("/api/ai/reports", {
      params: incidentId ? { incident_id: incidentId } : undefined,
    });
    return data;
  },
  getReport: async (reportId: string) => {
    const { data } = await apiClient.get<InvestigationReportDetail>(`/api/ai/reports/${reportId}`);
    return data;
  },
};

export const blockchainApi = {
  status: async () => {
    const { data } = await apiClient.get<BlockchainNetworkStatus>("/api/blockchain/status");
    return data;
  },
  records: async () => {
    const { data } = await apiClient.get<BlockchainRecordItem[]>("/api/blockchain/records");
    return data;
  },
  register: async (record_type: "evidence_report" | "threat_intelligence", reference_id: string) => {
    const { data } = await apiClient.post<{
      record: BlockchainRecordItem;
      chain: Record<string, unknown>;
    }>("/api/blockchain/register", { record_type, reference_id });
    return data;
  },
  verify: async (record_id: string, override_content?: string) => {
    const { data } = await apiClient.post<BlockchainVerificationResult>("/api/blockchain/verify", {
      record_id,
      override_content,
    });
    return data;
  },
  verifyFile: async (record_id: string, file: File) => {
    const formData = new FormData();
    formData.append("record_id", record_id);
    formData.append("file", file);
    const { data } = await apiClient.post<BlockchainVerificationResult>("/api/blockchain/verify-file", formData, {
      headers: { "Content-Type": "multipart/form-data" },
    });
    return data;
  },
};

export const intelligenceApi = {
  listLocal: async () => {
    const { data } = await apiClient.get<ThreatIndicatorItem[]>("/api/intelligence");
    return data;
  },
  propose: async (payload: {
    indicator_type: string;
    value: string;
    threat_category: string;
    confidence: number;
    incident_id?: string;
  }) => {
    const { data } = await apiClient.post<ThreatIndicatorItem>("/api/intelligence/propose", payload);
    return data;
  },
  extractFromIncident: async (incident_id: string) => {
    const { data } = await apiClient.post<ThreatIndicatorItem[]>("/api/intelligence/extract-from-incident", {
      incident_id,
    });
    return data;
  },
  approve: async (indicator_id: string) => {
    const { data } = await apiClient.post<ThreatIndicatorItem>(`/api/intelligence/${indicator_id}/approve`);
    return data;
  },
  share: async (indicator_id: string) => {
    const { data } = await apiClient.post<{
      indicator_id: string;
      canonical_hash: string;
      blockchain_tx: string;
      block_number: number;
      shared_with_count: number;
    }>("/api/intelligence/share", { indicator_id });
    return data;
  },
  listReceived: async () => {
    const { data } = await apiClient.get<ReceivedIntelligenceItem[]>("/api/intelligence/received");
    return data;
  },
  matchLocal: async (shared_id?: string) => {
    const { data } = await apiClient.post<{
      bank_id: string;
      checked_count: number;
      results: MatchResultItem[];
    }>("/api/intelligence/match", { shared_id });
    return data;
  },
};

export const systemApi = {
  status: async () => {
    const { data } = await apiClient.get<SystemStatusResponse>("/api/system/status");
    return data;
  },
  evaluation: async () => {
    const { data } = await apiClient.get<ResearchEvaluationResponse>("/api/system/evaluation");
    return data;
  },
  runEvaluation: async () => {
    const { data } = await apiClient.post<ResearchEvaluationResponse>("/api/system/evaluation/run");
    return data;
  },
};
