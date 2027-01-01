import axios from "axios";
import type { AuditLogItem, BankSummary, DashboardMetrics, TokenResponse, UserProfile } from "../types/api";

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
  dashboard: async (bankId: string) => {
    const { data } = await apiClient.get<DashboardMetrics>(`/api/banks/${bankId}/dashboard`);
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
