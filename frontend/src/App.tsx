import React from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AuthProvider, useAuth } from "./context/AuthContext";
import { SocLayout } from "./layouts/SocLayout";
import { AuditTrailPage } from "./pages/AuditTrailPage";
import { BankManagementPage } from "./pages/BankManagementPage";
import { LoginPage } from "./pages/LoginPage";
import { OverviewDashboard } from "./pages/OverviewDashboard";
import { PlaceholderModulePage } from "./pages/PlaceholderModulePage";

const ProtectedRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user, loading } = useAuth();
  if (loading) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#090d16] text-slate-400 text-sm">
        Initializing CyberShield X session...
      </div>
    );
  }
  if (!user) {
    return <Navigate to="/login" replace />;
  }
  return <>{children}</>;
};

export const App: React.FC = () => {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route
            path="/"
            element={
              <ProtectedRoute>
                <SocLayout />
              </ProtectedRoute>
            }
          >
            <Route index element={<OverviewDashboard />} />
            <Route path="banks" element={<BankManagementPage />} />
            <Route
              path="detection"
              element={
                <PlaceholderModulePage
                  title="Threat Detection Console"
                  milestone="Milestones 3 & 4"
                  description="Unified ML detection workspace combining phishing, transaction, and network/API anomaly pipelines."
                />
              }
            />
            <Route
              path="phishing"
              element={
                <PlaceholderModulePage
                  title="Phishing & URL Analysis"
                  milestone="Milestone 3"
                  description="Live URL feature extraction, XGBoost/Random Forest phishing scoring, and SHAP explanations."
                />
              }
            />
            <Route
              path="transactions"
              element={
                <PlaceholderModulePage
                  title="Transaction Anomaly Monitoring"
                  milestone="Milestone 4"
                  description="PaySim & synthetic banking transaction monitoring with Isolation Forest / XGBoost anomaly scoring."
                />
              }
            />
            <Route
              path="network"
              element={
                <PlaceholderModulePage
                  title="Network & API Threat Monitoring"
                  milestone="Milestone 4"
                  description="CIC-IDS2017 & banking API traffic anomaly detection."
                />
              }
            />
            <Route
              path="incidents"
              element={
                <PlaceholderModulePage
                  title="Correlated Security Incidents"
                  milestone="Milestone 5"
                  description="Cross-layer threat correlation timelines connecting phishing, auth, API, and transaction alerts."
                />
              }
            />
            <Route
              path="assistant"
              element={
                <PlaceholderModulePage
                  title="AI Investigation Assistant (RAG)"
                  milestone="Milestone 6"
                  description="FAISS RAG assistant grounded in MITRE ATT&CK, OWASP, NIST, and CERT-In documentation."
                />
              }
            />
            <Route
              path="intelligence"
              element={
                <PlaceholderModulePage
                  title="Collaborative Threat Intelligence"
                  milestone="Milestone 8"
                  description="STIX 2.1 indicator proposal, Bank Admin approval, cross-bank distribution, and local matching."
                />
              }
            />
            <Route
              path="blockchain"
              element={
                <PlaceholderModulePage
                  title="Blockchain Evidence Verification"
                  milestone="Milestone 7"
                  description="SHA-256 report & indicator anchoring and tamper verification against the EVM smart contract."
                />
              }
            />
            <Route path="audit" element={<AuditTrailPage />} />
            <Route
              path="settings"
              element={
                <PlaceholderModulePage
                  title="System Settings & Simulator"
                  milestone="Milestone 9"
                  description="Correlation window tuning, LLM mode selection, and live attack scenario controls."
                />
              }
            />
          </Route>
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
};

export default App;
