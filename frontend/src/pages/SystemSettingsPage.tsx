import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ArrowRight, CheckCircle2, Cpu, Database, FlaskConical, Link2, Settings } from "lucide-react";
import { systemApi } from "../services/api";
import type { SystemStatusResponse } from "../types/api";

const VIVA_PILLARS = [
  {
    step: "1. Multi-Layer AI Detection + SHAP",
    summary: "Scan a banking phishing URL, anomalous RTGS transfer, and API brute-force burst with live SHAP explanations.",
    links: [
      { label: "Phishing Analysis", to: "/phishing" },
      { label: "Transaction Monitoring", to: "/transactions" },
      { label: "Network Monitoring", to: "/network" },
    ],
  },
  {
    step: "2. Cross-Layer Threat Correlation",
    summary: "Simulate a 4-stage attack chain or run weighted rules to fuse alerts into an ordered attack timeline.",
    links: [{ label: "Security Incidents & Simulator", to: "/incidents" }],
  },
  {
    step: "3. FAISS RAG Investigation Assistant",
    summary: "Retrieve MITRE ATT&CK / OWASP / NIST / CERT-In chunks and generate a SHA-256 hashed investigation report.",
    links: [{ label: "AI Assistant (RAG)", to: "/assistant" }],
  },
  {
    step: "4. Blockchain Evidence Integrity",
    summary: "Anchor the report digest on CyberShieldRegistry.sol, verify intact content, and prove 1-character tamper detection.",
    links: [{ label: "Blockchain Verification", to: "/blockchain" }],
  },
  {
    step: "5. Collaborative Multi-Bank Sharing",
    summary: "Approve & share sanitized STIX 2.1 IOCs from Bank A, then verify Bank B detects local overlap while Bank C stays clean.",
    links: [{ label: "Threat Intel Sharing", to: "/intelligence" }],
  },
];

export const SystemSettingsPage: React.FC = () => {
  const [status, setStatus] = useState<SystemStatusResponse | null>(null);

  useEffect(() => {
    systemApi.status().then(setStatus).catch(() => {});
  }, []);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-white">System Settings & Viva Demo Guide</h1>
          <p className="text-sm text-slate-400">
            Live runtime inspection of AI models, FAISS RAG corpus, database engine, and EVM blockchain connectivity.
          </p>
        </div>
        <Link
          to="/evaluation"
          className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-sky-500 hover:bg-sky-400 text-slate-950 font-semibold text-xs"
        >
          <FlaskConical className="w-3.5 h-3.5" />
          Open Research Evaluation
        </Link>
      </div>

      {status && (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4 text-xs">
          <div className="p-4 rounded-xl bg-[#111827] border border-slate-800 space-y-1.5">
            <div className="flex items-center gap-2 text-slate-400">
              <Database className="w-4 h-4 text-sky-400" />
              <span>Environment & Database</span>
            </div>
            <div className="text-base font-semibold text-white uppercase">{status.database_engine}</div>
            <div className="mono text-slate-400">Mode: {status.environment}</div>
          </div>

          <div className="p-4 rounded-xl bg-[#111827] border border-slate-800 space-y-1.5">
            <div className="flex items-center gap-2 text-slate-400">
              <Cpu className="w-4 h-4 text-emerald-400" />
              <span>Active ML Models</span>
            </div>
            <div className="mono text-slate-200">Phishing: {status.models.phishing}</div>
            <div className="mono text-slate-200">Tx: {status.models.transaction}</div>
            <div className="mono text-slate-200">Net: {status.models.network}</div>
          </div>

          <div className="p-4 rounded-xl bg-[#111827] border border-slate-800 space-y-1.5">
            <div className="flex items-center gap-2 text-slate-400">
              <Settings className="w-4 h-4 text-amber-400" />
              <span>GenAI / FAISS RAG</span>
            </div>
            <div className="text-base font-semibold text-white">
              {status.llm_configured ? status.llm_provider : "Grounded Offline Mode"}
            </div>
            <div className="mono text-slate-400">
              {status.knowledge_base.total_documents} docs / {status.knowledge_base.total_chunks} chunks
            </div>
          </div>

          <div className="p-4 rounded-xl bg-[#111827] border border-slate-800 space-y-1.5">
            <div className="flex items-center gap-2 text-slate-400">
              <Link2 className="w-4 h-4 text-indigo-400" />
              <span>EVM Registry</span>
            </div>
            <div className="text-sm font-semibold text-emerald-400 mono truncate">{status.blockchain.evm_mode}</div>
            <div className="mono text-slate-400 truncate">Contract: {status.blockchain.contract_address}</div>
          </div>
        </div>
      )}

      <div className="p-5 rounded-xl bg-[#111827] border border-slate-800 space-y-4">
        <div className="flex items-center gap-2 text-sm font-semibold text-slate-200">
          <CheckCircle2 className="w-4 h-4 text-emerald-400" />
          <span>Interactive 5-Pillar Live Demonstration Walkthrough</span>
        </div>

        <div className="space-y-3">
          {VIVA_PILLARS.map((pillar) => (
            <div key={pillar.step} className="p-4 rounded-lg bg-slate-900 border border-slate-800 flex flex-wrap items-center justify-between gap-3">
              <div className="space-y-1 max-w-2xl">
                <div className="text-sm font-semibold text-sky-300">{pillar.step}</div>
                <p className="text-xs text-slate-400">{pillar.summary}</p>
              </div>
              <div className="flex flex-wrap gap-2">
                {pillar.links.map((lnk) => (
                  <Link
                    key={lnk.to}
                    to={lnk.to}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 font-medium"
                  >
                    {lnk.label}
                    <ArrowRight className="w-3 h-3 text-sky-400" />
                  </Link>
                ))}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
