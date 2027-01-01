import React, { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { BookOpen, Bot, Download, FileCheck2, Link2, Send, Sparkles } from "lucide-react";
import { StatusBadge } from "../components/StatusBadge";
import { aiApi, incidentsApi } from "../services/api";
import type {
  AiChatResponse,
  IncidentSummary,
  InvestigationReportDetail,
  KnowledgeBaseSummary,
  RetrievedChunk,
} from "../types/api";

const SUGGESTED_QUESTIONS = [
  "Why was this incident classified as high risk?",
  "Which events are connected in this timeline?",
  "What MITRE ATT&CK or OWASP techniques might be involved?",
  "What should the security analyst investigate next?",
  "Has this threat indicator appeared in another bank?",
];

export const AiAssistantPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const [incidents, setIncidents] = useState<IncidentSummary[]>([]);
  const [selectedIncidentId, setSelectedIncidentId] = useState("");
  const [kbSummary, setKbSummary] = useState<KnowledgeBaseSummary | null>(null);
  const [report, setReport] = useState<InvestigationReportDetail | null>(null);
  const [retrievedChunks, setRetrievedChunks] = useState<RetrievedChunk[]>([]);
  const [chatHistory, setChatHistory] = useState<AiChatResponse[]>([]);
  const [question, setQuestion] = useState("");
  const [generating, setGenerating] = useState(false);
  const [asking, setAsking] = useState(false);

  useEffect(() => {
    incidentsApi.list({ limit: 50 }).then((list) => {
      setIncidents(list);
      const fromUrl = searchParams.get("incidentId");
      setSelectedIncidentId(fromUrl || list[0]?.id || "");
    });
    aiApi.knowledgeBase().then(setKbSummary).catch(() => {});
  }, [searchParams]);

  useEffect(() => {
    if (!selectedIncidentId) return;
    aiApi
      .listReports(selectedIncidentId)
      .then((reps) => {
        if (reps.length > 0) {
          aiApi.getReport(reps[0].id).then(setReport).catch(() => {});
        } else {
          setReport(null);
        }
      })
      .catch(() => {});
  }, [selectedIncidentId]);

  const handleGenerateReport = async () => {
    if (!selectedIncidentId) return;
    setGenerating(true);
    try {
      const rep = await aiApi.investigate(selectedIncidentId);
      setReport(rep);
      setRetrievedChunks(rep.retrieved_chunks);
    } finally {
      setGenerating(false);
    }
  };

  const handleAsk = async (qText: string) => {
    if (!selectedIncidentId || !qText.trim()) return;
    setAsking(true);
    try {
      const res = await aiApi.chat(selectedIncidentId, qText.trim());
      setChatHistory((prev) => [...prev, res]);
      setRetrievedChunks(res.retrieved_chunks);
      setQuestion("");
    } finally {
      setAsking(false);
    }
  };

  const handleDownloadMarkdown = () => {
    if (!report) return;
    const blob = new Blob([report.content], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `cybershield_report_${report.id.slice(0, 8)}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-white">AI Investigation Assistant (FAISS RAG)</h1>
          <p className="text-sm text-slate-400">
            Evidence-grounded incident analysis retrieving MITRE ATT&CK, OWASP API Top 10, NIST, and CERT-In guidance.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <select
            value={selectedIncidentId}
            onChange={(e) => {
              setSelectedIncidentId(e.target.value);
              setChatHistory([]);
            }}
            className="px-3 py-2 rounded-lg bg-[#111827] border border-slate-700 text-xs text-slate-200 max-w-xs"
          >
            {incidents.map((inc) => (
              <option key={inc.id} value={inc.id}>
                {inc.title} ({inc.severity.toUpperCase()})
              </option>
            ))}
          </select>

          <button
            type="button"
            disabled={!selectedIncidentId || generating}
            onClick={handleGenerateReport}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-sky-500 hover:bg-sky-400 disabled:opacity-50 text-slate-950 font-semibold text-xs"
          >
            <Sparkles className="w-3.5 h-3.5" />
            {generating ? "Generating Report..." : "Generate Investigation Report"}
          </button>
        </div>
      </div>

      {kbSummary && (
        <div className="p-4 rounded-xl bg-[#111827] border border-slate-800 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="flex items-center gap-2 text-slate-300">
            <BookOpen className="w-4 h-4 text-sky-400" />
            <span>
              FAISS Vector Corpus Active: <strong className="text-white">{kbSummary.total_documents}</strong> documents /{" "}
              <strong className="text-white">{kbSummary.total_chunks}</strong> indexed sections
            </span>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {kbSummary.documents.map((doc) => (
              <span key={doc.source_file} className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 mono text-[11px] text-sky-300">
                {doc.source_file} ({doc.chunk_count})
              </span>
            ))}
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <div className="xl:col-span-2 space-y-4">
          <div className="p-5 rounded-xl bg-[#111827] border border-slate-800 space-y-4">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-200">
              <Bot className="w-4 h-4 text-sky-400" />
              <span>Analyst RAG Q&A (Grounded in Observed Evidence)</span>
            </div>

            <div className="flex flex-wrap gap-1.5">
              {SUGGESTED_QUESTIONS.map((sq) => (
                <button
                  key={sq}
                  type="button"
                  disabled={asking || !selectedIncidentId}
                  onClick={() => handleAsk(sq)}
                  className="px-2.5 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] text-slate-300 text-left"
                >
                  {sq}
                </button>
              ))}
            </div>

            <div className="space-y-3 max-h-72 overflow-y-auto pr-1">
              {chatHistory.length === 0 ? (
                <div className="text-xs text-slate-500">
                  Click any suggested prompt or ask a custom question about the selected incident.
                </div>
              ) : (
                chatHistory.map((item, idx) => (
                  <div key={idx} className="p-3.5 rounded-lg bg-slate-900 border border-slate-800 space-y-2 text-xs">
                    <div className="font-semibold text-sky-300">Q: {item.question}</div>
                    <div className="text-slate-200 leading-relaxed">{item.answer}</div>
                    <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
                      <span>Mode: <span className="mono text-emerald-400">{item.mode}</span></span>
                      <span>• Cited Events: <span className="mono">{item.observed_event_ids.length}</span></span>
                    </div>
                  </div>
                ))
              )}
            </div>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                handleAsk(question);
              }}
              className="flex gap-2"
            >
              <input
                value={question}
                onChange={(e) => setQuestion(e.target.value)}
                placeholder="Ask why this incident was flagged, attack techniques, or next steps..."
                className="flex-1 px-3.5 py-2 rounded-lg bg-slate-900 border border-slate-700 text-xs text-white focus:outline-none focus:border-sky-500"
              />
              <button
                type="submit"
                disabled={asking || !selectedIncidentId || !question.trim()}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-sky-500 hover:bg-sky-400 disabled:opacity-50 text-slate-950 font-semibold text-xs"
              >
                <Send className="w-3.5 h-3.5" />
                Ask
              </button>
            </form>
          </div>

          {report && (
            <div className="p-5 rounded-xl bg-[#111827] border border-slate-800 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-3">
                <div>
                  <h2 className="text-base font-semibold text-white">{report.title}</h2>
                  <div className="text-[11px] mono text-slate-400 flex items-center gap-2 mt-1">
                    <FileCheck2 className="w-3.5 h-3.5 text-emerald-400" />
                    <span>SHA-256: {report.report_hash}</span>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <StatusBadge value={report.generation_mode} />
                  <Link
                    to="/blockchain"
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/30 text-xs text-emerald-300 font-medium"
                  >
                    <Link2 className="w-3.5 h-3.5" />
                    Anchor on Blockchain
                  </Link>
                  <button
                    type="button"
                    onClick={handleDownloadMarkdown}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200"
                  >
                    <Download className="w-3.5 h-3.5" />
                    Download .md
                  </button>
                </div>
              </div>

              <div className="space-y-3 text-xs">
                <div>
                  <h3 className="font-semibold text-sky-300 mb-1">1. Executive Summary</h3>
                  <p className="text-slate-300 leading-relaxed">{report.structured_sections.executive_summary}</p>
                </div>
                <div>
                  <h3 className="font-semibold text-sky-300 mb-1">2. Observed Evidence (Database Records)</h3>
                  <ul className="list-disc pl-5 space-y-1 text-slate-300">
                    {report.structured_sections.observed_evidence.map((line, i) => (
                      <li key={i} className="mono text-[11px]">{line}</li>
                    ))}
                  </ul>
                </div>
                <div>
                  <h3 className="font-semibold text-sky-300 mb-1">3. Potential Attack Classification (Hypothesis)</h3>
                  <ul className="list-disc pl-5 space-y-1 text-amber-200">
                    {report.structured_sections.potential_attack_classification.map((line, i) => (
                      <li key={i}>{line}</li>
                    ))}
                  </ul>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div>
                    <h3 className="font-semibold text-sky-300 mb-1">4. Recommended Investigation Steps</h3>
                    <ul className="list-disc pl-5 space-y-1 text-slate-300">
                      {report.structured_sections.recommended_investigation_actions.map((line, i) => (
                        <li key={i}>{line}</li>
                      ))}
                    </ul>
                  </div>
                  <div>
                    <h3 className="font-semibold text-sky-300 mb-1">5. Suggested Mitigations</h3>
                    <ul className="list-disc pl-5 space-y-1 text-slate-300">
                      {report.structured_sections.suggested_mitigation_measures.map((line, i) => (
                        <li key={i}>{line}</li>
                      ))}
                    </ul>
                  </div>
                </div>
                <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/25 text-amber-200">
                  <strong>Limitations & Uncertainty:</strong> {report.structured_sections.limitations_and_uncertainty}
                </div>
              </div>
            </div>
          )}
        </div>

        <div className="p-5 rounded-xl bg-[#111827] border border-slate-800 space-y-3 h-fit">
          <h2 className="text-sm font-semibold text-slate-200">Retrieved FAISS Knowledge Chunks</h2>
          <p className="text-[11px] text-slate-400">
            Exact framework sections retrieved via cosine similarity to ground the AI analysis:
          </p>
          {retrievedChunks.length === 0 ? (
            <div className="text-xs text-slate-500">
              Generate a report or ask a question to view retrieved MITRE ATT&CK / OWASP / NIST / CERT-In chunks.
            </div>
          ) : (
            <div className="space-y-3">
              {retrievedChunks.map((ch) => (
                <div key={ch.chunk_id} className="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1.5 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="mono text-[11px] text-sky-300 truncate">{ch.source_file}</span>
                    <span className="px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 mono text-[10px]">
                      sim {ch.similarity_score.toFixed(3)}
                    </span>
                  </div>
                  <div className="font-semibold text-slate-200">{ch.section_title}</div>
                  <p className="text-[11px] text-slate-400 line-clamp-4">{ch.content}</p>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
