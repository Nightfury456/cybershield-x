import React, { useEffect, useState } from "react";
import { FlaskConical, Play } from "lucide-react";
import { systemApi } from "../services/api";
import type { ResearchEvaluationResponse } from "../types/api";

export const ResearchEvaluationPage: React.FC = () => {
  const [data, setData] = useState<ResearchEvaluationResponse | null>(null);
  const [running, setRunning] = useState(false);

  useEffect(() => {
    systemApi.evaluation().then(setData).catch(() => {});
  }, []);

  const handleRerun = async () => {
    setRunning(true);
    try {
      const fresh = await systemApi.runEvaluation();
      setData(fresh);
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-white">Comparative Research Evaluation</h1>
          <p className="text-sm text-slate-400">
            Genuine measured outputs across all 5 CyberShield X evaluation experiments.
          </p>
        </div>

        <button
          type="button"
          disabled={running}
          onClick={handleRerun}
          className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-sky-500 hover:bg-sky-400 disabled:opacity-50 text-slate-950 font-semibold text-xs"
        >
          <Play className="w-3.5 h-3.5" />
          {running ? "Running All 5 Experiments..." : "Re-Run All 5 Experiments Live"}
        </button>
      </div>

      {data && (
        <>
          <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/30 text-xs text-amber-200">
            <strong>Measurement Note:</strong> {data.environment_note} (Last executed:{" "}
            <span className="mono">{new Date(data.generated_at).toLocaleString()}</span>)
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {data.experiments.map((exp, idx) => (
              <div key={idx} className="p-5 rounded-xl bg-[#111827] border border-slate-800 space-y-3">
                <div className="flex items-center gap-2 text-sm font-semibold text-sky-300">
                  <FlaskConical className="w-4 h-4 shrink-0" />
                  <span>{String(exp.name || `Experiment ${idx + 1}`)}</span>
                </div>
                <p className="text-xs text-slate-300">{String(exp.finding || "")}</p>
                <pre className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-[11px] mono text-slate-300 overflow-x-auto">
                  {JSON.stringify(
                    Object.fromEntries(Object.entries(exp).filter(([k]) => k !== "name" && k !== "finding")),
                    null,
                    2
                  )}
                </pre>
              </div>
            ))}
          </div>
        </>
      )}
    </div>
  );
};
