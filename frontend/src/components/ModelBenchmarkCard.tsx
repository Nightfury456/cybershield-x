import React from "react";
import type { ModelMetricsResponse } from "../types/api";

export const ModelBenchmarkCard: React.FC<{ title: string; metrics: ModelMetricsResponse | null }> = ({
  title,
  metrics,
}) => {
  if (!metrics) return null;
  return (
    <div className="p-5 rounded-xl bg-[#111827] border border-slate-800 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-sm font-semibold text-slate-200">{title}</h2>
        <span className="text-xs text-slate-400">
          Dataset: <span className="mono text-sky-300">{metrics.dataset_source}</span> ({metrics.total_samples} samples, active:{" "}
          <span className="mono text-emerald-400">{metrics.selected_model}</span>)
        </span>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead>
            <tr className="border-b border-slate-800 text-slate-400">
              <th className="pb-2 font-medium">Model</th>
              <th className="pb-2 font-medium">Accuracy</th>
              <th className="pb-2 font-medium">Precision</th>
              <th className="pb-2 font-medium">Recall</th>
              <th className="pb-2 font-medium">F1-Score</th>
              <th className="pb-2 font-medium">Confusion Matrix [[TN, FP], [FN, TP]]</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {Object.entries(metrics.models).map(([name, m]) => (
              <tr key={name}>
                <td className="py-2 mono font-medium text-slate-200">{name}</td>
                <td className="py-2 mono">{(m.accuracy * 100).toFixed(2)}%</td>
                <td className="py-2 mono">{(m.precision * 100).toFixed(2)}%</td>
                <td className="py-2 mono">{(m.recall * 100).toFixed(2)}%</td>
                <td className="py-2 mono text-sky-300 font-semibold">{(m.f1_score * 100).toFixed(2)}%</td>
                <td className="py-2 mono text-slate-400">{JSON.stringify(m.confusion_matrix)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
