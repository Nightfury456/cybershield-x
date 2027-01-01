import React from "react";

const STYLES: Record<string, string> = {
  critical: "bg-red-500/15 text-red-400 border-red-500/30",
  high: "bg-orange-500/15 text-orange-400 border-orange-500/30",
  medium: "bg-amber-500/15 text-amber-400 border-amber-500/30",
  low: "bg-sky-500/15 text-sky-400 border-sky-500/30",
  active: "bg-emerald-500/15 text-emerald-400 border-emerald-500/30",
  verified: "bg-emerald-500/15 text-emerald-400 border-emerald-500/30",
  open: "bg-red-500/15 text-red-400 border-red-500/30",
  resolved: "bg-emerald-500/15 text-emerald-400 border-emerald-500/30",
};

export const StatusBadge: React.FC<{ value: string | null | undefined }> = ({ value }) => {
  const label = (value || "unknown").toLowerCase();
  const cls = STYLES[label] || "bg-slate-700/40 text-slate-300 border-slate-600/40";
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-medium border uppercase tracking-wide ${cls}`}>
      {label}
    </span>
  );
};
