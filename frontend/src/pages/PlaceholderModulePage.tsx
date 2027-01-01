import React from "react";

interface PlaceholderModulePageProps {
  title: string;
  milestone: string;
  description: string;
}

export const PlaceholderModulePage: React.FC<PlaceholderModulePageProps> = ({
  title,
  milestone,
  description,
}) => {
  return (
    <div className="p-6 rounded-xl bg-[#111827] border border-slate-800 space-y-3 max-w-2xl">
      <div className="inline-block px-2.5 py-1 rounded bg-sky-500/15 border border-sky-500/30 text-sky-300 text-xs font-medium">
        Scheduled for {milestone}
      </div>
      <h1 className="text-2xl font-semibold text-white">{title}</h1>
      <p className="text-sm text-slate-400">{description}</p>
    </div>
  );
};
