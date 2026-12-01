// Dashboard — minimal and live. Shows fleet counts + the agent list, refreshed
// every few seconds so online/offline status is current.
"use client";

import { useEffect, useState } from "react";
import { api, type Agent } from "../lib/api";

type Summary = {
  agents: number; agentsOnline: number; agentsOffline: number;
};

export default function Dashboard() {
  const [summary, setSummary] = useState<Summary | null>(null);
  const [agents, setAgents] = useState<Agent[]>([]);

  useEffect(() => {
    const load = () => {
      api.summary().then(setSummary).catch(() => {});
      api.listAgents().then(setAgents).catch(() => {});
    };
    load();
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, []);

  return (
    <main className="p-6 space-y-6">
      <h1 className="text-2xl font-semibold">Dashboard</h1>

      <section className="grid grid-cols-3 gap-4 max-w-2xl">
        <Stat label="Agents" value={summary?.agents ?? 0} />
        <Stat label="Online" value={summary?.agentsOnline ?? 0} tone="good" />
        <Stat label="Offline" value={summary?.agentsOffline ?? 0} tone={(summary?.agentsOffline ?? 0) ? "warn" : "muted"} />
      </section>

      <section className="space-y-2">
        <div className="flex items-center justify-between">
          <h2 className="text-lg font-medium">Agents</h2>
          <div className="space-x-3 text-sm">
            <a href="/organizations" className="text-blue-600 hover:underline">+ New organization</a>
            <a href="/terminal" className="text-blue-600 hover:underline">Open terminal →</a>
          </div>
        </div>
        <table className="w-full rounded border bg-white text-sm">
          <thead className="bg-gray-50 text-left text-xs uppercase text-gray-500">
            <tr><th className="p-3">Agent</th><th className="p-3">Host</th><th className="p-3">Site</th><th className="p-3">OS</th><th className="p-3">Status</th></tr>
          </thead>
          <tbody className="divide-y">
            {agents.length === 0 && <tr><td colSpan={5} className="p-4 text-center text-gray-400">No agents yet — create an organization to get an installer.</td></tr>}
            {agents.map((a) => (
              <tr key={a.AgentID}>
                <td className="p-3 font-mono">{a.AgentID}</td>
                <td className="p-3">{a.Name && <div className="font-medium">{a.Name}</div>}<div className={a.Name ? "text-xs text-gray-500" : ""}>{a.Hostname}</div></td>
                <td className="p-3">{a.SiteID}</td>
                <td className="p-3">{a.OS}</td>
                <td className="p-3">
                  <span className={
                    a.Status === "online" ? "text-green-600" :
                    a.Status === "decommissioned" ? "text-gray-400" : "text-amber-600"
                  }>● {a.Status}</span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </main>
  );
}

function Stat({ label, value, tone = "default" }: { label: string; value: number; tone?: "default" | "good" | "warn" | "muted" }) {
  const c = { default: "text-gray-900", good: "text-green-600", warn: "text-amber-600", muted: "text-gray-400" }[tone];
  return (
    <div className="rounded-lg border bg-white p-4 shadow-sm">
      <div className="text-xs uppercase tracking-wide text-gray-500">{label}</div>
      <div className={`mt-1 text-3xl font-semibold ${c}`}>{value}</div>
    </div>
  );
}
