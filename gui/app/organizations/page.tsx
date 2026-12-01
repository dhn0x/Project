// Organizations — tenants and their groups. Every organization starts with a
// Default group; add groups (sites, teams, server roles) and deploy agents into
// them from the Deploy Agent page.
"use client";

import { useEffect, useState } from "react";
import { api, type Agent, type Org } from "../../lib/api";

export default function OrganizationsPage() {
  const [orgs, setOrgs] = useState<Org[]>([]);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [name, setName] = useState("");
  const [groupName, setGroupName] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const load = () => Promise.all([api.listOrgs().then(setOrgs), api.listAgents().then(setAgents)]).catch((e) => setError(String(e)));
  useEffect(() => { load(); }, []);

  async function run(fn: () => Promise<unknown>) {
    setBusy(true); setError("");
    try { await fn(); await load(); } catch (e) { setError(e instanceof Error ? e.message : String(e)); } finally { setBusy(false); }
  }

  const count = (orgId: string, groupId: string) => agents.filter((a) => a.OrgID === orgId && a.GroupID === groupId).length;

  return (
    <main className="p-6 space-y-6 max-w-3xl">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-semibold">Organizations</h1>
        <a href="/deploy" className="rounded bg-blue-600 px-4 py-2 text-sm text-white">Deploy agent</a>
      </div>

      <div className="flex gap-2">
        <input className="flex-1 rounded border px-3 py-2 text-sm" placeholder="New organization name (e.g. ACME, Acme Corp)"
          value={name} onChange={(e) => setName(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && name.trim() && run(() => api.createOrg(name.trim()).then(() => setName("")))} />
        <button disabled={busy || !name.trim()} onClick={() => run(() => api.createOrg(name.trim()).then(() => setName("")))}
          className="rounded bg-blue-600 px-4 py-2 text-sm text-white disabled:opacity-50">Create organization</button>
      </div>
      {error && <p className="rounded bg-red-50 p-3 text-sm text-red-700">{error}</p>}

      {orgs.length === 0 && <p className="text-sm text-gray-400">No organizations yet.</p>}
      {orgs.map((o) => (
        <div key={o.org_id} className="rounded-lg border bg-white p-4 space-y-3">
          <div className="flex items-center justify-between">
            <div>
              <div className="font-medium">
                {o.name}
                <button disabled={busy} className="ml-2 text-xs font-normal text-blue-700 hover:underline"
                  onClick={() => { const n = prompt(`New name for organization "${o.name}" (IDs and install token stay the same):`, o.name); if (n && n.trim() && n.trim() !== o.name) run(() => api.renameOrg(o.org_id, n.trim())); }}>
                  Rename
                </button>
              </div>
              <div className="text-xs text-gray-500">{o.customer_id} · {agents.filter((a) => a.OrgID === o.org_id).length} agents</div>
            </div>
            <div className="flex gap-2">
              <a href="/deploy" className="rounded border px-3 py-1 text-xs">Deploy into this org</a>
              {(() => {
                const n = agents.filter((a) => a.OrgID === o.org_id).length;
                return (
                  <button disabled={busy || n > 0} title={n > 0 ? `Remove its ${n} agent(s) on the Agents page first` : "Delete this organization and its install token"}
                    className="rounded border border-red-300 px-3 py-1 text-xs text-red-700 hover:bg-red-50 disabled:cursor-not-allowed disabled:opacity-40"
                    onClick={() => confirm(`Delete organization "${o.name}"? Its install token stops working; installers made for it will fail.`) && run(() => api.deleteOrg(o.org_id))}>
                    Delete organization
                  </button>
                );
              })()}
            </div>
          </div>

          <table className="w-full text-sm">
            <thead className="text-left text-xs uppercase text-gray-500">
              <tr><th className="py-1">Group</th><th className="py-1">Agents</th><th></th></tr>
            </thead>
            <tbody className="divide-y">
              {o.groups.map((g) => (
                <tr key={g.id}>
                  <td className="py-1.5">{g.name} <span className="text-xs text-gray-400">{g.id}</span></td>
                  <td className="py-1.5">{count(o.org_id, g.id)}</td>
                  <td className="py-1.5 text-right space-x-3">
                    <button disabled={busy} className="text-xs text-blue-700 hover:underline"
                      onClick={() => { const n = prompt(`New name for group "${g.name}" (installers keep working):`, g.name); if (n && n.trim() && n.trim() !== g.name) run(() => api.renameGroup(o.org_id, g.id, n.trim())); }}>
                      Rename
                    </button>
                    {g.id !== "GRP-DEFAULT" && (
                      <button disabled={busy} className="text-xs text-red-700 hover:underline"
                        onClick={() => confirm(`Delete group "${g.name}"? Its agents move to Default.`) && run(() => api.deleteGroup(o.org_id, g.id))}>
                        Delete
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>

          <div className="flex gap-2">
            <input className="flex-1 rounded border px-3 py-1.5 text-sm" placeholder="New group (e.g. Web servers, Finance PCs)"
              value={groupName[o.org_id] ?? ""} onChange={(e) => setGroupName((m) => ({ ...m, [o.org_id]: e.target.value }))} />
            <button disabled={busy || !(groupName[o.org_id] ?? "").trim()} className="rounded border px-3 text-sm disabled:opacity-50"
              onClick={() => run(() => api.createGroup(o.org_id, groupName[o.org_id]).then(() => setGroupName((m) => ({ ...m, [o.org_id]: "" }))))}>
              Add group
            </button>
          </div>

          <details className="text-xs text-gray-500">
            <summary className="cursor-pointer">Install token (reusable, keep secret)</summary>
            <code className="mt-1 block break-all">{o.token}</code>
          </details>
        </div>
      ))}
    </main>
  );
}
