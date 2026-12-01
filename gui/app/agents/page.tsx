// Agents: the fleet grouped by organization and group (move agents between
// groups, rename groups, edit an agent's name and details), and, per agent, mint a one-time UNINSTALL CODE for an
// authorized decommission. The operator gives the code to whoever removes the agent;
// the uninstaller sends it back (over mTLS) and the Master verifies it. See docs/34.
"use client";

import { Fragment, useEffect, useState } from "react";
import { api, editionOf, newerVersion, type Agent, type AgentInfo, type Org, type RemovedAgent, type UninstallCode } from "../../lib/api";

// SessionLink opens a live session page, or explains why it is unavailable.
function SessionLink({ agent, kind, label }: { agent: Agent; kind: "shell" | "desktop"; label: string }) {
  const has = (agent.Features ?? []).includes(kind);
  const online = agent.Status === "online";
  const why = !has
    ? kind === "shell" ? "Agent older than 1.1.0: update it" : "Installed without Remote Desktop (CLI edition)"
    : !online ? "Agent is offline" : "";
  if (why) {
    return <span title={why} className="cursor-not-allowed rounded border px-3 py-1 text-xs text-gray-400">{label}</span>;
  }
  return (
    <a href={`/${kind}/?agent=${encodeURIComponent(agent.AgentID)}`}
      className="rounded border border-blue-300 px-3 py-1 text-xs text-blue-700 hover:bg-blue-50">{label}</a>
  );
}

// EditAgent edits the operator's details for one agent (kept on the master only).
function EditAgent({ agent, onDone }: { agent: Agent; onDone: (saved: boolean) => void }) {
  const [f, setF] = useState({
    name: agent.Name ?? "", manual_ip: agent.ManualIP ?? "", location: agent.Location ?? "",
    owner: agent.Owner ?? "", notes: agent.Notes ?? "", tags: (agent.Tags ?? []).join(", "),
  });
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const field = (k: keyof typeof f, label: string, placeholder: string) => (
    <label className="block">
      <span className="text-xs text-gray-600">{label}</span>
      <input className="mt-0.5 w-full rounded border px-2 py-1 text-sm" value={f[k]} placeholder={placeholder}
        onChange={(e) => setF({ ...f, [k]: e.target.value })} />
    </label>
  );
  async function save() {
    setBusy(true); setErr("");
    const info: AgentInfo = { ...f, tags: f.tags.split(",").map((t) => t.trim()).filter(Boolean) };
    try { await api.updateAgentInfo(agent.AgentID, info); onDone(true); }
    catch (e) { setErr(e instanceof Error ? e.message : String(e)); }
    finally { setBusy(false); }
  }
  return (
    <div className="grid gap-3 rounded border border-blue-200 bg-blue-50/40 p-3 sm:grid-cols-2">
      {field("name", "Display name", agent.Hostname)}
      {field("manual_ip", "Manual IP address(es)", "e.g. 10.0.5.20, 192.168.1.10")}
      {field("location", "Location / site", "e.g. Delhi DC rack 4")}
      {field("owner", "Owner / contact", "e.g. Alice (IT), +1…")}
      {field("tags", "Tags (comma separated)", "e.g. siem, production")}
      <label className="block sm:col-span-2">
        <span className="text-xs text-gray-600">Notes</span>
        <textarea className="mt-0.5 w-full rounded border px-2 py-1 text-sm" rows={3} value={f.notes}
          onChange={(e) => setF({ ...f, notes: e.target.value })} placeholder="Anything useful: role, maintenance window, ticket…" />
      </label>
      {err && <p className="text-xs text-red-700 sm:col-span-2">{err}</p>}
      <div className="flex gap-2 sm:col-span-2">
        <button disabled={busy} onClick={save} className="rounded bg-blue-600 px-3 py-1 text-xs text-white disabled:opacity-50">Save</button>
        <button disabled={busy} onClick={() => onDone(false)} className="rounded border px-3 py-1 text-xs">Cancel</button>
        <span className="self-center text-xs text-gray-500">Stored on the master only; the agent and its hostname are not changed.</span>
      </div>
    </div>
  );
}

export default function AgentsPage() {
  const [agents, setAgents] = useState<Agent[]>([]);
  const [orgs, setOrgs] = useState<Org[]>([]);
  const [error, setError] = useState("");
  const [codes, setCodes] = useState<Record<string, UninstallCode>>({});
  const [latest, setLatest] = useState({ version: "", min_updatable: "1.5.0" });
  const [notice, setNotice] = useState("");
  const [removed, setRemoved] = useState<RemovedAgent[]>([]);
  const [showRemoved, setShowRemoved] = useState(false);
  const [editing, setEditing] = useState("");
  const [search, setSearch] = useState("");

  const load = () => Promise.all([api.listAgents().then(setAgents), api.listOrgs().then(setOrgs), api.latestAgent().then(setLatest),
    api.listRemoved().then(setRemoved).catch(() => {})])
    .catch((e) => setError(String(e)));

  const outdated = (a: Agent) => !!latest.version && newerVersion(latest.version, a.Version);
  const canSelfUpdate = (a: Agent) => !newerVersion(latest.min_updatable, a.Version);

  async function update(ids: string[]) {
    if (!ids.length || !confirm(`Update ${ids.length} agent(s) to ${latest.version}? Each restarts once.`)) return;
    try {
      const r = await api.updateAgents(ids);
      setNotice(Object.entries(r.results).map(([id, s]) => `${id}: ${s}`).join(" · "));
      setTimeout(load, 15000); // agents reconnect with the new version
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
  }

  async function control(a: Agent, action: "release" | "pause" | "resume") {
    let minutes = 0;
    if (action === "release") {
      const m = prompt(`Allow local stop/uninstall on ${a.Hostname} for how many minutes?`, "30");
      if (!m) return;
      minutes = Math.max(1, Math.min(1440, parseInt(m, 10) || 30));
    } else if (action === "pause" && !confirm(`Pause ${a.AgentID} (${a.Hostname})? It stays connected, but no commands, shells or desktop sessions run on it until you click Start. Open sessions are closed.`)) {
      return;
    }
    try {
      await api.agentControl(a.AgentID, action, minutes);
      setNotice(action === "pause" ? `${a.AgentID} paused — click Start to resume.`
        : action === "resume" ? `${a.AgentID} started again.` : `${a.AgentID}: local stop allowed for ${minutes} min.`);
      await load();
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
  }

  async function restore(r: RemovedAgent) {
    if (!confirm(`Restore ${r.agent_id}? It may connect again${r.last_ip ? ` (it is trying from ${r.last_ip})` : ""} and comes back on this page.`)) return;
    try { await api.restoreAgent(r.agent_id); setNotice(`${r.agent_id} restored — it reconnects within a minute.`); await load(); setTimeout(load, 8000); }
    catch (e) { setError(e instanceof Error ? e.message : String(e)); }
  }

  useEffect(() => { load(); const t = setInterval(load, 15000); return () => clearInterval(t); }, []);

  // Commands to run on the host with an uninstall code (String.raw keeps the Windows backslashes).
  function uninstallCommands(os: string, code: string): [string, string][] {
    if (os === "windows") {
      const exe = String.raw`"C:\Program Files\SuperPower\Agent\superpower-agent.exe"`;
      return [
        ["On the PC: Command Prompt → Run as administrator", `${exe} uninstall --code ${code} --remove-state`],
        ["or PowerShell → Run as administrator", `& ${exe} uninstall --code ${code} --remove-state`],
      ];
    }
    return [["On the host (needs sudo)", `sudo /usr/local/bin/superpower-agent uninstall --code ${code} --remove-state`]];
  }

  async function decommission(id: string) {
    if (!confirm(`Generate a one-time UNINSTALL code for ${id}? This authorizes its removal.`)) return;
    try {
      const c = await api.generateUninstallCode(id);
      setCodes((prev) => ({ ...prev, [id]: c }));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  async function remove(a: Agent) {
    const msg = a.Status === "online"
      ? `Remove ${a.AgentID} (${a.Hostname}) from the console? It is ONLINE: it is disconnected now and can never reconnect. The software stays on the machine until you uninstall it there.`
      : `Remove ${a.AgentID} (${a.Hostname}) from the console? If it is still installed it can never reconnect; reinstall the host to add it again.`;
    if (!confirm(msg)) return;
    try { await api.deleteAgent(a.AgentID); setNotice(`${a.AgentID} removed.`); await load(); }
    catch (e) { setError(e instanceof Error ? e.message : String(e)); }
  }

  async function move(a: Agent, org: Org, groupId: string) {
    try {
      if (groupId === "__new__") {
        const n = prompt(`New group in ${org.name} for ${a.Name || a.Hostname}:`);
        if (!n || !n.trim()) return;
        groupId = (await api.createGroup(org.org_id, n.trim())).id;
      }
      await api.moveAgent(a.AgentID, groupId);
      await load();
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
  }

  async function renameGroup(org: Org, groupId: string) {
    const g = org.groups.find((x) => x.id === groupId);
    if (!g) return;
    const n = prompt(`New name for group "${g.name}" (installers keep working):`, g.name);
    if (!n || !n.trim() || n.trim() === g.name) return;
    try { await api.renameGroup(org.org_id, g.id, n.trim()); await load(); }
    catch (e) { setError(e instanceof Error ? e.message : String(e)); }
  }

  // Search matches ID, names, IPs, location, owner, tags and notes.
  const q = search.trim().toLowerCase();
  const matches = (a: Agent) => !q || [a.AgentID, a.Name, a.Hostname, a.IP, a.ManualIP, a.Location, a.Owner, a.Notes, a.OS,
    ...(a.LocalIPs ?? []), ...(a.Tags ?? [])].some((v) => (v ?? "").toLowerCase().includes(q));

  // Sections: every org › group that has agents, then agents without an org.
  const sections: { key: string; title: string; org?: Org; groupId?: string; list: Agent[] }[] = [];
  const shown = agents.filter(matches);
  const placed = new Set<string>();
  for (const o of orgs) {
    for (const g of o.groups) {
      const list = shown.filter((a) => a.OrgID === o.org_id && a.GroupID === g.id);
      list.forEach((a) => placed.add(a.AgentID));
      if (list.length) sections.push({ key: o.org_id + g.id, title: `${o.name} › ${g.name}`, org: o, groupId: g.id, list });
    }
  }
  const rest = shown.filter((a) => !placed.has(a.AgentID));
  if (rest.length) sections.push({ key: "none", title: "No organization (enrolled with a one-time code)", list: rest });

  return (
    <main className="p-6 space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-semibold">Agents</h1>
        <a href="/deploy" className="rounded bg-blue-600 px-4 py-2 text-sm text-white">Deploy agent</a>
      </div>

      {error && <p className="rounded bg-red-50 p-3 text-sm text-red-700">{error}</p>}
      {notice && <p className="rounded bg-blue-50 p-3 text-sm text-blue-800" onClick={() => setNotice("")}>{notice}</p>}
      {latest.version && <p className="text-xs text-gray-500">Newest agent on this master: v{latest.version}</p>}
      {agents.length === 0 && <p className="text-sm text-gray-400">No agents enrolled yet.</p>}
      {agents.length > 0 && (
        <input className="w-full max-w-md rounded border px-3 py-1.5 text-sm" placeholder="Search name, host, IP, location, owner, tag…"
          value={search} onChange={(e) => setSearch(e.target.value)} />
      )}
      {q && shown.length === 0 && <p className="text-sm text-gray-400">No agent matches “{search}”.</p>}

      {sections.map((sec) => (
        <section key={sec.key} className="space-y-1">
          <h2 className="flex items-center gap-3 text-sm font-semibold">
            {sec.title} <span className="font-normal text-gray-500">({sec.list.length})</span>
            {sec.org && sec.groupId && (
              <button className="text-xs font-normal text-blue-700 hover:underline" onClick={() => renameGroup(sec.org!, sec.groupId!)}>Rename group</button>
            )}
            {sec.list.some((a) => a.Status === "online" && outdated(a) && canSelfUpdate(a)) && (
              <button className="rounded border border-blue-300 px-2 py-0.5 text-xs font-normal text-blue-700"
                onClick={() => update(sec.list.filter((a) => a.Status === "online" && outdated(a) && canSelfUpdate(a)).map((a) => a.AgentID))}>
                Update all in this group
              </button>
            )}
          </h2>
          <table className="w-full rounded border bg-white text-sm">
            <thead className="bg-gray-50 text-left text-xs uppercase text-gray-500">
              <tr>
                <th className="p-3">Agent</th><th className="p-3">Host / IP</th><th className="p-3">OS</th>
                <th className="p-3">Edition</th><th className="p-3">Status</th><th className="p-3">Group</th><th className="p-3">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y">
              {sec.list.map((a) => (
                <Fragment key={a.AgentID}>
                <tr>
                  <td className="p-3">
                    {a.Name && <div className="font-medium">{a.Name}</div>}
                    <div className={a.Name ? "font-mono text-xs text-gray-500" : "font-mono"}>{a.AgentID}</div>
                    {(a.Tags ?? []).length > 0 && (
                      <div className="mt-1 flex flex-wrap gap-1">
                        {(a.Tags ?? []).map((t) => (
                          <button key={t} onClick={() => setSearch(t)} title="Show agents with this tag"
                            className="rounded bg-gray-100 px-1.5 py-0.5 text-xs text-gray-700 hover:bg-gray-200">{t}</button>
                        ))}
                      </div>
                    )}
                  </td>
                  <td className="p-3">
                    <div>{a.Hostname}</div>
                    {a.ManualIP && <div className="font-mono text-xs text-gray-700" title="Entered manually">IP {a.ManualIP}</div>}
                    {(a.LocalIPs ?? []).length > 0 && (
                      <div className="font-mono text-xs text-gray-600" title="The host's own addresses">{(a.LocalIPs ?? []).join(", ")}</div>
                    )}
                    {a.IP && !(a.LocalIPs ?? []).includes(a.IP) && (
                      <div className="font-mono text-xs text-gray-500" title="Address the agent connects from">via {a.IP}</div>
                    )}
                    {(a.Location || a.Owner) && (
                      <div className="text-xs text-gray-500">{[a.Location, a.Owner].filter(Boolean).join(" · ")}</div>
                    )}
                    {a.Notes && <div className="max-w-xs truncate text-xs italic text-gray-500" title={a.Notes}>{a.Notes}</div>}
                  </td>
                  <td className="p-3">{a.OS}</td>
                  <td className="p-3">
                    {editionOf(a)}
                    {a.Version && <div className="text-xs text-gray-500">v{a.Version}</div>}
                    {outdated(a) && (canSelfUpdate(a)
                      ? <button disabled={a.Status !== "online"} onClick={() => update([a.AgentID])}
                          className="mt-1 rounded border border-blue-300 px-2 py-0.5 text-xs text-blue-700 disabled:opacity-40">Update to v{latest.version}</button>
                      : <div className="text-xs text-amber-600" title="Versions before 1.5.0 cannot update themselves">reinstall once to update</div>)}
                  </td>
                  <td className="p-3">
                    {a.Status}
                    {a.Via && a.Via !== "direct" && <div className="text-xs text-blue-600" title="Connects through the secure link: end-to-end protected inside the connection, works through SSL inspection and proxies">via {a.Via}</div>}
                    {a.Paused && <div className="text-xs text-amber-600" title={`by ${a.PausedBy || "?"}${a.PausedAt ? " at " + new Date(a.PausedAt).toLocaleString() : ""}`}>paused</div>}
                  </td>
                  <td className="p-3">
                    {sec.org ? (
                      <select className="rounded border px-2 py-1 text-xs" value={a.GroupID} onChange={(e) => move(a, sec.org!, e.target.value)}>
                        {sec.org.groups.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
                        <option value="__new__">+ New group…</option>
                      </select>
                    ) : <span className="text-xs text-gray-400">—</span>}
                  </td>
                  <td className="p-3 space-x-2 whitespace-nowrap">
                    <button onClick={() => setEditing(editing === a.AgentID ? "" : a.AgentID)} title="Edit name, IP, location, owner, tags, notes"
                      className="rounded border px-3 py-1 text-xs">Edit</button>
                    <SessionLink agent={a} kind="shell" label="Shell" />
                    <SessionLink agent={a} kind="desktop" label="Remote Desktop" />
                    {a.Paused
                      ? <button onClick={() => control(a, "resume")} title="Allow commands, shells and desktop sessions again"
                          className="rounded border border-green-300 px-3 py-1 text-xs text-green-700">Start</button>
                      : <button onClick={() => control(a, "pause")} title="Keep the agent connected but run nothing on it until Start"
                          className="rounded border border-amber-300 px-3 py-1 text-xs text-amber-700">Pause</button>}
                    {a.Status === "online" && canSelfUpdate(a) && a.OS !== "darwin" && (
                      <button onClick={() => control(a, "release")} title="Tamper protection: allow stopping/uninstalling locally for a while (the service really stops then)"
                        className="rounded border px-3 py-1 text-xs">Allow local stop…</button>
                    )}
                    <button
                      onClick={() => decommission(a.AgentID)}
                      className="rounded border border-red-300 px-3 py-1 text-xs text-red-700 hover:bg-red-50"
                    >
                      Decommission…
                    </button>
                    <button onClick={() => remove(a)} title="Delete this agent from the console"
                      className="rounded border border-red-300 bg-red-50 px-3 py-1 text-xs text-red-700 hover:bg-red-100">Remove</button>
                    {codes[a.AgentID] && (
                      <div className="mt-2 rounded bg-amber-50 p-2 text-xs">
                        <div className="uppercase text-gray-500">Uninstall code (shown once)</div>
                        <div className="font-mono text-base tracking-widest">{codes[a.AgentID].code}</div>
                        <div className="text-gray-500">
                          expires {new Date(codes[a.AgentID].expires_at).toLocaleString()}
                        </div>
                        {uninstallCommands(a.OS, codes[a.AgentID].code).map(([where, cmd]) => (
                          <div key={where} className="mt-2">
                            <div className="flex items-center justify-between gap-2 text-gray-600">
                              <span>{where}</span>
                              <button onClick={() => navigator.clipboard?.writeText(cmd)} className="rounded border px-2 py-0.5">Copy</button>
                            </div>
                            <pre className="mt-1 overflow-x-auto rounded bg-gray-900 p-2 text-gray-100">{cmd}</pre>
                          </div>
                        ))}
                      </div>
                    )}
                  </td>
                </tr>
                {editing === a.AgentID && (
                  <tr>
                    <td colSpan={7} className="p-3">
                      <EditAgent agent={a} onDone={(saved) => { setEditing(""); if (saved) { setNotice(`${a.AgentID}: details saved.`); load(); } }} />
                    </td>
                  </tr>
                )}
                </Fragment>
              ))}
            </tbody>
          </table>
        </section>
      ))}

      {removed.length > 0 && !showRemoved && (
        <button onClick={() => setShowRemoved(true)} className="text-xs text-gray-500 hover:underline">
          Show removed agents ({removed.length}{removed.some((r) => r.last_try) ? `, ${removed.filter((r) => r.last_try).length} still trying to connect` : ""})
        </button>
      )}
      {removed.length > 0 && showRemoved && (
        <section className="space-y-1">
          <h2 className="flex items-center gap-3 text-sm font-semibold">Removed agents <span className="font-normal text-gray-500">— refused if they connect; Restore (needs your password) lets one back in</span>
            <button onClick={() => setShowRemoved(false)} className="text-xs font-normal text-gray-500 hover:underline">Hide</button></h2>
          <table className="w-full rounded border bg-white text-sm">
            <thead className="bg-gray-50 text-left text-xs uppercase text-gray-500">
              <tr><th className="p-3">Agent</th><th className="p-3">Removed</th><th className="p-3">Still trying to connect</th><th className="p-3"></th></tr>
            </thead>
            <tbody className="divide-y">
              {removed.map((r) => (
                <tr key={r.agent_id}>
                  <td className="p-3 font-mono">{r.agent_id}</td>
                  <td className="p-3 text-xs text-gray-500">{new Date(r.removed_at).toLocaleString()}</td>
                  <td className="p-3 text-xs">
                    {r.last_try
                      ? <span className="text-amber-600">yes — from {r.last_ip}, last {new Date(r.last_try).toLocaleTimeString()}</span>
                      : <span className="text-gray-400">not since the master started</span>}
                  </td>
                  <td className="p-3 text-right">
                    <button onClick={() => restore(r)} className="rounded border border-blue-300 px-3 py-1 text-xs text-blue-700">Restore</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
    </main>
  );
}
