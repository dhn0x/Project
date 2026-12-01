// Audit — who did what, when, from where, on which agent: every login, command,
// live shell, remote-desktop session (with screen recording), clipboard use,
// agent change and setting. Records come from the master's audit trail.
"use client";

import { useEffect, useRef, useState } from "react";
import { api, authedBlob, sessionTranscript, type AuditRecord, type LoginInfo, type SessionRecord } from "../../lib/api";

const PRESETS: [string, string][] = [
  ["", "All activity"],
  ["login", "Logins / logouts"],
  ["api call", "Console / API changes"],
  ["session", "Shell & desktop sessions"],
  ["exec", "Commands"],
  ["desktop", "Desktop clipboard / typing"],
  ["agent", "Agent changes"],
  ["kept shell", "Kept shells"],
  ["code", "Install / uninstall codes"],
];

// Colour an action by how sensitive it is.
function tone(a: string): string {
  if (/failed|removed|deleted|password|uninstall|stop|control/.test(a)) return "text-red-600";
  if (/session|desktop|exec|kept shell|ai chat/.test(a)) return "text-amber-600";
  if (/login|logout/.test(a)) return "text-blue-600";
  return "text-green-600";
}

const fmtDur = (s = 0) => (s >= 3600 ? `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m` : s >= 60 ? `${Math.floor(s / 60)}m ${s % 60}s` : `${s}s`);
const stripAnsi = (t: string) => t.replace(/\x1b\[[0-9;?]*[ -\/]*[@-~]|\x1b\][^\x07]*(\x07|\x1b\\)|\x1b[()][0-9A-B]|\r(?!\n)/g, "");

export default function AuditPage() {
  const [tab, setTab] = useState<"activity" | "sessions" | "connected">("activity");
  const [logins, setLogins] = useState<LoginInfo[]>([]);
  // activity
  const [rows, setRows] = useState<AuditRecord[]>([]);
  const [user, setUser] = useState("");
  const [agent, setAgent] = useState("");
  const [action, setAction] = useState("");
  const [q, setQ] = useState("");
  const [since, setSince] = useState("");
  const [until, setUntil] = useState("");
  const [err, setErr] = useState("");
  // sessions
  const [sessions, setSessions] = useState<SessionRecord[]>([]);
  const [viewing, setViewing] = useState<SessionRecord | null>(null);
  // Display names set on the Agents page (Edit), by agent ID.
  const [names, setNames] = useState<Record<string, string>>({});
  useEffect(() => {
    api.listAgents().then((as) => setNames(Object.fromEntries(as.filter((a) => a.Name).map((a) => [a.AgentID, a.Name!])))).catch(() => {});
  }, []);

  const params = () => {
    const p: Record<string, string> = { limit: "1000" };
    if (user) p.user = user;
    if (agent) p.agent = agent;
    if (action) p.action = action;
    if (q) p.q = q;
    if (since) p.since = since;
    if (until) p.until = until;
    return p;
  };
  const loadActivity = () => api.audit(params()).then((r) => { setRows(r); setErr(""); }).catch((e) => setErr(e instanceof Error ? e.message : String(e)));
  const loadSessions = () => api.listSessions().then(setSessions).catch((e) => setErr(e instanceof Error ? e.message : String(e)));

  const loadLogins = () => api.logins().then(setLogins).catch((e) => setErr(e instanceof Error ? e.message : String(e)));

  useEffect(() => {
    if (tab === "activity") loadActivity();
    else if (tab === "sessions") loadSessions();
    else { loadLogins(); const t = setInterval(loadLogins, 10000); return () => clearInterval(t); }
  }, // eslint-disable-next-line react-hooks/exhaustive-deps
    [tab, user, agent, action, q, since, until]);

  async function signOut(l: LoginInfo) {
    if (!confirm(`Sign out ${l.user} (${l.client} from ${l.from})? They must log in again.`)) return;
    try { await api.revokeLogin(l.id); await loadLogins(); }
    catch (e) { setErr(e instanceof Error ? e.message : String(e)); }
  }

  async function exportCSV() {
    try {
      const b = await authedBlob(`/api/v1/audit?${new URLSearchParams({ ...params(), limit: "10000", format: "csv" })}`);
      const url = URL.createObjectURL(b);
      const a = document.createElement("a");
      a.href = url; a.download = `superpower-audit-${new Date().toISOString().slice(0, 10)}.csv`; a.click();
      URL.revokeObjectURL(url);
    } catch (e) { setErr(e instanceof Error ? e.message : String(e)); }
  }

  function openSession(id: string) {
    api.listSessions().then((all) => {
      setSessions(all);
      const s = all.find((x) => x.id === id);
      if (s) { setViewing(s); setTab("sessions"); }
      else setErr(`no saved session ${id}`);
    }).catch(() => {});
  }

  return (
    <main className="space-y-4 p-6">
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="mr-4 text-2xl font-semibold">Audit</h1>
        <div className="flex overflow-hidden rounded border text-sm">
          {(["activity", "sessions", "connected"] as const).map((t) => (
            <button key={t} onClick={() => setTab(t)} className={`px-4 py-1.5 ${tab === t ? "to-nav-active" : "hover:bg-gray-50"}`}>
              {t === "activity" ? "Activity" : t === "sessions" ? "Sessions & recordings" : "Who is connected"}
            </button>
          ))}
        </div>
      </div>
      {err && <div className="rounded border border-red-300 bg-red-50 px-3 py-2 text-sm text-red-700">{err}</div>}

      {tab === "activity" && (
        <>
          <div className="flex flex-wrap items-end gap-2 text-sm">
            <select value={action} onChange={(e) => setAction(e.target.value)} className="rounded border px-2 py-1.5">
              {PRESETS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            </select>
            <input value={user} onChange={(e) => setUser(e.target.value)} placeholder="User" className="w-28 rounded border px-2 py-1.5" />
            <input value={agent} onChange={(e) => setAgent(e.target.value)} placeholder="Agent ID" className="w-40 rounded border px-2 py-1.5" />
            <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search (command, IP, …)" className="w-52 rounded border px-2 py-1.5" />
            <label className="text-xs text-gray-500">from <input type="date" value={since} onChange={(e) => setSince(e.target.value)} className="rounded border px-2 py-1 text-sm" /></label>
            <label className="text-xs text-gray-500">to <input type="date" value={until} onChange={(e) => setUntil(e.target.value)} className="rounded border px-2 py-1 text-sm" /></label>
            <button onClick={loadActivity} className="rounded border px-3 py-1.5">Refresh</button>
            <button onClick={exportCSV} className="rounded border px-3 py-1.5 text-blue-700">Export CSV</button>
            <span className="text-xs text-gray-500">{rows.length} entries</span>
          </div>
          <table className="w-full rounded border bg-white text-sm">
            <thead className="bg-gray-50 text-left text-xs uppercase text-gray-500">
              <tr><th className="p-2.5">Time</th><th className="p-2.5">User</th><th className="p-2.5">From (IP · device)</th><th className="p-2.5">Action</th><th className="p-2.5">Agent</th><th className="p-2.5">Details</th></tr>
            </thead>
            <tbody className="divide-y">
              {rows.length === 0 && <tr><td colSpan={6} className="p-4 text-center text-gray-400">No matching activity. (The audit trail starts from the 26 Oct 2026 update.)</td></tr>}
              {rows.map((r, i) => (
                <tr key={i} className="align-top">
                  <td className="whitespace-nowrap p-2.5 text-xs text-gray-500">{new Date(r.time).toLocaleString()}</td>
                  <td className="p-2.5">{r.user || "—"}</td>
                  <td className="p-2.5 text-xs">
                    <div className="font-mono">{r.from || ""}</div>
                    {r.details?.client && <div className="text-gray-500">{r.details.client}</div>}
                  </td>
                  <td className={`whitespace-nowrap p-2.5 font-medium ${tone(r.action)}`}>{r.action}</td>
                  <td className="p-2.5 text-xs">{r.agent && names[r.agent] && <div className="font-medium">{names[r.agent]}</div>}<div className="font-mono">{r.agent || ""}</div></td>
                  <td className="p-2.5 text-xs">
                    {r.details && Object.entries(r.details).filter(([k]) => k !== "client").map(([k, v]) => (
                      <span key={k} className="mr-3 inline-block"><span className="text-gray-500">{k}</span> <span className="break-all font-mono">{v}</span></span>
                    ))}
                    {r.note && <span className="text-gray-500">{r.note}</span>}
                    {r.session && (
                      <button onClick={() => openSession(r.session!)} className="ml-1 text-blue-600 hover:underline">
                        {r.session.startsWith("SES-") ? "view session" : r.session}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}

      {tab === "connected" && (
        <>
          <p className="text-sm text-gray-500">
            Everyone logged in to this master right now — the web console, the superpower CLI, and Claude through the MCP tool.
            Sign out ends a login at once.
          </p>
          <table className="w-full rounded border bg-white text-sm">
            <thead className="bg-gray-50 text-left text-xs uppercase text-gray-500">
              <tr><th className="p-2.5">User</th><th className="p-2.5">From (IP)</th><th className="p-2.5">Using</th><th className="p-2.5">Logged in</th>
                <th className="p-2.5">Last active</th><th className="p-2.5">Expires</th><th className="p-2.5"></th></tr>
            </thead>
            <tbody className="divide-y">
              {logins.length === 0 && <tr><td colSpan={7} className="p-4 text-center text-gray-400">No logins.</td></tr>}
              {logins.map((l) => {
                const idle = (Date.now() - new Date(l.last_seen).getTime()) / 1000;
                return (
                  <tr key={l.id}>
                    <td className="p-2.5 font-medium">{l.user}{l.current && <span className="ml-2 text-xs text-green-600">(you, this browser)</span>}</td>
                    <td className="p-2.5 font-mono text-xs">{l.from || "—"}</td>
                    <td className="p-2.5">{l.client || "—"}</td>
                    <td className="whitespace-nowrap p-2.5 text-xs text-gray-500">{l.created && !l.created.startsWith("0001") ? new Date(l.created).toLocaleString() : "before this update"}</td>
                    <td className="whitespace-nowrap p-2.5 text-xs">
                      {l.last_seen && !l.last_seen.startsWith("0001")
                        ? <span className={idle < 120 ? "text-green-600" : "text-gray-500"}>{idle < 120 ? "active now" : new Date(l.last_seen).toLocaleString()}</span>
                        : "—"}
                    </td>
                    <td className="whitespace-nowrap p-2.5 text-xs text-gray-500">{new Date(l.expires).toLocaleString()}</td>
                    <td className="p-2.5 text-right">
                      {!l.current && <button onClick={() => signOut(l)} className="rounded border border-red-300 px-2 py-0.5 text-xs text-red-700">Sign out</button>}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </>
      )}

      {tab === "sessions" && (
        <>
          {viewing && <SessionViewer rec={viewing} name={names[viewing.agent_id]} onClose={() => setViewing(null)} />}
          <table className="w-full rounded border bg-white text-sm">
            <thead className="bg-gray-50 text-left text-xs uppercase text-gray-500">
              <tr><th className="p-2.5">Started</th><th className="p-2.5">User</th><th className="p-2.5">From</th><th className="p-2.5">Agent</th><th className="p-2.5">Type</th>
                <th className="p-2.5">Duration</th><th className="p-2.5">Activity</th><th className="p-2.5">Ended</th><th className="p-2.5"></th></tr>
            </thead>
            <tbody className="divide-y">
              {sessions.length === 0 && <tr><td colSpan={9} className="p-4 text-center text-gray-400">No sessions yet.</td></tr>}
              {sessions.map((s) => (
                <tr key={s.id} className={viewing?.id === s.id ? "to-nav-active" : ""}>
                  <td className="whitespace-nowrap p-2.5 text-xs text-gray-500">{new Date(s.started).toLocaleString()}</td>
                  <td className="p-2.5">{s.user || "—"}</td>
                  <td className="p-2.5 text-xs"><div className="font-mono">{s.from || ""}</div>{s.client && <div className="text-gray-500">{s.client}</div>}</td>
                  <td className="p-2.5">{names[s.agent_id] && <div className="text-xs font-medium">{names[s.agent_id]}</div>}<div className="font-mono text-xs">{s.agent_id}</div><div className="text-xs text-gray-500">{s.hostname}</div></td>
                  <td className="p-2.5">{s.kind === "desktop" ? "Remote desktop" : "Shell"}</td>
                  <td className="whitespace-nowrap p-2.5">{s.ended ? fmtDur(s.seconds) : <span className="text-green-600">live</span>}</td>
                  <td className="p-2.5 text-xs text-gray-600">
                    {s.kind === "desktop" ? `${s.clicks ?? 0} clicks · ${s.keys ?? 0} keys · ${s.clipboard ?? 0} clipboard` : ""}
                  </td>
                  <td className="p-2.5 text-xs text-gray-500">{s.reason || ""}</td>
                  <td className="whitespace-nowrap p-2.5 text-right">
                    {s.transcript && <button onClick={() => setViewing(s)} className="rounded border px-2 py-0.5 text-xs text-blue-700">Transcript</button>}
                    {s.recording && <button onClick={() => setViewing(s)} className="rounded border px-2 py-0.5 text-xs text-blue-700">Play recording</button>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </main>
  );
}

function SessionViewer({ rec, name, onClose }: { rec: SessionRecord; name?: string; onClose: () => void }) {
  return (
    <div className="space-y-2 rounded-lg border bg-white p-3">
      <div className="flex items-center justify-between text-sm">
        <div>
          <b>{rec.kind === "desktop" ? "Remote desktop" : "Shell"}</b> on {name && <b>{name} </b>}<span className="font-mono">{rec.agent_id}</span> ({rec.hostname}) by <b>{rec.user}</b>
          {rec.from ? <> from <span className="font-mono">{rec.from}</span></> : null} · {new Date(rec.started).toLocaleString()}
          {rec.ended ? ` · ${fmtDur(rec.seconds)}` : " · live"}
        </div>
        <button onClick={onClose} className="rounded border px-3 py-1 text-xs">Close</button>
      </div>
      {rec.kind === "desktop" ? <Player id={rec.id} /> : <Transcript id={rec.id} />}
    </div>
  );
}

function Transcript({ id }: { id: string }) {
  const [text, setText] = useState("loading…");
  useEffect(() => {
    sessionTranscript(id).then((b) => setText(stripAnsi(new TextDecoder().decode(b)) || "(no output)"))
      .catch((e) => setText(String(e)));
  }, [id]);
  return <pre className="max-h-[60vh] overflow-auto whitespace-pre-wrap break-all rounded bg-gray-950 p-3 font-mono text-xs text-gray-300">{text}</pre>;
}

// Player steps through the recorded screenshots; gaps longer than 2 s are
// shortened so idle time does not drag.
function Player({ id }: { id: string }) {
  const [frames, setFrames] = useState<number[]>([]);
  const [i, setI] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(4);
  const [src, setSrc] = useState("");
  const [msg, setMsg] = useState("loading…");
  const cache = useRef(new Map<number, string>());

  useEffect(() => {
    api.recording(id).then((r) => { setFrames(r.frames); setI(0); setMsg(r.frames.length ? "" : "no frames were recorded"); })
      .catch((e) => setMsg(e instanceof Error ? e.message : String(e)));
    const c = cache.current;
    return () => { c.forEach((u) => URL.revokeObjectURL(u)); c.clear(); };
  }, [id]);

  const urlFor = async (t: number) => {
    const hit = cache.current.get(t);
    if (hit) return hit;
    const u = URL.createObjectURL(await authedBlob(`/api/v1/sessions/${encodeURIComponent(id)}/recording/${t}`));
    cache.current.set(t, u);
    return u;
  };

  useEffect(() => {
    if (!frames.length) return;
    let live = true;
    urlFor(frames[i]).then((u) => { if (live) setSrc(u); }).catch(() => {});
    if (frames[i + 1]) urlFor(frames[i + 1]).catch(() => {}); // preload the next one
    return () => { live = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [i, frames]);

  useEffect(() => {
    if (!playing || i >= frames.length - 1) { if (i >= frames.length - 1) setPlaying(false); return; }
    const gap = Math.min(frames[i + 1] - frames[i], 2000) / speed;
    const t = setTimeout(() => setI((x) => x + 1), Math.max(gap, 40));
    return () => clearTimeout(t);
  }, [playing, i, frames, speed]);

  if (msg) return <div className="text-sm text-gray-500">{msg}</div>;
  return (
    <div className="space-y-2">
      <div className="rounded border bg-black p-1">
        {src && <img src={src} alt="recorded screen" className="mx-auto block max-h-[60vh] max-w-full" />}
      </div>
      <div className="flex flex-wrap items-center gap-3 text-sm">
        <button onClick={() => { if (i >= frames.length - 1) setI(0); setPlaying((p) => !p); }} className="rounded bg-blue-600 px-3 py-1 text-white">
          {playing ? "Pause" : "Play"}
        </button>
        <select value={speed} onChange={(e) => setSpeed(Number(e.target.value))} className="rounded border px-2 py-1">
          {[1, 2, 4, 8, 16].map((s) => <option key={s} value={s}>{s}×</option>)}
        </select>
        <input type="range" min={0} max={frames.length - 1} value={i} onChange={(e) => { setPlaying(false); setI(Number(e.target.value)); }} className="min-w-[200px] flex-1" />
        <span className="whitespace-nowrap font-mono text-xs text-gray-500">
          {new Date(frames[i]).toLocaleTimeString()} · {i + 1}/{frames.length}
        </span>
      </div>
      <p className="text-xs text-gray-500">A screenshot is kept every 3 s while the screen changes (kept {90} days). Key presses are counted, never recorded.</p>
    </div>
  );
}
