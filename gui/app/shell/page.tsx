// Shell — a live, interactive terminal on an agent host (PowerShell on Windows,
// the login shell on Linux/macOS), like an SSH session but over the agent's
// outbound mTLS channel. Keystrokes go straight to the host, so this is only
// offered when the master runs in admin policy mode; every session is audited
// and its output is kept as a transcript on the master.
"use client";

import { useEffect, useRef, useState } from "react";
import "@xterm/xterm/css/xterm.css";
import { agentName, api, editionOf, sessionSocketURL, sessionTranscript, shellSocketURL, type Agent, type KeptShell, type SessionRecord } from "../../lib/api";

type State = "idle" | "connecting" | "open" | "closed" | "viewing";

function when(r: SessionRecord): string {
  const d = new Date(r.started).toLocaleString();
  return r.seconds != null && r.ended ? `${d} · ${Math.max(1, Math.round(r.seconds / 60))} min` : d;
}

export default function ShellPage() {
  const [agents, setAgents] = useState<Agent[]>([]);
  const [agentId, setAgentId] = useState("");
  const [state, setState] = useState<State>("idle");
  const [note, setNote] = useState("");
  const [history, setHistory] = useState<SessionRecord[]>([]);
  const [viewing, setViewing] = useState<SessionRecord | null>(null);
  const [kept, setKept] = useState<KeptShell[]>([]);
  const [joined, setJoined] = useState<KeptShell | null>(null); // the kept shell on screen
  const host = useRef<HTMLDivElement>(null);
  const frame = useRef<HTMLDivElement>(null);
  const cleanup = useRef<() => void>(() => {});

  const loadHistory = (id: string) =>
    api.listSessions(id).then((all) => setHistory(all.filter((r) => r.kind === "shell"))).catch(() => {});
  useEffect(() => { if (agentId) loadHistory(agentId); }, [agentId, state]);

  // Kept shells of this agent (also the ones Claude or the CLI opened), refreshed while the page is open.
  const loadKept = (id: string) => api.listShells(id).then(setKept).catch(() => {});
  useEffect(() => {
    if (!agentId) return;
    loadKept(agentId);
    const t = setInterval(() => loadKept(agentId), 10000);
    return () => clearInterval(t);
  }, [agentId, state]);

  async function newKept() {
    const name = prompt("Name for the kept shell (e.g. siem-upgrade). It stays open on the master until you end it.", "shell");
    if (!name) return;
    try { const k = await api.createShell(agentId, name.trim()); await loadKept(agentId); connect(k); }
    catch (e) { setNote(e instanceof Error ? e.message : String(e)); }
  }

  async function endKept(k: KeptShell) {
    if (!confirm(`End the kept shell "${k.name}" on ${k.hostname}? Anything still running in it stops.`)) return;
    try { await api.closeShell(k.id); if (joined?.id === k.id) disconnect(); await loadKept(agentId); }
    catch (e) { setNote(e instanceof Error ? e.message : String(e)); }
  }

  useEffect(() => {
    const want = new URLSearchParams(window.location.search).get("agent") ?? "";
    api.listAgents().then((all) => {
      const usable = all.filter((a) => (a.Features ?? []).includes("shell"));
      setAgents(usable);
      setAgentId(usable.some((a) => a.AgentID === want) ? want : usable[0]?.AgentID ?? "");
    }).catch((e) => setNote(String(e)));
    return () => cleanup.current();
  }, []);

  // Replays a saved session read-only, like opening a previous chat.
  async function view(rec: SessionRecord) {
    if (!host.current) return;
    cleanup.current();
    setViewing(rec);
    setState("viewing");
    setNote("");
    const { Terminal } = await import("@xterm/xterm");
    const { FitAddon } = await import("@xterm/addon-fit");
    host.current.innerHTML = "";
    const term = new Terminal({
      disableStdin: true, fontSize: 13, scrollback: 100000, convertEol: false,
      fontFamily: '"Cascadia Mono", Consolas, "DejaVu Sans Mono", monospace',
      theme: { background: "#0a0f1c", foreground: "#c9d6ea", cursor: "#0a0f1c" },
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(host.current);
    fit.fit();
    try {
      term.write(await sessionTranscript(rec.id));
      term.write(`\r\n\x1b[90m[end of saved session${rec.reason ? `: ${rec.reason}` : ""}]\x1b[0m\r\n`);
    } catch (e) {
      term.write(`\x1b[31m${e instanceof Error ? e.message : String(e)}\x1b[0m`);
    }
    cleanup.current = () => { term.dispose(); cleanup.current = () => {}; };
  }

  // connect opens a one-off shell, or joins a kept shell (leaving keeps it running).
  async function connect(k?: KeptShell) {
    if (!agentId || !host.current) return;
    cleanup.current();
    setViewing(null);
    setJoined(k ?? null);
    setState("connecting");
    setNote("");
    // xterm touches the DOM at import time, so load it only in the browser.
    const [{ Terminal }, { FitAddon }] = await Promise.all([import("@xterm/xterm"), import("@xterm/addon-fit")]);
    host.current.innerHTML = "";
    const term = new Terminal({
      cursorBlink: true, fontSize: 13, scrollback: 5000,
      fontFamily: '"Cascadia Mono", Consolas, "DejaVu Sans Mono", monospace',
      theme: { background: "#050a14", foreground: "#e6eefb", cursor: "#1ba8e8" },
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(host.current);
    fit.fit();

    let ws: WebSocket;
    try {
      if (k) {
        const t = await api.shellTicket(k.id);
        ws = new WebSocket(shellSocketURL(k.id, t.ticket));
      } else {
        const t = await api.sessionTicket(agentId, "shell");
        ws = new WebSocket(sessionSocketURL(agentId, t.ticket, { cols: term.cols, rows: term.rows }));
      }
    } catch (e) {
      term.dispose();
      setState("closed");
      setNote(e instanceof Error ? e.message : String(e));
      return;
    }
    ws.binaryType = "arraybuffer";
    const enc = new TextEncoder();
    ws.onmessage = (m) => {
      if (typeof m.data === "string") {
        const s = JSON.parse(m.data);
        if (s.type === "opened") {
          setState("open"); term.focus();
          if (k) ws.send(JSON.stringify({ type: "resize", cols: term.cols, rows: term.rows }));
        }
        if (s.type === "detached") term.write("\r\n\x1b[33m[agent offline: the shell is kept and resumes when it reconnects]\x1b[0m\r\n");
        if (s.type === "closed") {
          setState("closed");
          setNote(s.reason ?? "");
          term.write(`\r\n\x1b[90m[session closed: ${s.reason ?? "ended"}]\x1b[0m\r\n`);
        }
        return;
      }
      term.write(new Uint8Array(m.data));
    };
    ws.onclose = () => setState((s) => (s === "closed" ? s : "closed"));
    const sendKeys = term.onData((d) => ws.readyState === WebSocket.OPEN && ws.send(enc.encode(d)));
    const sendResize = term.onResize(({ cols, rows }) =>
      ws.readyState === WebSocket.OPEN && ws.send(JSON.stringify({ type: "resize", cols, rows })));
    const ro = new ResizeObserver(() => { try { fit.fit(); } catch { /* hidden */ } });
    ro.observe(host.current);

    cleanup.current = () => {
      ro.disconnect();
      sendKeys.dispose();
      sendResize.dispose();
      ws.close();
      term.dispose();
      cleanup.current = () => {};
    };
  }

  function disconnect() {
    cleanup.current();
    setState("closed");
    setNote(joined ? `left "${joined.name}" (it keeps running)` : "disconnected");
    setJoined(null);
  }

  const agent = agents.find((a) => a.AgentID === agentId);
  const live = state === "connecting" || state === "open";

  return (
    <main className="p-6 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-2xl font-semibold">Live Shell</h1>
        <div className="flex items-center gap-2">
          <select
            className="max-w-[22rem] truncate rounded border px-3 py-1.5 text-sm"
            value={agentId}
            disabled={live}
            onChange={(e) => setAgentId(e.target.value)}
          >
            {agents.length === 0 && <option value="">no agents with a live shell</option>}
            {agents.map((a) => (
              <option key={a.AgentID} value={a.AgentID}>
                {agentName(a)} — {a.AgentID} ({a.OS}, {a.Status})
              </option>
            ))}
          </select>
          {state === "open" && (
            <button onClick={() => frame.current?.requestFullscreen()} className="rounded border px-3 py-1.5 text-sm">Full screen</button>
          )}
          {live
            ? <button onClick={disconnect} className="rounded border border-red-300 px-4 py-1.5 text-sm text-red-700">{joined ? "Leave (keeps running)" : "Disconnect"}</button>
            : <>
                <button onClick={() => connect()} disabled={!agentId} className="rounded bg-blue-600 px-4 py-1.5 text-sm text-white disabled:opacity-50">Connect</button>
                <button onClick={newKept} disabled={!agentId || agent?.Status !== "online"} title="A shell that stays open on the master: leave and come back, or let Claude continue it"
                  className="rounded border border-blue-300 px-3 py-1.5 text-sm text-blue-700 disabled:opacity-50">New kept shell</button>
              </>}
        </div>
      </div>

      <div className="flex items-center gap-2 text-xs text-gray-500">
        <span className={`inline-block h-2 w-2 rounded-full ${state === "open" ? "bg-green-500" : state === "connecting" ? "bg-amber-400" : state === "viewing" ? "bg-blue-400" : "bg-gray-300"}`} />
        <span>
        {agent ? <>{agentName(agent)} · {editionOf(agent)} · </> : null}
        {state === "viewing" && viewing ? `viewing saved session from ${when(viewing)}${viewing.user ? ` by ${viewing.user}` : ""} (read-only)`
          : state === "connecting" ? "connecting…" : state === "open" ? (joined ? `in kept shell "${joined.name}" (opened by ${joined.user}) · leaving keeps it running` : "connected") : state === "closed" ? `closed${note ? `: ${note}` : ""}` : "not connected"}
        </span>
      </div>

      <div className="flex gap-4">
        {/* Padding lives on the frame: xterm's fit addon sizes to its parent's full box. */}
        <div ref={frame} className="h-[68vh] min-w-0 flex-1 overflow-hidden rounded-lg border bg-[#050a14] p-2">
          <div ref={host} className="h-full w-full overflow-hidden" />
        </div>
        <aside className="hidden h-[68vh] w-64 shrink-0 overflow-y-auto lg:block rounded-lg border p-2 text-sm">
          <div className="mb-2 px-1 text-xs uppercase text-gray-500">Kept shells</div>
          {kept.length === 0 && <div className="mb-3 px-1 text-xs text-gray-400">None open. Kept shells stay open on the master (for long jobs, or for Claude).</div>}
          {kept.map((k) => (
            <div key={k.id} className={`mb-1 rounded px-2 py-1.5 ${joined?.id === k.id ? "to-nav-active" : ""}`}>
              <div className="flex items-center gap-1.5">
                <span className={`inline-block h-2 w-2 shrink-0 rounded-full ${k.state === "running" ? "bg-green-500" : k.state === "detached" ? "bg-amber-400" : "bg-gray-300"}`} />
                <span className="truncate font-medium">{k.name}</span>
              </div>
              <div className="truncate text-xs text-gray-500">
                {k.user} · {k.state === "detached" ? "agent offline, kept" : k.state}
                {k.last_output ? ` · ${new Date(k.last_output).toLocaleTimeString()}` : ""}
              </div>
              <div className="mt-1 flex gap-2 text-xs">
                <button disabled={live || k.state !== "running"} onClick={() => connect(k)} className="text-blue-700 hover:underline disabled:opacity-40">Join / watch</button>
                <button onClick={() => endKept(k)} className="text-red-700 hover:underline">End</button>
              </div>
            </div>
          ))}
          <div className="mb-2 mt-3 px-1 text-xs uppercase text-gray-500">Previous sessions</div>
          {history.length === 0 && <div className="px-1 text-xs text-gray-400">None yet for this agent.</div>}
          {history.map((r) => (
            <button
              key={r.id}
              disabled={live}
              onClick={() => view(r)}
              className={`mb-1 block w-full rounded px-2 py-1.5 text-left hover:bg-gray-50 disabled:opacity-50 ${viewing?.id === r.id ? "to-nav-active" : ""}`}
            >
              <div className="truncate">{when(r)}</div>
              <div className="truncate text-xs text-gray-500">{r.user || "—"}{r.reason ? ` · ${r.reason}` : ""}</div>
            </button>
          ))}
        </aside>
      </div>

      <p className="text-xs text-gray-500">
        A real interactive shell (PowerShell on Windows, the login shell on Linux/macOS) running as the agent&apos;s
        service account. Every keystroke runs on the host; sessions are audited and the output is kept on the master.
      </p>
    </main>
  );
}
