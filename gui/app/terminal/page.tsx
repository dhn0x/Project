// Terminal — a browser-based RTR-style console. Pick an agent, type a command,
// and the master dispatches it to the agent (policy-gated) and streams back the
// result. READ_ONLY/DIAGNOSTIC/LOW_RISK run automatically; HIGH_RISK/DESTRUCTIVE
// are refused here and must go through Approvals. See docs/11, docs/12, docs/16.
"use client";

import { useEffect, useRef, useState } from "react";
import { agentName, api, type Agent } from "../../lib/api";

type Line = { kind: "cmd" | "out" | "err" | "info"; text: string };

export default function TerminalPage() {
  const [agents, setAgents] = useState<Agent[]>([]);
  const [agentId, setAgentId] = useState("");
  const [command, setCommand] = useState("");
  const [lines, setLines] = useState<Line[]>([
    { kind: "info", text: "SuperPower Terminal — commands run on the selected agent host (RTR)." },
  ]);
  const [busy, setBusy] = useState(false);
  const [cwd, setCwd] = useState(""); // persisted working directory (per selected agent)
  const endRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    api.listAgents().then((a) => {
      setAgents(a);
      if (a.length && !agentId) setAgentId(a[0].AgentID);
    }).catch(() => {});
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => { endRef.current?.scrollIntoView({ behavior: "smooth" }); }, [lines]);

  function push(l: Line) { setLines((prev) => [...prev, l]); }

  const MARK = "__THOCWD__";

  async function run() {
    const cmd = command.trim();
    if (!cmd || !agentId || busy) return;
    const os = agents.find((a) => a.AgentID === agentId)?.OS ?? "linux";
    push({ kind: "cmd", text: `${agentId}:${cwd || "~"} $ ${cmd}` });
    setCommand("");
    setBusy(true);
    try {
      // Wrap so cd/working-directory persists between commands: start in the saved
      // cwd, run the command, then emit a marker with the exit code + new cwd.
      const wrapped = os === "windows"
        ? `${cwd ? `Set-Location -LiteralPath '${cwd}'; ` : ""}${cmd}; Write-Output "${MARK}$($LASTEXITCODE)::$((Get-Location).Path)"`
        : `cd "${cwd}" 2>/dev/null || true\n${cmd}\n__THOEC=$?\nprintf '\\n${MARK}%d::%s\\n' "$__THOEC" "$(pwd)"`;

      const r = await api.exec(agentId, wrapped);
      let out = r.stdout ?? "";
      let exitCode: number | string = r.exit_code;
      const i = out.lastIndexOf(MARK);
      if (i >= 0) {
        const m = out.slice(i + MARK.length).match(/^(-?\d+)::([^\r\n]*)/);
        if (m) { exitCode = parseInt(m[1], 10); if (m[2]) setCwd(m[2]); }
        out = out.slice(0, i).replace(/\s+$/, "");
      }
      if (out) push({ kind: "out", text: out });
      if (r.stderr) push({ kind: "err", text: r.stderr.replace(/\s+$/, "") });
      push({ kind: "info", text: `[${r.status}] exit=${exitCode} · ${r.classification}` });
    } catch (e) {
      push({ kind: "err", text: e instanceof Error ? e.message : String(e) });
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="p-6 space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-semibold">Terminal</h1>
        <select
          className="rounded border px-3 py-1.5 text-sm"
          value={agentId}
          onChange={(e) => { setAgentId(e.target.value); setCwd(""); }}
        >
          {agents.length === 0 && <option value="">no agents</option>}
          {agents.map((a) => (
            <option key={a.AgentID} value={a.AgentID}>
              {agentName(a)} — {a.AgentID} ({a.OS})
            </option>
          ))}
        </select>
      </div>

      <div className="rounded-lg border bg-gray-950 p-4 font-mono text-xs text-gray-100 h-[60vh] overflow-y-auto">
        {lines.map((l, i) => (
          <pre
            key={i}
            className={
              l.kind === "cmd" ? "text-cyan-300 whitespace-pre-wrap"
              : l.kind === "err" ? "text-red-400 whitespace-pre-wrap"
              : l.kind === "info" ? "text-gray-500 whitespace-pre-wrap"
              : "text-gray-100 whitespace-pre-wrap"
            }
          >
            {l.text}
          </pre>
        ))}
        {busy && <pre className="text-gray-500">running…</pre>}
        <div ref={endRef} />
      </div>

      <form
        className="flex gap-2"
        onSubmit={(e) => { e.preventDefault(); run(); }}
      >
        <span className="self-center font-mono text-xs text-gray-500">{cwd || "~"} $</span>
        <input
          className="flex-1 rounded border px-3 py-2 font-mono text-sm"
          placeholder={agentId ? "e.g. uptime  ·  df -h  ·  systemctl status superpower-agent" : "no agent selected"}
          value={command}
          onChange={(e) => setCommand(e.target.value)}
          disabled={!agentId || busy}
          autoFocus
        />
        <button
          type="submit"
          disabled={!agentId || busy}
          className="rounded bg-blue-600 px-4 py-2 text-sm text-white disabled:opacity-50"
        >
          Run
        </button>
      </form>

      <p className="text-xs text-gray-500">
        Only read/diagnostic commands auto-run. High-risk/destructive commands (restart, rm,
        shutdown, …) are refused here and must go through Approvals.
      </p>
    </main>
  );
}
