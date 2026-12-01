// Claude Code — chat that runs on this machine via the local Claude Code CLI
// (your subscription). Chats are saved on the master and follow-ups resume the
// same Claude Code session, so context carries across turns and survives restarts.
"use client";

import { useEffect, useRef, useState } from "react";
import { api } from "../../lib/api";

type Msg = { role: "user" | "assistant"; content: string; ran?: { agent_id: string; command: string; status: string }[] };
type Sess = { id: string; title: string; updated_at: string; messages: number };

const CONV_KEY = "superpower.claudecode.conv";

export default function ClaudeCodePage() {
  const [messages, setMessages] = useState<Msg[]>([]);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [convId, setConvId] = useState("");
  const [sessions, setSessions] = useState<Sess[]>([]);

  // config
  const [configured, setConfigured] = useState<boolean | null>(null);
  const [engine, setEngine] = useState<"claude_code" | "api_key">("claude_code");
  const [model, setModel] = useState("");
  const [claudeBin, setClaudeBin] = useState("");
  const [detail, setDetail] = useState("");
  const [showCfg, setShowCfg] = useState(false);
  const [apiKey, setApiKey] = useState("");
  const [cfgMsg, setCfgMsg] = useState("");
  const endRef = useRef<HTMLDivElement>(null);

  const refreshSessions = () => api.listAISessions().then(setSessions).catch(() => {});

  useEffect(() => {
    api.getAIConfig().then((c) => {
      setConfigured(c.configured); setModel(c.model); setShowCfg(!c.configured);
      setEngine((c.engine as "claude_code" | "api_key") || "claude_code");
      setClaudeBin(c.claude_bin || ""); setDetail(c.detail || "");
    }).catch(() => {});
    refreshSessions();
    const saved = typeof window !== "undefined" ? localStorage.getItem(CONV_KEY) : "";
    if (saved) openSession(saved, false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  useEffect(() => { endRef.current?.scrollIntoView({ behavior: "smooth" }); }, [messages, busy]);

  async function openSession(id: string, refresh = true) {
    try {
      const s = await api.getAISession(id);
      setConvId(s.id);
      try { localStorage.setItem(CONV_KEY, s.id); } catch {}
      setMessages(s.messages.map((m) => ({ role: m.role as "user" | "assistant", content: m.content })));
      if (refresh) refreshSessions();
    } catch { /* session gone */ }
  }

  function newChat() {
    setConvId(""); setMessages([]);
    try { localStorage.removeItem(CONV_KEY); } catch {}
  }

  async function removeSession(id: string, e: React.MouseEvent) {
    e.stopPropagation();
    await api.deleteAISession(id).catch(() => {});
    if (id === convId) newChat();
    refreshSessions();
  }

  async function saveConfig() {
    setCfgMsg("");
    try {
      const c = await api.setAIConfig({ engine, apiKey, model, claudeBin });
      setConfigured(c.configured); setModel(c.model); setApiKey(""); setDetail(c.detail || "");
      setCfgMsg(c.configured ? "Saved — Claude Code is ready." : "Saved, but not usable yet: " + (c.detail || "check settings"));
      if (c.configured) setShowCfg(false);
    } catch (e) {
      setCfgMsg(e instanceof Error ? e.message : String(e));
    }
  }

  async function send() {
    const text = input.trim();
    if (!text || busy) return;
    setMessages((p) => [...p, { role: "user", content: text }]);
    setInput(""); setBusy(true);
    try {
      const r = await api.aiChat(convId, text);
      setConfigured(r.configured);
      if (r.conversation_id && r.conversation_id !== convId) {
        setConvId(r.conversation_id);
        try { localStorage.setItem(CONV_KEY, r.conversation_id); } catch {}
      }
      setMessages((p) => [...p, { role: "assistant", content: r.reply, ran: r.executed }]);
      refreshSessions();
    } catch (e) {
      setMessages((p) => [...p, { role: "assistant", content: "Error: " + (e instanceof Error ? e.message : String(e)) }]);
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="p-6">
      <div className="flex items-center justify-between mb-4">
        <h1 className="text-2xl font-semibold">Claude Code</h1>
        <div className="flex items-center gap-3 text-sm">
          <span className={configured ? "text-green-600" : "text-amber-600"}>
            ● {configured ? `ready — ${engine === "claude_code" ? "Claude Code" : "API key"}${model ? ` (${model})` : ""}` : "not configured"}
          </span>
          <button onClick={() => setShowCfg((v) => !v)} className="rounded border px-3 py-1 hover:bg-gray-50">⚙ Configuration</button>
        </div>
      </div>

      {showCfg && (
        <div className="rounded-lg border bg-white p-4 text-sm space-y-4 mb-4">
          <div className="flex gap-4">
            <label className="flex items-center gap-2">
              <input type="radio" checked={engine === "claude_code"} onChange={() => setEngine("claude_code")} />
              <span>Claude Code (your subscription)</span>
            </label>
            <label className="flex items-center gap-2">
              <input type="radio" checked={engine === "api_key"} onChange={() => setEngine("api_key")} />
              <span>Anthropic API key</span>
            </label>
          </div>
          {engine === "claude_code" ? (
            <div className="space-y-2">
              <div className="rounded bg-blue-50 p-3 text-xs text-blue-900">
                Runs on this machine via the Claude Code CLI already logged in on the master — your Pro/Max subscription, no API key. Claude can run commands on connected agents to troubleshoot.
              </div>
              <label className="block">
                <span className="text-xs uppercase text-gray-500">Claude Code binary (default unless elsewhere)</span>
                <input className="mt-1 w-full rounded border px-3 py-2 font-mono text-sm" value={claudeBin} onChange={(e) => setClaudeBin(e.target.value)} placeholder="claude" />
              </label>
            </div>
          ) : (
            <label className="block">
              <span className="text-xs uppercase text-gray-500">Anthropic API key (billed per token)</span>
              <input type="password" className="mt-1 w-full rounded border px-3 py-2 font-mono text-sm" placeholder="sk-ant-..." value={apiKey} onChange={(e) => setApiKey(e.target.value)} />
            </label>
          )}
          <label className="block">
            <span className="text-xs uppercase text-gray-500">Model (optional — blank = engine default)</span>
            <input className="mt-1 w-full rounded border px-3 py-2 font-mono text-sm" value={model} onChange={(e) => setModel(e.target.value)} placeholder={engine === "api_key" ? "claude-opus-5-5" : "(Claude Code default)"} />
          </label>
          {detail && <p className="text-xs text-amber-700">{detail}</p>}
          <div className="flex items-center gap-3">
            <button onClick={saveConfig} className="rounded bg-blue-600 px-4 py-2 text-white">Save</button>
            {cfgMsg && <span className="text-xs text-gray-600">{cfgMsg}</span>}
          </div>
        </div>
      )}

      <div className="flex gap-4">
        {/* Saved chats */}
        <aside className="w-52 shrink-0">
          <button onClick={newChat} className="w-full rounded bg-gray-900 px-3 py-2 text-sm text-white mb-2">+ New chat</button>
          <div className="space-y-1">
            {sessions.length === 0 && <p className="text-xs text-gray-400 px-1">No saved chats yet.</p>}
            {sessions.map((s) => (
              <div key={s.id}
                onClick={() => openSession(s.id)}
                className={"group flex items-center justify-between rounded px-2 py-1.5 text-xs cursor-pointer " + (s.id === convId ? "bg-blue-100" : "hover:bg-gray-100")}>
                <span className="truncate">{s.title || "(untitled)"}</span>
                <button onClick={(e) => removeSession(s.id, e)} className="ml-1 hidden group-hover:block text-gray-400 hover:text-red-600">✕</button>
              </div>
            ))}
          </div>
        </aside>

        {/* Chat */}
        <section className="flex-1 space-y-3">
          <div className="rounded-lg border bg-white p-4 h-[56vh] overflow-y-auto space-y-3">
            {messages.length === 0 && (
              <p className="text-sm text-gray-400">
                Ask e.g. “check disk and recent errors on AGT-ACME-001”. Claude Code runs diagnostics on the agent and reports back. This chat is saved and remembers context across messages.
              </p>
            )}
            {messages.map((m, i) => (
              <div key={i} className={m.role === "user" ? "text-right" : "text-left"}>
                <div className={"inline-block max-w-[85%] whitespace-pre-wrap rounded-lg px-3 py-2 text-sm " + (m.role === "user" ? "bg-blue-600 text-white" : "bg-gray-100 text-gray-900")}>
                  {m.content}
                </div>
                {m.ran && m.ran.length > 0 && (
                  <div className="mt-1 text-left text-[11px] text-gray-500">
                    {m.ran.map((c, j) => (<div key={j} className="font-mono">▶ {c.agent_id}: {c.command} <span className="text-gray-400">[{c.status}]</span></div>))}
                  </div>
                )}
              </div>
            ))}
            {busy && <div className="text-sm text-gray-400">Claude Code is working…</div>}
            <div ref={endRef} />
          </div>

          <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); send(); }}>
            <input className="flex-1 rounded border px-3 py-2 text-sm" placeholder="Ask Claude Code…" value={input} onChange={(e) => setInput(e.target.value)} disabled={busy} autoFocus />
            <button type="submit" disabled={busy} className="rounded bg-blue-600 px-4 py-2 text-sm text-white disabled:opacity-50">Send</button>
          </form>
          <p className="text-xs text-gray-500">Admin mode: Claude Code can run commands on agents without approval (catastrophic denylist still applies). Commands it ran show under each reply.</p>
        </section>
      </div>
    </main>
  );
}
