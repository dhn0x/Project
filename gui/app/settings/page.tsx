// Settings — how this master is set up, the Claude engine, and the one-time
// commands for driving agents from Claude Code in your own terminal.
"use client";

import { useEffect, useState, type ReactNode } from "react";
import { api, type ServerSettings } from "../../lib/api";

function Section({ title, hint, children }: { title: string; hint?: string; children: ReactNode }) {
  return (
    <section className="rounded-lg border bg-white p-5 shadow-sm">
      <h2 className="text-lg font-medium">{title}</h2>
      {hint && <p className="mt-1 text-sm text-gray-500">{hint}</p>}
      <div className="mt-4 space-y-3 text-sm">{children}</div>
    </section>
  );
}

function Row({ label, value, copy }: { label: string; value: ReactNode; copy?: string }) {
  const [done, setDone] = useState(false);
  return (
    <div className="flex items-start gap-3">
      <div className="w-44 shrink-0 text-gray-500">{label}</div>
      <div className="min-w-0 flex-1 break-all font-mono text-xs leading-5">{value || <span className="text-gray-400">—</span>}</div>
      {copy && (
        <button
          onClick={() => { navigator.clipboard?.writeText(copy).then(() => { setDone(true); setTimeout(() => setDone(false), 1500); }).catch(() => {}); }}
          className="shrink-0 rounded border px-2 py-0.5 text-xs text-blue-700 hover:bg-gray-50">
          {done ? "copied" : "copy"}
        </button>
      )}
    </div>
  );
}

function Cmd({ text }: { text: string }) {
  const [done, setDone] = useState(false);
  return (
    <div className="flex items-start gap-2">
      <pre className="min-w-0 flex-1 overflow-x-auto rounded bg-gray-950 p-3 font-mono text-xs text-gray-300">{text}</pre>
      <button
        onClick={() => { navigator.clipboard?.writeText(text).then(() => { setDone(true); setTimeout(() => setDone(false), 1500); }).catch(() => {}); }}
        className="shrink-0 rounded border px-2 py-1 text-xs text-blue-700 hover:bg-gray-50">
        {done ? "copied" : "copy"}
      </button>
    </div>
  );
}

const hostOf = (u: string) => { try { return new URL(u).hostname; } catch { return ""; } };
const portOf = (u: string, def: string) => { try { return new URL(u).port || def; } catch { return def; } };

export default function SettingsPage() {
  const [info, setInfo] = useState<ServerSettings | null>(null);
  const [err, setErr] = useState("");

  // Claude engine (same settings as the ⚙ Configuration panel on the Claude Code page)
  const [configured, setConfigured] = useState<boolean | null>(null);
  const [engine, setEngine] = useState<"claude_code" | "api_key">("claude_code");
  const [model, setModel] = useState("");
  const [claudeBin, setClaudeBin] = useState("");
  const [apiKey, setApiKey] = useState("");
  const [detail, setDetail] = useState("");
  const [cfgMsg, setCfgMsg] = useState("");

  useEffect(() => {
    api.settings().then(setInfo).catch((e) => setErr(e instanceof Error ? e.message : String(e)));
    api.getAIConfig().then((c) => {
      setConfigured(c.configured); setModel(c.model); setClaudeBin(c.claude_bin || ""); setDetail(c.detail || "");
      setEngine((c.engine as "claude_code" | "api_key") || "claude_code");
    }).catch(() => {});
  }, []);

  async function saveConfig() {
    setCfgMsg("");
    try {
      const c = await api.setAIConfig({ engine, apiKey, model, claudeBin });
      setConfigured(c.configured); setModel(c.model); setApiKey(""); setDetail(c.detail || "");
      setCfgMsg(c.configured ? "Saved — Claude is ready." : "Saved, but not usable yet: " + (c.detail || "check settings"));
    } catch (e) {
      setCfgMsg(e instanceof Error ? e.message : String(e));
    }
  }

  const origin = typeof window !== "undefined" ? window.location.origin : "";
  const cli = "C:\\superpower\\dist\\superpower.exe";
  const agentHost = info ? hostOf(info.public_url || info.gateway_url) : "";
  const agentPort = info ? portOf(info.gateway_url || info.public_url, "443") : "443";

  return (
    <main className="max-w-4xl space-y-6 p-6">
      <div>
        <h1 className="text-2xl font-semibold">Settings</h1>
        <p className="mt-1 text-sm text-gray-500">
          New here? Read the <a href="/guide" className="text-blue-600 hover:underline">Guide</a> for how each page works.
        </p>
      </div>
      {err && <div className="rounded border border-red-300 bg-red-50 px-3 py-2 text-sm text-red-700">{err}</div>}

      <Section title="Server" hint="Set by the master's start-up flags (--public-url, --gateway-url, --policy-mode …). To change them, restart the master with new flags.">
        <Row label="Console (this page)" value={origin} copy={origin} />
        <Row label="Public URL (installers)" value={info?.public_url} copy={info?.public_url} />
        <Row label="Agent gateway" value={info?.gateway_url} copy={info?.gateway_url} />
        {info?.lan_url && <Row label="Office (LAN) URL" value={info.lan_url} copy={info.lan_url} />}
        {info?.lan_gateway_url && <Row label="Office (LAN) gateway" value={info.lan_gateway_url} copy={info.lan_gateway_url} />}
        <Row label="Listening" value={info ? `console + API ${info.gui_addr} · agents ${info.agent_addr}` : ""} />
        <Row label="HTTPS key pin" value={info?.api_pin} copy={info?.api_pin} />
        <Row label="Universal / SSL-inspection address" value={info?.link_url
          ? <span>{info.link_url} {info.link_ready ? <span className="text-green-600">· active</span> : <span className="text-amber-600">· pending (name still presents the SuperPower certificate)</span>}</span>
          : <span className="text-amber-600">not set — needs --link-host with a public certificate</span>} copy={info?.link_url || undefined} />
        <Row label="Link key fingerprint" value={info?.link_key_pin} copy={info?.link_key_pin} />
        <Row label="Command policy" value={info ? (
          <span>
            <span className={info.policy_mode === "admin" ? "text-amber-600" : "text-green-600"}>{info.policy_mode}</span>
            <span className="text-gray-500"> — {info.policy_mode === "admin" ? "everything runs except the catastrophic denylist" : "high-risk commands need approval"}</span>
            {info.allow_dangerous && <span className="text-red-600"> · denylist OFF (--allow-dangerous)</span>}
          </span>) : ""} />
        <Row label="Running since" value={info ? new Date(info.started).toLocaleString() : ""} />
        <Row label="Fleet" value={info ? `${info.orgs} organizations · ${info.agents} agents (${info.agents_online} online) · ${info.kept_shells} kept shells open` : ""} />
      </Section>

      <Section title="Agents" hint="Agents update in place from the Agents page (select them → Update). Kept shells that survive network drops need agent 1.7.0 or newer.">
        <Row label="Newest agent build" value={info?.agent_latest} />
        <Row label="Oldest updatable" value={info?.agent_min} />
        <div><a href="/agents" className="text-blue-600 hover:underline">Open Agents → Update</a></div>
      </Section>

      <Section title="Customer firewall" hint="What to ask a customer's network team for before they install an agent. Agents only dial out — no inbound rule is needed.">
        <Cmd text={`Allow outbound TCP ${agentPort} from the agent host(s) to ${agentHost || "<master public IP>"}
Exempt this destination from SSL/deep inspection (the agent uses mutual TLS)
No proxy for this destination · no inbound rules required`} />
      </Section>

      <Section title="Claude AI engine" hint="Used by the Claude Code page in this console.">
        <div className={configured ? "text-green-600" : "text-amber-600"}>
          ● {configured === null ? "checking…" : configured ? `ready — ${engine === "claude_code" ? "Claude Code" : "API key"}${model ? ` (${model})` : ""}` : "not configured"}
        </div>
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
          <label className="block">
            <span className="text-xs uppercase text-gray-500">Claude Code binary (blank = claude on PATH)</span>
            <input className="mt-1 w-full rounded border px-3 py-2 font-mono text-sm" value={claudeBin} onChange={(e) => setClaudeBin(e.target.value)} placeholder="claude" />
          </label>
        ) : (
          <label className="block">
            <span className="text-xs uppercase text-gray-500">Anthropic API key (billed per token; leave blank to keep the saved one)</span>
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
      </Section>

      <Section title="Set up Claude Code on another computer" hint="One command per computer (office LAN or VPN): downloads superpower from this master, logs in (you type your password), registers it in Claude Code and lists your agents. Each computer and Windows user needs it once.">
        <div className="text-gray-500">Windows — paste into PowerShell (no administrator needed):</div>
        {info?.cli_setup_windows && <Cmd text={info.cli_setup_windows} />}
        <div className="text-gray-500">macOS (Apple Silicon) / Linux — in a terminal:</div>
        {info?.cli_setup_unix && <Cmd text={info.cli_setup_unix} />}
        <p className="text-xs text-gray-500">Then close and reopen Claude Code, type <span className="font-mono">/mcp</span> — superpower should be connected.</p>
      </Section>

      <Section title="Claude Code in your terminal" hint="One-time setup on your own PC so Claude (in cmd / PowerShell) can work on agents through this master, in kept shells that survive between chats. Run these yourself — login asks for your password.">
        <div className="text-gray-500">1. Sign the superpower CLI in to this master (the pin makes sure it is really this server):</div>
        <Cmd text={`${cli} login ${origin}${info?.api_pin ? ` --pin ${info.api_pin}` : ""}`} />
        <div className="text-gray-500">2. Add it to Claude Code as an MCP server:</div>
        <Cmd text={`claude mcp add --scope user superpower -- ${cli} mcp`} />
        <div className="text-gray-500">3. Start <span className="font-mono">claude</span> and ask, for example:</div>
        <Cmd text={`open a kept shell called siem-upgrade on collector and check disk, services and versions`} />
        <p className="text-xs text-gray-500">The login lasts 7 days; run step 1 again when it expires. Full details: <a href="/guide#claude-terminal" className="text-blue-600 hover:underline">Guide → Claude Code in your terminal</a>.</p>
      </Section>

      <Section title="Security" hint="How the console protects agents. Details: Guide → Security & audit.">
        <ul className="list-disc space-y-1.5 pl-5 text-gray-700">
          <li><b>Approval password</b> — removing, restoring, updating or decommissioning agents, uninstall codes, deleting organizations, pause and tamper protection all need the person&apos;s approval password (never the login password). In the browser one confirmation lasts 5 minutes; from the CLI it is asked for every single action.</li>
          <li><b>Claude cannot do sensitive actions</b> — through the MCP tool it is refused outright, and its login never gets a 5-minute unlock, so it can never obtain an uninstall code or remove an agent.</li>
          <li><b>Commands cannot switch the agent off</b> — commands from the Terminal or from Claude that stop, disable, change or remove the SuperPower agent itself are refused (the agent runs commands as SYSTEM/root). Use Allow local stop / Uninstall code instead.</li>
          <li><b>Tamper protection on Windows (agent 1.8.1+)</b> — Stop and Startup type are locked in Services, the registry key and program folder are read-only, a watchdog undoes changes, and every attempt appears in Audit as <i>agent tamper attempt</i>.</li>
          <li><b>Everything is audited</b> — who, from which IP and device, what, when (Audit page).</li>
        </ul>
      </Section>

      <Section title="Account">
        <div className="flex gap-4">
          <a href="/account" className="text-blue-600 hover:underline">Change password</a>
        </div>
      </Section>
    </main>
  );
}
