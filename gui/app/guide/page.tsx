// Guide — built-in user documentation: what each page does and the usual
// workflows (deploy an agent, troubleshoot, long upgrades with Claude).
"use client";

import { useEffect, useState, type ReactNode } from "react";

const TOC: [string, string][] = [
  ["overview", "Overview"],
  ["quick-start", "Quick start"],
  ["organizations", "Organizations & groups"],
  ["deploy", "Deploying an agent"],
  ["firewall", "Customer firewall"],
  ["agents", "Agents page"],
  ["terminal", "Terminal"],
  ["live-shell", "Live Shell & kept shells"],
  ["desktop", "Remote Desktop"],
  ["claude-console", "Claude Code (console)"],
  ["claude-terminal", "Claude Code in your terminal"],
  ["long-jobs", "Long upgrades (SIEM / SOAR)"],
  ["cli", "superpower CLI reference"],
  ["audit", "Audit & recordings"],
  ["logs", "Logs"],
  ["security", "Security & audit"],
  ["server", "Server: start, stop, update"],
  ["troubleshooting", "Troubleshooting"],
];

function H({ id, children }: { id: string; children: ReactNode }) {
  return <h2 id={id} className="scroll-mt-6 border-t pt-6 text-xl font-semibold">{children}</h2>;
}
function P({ children }: { children: ReactNode }) {
  return <p className="leading-6 text-gray-700">{children}</p>;
}
function C({ children }: { children: ReactNode }) {
  return <code className="rounded bg-gray-100 px-1 py-0.5 font-mono text-xs">{children}</code>;
}
function Pre({ children }: { children: string }) {
  return <pre className="overflow-x-auto rounded bg-gray-950 p-3 font-mono text-xs leading-5 text-gray-300">{children}</pre>;
}
function Steps({ items }: { items: ReactNode[] }) {
  return <ol className="list-decimal space-y-1.5 pl-5 leading-6 text-gray-700">{items.map((x, i) => <li key={i}>{x}</li>)}</ol>;
}
function List({ items }: { items: ReactNode[] }) {
  return <ul className="list-disc space-y-1.5 pl-5 leading-6 text-gray-700">{items.map((x, i) => <li key={i}>{x}</li>)}</ul>;
}
function Note({ tone = "info", children }: { tone?: "info" | "warn"; children: ReactNode }) {
  return (
    <div className={`rounded border px-3 py-2 text-sm leading-6 ${tone === "warn" ? "bg-amber-50 text-amber-700" : "bg-blue-50 text-blue-900"}`}>
      {children}
    </div>
  );
}
function Table({ head, rows }: { head: string[]; rows: ReactNode[][] }) {
  return (
    <table className="w-full rounded border bg-white text-sm">
      <thead className="bg-gray-50 text-left text-xs uppercase text-gray-500">
        <tr>{head.map((h) => <th key={h} className="p-2.5">{h}</th>)}</tr>
      </thead>
      <tbody className="divide-y">
        {rows.map((r, i) => <tr key={i}>{r.map((c, j) => <td key={j} className="p-2.5 align-top">{c}</td>)}</tr>)}
      </tbody>
    </table>
  );
}

export default function GuidePage() {
  const [active, setActive] = useState("overview");
  const [q, setQ] = useState("");

  // Highlight the section being read in the contents list.
  useEffect(() => {
    const els = TOC.map(([id]) => document.getElementById(id)).filter(Boolean) as HTMLElement[];
    const io = new IntersectionObserver((entries) => {
      const vis = entries.filter((e) => e.isIntersecting).sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top);
      if (vis[0]) setActive(vis[0].target.id);
    }, { rootMargin: "0px 0px -70% 0px" });
    els.forEach((e) => io.observe(e));
    return () => io.disconnect();
  }, []);

  const toc = TOC.filter(([, t]) => t.toLowerCase().includes(q.toLowerCase()));

  return (
    <div className="flex gap-6 p-6">
      <nav className="sticky top-6 hidden h-[calc(100vh-3rem)] w-56 shrink-0 overflow-y-auto text-sm lg:block">
        <div className="mb-2 px-2 text-xs uppercase text-gray-500">Contents</div>
        <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter topics…"
          className="mb-2 w-full rounded border px-2 py-1 text-sm" />
        {toc.map(([id, t]) => (
          <a key={id} href={`#${id}`} className={`to-nav block rounded px-2 py-1 ${active === id ? "to-nav-active" : ""}`}>{t}</a>
        ))}
      </nav>

      <main className="min-w-0 max-w-3xl flex-1 space-y-4 text-sm">
        <h1 className="text-2xl font-semibold">Guide</h1>
        <P>How to use SuperPower, page by page, plus the usual workflows. Settings for this server are on the <a href="/settings" className="text-blue-600 hover:underline">Settings</a> page.</P>

        <H id="overview">Overview</H>
        <P>SuperPower lets the SuperPower team reach customer machines securely for monitoring, troubleshooting and upgrades, with Claude as an assistant. It has three parts:</P>
        <Table head={["Part", "What it does"]} rows={[
          [<b key="m">Master</b>, "The server you are using now. Hosts this console and the API, issues agent certificates, keeps logs and kept shells."],
          [<b key="a">Agent</b>, <>A small service on each customer machine (Linux or Windows). It <b>only dials out</b> to the master over TLS 443 — nothing listens on the customer side.</>],
          [<b key="c">Console / CLI / Claude</b>, <>This web console, the <C>superpower</C> command-line tool, and Claude Code (here or in your own terminal) all use the same API, under your login.</>],
        ]} />

        <H id="quick-start">Quick start</H>
        <Steps items={[
          <>Create an <a href="/organizations" className="text-blue-600 hover:underline">organization</a> for the customer (optionally groups such as sites or roles).</>,
          <>Send the customer the <a href="#firewall" className="text-blue-600 hover:underline">firewall request</a>: outbound TCP 443 to the master, no SSL inspection.</>,
          <>On <a href="/deploy" className="text-blue-600 hover:underline">Deploy Agent</a>, pick the org, group, OS and edition, then run the command (or the installer) on the customer host.</>,
          <>The host appears on <a href="/agents" className="text-blue-600 hover:underline">Agents</a> as <b>online</b> within a few seconds.</>,
          <>Work on it with Terminal, Live Shell, Remote Desktop or Claude Code.</>,
        ]} />

        <H id="organizations">Organizations & groups</H>
        <List items={[
          <>One organization per customer. Each has a <b>reusable install token</b> — keep it secret; anyone with it can enroll a machine into that org.</>,
          <>Groups organize agents inside an org (e.g. <i>DC</i>, <i>DR</i>, <i>SIEM</i>). Every org has a <b>Default</b> group. Deleting a group moves its agents to Default.</>,
          <>Move an agent between groups from the Agents page.</>,
          <><b>Delete organization</b> is only possible once it has no agents (remove them first).</>,
        ]} />

        <H id="deploy">Deploying an agent</H>
        <P>Open <b>Deploy Agent</b>, choose organization, group, operating system and edition:</P>
        <Table head={["Edition", "Includes"]} rows={[
          ["CLI", "Commands, Terminal, Live Shell, kept shells, Claude."],
          ["CLI + Remote Desktop", "Everything in CLI plus viewing and controlling the screen (Windows desktops)."],
        ]} />
        <List items={[
          <><b>Option A — copy the command</b>: paste it into a root shell (Linux) or an elevated PowerShell (Windows). It downloads the agent, verifies the master and enrolls.</>,
          <><b>Option B — download the installer</b>: a pre-configured setup file you can copy to the host and run as administrator.</>,
          <>Re-running the installer on a machine that already has the agent upgrades it in place and restarts the service.</>,
          <>The agent knows both the office (LAN) and public address of the master and falls back between them automatically.</>,
        ]} />
        <Note>Linux service: <C>systemctl status superpower-agent</C> · Windows service: <C>Get-Service SuperPowerAgent</C></Note>

        <H id="firewall">Customer firewall</H>
        <P>Send the customer's network team this (exact address is on <a href="/settings" className="text-blue-600 hover:underline">Settings → Customer firewall</a>):</P>
        <Pre>{`Allow outbound TCP 443 from the agent host(s) to <master public IP>
Exempt this destination from SSL / deep inspection (mutual TLS)
No proxy for this destination · no inbound rules required`}</Pre>
        <List items={[
          <><b>Why the SSL-inspection exemption?</b> The agent and master authenticate each other with certificates (mutual TLS). A firewall that decrypts the traffic breaks that check, and the agent will refuse to connect — by design.</>,
          <>If the customer's compliance requires inspecting all traffic, ask for a documented exemption: the connection is outbound-only, certificate-pinned, encrypted end-to-end and fully audited on our side.</>,
        ]} />
        <P><b>If they will not exempt us — SSL-inspection mode.</b> On <b>Deploy Agent → Customer network</b>, tick <i>&quot;The customer&apos;s firewall uses SSL deep inspection&quot;</i>. The install command then:</P>
        <List items={[
          <>connects to the master&apos;s <b>inspection address</b> (e.g. <C>link.example.com</C>), which has a publicly trusted certificate, so FortiGate / Sophos / Palo Alto accept it and re-sign it with the customer&apos;s CA;</>,
          <>checks the downloaded agent against its <b>SHA-256</b>, and the master&apos;s reply against the <b>link key fingerprint</b> written into the command;</>,
          <>then the agent proves who it is — and checks the master — <b>inside</b> the connection, with keys the firewall does not have. The firewall cannot pose as either side or change a command: altered, replayed or injected messages are refused and the connection is dropped.</>,
          <><b>Visible</b> (default): their inspection can read the traffic, as compliance usually wants. <b>Encrypted</b>: they see only ciphertext. An optional <b>proxy</b> can be set too.</>,
          <>Agents already installed switch by themselves when a firewall starts inspecting (agent 1.8.0+); the Agents page then shows <i>via inspection (visible)</i>.</>,
        ]} />
        <Note>The master needs <C>--link-host</C> with a publicly trusted certificate for that name (your <C>*.example.com</C> certificate or Let&apos;s Encrypt) and a DNS record for it — see Settings → <i>SSL-inspection address</i>.</Note>

        <H id="agents">Agents page</H>
        <Table head={["Column / button", "Meaning"]} rows={[
          ["Status", "online = connected now. Offline agents keep retrying (every few seconds, up to once a minute)."],
          ["Host / IP", "Hostname, the machine's own IPs, and \"via\" the address it connects from."],
          ["Edition / version", <>Shows <b>Update to vX</b> when a newer build is on the master. Agents from 1.5.0 update themselves (each restarts once); older ones say <i>reinstall once to update</i>.</>],
          ["Live Shell / Remote Desktop", "Open a session on that agent."],
          ["Allow local stop… / Stop service", <><b>Tamper protection</b>: nobody on the host can stop or uninstall the agent unless you allow it here for a number of minutes, or stop it from the console.</>],
          ["Uninstall code", <>A one-time code (shown once) for the uninstall command on the host, e.g. <C>sudo superpower-agent uninstall --code … --remove-state</C>.</>],
          ["Remove", "Removes the agent from the console and blocks it from ever reconnecting. The software stays on the machine until uninstalled there."],
        ]} />

        <H id="terminal">Terminal</H>
        <P>Runs a single command on an agent and shows its output (like a remote &quot;run command&quot;). On Windows the command runs in PowerShell, on Linux in bash. Good for quick checks: <C>df -h</C>, <C>systemctl status splunk</C>, <C>Get-Service</C>. Interactive programs (top, vi, password prompts) need the Live Shell.</P>
        <P>The master&apos;s <b>command policy</b> (see Settings) decides what is allowed: <i>admin</i> runs everything except a small catastrophic denylist (<C>rm -rf /</C>, <C>mkfs</C>, fork bombs); <i>strict</i> asks for approval of high-risk commands.</P>

        <H id="live-shell">Live Shell & kept shells</H>
        <P>A full interactive terminal on the agent in your browser. Two kinds:</P>
        <Table head={["", "One-off shell (Connect)", "Kept shell (New kept shell)"]} rows={[
          ["Ends when", "You disconnect or close the tab", <>You click <b>End</b> (or it is idle on a lost agent for 24 h)</>],
          ["Network drop / master restart", "Ends", <>Keeps running on the agent and resumes from the exact point (agent 1.7.0+)</>],
          ["Who can use it", "You", "Anyone logged in: you, colleagues, Claude, the CLI — watch and type together"],
          ["Good for", "Quick look around", "Upgrades, long jobs, work Claude continues across chats"],
        ]} />
        <List items={[
          <><b>Join / watch</b> opens a kept shell — including ones Claude opened — so you can watch it live or take over. <b>Leave (keeps running)</b> just closes your view.</>,
          <>An amber dot means the agent is offline: the shell is kept and resumes when the agent reconnects.</>,
          <><b>Previous sessions</b> lists earlier shells with their saved transcripts.</>,
        ]} />
        <Note tone="warn">Restarting or updating the <b>agent</b> ends its shells. For multi-hour jobs run the job under <C>nohup</C>, <C>tmux</C> or <C>screen</C> with a log file — see <a href="#long-jobs" className="underline">Long upgrades</a>.</Note>

        <H id="desktop">Remote Desktop</H>
        <P>View and control the screen of agents installed with the <b>CLI + Remote Desktop</b> edition. Use <b>Ctrl+Alt+Del</b> and <b>Full screen</b> in the toolbar. Sessions are logged like shells.</P>

        <H id="claude-console">Claude Code (console)</H>
        <P>Chat with Claude inside the console. Claude can run commands on connected agents (under the command policy) and explains what it finds. Chats are saved on the left and continue where you stopped.</P>
        <P>Set the engine on <a href="/settings" className="text-blue-600 hover:underline">Settings → Claude AI engine</a>: <b>Claude Code</b> (the Claude Code CLI already logged in on the master — your subscription) or an <b>Anthropic API key</b> (billed per token).</P>

        <H id="claude-terminal">Claude Code in your terminal</H>
        <P>For real troubleshooting work, run Claude Code on your own PC and let it work on agents through this master. It uses <b>kept shells</b>, so the work survives the chat ending, context being summarized, network drops and master restarts.</P>
        <P><b>One-time setup</b> (copy-ready commands with this server&apos;s address are on <a href="/settings" className="text-blue-600 hover:underline">Settings</a>):</P>
        <Pre>{`superpower.exe login https://<console address>:9443 --pin sha256//...
claude mcp add --scope user superpower -- <path>\\superpower.exe mcp`}</Pre>
        <P>Then start <C>claude</C> and talk normally:</P>
        <Pre>{`open a kept shell called acme-siem-upgrade on collector and check disk, services and versions
...
(next day, new chat)
continue the acme-siem-upgrade shell and check how the upgrade went`}</Pre>
        <Table head={["Claude tool", "What it does"]} rows={[
          [<C key="1">list_agents</C>, "Agents with status, host, IP and org."],
          [<C key="2">shell_list</C>, "Open kept shells — Claude checks this first to continue earlier work."],
          [<C key="3">shell_open</C>, "Start a kept shell by name, or reuse the open one with that name (returns recent history)."],
          [<C key="4">shell_run</C>, "Type a command and wait for its output (stops waiting when output goes quiet)."],
          [<C key="5">shell_keys</C>, "Send keys such as Ctrl+C, answers to prompts, q for pagers."],
          [<C key="6">shell_read / shell_history</C>, "New output since last read; search or tail the whole saved transcript."],
          [<C key="7">run_command</C>, "One-off command without a shell."],
          [<C key="8">shell_close</C>, "End a kept shell when the job is done."],
        ]} />
        <Note>Everything Claude does runs under <b>your</b> login and is audited. Watch it any time on Live Shell → Kept shells → Join / watch, or with <C>superpower attach &lt;name&gt;</C>.</Note>

        <H id="long-jobs">Long upgrades (SIEM / SOAR)</H>
        <Steps items={[
          <>Use one kept shell per job with a clear name, e.g. <C>acme-fsm-upgrade</C>. Mention the name in each new chat.</>,
          <>Before starting: check disk space, backups/snapshots, service health and versions, and save the output (<C>tee pre-checks.log</C>).</>,
          <>Run anything longer than a few minutes so it survives an agent restart:
            <Pre>{`nohup ./upgrade.sh > /root/upgrade.log 2>&1 &
tail -f /root/upgrade.log        # Ctrl+C stops only the tail
# or:  tmux new -s upgrade   …   (reattach: tmux attach -t upgrade)`}</Pre></>,
          <>Do not update or restart the agent during an upgrade.</>,
          <>When finished, verify services, save a summary, and <b>End</b> the shell.</>,
        ]} />

        <H id="cli">superpower CLI reference</H>
        <Table head={["Command", "What it does"]} rows={[
          [<C key="1">superpower login &lt;url&gt; [--user u] [--pin p]</C>, "Sign in (7 days). The pin checks it is really this master."],
          [<C key="2">superpower agents [filter]</C>, "List agents."],
          [<C key="3">superpower exec &lt;agent&gt; &lt;cmd…&gt;</C>, "Run one command and print the output."],
          [<C key="4">superpower shell &lt;agent&gt;</C>, "One-off interactive shell (Ctrl+] to leave)."],
          [<C key="5">superpower shell --keep &lt;name&gt; &lt;agent&gt;</C>, "Start or continue a kept shell."],
          [<C key="6">superpower shells [--all]</C>, "List kept shells (yours, Claude's, colleagues')."],
          [<C key="7">superpower attach &lt;id|name&gt;</C>, "Join a kept shell, e.g. to watch Claude."],
          [<C key="8">superpower close &lt;id|name&gt;</C>, "End a kept shell."],
          [<C key="9">superpower mcp</C>, "MCP server for Claude Code (used by claude mcp add)."],
          [<C key="10">superpower logout</C>, "Sign out on this PC."],
        ]} />
        <P><C>&lt;agent&gt;</C> is an agent ID (AGT-…) or a hostname.</P>

        <H id="audit">Audit & recordings</H>
        <P>The <a href="/audit" className="text-blue-600 hover:underline">Audit</a> page answers &quot;who did what, when, from where&quot; for security reviews:</P>
        <List items={[
          <><b>Activity</b> — every login (with IP and browser / CLI / Claude), command with its text, shell and desktop session, clipboard use, agent change (update, pause, remove, restore), code minted, setting changed. Filter by user, agent, type, text or dates; <b>Export CSV</b> for reports.</>,
          <><b>Sessions &amp; recordings</b> — each live shell with its full transcript, and each Remote Desktop session with a <b>screen recording</b> (a screenshot every 3 s while the screen changes, kept 90 days) you can play back at 1–16×, plus counts of clicks, keys and clipboard uses. Key presses are counted, never recorded (they can be passwords).</>,
          <><b>Who is connected</b> — everyone logged in right now: user, IP, browser or tool, last activity. <b>Sign out</b> ends a login immediately.</>,
        ]} />
        <P>Audit records are stored in <C>data/audit/</C> on the master (one file per month, append-only), recordings in <C>data/recordings/</C>.</P>

        <H id="logs">Logs</H>
        <P>The <a href="/logs" className="text-blue-600 hover:underline">Logs</a> page shows the master&apos;s own log, newest at the bottom, refreshed every few seconds. Use the presets: <b>Problems</b> (errors, refused or expired certificates, timeouts), <b>Agents</b> (connect, disconnect, enrol, certificate renewal, updates) and <b>Audit</b> (logins and who did what), or type any text such as an agent ID or IP.</P>
        <List items={[
          <><C>agent connected / disconnected</C> — an agent came online or dropped.</>,
          <><C>refused AGT-… removed in the console</C> — a removed agent is still installed on that machine; uninstall it there.</>,
          <><C>TLS handshake error … unknown certificate</C> — usually a browser or scanner, not an agent; harmless unless an agent is offline at the same time.</>,
          <><C>sent a renewed certificate</C> — normal, agents get a new certificate before the old one runs out.</>,
        ]} />
        <P>The file itself is <C>data/logs/master.log</C> on the master (rotated at 20 MB).</P>

        <H id="security">Security & audit</H>
        <List items={[
          <>Agents connect out with mutual TLS: each has its own certificate; the master can disconnect or remove it at any time.</>,
          <>Console and CLI logins last 7 days and survive master restarts. Change your password on <a href="/account" className="text-blue-600 hover:underline">Change password</a> — it signs you out everywhere.</>,
          <>Every command, shell and desktop session is recorded with who ran it; shell transcripts are kept on the master.</>,
          <><b>Sensitive actions need your approval password</b> — a second password, different from your login (set it on <a href="/account" className="text-blue-600 hover:underline">Account &amp; passwords</a>): removing, restoring, updating or decommissioning agents, install and uninstall codes, deleting organizations or groups, tamper protection and pause, signing someone out, Claude settings. In the browser one confirmation lasts 5 minutes; from the superpower CLI it is asked for every action. Commands, shells and Remote Desktop do not ask.</>,
          <><b>Claude can never do sensitive actions</b>: through the MCP tool they are refused, and the CLI login it uses never gets an unlock — so Claude cannot get an uninstall code or remove an agent.</>,
          <><b>Commands cannot switch the agent off</b>: Terminal or Claude commands that stop, disable, change or remove the SuperPower agent itself are refused. On Windows (agent 1.8.1+) the service, its registry key and program folder are locked, a watchdog undoes changes, and every attempt is shown in Audit as <i>agent tamper attempt</i>.</>,
          <>Never share passwords or install tokens in chat or tickets. Give Claude access only through <C>superpower login</C>, which you run yourself.</>,
        ]} />

        <H id="server">Server: start, stop, update</H>
        <P>The master runs on the master host in <C>C:\superpower</C>. Everything — this console, the agents&apos; connection, installers and agent downloads — is this one program, <C>dist\master.exe</C>.</P>
        <h3 className="font-semibold">Start</h3>
        <Steps items={[
          <>Open the folder and double-click <C>start-master.cmd</C> (or run it from a Command Prompt). It starts the master with the right settings for <C>superpower.example.com</C>.</>,
          <><b>Keep that window open</b> — closing it stops the server. Agents keep retrying and reconnect by themselves within a minute of the server coming back; kept shells resume.</>,
          <>Check it: open <C>https://192.168.1.100:9443</C> (office LAN) — or on the master PC run <C>curl.exe -k https://localhost/healthz</C>, which answers <C>{"{"}&quot;ok&quot;:true{"}"}</C>.</>,
        ]} />
        <Note>Start automatically after a reboot (optional, run once in an <b>Administrator</b> Command Prompt):<br />
          <C>schtasks /Create /TN &quot;SuperPower master&quot; /TR &quot;C:\superpower\start-master.cmd&quot; /SC ONSTART /RU SYSTEM /RL HIGHEST</C><br />
          Remove it with <C>schtasks /Delete /TN &quot;SuperPower master&quot;</C>.</Note>
        <h3 className="font-semibold">Stop / restart</h3>
        <List items={[
          <>Close the <C>start-master.cmd</C> window (or press Ctrl+C in it), or in PowerShell: <C>Stop-Process -Name master</C>.</>,
          <>Restart = stop, then start again. Logins (7 days), agents, audit and recordings are all kept on disk, so nobody has to log in again.</>,
        ]} />
        <h3 className="font-semibold">Update the master</h3>
        <Pre>{`cd C:\superpower
go build -o dist\master.new.exe ./master/cmd/master      # 1. build the new version
copy /Y dist\master.exe dist\master.exe.bak            # 2. keep the old one
cd gui && npm run build && cd ..                         # 3. only if the console (GUI) changed
# 4. stop the master, then:
move /Y dist\master.new.exe dist\master.exe
start-master.cmd                                          # 5. start again`}</Pre>
        <P>To go back, stop the master, copy the <C>.bak</C> file over <C>dist\master.exe</C> and start again. Agents are updated separately (Agents page → Update, or <C>superpower update --all</C>).</P>
        <h3 className="font-semibold">Ports</h3>
        <Table head={["Port", "Used for", "Open to"]} rows={[
          [<C key="a">443</C>, "Agents (connection, enroll), installers, short install links /i/…, agent downloads", "Internet (FortiGate forward to this PC)"],
          [<C key="b">9443</C>, "This console and the API (browser, superpower CLI, Claude)", "Office LAN / VPN only"],
          [<C key="c">8443</C>, "Old agents enrolled before the move to 443", "Internet, until no old agents are left"],
          [<C key="d">8080</C>, "Plain HTTP install routes for very old agents", "LAN only"],
        ]} />
        <h3 className="font-semibold">What start-master.cmd sets</h3>
        <Table head={["Setting", "Meaning"]} rows={[
          [<C key="1">--public-url / --gateway-url</C>, <>The address agents and installers use: <C>superpower.example.com</C>.</>],
          [<C key="2">--tls-hosts</C>, "Extra names/IPs on the SuperPower certificate (public name and public IP)."],
          [<C key="3">--gui-cert / --gui-key</C>, <>The <C>*.example.com</C> certificate for the console (in <C>pki\public</C>).</>],
          [<C key="4">--link-host / --link-cert / --link-key</C>, "The SSL-inspection-proof secure link, using the *.example.com certificate."],
          [<C key="5">--link-cert-names</C>, <>Names on port 443 that present the public certificate. Step 2 of the one-domain switch changes it to <C>superpower.example.com</C> (after all agents run 1.8.2).</>],
          [<C key="6">--link-privacy encrypted</C>, "Agent traffic on the link is encrypted end to end (customer inspection cannot read it)."],
        ]} />
        <h3 className="font-semibold">Important files (back up <C>data</C> and <C>pki</C>)</h3>
        <Table head={["Path", "What it holds"]} rows={[
          [<C key="1">data\</C>, "Users, logins, agents, organizations, audit log, session recordings, kept-shell transcripts."],
          [<C key="2">data\logs\master.log</C>, "The server log (also on the Logs page). Rotates at 20 MB."],
          [<C key="3">pki\out\</C>, <>The SuperPower CA and the link signing key. <b>Secret</b> — whoever has it can impersonate the master.</>],
          [<C key="4">pki\public\</C>, <>The <C>*.example.com</C> certificate and key. <b>Renew before it expires</b>, replace the files, restart.</>],
          [<C key="5">dist\</C>, "master.exe, the agent builds and superpower CLI builds that hosts download (with SHA256SUMS.txt)."],
          [<C key="6">gui\out\</C>, "This console (built with npm run build)."],
        ]} />
        <h3 className="font-semibold">Passwords on the master PC</h3>
        <List items={[
          <>First start ever: the <C>admin</C> password is written to <C>data\initial-admin-password.txt</C> — sign in, change it, delete the file.</>,
          <>New approval password for a user: <C>dist\master.exe new-approval-password admin</C> (writes a random one to <C>data\approval-password-admin.txt</C> — read it, save it in your password manager, delete the file). Only possible on the master PC itself.</>,
          <>Clear a user&apos;s approval password: <C>dist\master.exe reset-approval-password &lt;user&gt;</C>.</>,
        ]} />

        <H id="troubleshooting">Troubleshooting</H>
        <Table head={["Problem", "What to check"]} rows={[
          ["Agent installed but not online", <>Restart the service (<C>sudo systemctl restart superpower-agent</C> / <C>Restart-Service SuperPowerAgent</C>) and check the customer firewall: outbound 443 to the master, no SSL inspection, no proxy.</>],
          ["Agent shows an old version", "Click Update to vX on the Agents page, or re-run the installer on the host."],
          ["Kept shell shows amber / \"agent offline, kept\"", "The agent lost its connection. The shell resumes by itself when it reconnects; nothing to do."],
          ["Kept shell disappeared", "The agent was restarted or updated (shells end then). Check the transcript under Previous sessions; use nohup/tmux next time."],
          ["Claude says it is not logged in", <>The 7-day login expired: run <C>superpower login</C> again.</>],
          ["Can't stop or uninstall the agent on the host", "Tamper protection: use Allow local stop… or Stop service on the Agents page, or an Uninstall code."],
          ["Removed an agent by mistake", "It cannot reconnect with its old identity. Reinstall it with a fresh install command."],
          ["Console does not open / all agents offline", <>The master is not running: start <C>start-master.cmd</C> (see <a href="#server" className="text-blue-600 hover:underline">Server</a>). If it closes at once, read the last lines of <C>data\logs\master.log</C> — usually another program already uses port 443 or 9443.</>],
        ]} />
      </main>
    </div>
  );
}
