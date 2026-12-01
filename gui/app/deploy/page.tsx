// Deploy Agent — pick the OS, the organization and the group (and, on Windows,
// the edition); get a command to copy or a file to download. Either way the new
// agent enrolls straight into that organization and group.
"use client";

import { useEffect, useState } from "react";
import { api, type DeployInfo, type Org } from "../../lib/api";

type OS = "windows" | "linux" | "macos";

const OSES: { id: OS; label: string; file: string }[] = [
  { id: "windows", label: "Windows", file: ".exe installer" },
  { id: "linux", label: "Linux", file: ".sh installer" },
  { id: "macos", label: "macOS", file: ".sh installer" },
];

export default function DeployPage() {
  const [orgs, setOrgs] = useState<Org[]>([]);
  const [os, setOs] = useState<OS>("windows");
  const [orgId, setOrgId] = useState("");
  const [groupId, setGroupId] = useState("GRP-DEFAULT");
  const [mode, setMode] = useState<"cli" | "desktop">("cli");
  const [info, setInfo] = useState<DeployInfo | null>(null);
  const [newGroup, setNewGroup] = useState("");
  const [error, setError] = useState("");
  const [copied, setCopied] = useState(false);
  // SSL deep inspection at the customer: install through the inspection-compatible address.
  const [inspection, setInspection] = useState(true); // universal installer (default)
  const [privacy, setPrivacy] = useState<"visible" | "encrypted">("encrypted");
  const [universalOff, setUniversalOff] = useState("");
  const [proxy, setProxy] = useState("");

  const loadOrgs = () => api.listOrgs().then((o) => {
    setOrgs(o);
    setOrgId((cur) => cur || o[0]?.org_id || "");
    return o;
  });
  useEffect(() => { loadOrgs().catch((e) => setError(String(e))); }, []);

  const org = orgs.find((o) => o.org_id === orgId);
  useEffect(() => { // keep the group valid for the selected org
    if (org && !org.groups.some((g) => g.id === groupId)) setGroupId("GRP-DEFAULT");
  }, [orgId, orgs]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    setInfo(null);
    if (!orgId || !groupId) return;
    setError("");
    api.deployInfo(orgId, groupId, os, mode, inspection ? { privacy, proxy: proxy.trim() } : undefined)
      .then(setInfo).catch((e) => {
        const m = e instanceof Error ? e.message : String(e);
        if (inspection && m.includes("universal installer is not active")) { setUniversalOff(m); setInspection(false); return; }
        setError(m);
      });
  }, [os, orgId, groupId, mode, inspection, privacy, proxy]);

  async function addGroup() {
    const n = newGroup.trim();
    if (!n || !orgId) return;
    try {
      const g = await api.createGroup(orgId, n);
      setNewGroup("");
      await loadOrgs();
      setGroupId(g.id);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  function copy(text: string) {
    navigator.clipboard?.writeText(text).then(() => { setCopied(true); setTimeout(() => setCopied(false), 1500); });
  }

  return (
    <main className="p-6 max-w-4xl space-y-6">
      <div>
        <h1 className="text-2xl font-semibold">Deploy Agent</h1>
        <p className="text-sm text-gray-600">
          Choose where the agent should go. The installer carries the organization and group, so the computer
          shows up there automatically after install.
        </p>
      </div>

      {error && <p className="rounded bg-red-50 p-3 text-sm text-red-700" onClick={() => setError("")}>{error}</p>}

      <Step n={1} title="Operating system">
        <div className="grid grid-cols-3 gap-3">
          {OSES.map((o) => (
            <button key={o.id} onClick={() => setOs(o.id)}
              className={`rounded-lg border p-4 text-left ${os === o.id ? "to-nav-active border-blue-400" : "hover:bg-gray-50"}`}>
              <div className="font-medium">{o.label}</div>
              <div className="text-xs text-gray-500">command or {o.file}</div>
            </button>
          ))}
        </div>
      </Step>

      <Step n={2} title="Organization and group">
        {orgs.length === 0 ? (
          <p className="text-sm text-gray-500">No organizations yet — create one on the <a className="underline" href="/organizations">Organizations</a> page.</p>
        ) : (
          <div className="grid grid-cols-2 gap-3">
            <label className="text-sm">
              <span className="text-gray-600">Organization</span>
              <select className="mt-1 w-full rounded border px-3 py-2" value={orgId} onChange={(e) => setOrgId(e.target.value)}>
                {orgs.map((o) => <option key={o.org_id} value={o.org_id}>{o.name}</option>)}
              </select>
            </label>
            <label className="text-sm">
              <span className="text-gray-600">Group</span>
              <select className="mt-1 w-full rounded border px-3 py-2" value={groupId} onChange={(e) => setGroupId(e.target.value)}>
                {(org?.groups ?? []).map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
              </select>
            </label>
            <div className="col-span-2 flex gap-2">
              <input className="flex-1 rounded border px-3 py-1.5 text-sm" placeholder="New group name (e.g. Web servers, Finance PCs)"
                value={newGroup} onChange={(e) => setNewGroup(e.target.value)} onKeyDown={(e) => e.key === "Enter" && addGroup()} />
              <button onClick={addGroup} className="rounded border px-3 text-sm">Add group</button>
            </div>
          </div>
        )}
      </Step>

      {os === "windows" && (
        <Step n={3} title="Edition">
          <div className="grid grid-cols-2 gap-3">
            {([["cli", "CLI", "Commands and live shell"], ["desktop", "CLI + Remote Desktop", "Also view and control the screen"]] as const).map(([id, label, desc]) => (
              <button key={id} onClick={() => setMode(id)}
                className={`rounded-lg border p-3 text-left ${mode === id ? "to-nav-active border-blue-400" : "hover:bg-gray-50"}`}>
                <div className="font-medium">{label}</div>
                <div className="text-xs text-gray-500">{desc}</div>
              </button>
            ))}
          </div>
        </Step>
      )}

      <Step n={os === "windows" ? 4 : 3} title="Customer network">
        <div className="space-y-3 rounded-lg border p-4 text-sm">
          <label className="flex items-start gap-2">
            <input type="checkbox" className="mt-1" checked={inspection} disabled={!!universalOff} onChange={(e) => setInspection(e.target.checked)} />
            <span>
              <b>Universal installer (recommended)</b> — one command for every network: with or without SSL deep inspection
              (FortiGate, Sophos, Palo Alto, Check Point …), with or without a proxy.
              <span className="block text-xs text-gray-500">
                The agent proves itself and checks the master inside the connection, and the traffic is encrypted end to end, so a
                firewall cannot read it, pose as either side or change commands. Untick only for the classic installer (office LAN).
              </span>
              {universalOff && <span className="mt-1 block text-xs text-amber-600">{universalOff}</span>}
            </span>
          </label>
          {inspection && (
            <div className="grid gap-3 md:grid-cols-2">
              <label className="block">
                <span className="text-xs uppercase text-gray-500">Traffic</span>
                <select value={privacy} onChange={(e) => setPrivacy(e.target.value as "visible" | "encrypted")} className="mt-1 w-full rounded border px-3 py-2">
                  <option value="encrypted">Encrypted (default) — a firewall sees only ciphertext</option>
                  <option value="visible">Visible — their inspection can read it, nobody can alter it (only if their compliance requires it)</option>
                </select>
              </label>
              <label className="block">
                <span className="text-xs uppercase text-gray-500">Proxy (optional)</span>
                <input value={proxy} onChange={(e) => setProxy(e.target.value)} placeholder="http://proxy.customer.local:8080"
                  className="mt-1 w-full rounded border px-3 py-2 font-mono text-xs" />
              </label>
              {info?.link_pin && (
                <div className="text-xs text-gray-500 md:col-span-2">
                  Master link key fingerprint (built into the command): <span className="font-mono">{info.link_pin}</span>
                </div>
              )}
            </div>
          )}
        </div>
      </Step>

      {info && (
        <Step n={os === "windows" ? 5 : 4} title={`Install into ${info.org} › ${info.group}`}>
          <div className="grid gap-4 md:grid-cols-2">
            <div className="rounded-lg border p-4 space-y-2">
              <div className="font-medium">Option A — copy the command</div>
              <div className="text-xs text-gray-500">{info.command_where}</div>
              {info.command_label && <div className="text-xs font-medium text-gray-700">{info.command_label}</div>}
              <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-all rounded bg-gray-900 p-2 text-xs text-gray-100">{info.command}</pre>
              <button onClick={() => copy(info.command)} className="rounded bg-blue-600 px-4 py-2 text-sm text-white">
                {copied ? "Copied" : "Copy command"}
              </button>
              {info.command_alts?.map((a) => (
                <div key={a.label} className="space-y-1 pt-1">
                  <div className="text-xs font-medium text-gray-700">{a.label}</div>
                  <pre className="overflow-auto whitespace-pre-wrap break-all rounded bg-gray-900 p-2 text-xs text-gray-100">{a.command}</pre>
                  <button onClick={() => copy(a.command)} className="rounded border px-3 py-1 text-xs">Copy</button>
                </div>
              ))}
              {info.command_full && (
                <details className="text-xs text-gray-500">
                  <summary className="cursor-pointer">Full command (same installer, no short link)</summary>
                  <pre className="mt-1 max-h-40 overflow-auto whitespace-pre-wrap break-all rounded bg-gray-100 p-2 text-gray-700">{info.command_full}</pre>
                </details>
              )}
            </div>
            <div className="rounded-lg border p-4 space-y-2">
              <div className="font-medium">Option B — download the installer</div>
              {info.download_url && (
                <a href={info.download_url} className="inline-block rounded bg-blue-600 px-4 py-2 text-sm text-white">
                  Download {info.download_name}
                </a>
              )}
              <ol className="list-decimal space-y-1 pl-5 text-xs text-gray-600">
                {info.download_steps.map((s) => <li key={s}>{s}</li>)}
              </ol>
            </div>
          </div>
          <p className="mt-2 text-xs text-gray-500">
            The command and the file contain this organization&apos;s install token — share them only with people
            allowed to add computers. Agents use only outbound port 443 to the master, and work both inside the
            office and over the internet: the installer and the agent use whichever master address answers.
          </p>
        </Step>
      )}
    </main>
  );
}

function Step({ n, title, children }: { n: number; title: string; children: React.ReactNode }) {
  return (
    <section className="space-y-2">
      <h2 className="text-sm font-semibold uppercase tracking-wide text-gray-500">{n}. {title}</h2>
      {children}
    </section>
  );
}
