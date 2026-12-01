// Agents -> Enroll: generate a one-time INSTALL CODE for a site. The operator runs
// the installer on the host and enters this code; the Master verifies it (single-use,
// scoped, expiring) and issues the agent's mTLS certificate. See docs/08, docs/34.
"use client";

import { useState } from "react";
import { api, type EnrollCode } from "../../../lib/api";

export default function EnrollPage() {
  const [customer, setCustomer] = useState("CUSTOMER-ACME");
  const [site, setSite] = useState("SITE-ACME-DELHI");
  const [server, setServer] = useState("https://master.example.com");
  const [result, setResult] = useState<EnrollCode | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function generate() {
    setBusy(true); setError(""); setResult(null);
    try {
      setResult(await api.generateInstallCode(customer, site));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="p-6 max-w-2xl space-y-6">
      <h1 className="text-2xl font-semibold">Enroll an Agent</h1>
      <p className="text-sm text-gray-600">
        Generate a one-time <strong>install code</strong>. It is single-use, scoped to the
        chosen customer/site, and expires in 1 hour.
      </p>

      <div className="space-y-3">
        <Field label="Customer ID" value={customer} onChange={setCustomer} />
        <Field label="Site ID" value={site} onChange={setSite} />
        <Field label="Master server URL" value={server} onChange={setServer} />
        <button
          onClick={generate}
          disabled={busy}
          className="rounded bg-blue-600 px-4 py-2 text-white disabled:opacity-50"
        >
          {busy ? "Generating…" : "Generate install code"}
        </button>
      </div>

      {error && <p className="rounded bg-red-50 p-3 text-sm text-red-700">{error}</p>}

      {result && (
        <div className="space-y-4 rounded-lg border bg-white p-4">
          <div>
            <div className="text-xs uppercase text-gray-500">Install code (shown once)</div>
            <div className="mt-1 font-mono text-2xl tracking-widest">{result.code}</div>
            <div className="text-xs text-gray-500">
              expires {new Date(result.expires_at).toLocaleString()} · {result.customer_id} / {result.site_id}
            </div>
          </div>
          <div>
            <div className="text-xs uppercase text-gray-500">Install on the host</div>
            <pre className="mt-1 overflow-x-auto rounded bg-gray-900 p-3 text-xs text-gray-100">
{`# Windows (Administrator prompt) — edition: --mode cli | desktop
superpower-agent.exe install --server ${server} --code ${result.code} --pin <key pin> --mode desktop

# Linux / macOS (CLI edition)
sudo superpower-agent enroll --server ${server} --code ${result.code} --mode cli
sudo systemctl enable --now superpower-agent   # macOS: launchctl bootstrap com.superpower.agent.plist`}
            </pre>
          </div>
        </div>
      )}
    </main>
  );
}

function Field({ label, value, onChange }: { label: string; value: string; onChange: (v: string) => void }) {
  return (
    <label className="block">
      <span className="text-sm text-gray-700">{label}</span>
      <input
        className="mt-1 w-full rounded border px-3 py-2 text-sm"
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
    </label>
  );
}
