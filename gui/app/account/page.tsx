// Change the signed-in operator's password. The master ends all of the
// operator's sessions afterwards, so they sign in again with the new password.
"use client";

import { useEffect, useState, type FormEvent } from "react";
import { api, setToken } from "../../lib/api";

export default function AccountPage() {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError("");
    if (next.length < 12) { setError("New password must be at least 12 characters."); return; }
    if (next !== confirm) { setError("New passwords do not match."); return; }
    setBusy(true);
    try {
      await api.changePassword(current, next);
      setToken(null);
      window.location.href = "/login";
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not change password");
      setBusy(false);
    }
  };

  return (
    <main className="p-6 space-y-6">
      <h1 className="text-2xl font-semibold">Account</h1>
      <h2 className="text-lg font-medium">Login password</h2>
      <form onSubmit={submit} className="max-w-md space-y-4 rounded-lg border bg-white p-6 shadow-sm">
        {[
          { label: "Current password", value: current, set: setCurrent, ac: "current-password" },
          { label: "New password (12+ characters)", value: next, set: setNext, ac: "new-password" },
          { label: "Confirm new password", value: confirm, set: setConfirm, ac: "new-password" },
        ].map((f) => (
          <label key={f.label} className="block text-sm">
            <span className="text-gray-500">{f.label}</span>
            <input
              className="mt-1 w-full border px-3 py-2"
              type="password"
              autoComplete={f.ac}
              value={f.value}
              onChange={(e) => f.set(e.target.value)}
              required
            />
          </label>
        ))}
        {error && <div className="rounded border border-red-300 bg-red-50 px-3 py-2 text-sm text-red-700">{error}</div>}
        <button type="submit" disabled={busy} className="bg-blue-600 px-4 py-2 font-semibold text-white">
          {busy ? "Saving…" : "Change password"}
        </button>
        <p className="text-xs text-gray-500">You will be signed out everywhere and asked to sign in again.</p>
      </form>
      <ApprovalSection />
    </main>
  );
}

// ApprovalSection sets the separate approval password that confirms sensitive
// actions (remove / restore / update agents, codes, deleting orgs …).
function ApprovalSection() {
  const [isSet, setIsSet] = useState<boolean | null>(null);
  const [login, setLogin] = useState("");
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [again, setAgain] = useState("");
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => { api.me().then((m) => setIsSet(!!m.approval_set)).catch(() => {}); }, []);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setErr(""); setMsg("");
    if (next.length < 8) { setErr("Approval password must be at least 8 characters."); return; }
    if (next !== again) { setErr("The new approval passwords do not match."); return; }
    if (next === login) { setErr("Use a different password from your login password."); return; }
    setBusy(true);
    try {
      await api.setApprovalPassword(login, current, next);
      setMsg(isSet ? "Approval password changed." : "Approval password set. Sensitive actions now ask for it.");
      setIsSet(true); setLogin(""); setCurrent(""); setNext(""); setAgain("");
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : String(e2));
    } finally { setBusy(false); }
  };

  const fields = [
    { label: "Login password", value: login, set: setLogin, ac: "current-password", show: true },
    { label: "Current approval password", value: current, set: setCurrent, ac: "off", show: !!isSet },
    { label: "New approval password (8+ characters, not your login password)", value: next, set: setNext, ac: "new-password", show: true },
    { label: "Confirm new approval password", value: again, set: setAgain, ac: "new-password", show: true },
  ];
  return (
    <section className="max-w-md space-y-3">
      <h2 className="text-lg font-medium">Approval password</h2>
      <p className="text-sm text-gray-500">
        A second password, asked before sensitive actions: removing, restoring or updating agents, install and uninstall codes,
        deleting organizations or groups, tamper protection and pause, signing someone out, Claude settings. With it, a stolen login
        password alone is not enough.{" "}
        <span className={isSet ? "text-green-600" : "text-amber-600"}>{isSet === null ? "" : isSet ? "● set" : "● not set — your login password is used"}</span>
      </p>
      <form onSubmit={submit} className="space-y-4 rounded-lg border bg-white p-6 shadow-sm">
        {fields.filter((f) => f.show).map((f) => (
          <label key={f.label} className="block text-sm">
            <span className="text-gray-500">{f.label}</span>
            <input className="mt-1 w-full border px-3 py-2" type="password" autoComplete={f.ac} value={f.value}
              onChange={(e) => f.set(e.target.value)} required />
          </label>
        ))}
        {err && <div className="rounded border border-red-300 bg-red-50 px-3 py-2 text-sm text-red-700">{err}</div>}
        {msg && <div className="rounded bg-green-50 px-3 py-2 text-sm text-green-700">{msg}</div>}
        <button type="submit" disabled={busy} className="bg-blue-600 px-4 py-2 font-semibold text-white">
          {busy ? "Saving…" : isSet ? "Change approval password" : "Set approval password"}
        </button>
        <p className="text-xs text-gray-500">
          Forgotten? It can only be cleared on the master machine: stop the master, run{" "}
          <code className="rounded bg-gray-100 px-1">master.exe reset-approval-password admin</code> in its folder, start it again.
        </p>
      </form>
    </section>
  );
}
