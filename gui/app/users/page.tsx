// Users (admins only): operators and admins. Each user has a login password and
// a separate approval password that confirms sensitive actions (remove, restore,
// update, decommission …). Creating, deleting and resetting users needs the
// admin's own approval password.
"use client";

import { useEffect, useState, type FormEvent } from "react";
import { api, type UserInfo } from "../../lib/api";

export default function UsersPage() {
  const [users, setUsers] = useState<UserInfo[]>([]);
  const [me, setMe] = useState("");
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");
  const [form, setForm] = useState({ username: "", role: "operator", password: "", approval: "" });

  const load = () => api.listUsers().then(setUsers).catch((e) => setErr(e instanceof Error ? e.message : String(e)));
  useEffect(() => { load(); api.me().then((m) => setMe(m.username)).catch(() => {}); }, []);

  const run = async (f: () => Promise<unknown>, ok: string) => {
    setErr(""); setMsg("");
    try { await f(); setMsg(ok); await load(); }
    catch (e) { setErr(e instanceof Error ? e.message : String(e)); }
  };

  const create = (e: FormEvent) => {
    e.preventDefault();
    if (form.password.length < 12) { setErr("Login password must be at least 12 characters."); return; }
    if (form.approval.length < 8) { setErr("Approval password must be at least 8 characters."); return; }
    if (form.approval === form.password) { setErr("The approval password must be different from the login password."); return; }
    run(() => api.createUser(form.username.trim().toLowerCase(), form.role, form.password, form.approval), `User ${form.username} created.`)
      .then(() => setForm({ username: "", role: "operator", password: "", approval: "" }));
  };

  return (
    <main className="max-w-4xl space-y-6 p-6">
      <div>
        <h1 className="text-2xl font-semibold">Users</h1>
        <p className="mt-1 text-sm text-gray-500">
          Everyone signs in with their own name. Sensitive actions — removing, restoring, updating or decommissioning agents,
          deleting organizations, pause and tamper protection — ask for that person&apos;s <b>approval password</b>, which is
          different from their login password. Operators can do all day-to-day work; admins also manage users and Claude settings.
        </p>
      </div>
      {err && <div className="rounded border border-red-300 bg-red-50 px-3 py-2 text-sm text-red-700">{err}</div>}
      {msg && <div className="rounded bg-green-50 px-3 py-2 text-sm text-green-700">{msg}</div>}

      <table className="w-full rounded border bg-white text-sm">
        <thead className="bg-gray-50 text-left text-xs uppercase text-gray-500">
          <tr><th className="p-3">User</th><th className="p-3">Role</th><th className="p-3">Approval password</th><th className="p-3">Logged in</th><th className="p-3">Created</th><th className="p-3"></th></tr>
        </thead>
        <tbody className="divide-y">
          {users.map((u) => (
            <tr key={u.username}>
              <td className="p-3 font-medium">{u.username}{u.username === me && <span className="ml-2 text-xs text-green-600">(you)</span>}</td>
              <td className="p-3">{u.role}</td>
              <td className="p-3">{u.approval_set ? <span className="text-green-600">set</span> : <span className="text-amber-600">not set — cannot do sensitive actions</span>}</td>
              <td className="p-3">{u.sessions ? `${u.sessions} login(s)` : "—"}</td>
              <td className="p-3 text-xs text-gray-500">{u.created_at && !u.created_at.startsWith("0001") ? new Date(u.created_at).toLocaleDateString() : ""}</td>
              <td className="space-x-2 whitespace-nowrap p-3 text-right">
                {u.username !== me && (
                  <>
                    <button className="rounded border px-2 py-0.5 text-xs" onClick={() => {
                      const pw = prompt(`New login password for ${u.username} (12+ characters). Their logins end.`);
                      if (pw) run(() => api.resetUserPassword(u.username, pw), `Login password of ${u.username} changed.`);
                    }}>Set login password</button>
                    <button className="rounded border px-2 py-0.5 text-xs" onClick={() => {
                      if (confirm(`Clear the approval password of ${u.username}? They must set a new one (Account page) before any sensitive action.`))
                        run(() => api.resetUserApproval(u.username), `Approval password of ${u.username} cleared.`);
                    }}>Clear approval password</button>
                    <button className="rounded border border-red-300 px-2 py-0.5 text-xs text-red-700" onClick={() => {
                      if (confirm(`Delete user ${u.username}? Their logins end immediately.`)) run(() => api.deleteUser(u.username), `User ${u.username} deleted.`);
                    }}>Delete</button>
                  </>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>

      <form onSubmit={create} className="space-y-3 rounded-lg border bg-white p-5">
        <h2 className="text-lg font-medium">Add a user</h2>
        <div className="grid gap-3 md:grid-cols-2">
          <label className="block text-sm"><span className="text-gray-500">Username</span>
            <input className="mt-1 w-full rounded border px-3 py-2" value={form.username} placeholder="e.g. alice"
              onChange={(e) => setForm({ ...form, username: e.target.value })} required /></label>
          <label className="block text-sm"><span className="text-gray-500">Role</span>
            <select className="mt-1 w-full rounded border px-3 py-2" value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
              <option value="operator">Operator — troubleshooting + sensitive actions with approval</option>
              <option value="admin">Admin — also manages users and Claude settings</option>
            </select></label>
          <label className="block text-sm"><span className="text-gray-500">Login password (12+ characters)</span>
            <input type="password" autoComplete="new-password" className="mt-1 w-full rounded border px-3 py-2" value={form.password}
              onChange={(e) => setForm({ ...form, password: e.target.value })} required /></label>
          <label className="block text-sm"><span className="text-gray-500">Approval password (8+ characters, different)</span>
            <input type="password" autoComplete="new-password" className="mt-1 w-full rounded border px-3 py-2" value={form.approval}
              onChange={(e) => setForm({ ...form, approval: e.target.value })} required /></label>
        </div>
        <button type="submit" className="rounded bg-blue-600 px-4 py-2 text-sm text-white">Create user</button>
        <p className="text-xs text-gray-500">Give both passwords to the person privately; they can change them on their Account page.</p>
      </form>
    </main>
  );
}
