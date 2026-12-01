// Operator login. On success the session token is stored and the operator is
// returned to the page they were trying to open.
"use client";

import { useState, type FormEvent } from "react";
import { api, setToken } from "../../lib/api";
import ThemeToggle from "../../components/ThemeToggle";

export default function LoginPage() {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const r = await api.login(username.trim(), password);
      setToken(r.token);
      const next = new URLSearchParams(window.location.search).get("next");
      // Only follow same-site relative paths.
      window.location.href = next && next.startsWith("/") && !next.startsWith("//") ? next : "/";
    } catch (err) {
      setError(err instanceof Error ? err.message : "Login failed");
      setBusy(false);
    }
  };

  return (
    <main className="flex min-h-screen items-center justify-center p-6">
      <div className="w-full max-w-sm">
        <div className="mb-8 flex flex-col items-center gap-3 text-center">
          <img src="/superpower-wordmark.png" alt="SuperPower" width={300} height={81} className="to-logo-light" />
          <img src="/superpower-wordmark-dark.png" alt="SuperPower" width={300} height={81} className="to-logo-dark" />
          <div className="text-xs font-semibold uppercase tracking-[0.3em] to-brand-sub">SuperPower</div>
        </div>
        <form onSubmit={submit} className="space-y-4 rounded-lg border bg-white p-6 shadow-sm">
          <label className="block text-sm">
            <span className="text-gray-500">Username</span>
            <input
              className="mt-1 w-full border px-3 py-2"
              autoComplete="username"
              autoFocus
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              required
            />
          </label>
          <label className="block text-sm">
            <span className="text-gray-500">Password</span>
            <input
              className="mt-1 w-full border px-3 py-2"
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
          </label>
          {error && <div className="rounded border border-red-300 bg-red-50 px-3 py-2 text-sm text-red-700">{error}</div>}
          <button
            type="submit"
            disabled={busy}
            className="w-full bg-blue-600 px-4 py-2 font-semibold text-white"
          >
            {busy ? "Signing in…" : "Sign in"}
          </button>
        </form>
        <div className="mx-auto mt-6 w-40"><ThemeToggle /></div>
      </div>
    </main>
  );
}
