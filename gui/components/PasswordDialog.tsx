// Asks the operator to re-enter their password before a sensitive action
// (lib/api.ts calls it when the master answers "elevate"). One confirmation
// unlocks sensitive actions for 5 minutes.
"use client";

import { useEffect, useRef, useState, type FormEvent } from "react";
import { api, setPasswordPrompt } from "../lib/api";

export default function PasswordDialog() {
  const [open, setOpen] = useState(false);
  const [error, setError] = useState("");
  const [pw, setPw] = useState("");
  const [approvalSet, setApprovalSet] = useState<boolean | null>(null);
  const resolver = useRef<((v: string | null) => void) | null>(null);
  const input = useRef<HTMLInputElement>(null);

  useEffect(() => {
    setPasswordPrompt((err) => new Promise<string | null>((resolve) => {
      resolver.current = resolve;
      setError(err ?? "");
      setPw("");
      setOpen(true);
      api.me().then((m) => setApprovalSet(!!m.approval_set)).catch(() => setApprovalSet(null));
      setTimeout(() => input.current?.focus(), 50);
    }));
    return () => setPasswordPrompt(null);
  }, []);

  const finish = (v: string | null) => {
    setOpen(false);
    setPw("");
    resolver.current?.(v);
    resolver.current = null;
  };
  const submit = (e: FormEvent) => { e.preventDefault(); if (pw) finish(pw); };

  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4" onKeyDown={(e) => e.key === "Escape" && finish(null)}>
      <form onSubmit={submit} className="w-full max-w-sm space-y-4 rounded-lg border bg-white p-6 shadow-xl">
        <div>
          <h2 className="text-lg font-semibold">Confirm it&apos;s you</h2>
          <p className="mt-1 text-sm text-gray-500">
            This is a sensitive action. Enter your <b>approval password</b> (not your login password); sensitive actions then
            stay unlocked for 5 minutes. The attempt is recorded in the audit log.
          </p>
          {approvalSet === false && (
            <p className="mt-2 rounded bg-amber-50 px-3 py-2 text-sm text-amber-700">
              You have not set an <b>approval password</b> yet. Sensitive actions (remove, restore, update, decommission …) need a
              password different from your login password. <a href="/account" className="underline">Set it on the Account page</a>.
            </p>
          )}
        </div>
        {approvalSet !== false && (
          <input ref={input} type="password" autoComplete="off" value={pw} onChange={(e) => setPw(e.target.value)}
            placeholder="Your approval password" className="w-full rounded border px-3 py-2" />
        )}
        {error && <div className="rounded border border-red-300 bg-red-50 px-3 py-2 text-sm text-red-700">{error}</div>}
        <div className="flex justify-end gap-2">
          <button type="button" onClick={() => finish(null)} className="rounded border px-4 py-2 text-sm">Cancel</button>
          {approvalSet === false
            ? <a href="/account" className="rounded bg-blue-600 px-4 py-2 text-sm text-white">Set approval password</a>
            : <button type="submit" disabled={!pw} className="rounded bg-blue-600 px-4 py-2 text-sm text-white disabled:opacity-50">Confirm</button>}
        </div>
      </form>
    </div>
  );
}
