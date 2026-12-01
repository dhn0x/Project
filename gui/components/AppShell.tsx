// Client shell: guards every page behind an operator session and renders the
// sidebar (except on /login). Pages render only once the session is confirmed.
"use client";

import { useEffect, useState, type ReactNode } from "react";
import { usePathname } from "next/navigation";
import { api, getToken, goToLogin, isLoginPath, setToken } from "../lib/api";
import PasswordDialog from "./PasswordDialog";
import ThemeToggle from "./ThemeToggle";

const NAV = [
  { href: "/", label: "Dashboard" },
  { href: "/organizations", label: "Organizations" },
  { href: "/agents", label: "Agents" },
  { href: "/deploy", label: "Deploy Agent" },
  { href: "/terminal", label: "Terminal" },
  { href: "/shell", label: "Live Shell" },
  { href: "/desktop", label: "Remote Desktop" },
  { href: "/ai", label: "Claude Code" },
  { href: "/audit", label: "Audit" },
  { href: "/logs", label: "Logs" },
  { href: "/settings", label: "Settings" },
  { href: "/guide", label: "Guide" },
];

export default function AppShell({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const isLogin = isLoginPath(pathname);
  const [user, setUser] = useState<string | null>(null);
  const [role, setRole] = useState("");

  useEffect(() => {
    if (isLogin) return;
    if (!getToken()) { goToLogin(); return; }
    api.me().then((m) => { setUser(m.username); setRole(m.role ?? ""); }).catch(() => {});
  }, [isLogin, pathname]);

  if (isLogin) return <>{children}</>;
  if (!user) return <div className="p-8 text-sm text-gray-500">Checking session…</div>;

  const logout = async () => {
    await api.logout().catch(() => {});
    setToken(null);
    window.location.href = "/login";
  };

  return (
    <div className="flex">
      <aside className="to-sidebar flex w-60 shrink-0 min-h-screen flex-col p-4">
        <a href="/" className="mb-8 block">
          <img src="/superpower-wordmark.png" alt="SuperPower" width={200} height={54} className="to-logo-light" />
          <img src="/superpower-wordmark-dark.png" alt="SuperPower" width={200} height={54} className="to-logo-dark" />
          <div className="mt-1 pl-[62px] text-[11px] font-semibold uppercase tracking-[0.25em] to-brand-sub">SuperPower</div>
        </a>
        <nav className="space-y-1 text-sm">
          {[...NAV, ...(role === "admin" ? [{ href: "/users", label: "Users" }] : [])].map((item) => {
            const active = item.href === "/" ? pathname === "/" : pathname.startsWith(item.href);
            return (
              <a key={item.href} href={item.href} className={`to-nav block rounded-lg px-3 py-2 ${active ? "to-nav-active" : ""}`}>
                {item.label}
              </a>
            );
          })}
        </nav>
        <div className="mt-auto border-t pt-4 text-sm">
          <div className="mb-3"><ThemeToggle /></div>
          <div className="mb-2 truncate text-gray-500">Signed in as <span className="text-gray-900">{user}</span></div>
          <a href="/account" className="to-nav block rounded-lg px-3 py-2">Account &amp; passwords</a>
          <button onClick={logout} className="to-nav block w-full rounded-lg px-3 py-2 text-left">Log out</button>
        </div>
      </aside>
      <div className="min-w-0 flex-1">{children}</div>
      <PasswordDialog />
    </div>
  );
}
