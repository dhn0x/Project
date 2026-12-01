// Tiny API client for the SuperPower GUI. The base URL points at the
// master API; in production requests carry the operator's session token and the
// server enforces RBAC (agent.enroll to mint install codes, agent.revoke to mint
// uninstall codes). See docs/25-api-spec.md and docs/34-install-uninstall-codes.md.
// Same origin by default: the master serves this GUI and the API together over
// HTTPS. For `npm run dev`, set NEXT_PUBLIC_API_URL=https://localhost:9443.
export const API_BASE = process.env.NEXT_PUBLIC_API_URL ?? "";

// Operator session token from POST /api/v1/auth/login, kept in localStorage and
// sent as a Bearer token. Any 401 clears it and sends the operator to /login.
const TOKEN_KEY = "tsp_session";

export function getToken(): string | null {
  try { return localStorage.getItem(TOKEN_KEY); } catch { return null; }
}

export function setToken(token: string | null) {
  try {
    if (token) localStorage.setItem(TOKEN_KEY, token);
    else localStorage.removeItem(TOKEN_KEY);
  } catch { /* storage unavailable: session lasts for this page only */ }
}

// Paths may carry a trailing slash (static export uses trailingSlash).
export const isLoginPath = (p: string) => p.replace(/\/+$/, "") === "/login";

export function goToLogin() {
  if (typeof window === "undefined" || isLoginPath(window.location.pathname)) return;
  const next = encodeURIComponent(window.location.pathname + window.location.search);
  window.location.href = `/login?next=${next}`;
}

// Sensitive actions (remove/restore/update agents, codes, deleting orgs, tamper
// protection, signing people out, Claude settings) need the password re-entered
// every 5 minutes. AppShell registers the dialog that asks for it.
type PasswordPrompt = (error?: string) => Promise<string | null>;
let passwordPrompt: PasswordPrompt | null = null;
export function setPasswordPrompt(f: PasswordPrompt | null) { passwordPrompt = f; }

async function confirmPassword(): Promise<void> {
  let error: string | undefined;
  for (;;) {
    const pw = passwordPrompt ? await passwordPrompt(error) : null;
    if (!pw) throw new Error("Cancelled: this action needs your password.");
    const token = getToken();
    const res = await fetch(`${API_BASE}/api/v1/auth/elevate`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: JSON.stringify({ password: pw }),
    });
    if (res.ok) return;
    const body = await res.json().catch(() => ({}));
    error = body?.error?.message ?? `HTTP ${res.status}`;
    if (res.status === 429 || body?.error?.code === "approval_not_set") throw new Error(error);
  }
}

async function req<T>(path: string, init?: RequestInit, retried = false): Promise<T> {
  const token = getToken();
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(init?.headers ?? {}),
    },
  });
  const body = await res.json().catch(() => ({}));
  if (res.status === 401 && path !== "/api/v1/auth/login") {
    setToken(null);
    goToLogin();
  }
  if (res.status === 403 && body?.error?.code === "approval_each" && !retried) {
    // This login gets no 5-minute unlock: send the approval password with this request only.
    const pw = passwordPrompt ? await passwordPrompt() : null;
    if (!pw) throw new Error("Cancelled: this action needs your approval password.");
    return req<T>(path, { ...init, headers: { ...(init?.headers ?? {}), "X-SuperPower-Approval": pw } }, true);
  }
  if (res.status === 403 && body?.error?.code === "elevate" && !retried) {
    await confirmPassword();
    return req<T>(path, init, true);
  }
  if (!res.ok) {
    throw new Error(body?.error?.message ?? `HTTP ${res.status}`);
  }
  return body as T;
}

export type EnrollCode = {
  code: string;
  expires_at: string;
  customer_id: string;
  site_id: string;
};

export type UninstallCode = {
  agent_id: string;
  code: string;
  expires_at: string;
};

export type Agent = {
  AgentID: string;
  CustomerID: string;
  SiteID: string;
  Hostname: string;
  OS: string;
  Status: string;
  Version?: string;
  Features?: string[] | null; // install-time edition: "shell", "desktop"
  OrgID?: string;
  GroupID?: string;
  IP?: string;          // address the agent connects from (public when over the internet)
  LocalIPs?: string[];  // the host's own addresses (agents 1.6.1+)
  Via?: string;         // while online: "direct" or "inspection (visible|encrypted)"
  Paused?: boolean;     // paused in the console: connected, but runs nothing
  PausedBy?: string;
  PausedAt?: string;
  // Operator-edited details (kept on the master only).
  Name?: string;
  ManualIP?: string;
  Location?: string;
  Owner?: string;
  Notes?: string;
  Tags?: string[] | null;
};

export type AgentInfo = { name: string; manual_ip: string; location: string; owner: string; notes: string; tags: string[] };

export type RemovedAgent = { agent_id: string; removed_at: string; last_try?: string; last_ip?: string };

export type Group = { id: string; name: string; created_at: string };

export type DeployInfo = {
  org: string; group: string;
  command: string; command_where: string; command_full?: string; command_label?: string; command_alts?: { label: string; command: string }[] | null;
  download_url: string; download_name: string; download_steps: string[];
  inspection_ready?: boolean; link_pin?: string;
};

// newerVersion reports whether dotted version a is newer than b.
export function newerVersion(a = "", b = ""): boolean {
  const pa = a.split("."), pb = b.split(".");
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = parseInt(pa[i] ?? "0", 10) || 0, y = parseInt(pb[i] ?? "0", 10) || 0;
    if (x !== y) return x > y;
  }
  return false;
}

// Edition label for an agent, from the features it reported.
// agentName is how the console names an agent: the operator's display name
// (Edit on the Agents page) with the hostname, or just the hostname.
export function agentName(a: Pick<Agent, "Name" | "Hostname">): string {
  return a.Name && a.Name !== a.Hostname ? `${a.Name} (${a.Hostname})` : a.Hostname;
}

export function editionOf(a: Agent): string {
  const f = a.Features ?? [];
  if (f.includes("desktop")) return "CLI + Remote Desktop";
  if (f.includes("shell")) return "CLI";
  return "Legacy (commands only)";
}

export type SessionKind = "shell" | "desktop";

export type SessionRecord = {
  id: string; agent_id: string; hostname?: string; kind: string; user: string; from?: string;
  started: string; ended?: string; seconds?: number; reason?: string; transcript: boolean;
  client?: string; recording?: boolean; frames?: number; clicks?: number; keys?: number; clipboard?: number;
};

// One audit-trail entry (who did what, from where, on which agent).
export type AuditRecord = {
  time: string; action: string; user?: string; from?: string; agent?: string; session?: string;
  details?: Record<string, string>; note?: string;
};

export type UserInfo = { username: string; role: string; created_at: string; approval_set: boolean; sessions: number };

// A live operator login (console, superpower CLI, Claude via MCP).
export type LoginInfo = {
  id: string; user: string; from: string; client: string;
  created: string; last_seen: string; expires: string; current: boolean;
};

// authedBlob fetches a protected file (CSV export, recording frame) with the session token.
export async function authedBlob(path: string): Promise<Blob> {
  const token = getToken();
  const res = await fetch(`${API_BASE}${path}`, { headers: token ? { Authorization: `Bearer ${token}` } : {} });
  if (res.status === 401) { setToken(null); goToLogin(); }
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.blob();
}

// Saved output of a previous shell session (raw terminal bytes).
export async function sessionTranscript(id: string): Promise<Uint8Array> {
  const token = getToken();
  const res = await fetch(`${API_BASE}/api/v1/sessions/${encodeURIComponent(id)}/transcript`, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  });
  if (res.status === 401) { setToken(null); goToLogin(); }
  if (!res.ok) throw new Error(`transcript: HTTP ${res.status}`);
  return new Uint8Array(await res.arrayBuffer());
}

// WebSocket URL for a live session, from a one-time ticket.
export function sessionSocketURL(agentId: string, ticket: string, extra: Record<string, string | number> = {}): string {
  const base = API_BASE || window.location.origin;
  const u = new URL(`/api/v1/agents/${encodeURIComponent(agentId)}/sessions/ws`, base);
  u.protocol = u.protocol === "https:" ? "wss:" : "ws:";
  u.searchParams.set("ticket", ticket);
  for (const [k, v] of Object.entries(extra)) u.searchParams.set(k, String(v));
  return u.toString();
}

// Kept shell: owned by the master, outlives the browser tab / AI chat, and
// (agents 1.7.0+) survives network drops and master restarts.
export type KeptShell = {
  id: string; agent_id: string; hostname: string; name: string; user: string;
  created: string; last_output?: string; state: "starting" | "running" | "detached" | "closed";
  reason?: string; agent_online: boolean; survives_reconnect?: boolean;
};

export function shellSocketURL(shellId: string, ticket: string): string {
  const base = API_BASE || window.location.origin;
  const u = new URL(`/api/v1/shells/${encodeURIComponent(shellId)}/ws`, base);
  u.protocol = u.protocol === "https:" ? "wss:" : "ws:";
  u.searchParams.set("ticket", ticket);
  return u.toString();
}

// How this master is set up (Settings page; changed by restarting with new flags).
export type ServerSettings = {
  public_url: string; gateway_url: string; lan_url: string; lan_gateway_url: string;
  gui_addr: string; agent_addr: string; api_pin: string;
  policy_mode: "admin" | "strict"; allow_dangerous: boolean;
  agent_latest: string; agent_min: string;
  agents: number; agents_online: number; orgs: number; kept_shells: number; started: string;
  link_url?: string; link_key_pin?: string; link_ready?: boolean;
  cli_setup_windows?: string; cli_setup_unix?: string;
};

export type AICfg = { configured: boolean; engine: string; model: string; claude_bin: string; detail?: string };

export type Org = {
  org_id: string;
  name: string;
  customer_id: string;
  site_id: string;
  token: string;
  install_url: string;
  install_oneliner: string;
  groups: Group[];
};

export const api = {
  login: (username: string, password: string) =>
    req<{ token: string; expires_at: string; username: string }>("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    }),
  logout: () => req<{ ok: boolean }>("/api/v1/auth/logout", { method: "POST" }),
  me: () => req<{ username: string; role?: string; approval_set?: boolean }>("/api/v1/auth/me"),
  listUsers: () => req<UserInfo[]>("/api/v1/users"),
  createUser: (username: string, role: string, password: string, approval_password: string) =>
    req<{ ok: boolean }>("/api/v1/users", { method: "POST", body: JSON.stringify({ username, role, password, approval_password }) }),
  deleteUser: (name: string) => req<{ ok: boolean }>(`/api/v1/users/${encodeURIComponent(name)}`, { method: "DELETE" }),
  resetUserPassword: (name: string, password: string) =>
    req<{ ok: boolean }>(`/api/v1/users/${encodeURIComponent(name)}/password`, { method: "POST", body: JSON.stringify({ password }) }),
  resetUserApproval: (name: string) => req<{ ok: boolean }>(`/api/v1/users/${encodeURIComponent(name)}/approval-reset`, { method: "POST" }),
  setApprovalPassword: (login_password: string, current_approval_password: string, new_approval_password: string) =>
    req<{ ok: boolean }>("/api/v1/auth/approval-password", {
      method: "POST", body: JSON.stringify({ login_password, current_approval_password, new_approval_password }),
    }),
  changePassword: (current_password: string, new_password: string) =>
    req<{ ok: boolean }>("/api/v1/auth/password", {
      method: "POST",
      body: JSON.stringify({ current_password, new_password }),
    }),

  summary:() => req<{ agents: number; agentsOnline: number; agentsOffline: number }>("/api/v1/dashboard/summary"),

  listOrgs: () => req<Org[]>("/api/v1/orgs"),
  createOrg: (name: string) => req<Org>("/api/v1/orgs", { method: "POST", body: JSON.stringify({ name }) }),
  deleteOrg: (orgId: string) => req<{ ok: boolean }>(`/api/v1/orgs/${encodeURIComponent(orgId)}`, { method: "DELETE" }),
  createGroup: (orgId: string, name: string) =>
    req<Group>(`/api/v1/orgs/${encodeURIComponent(orgId)}/groups`, { method: "POST", body: JSON.stringify({ name }) }),
  deleteGroup: (orgId: string, groupId: string) =>
    req<{ ok: boolean }>(`/api/v1/orgs/${encodeURIComponent(orgId)}/groups/${encodeURIComponent(groupId)}`, { method: "DELETE" }),
  updateAgentInfo: (agentId: string, info: AgentInfo) =>
    req<{ ok: boolean }>(`/api/v1/agents/${encodeURIComponent(agentId)}`, { method: "PATCH", body: JSON.stringify(info) }),
  renameGroup: (orgId: string, groupId: string, name: string) =>
    req<{ ok: boolean }>(`/api/v1/orgs/${encodeURIComponent(orgId)}/groups/${encodeURIComponent(groupId)}`, { method: "PATCH", body: JSON.stringify({ name }) }),
  renameOrg: (orgId: string, name: string) =>
    req<{ ok: boolean }>(`/api/v1/orgs/${encodeURIComponent(orgId)}`, { method: "PATCH", body: JSON.stringify({ name }) }),
  moveAgent: (agentId: string, groupId: string) =>
    req<{ ok: boolean }>(`/api/v1/agents/${encodeURIComponent(agentId)}/group`, { method: "POST", body: JSON.stringify({ group_id: groupId }) }),
  // Tamper protection: approve a service action on an agent.
  listRemoved: () => req<RemovedAgent[]>("/api/v1/agents/removed"),
  restoreAgent: (agentId: string) => req<{ ok: boolean }>(`/api/v1/agents/${encodeURIComponent(agentId)}/restore`, { method: "POST" }),
  agentControl: (agentId: string, action: "release" | "lock" | "stop" | "pause" | "resume", minutes = 0) =>
    req<{ ok: boolean }>(`/api/v1/agents/${encodeURIComponent(agentId)}/control`, {
      method: "POST", body: JSON.stringify({ action, minutes }),
    }),
  // Self-update: newest build on the master, and push it to agents.
  latestAgent: () => req<{ version: string; min_updatable: string }>("/api/v1/agents/latest"),
  updateAgents: (agentIds: string[]) =>
    req<{ version: string; results: Record<string, string> }>("/api/v1/agents/update", {
      method: "POST", body: JSON.stringify({ agent_ids: agentIds }),
    }),
  // Copyable command + download link for one OS / org / group (/ edition on Windows).
  settings: () => req<ServerSettings>("/api/v1/settings"),
  logins: () => req<LoginInfo[]>("/api/v1/auth/sessions"),
  revokeLogin: (id: string) => req<{ ok: boolean }>(`/api/v1/auth/sessions/${encodeURIComponent(id)}`, { method: "DELETE" }),
  audit: (params: Record<string, string>) =>
    req<AuditRecord[]>(`/api/v1/audit?${new URLSearchParams(params).toString()}`),
  recording: (sessionId: string) =>
    req<{ frames: number[] }>(`/api/v1/sessions/${encodeURIComponent(sessionId)}/recording`),
  masterLogs: (lines: number, q: string, level: string) =>
    req<{ lines: string[]; file: string; size: number }>(`/api/v1/logs?lines=${lines}&q=${encodeURIComponent(q)}&level=${encodeURIComponent(level)}`),
  deployInfo: (orgId: string, groupId: string, os: string, mode: string, insp?: { privacy: string; proxy: string }) =>
    req<DeployInfo>(`/api/v1/deploy?org=${encodeURIComponent(orgId)}&group=${encodeURIComponent(groupId)}&os=${os}&mode=${mode}` +
      (insp ? `&inspection=1&privacy=${encodeURIComponent(insp.privacy)}&proxy=${encodeURIComponent(insp.proxy)}` : "")),

  aiChat: (conversationId: string, message: string) =>
    req<{ reply: string; configured: boolean; engine?: string; model?: string; conversation_id: string; executed?: { agent_id: string; command: string; status: string }[] }>("/api/v1/ai/chat", {
      method: "POST",
      body: JSON.stringify({ conversation_id: conversationId, message }),
    }),

  listAISessions: () => req<{ id: string; title: string; updated_at: string; messages: number }[]>("/api/v1/ai/sessions"),
  getAISession: (id: string) => req<{ id: string; title: string; messages: { role: string; content: string }[] }>(`/api/v1/ai/sessions/${encodeURIComponent(id)}`),
  deleteAISession: (id: string) => req<{ ok: boolean }>(`/api/v1/ai/sessions/${encodeURIComponent(id)}`, { method: "DELETE" }),

  getAIConfig: () => req<AICfg>("/api/v1/ai/config"),
  setAIConfig: (c: { engine?: string; apiKey?: string; model?: string; claudeBin?: string }) =>
    req<AICfg>("/api/v1/ai/config", {
      method: "POST",
      body: JSON.stringify({ engine: c.engine ?? "", api_key: c.apiKey ?? "", model: c.model ?? "", claude_bin: c.claudeBin ?? "" }),
    }),

  // Mint a one-time INSTALL code for a site (Agents -> Enroll).
  generateInstallCode: (customer_id: string, site_id: string) =>
    req<EnrollCode>("/api/v1/agents/enroll", {
      method: "POST",
      body: JSON.stringify({ customer_id, site_id }),
    }),

  // Mint a one-time UNINSTALL code scoped to one agent (Agents -> Decommission).
  generateUninstallCode: (agentId: string) =>
    req<UninstallCode>(`/api/v1/agents/${encodeURIComponent(agentId)}/uninstall-code`, {
      method: "POST",
    }),

  listAgents: () => req<Agent[]>("/api/v1/agents"),
  listShells: (agentId = "") => req<KeptShell[]>(`/api/v1/shells${agentId ? `?agent=${encodeURIComponent(agentId)}` : ""}`),
  createShell: (agentId: string, name: string) =>
    req<KeptShell>("/api/v1/shells", { method: "POST", body: JSON.stringify({ agent_id: agentId, name }) }),
  shellTicket: (id: string) => req<{ ticket: string }>(`/api/v1/shells/${encodeURIComponent(id)}/ticket`, { method: "POST" }),
  closeShell: (id: string) => req<{ ok: boolean }>(`/api/v1/shells/${encodeURIComponent(id)}`, { method: "DELETE" }),
  // Remove an agent from the console; its certificate is refused afterwards.
  deleteAgent: (agentId: string) => req<{ ok: boolean }>(`/api/v1/agents/${encodeURIComponent(agentId)}`, { method: "DELETE" }),

  // Previous live sessions (newest first), optionally for one agent.
  listSessions: (agentId = "") =>
    req<SessionRecord[]>(`/api/v1/sessions${agentId ? `?agent=${encodeURIComponent(agentId)}` : ""}`),

  // One-time ticket (30 s) for a live Shell / Remote Desktop WebSocket.
  sessionTicket: (agentId: string, kind: SessionKind) =>
    req<{ ticket: string; expires_in: number }>(`/api/v1/agents/${encodeURIComponent(agentId)}/sessions`, {
      method: "POST",
      body: JSON.stringify({ kind }),
    }),

  // Run a command on an agent host (RTR-style). The master classifies it; only
  // READ_ONLY/DIAGNOSTIC/LOW_RISK auto-run, higher risk is refused here.
  exec: (agentId: string, command: string, timeout_sec = 30) =>
    req<ExecResult>(`/api/v1/agents/${encodeURIComponent(agentId)}/exec`, {
      method: "POST",
      body: JSON.stringify({ command, timeout_sec }),
    }),
};

export type ExecResult = {
  job_id: string;
  status: string;
  exit_code: number;
  stdout: string;
  stderr: string;
  classification: string;
};
