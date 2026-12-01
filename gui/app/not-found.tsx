// Shown for any nav item not yet built (instead of a raw 404). The working
// sections today are Dashboard, Agents, Enroll, and Terminal.
export default function NotFound() {
  const ready = [
    { href: "/", label: "Dashboard" },
    { href: "/agents", label: "Agents" },
    { href: "/agents/enroll", label: "Enroll an agent" },
    { href: "/terminal", label: "Terminal (RTR)" },
  ];
  return (
    <main className="p-10 max-w-xl">
      <div className="text-5xl font-bold text-gray-300">Coming soon</div>
      <p className="mt-3 text-gray-600">
        This section isn’t built yet in the MVP. The pages below are live and working:
      </p>
      <ul className="mt-4 space-y-2">
        {ready.map((r) => (
          <li key={r.href}>
            <a href={r.href} className="text-blue-600 hover:underline">{r.label}</a>
          </li>
        ))}
      </ul>
      <p className="mt-6 text-xs text-gray-400">
        Customers, Sites, Infrastructure, AI Assistant, Jobs, Troubleshooting, Approvals,
        Logs, Audit, Users &amp; RBAC and Settings are on the roadmap (see docs/32-roadmap.md).
      </p>
    </main>
  );
}
