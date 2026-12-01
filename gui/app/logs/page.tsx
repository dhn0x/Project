// Logs — the master's own log (data/logs/master.log), newest at the bottom,
// with preset filters and live refresh.
"use client";

import { useEffect, useRef, useState } from "react";
import { api } from "../../lib/api";

const LEVELS: [string, string][] = [
  ["", "All"],
  ["problems", "Problems"],
  ["agents", "Agents"],
  ["audit", "Audit"],
];

// Colour a line by what it reports.
function tone(line: string): string {
  const l = line.toLowerCase();
  if (/error|fail|refused|denied|expired|invalid|fatal/.test(l)) return "text-red-600";
  if (/warning|timeout|disconnected/.test(l)) return "text-amber-600";
  if (/audit:/.test(l)) return "text-blue-600";
  if (/agent connected|enrolled|renewed/.test(l)) return "text-green-600";
  return "text-gray-300";
}

export default function LogsPage() {
  const [lines, setLines] = useState<string[]>([]);
  const [level, setLevel] = useState("");
  const [q, setQ] = useState("");
  const [count, setCount] = useState(500);
  const [live, setLive] = useState(true);
  const [err, setErr] = useState("");
  const [file, setFile] = useState("");
  const box = useRef<HTMLDivElement>(null);
  const stick = useRef(true); // follow the bottom unless the user scrolled up

  const load = () =>
    api.masterLogs(count, q, level)
      .then((r) => { setLines(r.lines); setFile(r.file); setErr(""); })
      .catch((e) => setErr(e instanceof Error ? e.message : String(e)));

  useEffect(() => {
    load();
    if (!live) return;
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [level, q, count, live]);

  useEffect(() => {
    if (stick.current && box.current) box.current.scrollTop = box.current.scrollHeight;
  }, [lines]);

  const onScroll = () => {
    const el = box.current;
    if (el) stick.current = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
  };

  const download = () => {
    const url = URL.createObjectURL(new Blob([lines.join("\n") + "\n"], { type: "text/plain" }));
    const a = document.createElement("a");
    a.href = url; a.download = `superpower-master-${new Date().toISOString().slice(0, 16).replace(":", "")}.log`;
    a.click(); URL.revokeObjectURL(url);
  };

  return (
    <main className="flex h-screen flex-col space-y-3 p-6">
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="mr-4 text-2xl font-semibold">Logs</h1>
        <div className="flex overflow-hidden rounded border text-sm">
          {LEVELS.map(([id, label]) => (
            <button key={id} onClick={() => setLevel(id)}
              className={`px-3 py-1.5 ${level === id ? "to-nav-active" : "hover:bg-gray-50"}`}>{label}</button>
          ))}
        </div>
        <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter: agent ID, IP, text…"
          className="w-64 rounded border px-3 py-1.5 text-sm" />
        <select value={count} onChange={(e) => setCount(Number(e.target.value))} className="rounded border px-2 py-1.5 text-sm">
          {[200, 500, 1000, 5000].map((n) => <option key={n} value={n}>last {n}</option>)}
        </select>
        <label className="flex items-center gap-1.5 text-sm">
          <input type="checkbox" checked={live} onChange={(e) => setLive(e.target.checked)} /> live
        </label>
        <button onClick={download} disabled={!lines.length} className="rounded border px-3 py-1.5 text-sm text-blue-700 hover:bg-gray-50 disabled:opacity-40">Download</button>
        <span className="text-xs text-gray-500">{lines.length} lines{file ? ` · ${file}` : ""}</span>
      </div>
      {err && <div className="rounded border border-red-300 bg-red-50 px-3 py-2 text-sm text-red-700">{err}</div>}
      <div ref={box} onScroll={onScroll}
        className="min-h-0 flex-1 overflow-auto rounded border bg-gray-950 p-3 font-mono text-xs leading-5">
        {lines.length === 0 && <div className="text-gray-500">{err ? "" : "No matching lines."}</div>}
        {lines.map((l, i) => (
          <div key={i} className={`whitespace-pre-wrap break-all ${tone(l)}`}>{l}</div>
        ))}
      </div>
      <p className="text-xs text-gray-500">
        What the lines mean: <a href="/guide#logs" className="text-blue-600 hover:underline">Guide → Logs</a>
      </p>
    </main>
  );
}
