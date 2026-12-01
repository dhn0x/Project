// Remote Desktop — view and control the screen of a Windows agent installed as
// the "CLI + Remote Desktop" edition. The agent streams JPEG frames; the browser
// acknowledges each drawn frame (flow control) and sends mouse/keyboard events.
// Keys are sent as physical key codes, so the remote keyboard layout applies.
"use client";

import { useEffect, useRef, useState } from "react";
import { agentName, api, sessionSocketURL, type Agent } from "../../lib/api";

type State = "idle" | "connecting" | "open" | "closed";

export default function DesktopPage() {
  const [agents, setAgents] = useState<Agent[]>([]);
  const [agentId, setAgentId] = useState("");
  const [state, setState] = useState<State>("idle");
  const [note, setNote] = useState("");
  const [fps, setFps] = useState(0);
  const [size, setSize] = useState("");
  const canvas = useRef<HTMLCanvasElement>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const pressed = useRef<Set<string>>(new Set());
  // Clipboard: text copied on the remote machine, and text to send to it.
  const [showClip, setShowClip] = useState(false);
  const [remoteClip, setRemoteClip] = useState("");
  const [clipText, setClipText] = useState("");
  const [clipNote, setClipNote] = useState("");
  const skipKeyUpV = useRef(false);

  useEffect(() => {
    const want = new URLSearchParams(window.location.search).get("agent") ?? "";
    api.listAgents().then((all) => {
      const usable = all.filter((a) => (a.Features ?? []).includes("desktop"));
      setAgents(usable);
      setAgentId(usable.some((a) => a.AgentID === want) ? want : usable[0]?.AgentID ?? "");
    }).catch((e) => setNote(String(e)));
    return () => wsRef.current?.close();
  }, []);

  function send(ev: Record<string, unknown>) {
    const ws = wsRef.current;
    if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(ev));
  }

  async function connect() {
    if (!agentId || !canvas.current) return;
    wsRef.current?.close();
    setState("connecting");
    setNote("");
    let ws: WebSocket;
    try {
      const t = await api.sessionTicket(agentId, "desktop");
      ws = new WebSocket(sessionSocketURL(agentId, t.ticket));
    } catch (e) {
      setState("closed");
      setNote(e instanceof Error ? e.message : String(e));
      return;
    }
    wsRef.current = ws;
    ws.binaryType = "blob";
    const ctx = canvas.current.getContext("2d");
    let frames = 0;
    const meter = window.setInterval(() => { setFps(frames); frames = 0; }, 1000);
    ws.onmessage = async (m) => {
      if (typeof m.data === "string") {
        const s = JSON.parse(m.data);
        if (s.type === "opened") { setState("open"); canvas.current?.focus(); }
        if (s.type === "closed") { setState("closed"); setNote(s.reason ?? ""); }
        if (s.type === "clipboard") { // text copied on the remote machine
          const text = String(s.text ?? "");
          setRemoteClip(text);
          navigator.clipboard?.writeText(text)
            .then(() => setClipNote(`copied from remote (${text.length} chars) — on your clipboard`))
            .catch(() => { setClipNote("copied on remote — open Clipboard and click Copy"); setShowClip(true); });
        }
        return;
      }
      try {
        const bmp = await createImageBitmap(m.data as Blob);
        const c = canvas.current;
        if (c && ctx) {
          if (c.width !== bmp.width || c.height !== bmp.height) {
            c.width = bmp.width;
            c.height = bmp.height;
            setSize(`${bmp.width}×${bmp.height}`);
          }
          ctx.drawImage(bmp, 0, 0);
        }
        bmp.close();
        frames++;
      } finally {
        send({ type: "ack" }); // ask for the next frame
      }
    };
    ws.onclose = () => {
      window.clearInterval(meter);
      setState((s) => (s === "closed" ? s : "closed"));
    };
  }

  function disconnect() {
    wsRef.current?.close();
    setState("closed");
    setNote("disconnected");
  }

  // --- input ---
  const lastMove = useRef(0);
  function pos(e: { clientX: number; clientY: number }) {
    const r = canvas.current!.getBoundingClientRect();
    return { x: (e.clientX - r.left) / r.width, y: (e.clientY - r.top) / r.height };
  }
  function onMove(e: React.MouseEvent) {
    const now = performance.now();
    if (now - lastMove.current < 30) return; // ~33 moves/s is plenty
    lastMove.current = now;
    send({ type: "move", ...pos(e) });
  }
  function onButton(e: React.MouseEvent, type: "down" | "up") {
    e.preventDefault();
    if (type === "down") canvas.current?.focus();
    send({ type, button: e.button, ...pos(e) });
  }
  useEffect(() => { // wheel needs a non-passive listener to stop page scrolling
    const c = canvas.current;
    if (!c) return;
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      if (e.deltaY !== 0) send({ type: "wheel", delta: Math.sign(e.deltaY), ...pos(e) });
    };
    c.addEventListener("wheel", onWheel, { passive: false });
    return () => c.removeEventListener("wheel", onWheel);
  }, []);
  // pasteToRemote puts text on the remote clipboard and presses Ctrl+V there.
  function pasteToRemote(text: string, ctrlHeld: boolean) {
    send({ type: "clipboard", text });
    if (!ctrlHeld) send({ type: "keydown", code: "ControlLeft" });
    send({ type: "keydown", code: "KeyV" });
    send({ type: "keyup", code: "KeyV" });
    if (!ctrlHeld) send({ type: "keyup", code: "ControlLeft" });
  }
  function onKey(e: React.KeyboardEvent, type: "keydown" | "keyup") {
    e.preventDefault();
    // Ctrl+V (Cmd+V on a Mac): paste this computer's clipboard on the remote one.
    if (e.code === "KeyV" && type === "keyup" && skipKeyUpV.current) { skipKeyUpV.current = false; return; }
    if (e.code === "KeyV" && type === "keydown" && (e.ctrlKey || e.metaKey)) {
      if (e.repeat) return;
      skipKeyUpV.current = true; // the remote already got its own KeyV up
      const ctrlHeld = pressed.current.has("ControlLeft") || pressed.current.has("ControlRight");
      const fallback = () => { // the browser refused clipboard access: use the remote's own clipboard
        if (!ctrlHeld) send({ type: "keydown", code: "ControlLeft" });
        send({ type: "keydown", code: "KeyV" }); send({ type: "keyup", code: "KeyV" });
        if (!ctrlHeld) send({ type: "keyup", code: "ControlLeft" });
        setClipNote("browser blocked reading your clipboard — use Clipboard → Paste to remote");
      };
      if (!navigator.clipboard?.readText) { fallback(); return; }
      navigator.clipboard.readText()
        .then((text) => { if (text) { pasteToRemote(text, ctrlHeld); setClipNote(`pasted ${text.length} chars`); } else fallback(); })
        .catch(fallback);
      return;
    }
    if (type === "keydown") pressed.current.add(e.code);
    else pressed.current.delete(e.code);
    send({ type, code: e.code });
  }
  function releaseKeys() { // focus left the canvas: never leave keys stuck down remotely
    for (const code of pressed.current) send({ type: "keyup", code });
    pressed.current.clear();
  }

  const live = state === "connecting" || state === "open";

  return (
    <main className="p-6 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-2xl font-semibold">Remote Desktop</h1>
        <div className="flex items-center gap-2">
          <select
            className="rounded border px-3 py-1.5 text-sm"
            value={agentId}
            disabled={live}
            onChange={(e) => setAgentId(e.target.value)}
          >
            {agents.length === 0 && <option value="">no agents with Remote Desktop</option>}
            {agents.map((a) => (
              <option key={a.AgentID} value={a.AgentID}>
                {agentName(a)} — {a.AgentID} ({a.Status})
              </option>
            ))}
          </select>
          {state === "open" && (
            <>
              <button onClick={() => send({ type: "cad" })} className="rounded border px-3 py-1.5 text-sm">Ctrl+Alt+Del</button>
              <button onClick={() => setShowClip((v) => !v)} className={`rounded border px-3 py-1.5 text-sm ${showClip ? "to-nav-active" : ""}`}>Clipboard</button>
              <button onClick={() => canvas.current?.requestFullscreen()} className="rounded border px-3 py-1.5 text-sm">Full screen</button>
            </>
          )}
          {live
            ? <button onClick={disconnect} className="rounded border border-red-300 px-4 py-1.5 text-sm text-red-700">Disconnect</button>
            : <button onClick={connect} disabled={!agentId} className="rounded bg-blue-600 px-4 py-1.5 text-sm text-white disabled:opacity-50">Connect</button>}
        </div>
      </div>

      <div className="text-xs text-gray-500">
        {state === "connecting" ? "connecting…" : state === "open" ? `connected · ${size} · ${fps} fps` : state === "closed" ? `closed${note ? `: ${note}` : ""}` : "not connected"}
        {state === "open" && " · click the screen to type · Ctrl+C / Ctrl+V work between this computer and the remote one"}
        {clipNote && <span className="text-blue-600"> · {clipNote}</span>}
      </div>

      {showClip && state === "open" && (
        <div className="grid gap-3 rounded-lg border bg-white p-3 text-sm md:grid-cols-2">
          <div className="space-y-2">
            <div className="text-xs uppercase text-gray-500">Send to remote</div>
            <textarea value={clipText} onChange={(e) => setClipText(e.target.value)} rows={4}
              placeholder="Type or paste text here…" className="w-full rounded border px-2 py-1 font-mono text-xs" />
            <div className="flex flex-wrap gap-2">
              <button disabled={!clipText} onClick={() => { pasteToRemote(clipText, false); setClipNote(`pasted ${clipText.length} chars`); canvas.current?.focus(); }}
                title="Puts the text on the remote clipboard and presses Ctrl+V where the remote cursor is"
                className="rounded bg-blue-600 px-3 py-1 text-xs text-white disabled:opacity-50">Paste to remote</button>
              <button disabled={!clipText} onClick={() => { send({ type: "type", text: clipText }); setClipNote(`typed ${clipText.length} chars`); canvas.current?.focus(); }}
                title="Types the text key by key — for sign-in/UAC screens and windows that block paste"
                className="rounded border px-3 py-1 text-xs disabled:opacity-50">Type it</button>
              <button disabled={!clipText} onClick={() => { send({ type: "clipboard", text: clipText }); setClipNote("remote clipboard set"); }}
                className="rounded border px-3 py-1 text-xs disabled:opacity-50">Only set remote clipboard</button>
            </div>
          </div>
          <div className="space-y-2">
            <div className="text-xs uppercase text-gray-500">Copied on remote</div>
            <textarea readOnly value={remoteClip} rows={4} placeholder="Copy something on the remote machine (Ctrl+C) — it appears here"
              className="w-full rounded border px-2 py-1 font-mono text-xs" />
            <button disabled={!remoteClip}
              onClick={() => navigator.clipboard?.writeText(remoteClip).then(() => setClipNote("copied to your clipboard")).catch(() => setClipNote("select the text and press Ctrl+C"))}
              className="rounded border px-3 py-1 text-xs text-blue-700 disabled:opacity-50">Copy to my clipboard</button>
          </div>
        </div>
      )}

      <div className="rounded-lg border bg-black p-1">
        <canvas
          ref={canvas}
          tabIndex={0}
          className="mx-auto block max-h-[75vh] max-w-full cursor-default outline-none"
          style={{ objectFit: "contain" }}
          onMouseMove={onMove}
          onMouseDown={(e) => onButton(e, "down")}
          onMouseUp={(e) => onButton(e, "up")}
          onContextMenu={(e) => e.preventDefault()}
          onKeyDown={(e) => onKey(e, "keydown")}
          onKeyUp={(e) => onKey(e, "keyup")}
          onBlur={releaseKeys}
        />
      </div>

      <p className="text-xs text-gray-500">
        Shows the Windows console session (the signed-in desktop, lock screen or UAC prompt). Some browser
        shortcuts (Ctrl+W, Ctrl+T) cannot be captured; use full screen for the best result.
      </p>
    </main>
  );
}
