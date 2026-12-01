// Light (white + blue, default) / dark theme switch. The choice is kept in
// localStorage; layout.tsx applies it before the first paint.
"use client";

import { useEffect, useState } from "react";

type Theme = "light" | "dark";
const KEY = "to-theme";

function apply(t: Theme) {
  document.documentElement.classList.toggle("dark", t === "dark");
  try { localStorage.setItem(KEY, t); } catch { /* private mode: not remembered */ }
}

export default function ThemeToggle() {
  const [theme, setTheme] = useState<Theme>("light");
  useEffect(() => { setTheme(document.documentElement.classList.contains("dark") ? "dark" : "light"); }, []);
  const pick = (t: Theme) => { apply(t); setTheme(t); };
  return (
    <div className="to-theme" role="group" aria-label="Theme">
      <button type="button" aria-pressed={theme === "light"} onClick={() => pick("light")}>Light</button>
      <button type="button" aria-pressed={theme === "dark"} onClick={() => pick("dark")}>Dark</button>
    </div>
  );
}

// Inline script for <head>: applies the saved theme before React loads (no flash).
export const themeInitScript =
  `try{if(localStorage.getItem("${KEY}")==="dark")document.documentElement.classList.add("dark")}catch(e){}`;
