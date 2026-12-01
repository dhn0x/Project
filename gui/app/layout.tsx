import "./globals.css";
import type { ReactNode } from "react";
import AppShell from "../components/AppShell";
import { themeInitScript } from "../components/ThemeToggle";

export const metadata = {
  title: "SuperPower",
  description: "SuperPower: AI-assisted remote operations platform.",
  icons: { icon: [{ url: "/favicon.ico", sizes: "any" }, { url: "/superpower-logo.png", type: "image/png" }] },
};

export const viewport = { themeColor: "#00AEEF" };

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: themeInitScript }} />
      </head>
      <body className="min-h-screen bg-gray-50 text-gray-900">
        <AppShell>{children}</AppShell>
      </body>
    </html>
  );
}
