import type { Metadata } from "next";
import Link from "next/link";
import { ToastProvider } from "./components/ToastProvider";
import "./globals.css";

export const metadata: Metadata = {
  title: "Fireblock — Local Security Console",
  description: "Inspect threat indicators and manage Fireblock-owned hosts and firewall rules on this device.",
};

const navItems = [
  { href: "/", label: "Overview" },
  { href: "/check", label: "Check" },
  { href: "/manage/hosts", label: "Hosts" },
  { href: "/manage/firewall", label: "Firewall" },
  { href: "/report", label: "Threat Feeds" },
];

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>
        <ToastProvider>
          <div className="min-h-screen bg-[#0b0e10] text-slate-100 lg:flex">
            <aside className="border-b border-white/[0.07] bg-[#0e1214] lg:fixed lg:inset-y-0 lg:flex lg:w-64 lg:flex-col lg:border-b-0 lg:border-r">
              <Link href="/" className="flex items-center gap-3 px-5 py-5">
                <span className="grid size-10 place-items-center rounded-xl bg-lime-300 text-sm font-black text-[#14190e] shadow-[0_0_26px_rgba(190,242,100,0.12)]">FB</span>
                <span><strong className="block text-sm tracking-wide">FIREBLOCK</strong><span className="text-[11px] text-slate-500">LOCAL SECURITY</span></span>
              </Link>
              <div className="px-5 pb-3 pt-5 text-[10px] font-semibold uppercase tracking-[0.18em] text-slate-600">Workspace</div>
              <nav className="flex gap-1 overflow-x-auto px-3 pb-3 lg:flex-col" aria-label="Primary navigation">
                {navItems.map((item, index) => (
                  <Link key={item.href} href={item.href} className="flex shrink-0 items-center gap-3 rounded-lg px-3 py-2.5 text-[13px] text-slate-400 transition hover:bg-white/[0.05] hover:text-white">
                    <span className="grid size-6 place-items-center rounded-md bg-white/[0.04] text-[10px] text-slate-500">{["⌂", "⌕", "▤", "◈", "◷"][index]}</span>
                    {item.label}
                  </Link>
                ))}
              </nav>
              <div className="mt-auto hidden p-4 lg:block">
                <div className="rounded-xl border border-white/[0.07] bg-white/[0.025] p-4">
                  <div className="flex items-center gap-2 text-xs font-medium text-slate-300"><span className="size-2 rounded-full bg-lime-300 shadow-[0_0_10px_rgba(190,242,100,0.6)]" /> Local device</div>
                  <p className="mt-2 text-[11px] leading-5 text-slate-500">System changes are limited to Fireblock-managed entries.</p>
                </div>
              </div>
            </aside>
            <div className="min-w-0 flex-1 lg:ml-64">
              <header className="flex h-14 items-center justify-between border-b border-white/[0.06] px-5 sm:px-8">
                <div className="text-xs text-slate-500">Fireblock <span className="px-1 text-slate-700">/</span> <span className="text-slate-300">Local control center</span></div>
                <div className="flex items-center gap-2 rounded-full border border-white/[0.08] bg-white/[0.025] px-3 py-1.5 text-[11px] text-slate-400"><span className="size-1.5 rounded-full bg-lime-300" /> Loopback protected</div>
              </header>
              <main className="mx-auto min-h-[calc(100vh-3.5rem)] max-w-[1440px] px-5 py-7 sm:px-8 lg:px-10">{children}</main>
            </div>
          </div>
        </ToastProvider>
      </body>
    </html>
  );
}
