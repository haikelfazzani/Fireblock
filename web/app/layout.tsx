import type { Metadata } from "next";
import Link from "next/link";
import PrimaryNavigation from "./components/PrimaryNavigation";
import { ToastProvider } from "./components/ToastProvider";
import "./globals.css";

export const metadata: Metadata = {
  title: "Fireblock — Local Security Console",
  description: "Inspect threat indicators and manage Fireblock-owned hosts and firewall rules on this device.",
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>
        <ToastProvider>
          <div className="min-h-screen bg-[#0a0d0e] text-slate-100 lg:flex">
            <aside className="border-b border-white/[0.07] bg-[#0d1112] lg:fixed lg:inset-y-0 lg:flex lg:w-64 lg:flex-col lg:border-b-0 lg:border-r lg:border-white/[0.07]">
              <Link href="/" className="flex items-center gap-3 px-5 py-5">
                <span className="grid size-10 place-items-center rounded-xl bg-lime-300 text-sm font-black text-[#14190e] shadow-[0_0_28px_rgba(190,242,100,0.16)]">FB</span>
                <span><strong className="block text-sm tracking-wide text-slate-100">FIREBLOCK</strong><span className="text-[10px] font-medium tracking-[0.12em] text-slate-500">LOCAL SECURITY</span></span>
              </Link>
              <div className="px-5 pb-3 pt-5 text-[10px] font-semibold uppercase tracking-[0.18em] text-slate-600">Workspace</div>
              <PrimaryNavigation />
              <div className="mt-auto hidden p-4 lg:block">
                <div className="rounded-xl border border-white/[0.07] bg-gradient-to-br from-white/[0.035] to-transparent p-4">
                  <div className="flex items-center gap-2 text-xs font-medium text-slate-300"><span className="size-2 rounded-full bg-lime-300 shadow-[0_0_10px_rgba(190,242,100,0.6)]" /> Local device</div>
                  <p className="mt-2 text-[11px] leading-5 text-slate-500">System changes are limited to Fireblock-managed entries.</p>
                </div>
              </div>
            </aside>
            <div className="min-w-0 flex-1 lg:ml-64">
              <header className="sticky top-0 z-30 flex h-14 items-center justify-between border-b border-white/[0.06] bg-[#0a0d0e]/90 px-5 backdrop-blur-xl sm:px-8">
                <div className="text-xs text-slate-500">Fireblock <span className="px-1.5 text-slate-700">/</span> <span className="text-slate-300">Local control center</span></div>
                <div className="flex items-center gap-2 rounded-full border border-lime-200/[0.12] bg-lime-200/[0.04] px-3 py-1.5 text-[10px] font-medium tracking-wide text-slate-300"><span className="size-1.5 rounded-full bg-lime-300 shadow-[0_0_8px_rgba(190,242,100,0.65)]" /> LOCAL DEVICE</div>
              </header>
              <main className="mx-auto min-h-[calc(100vh-3.5rem)] max-w-[1500px] px-5 py-7 sm:px-8 sm:py-9 lg:px-10">{children}</main>
            </div>
          </div>
        </ToastProvider>
      </body>
    </html>
  );
}
