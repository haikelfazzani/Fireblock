"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { ReactNode } from "react";

const items = [
  { href: "/", label: "Overview", icon: <path d="m3 10 9-7 9 7v10a1 1 0 0 1-1 1h-5v-6h-6v6H4a1 1 0 0 1-1-1z" /> },
  { href: "/check", label: "Check", icon: <><circle cx="10.8" cy="10.8" r="6.8" /><path d="m16 16 4.5 4.5M8 10.8h5.6M10.8 8v5.6" /></> },
  { href: "/manage/hosts", label: "Hosts", icon: <><circle cx="12" cy="12" r="9" /><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18" /></> },
  { href: "/manage/firewall", label: "Firewall", icon: <><path d="M12 3 19 6v5c0 4.2-2.8 7.6-7 10-4.2-2.4-7-5.8-7-10V6z" /><path d="m9 12 2 2 4-4" /></> },
  { href: "/report", label: "Threat Feeds", icon: <><circle cx="12" cy="12" r="8.5" /><circle cx="12" cy="12" r="4" /><path d="M12 3.5V7M12 17v3.5M3.5 12H7M17 12h3.5" /></> },
];

function NavigationIcon({ children }: { children: ReactNode }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" className="size-[17px]" aria-hidden="true">
      {children}
    </svg>
  );
}

export default function PrimaryNavigation() {
  const pathname = usePathname();

  return (
    <nav className="flex gap-1 overflow-x-auto px-3 pb-3 lg:flex-col" aria-label="Primary navigation">
      {items.map((item) => {
        const active = item.href === "/" ? pathname === "/" : pathname === item.href || pathname.startsWith(`${item.href}/`);
        return (
          <Link
            key={item.href}
            href={item.href}
            aria-current={active ? "page" : undefined}
            className={`group flex shrink-0 items-center gap-3 rounded-xl px-3 py-2.5 text-[13px] transition ${
              active
                ? "bg-lime-300/[0.09] font-medium text-lime-100 ring-1 ring-inset ring-lime-200/[0.13]"
                : "text-slate-400 hover:bg-white/[0.05] hover:text-slate-100"
            }`}
          >
            <span className={`grid size-7 place-items-center rounded-lg transition ${active ? "bg-lime-300/[0.12] text-lime-200" : "bg-white/[0.035] text-slate-500 group-hover:text-slate-300"}`}>
              <NavigationIcon>{item.icon}</NavigationIcon>
            </span>
            {item.label}
          </Link>
        );
      })}
    </nav>
  );
}
