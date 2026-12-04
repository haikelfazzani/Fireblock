"use client";

import Link from "next/link";
import { ReactNode, useCallback, useEffect, useState } from "react";

type DashboardData = {
  platform: {
    os?: string;
    is_admin?: boolean;
    backend?: string;
    active_firewall_rules?: number;
    firewall_status_error?: string;
  };
  configuredApiKeys: Record<string, boolean>;
  entries: { counts: { hosts: number; firewall: number } };
  report: {
    counts: Record<string, number>;
    updatedAt?: string | null;
    sources: Record<string, { status?: string; count?: number; note?: string; error?: string }>;
    errors?: unknown[];
  };
  events: Array<{ timestamp: string; action: string; value?: string; verdict?: string; status?: string }>;
};

type IconName = "shield" | "globe" | "radar" | "activity" | "key" | "refresh";

const ICON_PATHS: Record<IconName, ReactNode> = {
  shield: (
    <>
      <path d="M12 3l7 2.8v5.4c0 4.3-2.9 7.7-7 9.8-4.1-2.1-7-5.5-7-9.8V5.8L12 3z" />
      <path d="m9 12 2 2 4-4.5" />
    </>
  ),
  globe: (
    <>
      <circle cx="12" cy="12" r="8.5" />
      <path d="M3.5 12h17M12 3.5c2.4 2.3 3.6 5.2 3.6 8.5s-1.2 6.2-3.6 8.5c-2.4-2.3-3.6-5.2-3.6-8.5s1.2-6.2 3.6-8.5z" />
    </>
  ),
  radar: (
    <>
      <circle cx="12" cy="12" r="8.5" />
      <circle cx="12" cy="12" r="4" />
      <path d="M12 3.5V7M12 17v3.5M3.5 12H7M17 12h3.5" />
    </>
  ),
  activity: <path d="M3 12h4l2.5-7 4 14 2.5-7H21" />,
  key: (
    <>
      <circle cx="8" cy="14" r="4" />
      <path d="m11 11 8.5-8.5M15 7l2.5 2.5M18 4l2 2" />
    </>
  ),
  refresh: <path d="M20 12a8 8 0 1 1-2.3-5.6M20 4v4.5h-4.5" />,
};

function Icon({ name, className = "size-4" }: { name: IconName; className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" className={className} aria-hidden="true">
      {ICON_PATHS[name]}
    </svg>
  );
}

async function getJson<T>(url: string): Promise<T> {
  const response = await fetch(url, { cache: "no-store" });
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.error || `Unable to load dashboard data (HTTP ${response.status}).`);
  return payload as T;
}

function formatStamp(iso?: string) {
  if (!iso) return "—";
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
}

function relativeTime(iso?: string) {
  if (!iso) return "";
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return "";
  const difference = Date.now() - then;
  const future = difference < 0;
  const minutes = Math.round(Math.abs(difference) / 60000);
  if (minutes < 1) return "just now";
  const format = (value: string) => future ? `in ${value}` : `${value} ago`;
  if (minutes < 60) return format(`${minutes}m`);
  const hours = Math.round(minutes / 60);
  if (hours < 24) return format(`${hours}h`);
  return format(`${Math.round(hours / 24)}d`);
}

function eventTone(event: DashboardData["events"][number]) {
  const label = `${event.status || ""} ${event.verdict || ""}`.toLowerCase();
  if (label.includes("malicious") || label.includes("error") || label.includes("fail")) return "rose";
  if (label.includes("suspicious") || label.includes("warn") || label.includes("partial")) return "amber";
  return "mint";
}

const TONE_CLASSES = {
  mint: "border-lime-300/25 bg-lime-300/10 text-lime-200",
  amber: "border-amber-300/25 bg-amber-300/10 text-amber-200",
  rose: "border-rose-300/25 bg-rose-300/10 text-rose-200",
} as const;

const PROVIDER_LABELS: Record<string, string> = {
  virustotal: "VirusTotal",
  abuseipdb: "AbuseIPDB",
  otx: "AlienVault OTX",
  abusech: "Abuse.ch",
  phishstats: "PhishStats",
};

function providerLabel(name: string) {
  return PROVIDER_LABELS[name] || name.replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

function MetricCard({ label, value, note, icon, accent = false, loading = false }: {
  label: string;
  value: string;
  note: string;
  icon: IconName;
  accent?: boolean;
  loading?: boolean;
}) {
  if (loading) {
    return (
      <div className="rounded-2xl border border-white/[0.07] bg-[#111618] p-5">
        <div className="flex items-center justify-between gap-3">
          <div className="h-3 w-28 animate-pulse rounded bg-white/[0.06]" />
          <div className="size-8 animate-pulse rounded-lg bg-white/[0.05]" />
        </div>
        <div className="mt-5 h-8 w-24 animate-pulse rounded bg-white/[0.07]" />
        <div className="mt-3 h-3 w-36 animate-pulse rounded bg-white/[0.04]" />
      </div>
    );
  }
  return (
    <div className="group rounded-2xl border border-white/[0.07] bg-gradient-to-b from-[#141b1c] to-[#111618] p-5 shadow-[0_12px_35px_rgba(0,0,0,0.12)] transition duration-200 hover:-translate-y-0.5 hover:border-white/[0.12]">
      <div className="flex items-center justify-between gap-3">
        <span className="text-[11px] font-medium uppercase tracking-[0.08em] text-slate-400">{label}</span>
        <span className={`grid size-8 place-items-center rounded-lg border transition ${accent ? "border-lime-300/25 bg-lime-300/10 text-lime-200" : "border-white/[0.07] bg-white/[0.03] text-slate-500 group-hover:text-slate-300"}`}>
          <Icon name={icon} className="size-4" />
        </span>
      </div>
      <div className="mt-4 text-[28px] font-semibold leading-8 tracking-tight text-slate-100 tabular-nums">{value}</div>
      <p className="mt-1.5 text-[11px] leading-4 text-slate-500">{note}</p>
    </div>
  );
}

export default function HomePage() {
  const [data, setData] = useState<DashboardData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);

  const refresh = useCallback(async (showSpinner = true) => {
    if (showSpinner) setLoading(true);
    try {
      const [status, entries, report, logs] = await Promise.all([
        getJson<{ platform: DashboardData["platform"]; configuredApiKeys: Record<string, boolean> }>("/api/status"),
        getJson<DashboardData["entries"]>("/api/entries?resource=firewall&offset=0&limit=1"),
        getJson<DashboardData["report"]>("/api/report"),
        getJson<{ events: DashboardData["events"] }>("/api/logs"),
      ]);
      setData({
        platform: status.platform,
        configuredApiKeys: status.configuredApiKeys || {},
        entries,
        report,
        events: logs.events || [],
      });
      setError(null);
      setLastUpdated(new Date());
    } catch (cause) {
      const message = cause instanceof Error ? cause.message : "Unable to load dashboard data.";
      setError(message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { void refresh(); }, [refresh]);

  useEffect(() => {
    const timer = window.setInterval(() => void refresh(false), 60_000);
    return () => window.clearInterval(timer);
  }, [refresh]);

  const sourceRows = Object.entries(data?.report.sources || {});
  const healthyFeeds = sourceRows.filter(([, source]) => source.status === "ok").length;
  const totalFeeds = sourceRows.length;
  const reportCounts = data?.report.counts || {};
  const indicatorCount = Object.values(reportCounts).reduce((sum, value) => sum + (Number(value) || 0), 0);
  const reportUpdatedAt = data?.report.updatedAt || undefined;
  const reportUpdatedLabel = reportUpdatedAt ? relativeTime(reportUpdatedAt) : "timestamp unavailable";
  const recentEvents = [...(data?.events || [])].sort((a, b) => String(a.timestamp).localeCompare(String(b.timestamp))).slice(-6).reverse();
  const configuredProviders = Object.entries(data?.configuredApiKeys || {}).filter(([, enabled]) => enabled).map(([name]) => name);
  const reportErrors = Array.isArray(data?.report.errors) ? data.report.errors.length : 0;
  const firewallStatusUnknown = data ? data.platform.active_firewall_rules === undefined || (data.platform.active_firewall_rules ?? -1) < 0 : false;
  const allFeedsHealthy = totalFeeds > 0 && healthyFeeds === totalFeeds;

  const reportBreakdown = [
    { key: "ips_v4", label: "IPv4 addresses" },
    { key: "ips_v6", label: "IPv6 addresses" },
    { key: "cidrs_v4", label: "IPv4 ranges" },
    { key: "cidrs_v6", label: "IPv6 ranges" },
    { key: "domains", label: "Domains" },
  ];

  return (
    <div className="space-y-8">
      <section className="relative isolate overflow-hidden rounded-3xl border border-white/[0.09] bg-[radial-gradient(ellipse_at_78%_10%,rgba(190,242,100,0.13),transparent_35%),linear-gradient(130deg,#171e1e,#101415_58%,#0e1212)] px-6 py-7 shadow-[0_24px_70px_rgba(0,0,0,0.22)] sm:px-9 sm:py-9">
        <div className="pointer-events-none absolute -right-16 -top-36 size-[28rem] rounded-full border border-lime-200/[0.08] shadow-[0_0_0_42px_rgba(190,242,100,0.018),0_0_0_84px_rgba(190,242,100,0.012),0_0_0_126px_rgba(190,242,100,0.008)]" />
        <div className="pointer-events-none absolute inset-0 -z-10 bg-[linear-gradient(rgba(255,255,255,0.018)_1px,transparent_1px),linear-gradient(90deg,rgba(255,255,255,0.018)_1px,transparent_1px)] bg-[size:42px_42px] [mask-image:linear-gradient(to_right,black,transparent_75%)]" />
        <div className="relative flex flex-col justify-between gap-8 xl:flex-row xl:items-center">
          <div className="max-w-2xl">
            <div className="inline-flex items-center gap-2 rounded-full border border-lime-200/15 bg-lime-200/[0.06] px-3 py-1.5 text-[10px] font-semibold uppercase tracking-[0.16em] text-lime-200">
              <span className="size-1.5 rounded-full bg-lime-300 shadow-[0_0_9px_rgba(190,242,100,0.8)]" /> Local security overview
            </div>
            <h1 className="mt-5 text-3xl font-semibold tracking-[-0.05em] text-white sm:text-[2.65rem]">Security, at a glance.</h1>
            <p className="mt-3 max-w-xl text-sm leading-6 text-slate-400">Monitor local protections, investigate suspicious indicators, and manage the rules Fireblock applies to this device.</p>
            <div className="mt-6 flex flex-wrap items-center gap-x-5 gap-y-2 text-[11px]">
              <span className="inline-flex items-center gap-2 text-slate-300">
                <span className={`size-2 rounded-full ${firewallStatusUnknown ? "bg-amber-300" : (data?.platform.active_firewall_rules ?? 0) > 0 ? "bg-lime-300 shadow-[0_0_9px_rgba(190,242,100,0.55)]" : "bg-slate-500"}`} />
                {!data ? "Checking firewall status…" : firewallStatusUnknown ? "Firewall status unavailable" : (data.platform.active_firewall_rules ?? 0) > 0 ? "Firewall protection active" : "No active firewall rules"}
              </span>
              <span className="text-slate-600">•</span>
              <span className="text-slate-400">{!data ? "Loading threat feed status" : totalFeeds ? `${healthyFeeds} of ${totalFeeds} feeds healthy at last report` : "No saved threat feed report"}</span>
            </div>
          </div>
          <div className="flex min-w-0 flex-col gap-3 sm:flex-row xl:w-[340px] xl:flex-col">
            <div className="rounded-2xl border border-white/[0.09] bg-[#0b1010]/55 p-4 backdrop-blur-md sm:min-w-[220px] xl:min-w-0">
              <div className="flex items-center justify-between gap-3">
                <span className="text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">Device status</span>
                <span className="rounded-full border border-white/[0.08] bg-white/[0.03] px-2 py-1 text-[9px] font-medium uppercase tracking-wide text-slate-400">Local</span>
              </div>
              <div className="mt-3 flex items-end justify-between gap-3">
                <div>
                  <p className="text-sm font-medium text-slate-100">{data?.platform.os || "Connecting to device…"}</p>
                  <p className="mt-1 text-[11px] text-slate-500">{data?.platform.backend || "Waiting for system status"}</p>
                </div>
                <span className={`mb-0.5 shrink-0 rounded-lg px-2.5 py-1.5 text-[10px] font-medium ${data?.platform.is_admin ? "bg-lime-300/[0.1] text-lime-200" : data ? "bg-amber-300/[0.09] text-amber-200" : "bg-white/[0.05] text-slate-400"}`}>{data ? data.platform.is_admin ? "Elevated" : "Standard access" : "Loading"}</span>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button type="button" onClick={() => void refresh()} disabled={loading} className="inline-flex h-10 items-center gap-2 rounded-xl border border-white/[0.1] bg-white/[0.04] px-4 text-xs font-medium text-slate-200 transition hover:border-white/[0.17] hover:bg-white/[0.08] disabled:opacity-50">
                <Icon name="refresh" className={`size-3.5 ${loading ? "animate-spin" : ""}`} /> Refresh
              </button>
              <Link href="/check" className="inline-flex h-10 items-center gap-2 rounded-xl bg-lime-300 px-4 text-xs font-semibold text-[#151a0f] shadow-[0_6px_22px_rgba(190,242,100,0.12)] transition hover:bg-lime-200">Check an indicator <span aria-hidden="true">↗</span></Link>
              {lastUpdated && <span className="ml-auto text-[10px] text-slate-500" title={formatStamp(lastUpdated.toISOString())}>Updated {lastUpdated.toLocaleTimeString()}</span>}
            </div>
          </div>
        </div>
        <div className="relative mt-8 flex flex-wrap gap-x-6 gap-y-3 border-t border-white/[0.07] pt-5 text-[11px] text-slate-500">
          <span><span className="mr-2 text-slate-600">DEVICE</span><strong className="font-medium text-slate-300">{data?.platform.os || "Loading…"}</strong></span>
          <span><span className="mr-2 text-slate-600">BACKEND</span><strong className="font-medium text-slate-300">{data?.platform.backend || "—"}</strong></span>
          <span><span className="mr-2 text-slate-600">PRIVILEGES</span><strong className={data?.platform.is_admin ? "font-medium text-lime-200" : "font-medium text-amber-200"}>{data ? data.platform.is_admin ? "Elevated" : "Standard user" : "—"}</strong></span>
          {data && (
            <span className="ml-auto hidden items-center gap-1.5 sm:inline-flex">
              <span className={`size-1.5 rounded-full ${allFeedsHealthy ? "bg-lime-300" : totalFeeds ? "bg-amber-300" : "bg-slate-600"}`} />
            <span className="text-slate-400">{allFeedsHealthy ? "All feeds healthy at last report" : totalFeeds ? `${healthyFeeds}/${totalFeeds} feeds healthy at last report` : "No saved feed report"}</span>
            </span>
          )}
        </div>
      </section>

      {error && (
        <section role="status" className="flex flex-col gap-3 rounded-2xl border border-rose-300/20 bg-rose-300/[0.05] px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <p className="text-sm font-medium text-rose-100">{data ? "Showing the last available overview" : "Dashboard data could not be loaded"}</p>
            <p className="mt-1 text-xs text-rose-100/60">{error}</p>
          </div>
          <button type="button" onClick={() => void refresh()} className="inline-flex h-9 shrink-0 items-center gap-2 rounded-lg border border-rose-300/25 bg-rose-300/10 px-4 text-xs font-medium text-rose-100 transition hover:bg-rose-300/20">
            <Icon name="refresh" className="size-3.5" /> Try again
          </button>
        </section>
      )}

      <section>
        <div className="mb-4 flex items-end justify-between gap-4">
          <div><p className="text-[10px] font-semibold uppercase tracking-[0.17em] text-slate-500">At a glance</p><h2 className="mt-1 text-lg font-semibold tracking-tight">Protection status</h2></div>
          <span className="text-[11px] text-slate-600">{loading && !data ? "Syncing local state…" : "Live local data"}</span>
        </div>
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <MetricCard icon="shield" label="Saved firewall entries" value={data ? Number(data.entries.counts.firewall || 0).toLocaleString() : "—"} note={firewallStatusUnknown ? "Live firewall state unavailable" : `${data?.platform.active_firewall_rules ?? 0} active OS rules`} accent={!firewallStatusUnknown && (data?.platform.active_firewall_rules ?? 0) > 0} loading={loading && !data} />
          <MetricCard icon="globe" label="Saved hosts mappings" value={data ? Number(data.entries.counts.hosts || 0).toLocaleString() : "—"} note="Fireblock-managed entries" loading={loading && !data} />
          <MetricCard icon="radar" label="Saved threat indicators" value={data ? indicatorCount.toLocaleString() : "—"} note={data ? `Report updated ${reportUpdatedLabel}` : "Latest local report"} loading={loading && !data} />
          <MetricCard icon="activity" label="Feed health" value={totalFeeds ? `${healthyFeeds}/${totalFeeds}` : "—"} note={totalFeeds ? `Last report ${reportUpdatedLabel}` : "No saved feed report"} accent={allFeedsHealthy} loading={loading && !data} />
        </div>
      </section>

      {data && (
        <section className="overflow-hidden rounded-2xl border border-white/[0.07] bg-[#111618]">
          <div className="flex items-center justify-between border-b border-white/[0.06] px-5 py-4">
            <div><p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">Saved report</p><h2 className="mt-1 text-sm font-semibold">Threat intelligence snapshot</h2><p className="mt-1 text-[10px] text-slate-500">{reportUpdatedAt ? `Updated ${formatStamp(reportUpdatedAt)}` : "Saved report timestamp unavailable"}</p></div>
            <Link href="/report" className="shrink-0 text-[11px] text-lime-200/80 hover:text-lime-100">View report ↗</Link>
          </div>
          <div className="grid grid-cols-2 gap-px bg-white/[0.05] sm:grid-cols-3 xl:grid-cols-6">
            {reportBreakdown.map((item) => (
              <div key={item.key} className="bg-[#111618] px-5 py-4">
                <p className="text-[10px] font-medium uppercase tracking-[0.1em] text-slate-500">{item.label}</p>
                <p className="mt-1.5 text-xl font-semibold tabular-nums text-slate-100">{Number(reportCounts[item.key] || 0).toLocaleString()}</p>
              </div>
            ))}
            <div className="bg-[#111618] px-5 py-4">
              <p className="text-[10px] font-medium uppercase tracking-[0.1em] text-slate-500">Fetch errors</p>
              <p className={`mt-1.5 text-xl font-semibold tabular-nums ${reportErrors ? "text-amber-200" : "text-slate-100"}`}>{reportErrors.toLocaleString()}</p>
            </div>
          </div>
        </section>
      )}

      {!data?.platform.is_admin && data && (
        <section className="flex flex-col gap-3 rounded-xl border border-amber-300/15 bg-amber-200/[0.04] px-4 py-3 sm:flex-row sm:items-center sm:justify-between">
          <div><p className="text-xs font-medium text-amber-100">Administrator access is not enabled</p><p className="mt-1 text-[11px] text-amber-100/55">You can review and prepare entries. Applying changes to the system may require elevated privileges.</p></div>
          <span className="shrink-0 rounded-md border border-amber-200/15 px-2.5 py-1.5 text-[10px] text-amber-100/70">READ / PREVIEW</span>
        </section>
      )}

      <div className="grid gap-5 xl:grid-cols-[1.4fr_0.9fr]">
        <section className="overflow-hidden rounded-2xl border border-white/[0.07] bg-[#111618]">
          <div className="flex items-center justify-between border-b border-white/[0.06] px-5 py-4">
            <div><p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">Activity stream</p><h2 className="mt-1 text-sm font-semibold">Recent events</h2></div>
            <Link href="/check" className="text-[11px] text-lime-200/80 hover:text-lime-100">View activity ↗</Link>
          </div>
          <div className="divide-y divide-white/[0.045]">
            {recentEvents.map((event, index) => {
              const tone = eventTone(event);
              const stamp = formatStamp(event.timestamp);
              const ago = relativeTime(event.timestamp);
              return (
                <div key={`${event.timestamp}-${event.action}-${index}`} className="grid grid-cols-[1fr_auto] items-center gap-3 px-5 py-3.5 sm:grid-cols-[minmax(0,1fr)_auto_auto]">
                  <div className="min-w-0">
                    <p className="truncate text-xs font-medium capitalize text-slate-200">{event.action.replaceAll("_", " ")}</p>
                    <p className="mt-1 truncate font-mono text-[10px] text-slate-500">{event.value || event.verdict || "Local operation"}</p>
                  </div>
                  <span className={`justify-self-end rounded-md border px-2 py-1 text-[9px] font-medium uppercase tracking-wide ${TONE_CLASSES[tone]}`}>{event.status || event.verdict || "logged"}</span>
                  <time className="col-span-2 text-right text-[10px] text-slate-600 sm:col-span-1" dateTime={event.timestamp} title={stamp !== "—" ? stamp : undefined}>
                    {ago || stamp}
                  </time>
                </div>
              );
            })}
            {!recentEvents.length && (
              <div className="px-5 py-10 text-center">
                <div className="mx-auto mb-3 grid size-10 place-items-center rounded-xl border border-white/[0.07] bg-white/[0.03] text-slate-500"><Icon name="activity" className="size-4" /></div>
                <p className="text-sm text-slate-400">No activity recorded yet</p>
                <p className="mt-1 text-xs text-slate-600">Checks and local rule changes will appear here.</p>
              </div>
            )}
          </div>
        </section>

        <div className="space-y-5">
          <section className="rounded-2xl border border-white/[0.07] bg-[#111618] p-5">
            <div className="flex items-start justify-between gap-3">
              <div><p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">Quick actions</p><h2 className="mt-1 text-sm font-semibold">Manage your device</h2></div>
              <span className="rounded-full border border-white/[0.08] px-2.5 py-1 text-[9px] text-slate-500">LOCAL ONLY</span>
            </div>
            <div className="mt-5 space-y-2">
              {[
                { href: "/manage/hosts", title: "Hosts mappings", detail: `${data?.entries.counts.hosts?.toLocaleString() ?? "—"} managed entries`, icon: "globe" as IconName },
                { href: "/manage/firewall", title: "Firewall rules", detail: `${data?.entries.counts.firewall?.toLocaleString() ?? "—"} managed entries`, icon: "shield" as IconName },
                { href: "/report", title: "Threat feeds", detail: `${healthyFeeds} of ${totalFeeds} sources healthy at last report`, icon: "radar" as IconName },
              ].map((action) => (
                <Link key={action.href} href={action.href} className="group flex items-center gap-3 rounded-xl border border-white/[0.055] bg-white/[0.015] p-3 transition hover:border-lime-200/20 hover:bg-white/[0.035]">
                  <span className="grid size-9 shrink-0 place-items-center rounded-lg border border-white/[0.06] bg-white/[0.03] text-lime-200"><Icon name={action.icon} className="size-4" /></span>
                  <span className="min-w-0 flex-1"><strong className="block text-xs font-medium text-slate-200">{action.title}</strong><span className="mt-1 block text-[10px] text-slate-500">{action.detail}</span></span>
                  <span className="text-sm text-slate-600 transition group-hover:translate-x-0.5 group-hover:text-lime-200">↗</span>
                </Link>
              ))}
            </div>
            <div className="mt-5 border-t border-white/[0.06] pt-4">
              <div className="flex items-center justify-between text-[10px]">
                <span className="flex items-center gap-1.5 text-slate-500"><Icon name="key" className="size-3" /> Configured API keys</span>
                <strong className="font-medium tabular-nums text-slate-300">{configuredProviders.length}</strong>
              </div>
              {configuredProviders.length > 0 && (
                <div className="mt-2.5 flex flex-wrap gap-1.5">
                  {configuredProviders.map((name) => (
                    <span key={name} className="rounded-md border border-white/[0.07] bg-white/[0.03] px-2 py-1 text-[9px] font-medium text-slate-400">{providerLabel(name)}</span>
                  ))}
                </div>
              )}
              {configuredProviders.length === 0 && <p className="mt-2 text-[10px] leading-4 text-slate-600">No API keys configured. Built-in feeds remain available.</p>}
            </div>
            {firewallStatusUnknown && <p className="mt-3 rounded-lg border border-rose-300/10 bg-rose-300/[0.035] p-3 text-[10px] leading-5 text-rose-100/70">{data?.platform.firewall_status_error || "Active firewall state could not be read. Refresh status from Firewall to try again."}</p>}
          </section>

          <section className="overflow-hidden rounded-2xl border border-white/[0.07] bg-[#111618]">
            <div className="flex items-center justify-between border-b border-white/[0.06] px-5 py-4">
              <div><p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">Feed health</p><h2 className="mt-1 text-sm font-semibold">Threat sources</h2></div>
              <span className={`rounded-full px-2.5 py-1 text-[9px] font-medium ${allFeedsHealthy ? "bg-lime-300/10 text-lime-200" : totalFeeds ? "bg-amber-300/10 text-amber-200" : "bg-white/[0.04] text-slate-500"}`}>
                {allFeedsHealthy ? "Healthy at last report" : `${healthyFeeds}/${totalFeeds || "—"}`}
              </span>
            </div>
            <div className="max-h-72 divide-y divide-white/[0.045] overflow-y-auto">
              {sourceRows.map(([name, source]) => {
                const ok = source.status === "ok";
                const failed = source.status === "error";
                return (
                  <div key={name} className="flex items-center gap-3 px-5 py-2.5">
                    <span className={`size-1.5 shrink-0 rounded-full ${ok ? "bg-lime-300 shadow-[0_0_8px_rgba(190,242,100,0.5)]" : failed ? "bg-rose-400" : "bg-amber-300"}`} />
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-xs font-medium text-slate-300">{name}</span>
                      {(source.note || source.error) && <span className="block truncate text-[10px] text-slate-600" title={source.note || source.error}>{source.error || source.note}</span>}
                    </span>
                    <span className="shrink-0 text-[10px] tabular-nums text-slate-500">{typeof source.count === "number" ? source.count.toLocaleString() : "—"}</span>
                  </div>
                );
              })}
              {!sourceRows.length && <p className="px-5 py-8 text-center text-xs text-slate-600">No feed report saved yet. Run an update to populate sources.</p>}
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
