"use client";

import { FormEvent, useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useToast } from "../components/ToastProvider";
import CuratedHostLists from "./CuratedHostLists";

type Resource = "hosts" | "firewall";
type HostEntry = { domain: string; address: string; source: string; blocked: boolean };
type FirewallEntry = { value: string; source: string; kind: string; blocked: boolean };
type EntryPage = {
  hosts: HostEntry[];
  firewall: FirewallEntry[];
  counts: { hosts: number; firewall: number };
  page: { offset: number; limit: number; resource: string };
};
type AppliedHostEntry = { domain: string; address: string };
type PlatformStatus = {
  os?: string;
  is_admin?: boolean;
  backend?: string;
  hosts_path?: string;
  active_firewall_rules?: number;
  active_hosts_entries?: AppliedHostEntry[];
  active_firewall_entries?: string[];
  firewall_status_error?: string;
};

const PAGE_SIZE = 10;

async function readJson(response: Response) {
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.error || `Request failed (HTTP ${response.status}).`);
  return payload;
}

export default function ManageEntries({ resource }: { resource: Resource }) {
  const toast = useToast();
  const isHosts = resource === "hosts";
  const [rows, setRows] = useState<Array<HostEntry | FirewallEntry>>([]);
  const [total, setTotal] = useState(0);
  const [nextOffset, setNextOffset] = useState(0);
  const [status, setStatus] = useState<PlatformStatus | null>(null);
  const [searchText, setSearchText] = useState("");
  const [search, setSearch] = useState("");
  const [domain, setDomain] = useState("");
  const [address, setAddress] = useState("0.0.0.0");
  const [firewallValue, setFirewallValue] = useState("");
  const [importUrl, setImportUrl] = useState("");
  const [editing, setEditing] = useState("");
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [selectedRows, setSelectedRows] = useState<Record<string, boolean>>({});

  const load = useCallback(async (offset = 0, append = false) => {
    setLoading(true);
    try {
      const query = new URLSearchParams({
        resource,
        offset: String(offset),
        limit: String(PAGE_SIZE),
        search,
      });
      const [entriesResponse, statusResponse] = await Promise.all([
        fetch(`/api/entries?${query}`, { cache: "no-store" }),
        fetch(isHosts ? "/api/hosts/status" : "/api/status", { cache: "no-store" }),
      ]);
      const [page, statusBody] = await Promise.all([readJson(entriesResponse), readJson(statusResponse)]) as [EntryPage, { platform: PlatformStatus }];
      const pageRows = isHosts ? page.hosts : page.firewall;
      setRows((current) => append ? [...current, ...pageRows] : pageRows);
      if (!append) setSelectedRows({});
      setTotal(page.counts[resource]);
      setNextOffset(offset + pageRows.length);
      setStatus(statusBody.platform);
    } finally {
      setLoading(false);
    }
  }, [isHosts, resource, search]);

  useEffect(() => {
    void load().catch((cause) => toast.error(cause instanceof Error ? cause.message : "Unable to load saved entries."));
  }, [load, toast]);

  async function mutate(method: "POST" | "PUT" | "DELETE", body: object) {
    setBusy(true);
    try {
      const payload = await readJson(await fetch(`/api/entries/${resource}`, {
        method,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      }));
      setEditing("");
      setDomain("");
      setAddress("0.0.0.0");
      setFirewallValue("");
      await load();
      toast.success(method === "DELETE" ? "Entry removed from your list." : "Entry saved. It will not be blocked until you choose Block.");
      return payload;
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : "Unable to save entry.");
      return null;
    } finally {
      setBusy(false);
    }
  }

  function submitEntry(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const method = editing ? "PUT" : "POST";
    const entry = isHosts ? { domain, address } : { value: firewallValue };
    void mutate(method, editing ? { oldValue: editing, entry } : entry);
  }

  async function changeBlockState(value: string, currentlyBlocked: boolean) {
    setBusy(true);
    try {
      const action = currentlyBlocked ? "unblock" : "block";
      await readJson(await fetch(`/api/entries/${resource}/${action}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ value }),
      }));
      await load();
      toast.success(currentlyBlocked ? `${value} was removed from the active block.` : `${value} is now blocked on this device.`);
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : `Unable to ${currentlyBlocked ? "unblock" : "block"} this entry.`);
    } finally {
      setBusy(false);
    }
  }

  async function importList(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    try {
      const payload = await readJson(await fetch("/api/import", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ resource, url: importUrl }),
      }));
      setImportUrl("");
      await load();
      toast.success(`Imported ${payload.added} candidate${payload.added === 1 ? "" : "s"}; ${payload.skipped} invalid or duplicate lines skipped. Nothing was blocked.`);
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : "Unable to import this list.");
    } finally {
      setBusy(false);
    }
  }

  async function restoreDefaultHosts() {
    const confirmed = window.confirm(
      "Replace the entire Windows hosts file with the Microsoft default sample? Existing custom lines will be removed. Fireblock will save a timestamped backup first.",
    );
    if (!confirmed) return;
    setBusy(true);
    try {
      const payload = await readJson(await fetch("/api/hosts/restore-default", { method: "POST" }));
      await load();
      const backup = payload.result.backup_path ? ` Backup: ${payload.result.backup_path}` : "";
      toast.success(`Windows hosts file restored to the Microsoft default.${backup}`);
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : "Unable to restore the default hosts file.");
    } finally {
      setBusy(false);
    }
  }

  async function clearFirewallBlocks() {
    const confirmed = window.confirm(
      "Clear all active Fireblock-managed IP/CIDR firewall blocks? Rules owned by Windows, Linux, and other apps outside Fireblock will not be changed. Saved candidates remain in your list.",
    );
    if (!confirmed) return;
    setBusy(true);
    try {
      await readJson(await fetch("/api/firewall/clear", { method: "POST" }));
      await load();
      toast.success("Active Fireblock firewall blocks were cleared. Saved candidates were kept.");
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : "Unable to clear Fireblock firewall blocks.");
    } finally {
      setBusy(false);
    }
  }

  function deleteEntry(value: string, blocked: boolean) {
    const detail = blocked
      ? `Remove ${value} from your list and unblock it on this device?`
      : `Remove ${value} from your saved list?`;
    if (window.confirm(detail)) void mutate("DELETE", { oldValue: value });
  }

  async function batchChangeBlockState(values: string[], shouldBlock: boolean) {
    if (!values.length) return;
    const confirmed = window.confirm(
      shouldBlock
        ? `Block ${values.length} selected domain${values.length === 1 ? "" : "s"} in your system hosts file?`
        : `Unblock ${values.length} selected domain${values.length === 1 ? "" : "s"} from your system hosts file?`,
    );
    if (!confirmed) return;
    setBusy(true);
    try {
      const action = shouldBlock ? "block" : "unblock";
      await readJson(await fetch(`/api/entries/${resource}/${action}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ values }),
      }));
      await load();
      toast.success(
        shouldBlock
          ? `${values.length} selected domain${values.length === 1 ? "" : "s"} blocked on this device.`
          : `${values.length} selected domain${values.length === 1 ? "" : "s"} removed from the active block.`,
      );
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : `Unable to ${shouldBlock ? "block" : "unblock"} selected entries.`);
    } finally {
      setBusy(false);
    }
  }

  async function batchDeleteHosts(values: string[]) {
    if (!values.length) return;
    const confirmed = window.confirm(
      `Remove ${values.length} selected domain${values.length === 1 ? "" : "s"} from your saved list (and unblock any active mappings)?`,
    );
    if (!confirmed) return;
    await mutate("DELETE", { values });
  }

  const activeHosts = new Set((status?.active_hosts_entries || []).map(
    (item) => `${item.domain.toLowerCase()}=${item.address.toLowerCase()}`,
  ));
  const activeFirewall = new Set((status?.active_firewall_entries || []).map((value) => value.toLowerCase()));
  const firewallUnknown = status?.active_firewall_rules === undefined || status.active_firewall_rules < 0;
  const firewallRules = status?.active_firewall_rules ?? 0;
  const currentCount = rows.length;
  const selectedList = rows
    .map((entry) => (isHosts ? (entry as HostEntry).domain : (entry as FirewallEntry).value))
    .filter((value) => Boolean(selectedRows[value]));
  const allLoadedSelected = currentCount > 0 && selectedList.length === currentCount;

  return (
    <div className="space-y-7">
      <header className="flex flex-col justify-between gap-5 border-b border-white/[0.07] pb-6 sm:flex-row sm:items-end">
        <div>
          <div className="text-[10px] font-semibold uppercase tracking-[0.18em] text-lime-200/75">Managed protection <span className="px-1 text-slate-700">/</span> {resource}</div>
          <h1 className="mt-2 text-3xl font-semibold tracking-[-0.045em] text-white">{isHosts ? "Domain blocks" : "IP & network blocks"}</h1>
          <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-400">
            {isHosts
              ? "Save domains for review, then block individual choices in your system hosts file."
              : "Save public IPs and CIDR ranges for review, then apply individual choices to the system firewall."}
          </p>
        </div>
        <Link href={isHosts ? "/manage/firewall" : "/manage/hosts"} className="inline-flex h-9 items-center justify-center rounded-lg border border-white/10 px-3 text-xs text-slate-300 transition hover:bg-white/[0.05]">
          {isHosts ? "Manage firewall →" : "Manage hosts →"}
        </Link>
      </header>

      <section className="grid gap-3 sm:grid-cols-3">
        <div className="rounded-xl border border-white/[0.07] bg-[#111618] p-4">
          <p className="text-[10px] font-medium uppercase tracking-[0.13em] text-slate-500">Saved candidates</p>
          <p className="mt-2 text-2xl font-semibold text-slate-100">{total.toLocaleString()}</p>
          <p className="mt-1 text-[10px] text-slate-600">Nothing is applied automatically</p>
        </div>
        <div className="rounded-xl border border-white/[0.07] bg-[#111618] p-4">
          <p className="text-[10px] font-medium uppercase tracking-[0.13em] text-slate-500">Device</p>
          <p className="mt-2 text-sm font-semibold capitalize text-slate-100">{status?.os || "Checking…"}</p>
          <p className={`mt-1 text-[10px] ${status?.is_admin ? "text-lime-200/70" : "text-amber-200/70"}`}>{status?.is_admin ? "Administrator access available" : "Standard access — blocking requires elevation"}</p>
        </div>
        <div className="rounded-xl border border-white/[0.07] bg-[#111618] p-4">
          <p className="text-[10px] font-medium uppercase tracking-[0.13em] text-slate-500">Active {isHosts ? "hosts mappings" : "firewall rules"}</p>
          <p className="mt-2 text-sm font-semibold text-slate-100">{isHosts ? `${activeHosts.size} active mappings` : firewallUnknown ? "Status unavailable" : `${firewallRules} enabled rules`}</p>
          <p className="mt-1 truncate text-[10px] text-slate-600">{isHosts ? status?.hosts_path || "Reading system hosts file" : firewallUnknown ? status?.firewall_status_error || "Cannot inspect firewall state" : status?.backend || "System firewall"}</p>
        </div>
      </section>

      {isHosts && status?.os === "windows" && (
        <section className="flex flex-col gap-4 rounded-2xl border border-rose-300/15 bg-rose-300/[0.025] p-5 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <p className="text-[10px] font-semibold uppercase tracking-[0.15em] text-rose-200/70">Recovery action</p>
            <h2 className="mt-1 text-sm font-semibold text-slate-100">Restore Microsoft default hosts file</h2>
            <p className="mt-1 max-w-2xl text-[11px] leading-5 text-slate-500">Replaces the entire Windows hosts file, including custom lines. Fireblock creates a timestamped backup before writing the default sample.</p>
          </div>
          <button type="button" disabled={busy || !status.is_admin} onClick={() => void restoreDefaultHosts()} className="h-9 shrink-0 rounded-lg border border-rose-200/20 px-3 text-xs font-medium text-rose-100/80 transition hover:bg-rose-200/[0.06] disabled:cursor-not-allowed disabled:opacity-40">Restore default</button>
        </section>
      )}

      {!isHosts && (
        <section className="flex flex-col gap-4 rounded-2xl border border-rose-300/15 bg-rose-300/[0.025] p-5 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <p className="text-[10px] font-semibold uppercase tracking-[0.15em] text-rose-200/70">Recovery action</p>
            <h2 className="mt-1 text-sm font-semibold text-slate-100">Clear active Fireblock blocks</h2>
            <p className="mt-1 max-w-2xl text-[11px] leading-5 text-slate-500">Removes Fireblock-managed IP/CIDR block entries only. Other firewall rules, including Fireblock hardening rules, are preserved; saved candidates remain.</p>
          </div>
          <button type="button" disabled={busy || !status?.is_admin} onClick={() => void clearFirewallBlocks()} className="h-9 shrink-0 rounded-lg border border-rose-200/20 px-3 text-xs font-medium text-rose-100/80 transition hover:bg-rose-200/[0.06] disabled:cursor-not-allowed disabled:opacity-40">Clear active blocks</button>
        </section>
      )}

      <section className="grid gap-4 xl:grid-cols-2">
        <form onSubmit={submitEntry} className="rounded-2xl border border-white/[0.07] bg-[#111618] p-5">
          <div className="mb-4">
            <p className="text-[10px] font-semibold uppercase tracking-[0.15em] text-slate-500">{editing ? "Edit candidate" : "Manual entry"}</p>
            <h2 className="mt-1 text-sm font-semibold text-slate-100">{editing ? "Update saved entry" : "Add to review list"}</h2>
          </div>
          <div className="flex flex-col gap-3 sm:flex-row">
            {isHosts ? (
              <>
                <input aria-label="Domain" className="min-w-0 flex-1 rounded-lg border border-white/10 bg-[#0b0f10] px-3 py-2.5 font-mono text-xs text-slate-200 outline-none placeholder:text-slate-600 focus:border-lime-200/40" value={domain} onChange={(event) => setDomain(event.target.value)} placeholder="tracker.example" required />
                <input aria-label="Hosts mapping address" className="w-full rounded-lg border border-white/10 bg-[#0b0f10] px-3 py-2.5 font-mono text-xs text-slate-200 outline-none placeholder:text-slate-600 focus:border-lime-200/40 sm:w-36" value={address} onChange={(event) => setAddress(event.target.value)} required />
              </>
            ) : (
              <input aria-label="Public IP or CIDR range" className="min-w-0 flex-1 rounded-lg border border-white/10 bg-[#0b0f10] px-3 py-2.5 font-mono text-xs text-slate-200 outline-none placeholder:text-slate-600 focus:border-lime-200/40" value={firewallValue} onChange={(event) => setFirewallValue(event.target.value)} placeholder="45.155.205.233 or 185.220.101.0/24" required />
            )}
            <button type="submit" disabled={busy} className="h-10 shrink-0 rounded-lg bg-lime-300 px-4 text-xs font-semibold text-[#151a0f] transition hover:bg-lime-200 disabled:opacity-50">{editing ? "Save changes" : "Add candidate"}</button>
            {editing && <button type="button" className="h-10 rounded-lg border border-white/10 px-3 text-xs text-slate-300 hover:bg-white/[0.04]" onClick={() => { setEditing(""); setDomain(""); setAddress("0.0.0.0"); setFirewallValue(""); }}>Cancel</button>}
          </div>
          <p className="mt-3 text-[10px] leading-5 text-slate-600">Saving an entry only adds it to your list. Use the Block action below to change this device.</p>
        </form>

        <form onSubmit={importList} className="rounded-2xl border border-white/[0.07] bg-[#111618] p-5">
          <div className="mb-4">
            <p className="text-[10px] font-semibold uppercase tracking-[0.15em] text-slate-500">Bulk import</p>
            <h2 className="mt-1 text-sm font-semibold text-slate-100">Load a public .txt list</h2>
          </div>
          <div className="flex flex-col gap-3 sm:flex-row">
            <input aria-label="HTTPS URL to plain text list" type="url" required className="min-w-0 flex-1 rounded-lg border border-white/10 bg-[#0b0f10] px-3 py-2.5 font-mono text-xs text-slate-200 outline-none placeholder:text-slate-600 focus:border-lime-200/40" value={importUrl} onChange={(event) => setImportUrl(event.target.value)} placeholder="https://example.org/blocklist.txt" />
            <button type="submit" disabled={busy} className="h-10 shrink-0 rounded-lg border border-white/10 bg-white/[0.035] px-4 text-xs font-medium text-slate-200 transition hover:bg-white/[0.07] disabled:opacity-50">Import list</button>
          </div>
          <p className="mt-3 text-[10px] leading-5 text-slate-600">Public HTTPS text only · up to 2 MiB / 25,000 domains or 5,000 IP entries · imported lines are staged, never blocked automatically.</p>
        </form>
      </section>

      {isHosts && (
        <CuratedHostLists
          busy={busy}
          isAdmin={Boolean(status?.is_admin)}
          onChanged={() => load(0, false)}
        />
      )}

      <section className="overflow-hidden rounded-2xl border border-white/[0.07] bg-[#111618]">
        <div className="flex flex-col justify-between gap-4 border-b border-white/[0.06] p-5 sm:flex-row sm:items-center">
          <div>
            <p className="text-[10px] font-semibold uppercase tracking-[0.15em] text-slate-500">Your list</p>
            <h2 className="mt-1 text-sm font-semibold text-slate-100">{total.toLocaleString()} {isHosts ? "domains" : "addresses and ranges"}</h2>
          </div>
          <form onSubmit={(event) => { event.preventDefault(); setSearch(searchText.trim()); }} className="flex gap-2">
            <input aria-label="Search saved entries" className="h-9 w-full rounded-lg border border-white/10 bg-[#0b0f10] px-3 font-mono text-xs text-slate-200 outline-none placeholder:text-slate-600 focus:border-lime-200/40 sm:w-64" value={searchText} onChange={(event) => setSearchText(event.target.value)} placeholder={isHosts ? "Search domain or address" : "Search IP or CIDR"} />
            <button type="submit" className="h-9 rounded-lg border border-white/10 px-3 text-xs text-slate-300 hover:bg-white/[0.04]">Search</button>
            {search && <button type="button" className="h-9 rounded-lg px-2 text-xs text-slate-500 hover:text-white" onClick={() => { setSearchText(""); setSearch(""); }}>Clear</button>}
          </form>
        </div>
        {isHosts && currentCount > 0 && (
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/[0.06] bg-[#0d1113] px-5 py-3">
            <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={allLoadedSelected}
                disabled={busy}
                onChange={() => {
                  const next: Record<string, boolean> = {};
                  if (!allLoadedSelected) {
                    for (const entry of rows) {
                      next[(entry as HostEntry).domain] = true;
                    }
                  }
                  setSelectedRows(next);
                }}
                className="h-4 w-4 accent-lime-300"
              />
              <span>Select loaded ({selectedList.length} selected)</span>
            </label>
            {selectedList.length > 0 && (
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void batchChangeBlockState(selectedList, true)}
                  className="h-8 rounded-lg bg-lime-300 px-3 text-[11px] font-semibold text-[#151a0f] transition hover:bg-lime-200 disabled:opacity-40"
                >
                  Block selected
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void batchChangeBlockState(selectedList, false)}
                  className="h-8 rounded-lg border border-white/10 px-3 text-[11px] text-slate-300 transition hover:bg-white/[0.05] disabled:opacity-40"
                >
                  Unblock selected
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void batchDeleteHosts(selectedList)}
                  className="h-8 rounded-lg px-2.5 text-[11px] text-rose-300/80 transition hover:bg-rose-300/[0.06] hover:text-rose-200 disabled:opacity-40"
                >
                  Delete selected
                </button>
              </div>
            )}
          </div>
        )}
        <div className="divide-y divide-white/[0.045]">
          {(rows as Array<HostEntry | FirewallEntry>).map((entry) => {
            const value = isHosts ? (entry as HostEntry).domain : (entry as FirewallEntry).value;
            const liveBlocked = isHosts
              ? activeHosts.has(`${(entry as HostEntry).domain.toLowerCase()}=${(entry as HostEntry).address.toLowerCase()}`)
              : activeFirewall.has(value.toLowerCase());
            const blocked = liveBlocked;
            return (
              <div key={value} className="flex flex-col gap-3 px-5 py-4 sm:flex-row sm:items-center">
                {isHosts && (
                  <input
                    type="checkbox"
                    aria-label={`Select ${value}`}
                    checked={Boolean(selectedRows[value])}
                    disabled={busy}
                    onChange={() =>
                      setSelectedRows((current) => ({
                        ...current,
                        [value]: !current[value],
                      }))
                    }
                    className="h-4 w-4 shrink-0 accent-lime-300"
                  />
                )}
                <div className="min-w-0 flex-1">
                  <p className="break-all font-mono text-xs text-slate-200">{value}</p>
                  <p className="mt-1 text-[10px] text-slate-600">{isHosts ? `${(entry as HostEntry).address} · ` : `${(entry as FirewallEntry).kind} · `}{entry.source}</p>
                </div>
                <span className={`w-fit rounded-md border px-2 py-1 text-[9px] uppercase tracking-wide ${blocked ? "border-lime-200/20 bg-lime-200/[0.06] text-lime-200" : "border-white/[0.08] text-slate-500"}`}>
                  {blocked ? "Blocked" : isHosts || !firewallUnknown ? "Not blocked" : "Status unknown"}
                </span>
                <div className="flex flex-wrap gap-2">
                  <button type="button" disabled={busy || (isHosts ? false : firewallUnknown)} onClick={() => void changeBlockState(value, blocked)} className={`h-8 rounded-lg px-3 text-[11px] font-medium transition disabled:cursor-not-allowed disabled:opacity-40 ${blocked ? "border border-white/10 text-slate-300 hover:bg-white/[0.05]" : "bg-lime-300 text-[#151a0f] hover:bg-lime-200"}`}>
                    {blocked ? "Unblock" : "Block"}
                  </button>
                  <button type="button" disabled={busy || blocked} onClick={() => {
                    if (isHosts) {
                      const item = entry as HostEntry;
                      setDomain(item.domain);
                      setAddress(item.address);
                      setEditing(item.domain);
                    } else {
                      const item = entry as FirewallEntry;
                      setFirewallValue(item.value);
                      setEditing(item.value);
                    }
                    window.scrollTo({ top: 0, behavior: "smooth" });
                  }} className="h-8 rounded-lg border border-white/[0.08] px-3 text-[11px] text-slate-400 hover:bg-white/[0.04] disabled:opacity-40">Edit</button>
                  <button type="button" disabled={busy} onClick={() => deleteEntry(value, blocked)} className="h-8 rounded-lg px-2 text-[11px] text-rose-300/70 hover:bg-rose-300/[0.06] hover:text-rose-200 disabled:opacity-40">Delete</button>
                </div>
              </div>
            );
          })}
          {!currentCount && (
            <div className="px-5 py-12 text-center">
              <p className="text-sm text-slate-300">{loading ? "Loading saved entries…" : search ? "No entries match this search." : "Your review list is empty."}</p>
              <p className="mt-2 text-xs text-slate-600">{search ? "Try a different search term." : "Add an entry above or import a text list. Neither action changes your system."}</p>
            </div>
          )}
        </div>
        {nextOffset < total && (
          <div className="flex items-center justify-between border-t border-white/[0.06] px-5 py-4">
            <span className="text-[10px] text-slate-600">Showing {currentCount.toLocaleString()} of {total.toLocaleString()}</span>
            <button type="button" disabled={loading || busy} onClick={() => void load(nextOffset, true).catch((cause) => toast.error(cause instanceof Error ? cause.message : "Unable to load more entries."))} className="h-9 rounded-lg border border-white/10 px-4 text-xs text-slate-300 transition hover:bg-white/[0.05] disabled:opacity-50">{loading ? "Loading…" : "Load 10 more"}</button>
          </div>
        )}
      </section>

      <section className="rounded-xl border border-amber-200/10 bg-amber-100/[0.025] px-4 py-3">
        <p className="text-xs font-medium text-amber-100/80">Every system change is explicit</p>
        <p className="mt-1 text-[11px] leading-5 text-slate-500">
          Adding, editing, importing, searching, and feed updates only affect Fireblock’s saved review list. Only the per-entry <strong className="font-medium text-slate-300">Block</strong> button writes a hosts mapping or firewall rule. Blocking requires administrator/root privileges. {isHosts ? "Windows hosts updates preserve all existing content and use the standard Microsoft HOSTS template only if the file is empty." : "Firewall updates preserve the other currently active Fireblock-managed entries."}
        </p>
      </section>
    </div>
  );
}
