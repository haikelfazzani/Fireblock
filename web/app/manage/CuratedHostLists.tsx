"use client";

import { FormEvent, useCallback, useEffect, useState } from "react";
import { useToast } from "../components/ToastProvider";

type PresetCategory = "threat" | "scam" | "telemetry";

type HostPreset = {
  id: string;
  name: string;
  category: PresetCategory;
  description: string;
  url: string;
  approx_count: number;
  size_label: string;
  caution?: string;
};

type PresetPreviewItem = {
  domain: string;
  saved: boolean;
  blocked: boolean;
  source: string;
};

type PresetPreviewPage = {
  preset: HostPreset;
  total: number;
  allTotal: number;
  offset: number;
  limit: number;
  limits: { saved: number; max: number };
  items: PresetPreviewItem[];
};

const CATEGORY_LABELS: Record<"all" | PresetCategory, string> = {
  all: "All lists",
  threat: "Threat & Malware",
  scam: "Scam & Adware",
  telemetry: "Telemetry & Privacy",
};

const PREVIEW_PAGE_SIZE = 50;

async function readJson(response: Response) {
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.error || `Request failed (HTTP ${response.status}).`);
  return payload;
}

export default function CuratedHostLists({
  busy: parentBusy,
  isAdmin,
  onChanged,
}: {
  busy: boolean;
  isAdmin: boolean;
  onChanged: () => Promise<void>;
}) {
  const toast = useToast();
  const [presets, setPresets] = useState<HostPreset[]>([]);
  const [capacity, setCapacity] = useState<{ saved: number; max: number } | null>(null);
  const [loadingCatalog, setLoadingCatalog] = useState(true);
  const [category, setCategory] = useState<"all" | PresetCategory>("all");
  const [filterText, setFilterText] = useState("");
  const [selectedIds, setSelectedIds] = useState<Record<string, boolean>>({});
  const [working, setWorking] = useState(false);

  const [activePreset, setActivePreset] = useState<HostPreset | null>(null);
  const [preview, setPreview] = useState<PresetPreviewPage | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewSearchInput, setPreviewSearchInput] = useState("");
  const [previewSearch, setPreviewSearch] = useState("");
  const [selectedDomains, setSelectedDomains] = useState<Record<string, boolean>>({});
  const [confirmBlockSelected, setConfirmBlockSelected] = useState(false);

  const busy = parentBusy || working;

  const loadPresets = useCallback(async () => {
    setLoadingCatalog(true);
    try {
      const payload = await readJson(await fetch("/api/hosts/presets", { cache: "no-store" }));
      setPresets(payload.presets || []);
      setCapacity(payload.limits?.hosts || null);
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : "Unable to load curated hosts blocklists.");
    } finally {
      setLoadingCatalog(false);
    }
  }, [toast]);

  useEffect(() => {
    void loadPresets();
  }, [loadPresets]);

  const loadPreview = useCallback(
    async (presetId: string, offset = 0, search = previewSearch, refresh = false) => {
      setPreviewLoading(true);
      try {
        const params = new URLSearchParams({
          id: presetId,
          offset: String(offset),
          limit: String(PREVIEW_PAGE_SIZE),
        });
        if (search) params.set("search", search);
        if (refresh) params.set("refresh", "1");
        const payload = (await readJson(
          await fetch(`/api/hosts/presets/preview?${params}`, { cache: "no-store" }),
        )) as PresetPreviewPage;
        setPreview(payload);
        setCapacity(payload.limits);
      } catch (cause) {
        toast.error(cause instanceof Error ? cause.message : "Unable to fetch this curated blocklist.");
      } finally {
        setPreviewLoading(false);
      }
    },
    [previewSearch, toast],
  );

  useEffect(() => {
    if (!activePreset) return;
    function onKeyDown(event: KeyboardEvent) {
      if (event.key !== "Escape") return;
      if (confirmBlockSelected) {
        setConfirmBlockSelected(false);
      } else if (!working) {
        setActivePreset(null);
        setPreview(null);
        setSelectedDomains({});
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [activePreset, confirmBlockSelected, working]);

  function openPreview(preset: HostPreset) {
    setActivePreset(preset);
    setPreview(null);
    setPreviewSearchInput("");
    setPreviewSearch("");
    setSelectedDomains({});
    setConfirmBlockSelected(false);
    void loadPreview(preset.id, 0, "", false);
  }

  function closePreview() {
    if (working) return;
    setActivePreset(null);
    setPreview(null);
    setSelectedDomains({});
    setConfirmBlockSelected(false);
  }

  async function stagePresetIds(ids: string[]) {
    if (!ids.length) return;
    setWorking(true);
    let totalAdded = 0;
    let totalExisting = 0;
    let totalCapped = 0;
    const succeeded: string[] = [];
    try {
      for (const id of ids) {
        const payload = await readJson(
          await fetch("/api/hosts/presets/add", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ id, applyBlock: false }),
          }),
        );
        totalAdded += Number(payload.added || 0);
        totalExisting += Number(payload.skippedExisting || 0);
        totalCapped += Number(payload.cappedRemaining || 0);
        succeeded.push(id);
      }
      setSelectedIds((current) => {
        const next = { ...current };
        for (const id of succeeded) delete next[id];
        return next;
      });
      await Promise.all([onChanged(), loadPresets()]);
      if (activePreset && succeeded.includes(activePreset.id)) {
        await loadPreview(activePreset.id, preview?.offset ?? 0, previewSearch, false);
      }
      const parts: string[] = [];
      if (totalAdded > 0) parts.push(`staged ${totalAdded.toLocaleString()} domain${totalAdded === 1 ? "" : "s"}`);
      if (totalExisting > 0) parts.push(`${totalExisting.toLocaleString()} already in your list`);
      if (totalCapped > 0) parts.push(`${totalCapped.toLocaleString()} skipped at limit`);
      toast.success(
        parts.length
          ? `${parts.join(" · ")}. Nothing was blocked automatically.`
          : "All domains in the selected list are already in your review list.",
      );
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : "Unable to stage curated blocklist.");
    } finally {
      setWorking(false);
    }
  }

  async function addFromPreview({
    values,
    applyBlock,
  }: {
    values?: string[];
    applyBlock: boolean;
  }) {
    if (!activePreset) return;
    setWorking(true);
    try {
      const body: Record<string, unknown> = {
        id: activePreset.id,
        applyBlock,
      };
      if (values) {
        body.values = values;
      } else if (previewSearch) {
        body.search = previewSearch;
      }
      const payload = await readJson(
        await fetch("/api/hosts/presets/add", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        }),
      );
      setConfirmBlockSelected(false);
      if (values) {
        setSelectedDomains((current) => {
          const next = { ...current };
          for (const domain of values) delete next[domain];
          return next;
        });
      }
      await Promise.all([
        onChanged(),
        loadPresets(),
        loadPreview(activePreset.id, preview?.offset ?? 0, previewSearch, false),
      ]);
      const parts: string[] = [];
      if (payload.added > 0) parts.push(`added ${Number(payload.added).toLocaleString()} to your list`);
      if (payload.blocked && payload.blockedCount > 0) {
        parts.push(`blocked ${Number(payload.blockedCount).toLocaleString()} on this device`);
      }
      if (payload.skippedExisting > 0) parts.push(`${Number(payload.skippedExisting).toLocaleString()} already saved`);
      if (payload.cappedRemaining > 0) parts.push(`${Number(payload.cappedRemaining).toLocaleString()} skipped at limit`);
      toast.success(parts.length ? `${parts.join(" · ")}.` : "No new changes were needed.");
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : "Unable to update hosts from this curated list.");
    } finally {
      setWorking(false);
    }
  }

  function submitPreviewSearch(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!activePreset) return;
    const nextSearch = previewSearchInput.trim();
    setPreviewSearch(nextSearch);
    void loadPreview(activePreset.id, 0, nextSearch, false);
  }

  const needle = filterText.trim().toLowerCase();
  const visiblePresets = presets.filter((preset) => {
    if (category !== "all" && preset.category !== category) return false;
    if (!needle) return true;
    return (
      preset.name.toLowerCase().includes(needle) ||
      preset.description.toLowerCase().includes(needle) ||
      preset.url.toLowerCase().includes(needle)
    );
  });

  const checkedPresetIds = Object.keys(selectedIds).filter((id) => selectedIds[id]);
  const checkedDomainList = Object.keys(selectedDomains).filter((domain) => selectedDomains[domain]);
  const previewItems = preview?.items || [];
  const allPreviewPageChecked =
    previewItems.length > 0 && previewItems.every((item) => Boolean(selectedDomains[item.domain]));

  function togglePreviewPage() {
    if (!previewItems.length) return;
    setSelectedDomains((current) => {
      const next = { ...current };
      for (const item of previewItems) {
        if (allPreviewPageChecked) {
          delete next[item.domain];
        } else {
          next[item.domain] = true;
        }
      }
      return next;
    });
  }

  return (
    <>
      <section className="overflow-hidden rounded-2xl border border-white/[0.07] bg-[#111618]">
        <div className="flex flex-col gap-4 border-b border-white/[0.06] p-5 lg:flex-row lg:items-end lg:justify-between">
          <div>
            <p className="text-[10px] font-semibold uppercase tracking-[0.15em] text-lime-200/75">
              Curated hosts blocklists
            </p>
            <h2 className="mt-1 text-base font-semibold text-slate-100">
              Recommended lists of hosts to block
            </h2>
            <p className="mt-1 max-w-2xl text-xs leading-5 text-slate-400">
              Choose which threat, scam, or telemetry lists to stage into your review list, or open any list to pick individual domains. Nothing is written to your system hosts file until you choose Block.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {capacity && (
              <span className="rounded-lg border border-white/[0.08] bg-[#0b0f10] px-2.5 py-1.5 font-mono text-[11px] text-slate-400">
                {capacity.saved.toLocaleString()} / {capacity.max.toLocaleString()} saved
              </span>
            )}
            {checkedPresetIds.length > 0 && (
              <>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void stagePresetIds(checkedPresetIds)}
                  className="h-9 rounded-lg bg-lime-300 px-3.5 text-xs font-semibold text-[#151a0f] transition hover:bg-lime-200 disabled:opacity-50"
                >
                  {working ? "Staging…" : `Stage ${checkedPresetIds.length} selected list${checkedPresetIds.length === 1 ? "" : "s"}`}
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => setSelectedIds({})}
                  className="h-9 rounded-lg border border-white/10 px-3 text-xs text-slate-300 hover:bg-white/[0.04]"
                >
                  Clear
                </button>
              </>
            )}
          </div>
        </div>

        <div className="flex flex-col gap-3 border-b border-white/[0.06] px-5 py-3.5 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex flex-wrap gap-1.5">
            {(["all", "threat", "scam", "telemetry"] as const).map((item) => (
              <button
                key={item}
                type="button"
                onClick={() => setCategory(item)}
                className={`h-8 rounded-lg px-3 text-[11px] font-medium transition ${
                  category === item
                    ? "bg-lime-300/15 text-lime-200 border border-lime-200/30"
                    : "border border-white/[0.08] text-slate-400 hover:bg-white/[0.04] hover:text-slate-200"
                }`}
              >
                {CATEGORY_LABELS[item]}
              </button>
            ))}
          </div>
          <input
            aria-label="Filter curated blocklists"
            value={filterText}
            onChange={(event) => setFilterText(event.target.value)}
            placeholder="Filter lists (e.g. stalkerware, telemetry, scam)"
            className="h-9 w-full rounded-lg border border-white/10 bg-[#0b0f10] px-3 text-xs text-slate-200 outline-none placeholder:text-slate-600 focus:border-lime-200/40 sm:w-72"
          />
        </div>

        <div className="grid gap-3 p-5 md:grid-cols-2 xl:grid-cols-3">
          {loadingCatalog && (
            <p className="col-span-full py-6 text-center text-xs text-slate-500">
              Loading curated hosts blocklists…
            </p>
          )}
          {!loadingCatalog && !visiblePresets.length && (
            <p className="col-span-full py-6 text-center text-xs text-slate-500">
              No curated lists match this filter.
            </p>
          )}
          {visiblePresets.map((preset) => {
            const checked = Boolean(selectedIds[preset.id]);
            return (
              <div
                key={preset.id}
                className={`flex flex-col justify-between gap-3 rounded-xl border p-4 transition ${
                  checked
                    ? "border-lime-200/35 bg-lime-200/[0.03]"
                    : "border-white/[0.07] bg-[#0d1113]"
                }`}
              >
                <div className="space-y-2">
                  <div className="flex items-start gap-2.5">
                    <input
                      type="checkbox"
                      aria-label={`Select ${preset.name}`}
                      checked={checked}
                      disabled={busy}
                      onChange={() =>
                        setSelectedIds((current) => ({
                          ...current,
                          [preset.id]: !current[preset.id],
                        }))
                      }
                      className="mt-1 h-4 w-4 shrink-0 accent-lime-300"
                    />
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <h3 className="text-xs font-semibold text-slate-100">{preset.name}</h3>
                      </div>
                      <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[10px] text-slate-500">
                        <span className="rounded border border-white/[0.08] px-1.5 py-0.5 uppercase tracking-wide text-slate-400">
                          {CATEGORY_LABELS[preset.category]}
                        </span>
                        <span className="font-mono">~{preset.approx_count.toLocaleString()} domains</span>
                        <span>·</span>
                        <span>{preset.size_label}</span>
                      </div>
                    </div>
                  </div>
                  <p className="text-[11px] leading-5 text-slate-400">{preset.description}</p>
                  {preset.caution && (
                    <p className="rounded-lg border border-amber-300/15 bg-amber-300/[0.04] px-2.5 py-1.5 text-[10px] leading-4 text-amber-200/80">
                      {preset.caution}
                    </p>
                  )}
                  <p className="truncate font-mono text-[10px] text-slate-600" title={preset.url}>
                    {preset.url}
                  </p>
                </div>

                <div className="flex flex-wrap gap-2 pt-1">
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => openPreview(preset)}
                    className="h-8 flex-1 rounded-lg border border-white/10 bg-white/[0.03] px-3 text-[11px] font-medium text-slate-200 transition hover:bg-white/[0.07] disabled:opacity-50"
                  >
                    Browse &amp; pick
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void stagePresetIds([preset.id])}
                    className="h-8 rounded-lg bg-lime-300 px-3 text-[11px] font-semibold text-[#151a0f] transition hover:bg-lime-200 disabled:opacity-50"
                  >
                    Stage list
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      </section>

      {activePreset && (
        <div
          className="fixed inset-0 z-50 flex justify-end bg-black/70 backdrop-blur-[2px]"
          onClick={closePreview}
          role="dialog"
          aria-modal="true"
          aria-label={`Browse ${activePreset.name}`}
        >
          <aside
            className="flex h-full w-full max-w-2xl flex-col border-l border-white/10 bg-[#0d1113] shadow-2xl"
            onClick={(event) => event.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-4 border-b border-white/[0.07] p-5">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-[10px] font-semibold uppercase tracking-[0.15em] text-lime-200/80">
                    {CATEGORY_LABELS[activePreset.category]}
                  </span>
                  {preview && (
                    <span className="font-mono text-[10px] text-slate-500">
                      {preview.allTotal.toLocaleString()} domains · {preview.limits.saved.toLocaleString()} / {preview.limits.max.toLocaleString()} saved
                    </span>
                  )}
                </div>
                <h2 className="mt-1 text-lg font-semibold text-white">{activePreset.name}</h2>
                <p className="mt-1 text-xs leading-5 text-slate-400">{activePreset.description}</p>
              </div>
              <div className="flex shrink-0 gap-2">
                <button
                  type="button"
                  disabled={previewLoading || busy}
                  onClick={() => void loadPreview(activePreset.id, preview?.offset ?? 0, previewSearch, true)}
                  className="h-8 rounded-lg border border-white/10 px-2.5 text-[11px] text-slate-300 hover:bg-white/[0.05] disabled:opacity-40"
                >
                  Refresh
                </button>
                <button
                  type="button"
                  disabled={working}
                  onClick={closePreview}
                  className="h-8 rounded-lg border border-white/10 px-2.5 text-[11px] text-slate-300 hover:bg-white/[0.05] disabled:opacity-40"
                >
                  Close
                </button>
              </div>
            </div>

            <div className="space-y-3 border-b border-white/[0.07] p-4">
              <form onSubmit={submitPreviewSearch} className="flex gap-2">
                <input
                  aria-label="Search domains in this curated list"
                  value={previewSearchInput}
                  onChange={(event) => setPreviewSearchInput(event.target.value)}
                  placeholder="Search domains in this list…"
                  className="h-9 min-w-0 flex-1 rounded-lg border border-white/10 bg-[#080b0c] px-3 font-mono text-xs text-slate-200 outline-none placeholder:text-slate-600 focus:border-lime-200/40"
                />
                <button
                  type="submit"
                  disabled={previewLoading}
                  className="h-9 rounded-lg border border-white/10 px-3 text-xs text-slate-200 hover:bg-white/[0.05]"
                >
                  Search
                </button>
                {previewSearch && (
                  <button
                    type="button"
                    onClick={() => {
                      setPreviewSearchInput("");
                      setPreviewSearch("");
                      void loadPreview(activePreset.id, 0, "", false);
                    }}
                    className="h-9 rounded-lg px-2.5 text-xs text-slate-400 hover:text-white"
                  >
                    Clear
                  </button>
                )}
              </form>

              <div className="flex flex-wrap items-center justify-between gap-2">
                <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-300">
                  <input
                    type="checkbox"
                    checked={allPreviewPageChecked}
                    disabled={!previewItems.length || previewLoading}
                    onChange={togglePreviewPage}
                    className="h-4 w-4 accent-lime-300"
                  />
                  <span>Select page ({checkedDomainList.length} selected)</span>
                </label>

                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    disabled={busy || !checkedDomainList.length}
                    onClick={() => void addFromPreview({ values: checkedDomainList, applyBlock: false })}
                    className="h-8 rounded-lg border border-white/10 bg-white/[0.04] px-3 text-[11px] font-medium text-slate-200 hover:bg-white/[0.08] disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    Add selected to list
                  </button>
                  <button
                    type="button"
                    disabled={busy || !checkedDomainList.length}
                    onClick={() => setConfirmBlockSelected(true)}
                    className="h-8 rounded-lg bg-lime-300 px-3 text-[11px] font-semibold text-[#151a0f] hover:bg-lime-200 disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    Block selected
                  </button>
                  <button
                    type="button"
                    disabled={busy || !preview || !preview.total}
                    onClick={() => void addFromPreview({ applyBlock: false })}
                    className="h-8 rounded-lg border border-lime-200/20 px-3 text-[11px] text-lime-200/90 hover:bg-lime-200/[0.08] disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    {previewSearch ? `Stage ${preview?.total ?? 0} matching` : "Stage entire list"}
                  </button>
                </div>
              </div>

              {confirmBlockSelected && checkedDomainList.length > 0 && (
                <div className="rounded-xl border border-amber-300/25 bg-amber-300/[0.06] p-3.5 text-xs">
                  <p className="font-semibold text-amber-100">
                    Block {checkedDomainList.length} selected domain{checkedDomainList.length === 1 ? "" : "s"} in your system hosts file?
                  </p>
                  <p className="mt-1 text-[11px] leading-5 text-slate-300">
                    This saves the selected domains to your list and writes <span className="font-mono">0.0.0.0</span> mappings to your device hosts file.
                    {!isAdmin && " Administrator/root access is required to modify the system hosts file."}
                  </p>
                  <div className="mt-3 flex gap-2">
                    <button
                      type="button"
                      disabled={working}
                      onClick={() => void addFromPreview({ values: checkedDomainList, applyBlock: true })}
                      className="h-8 rounded-lg bg-lime-300 px-3 text-[11px] font-semibold text-[#151a0f] hover:bg-lime-200 disabled:opacity-50"
                    >
                      {working ? "Applying…" : "Confirm & block on device"}
                    </button>
                    <button
                      type="button"
                      disabled={working}
                      onClick={() => setConfirmBlockSelected(false)}
                      className="h-8 rounded-lg border border-white/10 px-3 text-[11px] text-slate-300 hover:bg-white/[0.05]"
                    >
                      Cancel
                    </button>
                  </div>
                </div>
              )}
            </div>

            <div className="flex-1 overflow-y-auto divide-y divide-white/[0.045]">
              {previewLoading && (
                <div className="px-5 py-12 text-center text-xs text-slate-400">
                  Fetching and parsing {activePreset.name}…
                </div>
              )}
              {!previewLoading && !previewItems.length && (
                <div className="px-5 py-12 text-center text-xs text-slate-500">
                  {previewSearch ? "No domains in this list match your search." : "No domains found in this list."}
                </div>
              )}
              {!previewLoading &&
                previewItems.map((item) => {
                  const isChecked = Boolean(selectedDomains[item.domain]);
                  return (
                    <label
                      key={item.domain}
                      className="flex cursor-pointer items-center gap-3 px-5 py-2.5 transition hover:bg-white/[0.025]"
                    >
                      <input
                        type="checkbox"
                        checked={isChecked}
                        onChange={() =>
                          setSelectedDomains((current) => ({
                            ...current,
                            [item.domain]: !current[item.domain],
                          }))
                        }
                        className="h-4 w-4 shrink-0 accent-lime-300"
                      />
                      <span className="min-w-0 flex-1 break-all font-mono text-xs text-slate-200">
                        {item.domain}
                      </span>
                      {item.blocked ? (
                        <span className="rounded border border-lime-200/25 bg-lime-200/10 px-2 py-0.5 text-[10px] uppercase tracking-wide text-lime-200">
                          Blocked
                        </span>
                      ) : item.saved ? (
                        <span className="rounded border border-white/15 bg-white/[0.04] px-2 py-0.5 text-[10px] uppercase tracking-wide text-slate-300">
                          In your list
                        </span>
                      ) : (
                        <span className="text-[10px] text-slate-600">Not saved</span>
                      )}
                    </label>
                  );
                })}
            </div>

            {preview && preview.total > 0 && (
              <div className="flex items-center justify-between border-t border-white/[0.07] px-5 py-3 text-xs text-slate-400">
                <span className="text-[11px]">
                  Showing {(preview.offset + 1).toLocaleString()}–
                  {Math.min(preview.offset + preview.items.length, preview.total).toLocaleString()} of{" "}
                  {preview.total.toLocaleString()}
                </span>
                <div className="flex gap-2">
                  <button
                    type="button"
                    disabled={previewLoading || preview.offset === 0}
                    onClick={() =>
                      void loadPreview(
                        activePreset.id,
                        Math.max(0, preview.offset - PREVIEW_PAGE_SIZE),
                        previewSearch,
                        false,
                      )
                    }
                    className="h-8 rounded-lg border border-white/10 px-3 text-[11px] text-slate-300 hover:bg-white/[0.05] disabled:opacity-40"
                  >
                    Previous
                  </button>
                  <button
                    type="button"
                    disabled={previewLoading || preview.offset + preview.items.length >= preview.total}
                    onClick={() =>
                      void loadPreview(
                        activePreset.id,
                        preview.offset + PREVIEW_PAGE_SIZE,
                        previewSearch,
                        false,
                      )
                    }
                    className="h-8 rounded-lg border border-white/10 px-3 text-[11px] text-slate-300 hover:bg-white/[0.05] disabled:opacity-40"
                  >
                    Next
                  </button>
                </div>
              </div>
            )}
          </aside>
        </div>
      )}
    </>
  );
}
