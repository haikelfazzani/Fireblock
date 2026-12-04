"use client";

import { FormEvent, useCallback, useEffect, useState } from "react";
import { useToast } from "../components/ToastProvider";

type SourceDetails = {
  status?: string;
  count?: number;
  note?: string;
  error?: string;
  description?: string;
  category?: string;
  kind?: string;
  url?: string;
  breakdown?: { ip?: number; cidr?: number; domain?: number };
};

type Report = {
  counts: Record<string, number>;
  sources: Record<string, SourceDetails>;
  errors: string[];
};

function formatBreakdown(breakdown?: { ip?: number; cidr?: number; domain?: number }): string[] {
  if (!breakdown) return [];
  const parts: string[] = [];
  if (breakdown.ip) parts.push(`${breakdown.ip.toLocaleString()} IP${breakdown.ip === 1 ? "" : "s"}`);
  if (breakdown.cidr) parts.push(`${breakdown.cidr.toLocaleString()} CIDR${breakdown.cidr === 1 ? "" : "s"}`);
  if (breakdown.domain) parts.push(`${breakdown.domain.toLocaleString()} domain${breakdown.domain === 1 ? "" : "s"}`);
  return parts;
}

function sourceHost(url?: string): string {
  if (!url) return "";
  try {
    return new URL(url).hostname;
  } catch {
    return "";
  }
}

type SourceIndicator = {
  value: string;
  kind: "ip" | "cidr" | "domain" | "unknown";
  resource: "hosts" | "firewall" | null;
  saved: boolean;
  blocked: boolean;
  sources: string[];
};

type SourcePageData = {
  source: string;
  total: number;
  counts: { ip: number; cidr: number; domain: number };
  offset: number;
  limit: number;
  limits: {
    hosts: { saved: number; max: number };
    firewall: { saved: number; max: number };
  };
  items: SourceIndicator[];
};

type ConfirmRequest = {
  mode: "single" | "selected" | "bulk";
  source: string;
  resource: "hosts" | "firewall";
  values?: string[];
  estimatedCount: number;
  defaultApplyBlock: boolean;
};

const SOURCE_PAGE_SIZE = 50;

export default function ReportPage() {
  const toast = useToast();
  const [report, setReport] = useState<Report | null>(null);
  const [loading, setLoading] = useState(false);

  const [selectedSource, setSelectedSource] = useState<string | null>(null);
  const [sourceData, setSourceData] = useState<SourcePageData | null>(null);
  const [sourceLoading, setSourceLoading] = useState(false);
  const [searchInput, setSearchInput] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [kindFilter, setKindFilter] = useState<"all" | "ip" | "cidr" | "domain">("all");
  const [selectedValues, setSelectedValues] = useState<Record<string, SourceIndicator>>({});

  const [confirmRequest, setConfirmRequest] = useState<ConfirmRequest | null>(null);
  const [applyBlock, setApplyBlock] = useState(false);
  const [submittingAdd, setSubmittingAdd] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const response = await fetch("/api/report", { cache: "no-store" });
      const payload = await response.json();
      if (!response.ok) throw new Error(payload.error || "Unable to load the saved threat report.");
      setReport(payload);
      if (payload.errors?.length) toast.error(payload.errors.join("\n"));
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : "Unable to load the threat report.");
    } finally {
      setLoading(false);
    }
  }, [toast]);

  const loadSource = useCallback(
    async (source: string, offset = 0, search = searchQuery, kind = kindFilter) => {
      setSourceLoading(true);
      try {
        const params = new URLSearchParams({
          source,
          offset: String(offset),
          limit: String(SOURCE_PAGE_SIZE),
        });
        if (search) params.set("search", search);
        if (kind !== "all") params.set("kind", kind);
        const response = await fetch(`/api/report/source?${params}`, { cache: "no-store" });
        const payload = await response.json();
        if (!response.ok) throw new Error(payload.error || "Unable to load feed indicators.");
        setSourceData(payload as SourcePageData);
      } catch (cause) {
        toast.error(cause instanceof Error ? cause.message : "Unable to load feed indicators.");
      } finally {
        setSourceLoading(false);
      }
    },
    [kindFilter, searchQuery, toast],
  );

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (!selectedSource && !confirmRequest) return;
    function onKeyDown(event: KeyboardEvent) {
      if (event.key !== "Escape") return;
      if (confirmRequest && !submittingAdd) {
        setConfirmRequest(null);
      } else if (selectedSource && !confirmRequest) {
        setSelectedSource(null);
        setSourceData(null);
        setSelectedValues({});
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [confirmRequest, selectedSource, submittingAdd]);

  async function update() {
    setLoading(true);
    try {
      const response = await fetch("/api/update", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      const payload = await response.json();
      if (!response.ok) throw new Error(payload.error || `Update failed (HTTP ${response.status}).`);
      toast.success("Threat feeds updated for review. No hosts or firewall rules were changed.");
      await load();
      if (selectedSource) {
        await loadSource(selectedSource, 0, searchQuery, kindFilter);
      }
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : "Unable to update feeds.");
    } finally {
      setLoading(false);
    }
  }

  function openSource(source: string) {
    if (selectedSource === source) {
      setSelectedSource(null);
      setSourceData(null);
      setSelectedValues({});
      return;
    }
    setSelectedSource(source);
    setSearchInput("");
    setSearchQuery("");
    setKindFilter("all");
    setSelectedValues({});
    void loadSource(source, 0, "", "all");
  }

  function submitSearch(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedSource) return;
    const nextSearch = searchInput.trim();
    setSearchQuery(nextSearch);
    void loadSource(selectedSource, 0, nextSearch, kindFilter);
  }

  function changeKind(nextKind: "all" | "ip" | "cidr" | "domain") {
    if (!selectedSource) return;
    setKindFilter(nextKind);
    void loadSource(selectedSource, 0, searchQuery, nextKind);
  }

  function toggleRowSelection(item: SourceIndicator) {
    if (!item.resource) return;
    setSelectedValues((current) => {
      const next = { ...current };
      if (next[item.value]) {
        delete next[item.value];
      } else {
        next[item.value] = item;
      }
      return next;
    });
  }

  function togglePageSelection() {
    if (!sourceData) return;
    const selectable = sourceData.items.filter((item) => item.resource !== null);
    if (!selectable.length) return;
    const allSelected = selectable.every((item) => Boolean(selectedValues[item.value]));
    setSelectedValues((current) => {
      const next = { ...current };
      for (const item of selectable) {
        if (allSelected) {
          delete next[item.value];
        } else {
          next[item.value] = item;
        }
      }
      return next;
    });
  }

  function openConfirmation(req: ConfirmRequest) {
    setApplyBlock(req.defaultApplyBlock);
    setConfirmRequest(req);
  }

  async function executeConfirmedAdd() {
    if (!confirmRequest) return;
    setSubmittingAdd(true);
    try {
      const body: Record<string, unknown> = {
        source: confirmRequest.source,
        resource: confirmRequest.resource,
        applyBlock,
      };
      if (confirmRequest.values) {
        body.values = confirmRequest.values;
      } else if (searchQuery) {
        body.search = searchQuery;
      }
      const response = await fetch("/api/report/add", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const payload = await response.json();
      if (!response.ok) {
        throw new Error(payload.error || `Unable to add entries (HTTP ${response.status}).`);
      }

      const targetLabel = confirmRequest.resource === "hosts" ? "hosts" : "firewall";
      const parts: string[] = [];
      if (payload.added > 0) parts.push(`added ${payload.added} to ${targetLabel}`);
      if (payload.blocked && payload.blockedCount > 0) parts.push(`blocked ${payload.blockedCount} on device`);
      if (payload.skippedExisting > 0) parts.push(`${payload.skippedExisting} already saved`);
      if (payload.cappedRemaining > 0) parts.push(`${payload.cappedRemaining} skipped due to list limit`);
      toast.success(parts.length ? `${parts.join(" · ")}.` : `No changes were needed for ${targetLabel}.`);

      if (confirmRequest.values) {
        const processed = new Set(confirmRequest.values);
        setSelectedValues((current) => {
          const next = { ...current };
          for (const key of processed) delete next[key];
          return next;
        });
      } else {
        setSelectedValues({});
      }
      setConfirmRequest(null);
      if (selectedSource) {
        await loadSource(selectedSource, sourceData?.offset ?? 0, searchQuery, kindFilter);
      }
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : "Unable to add indicators.");
    } finally {
      setSubmittingAdd(false);
    }
  }

  const totals = report?.counts || {};
  const sourceRows = Object.entries(report?.sources || {});
  const selectedList = Object.values(selectedValues);
  const selectedDomains = selectedList.filter((item) => item.resource === "hosts").map((item) => item.value);
  const selectedFirewall = selectedList.filter((item) => item.resource === "firewall").map((item) => item.value);
  const pageSelectable = (sourceData?.items || []).filter((item) => item.resource !== null);
  const allPageSelected = pageSelectable.length > 0 && pageSelectable.every((item) => Boolean(selectedValues[item.value]));
  const currentLimitInfo = confirmRequest && sourceData ? sourceData.limits[confirmRequest.resource] : null;
  const remainingCapacity = currentLimitInfo ? Math.max(0, currentLimitInfo.max - currentLimitInfo.saved) : null;

  return (
    <div className="container">
      <div className="page-heading heading-actions">
        <div>
          <span className="overline">THREAT INTELLIGENCE</span>
          <h1>Feed status</h1>
          <p>Review locally saved indicators, inspect fetched feed data, and add selected or bulk entries to Hosts or Firewall with confirmation.</p>
        </div>
        <div className="row">
          <button className="button button-primary" disabled={loading} onClick={() => void update()}>
            {loading ? "Updating feeds…" : "Update feeds"}
          </button>
        </div>
      </div>

      <section className="metric-grid">
        {[
          ["IPv4 addresses", totals.ips_v4],
          ["IPv6 addresses", totals.ips_v6],
          ["CIDR ranges", (totals.cidrs_v4 || 0) + (totals.cidrs_v6 || 0)],
          ["Domains", totals.domains],
        ].map(([label, count]) => (
          <div className="metric-card" key={label}>
            <span className="overline">{label}</span>
            <strong>{report ? Number(count || 0).toLocaleString() : "—"}</strong>
          </div>
        ))}
      </section>

      <section className="panel">
        <div className="section-heading">
          <div>
            <span className="overline">SAVED REPORT</span>
            <h2>Feed results</h2>
          </div>
          <span className="count-pill">{sourceRows.length} sources</span>
        </div>
        {!sourceRows.length && !loading && (
          <p className="empty-row">No saved report yet. Choose “Update feeds” to download indicators for review.</p>
        )}
        {!!sourceRows.length && (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Feed</th>
                  <th>Status</th>
                  <th>Indicators</th>
                  <th>Details</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {sourceRows.map(([name, item]) => {
                  const isActive = selectedSource === name;
                  return (
                    <tr
                      key={name}
                      className={`row-clickable ${isActive ? "row-selected" : ""}`}
                      onClick={() => openSource(name)}
                    >
                      <td className="mono">{name}</td>
                      <td>
                        <span className={`source-tag ${item.status === "ok" ? "source-ok" : ""}`}>
                          {item.status || "unknown"}
                        </span>
                      </td>
                      <td>{Number(item.count ?? 0).toLocaleString()}</td>
                      <td className="hint">
                        {(() => {
                          const breakdownParts = formatBreakdown(item.breakdown);
                          const host = sourceHost(item.url);
                          const noteOrError = item.error || item.note;
                          if (!item.description && !item.category && !breakdownParts.length && !noteOrError) {
                            return "—";
                          }
                          return (
                            <div style={{ display: "grid", gap: "5px" }}>
                              {item.description && (
                                <span style={{ color: "var(--ink)" }}>{item.description}</span>
                              )}
                              {(item.category || breakdownParts.length > 0 || host) && (
                                <div className="row" style={{ gap: "6px", flexWrap: "wrap" }}>
                                  {item.category && (
                                    <span className="count-pill" style={{ textTransform: "uppercase" }}>
                                      {item.category}
                                    </span>
                                  )}
                                  {breakdownParts.map((part) => (
                                    <span className="count-pill" key={part}>
                                      {part}
                                    </span>
                                  ))}
                                  {host && (
                                    <span className="mono" style={{ fontSize: "11px", color: "var(--quiet)" }}>
                                      {host}
                                    </span>
                                  )}
                                </div>
                              )}
                              {noteOrError && (
                                <span
                                  className="mono"
                                  style={{
                                    fontSize: "11px",
                                    color: item.status === "error" ? "#fca5a5" : "#fcd34d",
                                  }}
                                >
                                  {noteOrError}
                                </span>
                              )}
                            </div>
                          );
                        })()}
                      </td>
                      <td onClick={(event) => event.stopPropagation()}>
                        <button
                          type="button"
                          className="button button-sm"
                          onClick={() => openSource(name)}
                        >
                          {isActive ? "Hide results" : "View results"}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {selectedSource && (
        <div
          className="sidebar-backdrop"
          role="presentation"
          onClick={() => {
            setSelectedSource(null);
            setSourceData(null);
            setSelectedValues({});
          }}
        >
          <aside
            className="report-sidebar"
            role="complementary"
            aria-label={`Fetched data for ${selectedSource}`}
            onClick={(event) => event.stopPropagation()}
          >
            <div className="sidebar-header">
              <div className="section-heading" style={{ marginBottom: 0 }}>
                <div>
                  <span className="overline">FETCHED DATA</span>
                  <h2 className="mono">{selectedSource}</h2>
                  {report?.sources?.[selectedSource]?.description && (
                    <p className="hint" style={{ margin: "4px 0 0" }}>
                      {report.sources[selectedSource].description}
                    </p>
                  )}
                </div>
                <div className="row">
                  {sourceData && (
                    <>
                      {sourceData.counts.ip > 0 && <span className="count-pill">{sourceData.counts.ip.toLocaleString()} IPs</span>}
                      {sourceData.counts.cidr > 0 && <span className="count-pill">{sourceData.counts.cidr.toLocaleString()} CIDRs</span>}
                      {sourceData.counts.domain > 0 && <span className="count-pill">{sourceData.counts.domain.toLocaleString()} domains</span>}
                    </>
                  )}
                  <button
                    type="button"
                    className="button button-sm"
                    onClick={() => {
                      setSelectedSource(null);
                      setSourceData(null);
                      setSelectedValues({});
                    }}
                  >
                    Close
                  </button>
                </div>
              </div>
            </div>

            <div className="sidebar-controls">
              <div className="filter-bar">
                <form onSubmit={submitSearch} className="filter-form">
                  <input
                    aria-label="Filter fetched indicators"
                    className="input"
                    value={searchInput}
                    onChange={(event) => setSearchInput(event.target.value)}
                    placeholder="Filter by IP, CIDR, or domain"
                  />
                  <button type="submit" className="button button-sm" disabled={sourceLoading}>
                    Search
                  </button>
                  {searchQuery && (
                    <button
                      type="button"
                      className="button button-sm"
                      onClick={() => {
                        setSearchInput("");
                        setSearchQuery("");
                        void loadSource(selectedSource, 0, "", kindFilter);
                      }}
                    >
                      Clear
                    </button>
                  )}
                </form>

                {sourceData && (
                  <div className="row">
                    {(["all", "ip", "cidr", "domain"] as const).map((kindOption) => {
                      if (kindOption !== "all" && sourceData.counts[kindOption] === 0) return null;
                      return (
                        <button
                          key={kindOption}
                          type="button"
                          className={`button button-sm ${kindFilter === kindOption ? "button-primary" : ""}`}
                          onClick={() => changeKind(kindOption)}
                        >
                          {kindOption === "all" ? "All" : kindOption.toUpperCase()}
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>

              <div className="filter-bar">
                <div className="row">
                  {selectedDomains.length > 0 && (
                    <button
                      type="button"
                      className="button button-sm button-primary"
                      onClick={() =>
                        openConfirmation({
                          mode: "selected",
                          source: selectedSource,
                          resource: "hosts",
                          values: selectedDomains,
                          estimatedCount: selectedDomains.length,
                          defaultApplyBlock: false,
                        })
                      }
                    >
                      Add selected to hosts ({selectedDomains.length})
                    </button>
                  )}
                  {selectedFirewall.length > 0 && (
                    <button
                      type="button"
                      className="button button-sm button-primary"
                      onClick={() =>
                        openConfirmation({
                          mode: "selected",
                          source: selectedSource,
                          resource: "firewall",
                          values: selectedFirewall,
                          estimatedCount: selectedFirewall.length,
                          defaultApplyBlock: false,
                        })
                      }
                    >
                      Add selected to firewall ({selectedFirewall.length})
                    </button>
                  )}
                </div>

                {sourceData && (
                  <div className="row">
                    {sourceData.counts.domain > 0 && (
                      <button
                        type="button"
                        className="button button-sm"
                        onClick={() =>
                          openConfirmation({
                            mode: "bulk",
                            source: selectedSource,
                            resource: "hosts",
                            estimatedCount: sourceData.counts.domain,
                            defaultApplyBlock: false,
                          })
                        }
                      >
                        Bulk add domains to hosts
                      </button>
                    )}
                    {sourceData.counts.ip + sourceData.counts.cidr > 0 && (
                      <button
                        type="button"
                        className="button button-sm"
                        onClick={() =>
                          openConfirmation({
                            mode: "bulk",
                            source: selectedSource,
                            resource: "firewall",
                            estimatedCount: sourceData.counts.ip + sourceData.counts.cidr,
                            defaultApplyBlock: false,
                          })
                        }
                      >
                        Bulk add IPs/CIDRs to firewall
                      </button>
                    )}
                  </div>
                )}
              </div>
            </div>

            <div className="sidebar-body">
              <div className="table-scroll">
                <table>
                  <thead>
                    <tr>
                      <th className="checkbox-cell">
                        <input
                          type="checkbox"
                          aria-label="Select all indicators on this page"
                          checked={allPageSelected}
                          disabled={!pageSelectable.length}
                          onChange={togglePageSelection}
                        />
                      </th>
                      <th>Indicator</th>
                      <th>Type</th>
                      <th>Status</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {sourceLoading && !sourceData && (
                      <tr>
                        <td colSpan={5} className="empty-row">Loading fetched indicators…</td>
                      </tr>
                    )}
                    {sourceData?.items.map((item) => {
                      const checked = Boolean(selectedValues[item.value]);
                      const isHosts = item.resource === "hosts";
                      return (
                        <tr key={item.value}>
                          <td className="checkbox-cell">
                            <input
                              type="checkbox"
                              aria-label={`Select ${item.value}`}
                              checked={checked}
                              disabled={!item.resource}
                              onChange={() => toggleRowSelection(item)}
                            />
                          </td>
                          <td className="mono">{item.value}</td>
                          <td><span className="source-tag">{item.kind}</span></td>
                          <td>
                            <span className={`applied-tag ${item.blocked ? "applied" : ""}`}>
                              {item.blocked ? "Blocked" : item.saved ? "Saved" : "Not saved"}
                            </span>
                          </td>
                          <td>
                            {item.resource ? (
                              <button
                                type="button"
                                className="button button-sm"
                                disabled={item.blocked}
                                onClick={() =>
                                  openConfirmation({
                                    mode: "single",
                                    source: selectedSource,
                                    resource: item.resource!,
                                    values: [item.value],
                                    estimatedCount: 1,
                                    defaultApplyBlock: item.saved,
                                  })
                                }
                              >
                                {item.blocked
                                  ? "Blocked"
                                  : item.saved
                                    ? isHosts
                                      ? "Block in hosts"
                                      : "Block in firewall"
                                    : isHosts
                                      ? "Add to hosts file"
                                      : "Add to firewall"}
                              </button>
                            ) : (
                              <span className="hint">Non-routable</span>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                    {sourceData && !sourceData.items.length && (
                      <tr>
                        <td colSpan={5} className="empty-row">
                          {searchQuery || kindFilter !== "all"
                            ? "No indicators in this feed match your filter."
                            : "No saved indicators were found for this feed."}
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            {sourceData && sourceData.total > 0 && (
              <div className="sidebar-footer">
                <div className="pagination-bar">
                  <span className="hint">
                    Showing {sourceData.offset + 1}–{Math.min(sourceData.offset + sourceData.items.length, sourceData.total)} of {sourceData.total.toLocaleString()}
                  </span>
                  <div className="row">
                    <button
                      type="button"
                      className="button button-sm"
                      disabled={sourceLoading || sourceData.offset === 0}
                      onClick={() =>
                        void loadSource(
                          selectedSource,
                          Math.max(0, sourceData.offset - sourceData.limit),
                          searchQuery,
                          kindFilter,
                        )
                      }
                    >
                      Previous
                    </button>
                    <button
                      type="button"
                      className="button button-sm"
                      disabled={sourceLoading || sourceData.offset + sourceData.items.length >= sourceData.total}
                      onClick={() =>
                        void loadSource(
                          selectedSource,
                          sourceData.offset + sourceData.limit,
                          searchQuery,
                          kindFilter,
                        )
                      }
                    >
                      Next
                    </button>
                  </div>
                </div>
              </div>
            )}
          </aside>
        </div>
      )}

      {confirmRequest && (
        <div className="modal-backdrop" role="presentation" onClick={() => !submittingAdd && setConfirmRequest(null)}>
          <div
            className="modal-panel"
            role="dialog"
            aria-modal="true"
            aria-labelledby="confirm-add-title"
            onClick={(event) => event.stopPropagation()}
          >
            <span className="overline">CONFIRMATION REQUIRED</span>
            <h3 id="confirm-add-title">
              {confirmRequest.resource === "hosts" ? "Add to hosts file" : "Add to firewall rules"}
            </h3>
            <p className="hint">
              {confirmRequest.mode === "single"
                ? `Feed: ${confirmRequest.source}. Confirm adding this indicator to ${confirmRequest.resource === "hosts" ? "Hosts" : "Firewall"}.`
                : confirmRequest.mode === "selected"
                  ? `Feed: ${confirmRequest.source}. Confirm adding ${confirmRequest.estimatedCount} selected indicator(s) to ${confirmRequest.resource === "hosts" ? "Hosts" : "Firewall"}.`
                  : `Feed: ${confirmRequest.source}. Confirm bulk adding up to ${confirmRequest.estimatedCount.toLocaleString()} matching indicator(s) to ${confirmRequest.resource === "hosts" ? "Hosts" : "Firewall"}.`}
            </p>
            <div className="modal-preview">
              {confirmRequest.values
                ? `${confirmRequest.values.slice(0, 5).join(", ")}${confirmRequest.values.length > 5 ? ` … (+${confirmRequest.values.length - 5} more)` : ""}`
                : `${confirmRequest.estimatedCount.toLocaleString()} matching ${confirmRequest.resource === "hosts" ? "domains" : "IP/CIDR entries"}${searchQuery ? ` matching "${searchQuery}"` : ""}`}
            </div>
            {currentLimitInfo && remainingCapacity !== null && (
              <p className="hint">
                Saved {confirmRequest.resource} capacity: {currentLimitInfo.saved.toLocaleString()} / {currentLimitInfo.max.toLocaleString()} ({remainingCapacity.toLocaleString()} slots available
                {confirmRequest.estimatedCount > remainingCapacity ? `; excess entries will be skipped` : ""}).
              </p>
            )}
            <label className="modal-check">
              <input
                type="checkbox"
                checked={applyBlock}
                disabled={submittingAdd}
                onChange={(event) => setApplyBlock(event.target.checked)}
              />
              <span>
                Also block immediately on this device (writes directly to your{" "}
                {confirmRequest.resource === "hosts" ? "system hosts file" : "system firewall"}; requires administrator/root privileges).
              </span>
            </label>
            <div className="row-between">
              <button
                type="button"
                className="button"
                disabled={submittingAdd}
                onClick={() => setConfirmRequest(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="button button-primary"
                disabled={submittingAdd}
                onClick={() => void executeConfirmedAdd()}
              >
                {submittingAdd ? "Applying…" : applyBlock ? "Confirm & block" : "Confirm & save"}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
