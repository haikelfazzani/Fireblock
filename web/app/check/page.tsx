"use client";

import { FormEvent, useCallback, useEffect, useRef, useState } from "react";
import { useToast } from "../components/ToastProvider";

type PlatformResult = {
  platform: string;
  verdict: string;
  maliciousCount: number;
  suspiciousCount: number;
  confidenceScore: number | null;
  country: string | null;
  asnOwner: string | null;
  tags: string[];
  error: string | null;
};
type CheckResult = {
  target: string;
  kind: string;
  firewallEligible: boolean;
  overallVerdict: string;
  localMatches: string[];
  platforms: PlatformResult[];
  pendingPlatforms: string[];
  done: boolean;
};
type ActivityEvent = {
  timestamp: string;
  action: string;
  value?: string;
  verdict?: string;
  status?: string;
};

type SseTargetPayload = {
  target: string;
  kind: string;
  firewallEligible?: boolean;
  localMatches?: string[];
  expectedPlatforms?: string[];
};
type SsePlatformPayload = {
  target: string;
  platform: PlatformResult;
};
type SseTargetDonePayload = {
  target: string;
  overallVerdict: string;
};
type SseDonePayload = {
  checked?: number;
};
type SseErrorPayload = {
  error?: string;
};

function parseSseChunk(rawEvent: string): { event: string; data: unknown } | null {
  let eventName = "message";
  const dataLines: string[] = [];
  for (const line of rawEvent.split("\n")) {
    if (!line || line.startsWith(":")) continue;
    if (line.startsWith("event:")) {
      eventName = line.slice(6).trim();
    } else if (line.startsWith("data:")) {
      dataLines.push(line.slice(5).trimStart());
    }
  }
  if (!dataLines.length) return null;
  return {
    event: eventName,
    data: JSON.parse(dataLines.join("\n")),
  };
}

export default function CheckPage() {
  const toast = useToast();
  const [input, setInput] = useState("");
  const [results, setResults] = useState<CheckResult[]>([]);
  const [loading, setLoading] = useState(false);
  const [adding, setAdding] = useState("");
  const [addedTargets, setAddedTargets] = useState<string[]>([]);
  const [activity, setActivity] = useState<ActivityEvent[]>([]);
  const abortRef = useRef<AbortController | null>(null);

  const loadActivity = useCallback(async () => {
    try {
      const response = await fetch("/api/logs");
      const payload = await response.json();
      if (!response.ok) throw new Error(payload.error || "Unable to load activity logs.");
      setActivity(payload.events);
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : "Unable to load activity logs.");
    }
  }, [toast]);

  useEffect(() => {
    void loadActivity();
    return () => {
      abortRef.current?.abort();
    };
  }, [loadActivity]);

  async function addTarget(result: CheckResult) {
    const isDomain = result.kind === "domain";
    const resource = isDomain ? "hosts" : "firewall";
    const body = isDomain
      ? { domain: result.target, address: "0.0.0.0" }
      : { value: result.target };

    setAdding(result.target);
    try {
      const response = await fetch(`/api/entries/${resource}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const payload = await response.json();
      if (!response.ok) {
        throw new Error(
          payload.error || `Unable to add ${isDomain ? "hosts" : "firewall"} entry (HTTP ${response.status}).`,
        );
      }
      setAddedTargets((current) => [...new Set([...current, result.target])]);
      toast.success(
        isDomain
          ? `${result.target} was added to the hosts list. Open Hosts and choose Block to apply it to your hosts file.`
          : `${result.target} was added to the firewall rules list. Open Firewall and choose Block to apply it to this device.`,
      );
      await loadActivity();
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : `Unable to add ${isDomain ? "hosts" : "firewall"} entry.`);
    } finally {
      setAdding("");
    }
  }

  function cancelCheck() {
    abortRef.current?.abort();
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const targets = input.split(/[\s,]+/).map((value) => value.trim()).filter(Boolean).slice(0, 10);
    if (!targets.length) return;

    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    setLoading(true);
    setResults([]);
    let receivedDone = false;
    let checkedCount = 0;

    function handleEvent(eventName: string, rawData: unknown) {
      if (eventName === "target") {
        const payload = rawData as SseTargetPayload;
        const expected = Array.isArray(payload.expectedPlatforms) ? payload.expectedPlatforms : [];
        setResults((current) => [
          ...current,
          {
            target: payload.target,
            kind: payload.kind,
            firewallEligible: Boolean(payload.firewallEligible),
            overallVerdict: "checking",
            localMatches: Array.isArray(payload.localMatches) ? payload.localMatches : [],
            platforms: [],
            pendingPlatforms: expected,
            done: expected.length === 0,
          },
        ]);
      } else if (eventName === "platform") {
        const payload = rawData as SsePlatformPayload;
        setResults((current) =>
          current.map((item) => {
            if (item.target !== payload.target) return item;
            const existingIndex = item.platforms.findIndex((p) => p.platform === payload.platform.platform);
            const nextPlatforms =
              existingIndex === -1
                ? [...item.platforms, payload.platform]
                : item.platforms.map((p, index) => (index === existingIndex ? payload.platform : p));
            return {
              ...item,
              platforms: nextPlatforms,
              pendingPlatforms: item.pendingPlatforms.filter((name) => name !== payload.platform.platform),
            };
          }),
        );
      } else if (eventName === "target_done") {
        const payload = rawData as SseTargetDonePayload;
        setResults((current) =>
          current.map((item) =>
            item.target === payload.target
              ? {
                  ...item,
                  overallVerdict: payload.overallVerdict,
                  pendingPlatforms: [],
                  done: true,
                }
              : item,
          ),
        );
      } else if (eventName === "done") {
        const payload = rawData as SseDonePayload;
        receivedDone = true;
        checkedCount = Number(payload.checked ?? 0);
      } else if (eventName === "error") {
        const payload = rawData as SseErrorPayload;
        throw new Error(payload.error || "Unable to check indicators.");
      }
    }

    try {
      const response = await fetch("/api/check/stream", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "text/event-stream",
        },
        body: JSON.stringify({ targets }),
        signal: controller.signal,
      });

      const contentType = response.headers.get("content-type") || "";
      if (!response.ok || !contentType.includes("text/event-stream")) {
        const payload = await response.json().catch(() => ({}));
        throw new Error((payload as { error?: string }).error || `Check failed (HTTP ${response.status}).`);
      }
      if (!response.body) {
        throw new Error("Streaming response is not available.");
      }

      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";

      while (true) {
        const { value, done } = await reader.read();
        if (value) {
          buffer += decoder.decode(value, { stream: true }).replace(/\r\n/g, "\n");
          let boundary = buffer.indexOf("\n\n");
          while (boundary !== -1) {
            const rawEvent = buffer.slice(0, boundary);
            buffer = buffer.slice(boundary + 2);
            const parsed = parseSseChunk(rawEvent);
            if (parsed) {
              handleEvent(parsed.event, parsed.data);
            }
            boundary = buffer.indexOf("\n\n");
          }
        }
        if (done) break;
      }

      buffer += decoder.decode().replace(/\r\n/g, "\n");
      if (buffer.trim()) {
        const parsed = parseSseChunk(buffer.trim());
        if (parsed) {
          handleEvent(parsed.event, parsed.data);
        }
      }

      if (!receivedDone) {
        throw new Error("Check stream ended unexpectedly.");
      }

      toast.success(`Checked ${checkedCount} indicator${checkedCount === 1 ? "" : "s"}.`);
      await loadActivity();
    } catch (cause) {
      if (cause instanceof DOMException && cause.name === "AbortError") {
        setResults((current) =>
          current.map((item) =>
            item.done
              ? item
              : {
                  ...item,
                  overallVerdict: "cancelled",
                  pendingPlatforms: [],
                  done: true,
                },
          ),
        );
        toast.info("Check cancelled.");
        await loadActivity();
        return;
      }
      setResults((current) =>
        current.map((item) =>
          item.done
            ? item
            : {
                ...item,
                overallVerdict: "error",
                pendingPlatforms: [],
                done: true,
              },
        ),
      );
      toast.error(cause instanceof Error ? cause.message : "Unable to check indicators.");
    } finally {
      if (abortRef.current === controller) {
        abortRef.current = null;
      }
      setLoading(false);
    }
  }

  return (
    <div className="container">
      <div className="page-heading">
        <span className="overline">REPUTATION LOOKUP</span>
        <h1>Check an indicator</h1>
        <p>Check up to 10 IP addresses or domains against configured reputation platforms and local Fireblock data.</p>
      </div>
      <section className="panel">
        <form onSubmit={submit} className="stack">
          <label htmlFor="targets" className="field-label">IP address or domain</label>
          <textarea id="targets" className="textarea" rows={3} value={input} onChange={(event) => setInput(event.target.value)} placeholder={"45.155.205.233\nmalicious.example"} />
          <div className="row-between">
            <span className="hint">Separate multiple targets with commas, spaces, or new lines.</span>
            <div className="row">
              {loading && <button type="button" className="button" onClick={cancelCheck}>Cancel</button>}
              <button type="submit" className="button button-primary" disabled={loading}>{loading ? "Checking..." : "Run check"}</button>
            </div>
          </div>
        </form>
      </section>
      {results.map((result) => {
        const totalProviders = result.platforms.length + result.pendingPlatforms.length;
        return (
          <section className="panel result-panel" key={result.target}>
            <div className="row-between result-title">
              <div><span className="overline">{result.kind}</span><h2 className="mono">{result.target}</h2></div>
              <div className="row">
                {!result.done ? (
                  <span className="verdict verdict-checking">
                    checking {result.platforms.length}/{totalProviders}
                  </span>
                ) : (
                  <span className={`verdict verdict-${result.overallVerdict}`}>{result.overallVerdict}</span>
                )}
                {(result.kind === "domain" || (result.kind === "ip" && result.firewallEligible)) && (
                  <button
                    type="button"
                    className="button button-sm"
                    disabled={adding === result.target || addedTargets.includes(result.target)}
                    onClick={() => void addTarget(result)}
                  >
                    {adding === result.target
                      ? "Adding…"
                      : addedTargets.includes(result.target)
                        ? result.kind === "domain"
                          ? "Added to hosts"
                          : "Added to firewall"
                        : result.kind === "domain"
                          ? "Add to hosts file"
                          : "Add to firewall rules"}
                  </button>
                )}
              </div>
            </div>
            {!!result.localMatches.length && <p className="hint">Local matches: {result.localMatches.join(", ")}. Feed matches are saved indicators, not proof this device is blocking the target; verify current block status in Manage.</p>}
            <div className="table-scroll">
              <table><thead><tr><th>Provider</th><th>Verdict</th><th>Details</th></tr></thead>
                <tbody>
                  {result.platforms.map((platform) => (
                    <tr key={platform.platform}>
                      <td>{platform.platform}</td><td><span className={`verdict verdict-${platform.verdict}`}>{platform.verdict}</span></td>
                      <td className="hint">{[
                        platform.maliciousCount ? `malicious ${platform.maliciousCount}` : "",
                        platform.suspiciousCount ? `suspicious ${platform.suspiciousCount}` : "",
                        platform.confidenceScore !== null ? `score ${platform.confidenceScore}` : "",
                        platform.country || "",
                        platform.asnOwner || "",
                        platform.error || "",
                        platform.tags?.join(", ") || "",
                      ].filter(Boolean).join(" · ") || "—"}</td>
                    </tr>
                  ))}
                  {result.pendingPlatforms.map((provider) => (
                    <tr key={`pending-${provider}`} className="pending-row">
                      <td>{provider}</td>
                      <td><span className="verdict verdict-checking">checking…</span></td>
                      <td className="hint">Waiting for provider response…</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        );
      })}
      <section className="panel activity-panel">
        <div className="section-heading">
          <div><span className="overline">LOCAL ACTIVITY</span><h2>Recent logs</h2></div>
          <button type="button" className="button button-sm" onClick={() => void loadActivity()}>Refresh</button>
        </div>
        <p className="hint">Checks, saved candidates, explicit block/unblock actions, and feed updates are recorded on this device.</p>
        <div className="table-scroll">
          <table><thead><tr><th>Time</th><th>Action</th><th>Target / result</th></tr></thead>
            <tbody>{activity.slice().reverse().map((event, index) => (
              <tr key={`${event.timestamp}-${event.action}-${index}`}>
                <td className="mono">{new Date(event.timestamp).toLocaleString()}</td>
                <td><span className="source-tag">{event.action.replaceAll("_", " ")}</span></td>
                <td className="mono">{[event.value, event.verdict, event.status].filter(Boolean).join(" · ") || "—"}</td>
              </tr>
            ))}
            {!activity.length && <tr><td colSpan={3} className="empty-row">No activity recorded yet.</td></tr>}
          </tbody></table>
        </div>
      </section>
    </div>
  );
}
