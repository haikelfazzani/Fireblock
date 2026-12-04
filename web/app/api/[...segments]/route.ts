import { spawn } from "node:child_process";
import path from "node:path";
import { NextResponse } from "next/server";

export const runtime = "nodejs";
export const maxDuration = 300;

const MAX_BODY_BYTES = 1024 * 1024;
const MAX_RESPONSE_BYTES = 8 * 1024 * 1024;
const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "::1"]);

type RouteContext = { params: Promise<{ segments: string[] }> };

function isLocalRequest(request: Request, mutating: boolean): boolean {
  const host = request.headers.get("host");
  if (!host) return false;

  let hostname: string;
  try {
    hostname = new URL(`http://${host}`).hostname.replace(/^\[|\]$/g, "").toLowerCase();
  } catch {
    return false;
  }
  if (!LOCAL_HOSTS.has(hostname)) return false;

  const origin = request.headers.get("origin");
  if (!origin) return !mutating;
  try {
    const originUrl = new URL(origin);
    return LOCAL_HOSTS.has(originUrl.hostname.replace(/^\[|\]$/g, "").toLowerCase()) && originUrl.host === host;
  } catch {
    return false;
  }
}

function streamCheckResponse(
  request: Request,
  python: string,
  projectRoot: string,
  payload: string,
): Response {
  const encoder = new TextEncoder();
  let cancelStream: (() => void) | null = null;

  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      const child = spawn(/*turbopackIgnore: true*/ python, ["-u", "-m", "fireblock.web_api"], {
        cwd: projectRoot,
        env: {
          ...process.env,
          PYTHONPATH: [projectRoot, process.env.PYTHONPATH].filter(Boolean).join(path.delimiter),
        },
        stdio: ["pipe", "pipe", "pipe"],
        windowsHide: true,
      });

      let lineBuffer = "";
      let stderr = "";
      let totalBytes = 0;
      let settled = false;

      function sendEvent(event: string, data: unknown) {
        if (settled) return;
        try {
          controller.enqueue(encoder.encode(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`));
        } catch {
          cleanup(true);
        }
      }

      function cleanup(killChild: boolean) {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        request.signal.removeEventListener("abort", onAbort);
        if (killChild) {
          child.kill();
        }
        try {
          controller.close();
        } catch {
          // Stream may already be closed or cancelled.
        }
      }

      function onAbort() {
        cleanup(true);
      }

      cancelStream = () => cleanup(true);

      const timer = setTimeout(() => {
        sendEvent("error", { error: "The local operation timed out." });
        cleanup(true);
      }, 240_000);

      request.signal.addEventListener("abort", onAbort);

      function processLine(rawLine: string) {
        const line = rawLine.trim();
        if (!line) return;
        try {
          const parsed: unknown = JSON.parse(line);
          if (
            parsed &&
            typeof parsed === "object" &&
            "event" in parsed &&
            typeof parsed.event === "string"
          ) {
            sendEvent(parsed.event, "data" in parsed ? parsed.data : {});
          }
        } catch {
          sendEvent("error", { error: "Invalid streaming response from local service." });
          cleanup(true);
        }
      }

      child.stdout.setEncoding("utf8");
      child.stderr.setEncoding("utf8");
      child.stdout.on("data", (chunk: string) => {
        if (settled) return;
        totalBytes += Buffer.byteLength(chunk, "utf8");
        if (totalBytes > MAX_RESPONSE_BYTES) {
          sendEvent("error", { error: "The local service returned an oversized response." });
          cleanup(true);
          return;
        }
        lineBuffer += chunk;
        let newlineIndex = lineBuffer.indexOf("\n");
        while (newlineIndex !== -1) {
          const line = lineBuffer.slice(0, newlineIndex);
          lineBuffer = lineBuffer.slice(newlineIndex + 1);
          processLine(line);
          if (settled) return;
          newlineIndex = lineBuffer.indexOf("\n");
        }
      });
      child.stderr.on("data", (chunk: string) => {
        stderr = (stderr + chunk).slice(-16_000);
      });
      child.on("error", (error) => {
        sendEvent("error", { error: `Unable to start the local Python service: ${error.message}` });
        cleanup(false);
      });
      child.on("close", (code) => {
        if (settled) return;
        if (lineBuffer.trim()) {
          processLine(lineBuffer);
        }
        if (code !== 0) {
          sendEvent("error", {
            error: stderr.trim() || `The local Python service exited with code ${code}.`,
          });
        }
        cleanup(false);
      });

      child.stdin.end(payload);
    },
    cancel() {
      cancelStream?.();
    },
  });

  return new Response(stream, {
    status: 200,
    headers: {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
    },
  });
}

async function handle(request: Request, context: RouteContext): Promise<Response> {
  if (!isLocalRequest(request, request.method !== "GET" && request.method !== "HEAD")) {
    return NextResponse.json({ error: "This local API only accepts same-origin loopback requests." }, { status: 403 });
  }

  const { segments } = await context.params;
  const apiPath = `/api/${segments.join("/")}`;
  const searchParams = new URL(request.url).searchParams;
  let body: Record<string, unknown> = {
    query: Object.fromEntries(searchParams.entries()),
  };
  if (request.method !== "GET" && request.method !== "HEAD") {
    const contentLength = Number(request.headers.get("content-length") ?? 0);
    if (contentLength > MAX_BODY_BYTES) {
      return NextResponse.json({ error: "Request body is too large." }, { status: 413 });
    }
    try {
      const text = await request.text();
      if (Buffer.byteLength(text, "utf8") > MAX_BODY_BYTES) {
        return NextResponse.json({ error: "Request body is too large." }, { status: 413 });
      }
      const parsed: unknown = text ? JSON.parse(text) : {};
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return NextResponse.json({ error: "Request body must be a JSON object." }, { status: 400 });
      }
      body = parsed as Record<string, unknown>;
    } catch {
      return NextResponse.json({ error: "Request body must contain valid JSON." }, { status: 400 });
    }
  }

  const projectRoot = path.resolve(process.cwd(), "..");
  const python = process.env.FIREBLOCK_PYTHON || (process.platform === "win32" ? "python" : "python3");
  const payload = JSON.stringify({ method: request.method, path: apiPath, body });

  if (apiPath === "/api/check/stream" && request.method === "POST") {
    return streamCheckResponse(request, python, projectRoot, payload);
  }

  return await new Promise<Response>((resolve) => {
    const child = spawn(/*turbopackIgnore: true*/ python, ["-m", "fireblock.web_api"], {
      cwd: projectRoot,
      env: {
        ...process.env,
        PYTHONPATH: [projectRoot, process.env.PYTHONPATH].filter(Boolean).join(path.delimiter),
      },
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });

    let stdout = "";
    let stderr = "";
    let settled = false;
    const timer = setTimeout(() => {
      child.kill();
      finish(504, { error: "The local operation timed out." });
    }, apiPath === "/api/update" || apiPath === "/api/check" ? 240_000 : 30_000);

    function finish(status: number, response: unknown) {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(NextResponse.json(response, { status, headers: { "Cache-Control": "no-store" } }));
    }

    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => {
      stdout += chunk;
      if (Buffer.byteLength(stdout, "utf8") > MAX_RESPONSE_BYTES) {
        child.kill();
        finish(502, { error: "The local service returned an oversized response." });
      }
    });
    child.stderr.on("data", (chunk: string) => {
      stderr = (stderr + chunk).slice(-16_000);
    });
    child.on("error", (error) => finish(503, { error: `Unable to start the local Python service: ${error.message}` }));
    child.on("close", (code) => {
      if (settled) return;
      if (code !== 0) {
        finish(502, { error: stderr.trim() || `The local Python service exited with code ${code}.` });
        return;
      }
      try {
        const result: unknown = JSON.parse(stdout);
        if (
          !result ||
          typeof result !== "object" ||
          !("status" in result) ||
          !("body" in result) ||
          typeof result.status !== "number"
        ) {
          throw new Error("Invalid response from local service.");
        }
        finish(result.status, result.body);
      } catch (error) {
        finish(502, { error: error instanceof Error ? error.message : "Invalid response from local service." });
      }
    });
    child.stdin.end(payload);
  });
}

export const GET = handle;
export const POST = handle;
export const PUT = handle;
export const DELETE = handle;
