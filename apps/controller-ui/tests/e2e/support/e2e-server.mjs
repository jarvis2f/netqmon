import { spawn } from "node:child_process";
import { existsSync, readFileSync, statSync } from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_E2E_SESSION_SECRET,
  resolveSessionSecret,
} from "./bff-session.mjs";
import { createBffApiHandler, firstHeader, sendJson } from "./bff-handler.mjs";

const host = process.env.PLAYWRIGHT_HOST ?? "127.0.0.1";
const port = Number(process.env.PLAYWRIGHT_PORT ?? "3100");
const collectorPort = Number(process.env.NETQMON_E2E_COLLECTOR_PORT ?? "8099");
const sessionSecret = resolveSessionSecret(
  process.env.NETQMON_SESSION_SECRET ?? DEFAULT_E2E_SESSION_SECRET,
);
const collectorBaseUrl =
  process.env.NETQMON_COLLECTOR_INTERNAL_URL ??
  `http://${host}:${collectorPort}`;

const supportDir = path.dirname(fileURLToPath(import.meta.url));
const appRoot = path.resolve(supportDir, "../../..");
const distDir = path.join(appRoot, "dist");
const indexHtmlPath = path.join(distDir, "index.html");
const collectorRunnerPath = path.join(supportDir, "mock-collector-runner.mjs");

if (
  !existsSync(distDir) ||
  !statSync(distDir).isDirectory() ||
  !existsSync(indexHtmlPath)
) {
  process.stderr.write(
    `Missing built SPA at ${distDir}. Run "pnpm --filter @netqmon/controller-ui build" first.\n`,
  );
  process.exit(1);
}

const MIME_TYPES = {
  ".css": "text/css; charset=utf-8",
  ".gif": "image/gif",
  ".html": "text/html; charset=utf-8",
  ".ico": "image/x-icon",
  ".jpeg": "image/jpeg",
  ".jpg": "image/jpeg",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".png": "image/png",
  ".svg": "image/svg+xml",
  ".ttf": "font/ttf",
  ".webmanifest": "application/manifest+json; charset=utf-8",
  ".webp": "image/webp",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
};

const handleApi = createBffApiHandler({
  collectorBaseUrl,
  sessionSecret,
  autoLogin: false,
});

function sendStaticFile(res, method, filePath, cacheControl) {
  const ext = path.extname(filePath).toLowerCase();
  const contentType = MIME_TYPES[ext] ?? "application/octet-stream";
  const content = readFileSync(filePath);
  res.writeHead(200, {
    "content-type": contentType,
    "content-length": String(content.byteLength),
    "cache-control": cacheControl,
  });
  if (method === "HEAD") {
    res.end();
    return;
  }
  res.end(content);
}

function handleStaticOrFallback(req, res, parsedUrl) {
  const method = req.method ?? "GET";
  if (method !== "GET" && method !== "HEAD") {
    sendJson(res, 405, { error: "method not allowed" });
    return;
  }

  let decodedPath;
  try {
    decodedPath = decodeURIComponent(parsedUrl.pathname);
  } catch {
    sendJson(res, 400, { error: "invalid path" });
    return;
  }

  if (decodedPath.includes("\0")) {
    sendJson(res, 400, { error: "invalid path" });
    return;
  }

  const relativePath = decodedPath.replace(/^\/+/, "");
  if (relativePath === "") {
    sendStaticFile(res, method, indexHtmlPath, "no-cache");
    return;
  }

  const candidate = path.resolve(distDir, relativePath);
  if (candidate !== distDir && !candidate.startsWith(`${distDir}${path.sep}`)) {
    sendJson(res, 403, { error: "forbidden" });
    return;
  }

  if (existsSync(candidate) && statSync(candidate).isFile()) {
    const cacheControl = parsedUrl.pathname.startsWith("/assets/")
      ? "public, max-age=31536000, immutable"
      : "no-cache";
    sendStaticFile(res, method, candidate, cacheControl);
    return;
  }

  sendStaticFile(res, method, indexHtmlPath, "no-cache");
}

const collectorChild = spawn(process.execPath, [collectorRunnerPath], {
  cwd: appRoot,
  stdio: ["ignore", "pipe", "inherit"],
  env: {
    ...process.env,
    PLAYWRIGHT_HOST: host,
    NETQMON_E2E_COLLECTOR_PORT: String(collectorPort),
  },
});

let shuttingDown = false;
let server = null;

function shutdown(code = 0) {
  if (shuttingDown) return;
  shuttingDown = true;
  if (server) {
    server.close();
    if (typeof server.closeAllConnections === "function") {
      server.closeAllConnections();
    }
  }
  if (!collectorChild.killed) {
    collectorChild.kill("SIGTERM");
  }
  process.exit(code);
}

collectorChild.on("exit", (code) => {
  if (!shuttingDown) {
    shutdown(code ?? 1);
  }
});

process.on("SIGTERM", () => shutdown(0));
process.on("SIGINT", () => shutdown(0));

server = http.createServer((req, res) => {
  const parsedUrl = new URL(
    req.url ?? "/",
    `http://${firstHeader(req.headers.host) ?? `${host}:${port}`}`,
  );
  const pathname = parsedUrl.pathname;

  if (pathname === "/internal" || pathname.startsWith("/internal/")) {
    sendJson(res, 404, { error: "not found" });
    return;
  }

  if (pathname === "/api" || pathname.startsWith("/api/")) {
    void handleApi(req, res, parsedUrl);
    return;
  }

  handleStaticOrFallback(req, res, parsedUrl);
});

let collectorReadyBuffer = "";
let serverStarted = false;

function startHttpServer() {
  if (serverStarted || shuttingDown) return;
  serverStarted = true;
  server.listen(port, host, () => {
    process.stdout.write(
      `Static SPA + BFF shim listening on http://${host}:${port}\n`,
    );
  });
}

collectorChild.stdout?.on("data", (chunk) => {
  const text = chunk.toString("utf8");
  process.stdout.write(text);
  collectorReadyBuffer += text;
  if (collectorReadyBuffer.includes("Mock Collector listening on")) {
    startHttpServer();
  }
});

setTimeout(startHttpServer, 1_500).unref();
