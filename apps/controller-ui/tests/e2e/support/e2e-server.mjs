import { spawn } from "node:child_process";
import { existsSync, readFileSync, statSync } from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath, URLSearchParams } from "node:url";
import {
  DEFAULT_E2E_SESSION_SECRET,
  openSession,
  resolveSessionSecret,
  sealSession,
  SESSION_COOKIE,
} from "./bff-session.mjs";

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

const RESOURCES = new Set([
  "overview",
  "traffic",
  "clients",
  "applications",
  "organizations",
  "protocols",
  "domains",
  "destinations",
  "geo",
  "insights",
  "flows",
  "settings",
  "icons",
  "rules",
  "policies",
]);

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

const DETERMINISTIC_RELEASES = [
  {
    version: "1.1.0-beta.5",
    url: "https://github.com/jarvis2f/netqmon/releases/tag/v1.1.0-beta.5",
  },
  {
    version: "0.1.0-e2e",
    url: "https://github.com/jarvis2f/netqmon/releases/tag/v0.1.0-e2e",
  },
];

function sendJson(res, status, body, extraHeaders = {}) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json",
    ...extraHeaders,
  });
  res.end(payload);
}

function sendUpstreamUnavailable(res) {
  sendJson(res, 503, {
    schema_version: 1,
    error: {
      code: "collector_unavailable",
      message: "Collector is unavailable",
    },
  });
}

function firstHeader(value) {
  if (Array.isArray(value)) return value[0];
  return value;
}

function requestUsesHttps(req) {
  const forwardedProto = firstHeader(req.headers["x-forwarded-proto"])
    ?.split(",")[0]
    ?.trim();
  return forwardedProto === "https" || Boolean(req.socket?.encrypted);
}

function sameOrigin(req) {
  const origin = firstHeader(req.headers.origin);
  if (!origin) return false;
  const hostHeader =
    firstHeader(req.headers["x-forwarded-host"]) ??
    firstHeader(req.headers.host);
  if (!hostHeader) return false;
  const proto =
    firstHeader(req.headers["x-forwarded-proto"])?.split(",")[0]?.trim() ||
    (req.socket?.encrypted ? "https" : "http");
  try {
    return origin === new URL(`${proto}://${hostHeader}`).origin;
  } catch {
    return false;
  }
}

function parseCookies(cookieHeader) {
  const cookies = new Map();
  if (!cookieHeader) return cookies;
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    const name = part.slice(0, idx).trim();
    const value = part.slice(idx + 1).trim();
    cookies.set(name, value);
  }
  return cookies;
}

function buildSessionCookie(sealed, expiresAt, secure) {
  const parts = [
    `${SESSION_COOKIE}=${sealed}`,
    "HttpOnly",
    "SameSite=Lax",
    "Path=/",
    `Expires=${new Date(expiresAt).toUTCString()}`,
    "Priority=High",
  ];
  if (secure) parts.push("Secure");
  return parts.join("; ");
}

function buildClearSessionCookie(secure) {
  const parts = [
    `${SESSION_COOKIE}=`,
    "HttpOnly",
    "SameSite=Lax",
    "Path=/",
    "Max-Age=0",
    "Expires=Thu, 01 Jan 1970 00:00:00 GMT",
  ];
  if (secure) parts.push("Secure");
  return parts.join("; ");
}

function collectorUrl(relativePath) {
  return new URL(
    relativePath,
    collectorBaseUrl.endsWith("/") ? collectorBaseUrl : `${collectorBaseUrl}/`,
  );
}

async function collectorFetch(relativePath, init = {}) {
  return fetch(collectorUrl(relativePath), {
    ...init,
    cache: "no-store",
    headers: {
      accept: "application/json",
      ...init.headers,
    },
  });
}

async function verifySession(req) {
  const sealed = parseCookies(firstHeader(req.headers.cookie)).get(
    SESSION_COOKIE,
  );
  const session = await openSession(sealed, sessionSecret);
  if (!session) return null;
  try {
    const response = await collectorFetch("internal/auth/verify", {
      method: "POST",
      headers: { authorization: `Bearer ${session.token}` },
    });
    return response.ok ? session : null;
  } catch {
    return null;
  }
}

function readBodyBuffer(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (chunk) => {
      chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

function validatePath(segments) {
  return (
    segments.length > 0 &&
    RESOURCES.has(segments[0]) &&
    segments.every(
      (part, index) =>
        part !== "." &&
        part !== ".." &&
        (/^[a-zA-Z0-9._-]+$/.test(part) ||
          (segments[0] === "applications" &&
            index === 1 &&
            /^protocol:[a-zA-Z0-9._-]+$/.test(part))),
    )
  );
}

async function handleAuthLoginOrSetup(req, res, mode) {
  if (!sameOrigin(req)) {
    sendJson(res, 403, { error: "invalid origin" });
    return;
  }
  try {
    const body = await readBodyBuffer(req);
    const response = await collectorFetch(`internal/auth/${mode}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: body.toString("utf8"),
    });
    const payload = await response.json();
    if (!response.ok) {
      sendJson(res, response.status, payload);
      return;
    }
    const session = payload.data;
    const sealed = await sealSession(
      {
        token: session.session_token,
        userId: session.user.id,
        username: session.user.username,
        expiresAt: session.expires_at,
      },
      sessionSecret,
    );
    sendJson(
      res,
      200,
      { schema_version: 1, data: { user: session.user } },
      {
        "set-cookie": buildSessionCookie(
          sealed,
          session.expires_at,
          requestUsesHttps(req),
        ),
      },
    );
  } catch {
    sendUpstreamUnavailable(res);
  }
}

async function handleAuthLogout(req, res) {
  if (!sameOrigin(req)) {
    sendJson(res, 403, { error: "invalid origin" });
    return;
  }
  const sealed = parseCookies(firstHeader(req.headers.cookie)).get(
    SESSION_COOKIE,
  );
  const session = await openSession(sealed, sessionSecret);
  if (session) {
    try {
      await collectorFetch("internal/auth/logout", {
        method: "POST",
        headers: { authorization: `Bearer ${session.token}` },
      });
    } catch {
      // Clear cookie even when Collector is restarting.
    }
  }
  res.writeHead(204, {
    "set-cookie": buildClearSessionCookie(requestUsesHttps(req)),
  });
  res.end();
}

async function handleAuthStatus(res) {
  try {
    const response = await collectorFetch("internal/auth/status");
    const body = Buffer.from(await response.arrayBuffer());
    res.writeHead(response.status, {
      "content-type": "application/json",
    });
    res.end(body);
  } catch {
    sendUpstreamUnavailable(res);
  }
}

async function handleAuthMe(req, res) {
  const session = await verifySession(req);
  if (!session) {
    sendJson(
      res,
      401,
      { error: "unauthorized" },
      { "cache-control": "no-store" },
    );
    return;
  }
  sendJson(
    res,
    200,
    {
      user: {
        id: session.userId,
        username: session.username,
      },
    },
    { "cache-control": "no-store" },
  );
}

async function handleRealtime(req, res, parsedUrl) {
  if (!(await verifySession(req))) {
    sendJson(res, 401, { error: "unauthorized" });
    return;
  }
  const params = new URLSearchParams();
  for (const key of ["status_only", "summary", "clients"]) {
    if (parsedUrl.searchParams.get(key) === "true") {
      params.set(key, "true");
    }
  }
  const upstreamUrl = collectorUrl(`internal/realtime/stream?${params}`);
  const upstreamReq = http.request(
    upstreamUrl,
    {
      method: "GET",
      headers: {
        accept: "text/event-stream",
      },
    },
    (upstreamRes) => {
      res.writeHead(upstreamRes.statusCode ?? 200, {
        "content-type": "text/event-stream",
        "cache-control": "no-cache, no-transform",
        connection: "keep-alive",
        "x-accel-buffering": "no",
      });
      upstreamRes.pipe(res);
    },
  );
  upstreamReq.on("error", () => {
    if (!res.headersSent) {
      sendUpstreamUnavailable(res);
    } else if (!res.writableEnded) {
      res.end();
    }
  });
  res.on("close", () => {
    if (!res.writableFinished) {
      upstreamReq.destroy();
    }
  });
  upstreamReq.end();
}

async function handleSystemReleases(req, res) {
  if (!(await verifySession(req))) {
    sendJson(res, 401, { error: "unauthorized" });
    return;
  }
  sendJson(res, 200, {
    data: {
      releases: DETERMINISTIC_RELEASES,
    },
  });
}

async function handleResourceProxy(req, res, parsedUrl) {
  const method = req.method ?? "GET";
  if (!["GET", "PUT", "POST", "PATCH", "DELETE"].includes(method)) {
    sendJson(res, 405, { error: "method not allowed" });
    return;
  }

  const session = await verifySession(req);
  if (!session) {
    sendJson(res, 401, { error: "unauthorized" });
    return;
  }

  const rawRest = parsedUrl.pathname.slice("/api/".length);
  if (!rawRest) {
    sendJson(res, 404, { error: "unknown API resource" });
    return;
  }

  let segments;
  try {
    segments = rawRest.split("/").map((part) => decodeURIComponent(part));
  } catch {
    sendJson(res, 404, { error: "unknown API resource" });
    return;
  }

  if (!validatePath(segments)) {
    sendJson(res, 404, { error: "unknown API resource" });
    return;
  }

  const policyPath = segments[0] === "policies";
  if ((method === "PATCH" || method === "DELETE") && !policyPath) {
    sendJson(res, 405, { error: "method not allowed" });
    return;
  }
  if (policyPath && method !== "GET" && !sameOrigin(req)) {
    sendJson(res, 403, { error: "invalid origin" });
    return;
  }

  try {
    const upstream = `internal/${segments.join("/")}${parsedUrl.search}`;
    const headers = {};
    if (policyPath) {
      headers.authorization = `Bearer ${session.token}`;
    }
    if (method === "GET") {
      const acceptLanguage = firstHeader(req.headers["accept-language"]);
      if (acceptLanguage) headers["accept-language"] = acceptLanguage;
    } else {
      const expectedRevision = firstHeader(req.headers["if-match"]);
      const expectedVersion = firstHeader(
        req.headers["x-expected-policy-version"],
      );
      if (policyPath && expectedRevision) {
        headers["if-match"] = expectedRevision;
      }
      if (policyPath && expectedVersion) {
        headers["x-expected-policy-version"] = expectedVersion;
      }
      if (method !== "DELETE") {
        headers["content-type"] = "application/json";
      }
    }

    const body =
      method === "GET" || method === "DELETE"
        ? undefined
        : await readBodyBuffer(req);
    const response = await collectorFetch(upstream, {
      method,
      body: body && body.byteLength > 0 ? body : undefined,
      headers,
    });
    const responseHeaders = {};
    const contentType = response.headers.get("content-type");
    if (contentType) responseHeaders["content-type"] = contentType;
    const cacheControl = response.headers.get("cache-control");
    if (cacheControl) responseHeaders["cache-control"] = cacheControl;

    if (response.status === 204) {
      res.writeHead(204, responseHeaders);
      res.end();
      return;
    }

    const payload = Buffer.from(await response.arrayBuffer());
    res.writeHead(response.status, responseHeaders);
    res.end(payload);
  } catch {
    sendUpstreamUnavailable(res);
  }
}

async function handleApi(req, res, parsedUrl) {
  const pathname = parsedUrl.pathname;
  const method = req.method ?? "GET";

  if (pathname === "/api/auth/status") {
    if (method !== "GET") {
      sendJson(res, 405, { error: "method not allowed" });
      return;
    }
    await handleAuthStatus(res);
    return;
  }
  if (pathname === "/api/auth/login") {
    if (method !== "POST") {
      sendJson(res, 405, { error: "method not allowed" });
      return;
    }
    await handleAuthLoginOrSetup(req, res, "login");
    return;
  }
  if (pathname === "/api/auth/setup") {
    if (method !== "POST") {
      sendJson(res, 405, { error: "method not allowed" });
      return;
    }
    await handleAuthLoginOrSetup(req, res, "setup");
    return;
  }
  if (pathname === "/api/auth/logout") {
    if (method !== "POST") {
      sendJson(res, 405, { error: "method not allowed" });
      return;
    }
    await handleAuthLogout(req, res);
    return;
  }
  if (pathname === "/api/auth/me") {
    if (method !== "GET") {
      sendJson(res, 405, { error: "method not allowed" });
      return;
    }
    await handleAuthMe(req, res);
    return;
  }
  if (pathname === "/api/realtime") {
    if (method !== "GET") {
      sendJson(res, 405, { error: "method not allowed" });
      return;
    }
    await handleRealtime(req, res, parsedUrl);
    return;
  }
  if (pathname === "/api/system/releases") {
    if (method !== "GET") {
      sendJson(res, 405, { error: "method not allowed" });
      return;
    }
    await handleSystemReleases(req, res);
    return;
  }
  if (pathname.startsWith("/api/")) {
    await handleResourceProxy(req, res, parsedUrl);
    return;
  }
  sendJson(res, 404, { error: "not found" });
}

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
