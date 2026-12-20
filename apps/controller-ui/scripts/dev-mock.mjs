#!/usr/bin/env node
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  createBffApiHandler,
  firstHeader,
  sendJson,
} from "../tests/e2e/support/bff-handler.mjs";
import { createMockCollectorServer } from "../tests/e2e/support/mock-collector.mjs";

const VALID_SCENARIOS = new Set(["live", "offline", "hfo"]);
const VALID_EDITIONS = new Set(["pro", "community"]);

function printHelp() {
  process.stdout
    .write(`Run the NetQMon Controller UI locally with an in-memory mock collector.
No real gateway agent, collector binary, or live traffic data is required.

Usage:
  pnpm dev:ui [-- [options]]
  make dev-ui

Options:
  --port, -p <port>        UI dev server port (default: NETQMON_UI_PORT / PORT / 5173)
  --host <address>         Bind address (default: NETQMON_UI_HOST / HOST / 127.0.0.1)
  --scenario <name>        Mock gateway scenario: live | offline | hfo (default: live)
  --edition <name>         License edition: pro | community (default: NETQMON_MOCK_EDITION / pro)
  --pro                    Run with an active Pro license and Pro quality features enabled
  --community              Run with Community edition (unlicensed)
  --require-login          Require signing in via /login instead of auto-signing in as admin
  --open                   Open the UI automatically in the default browser
  --help, -h               Show this help message
`);
}

function parseArgs(argv) {
  const defaultEdition =
    process.env.NETQMON_MOCK_EDITION ??
    (process.env.NETQMON_MOCK_PRO === "0" ? "community" : "pro");
  const options = {
    host: process.env.NETQMON_UI_HOST ?? process.env.HOST ?? "127.0.0.1",
    port: Number(process.env.NETQMON_UI_PORT ?? process.env.PORT ?? "5173"),
    scenario: process.env.NETQMON_MOCK_SCENARIO ?? "live",
    edition: defaultEdition,
    requireLogin: process.env.NETQMON_MOCK_AUTO_LOGIN === "0",
    open: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--") continue;
    if (arg === "--help" || arg === "-h") {
      options.help = true;
      continue;
    }
    if (arg === "--pro") {
      options.edition = "pro";
      continue;
    }
    if (arg === "--community") {
      options.edition = "community";
      continue;
    }
    if (arg === "--edition") {
      options.edition = argv[++i] ?? options.edition;
      continue;
    }
    if (arg.startsWith("--edition=")) {
      options.edition = arg.slice("--edition=".length);
      continue;
    }
    if (arg === "--require-login") {
      options.requireLogin = true;
      continue;
    }
    if (arg === "--open") {
      options.open = true;
      continue;
    }
    if (arg === "--port" || arg === "-p") {
      options.port = Number(argv[++i]);
      continue;
    }
    if (arg.startsWith("--port=")) {
      options.port = Number(arg.slice("--port=".length));
      continue;
    }
    if (arg === "--host") {
      options.host = argv[++i] ?? options.host;
      continue;
    }
    if (arg.startsWith("--host=")) {
      options.host = arg.slice("--host=".length);
      continue;
    }
    if (arg === "--scenario") {
      options.scenario = argv[++i] ?? options.scenario;
      continue;
    }
    if (arg.startsWith("--scenario=")) {
      options.scenario = arg.slice("--scenario=".length);
      continue;
    }
    throw new Error(`Unknown option: ${arg}`);
  }

  if (
    !Number.isInteger(options.port) ||
    options.port < 1 ||
    options.port > 65535
  ) {
    throw new Error(`Invalid port: ${options.port}`);
  }
  if (!VALID_SCENARIOS.has(options.scenario)) {
    throw new Error(
      `Invalid scenario "${options.scenario}". Expected one of: live, offline, hfo`,
    );
  }
  if (!VALID_EDITIONS.has(options.edition)) {
    throw new Error(
      `Invalid edition "${options.edition}". Expected one of: pro, community`,
    );
  }
  return options;
}

function listenOnEphemeralPort(server) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.off("error", reject);
      const address = server.address();
      if (!address || typeof address === "string") {
        reject(new Error("Failed to resolve ephemeral listen port"));
        return;
      }
      resolve(address.port);
    });
  });
}

async function main() {
  let options;
  try {
    options = parseArgs(process.argv.slice(2));
  } catch (error) {
    process.stderr.write(
      `${error instanceof Error ? error.message : String(error)}\nRun with --help for usage.\n`,
    );
    process.exit(1);
  }

  if (options.help) {
    printHelp();
    return;
  }

  const scriptDir = path.dirname(fileURLToPath(import.meta.url));
  const appRoot = path.resolve(scriptDir, "..");
  const viteBin = path.join(appRoot, "node_modules/vite/bin/vite.js");
  if (!existsSync(viteBin)) {
    process.stderr.write(
      `Vite binary not found at ${viteBin}. Run "pnpm install --frozen-lockfile" first.\n`,
    );
    process.exit(1);
  }

  const collectorServer = createMockCollectorServer({
    demo: true,
    scenario: options.scenario,
    pro: options.edition === "pro",
  });
  const collectorPort = await listenOnEphemeralPort(collectorServer);
  const collectorBaseUrl = `http://127.0.0.1:${collectorPort}`;

  const handleApi = createBffApiHandler({
    collectorBaseUrl,
    autoLogin: !options.requireLogin,
  });

  const bffServer = http.createServer((req, res) => {
    const parsedUrl = new URL(
      req.url ?? "/",
      `http://${firstHeader(req.headers.host) ?? "127.0.0.1"}`,
    );
    if (
      parsedUrl.pathname === "/api" ||
      parsedUrl.pathname.startsWith("/api/")
    ) {
      void handleApi(req, res, parsedUrl);
      return;
    }
    sendJson(res, 404, { error: "not found" });
  });
  const bffPort = await listenOnEphemeralPort(bffServer);
  const bffBaseUrl = `http://127.0.0.1:${bffPort}`;

  const displayHost = options.host === "0.0.0.0" ? "localhost" : options.host;
  process.stdout.write(
    [
      "",
      "NetQMon Controller UI (local mock mode — no agent or real data needed)",
      `  Scenario : ${options.scenario}`,
      `  Edition  : ${options.edition}`,
      `  Auth     : ${
        options.requireLogin
          ? "login required (any username/password works)"
          : "auto-signed in as admin (click Logout to test /login)"
      }`,
      `  URL      : http://${displayHost}:${options.port}`,
      "",
    ].join("\n"),
  );

  const viteArgs = [
    viteBin,
    "--host",
    options.host,
    "--port",
    String(options.port),
  ];
  if (options.open) {
    viteArgs.push("--open");
  }

  const viteChild = spawn(process.execPath, viteArgs, {
    cwd: appRoot,
    stdio: "inherit",
    env: {
      ...process.env,
      NETQMON_UI_PROXY_TARGET: bffBaseUrl,
    },
  });

  let shuttingDown = false;
  function shutdown(code = 0) {
    if (shuttingDown) return;
    shuttingDown = true;
    if (!viteChild.killed) {
      viteChild.kill("SIGTERM");
    }
    bffServer.close();
    if (typeof bffServer.closeAllConnections === "function") {
      bffServer.closeAllConnections();
    }
    collectorServer.close();
    if (typeof collectorServer.closeAllConnections === "function") {
      collectorServer.closeAllConnections();
    }
    process.exit(code);
  }

  viteChild.on("exit", (code, signal) => {
    if (shuttingDown) return;
    if (signal) {
      shutdown(0);
    } else {
      shutdown(code ?? 0);
    }
  });

  process.on("SIGINT", () => shutdown(0));
  process.on("SIGTERM", () => shutdown(0));
}

main().catch((error) => {
  process.stderr.write(
    `Failed to start mock UI dev server: ${error instanceof Error ? (error.stack ?? error.message) : String(error)}\n`,
  );
  process.exit(1);
});
