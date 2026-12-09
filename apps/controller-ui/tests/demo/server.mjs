import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const appRoot = fileURLToPath(new URL("../../", import.meta.url));
const repoRoot = resolve(appRoot, "../..");
const work = realpathSync(mkdtempSync(join(tmpdir(), "netqmon-demo-e2e-")));
const database = join(work, "demo.db");
const trafficDir = join(work, "traffic");
const forbiddenPolicyFile = join(work, "must-not-create-policies.db");
const distDir = join(appRoot, "dist");
const port = process.env.PLAYWRIGHT_DEMO_PORT ?? "3101";
const internalPort = process.env.PLAYWRIGHT_DEMO_COLLECTOR_PORT ?? "8101";
let child = null;
let stopping = false;

async function shutdown(code) {
  if (stopping) return;
  stopping = true;
  if (child && child.exitCode === null && child.signalCode === null) {
    child.kill("SIGTERM");
    await new Promise((done) => {
      const timeout = setTimeout(() => {
        child?.kill("SIGKILL");
        done();
      }, 5000);
      child.once("exit", () => {
        clearTimeout(timeout);
        done();
      });
    });
  }
  const leaked = existsSync(forbiddenPolicyFile);
  rmSync(work, { recursive: true, force: true });
  if (leaked) {
    console.error("Demo unexpectedly created a persistent policy database");
  }
  process.exit(leaked ? 1 : code);
}

try {
  const env = {
    ...process.env,
    ...(process.env.NETQMON_DEMO_LIBRARY_PATH
      ? { DYLD_LIBRARY_PATH: process.env.NETQMON_DEMO_LIBRARY_PATH }
      : {}),
    NETQMON_DEMO_MODE: "true",
    NETQMON_STORAGE_BACKEND: "local",
    NETQMON_COLLECTOR_DATABASE_PATH: database,
    NETQMON_TRAFFIC_DATA_DIR: trafficDir,
    NETQMON_POLICY_DATABASE_PATH: forbiddenPolicyFile,
    NETQMON_COLLECTOR_INTERNAL_ADDR: `127.0.0.1:${internalPort}`,
    NETQMON_UI_ADDR: `127.0.0.1:${port}`,
    NETQMON_UI_DIST_DIR: distDir,
    NETQMON_COLLECTOR_GEO_DIR: join(work, "geo"),
  };
  child = spawn(join(repoRoot, "target/debug/netqmon-collector"), [], {
    cwd: repoRoot,
    env,
    stdio: "inherit",
  });
  child.once("error", (error) => {
    console.error(error);
    void shutdown(1);
  });
  child.once("exit", (code) => {
    if (!stopping) void shutdown(code || 1);
  });
  process.once("SIGINT", () => void shutdown(0));
  process.once("SIGTERM", () => void shutdown(0));
} catch (error) {
  console.error(error);
  await shutdown(1);
}
