import { createMockCollectorServer } from "./mock-collector.mjs";

const host = process.env.PLAYWRIGHT_HOST ?? "127.0.0.1";
const collectorPort = Number(process.env.NETQMON_E2E_COLLECTOR_PORT ?? "8099");

const collector = createMockCollectorServer();

collector.listen(collectorPort, host, () => {
  process.stdout.write(
    `Mock Collector listening on http://${host}:${collectorPort}\n`,
  );
});

function shutdown(code = 0) {
  collector.close(() => {
    process.exit(code);
  });
  setTimeout(() => process.exit(code), 1_000).unref();
}

process.on("SIGTERM", () => shutdown(0));
process.on("SIGINT", () => shutdown(0));
