import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const configPath = path.resolve(__dirname, "../i18n/config.ts");
const messagesDir = path.resolve(__dirname, "../i18n/messages");
const baseLocale = "en";
const basePath = path.join(messagesDir, `${baseLocale}.json`);

function readConfiguredLocales() {
  const source = fs.readFileSync(configPath, "utf-8");
  const match = source.match(
    /export const locales\s*=\s*\[([\s\S]*?)\]\s*as const/,
  );
  if (!match) {
    console.error(`Unable to parse locales array from ${configPath}`);
    process.exit(1);
  }
  const parsed = [...match[1].matchAll(/"([^"]+)"/g)].map((m) => m[1]);
  if (!parsed.includes(baseLocale)) {
    console.error(`Base locale "${baseLocale}" not found in ${configPath}`);
    process.exit(1);
  }
  return parsed;
}

function readJson(filepath) {
  if (!fs.existsSync(filepath)) {
    console.error(`File does not exist: ${filepath}`);
    process.exit(1);
  }
  const content = fs.readFileSync(filepath, "utf-8");
  return JSON.parse(content);
}

function getLeafKeys(obj, prefix = "") {
  let keys = [];
  for (const [key, value] of Object.entries(obj)) {
    const fullKey = prefix ? `${prefix}.${key}` : key;
    if (value !== null && typeof value === "object" && !Array.isArray(value)) {
      keys = keys.concat(getLeafKeys(value, fullKey));
    } else {
      keys.push({ key: fullKey, value });
    }
  }
  return keys;
}

function extractPlaceholders(str) {
  const vars = new Set();
  let depth = 0;
  let start = -1;
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    if (ch === "{") {
      if (depth === 0) start = i + 1;
      depth++;
    } else if (ch === "}") {
      depth--;
      if (depth < 0) return { vars, balanced: false };
      if (depth === 0 && start !== -1) {
        const inner = str.slice(start, i);
        const nameMatch = inner.match(/^\s*([A-Za-z0-9_]+)\s*(?:,|$)/);
        if (nameMatch) vars.add(nameMatch[1]);
        start = -1;
      }
    }
  }
  return { vars, balanced: depth === 0 };
}

const configuredLocales = readConfiguredLocales();
const targetLocales = configuredLocales.filter((loc) => loc !== baseLocale);

const baseMessages = readJson(basePath);
const baseLeaves = getLeafKeys(baseMessages);
const baseKeyMap = new Map(baseLeaves.map((item) => [item.key, item.value]));

let hasError = false;

for (const locale of targetLocales) {
  const localePath = path.join(messagesDir, `${locale}.json`);
  const messages = readJson(localePath);
  const leaves = getLeafKeys(messages);
  const keyMap = new Map(leaves.map((item) => [item.key, item.value]));

  for (const [key, baseValue] of baseKeyMap.entries()) {
    if (!keyMap.has(key)) {
      console.error(`[MISSING in ${locale}] ${key}`);
      hasError = true;
      continue;
    }
    const targetValue = keyMap.get(key);
    if (typeof targetValue === "string" && targetValue.trim() === "") {
      console.error(`[EMPTY in ${locale}] ${key}`);
      hasError = true;
      continue;
    }
    if (typeof baseValue === "string" && typeof targetValue === "string") {
      const basePh = extractPlaceholders(baseValue);
      const targetPh = extractPlaceholders(targetValue);
      if (!targetPh.balanced) {
        console.error(`[UNBALANCED BRACES in ${locale}] ${key}`);
        hasError = true;
      }
      const missingVars = [...basePh.vars].filter((v) => !targetPh.vars.has(v));
      const extraVars = [...targetPh.vars].filter((v) => !basePh.vars.has(v));
      if (missingVars.length > 0 || extraVars.length > 0) {
        console.error(
          `[PLACEHOLDER MISMATCH in ${locale}] ${key} (missing: [${missingVars.join(", ")}], extra: [${extraVars.join(", ")}])`,
        );
        hasError = true;
      }
    }
  }

  for (const [key] of keyMap.entries()) {
    if (!baseKeyMap.has(key)) {
      console.error(`[EXTRA in ${locale}] ${key}`);
      hasError = true;
    }
  }
}

if (hasError) {
  console.error(`\n❌ i18n parity check failed!`);
  process.exit(1);
} else {
  console.log(
    `✅ i18n parity check passed: ${baseLeaves.length} keys in ${baseLocale}.json match [${targetLocales.join(", ")}] perfectly.`,
  );
}
