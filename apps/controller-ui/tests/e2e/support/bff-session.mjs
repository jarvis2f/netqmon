import { createHmac, timingSafeEqual } from "node:crypto";

export const SESSION_COOKIE = "netqmon_session";
export const DEFAULT_E2E_SESSION_SECRET =
  "netqmon-e2e-session-secret-minimum-32-bytes";

/**
 * @typedef {Object} SessionPayload
 * @property {string} token
 * @property {string} userId
 * @property {string} username
 * @property {number} expiresAt
 */

/**
 * @param {string | undefined} [secret]
 * @returns {string}
 */
export function resolveSessionSecret(
  secret = process.env.NETQMON_SESSION_SECRET,
) {
  const value = secret ?? DEFAULT_E2E_SESSION_SECRET;
  if (value.length < 32) {
    throw new Error(
      "NETQMON_SESSION_SECRET must contain at least 32 characters",
    );
  }
  return value;
}

/**
 * @param {SessionPayload} payload
 * @param {string | undefined} [secret]
 * @returns {Promise<string>}
 */
export async function sealSession(payload, secret) {
  const key = resolveSessionSecret(secret);
  const encoded = Buffer.from(JSON.stringify(payload), "utf8").toString(
    "base64url",
  );
  const signature = createHmac("sha256", key)
    .update(encoded)
    .digest("base64url");
  return `${encoded}.${signature}`;
}

/**
 * @param {string | undefined} value
 * @param {string | undefined} [secret]
 * @returns {Promise<SessionPayload | null>}
 */
export async function openSession(value, secret) {
  if (!value) return null;
  const parts = value.split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) return null;
  const [encoded, signature] = parts;
  try {
    const key = resolveSessionSecret(secret);
    const expected = createHmac("sha256", key).update(encoded).digest();
    const provided = Buffer.from(signature, "base64url");
    if (
      provided.length !== expected.length ||
      !timingSafeEqual(provided, expected)
    ) {
      return null;
    }
    const payload = /** @type {Partial<SessionPayload>} */ (
      JSON.parse(Buffer.from(encoded, "base64url").toString("utf8"))
    );
    if (
      !payload ||
      typeof payload.token !== "string" ||
      typeof payload.userId !== "string" ||
      typeof payload.username !== "string" ||
      typeof payload.expiresAt !== "number" ||
      payload.expiresAt <= Date.now()
    ) {
      return null;
    }
    return /** @type {SessionPayload} */ (payload);
  } catch {
    return null;
  }
}
