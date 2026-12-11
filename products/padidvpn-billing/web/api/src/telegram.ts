import { createHmac, timingSafeEqual } from "node:crypto";

const MAX_AGE_SECONDS = 300;
type TelegramProof = { userId: string; hash: string; expiresAt: number };

export function createTelegramVerifier(tokens: readonly string[]) {
  const secrets = tokens.map((token) => createHmac("sha256", "WebAppData").update(token).digest());
  return (value: string, now = Math.floor(Date.now() / 1000)): TelegramProof | null => {
    const fields = new URLSearchParams(value);
    if (new Set(fields.keys()).size !== fields.size) return null;
    const hash = fields.get("hash");
    const date = fields.get("auth_date");
    if (!hash || !/^[0-9a-f]{64}$/.test(hash) || !date || !/^\d{1,12}$/.test(date)) return null;
    const timestamp = Number(date);
    if (timestamp > now + 30 || now - timestamp >= MAX_AGE_SECONDS) return null;
    fields.delete("hash");
    if (
      [...fields].some(([key, value]) => !/^[a-z][a-z0-9_]*$/.test(key) || /[\r\n]/.test(value))
    ) {
      return null;
    }
    fields.sort();
    const check = [...fields].map(([key, value]) => `${key}=${value}`).join("\n");
    const actual = Buffer.from(hash, "hex");
    if (
      !secrets.some((secret) =>
        timingSafeEqual(actual, createHmac("sha256", secret).update(check).digest()),
      )
    ) {
      return null;
    }
    const userId = readUser(fields.get("user"));
    return userId ? { userId, hash, expiresAt: timestamp + MAX_AGE_SECONDS } : null;
  };
}

function readUser(raw: string | null): string | null {
  if (!raw) return null;
  try {
    const user: unknown = JSON.parse(raw);
    if (!user || typeof user !== "object" || !("id" in user)) return null;
    const id = user.id;
    return typeof id === "number" && Number.isSafeInteger(id) && id > 0 ? String(id) : null;
  } catch {
    return null;
  }
}
