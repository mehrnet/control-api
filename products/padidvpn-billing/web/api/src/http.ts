import type { IncomingMessage, ServerResponse } from "node:http";

export const sessionCookie = (secure: boolean) => (secure ? "__Host-padid-vpn" : "padid-vpn-local");

export function readCookie(req: IncomingMessage, secure: boolean) {
  const prefix = `${sessionCookie(secure)}=`;
  const value = req.headers.cookie
    ?.split(";")
    .map((cookie) => cookie.trim())
    .find((cookie) => cookie.startsWith(prefix))
    ?.slice(prefix.length);
  return value && /^[A-Za-z0-9_-]{43}$/.test(value) ? value : "";
}

export function writeCookie(res: ServerResponse, secure: boolean, value: string, age: number) {
  const attributes = ["Path=/", "HttpOnly", "SameSite=Strict", `Max-Age=${age}`];
  if (secure) {
    attributes[2] = "SameSite=None";
    attributes.push("Secure", "Partitioned");
  }
  res.setHeader("Set-Cookie", `${sessionCookie(secure)}=${value}; ${attributes.join("; ")}`);
}

export function json(res: ServerResponse, status: number, value: unknown) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });
  res.end(JSON.stringify(value));
}

export async function readObject(
  req: IncomingMessage,
  limit: number,
): Promise<Record<string, unknown> | null> {
  if (req.headers["content-type"]?.split(";")[0] !== "application/json") return null;
  const chunks: Buffer[] = [];
  let size = 0;
  try {
    for await (const chunk of req.iterator({ destroyOnReturn: false })) {
      const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      size += bytes.length;
      if (size > limit) return null;
      chunks.push(bytes);
    }
    const value: unknown = JSON.parse(Buffer.concat(chunks).toString());
    return value && typeof value === "object" && !Array.isArray(value)
      ? (value as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

export async function readString(
  req: IncomingMessage,
  field: string,
  limit: number,
): Promise<string | null> {
  const value = (await readObject(req, limit))?.[field];
  return typeof value === "string" ? value : null;
}
