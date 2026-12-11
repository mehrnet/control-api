import type { IncomingMessage, ServerResponse } from "node:http";
import { json } from "./http.ts";

export const SESSION_METHODS = ["GET", "POST", "DELETE"];
export const TELEGRAM_METHODS = ["POST"];

export function allowSessionRequest(
  req: IncomingMessage,
  res: ServerResponse,
  origin: string,
  methods: readonly string[],
) {
  res.setHeader("Vary", "Origin");
  const requestOrigin = req.headers.origin;
  if (requestOrigin === origin) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Access-Control-Allow-Credentials", "true");
  } else if (requestOrigin !== undefined || req.method !== "GET") {
    json(res, 403, { error: "forbidden_origin" });
    return false;
  }

  if (req.method === "OPTIONS") {
    replyToPreflight(req, res, methods);
    return false;
  }
  if (methods.includes(req.method ?? "")) return true;
  res.setHeader("Allow", methods.join(", ") + ", OPTIONS");
  json(res, 405, { error: "method_not_allowed" });
  return false;
}

function replyToPreflight(req: IncomingMessage, res: ServerResponse, methods: readonly string[]) {
  const method = req.headers["access-control-request-method"];
  const headers = req.headers["access-control-request-headers"];
  res.setHeader("Vary", "Origin, Access-Control-Request-Method, Access-Control-Request-Headers");
  if (
    !method ||
    !methods.includes(method) ||
    (headers && headers.trim().toLowerCase() !== "content-type")
  ) {
    json(res, 403, { error: "forbidden_preflight" });
    return;
  }
  res.writeHead(204, {
    "Access-Control-Allow-Methods": methods.join(", "),
    "Access-Control-Allow-Headers": "Content-Type",
    "Cache-Control": "no-store",
  });
  res.end();
}
