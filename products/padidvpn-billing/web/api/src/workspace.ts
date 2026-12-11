import type { IncomingMessage, ServerResponse } from "node:http";
import type { Pool } from "pg";
import { createConnection } from "node:net";
import { allowSessionRequest } from "./cors.ts";
import { json, readCookie, readObject } from "./http.ts";
import { principal } from "./principal.ts";

function callBridge(socketPath: string, request: unknown): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const socket = createConnection(socketPath);
    let message = "";
    socket.setEncoding("utf8");
    socket.setTimeout(24_000);
    socket.once("connect", () => socket.write(JSON.stringify(request) + "\n"));
    socket.once("error", reject);
    socket.once("timeout", () => socket.destroy(new Error("Bridge timeout")));
    socket.once("close", () => reject(new Error("Incomplete bridge response")));
    socket.on("data", (chunk: string) => {
      message += chunk;
      if (message.length > 2_000_000) return socket.destroy(new Error("Response too large"));
      const end = message.indexOf("\n");
      if (end < 0) return;
      try {
        resolve(JSON.parse(message.slice(0, end)));
      } catch (error) {
        reject(error);
      } finally {
        socket.destroy();
      }
    });
  });
}

export function workspaceHandler(db: Pool, config: { origin: string; secure: boolean }) {
  const socket = process.env.PADID_VPN_WORKSPACE_SOCKET ?? "/run/padidvpn/workspace.sock";
  return async (req: IncomingMessage, res: ServerResponse) => {
    if (!allowSessionRequest(req, res, config.origin, ["POST"])) return;
    const body = await readObject(req, 8192);
    const session = readCookie(req, config.secure);
    const identity = await principal(db, session);
    if (!identity) return json(res, 401, { error: "sign_in_required" });
    if (!body || typeof body.action !== "string" || body.accountId !== identity.id) {
      return json(res, 409, { error: "account_context_changed" });
    }
    const admin = body.action === "admin_accounts" || body.action === "admin_billing";
    if (admin && !identity.owner) return json(res, 403, { error: "owner_required" });
    try {
      const result = await callBridge(socket, {
        action: body.action,
        params: body.params ?? {},
        customer: identity.customerRef,
        telegramId: identity.telegramId,
        ...(admin ? { ownerAccount: identity.id } : {}),
      });
      const current = await principal(db, session);
      if (current?.id !== identity.id || (admin && !current.owner)) {
        return json(res, 409, { error: "account_context_changed" });
      }
      return json(res, 200, result);
    } catch {
      return json(res, 503, { error: "workspace_unavailable" });
    }
  };
}
