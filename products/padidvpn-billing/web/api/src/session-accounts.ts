import type { IncomingMessage, ServerResponse } from "node:http";
import type { Pool } from "pg";
import { allowSessionRequest } from "./cors.ts";
import { json, readCookie, readObject, writeCookie } from "./http.ts";
import { publicAccount, principal } from "./principal.ts";
import { authenticate, deleteSession, digest } from "./store.ts";
import type { Queryable } from "./store.ts";

async function list(db: Queryable, hash: string) {
  const result = await db.query(
    "SELECT account_id AS id FROM session_accounts WHERE session_hash=$1 ORDER BY account_id",
    [hash],
  );
  return result.rows;
}

async function manage(db: Queryable, hash: string, body: Record<string, unknown>) {
  if (body.action === "add" && typeof body.token === "string") {
    const id = await authenticate(db, body.token);
    if (!id) return null;
    const accounts = await list(db, hash);
    if (accounts.length >= 12 && !accounts.some((row) => row.id === id)) return null;
    await db.query(
      "INSERT INTO session_accounts (session_hash, account_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
      [hash, id],
    );
    return id;
  }
  if (typeof body.id !== "string") return null;
  if (body.action === "remove") {
    const result = await db.query(
      "DELETE FROM session_accounts WHERE session_hash=$1 AND account_id=$2",
      [hash, body.id],
    );
    if (result.rowCount) return String((await list(db, hash))[0]?.id ?? "");
  }
  if (body.action === "switch") {
    const result = await db.query(
      "SELECT 1 FROM session_accounts WHERE session_hash=$1 AND account_id=$2",
      [hash, body.id],
    );
    if (result.rowCount) return body.id;
  }
  return null;
}

export function accountsHandler(db: Pool, config: { origin: string; secure: boolean }) {
  return async (req: IncomingMessage, res: ServerResponse) => {
    if (!allowSessionRequest(req, res, config.origin, ["GET", "POST"])) return;
    const session = readCookie(req, config.secure);
    const body = req.method === "POST" ? await readObject(req, 512) : null;
    const identity = await principal(db, session);
    if (!identity || identity.telegramId)
      return json(res, 403, { error: "account_switch_unavailable" });
    const hash = digest(session);
    const single = await db.query(
      "SELECT 1 FROM single_account_sessions WHERE session_hash=$1",
      [hash],
    );
    if (single.rowCount) return json(res, 403, { error: "account_switch_unavailable" });
    const client = await db.connect();
    try {
      await client.query("BEGIN");
      await client.query(
        "INSERT INTO session_accounts (session_hash, account_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        [hash, identity.id],
      );
      const changed = body && (await manage(client, hash, body));
      if (req.method === "POST" && changed === null) {
        await client.query("ROLLBACK");
        return json(res, 400, { error: "account_operation_denied" });
      }
      const accounts = await list(client, hash);
      const keep = accounts.some((row) => row.id === identity.id);
      const id = body?.action === "remove" && keep ? identity.id : (changed ?? identity.id);
      if (id) {
        await client.query("UPDATE sessions SET account_id=$1 WHERE hash=$2", [id, hash]);
      } else {
        await deleteSession(client, session);
      }
      await client.query("COMMIT");
      if (!id) writeCookie(res, config.secure, "", 0);
      return json(res, 200, {
        account: publicAccount(await principal(db, session)),
        accounts,
      });
    } catch (error) {
      await client.query("ROLLBACK").catch(() => {});
      throw error;
    } finally {
      client.release();
    }
  };
}
