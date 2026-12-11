import type { IncomingMessage, ServerResponse } from "node:http";
import type { Pool } from "pg";
import { allowSessionRequest, SESSION_METHODS, TELEGRAM_METHODS } from "./cors.ts";
import { principal, publicAccount } from "./principal.ts";
import { accountsHandler } from "./session-accounts.ts";
import { createTelegramVerifier } from "./telegram.ts";
import { openTelegramSession } from "./telegram-links.ts";
import { json, readCookie, readObject, readString, writeCookie } from "./http.ts";
import { authenticate, createSession, deleteSession, digest, SESSION_SECONDS } from "./store.ts";

type SessionConfig = { origin: string; secure: boolean; telegramTokens?: readonly string[] };

function telegramHandler(db: Pool, config: SessionConfig) {
  const verifyTelegram = createTelegramVerifier(config.telegramTokens ?? []);
  return async (req: IncomingMessage, res: ServerResponse, session: string) => {
    const initData = await readString(req, "initData", 12_288);
    const proof = initData && verifyTelegram(initData);
    const result = proof && (await openTelegramSession(db, proof, session));
    if (!result) {
      if (session) await deleteSession(db, session);
      writeCookie(res, config.secure, "", 0);
      return json(res, 401, { error: "telegram_sign_in_unavailable" });
    }
    writeCookie(res, config.secure, result.session, SESSION_SECONDS);
    return json(res, 200, { account: publicAccount(await principal(db, result.session)) });
  };
}

export function sessionHandler(db: Pool, config: SessionConfig) {
  const telegram = telegramHandler(db, config);
  const accounts = accountsHandler(db, config);
  return async (req: IncomingMessage, res: ServerResponse) => {
    if (req.url === "/api/session/accounts") return accounts(req, res);
    const isTelegram = req.url === "/api/session/telegram";
    if (!isTelegram && req.url !== "/api/session") return json(res, 404, { error: "not_found" });
    const methods = isTelegram ? TELEGRAM_METHODS : SESSION_METHODS;
    if (!allowSessionRequest(req, res, config.origin, methods)) return;
    const session = readCookie(req, config.secure);
    if (isTelegram) return telegram(req, res, session);
    if (req.method === "GET") {
      return json(res, 200, { account: publicAccount(await principal(db, session)) });
    }
    if (req.method === "DELETE") {
      if (session) await deleteSession(db, session);
      writeCookie(res, config.secure, "", 0);
      return json(res, 200, { account: null });
    }
    if (session && (await principal(db, session))?.telegramId) {
      return json(res, 403, { error: "account_switch_unavailable" });
    }
    const body = await readObject(req, 512);
    let id: string | null = null;
    if (typeof body?.token === "string") id = await authenticate(db, body.token);
    if (!id) return json(res, 401, { error: "invalid_token" });
    if (session) await deleteSession(db, session);
    const next = await createSession(db, id);
    if (body?.telegramContext === true) {
      await db.query(
        "INSERT INTO single_account_sessions (session_hash) VALUES ($1) ON CONFLICT DO NOTHING",
        [digest(next)],
      );
    }
    writeCookie(res, config.secure, next, SESSION_SECONDS);
    return json(res, 200, { account: publicAccount(await principal(db, next)) });
  };
}
