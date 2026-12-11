import { createHash, randomBytes } from "node:crypto";
import { Pool } from "pg";
import type { PoolClient } from "pg";
import { normalizeToken } from "../../shared/auth.ts";
import { accountId, accountSecret } from "./muid.ts";

export const SESSION_SECONDS = 8 * 60 * 60;

const SCHEMA = `
    CREATE TABLE IF NOT EXISTS accounts (
      id TEXT PRIMARY KEY,
      customer_ref TEXT NOT NULL UNIQUE,
      token_hash TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS account_owners (
      account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
      telegram_id TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS sessions (
      hash TEXT PRIMARY KEY,
      account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
      expires_at BIGINT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS sessions_expiration ON sessions(expires_at);
    CREATE TABLE IF NOT EXISTS single_account_sessions (
      session_hash TEXT PRIMARY KEY REFERENCES sessions(hash) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS session_accounts (
      session_hash TEXT NOT NULL REFERENCES sessions(hash) ON DELETE CASCADE,
      account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
      PRIMARY KEY(session_hash, account_id)
    );
    CREATE TABLE IF NOT EXISTS telegram_links (
      telegram_id TEXT PRIMARY KEY,
      account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS telegram_sessions (
      session_hash TEXT PRIMARY KEY REFERENCES sessions(hash) ON DELETE CASCADE,
      telegram_id TEXT NOT NULL REFERENCES telegram_links(telegram_id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS telegram_sessions_user ON telegram_sessions(telegram_id);
    CREATE TABLE IF NOT EXISTS telegram_launches (
      hash TEXT PRIMARY KEY,
      expires_at BIGINT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS telegram_launch_expiration ON telegram_launches(expires_at);
    CREATE OR REPLACE FUNCTION revoke_unlinked_telegram_sessions() RETURNS trigger AS $$
    BEGIN
      DELETE FROM sessions WHERE hash IN (
        SELECT session_hash FROM telegram_sessions WHERE telegram_id = OLD.telegram_id
      );
      RETURN OLD;
    END;
    $$ LANGUAGE plpgsql;
    DROP TRIGGER IF EXISTS revoke_unlinked_telegram_sessions ON telegram_links;
    CREATE TRIGGER revoke_unlinked_telegram_sessions BEFORE DELETE ON telegram_links
    FOR EACH ROW EXECUTE FUNCTION revoke_unlinked_telegram_sessions();
  `;

export type Queryable = Pool | PoolClient;

export async function openDatabase(url: string): Promise<Pool> {
  const pool = new Pool({ connectionString: url, max: 10 });
  await pool.query(SCHEMA);
  return pool;
}

export function digest(secret: string) {
  return createHash("sha256").update(secret).digest("hex");
}

export async function issueAccount(db: Queryable, customerRef: string) {
  for (let attempt = 0; attempt < 8; attempt += 1) {
    const id = accountId();
    const token = `${id}:${accountSecret()}`;
    const result = await db.query(
      "INSERT INTO accounts (id, customer_ref, token_hash) VALUES ($1, $2, $3) ON CONFLICT (id) DO NOTHING",
      [id, customerRef, digest(token)],
    );
    if (result.rowCount) return token;
  }
  throw new Error("Could not allocate a unique account ID");
}

export async function authenticate(db: Queryable, rawToken: string): Promise<string | null> {
  const token = normalizeToken(rawToken);
  if (!token) return null;
  const id = token.slice(0, token.indexOf(":"));
  const result = await db.query(
    "SELECT id FROM accounts WHERE id = $1 AND token_hash = $2",
    [id, digest(token)],
  );
  const row = result.rows[0];
  return typeof row?.id === "string" ? row.id : null;
}

export async function createSession(db: Queryable, id: string) {
  const session = randomBytes(32).toString("base64url");
  const now = Math.floor(Date.now() / 1000);
  await db.query("DELETE FROM sessions WHERE expires_at <= $1", [now]);
  await db.query(
    "INSERT INTO sessions (hash, account_id, expires_at) VALUES ($1, $2, $3)",
    [digest(session), id, now + SESSION_SECONDS],
  );
  return session;
}

export async function sessionAccount(db: Queryable, session: string): Promise<string | null> {
  const result = await db.query(
    "SELECT account_id FROM sessions WHERE hash = $1 AND expires_at > $2",
    [digest(session), Math.floor(Date.now() / 1000)],
  );
  const row = result.rows[0];
  return typeof row?.account_id === "string" ? row.account_id : null;
}

export async function deleteSession(db: Queryable, session: string) {
  await db.query("DELETE FROM sessions WHERE hash = $1", [digest(session)]);
}
