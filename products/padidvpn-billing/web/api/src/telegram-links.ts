import type { Pool } from "pg";
import type { Queryable } from "./store.ts";
import { createSession, deleteSession, digest } from "./store.ts";

export async function linkTelegram(db: Queryable, customer: string, telegramId: string) {
  const result = await db.query(
    `
    INSERT INTO telegram_links (telegram_id, account_id)
    SELECT $1, id FROM accounts WHERE customer_ref = $2
    ON CONFLICT (telegram_id) DO NOTHING
  `,
    [telegramId, customer],
  );
  if (result.rowCount) return true;
  const existing = await db.query(
    `
    SELECT 1 FROM telegram_links JOIN accounts ON account_id = accounts.id
    WHERE telegram_id = $1 AND customer_ref = $2
  `,
    [telegramId, customer],
  );
  return existing.rowCount > 0;
}

export async function unlinkTelegram(db: Queryable, customer: string, telegramId: string) {
  const result = await db.query(
    `
    DELETE FROM telegram_links WHERE telegram_id = $1
    AND account_id = (SELECT id FROM accounts WHERE customer_ref = $2)
  `,
    [telegramId, customer],
  );
  return Boolean(result.rowCount);
}

export async function openTelegramSession(
  pool: Pool,
  proof: { userId: string; hash: string; expiresAt: number },
  previous: string,
) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const row = await client.query(
      "SELECT account_id FROM telegram_links WHERE telegram_id = $1",
      [proof.userId],
    );
    if (typeof row.rows[0]?.account_id !== "string") {
      await client.query("ROLLBACK");
      return null;
    }
    const id = row.rows[0].account_id;
    const now = Math.floor(Date.now() / 1000);
    if (proof.expiresAt <= now) {
      await client.query("ROLLBACK");
      return null;
    }
    await client.query("DELETE FROM telegram_launches WHERE expires_at <= $1", [now]);
    const claim = await client.query(
      "INSERT INTO telegram_launches (hash, expires_at) VALUES ($1, $2) ON CONFLICT DO NOTHING",
      [proof.hash, proof.expiresAt],
    );
    if (!claim.rowCount) {
      await client.query("ROLLBACK");
      return null;
    }
    if (previous) await deleteSession(client, previous);
    const session = await createSession(client, id);
    await client.query(
      "INSERT INTO telegram_sessions (session_hash, telegram_id) VALUES ($1, $2)",
      [digest(session), proof.userId],
    );
    await client.query("COMMIT");
    return { id, session };
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}
