import type { Queryable } from "./store.ts";
import { digest } from "./store.ts";

export async function principal(db: Queryable, session: string) {
  const now = Math.floor(Date.now() / 1000);
  const result = await db.query(
    `
    SELECT a.id,a.customer_ref,t.telegram_id,o.account_id AS owner_id,o.telegram_id AS owner_telegram_id FROM sessions s
    JOIN accounts a ON a.id=s.account_id
    LEFT JOIN account_owners o ON o.account_id=a.id
    LEFT JOIN telegram_sessions t ON t.session_hash=s.hash
    WHERE s.hash=$1 AND s.expires_at>$2
  `,
    [digest(session), now],
  );
  const row = result.rows[0];
  if (typeof row?.id !== "string" || typeof row.customer_ref !== "string") return null;
  return {
    id: row.id,
    customerRef: row.customer_ref,
    owner:
      row.owner_id === row.id &&
      (row.telegram_id === null || row.telegram_id === row.owner_telegram_id),
    telegramId: typeof row.telegram_id === "string" ? row.telegram_id : null,
  };
}

export function publicAccount(identity: Awaited<ReturnType<typeof principal>>) {
  return identity ? { id: identity.id, ...(identity.owner ? { owner: true } : {}) } : null;
}
