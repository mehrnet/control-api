import type { Pool } from "pg";
import { databaseUrl } from "./config.ts";
import { issueAccount, openDatabase } from "./store.ts";
import { linkTelegram, unlinkTelegram } from "./telegram-links.ts";

const [command, customerRef, telegramId, ...rest] = process.argv.slice(2);

function usage(): never {
  console.error(
    "Usage: accounts issue CUSTOMER_REF | accounts link-telegram/unlink-telegram CUSTOMER_REF TELEGRAM_ID",
  );
  process.exit(2);
}

async function updateLink(db: Pool, cmd: string, ref: string, id: string) {
  const changed =
    cmd === "link-telegram" ? await linkTelegram(db, ref, id) : await unlinkTelegram(db, ref, id);
  if (!changed) throw new Error("Account link unavailable");
  console.log(cmd === "link-telegram" ? "Telegram account linked." : "Telegram account unlinked.");
}

if (!customerRef || !/^[A-Za-z0-9_-]{1,128}$/.test(customerRef) || rest.length) usage();
const issue = command === "issue" && telegramId === undefined;
const link =
  (command === "link-telegram" || command === "unlink-telegram") &&
  telegramId &&
  /^[1-9]\d{0,15}$/.test(telegramId) &&
  Number.isSafeInteger(Number(telegramId));
if (!issue && !link) usage();

async function main() {
  process.umask(0o077);
  const db = await openDatabase(databaseUrl);
  try {
    if (issue) process.stdout.write((await issueAccount(db, customerRef)) + "\n");
    else if (command && telegramId) await updateLink(db, command, customerRef, telegramId);
  } catch {
    console.error(
      "Account operation failed. Check the customer reference and any existing Telegram link.",
    );
    process.exitCode = 1;
  } finally {
    await db.end();
  }
}

void main();
