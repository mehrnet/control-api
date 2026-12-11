export const databaseUrl = process.env.PADIDVPN_WEB_DATABASE_URL ?? "";
if (!databaseUrl) throw new Error("PADIDVPN_WEB_DATABASE_URL is required");

export function settings() {
  const origin = new URL(process.env.PADID_VPN_ORIGIN ?? "https://vpn.padid.net");
  const local = origin.protocol === "http:" && origin.hostname === "127.0.0.1";
  if ((!local && origin.protocol !== "https:") || origin.href !== `${origin.origin}/`) {
    throw new Error("PADID_VPN_ORIGIN must be an HTTPS origin or use HTTP on 127.0.0.1");
  }
  const telegramTokens = (process.env.PADID_VPN_TELEGRAM_BOT_TOKENS ?? "")
    .split(",")
    .map((token) => token.trim())
    .filter(Boolean);
  return { origin: origin.origin, secure: !local, telegramTokens };
}
