import { randomBytes, randomInt } from "node:crypto";

const MUID_EPOCH = 1_790_022_600;
const BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

export function accountId(now = Date.now()): string {
  const elapsed = Math.floor(now / 1000) - MUID_EPOCH;
  if (elapsed < 0) throw new Error("System clock precedes the MUID epoch");
  return (BigInt(elapsed) * 10000n + BigInt(randomInt(10000))).toString(36).padStart(6, "0");
}

export function accountSecret(): string {
  let value = BigInt(`0x${randomBytes(32).toString("hex")}`);
  let encoded = "";
  while (value > 0n) {
    encoded = BASE62.charAt(Number(value % 62n)) + encoded;
    value /= 62n;
  }
  return encoded.padStart(43, "0");
}
