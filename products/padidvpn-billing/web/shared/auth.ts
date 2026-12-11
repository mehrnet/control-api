export type Account = { id: string; owner?: boolean };

export function normalizeToken(value: string): string | null {
  const match = /^([0-9a-z]{6,12}):([0-9A-Za-z]{43})$/i.exec(value.trim());
  return match?.[1] && match[2] ? `${match[1].toLowerCase()}:${match[2]}` : null;
}
