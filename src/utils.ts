export const MAX_FILE_BYTES = 2 * 1024 * 1024;

export function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** PEP 503 normalized Python distribution/import comparison key. */
export function normalizePyPiName(name: string): string {
  return name.trim().toLowerCase().replace(/[-_.]+/g, "_");
}

/** Deterministic locale-independent string ordering. */
export function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}
