import type { AuditEntry } from "./types.js";

const FORMULA_TRIGGER = /^[=+\-@\t\r]/;

function trimLeadingControlAndSpace(text: string): string {
  let start = 0;
  while (start < text.length && text.charCodeAt(start) <= 0x20) {
    start += 1;
  }
  return text.slice(start);
}

/**
 * Neutralizes CSV Formula Injection (DDE / Excel / Sheets injection) by prefixing a
 * leading single quote whenever a cell starts with `=`, `+`, `-`, `@`, `\t`, or `\r`
 * (including after leading whitespace or control characters), then applies RFC 4180 quoting.
 */
export function escapeCsvCell(raw: unknown): string {
  if (raw === null || raw === undefined) {
    return "";
  }
  let text = raw instanceof Date ? raw.toISOString() : String(raw);
  const trimmedLeading = trimLeadingControlAndSpace(text);
  if (FORMULA_TRIGGER.test(text) || FORMULA_TRIGGER.test(trimmedLeading)) {
    text = `'${text}`;
  }
  if (/[",\r\n]/.test(text)) {
    return `"${text.replace(/"/g, '""')}"`;
  }
  return text;
}

const AUDIT_CSV_HEADERS = [
  "sequence",
  "id",
  "createdAt",
  "action",
  "category",
  "severity",
  "outcome",
  "actorId",
  "actorEmail",
  "actorName",
  "targetType",
  "targetId",
  "targetLabel",
  "ipAddress",
  "userAgent",
  "metadata",
  "prevHash",
  "entryHash",
] as const;

export function auditEntriesToCsv(
  entries: ReadonlyArray<AuditEntry>,
  options?: { includeSensitiveContext?: boolean }
): string {
  const includeSensitive = options?.includeSensitiveContext ?? true;
  const headers = includeSensitive
    ? AUDIT_CSV_HEADERS
    : AUDIT_CSV_HEADERS.filter((h) => h !== "ipAddress" && h !== "userAgent" && h !== "metadata");

  const lines: string[] = [headers.join(",")];
  for (const entry of entries) {
    const record = entry as unknown as Record<string, unknown>;
    const row = headers.map((col) => escapeCsvCell(record[col]));
    lines.push(row.join(","));
  }
  return `${lines.join("\r\n")}\r\n`;
}
