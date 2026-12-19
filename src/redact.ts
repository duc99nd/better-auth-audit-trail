// Unambiguous compound key fragments matched against normalized keys (without separators).
const SENSITIVE_COMPOUND_PARTS = [
  "password",
  "passwd",
  "secret",
  "token",
  "authorization",
  "cookie",
  "apikey",
  "privatekey",
  "backupcode",
  "creditcard",
];

// Short / ambiguous tokens matched strictly on camelCase/snake_case/kebab-case word boundaries
// so benign fields like `shippingAddress`, `spinner`, `opinion`, or `footprint` are never redacted.
const SENSITIVE_EXACT_WORDS = new Set([
  "pin",
  "otp",
  "totp",
  "ssn",
  "cvv",
  "cvc",
  "pwd",
  "passcode",
]);

const SECRET_VALUE_PATTERNS: ReadonlyArray<RegExp> = [
  /^bearer\s+\S{8,}/i,
  /^basic\s+[A-Za-z0-9+/=]{8,}/i,
  /^eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}$/,
  /^(sk-|sk_live_|sk_test_|ghp_|gho_|ghu_|ghs_|github_pat_|glpat-|xox[bpa]-|AKIA|ASIA|AIza|npm_|pypi-|hf_|sbp_|sb_secret_)/,
];

const REDACTED_MARKER = "[REDACTED]";
const MAX_DEPTH = 8;
const MAX_STRING_LEN = 512;

function splitKeyWords(key: string): string[] {
  return key
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

function isSensitiveKey(key: string, extraKeys: ReadonlyArray<string>): boolean {
  const words = splitKeyWords(key);
  for (const word of words) {
    if (SENSITIVE_EXACT_WORDS.has(word)) {
      return true;
    }
  }

  const compact = words.join("");
  for (const part of SENSITIVE_COMPOUND_PARTS) {
    if (compact.includes(part)) {
      return true;
    }
  }

  for (const extra of extraKeys) {
    const extraWords = splitKeyWords(extra);
    const extraCompact = extraWords.join("");
    if (extraCompact.length === 0) continue;
    if (extraCompact.length <= 4) {
      if (words.includes(extraCompact)) {
        return true;
      }
    } else if (compact.includes(extraCompact)) {
      return true;
    }
  }
  return false;
}

function isSensitiveStringValue(value: string): boolean {
  const trimmed = value.trim();
  if (trimmed.length < 10) {
    return false;
  }
  return SECRET_VALUE_PATTERNS.some((re) => re.test(trimmed));
}

function sanitizeString(value: string): string {
  if (isSensitiveStringValue(value)) {
    return REDACTED_MARKER;
  }
  // Replace ASCII control chars to prevent log injection.
  let cleaned = "";
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    cleaned += code < 0x20 || code === 0x7f ? " " : value[i]!;
  }
  if (cleaned.length > MAX_STRING_LEN) {
    return `${cleaned.slice(0, MAX_STRING_LEN)}...`;
  }
  return cleaned;
}

function redactRecursive(
  value: unknown,
  extraKeys: ReadonlyArray<string>,
  seen: WeakSet<object>,
  depth: number
): unknown {
  if (value === null || value === undefined) {
    return value;
  }
  if (typeof value === "string") {
    return sanitizeString(value);
  }
  if (typeof value === "number" || typeof value === "boolean") {
    return value;
  }
  if (value instanceof Date) {
    return value.toISOString();
  }
  if (typeof value !== "object") {
    return String(value);
  }
  if (depth >= MAX_DEPTH) {
    return "[MAX_DEPTH]";
  }
  if (seen.has(value)) {
    return "[CIRCULAR]";
  }
  seen.add(value);

  if (Array.isArray(value)) {
    return value.slice(0, 100).map((item) => redactRecursive(item, extraKeys, seen, depth + 1));
  }

  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (v === undefined) continue;
    if (isSensitiveKey(k, extraKeys)) {
      out[k] = REDACTED_MARKER;
    } else {
      out[k] = redactRecursive(v, extraKeys, seen, depth + 1);
    }
  }
  return out;
}

/**
 * Recursively redacts sensitive keys, credential/JWT string patterns, control characters,
 * oversized strings, and circular references from audit metadata objects.
 */
export function redactSensitiveData(
  metadata: Record<string, unknown>,
  extraRedactKeys: ReadonlyArray<string> = []
): Record<string, unknown> {
  const seen = new WeakSet<object>();
  return redactRecursive(metadata, extraRedactKeys, seen, 0) as Record<string, unknown>;
}
