const MAX_IP_LENGTH = 64;
const MAX_UA_LENGTH = 300;
const VALID_IP_CHARS = /^[0-9a-fA-F:.,\s[\]]+$/;

function stripControlChars(input: string): string {
  let out = "";
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code >= 0x20 && code !== 0x7f) {
      out += input[i]!;
    }
  }
  return out.trim();
}

function normalizeIp(raw: string | null): string | null {
  if (!raw) return null;
  const first = stripControlChars(raw.split(",")[0] ?? "");
  if (!first || first.length > MAX_IP_LENGTH || !VALID_IP_CHARS.test(first)) {
    return null;
  }
  return first;
}

/**
 * Extracts client IP and sanitized User-Agent from request headers.
 * Forwarding headers (`cf-connecting-ip`, `x-forwarded-for`, `x-real-ip`) are ONLY
 * consulted when `trustProxy` is explicitly enabled so clients cannot spoof audit IPs
 * when running without a trusted reverse proxy.
 */
export function extractRequestMetadata(
  headers: Headers | undefined | null,
  options?: { trustProxy?: boolean }
): { ipAddress: string | null; userAgent: string | null } {
  if (!headers) {
    return { ipAddress: null, userAgent: null };
  }

  let ipAddress: string | null = null;
  if (options?.trustProxy) {
    ipAddress =
      normalizeIp(headers.get("cf-connecting-ip")) ??
      normalizeIp(headers.get("x-forwarded-for")) ??
      normalizeIp(headers.get("x-real-ip"));
  }

  const rawUa = headers.get("user-agent");
  const cleanedUa = rawUa ? stripControlChars(rawUa) : "";
  const userAgent =
    cleanedUa.length > MAX_UA_LENGTH
      ? `${cleanedUa.slice(0, MAX_UA_LENGTH)}...`
      : cleanedUa || null;

  return { ipAddress, userAgent };
}
