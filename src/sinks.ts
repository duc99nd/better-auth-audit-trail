import crypto from "node:crypto";
import type { AuditEntry, AuditSink } from "./types.js";

/**
 * Structured NDJSON console sink suitable for container/SIEM log shippers (Datadog, Loki, CloudWatch).
 */
export function consoleJsonSink(options?: { logger?: (line: string) => void }): AuditSink {
  const log = options?.logger ?? ((line: string) => console.info(line));
  return {
    name: "console-json",
    write(entry: AuditEntry) {
      log(
        JSON.stringify({
          type: "better-auth.audit",
          ...entry,
          createdAt: entry.createdAt.toISOString(),
        })
      );
    },
  };
}

export interface WebhookSinkOptions {
  /** Target SIEM / webhook endpoint URL (must use https:// unless allowInsecureHttp is true). */
  url: string;
  /**
   * Optional HMAC-SHA256 signing secret.
   * Sends `X-Audit-Timestamp: <unix-seconds>` and `X-Audit-Signature: t=<ts>,v1=<hex>`
   * computed over `${ts}.${payload}` to prevent replay attacks.
   */
  secret?: string;
  /** Extra HTTP headers sent with each request. */
  headers?: Record<string, string>;
  /** Request timeout in milliseconds (default: 5000). */
  timeoutMs?: number;
  /** Allow plain http:// endpoints (only recommended for localhost testing). */
  allowInsecureHttp?: boolean;
  /** Custom fetch implementation for testing. */
  fetchImpl?: typeof fetch;
}

/**
 * Asynchronous SIEM / webhook sink with timestamped HMAC-SHA256 replay-resistant signing,
 * redirect blocking (prevents HTTPS->HTTP downgrade), and timeout guard.
 */
export function webhookSink(options: WebhookSinkOptions): AuditSink {
  const parsedUrl = new URL(options.url);
  if (parsedUrl.protocol !== "https:" && !options.allowInsecureHttp) {
    throw new Error(
      `webhookSink requires an https:// URL (received ${parsedUrl.protocol}). Set allowInsecureHttp: true only for local testing.`
    );
  }

  const fetchFn = options.fetchImpl ?? fetch;
  const timeoutMs = options.timeoutMs ?? 5000;

  return {
    name: "webhook",
    async write(entry: AuditEntry) {
      const payload = JSON.stringify({
        ...entry,
        createdAt: entry.createdAt.toISOString(),
      });
      const timestamp = String(Math.floor(Date.now() / 1000));

      const headers: Record<string, string> = {
        "Content-Type": "application/json",
        "X-Audit-Timestamp": timestamp,
        ...(options.headers ?? {}),
      };

      if (options.secret) {
        const sig = crypto
          .createHmac("sha256", options.secret)
          .update(`${timestamp}.${payload}`, "utf8")
          .digest("hex");
        headers["X-Audit-Signature"] = `t=${timestamp},v1=${sig}`;
      }

      const response = await fetchFn(parsedUrl.toString(), {
        method: "POST",
        headers,
        body: payload,
        redirect: "error",
        signal: AbortSignal.timeout(timeoutMs),
      });

      if (!response.ok) {
        throw new Error(`Audit webhook returned HTTP ${response.status}`);
      }
    },
  };
}
