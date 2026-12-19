import crypto from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import {
  GENESIS_HASH,
  auditEntriesToCsv,
  canonicalJson,
  computeEntryHash,
  consoleJsonSink,
  escapeCsvCell,
  extractRequestMetadata,
  redactSensitiveData,
  verifyAuditChain,
  webhookSink,
  type AuditEntry,
} from "../src/index.js";

function buildEntry(
  seq: number,
  prevHash: string,
  overrides: Partial<AuditEntry> = {},
  signingSecret?: string
): AuditEntry {
  const base = {
    id: overrides.id ?? `entry-${seq}`,
    sequence: overrides.sequence ?? seq,
    action: overrides.action ?? "auth.sign_in",
    category: overrides.category ?? ("auth" as const),
    severity: overrides.severity ?? ("info" as const),
    outcome: overrides.outcome ?? ("success" as const),
    actorId: overrides.actorId ?? "user-1",
    actorEmail: overrides.actorEmail ?? "alice@example.com",
    actorName: overrides.actorName ?? "Alice",
    targetType: overrides.targetType ?? "session",
    targetId: overrides.targetId ?? `sess-${seq}`,
    targetLabel: overrides.targetLabel ?? "alice@example.com",
    ipAddress: overrides.ipAddress ?? "203.0.113.10",
    userAgent: overrides.userAgent ?? "Vitest/1.0",
    metadata: overrides.metadata ?? '{"path":"/sign-in/email"}',
    prevHash,
    createdAt: overrides.createdAt ?? new Date(`2026-12-19T00:00:0${seq}.000Z`),
  };
  return {
    ...base,
    entryHash: overrides.entryHash ?? computeEntryHash(base, signingSecret),
  };
}

describe("canonicalJson & tamper-evident hash chain", () => {
  it("produces identical canonical JSON regardless of key insertion order", () => {
    const a = canonicalJson({ z: 1, a: { d: 4, c: 3 } });
    const b = canonicalJson({ a: { c: 3, d: 4 }, z: 1 });
    expect(a).toBe(b);
  });

  it("verifies a valid SHA-256 chain and detects modified fields, deleted rows, and wrong HMAC secret", () => {
    const secret = "test-hmac-signing-secret-32-chars-minimum";
    const e1 = buildEntry(1, GENESIS_HASH, {}, secret);
    const e2 = buildEntry(2, e1.entryHash, { action: "user.role_updated" }, secret);
    const e3 = buildEntry(3, e2.entryHash, { action: "user.banned", severity: "critical" }, secret);

    const ok = verifyAuditChain([e1, e2, e3], { signingSecret: secret });
    expect(ok.valid).toBe(true);
    expect(ok.checkedCount).toBe(3);
    expect(ok.headHash).toBe(e3.entryHash);
    expect(ok.errors).toEqual([]);

    // 1. Tamper with e2 payload without recomputing hashes
    const tampered = [e1, { ...e2, action: "profile.updated" }, e3];
    const tamperedResult = verifyAuditChain(tampered, { signingSecret: secret });
    expect(tamperedResult.valid).toBe(false);
    expect(
      tamperedResult.errors.some((e) => e.entryId === e2.id && e.reason === "entry_hash_mismatch")
    ).toBe(true);

    // 2. Delete middle record e2 (causes both sequence gap and prev_hash_mismatch on e3)
    const deletedMiddle = verifyAuditChain([e1, e3], { signingSecret: secret });
    expect(deletedMiddle.valid).toBe(false);
    expect(deletedMiddle.errors.some((e) => e.reason === "sequence_gap")).toBe(true);
    expect(deletedMiddle.errors.some((e) => e.reason === "prev_hash_mismatch")).toBe(true);

    // 3. Wrong signing secret fails every entry
    const wrongSecret = verifyAuditChain([e1, e2, e3], { signingSecret: "wrong-secret" });
    expect(wrongSecret.valid).toBe(false);
    expect(wrongSecret.errors).toHaveLength(3);

    // 4. Tail truncation and table wipe detected via externally anchored head hash / sequence (H3)
    const truncated = verifyAuditChain([e1, e2], {
      signingSecret: secret,
      expectedHeadHash: e3.entryHash,
      expectedHeadSequence: 3,
    });
    expect(truncated.valid).toBe(false);
    expect(truncated.errors.some((e) => e.reason === "head_hash_mismatch")).toBe(true);
    expect(truncated.errors.some((e) => e.reason === "tail_truncated")).toBe(true);

    const wiped = verifyAuditChain([], {
      signingSecret: secret,
      expectedHeadHash: e3.entryHash,
      expectedHeadSequence: 3,
    });
    expect(wiped.valid).toBe(false);
    expect(wiped.errors.some((e) => e.reason === "head_hash_mismatch")).toBe(true);
    expect(wiped.errors.some((e) => e.reason === "tail_truncated")).toBe(true);

    // 5. MySQL DATETIME whole-second precision produces identical hashes (L3)
    const withMs = buildEntry(
      1,
      GENESIS_HASH,
      { createdAt: new Date("2026-12-19T00:00:01.789Z") },
      secret
    );
    const wholeSec = { ...withMs, createdAt: new Date("2026-12-19T00:00:01.000Z") };
    expect(verifyAuditChain([wholeSec], { signingSecret: secret }).valid).toBe(true);
  });
});

describe("redactSensitiveData", () => {
  it("redacts sensitive keys, bearer tokens, JWTs, known API key prefixes, circular refs, and control chars", () => {
    const circular: Record<string, unknown> = { ok: "value" };
    circular.self = circular;

    const redacted = redactSensitiveData(
      {
        password: "SuperSecretPassword123!",
        nested: {
          backupCodes: ["111111", "222222"],
          customSecretField: "must-hide",
          apiKeyHint: "ghp_1234567890abcdefghijklmnopqrstuvwxyz",
          jwtValue: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456ghi789",
          authHeader: "Bearer eyJhbGciOiJIUzI1NiJ9.payload",
          safeNote: "line1\r\nforged-log-line",
          userPin: "1234",
          emailOtp: "654321",
          shippingAddress: "1 Main St",
          spinner: true,
          footprint: "low",
          opinion: "great",
        },
        circular,
      },
      ["customSecretField"]
    );

    expect(redacted.password).toBe("[REDACTED]");
    const nested = redacted.nested as Record<string, unknown>;
    expect(nested.backupCodes).toBe("[REDACTED]");
    expect(nested.customSecretField).toBe("[REDACTED]");
    expect(nested.apiKeyHint).toBe("[REDACTED]");
    expect(nested.jwtValue).toBe("[REDACTED]");
    expect(nested.authHeader).toBe("[REDACTED]");
    expect(nested.safeNote).toBe("line1  forged-log-line");
    expect(nested.userPin).toBe("[REDACTED]");
    expect(nested.emailOtp).toBe("[REDACTED]");
    expect(nested.shippingAddress).toBe("1 Main St");
    expect(nested.spinner).toBe(true);
    expect(nested.footprint).toBe("low");
    expect(nested.opinion).toBe("great");
    expect((redacted.circular as Record<string, unknown>).self).toBe("[CIRCULAR]");
  });
});

describe("CSV export & formula injection protection", () => {
  it("neutralizes Excel/Sheets formula prefixes and preserves RFC 4180 quoting", () => {
    expect(escapeCsvCell("=CMD|' /C calc'!A0")).toBe("'=CMD|' /C calc'!A0");
    expect(escapeCsvCell("+1+1")).toBe("'+1+1");
    expect(escapeCsvCell("-2+3")).toBe("'-2+3");
    expect(escapeCsvCell("@SUM(A1:A2)")).toBe("'@SUM(A1:A2)");
    expect(escapeCsvCell('  =HYPERLINK("http://evil")')).toBe('"\'  =HYPERLINK(""http://evil"")"');
    expect(escapeCsvCell("normal, text")).toBe('"normal, text"');
  });

  it("serializes audit entries with optional redaction of sensitive context columns", () => {
    const e1 = buildEntry(1, GENESIS_HASH, { actorName: "=SUM(1,2)" });
    const fullCsv = auditEntriesToCsv([e1]);
    expect(fullCsv).toContain("ipAddress,userAgent,metadata");
    expect(fullCsv).toContain('"\'=SUM(1,2)"');

    const restrictedCsv = auditEntriesToCsv([e1], { includeSensitiveContext: false });
    expect(restrictedCsv).not.toContain("ipAddress");
    expect(restrictedCsv).not.toContain("203.0.113.10");
  });
});

describe("extractRequestMetadata (trusted proxy hygiene)", () => {
  it("ignores spoofed forwarding headers unless trustProxy is true and strips control chars", () => {
    const rawMap = new Map<string, string>([
      ["x-forwarded-for", "198.51.100.42, 10.0.0.1"],
      ["user-agent", "Mozilla/5.0\r\nInjected: yes"],
    ]);
    const stubHeaders = {
      get: (name: string) => rawMap.get(name.toLowerCase()) ?? null,
    } as unknown as Headers;

    const untrusted = extractRequestMetadata(stubHeaders);
    expect(untrusted.ipAddress).toBeNull();
    expect(untrusted.userAgent).toBe("Mozilla/5.0Injected: yes");

    const trusted = extractRequestMetadata(stubHeaders, { trustProxy: true });
    expect(trusted.ipAddress).toBe("198.51.100.42");
  });
});

describe("built-in sinks", () => {
  it("consoleJsonSink emits valid structured JSON lines", () => {
    const lines: string[] = [];
    const sink = consoleJsonSink({ logger: (line) => lines.push(line) });
    const entry = buildEntry(1, GENESIS_HASH);
    sink.write(entry);
    expect(lines).toHaveLength(1);
    const parsed = JSON.parse(lines[0]!) as Record<string, unknown>;
    expect(parsed.type).toBe("better-auth.audit");
    expect(parsed.action).toBe("auth.sign_in");
  });

  it("webhookSink enforces HTTPS, blocks redirects, and signs timestamped payloads with HMAC-SHA256", async () => {
    expect(() => webhookSink({ url: "http://siem.example.com/ingest" })).toThrow(/https:\/\//);

    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(new Response("ok", { status: 200 }));
    const secret = "webhook-signing-secret";
    const sink = webhookSink({
      url: "https://siem.example.com/ingest",
      secret,
      fetchImpl: fetchMock,
    });

    const entry = buildEntry(1, GENESIS_HASH);
    await sink.write(entry);

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [, init] = fetchMock.mock.calls[0]!;
    expect(init?.redirect).toBe("error");
    const body = String(init?.body ?? "");
    const headers = init?.headers as Record<string, string>;
    const ts = headers["X-Audit-Timestamp"];
    expect(ts).toMatch(/^\d+$/);
    const expectedSig = crypto
      .createHmac("sha256", secret)
      .update(`${ts}.${body}`, "utf8")
      .digest("hex");
    expect(headers["X-Audit-Signature"]).toBe(`t=${ts},v1=${expectedSig}`);
  });
});
