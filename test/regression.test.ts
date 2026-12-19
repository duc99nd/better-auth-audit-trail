import crypto from "node:crypto";
import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { admin } from "better-auth/plugins/admin";
import { twoFactor } from "better-auth/plugins/two-factor";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  auditTrail,
  redactSensitiveData,
  webhookSink,
  type AuditEntry,
  type AuditSink,
  type AuditTrailOptions,
  type AuditTrailVerifyResponse,
} from "../src/index.js";

const SECRET = "regression-signing-secret-32-chars-minimum";
const PASSWORD = "Password123!";
const ORIGIN = "http://localhost:3000";

type Db = Record<string, Record<string, unknown>[]>;
type AdapterFactory = Parameters<typeof betterAuth>[0]["database"];

function mk(
  pluginOptions: AuditTrailOptions = {},
  wrapDatabase?: (db: Db) => AdapterFactory
): { auth: ReturnType<typeof betterAuthFor>; db: Db } {
  const db: Db = {
    user: [],
    session: [],
    account: [],
    verification: [],
    twoFactor: [],
    auditLog: [],
  };
  const auth = betterAuthFor(db, pluginOptions, wrapDatabase);
  return { auth, db };
}

function betterAuthFor(
  db: Db,
  pluginOptions: AuditTrailOptions,
  wrapDatabase?: (db: Db) => AdapterFactory
) {
  return betterAuth({
    secret: "test-better-auth-secret-32-characters-long",
    baseURL: ORIGIN,
    database: wrapDatabase ? wrapDatabase(db) : memoryAdapter(db),
    emailAndPassword: { enabled: true },
    plugins: [
      admin({ defaultRole: "user", adminRoles: ["admin"] }),
      twoFactor({ issuer: "AuditTest" }),
      auditTrail({ signingSecret: SECRET, ...pluginOptions }),
    ],
  });
}

function cookies(response: Response): string {
  // Later Set-Cookie headers win; expired cookies (empty value) are dropped.
  const jar = new Map<string, string>();
  for (const header of response.headers.getSetCookie()) {
    const [pair = ""] = header.split(";");
    const eq = pair.indexOf("=");
    const name = pair.slice(0, eq);
    const value = pair.slice(eq + 1);
    if (value) jar.set(name, value);
    else jar.delete(name);
  }
  return [...jar].map(([name, value]) => `${name}=${value}`).join("; ");
}

function client(auth: { handler: (request: Request) => Promise<Response> }) {
  const post = (path: string, body: unknown, cookie?: string) =>
    auth.handler(
      new Request(`${ORIGIN}/api/auth${path}`, {
        method: "POST",
        headers: { "content-type": "application/json", ...(cookie ? { cookie } : {}) },
        body: JSON.stringify(body),
      })
    );
  const get = (path: string, cookie?: string) =>
    auth.handler(
      new Request(`${ORIGIN}/api/auth${path}`, {
        method: "GET",
        headers: cookie ? { cookie } : {},
      })
    );
  const verify = async (query: string, cookie: string) => {
    const res = await get(`/audit-trail/verify${query}`, cookie);
    expect(res.status).toBe(200);
    return (await res.json()) as AuditTrailVerifyResponse;
  };
  return { post, get, verify };
}

async function signUp(
  c: ReturnType<typeof client>,
  db: Db,
  email: string,
  opts: { role?: string } = {}
) {
  const res = await c.post("/sign-up/email", { name: email, email, password: PASSWORD });
  expect(res.status).toBe(200);
  const row = db.user?.find((u) => u.email === email);
  if (!row) throw new Error("user row missing");
  if (opts.role) row.role = opts.role;
  return { row, id: String(row.id), cookie: cookies(res) };
}

async function waitFor(predicate: () => boolean, timeoutMs = 3000): Promise<void> {
  const start = Date.now();
  while (!predicate()) {
    if (Date.now() - start > timeoutMs) throw new Error("waitFor timed out");
    await new Promise((r) => setTimeout(r, 10));
  }
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("H1 actor attribution", () => {
  it("attributes impersonation and every action taken while impersonating to the real admin", async () => {
    const { auth, db } = mk();
    const c = client(auth);
    const adminUser = await signUp(c, db, "admin@x.io", { role: "admin" });
    const victim = await signUp(c, db, "victim@x.io");
    const adminSignIn = await c.post("/sign-in/email", { email: "admin@x.io", password: PASSWORD });
    const adminCookie = cookies(adminSignIn);

    // impersonate-user: actor = admin (NOT the victim whose session is `newSession`), target = victim
    const imp = await c.post("/admin/impersonate-user", { userId: victim.id }, adminCookie);
    expect(imp.status).toBe(200);
    const impLog = db.auditLog?.find((e) => e.action === "user.impersonated");
    expect(impLog?.actorId).toBe(adminUser.id);
    expect(impLog?.actorEmail).toBe("admin@x.io");
    expect(impLog?.targetId).toBe(victim.id);

    // stop-impersonating: actor = real admin, effectiveUserId = victim
    const impCookie = cookies(imp);
    const stop = await c.post("/admin/stop-impersonating", {}, impCookie);
    expect(stop.status).toBe(200);
    const stopLog = db.auditLog?.find((e) => e.action === "user.impersonation_stopped");
    expect(stopLog?.actorId).toBe(adminUser.id);
    expect(stopLog?.actorEmail).toBe("admin@x.io");
    expect(stopLog?.targetId).toBe(victim.id);
    expect(JSON.parse(String(stopLog?.metadata))).toMatchObject({ effectiveUserId: victim.id });

    // any other action while impersonating (sign-out) is also attributed to the admin
    const imp2 = await c.post("/admin/impersonate-user", { userId: victim.id }, adminCookie);
    expect(imp2.status).toBe(200);
    const signOut = await c.post("/sign-out", {}, cookies(imp2));
    expect(signOut.status).toBe(200);
    const signOutLog = db.auditLog?.find((e) => e.action === "auth.sign_out");
    expect(signOutLog?.actorId).toBe(adminUser.id);
    expect(JSON.parse(String(signOutLog?.metadata))).toMatchObject({ effectiveUserId: victim.id });
  });
});

describe("H2 sinks never block authentication", () => {
  it("adds far less than the sink latency to 4 parallel failed sign-ins (500ms sink)", async () => {
    let delayMs = 0;
    let delivered = 0;
    const slowSink: AuditSink = {
      name: "slow-siem",
      write: async () => {
        await new Promise((resolve) => setTimeout(resolve, delayMs));
        delivered += 1;
      },
    };
    const { auth } = mk({ sinks: [slowSink] });
    const c = client(auth);
    const round = async (tag: string) => {
      const t0 = Date.now();
      await Promise.all(
        [0, 1, 2, 3].map((i) =>
          c.post("/sign-in/email", { email: `${tag}${i}@x.io`, password: "WrongPassword123!" })
        )
      );
      return Date.now() - t0;
    };

    // Password hashing dominates and varies with machine load, so compare against a baseline
    // round without sink latency instead of using an absolute bound. A sink awaited inside the
    // serialized chain queue would add 4 x 500ms = ~2s.
    await round("warm");
    const baseline = await round("base");
    delayMs = 500;
    const slow = await round("slow");
    expect(slow - baseline).toBeLessThan(800);
    // Sinks still receive every entry, just outside the request.
    await waitFor(() => delivered === 12);
  });

  it("uses Better Auth's background task handler for sink delivery", async () => {
    const background: Promise<unknown>[] = [];
    const db: Db = { user: [], session: [], account: [], verification: [], auditLog: [] };
    const events: AuditEntry[] = [];
    const auth = betterAuth({
      secret: "test-better-auth-secret-32-characters-long",
      baseURL: ORIGIN,
      database: memoryAdapter(db),
      emailAndPassword: { enabled: true },
      advanced: { backgroundTasks: { handler: (p) => void background.push(p) } },
      plugins: [
        auditTrail({
          signingSecret: SECRET,
          sinks: [{ name: "m", write: (e) => void events.push(e) }],
        }),
      ],
    });
    await client(auth).post("/sign-in/email", { email: "a@x.io", password: "WrongPassword123!" });
    expect(background.length).toBeGreaterThanOrEqual(1);
    expect(events).toHaveLength(1);
  });
});

describe("H3 tamper-evidence", () => {
  it("(a) detects tail truncation and table wipes via the in-memory chain state", async () => {
    const { auth, db } = mk();
    const c = client(auth);
    const adminUser = await signUp(c, db, "admin@x.io", { role: "admin" });
    for (let i = 0; i < 3; i += 1) {
      await c.post("/sign-in/email", { email: "admin@x.io", password: "WrongPassword123!" });
    }
    const ok = await c.verify("", adminUser.cookie);
    expect(ok.valid).toBe(true);
    expect(ok.latestSequence).toBe(4);
    expect(ok.headHash).toBe(db.auditLog?.at(-1)?.entryHash);

    db.auditLog?.pop();
    db.auditLog?.pop();
    const truncated = await c.verify("", adminUser.cookie);
    expect(truncated.valid).toBe(false);
    expect(truncated.latestSequence).toBe(2);
    expect(truncated.errors.some((e) => e.reason === "tail_truncated")).toBe(true);

    if (db.auditLog) db.auditLog.length = 0;
    const wiped = await c.verify("", adminUser.cookie);
    expect(wiped.valid).toBe(false);
    expect(wiped.headHash).toBeNull();
    expect(wiped.errors.some((e) => e.reason === "tail_truncated")).toBe(true);
  });

  it("(a) externally anchored head hash / sequence are enforced against the stored head", async () => {
    const { auth, db } = mk();
    const c = client(auth);
    const adminUser = await signUp(c, db, "admin@x.io", { role: "admin" });
    await c.post("/sign-in/email", { email: "admin@x.io", password: "WrongPassword123!" });
    const head = await c.verify("", adminUser.cookie);
    const good = await c.verify(
      `?expectedHeadHash=${head.headHash}&expectedHeadSequence=${head.latestSequence}`,
      adminUser.cookie
    );
    expect(good.valid).toBe(true);
    const bad = await c.verify(
      `?expectedHeadHash=${"0".repeat(64)}&expectedHeadSequence=${head.latestSequence + 3}`,
      adminUser.cookie
    );
    expect(bad.valid).toBe(false);
    expect(bad.errors.map((e) => e.reason)).toEqual(
      expect.arrayContaining(["head_hash_mismatch", "tail_truncated"])
    );
  });

  it("(b) warns without signingSecret and rejects short secrets at construction", () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    auditTrail({ signingSecret: "" });
    expect(warn).toHaveBeenCalledTimes(1);
    expect(String(warn.mock.calls[0]?.[0])).toMatch(/tampering is NOT detected/);

    warn.mockClear();
    auditTrail({ signingSecret: SECRET });
    expect(warn).not.toHaveBeenCalled();

    expect(() => auditTrail({ signingSecret: "too-short" })).toThrow(/at least 32/);
    expect(() => auditTrail({ signingSecret: "x".repeat(31) })).toThrow(/at least 32/);
    expect(() => auditTrail({ signingSecret: "x".repeat(32) })).not.toThrow();
  });

  it("(c) verifies the newest entries by default and windows with fromSequence/limit", async () => {
    const { auth, db } = mk();
    const c = client(auth);
    const adminUser = await signUp(c, db, "admin@x.io", { role: "admin" });
    for (let i = 0; i < 6; i += 1) {
      await c.post("/sign-in/email", { email: "admin@x.io", password: "WrongPassword123!" });
    }
    const total = db.auditLog?.length ?? 0; // 7 entries
    expect(total).toBe(7);

    // Tamper with the OLDEST row: the default tail window must not see it, a full walk must.
    if (db.auditLog?.[0]) db.auditLog[0].action = "tampered.action";

    const tail = await c.verify("?limit=3", adminUser.cookie);
    expect(tail).toMatchObject({
      valid: true,
      checkedCount: 3,
      fromSequence: 5,
      toSequence: 7,
      latestSequence: 7,
      nextFromSequence: null,
      headHash: db.auditLog?.at(-1)?.entryHash,
    });

    const first = await c.verify("?fromSequence=1&limit=3", adminUser.cookie);
    expect(first.valid).toBe(false);
    expect(first.errors[0]?.reason).toBe("entry_hash_mismatch");
    expect(first.nextFromSequence).toBe(4);

    // Walk the rest using nextFromSequence; the boundary hash is looked up in the DB.
    const second = await c.verify(
      `?fromSequence=${first.nextFromSequence}&limit=3`,
      adminUser.cookie
    );
    expect(second).toMatchObject({ valid: true, checkedCount: 3, fromSequence: 4, toSequence: 6 });
    const third = await c.verify(
      `?fromSequence=${second.nextFromSequence}&limit=3`,
      adminUser.cookie
    );
    expect(third).toMatchObject({ valid: true, checkedCount: 1, nextFromSequence: null });

    // A forged boundary row is caught when starting mid-chain.
    if (db.auditLog?.[2]) db.auditLog[2].entryHash = "f".repeat(64);
    const forged = await c.verify("?fromSequence=4&limit=2", adminUser.cookie);
    expect(forged.valid).toBe(false);
    expect(forged.errors.some((e) => e.reason === "prev_hash_mismatch")).toBe(true);
  });
});

describe("M1 / M2 / M3 chain writes", () => {
  function flakyDatabase(state: {
    failFindMany: number;
    failCreate: number;
    failCreateMessage: string;
  }) {
    return (db: Db): AdapterFactory => {
      const base = memoryAdapter(db);
      return ((options: Parameters<typeof base>[0]) => {
        const adapter = base(options);
        const findMany = adapter.findMany.bind(adapter);
        const create = adapter.create.bind(adapter);
        return {
          ...adapter,
          async findMany(...args: Parameters<typeof adapter.findMany>) {
            if (args[0]?.model === "auditLog" && state.failFindMany > 0) {
              state.failFindMany -= 1;
              throw new Error("transient DB init error");
            }
            return findMany(...args);
          },
          async create(...args: Parameters<typeof adapter.create>) {
            if (args[0]?.model === "auditLog" && state.failCreate > 0) {
              state.failCreate -= 1;
              throw new Error(state.failCreateMessage);
            }
            return create(...args);
          },
        };
      }) as AdapterFactory;
    };
  }

  const signInFail = (c: ReturnType<typeof client>, email: string) =>
    c.post("/sign-in/email", { email, password: "WrongPassword123!" });

  it("H3a: a failed write after truncation cannot launder the truncated head", async () => {
    const state = { failFindMany: 0, failCreate: 0, failCreateMessage: "transient DB write error" };
    const { auth, db } = mk({}, flakyDatabase(state));
    const c = client(auth);
    const adminUser = await signUp(c, db, "admin@x.io", { role: "admin" });
    await signInFail(c, "a@x.io");
    await signInFail(c, "b@x.io");
    expect(db.auditLog).toHaveLength(3);

    db.auditLog?.pop(); // attacker removes the newest entry
    state.failCreate = 1; // next write fails, forcing a re-read of the (truncated) head
    await signInFail(c, "c@x.io");
    await signInFail(c, "d@x.io"); // this write succeeds after the re-read

    const res = await c.verify("?fromSequence=1&limit=100", adminUser.cookie);
    expect(res.valid).toBe(false);
    // The new entry continues from the committed head (sequence 4), so the deleted
    // sequence 3 remains a visible gap instead of being silently reused.
    expect(db.auditLog?.map((r) => r.sequence)).toEqual([1, 2, 4]);
    expect(
      res.errors.some((e) => e.reason === "sequence_gap" || e.reason === "prev_hash_mismatch")
    ).toBe(true);
  });

  it("M2: a failed head read does not initialise the chain at sequence 0", async () => {
    const state = { failFindMany: 1, failCreate: 0, failCreateMessage: "" };
    const events: AuditEntry[] = [];
    const errors: string[] = [];
    const { auth, db } = mk(
      {
        sinks: [{ name: "m", write: (e) => void events.push(e) }],
        onError: (_e, ctx) => errors.push(ctx.sink),
      },
      flakyDatabase(state)
    );
    const c = client(auth);
    await signInFail(c, "a@x.io");
    expect(errors).toContain("database-init");
    expect(db.auditLog).toHaveLength(0);
    expect(events).toHaveLength(0);

    await signInFail(c, "b@x.io");
    await signInFail(c, "c@x.io");
    expect(db.auditLog?.map((e) => e.sequence)).toEqual([1, 2]);
  });

  it("M3: a failed write never reaches sinks and reports the entry through onError", async () => {
    const state = { failFindMany: 0, failCreate: 1, failCreateMessage: "transient DB write error" };
    const events: AuditEntry[] = [];
    const failures: Array<{ sink: string; entry?: AuditEntry }> = [];
    const { auth, db } = mk(
      {
        sinks: [{ name: "m", write: (e) => void events.push(e) }],
        onError: (_e, ctx) => failures.push({ sink: ctx.sink, entry: ctx.entry }),
      },
      flakyDatabase(state)
    );
    const c = client(auth);
    await signInFail(c, "a@x.io");
    expect(failures).toHaveLength(1);
    expect(failures[0]?.sink).toBe("database");
    expect(failures[0]?.entry?.sequence).toBe(1);
    expect(events).toHaveLength(0);
    expect(db.auditLog).toHaveLength(0);

    await signInFail(c, "b@x.io");
    expect(events.map((e) => e.sequence)).toEqual([1]);
  });

  it("M1: unique-sequence collisions re-read the head and retry, then give up after 3 attempts", async () => {
    const state = { failFindMany: 0, failCreate: 1, failCreateMessage: "UNIQUE constraint failed" };
    const events: AuditEntry[] = [];
    const errors: string[] = [];
    const { auth, db } = mk(
      {
        sinks: [{ name: "m", write: (e) => void events.push(e) }],
        onError: (_e, ctx) => errors.push(ctx.sink),
      },
      flakyDatabase(state)
    );
    const c = client(auth);
    await signInFail(c, "a@x.io");
    expect(errors).toHaveLength(0);
    expect(db.auditLog).toHaveLength(1);
    expect(events).toHaveLength(1);

    state.failCreate = 3;
    await signInFail(c, "b@x.io");
    expect(errors).toEqual(["database"]);
    expect(db.auditLog).toHaveLength(1);
    expect(events).toHaveLength(1);
  });
});

describe("M4 attacker-controlled strings", () => {
  it("caps stored string columns and strips control characters before hashing", async () => {
    const { auth, db } = mk();
    const c = client(auth);
    await c.post("/sign-in/email", {
      email: `${"A".repeat(200_000)}@x.io`,
      password: "WrongPassword123!",
    });
    await c.post("/sign-in/email", {
      email: "evil\r\nINJECTED@x.io",
      password: "WrongPassword123!",
    });
    expect(db.auditLog).toHaveLength(2);
    const [big, ctrl] = db.auditLog ?? [];
    expect(String(big?.actorEmail)).toHaveLength(256);
    expect(String(big?.actorName)).toHaveLength(256);
    expect(String(big?.targetLabel).length).toBeLessThanOrEqual(256);
    expect(String(big?.metadata).length).toBeLessThanOrEqual(16_384);
    expect(String(ctrl?.actorEmail)).not.toMatch(/[\r\n]/);
    for (const row of db.auditLog ?? []) {
      for (const [key, value] of Object.entries(row)) {
        if (typeof value === "string") expect(value.length, key).toBeLessThanOrEqual(16_384);
      }
    }
  });
});

describe("M5 actor attribution without a session middleware", () => {
  it("records the signing-out user on /sign-out and the challenged user on failed 2FA", async () => {
    const { auth, db } = mk();
    const c = client(auth);
    const user = await signUp(c, db, "u@x.io");
    const signIn = await c.post("/sign-in/email", { email: "u@x.io", password: PASSWORD });
    const sessionCookie = cookies(signIn);

    const signOut = await c.post("/sign-out", {}, sessionCookie);
    expect(signOut.status).toBe(200);
    const signOutLog = db.auditLog?.find((e) => e.action === "auth.sign_out");
    expect(signOutLog?.actorId).toBe(user.id);
    expect(signOutLog?.actorEmail).toBe("u@x.io");

    const again = await c.post("/sign-in/email", { email: "u@x.io", password: PASSWORD });
    const enable = await c.post("/two-factor/enable", { password: PASSWORD }, cookies(again));
    expect(enable.status).toBe(200);
    user.row.twoFactorEnabled = true;
    const tfRow = db.twoFactor?.[0];
    if (tfRow) tfRow.verified = true;

    const challenge = await c.post("/sign-in/email", { email: "u@x.io", password: PASSWORD });
    const bad = await c.post("/two-factor/verify-totp", { code: "000000" }, cookies(challenge));
    expect(bad.status).toBeGreaterThanOrEqual(400);
    const failed = db.auditLog?.find((e) => e.action === "security.2fa_failed");
    expect(failed?.actorId).toBe(user.id);
    expect(failed?.actorEmail).toBe("u@x.io");
  });
});

describe("L1 redaction", () => {
  it("matches short keywords on whole tokens and long keywords as substrings", () => {
    const redacted = redactSensitiveData({
      shippingAddress: "1 Main St",
      spinner: "on",
      footprint: "low",
      opinion: "fine",
      topic: "x",
      "x-api-key": "k",
      accessToken: "t",
      client_secret: "s",
      backupCodes: ["1"],
      twoFactorPin: "1234",
      otp_code: "999999",
      totp: "123456",
      "user-pin": "1",
      password2: "p",
    });
    for (const key of ["shippingAddress", "spinner", "footprint", "opinion", "topic"]) {
      expect(redacted[key], key).not.toBe("[REDACTED]");
    }
    for (const key of [
      "x-api-key",
      "accessToken",
      "client_secret",
      "backupCodes",
      "twoFactorPin",
      "otp_code",
      "totp",
      "user-pin",
      "password2",
    ]) {
      expect(redacted[key], key).toBe("[REDACTED]");
    }
  });
});

describe("L2 verification hashes the raw stored values", () => {
  it("detects wrong-typed, coerced and null-vs-string tampering", async () => {
    const { auth, db } = mk();
    const c = client(auth);
    const adminUser = await signUp(c, db, "admin@x.io", { role: "admin" });
    for (let i = 0; i < 4; i += 1) {
      await c.post("/sign-in/email", { email: "admin@x.io", password: "WrongPassword123!" });
    }
    expect((await c.verify("", adminUser.cookie)).valid).toBe(true);
    const rows = db.auditLog ?? [];

    const tamperings: Array<[number, (row: Record<string, unknown>) => void]> = [
      [0, (row) => (row.outcome = "garbage")],
      [1, (row) => (row.outcome = row.outcome === "failure" ? "success" : "failure")],
      [2, (row) => (row.actorId = 12345)],
      [3, (row) => (row.targetType = 7)],
      [4, (row) => (row.metadata = { path: "/x" })],
      [1, (row) => (row.severity = null)],
    ];
    for (const [index, mutate] of tamperings) {
      const row = rows[index];
      if (!row) throw new Error("row missing");
      const snapshot = { ...row };
      mutate(row);
      const result = await c.verify("?fromSequence=1", adminUser.cookie);
      expect(result.valid, JSON.stringify(row)).toBe(false);
      expect(result.errors.some((e) => e.reason === "entry_hash_mismatch")).toBe(true);
      Object.assign(row, snapshot);
    }
    expect((await c.verify("?fromSequence=1", adminUser.cookie)).valid).toBe(true);
  });
});

describe("L3 webhook sink", () => {
  it("refuses redirects and signs `${timestamp}.${payload}` with a timestamp header", async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(new Response("ok", { status: 200 }));
    const sink = webhookSink({
      url: "https://siem.example.com/in",
      secret: "k",
      fetchImpl: fetchMock,
    });
    const entry = {
      id: "1",
      sequence: 1,
      action: "auth.sign_in",
      category: "auth",
      severity: "info",
      outcome: "success",
      actorId: null,
      actorEmail: null,
      actorName: null,
      targetType: null,
      targetId: null,
      targetLabel: null,
      ipAddress: null,
      userAgent: null,
      metadata: "{}",
      prevHash: "GENESIS",
      entryHash: "h",
      createdAt: new Date("2026-01-01T00:00:00.000Z"),
    } satisfies AuditEntry;
    await sink.write(entry);
    const [, init] = fetchMock.mock.calls[0]!;
    expect(init?.redirect).toBe("error");
    const headers = init?.headers as Record<string, string>;
    const ts = headers["X-Audit-Timestamp"]!;
    expect(Math.abs(Number(ts) - Date.now() / 1000)).toBeLessThan(5);
    const sig = crypto
      .createHmac("sha256", "k")
      .update(`${ts}.${String(init?.body)}`)
      .digest("hex");
    expect(headers["X-Audit-Signature"]).toBe(`t=${ts},v1=${sig}`);
    // A replay with a different timestamp cannot reuse the signature.
    const replaySig = crypto
      .createHmac("sha256", "k")
      .update(`${Number(ts) + 600}.${String(init?.body)}`)
      .digest("hex");
    expect(replaySig).not.toBe(sig);
  });
});
