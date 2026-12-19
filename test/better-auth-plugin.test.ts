import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { admin } from "better-auth/plugins/admin";
import { describe, expect, it } from "vitest";
import { auditTrail, verifyAuditChain, type AuditEntry } from "../src/index.js";

function createTestAuth(signingSecret = "test-plugin-signing-secret-32-chars") {
  const db: Record<string, Record<string, unknown>[]> = {
    user: [],
    session: [],
    account: [],
    verification: [],
    auditLog: [],
  };
  const sinkEvents: AuditEntry[] = [];

  const auth = betterAuth({
    secret: "test-better-auth-secret-32-characters-long",
    baseURL: "http://localhost:3000",
    database: memoryAdapter(db),
    emailAndPassword: {
      enabled: true,
    },
    plugins: [
      admin({ defaultRole: "user", adminRoles: ["admin"] }),
      auditTrail({
        signingSecret,
        trustProxy: true,
        allowedRoles: ["admin"],
        sinks: [
          {
            name: "memory-collector",
            write(entry) {
              sinkEvents.push(entry);
            },
          },
        ],
      }),
    ],
  });

  return { auth, db, sinkEvents, signingSecret };
}

function cookieHeaderFromResponse(response: Response): string {
  const setCookies = response.headers.getSetCookie();
  return setCookies.map((c) => c.split(";")[0]).join("; ");
}

describe("auditTrail Better Auth plugin integration", () => {
  it("automatically records sign-up, sign-in, failed sign-in, and builds a verifiable HMAC chain", async () => {
    const { auth, db, sinkEvents, signingSecret } = createTestAuth();

    // 1. Sign up
    const signUpRes = await auth.handler(
      new Request("http://localhost:3000/api/auth/sign-up/email", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-forwarded-for": "203.0.113.55",
          "user-agent": "AuditTestClient/1.0",
        },
        body: JSON.stringify({
          name: "Alice Admin",
          email: "alice@example.com",
          password: "CorrectPassword123!",
        }),
      })
    );
    expect(signUpRes.status).toBe(200);

    // 2. Failed sign-in (wrong password)
    const badSignIn = await auth.handler(
      new Request("http://localhost:3000/api/auth/sign-in/email", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-forwarded-for": "198.51.100.77",
        },
        body: JSON.stringify({
          email: "alice@example.com",
          password: "WrongPassword999!",
        }),
      })
    );
    expect(badSignIn.status).toBeGreaterThanOrEqual(400);

    // 3. Successful sign-in
    const goodSignIn = await auth.handler(
      new Request("http://localhost:3000/api/auth/sign-in/email", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-forwarded-for": "203.0.113.55",
        },
        body: JSON.stringify({
          email: "alice@example.com",
          password: "CorrectPassword123!",
        }),
      })
    );
    expect(goodSignIn.status).toBe(200);

    const actions = sinkEvents.map((e) => e.action);
    expect(actions).toEqual(["auth.sign_up", "auth.sign_in_failed", "auth.sign_in"]);

    // Passwords must never leak into stored metadata
    for (const entry of sinkEvents) {
      expect(entry.metadata).not.toContain("CorrectPassword123!");
      expect(entry.metadata).not.toContain("WrongPassword999!");
    }

    // Verify captured IP & chain integrity
    expect(sinkEvents[0]?.ipAddress).toBe("203.0.113.55");
    expect(sinkEvents[1]?.outcome).toBe("failure");
    expect(sinkEvents[1]?.severity).toBe("warning");
    expect(db.auditLog).toHaveLength(3);

    const verification = verifyAuditChain(sinkEvents, { signingSecret });
    expect(verification.valid).toBe(true);
    expect(verification.checkedCount).toBe(3);
  });

  it("enforces RBAC on /audit-trail/* endpoints, detects DB tampering, and neutralizes CSV formulas", async () => {
    const { auth, db } = createTestAuth();

    // Sign up a regular user with a formula-injection name to verify CSV export defense
    const signUpRes = await auth.handler(
      new Request("http://localhost:3000/api/auth/sign-up/email", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          name: '=HYPERLINK("http://evil.example")',
          email: "user@example.com",
          password: "UserPassword123!",
        }),
      })
    );
    expect(signUpRes.status).toBe(200);
    const userCookie = cookieHeaderFromResponse(signUpRes);

    // Non-admin receives 403 Forbidden on /audit-trail/list
    const forbiddenRes = await auth.handler(
      new Request("http://localhost:3000/api/auth/audit-trail/list", {
        method: "GET",
        headers: { cookie: userCookie },
      })
    );
    expect(forbiddenRes.status).toBe(403);

    // Promote user to admin in memory DB
    const storedUser = db.user?.[0];
    expect(storedUser).toBeDefined();
    if (storedUser) {
      storedUser.role = "admin";
    }

    // Admin can list audit logs
    const listRes = await auth.handler(
      new Request("http://localhost:3000/api/auth/audit-trail/list?limit=10", {
        method: "GET",
        headers: { cookie: userCookie },
      })
    );
    expect(listRes.status).toBe(200);
    const listJson = (await listRes.json()) as { entries: AuditEntry[]; total: number };
    expect(listJson.total).toBeGreaterThanOrEqual(1);

    // Admin can export formula-safe CSV
    const csvRes = await auth.handler(
      new Request("http://localhost:3000/api/auth/audit-trail/export?format=csv", {
        method: "GET",
        headers: { cookie: userCookie },
      })
    );
    expect(csvRes.status).toBe(200);
    expect(csvRes.headers.get("content-type")).toContain("text/csv");
    const csvText = await csvRes.text();
    expect(csvText).toContain('"\'=HYPERLINK(""http://evil.example"")"');

    // Admin verifies intact chain -> valid: true
    const verifyOkRes = await auth.handler(
      new Request("http://localhost:3000/api/auth/audit-trail/verify", {
        method: "GET",
        headers: { cookie: userCookie },
      })
    );
    expect(verifyOkRes.status).toBe(200);
    const verifyOk = (await verifyOkRes.json()) as { valid: boolean; checkedCount: number };
    expect(verifyOk.valid).toBe(true);
    expect(verifyOk.checkedCount).toBeGreaterThanOrEqual(1);

    // Simulate an attacker mutating a stored row directly in the database
    const firstLog = db.auditLog?.[0];
    expect(firstLog).toBeDefined();
    if (firstLog) {
      firstLog.action = "tampered.action";
    }

    const verifyBadRes = await auth.handler(
      new Request("http://localhost:3000/api/auth/audit-trail/verify", {
        method: "GET",
        headers: { cookie: userCookie },
      })
    );
    expect(verifyBadRes.status).toBe(200);
    const verifyBad = (await verifyBadRes.json()) as {
      valid: boolean;
      errors: Array<{ reason: string }>;
    };
    expect(verifyBad.valid).toBe(false);
    expect(verifyBad.errors[0]?.reason).toBe("entry_hash_mismatch");
  });
});
