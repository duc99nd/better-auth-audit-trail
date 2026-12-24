/* global Request, process, console */
// README demo: record real Better Auth events, edit one row behind the plugin's back, verify again.
// Run from the repository root after `npm install && npm run build`.
import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { auditTrail, verifyAuditChain } from "../../dist/index.js";

const signingSecret = "demo-signing-secret-at-least-32-chars";
const db = { user: [], session: [], account: [], verification: [], auditLog: [] };
const auth = betterAuth({
  secret: "demo-better-auth-secret-at-least-32-chars",
  baseURL: "http://localhost:3000",
  database: memoryAdapter(db),
  emailAndPassword: { enabled: true },
  logger: { disabled: true },
  plugins: [auditTrail({ signingSecret })],
});

const post = (path, body) =>
  auth.handler(
    new Request(`http://localhost:3000/api/auth/${path}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    })
  );
const email = "alice@example.com";
await post("sign-up/email", { name: "Alice", email, password: "correct-horse-battery" });
await post("sign-in/email", { email, password: "wrong-password" });
await post("sign-in/email", { email, password: "correct-horse-battery" });

const paint = (code, text) => (process.stdout.isTTY ? `\x1b[${code}m${text}\x1b[0m` : text);
const show = async () => {
  for (const row of db.auditLog) {
    const outcome = paint(row.outcome === "success" ? 32 : 33, row.outcome.padEnd(8));
    const hash = paint(2, row.entryHash.slice(0, 16));
    console.log(
      `  #${row.sequence}  ${row.action.padEnd(24)} ${outcome} ${row.actorEmail}  ${hash}`
    );
  }
  const result = await verifyAuditChain(db.auditLog, { signingSecret });
  console.log(result.valid ? paint("1;32", "  chain valid") : paint("1;31", "  chain BROKEN"));
  for (const e of result.errors) console.log(`  ${paint(31, e.reason)} at entry ${e.index + 1}`);
};

console.log(paint(1, "Audit log after three requests"));
await show();

const failed = db.auditLog.find((row) => row.outcome !== "success");
failed.outcome = "success";
console.log(paint(1, "\nSomeone hides the failed sign-in directly in the database"));
await show();
