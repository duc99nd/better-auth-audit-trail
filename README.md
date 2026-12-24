# better-auth-audit-trail

[![CI](https://github.com/duc99nd/better-auth-audit-trail/actions/workflows/ci.yml/badge.svg)](https://github.com/duc99nd/better-auth-audit-trail/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/better-auth-audit-trail.svg)](https://www.npmjs.com/package/better-auth-audit-trail)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Sponsor](https://img.shields.io/github/sponsors/duc99nd?label=Sponsor&logo=githubsponsors&color=ea4aaa)](https://github.com/sponsors/duc99nd)

**Audit trail plugin for [Better Auth](https://better-auth.com)** with **HMAC-SHA256 hash chaining** (tamper-evident when `signingSecret` is set and the chain head is anchored outside the database), **recursive PII & secret redaction**, **RBAC-protected query/verify/export endpoints**, **CSV formula-injection protection**, and **pluggable SIEM sinks**. See [Security model & limitations](#security-model--limitations) for exactly what is and is not guaranteed.

![Terminal demo: three sign-in events form a valid chain; after one row is edited directly in the database, verification reports entry_hash_mismatch at entry 2](assets/demo.svg)

One edited row breaks the chain, and verification names the entry. [See the demo script](assets/demo/tamper.mjs).

Built on Better Auth's adapter API, so it is designed for any SQL adapter (**Drizzle, Prisma, Kysely** on SQLite, PostgreSQL or MySQL). So far the test suite runs only against `memoryAdapter` on Better Auth `1.7.x`. SQL adapters are expected to work but are not yet exercised in CI, and the MongoDB adapter (which uses its own ID scheme) is **not yet tested**.

---

## Features

- **Hash-chained entries** — each entry's canonical payload (timestamp truncated to whole seconds so MySQL `DATETIME` round-trips) is bound to the previous entry's digest (`prevHash -> entryHash`) with **HMAC-SHA256** (`signingSecret`, required for tamper evidence) or plain SHA-256. `GET /audit-trail/verify` re-hashes the **raw stored values**, so modified, deleted, reordered or wrong-typed rows are reported.
- **Built-in auth & governance events** — `sign-in` / failed sign-in, `sign-up`, `sign-out`, password reset/change, 2FA enable/verify/failed/disable/backup codes, session revocation, admin role/ban/impersonation events and organization membership changes. The actor is the authenticated caller; during impersonation every action is attributed to the real admin (`actorId`) with the impersonated user in `metadata.effectiveUserId`.
- **Recursive redaction** — values of keys such as `password`, `token`, `secret`, `authorization`, `cookie`, `apiKey`, `backupCodes` are replaced with `[REDACTED]` (long keywords match as substrings; short ones such as `pin`, `otp`, `totp`, `ssn`, `cvv`, `pwd` match whole camelCase/snake_case/kebab-case tokens, so `shippingAddress` or `spinner` are kept). JWTs, bearer headers and well-known provider token prefixes are redacted by value.
- **Bounded fields** — every stored string column is stripped of control characters and length-capped before hashing (`action` 120, `targetType` 64, `actorId`/`actorEmail`/`actorName`/`targetId`/`targetLabel` 256, metadata 16 KiB), so unauthenticated input cannot bloat the table.
- **Trusted-proxy-aware IP extraction** — `X-Forwarded-For` and friends are ignored unless `trustProxy: true`.
- **Formula-safe CSV & JSON export**.
- **Sinks that do not block auth** — only the database write is serialized (it has to be, to keep the chain ordered). Sinks run after a successful write and outside the request via Better Auth's `runInBackground` (honours `advanced.backgroundTasks.handler`, e.g. `waitUntil`). Entries whose database write failed are never sent to sinks. Ships with `consoleJsonSink()` and `webhookSink()`.

---

## Installation

```bash
npm install better-auth-audit-trail
```

---

## Quick Start

### 1. Add the server plugin

```ts
import { betterAuth } from "better-auth";
import { admin } from "better-auth/plugins/admin";
import { auditTrail, consoleJsonSink, webhookSink } from "better-auth-audit-trail";

export const auth = betterAuth({
  // ... your database & auth config
  plugins: [
    admin(),
    auditTrail({
      signingSecret: process.env.AUDIT_SIGNING_SECRET, // >= 32 chars; required for tamper evidence (HMAC-SHA256)
      trustProxy: true, // set true only behind a trusted reverse proxy
      allowedRoles: ["admin"],
      sinks: [
        consoleJsonSink(),
        // Optional SIEM webhook:
        // webhookSink({ url: "https://siem.example.com/ingest", secret: process.env.SIEM_SECRET }),
      ],
    }),
  ],
});
```

Run Better Auth's schema generator/migration to add the `auditLog` table (or create the matching table in Drizzle/Prisma).

### 2. Add the typed client plugin (optional)

```ts
import { createAuthClient } from "better-auth/client";
import { auditTrailClient } from "better-auth-audit-trail/client";

export const authClient = createAuthClient({
  plugins: [auditTrailClient()],
});
```

### 3. Query, verify integrity, and export

| Endpoint                       | Method | Description                                                                                                                                    |
| ------------------------------ | :----: | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `/api/auth/audit-trail/list`   | `GET`  | Paginated logs filterable by `action`, `category`, `severity`, `outcome`, `actorId`, `targetId`                                                |
| `/api/auth/audit-trail/verify` | `GET`  | Chain verification of a window of entries (`fromSequence`, `limit`, `expectedPrevHash`, `expectedHeadHash`, `expectedHeadSequence`); see below |
| `/api/auth/audit-trail/export` | `GET`  | Exports formula-safe `csv` (`?format=csv`) or structured `json` (`?format=json`)                                                               |

All endpoints require an active session and check `allowedRoles` (default `["admin"]`) or your custom `authorize(ctx)` predicate.

---

### Verify endpoint

`GET /api/auth/audit-trail/verify?fromSequence=<n>&limit=<1..5000, default 1000>`

- `fromSequence` omitted: the **most recent** `limit` entries are verified, so new rows are always checked.
- `fromSequence` set: entries `fromSequence ... fromSequence + limit - 1` are verified. When `fromSequence > 1` the stored `entryHash` of entry `fromSequence - 1` is the expected `prevHash` (override with `expectedPrevHash` if you hold it externally). To audit a whole table, start at `fromSequence=1` and follow `nextFromSequence` until it is `null`.
- `expectedHeadHash` / `expectedHeadSequence`: externally anchored values compared with the newest stored row.

```jsonc
{
  "valid": true,
  "checkedCount": 1000,
  "fromSequence": 4001,
  "toSequence": 5000,
  "latestSequence": 5000, // newest sequence in the database
  "nextFromSequence": null, // continue from here, null when the head was reached
  "headHash": "ab12...", // entryHash of the newest stored row - anchor this externally
  "signingMode": "hmac-sha256",
  "errors": [
    {
      "index": 0,
      "entryId": "...",
      "reason": "entry_hash_mismatch",
      "expected": "...",
      "actual": "...",
    },
  ],
}
```

Error reasons: `entry_hash_mismatch`, `prev_hash_mismatch`, `sequence_gap`, `head_hash_mismatch`, `head_sequence_mismatch`, `tail_truncated`.

`verifyAuditChain(entries, options)` is also exported for offline verification (for example of an export).

---

## Security model & limitations

Read this before relying on the audit trail for compliance.

1. **`signingSecret` is required for tamper evidence.** Without it the chain is plain SHA-256 and anyone with write access to the database can edit rows and recompute the whole chain, so deliberate tampering is **not** detected (only accidental corruption). The plugin logs a warning at startup when it is missing and throws if the secret is shorter than 32 characters. Keep the secret outside the database.
2. **Anchor the head externally.** A chain cannot prove that its newest rows still exist. The plugin remembers the last sequence it wrote and `/verify` reports `tail_truncated` if the database holds fewer rows, but that memory is lost on restart and is per process. To detect truncation across restarts and across instances, record `latestSequence` and `headHash` (every sink receives each `entryHash`, so a SIEM is a natural anchor, or checkpoint them to WORM storage) and pass them back as `expectedHeadSequence` / `expectedHeadHash`.
3. **Single writer for strict ordering.** The chain head is held in process memory. `auditLog.sequence` has a unique constraint; concurrent writers (multiple instances, serverless) are serialized by that constraint and a write that collides re-reads the database head and retries up to 3 times before `onError` is called. Strict, gap-free ordering under heavy concurrency still needs a single writer; otherwise expect occasional lost writes reported via `onError`.
4. **Failed writes are dropped, not queued.** If the database write fails the event is reported through `onError(error, { sink: "database", action, entry })` and is not sent to sinks. If the head cannot be read at startup the write fails and the next write retries initialization, rather than restarting the chain at sequence 0.
5. **Attribution limits.** `/sign-out` is attributed through a `before` hook that resolves the session before it is deleted. Failed `/two-factor/verify-totp` and `/two-factor/verify-backup-code` calls are attributed by resolving the signed two-factor cookie to the pending user, the way the two-factor plugin does; if the cookie is missing, forged or expired the event is recorded without an actor. Failed sign-ins record the (sanitized, truncated) attempted email as `actorEmail` but have no `actorId`.
6. **Timestamps** are hashed with whole-second precision, so sub-second ordering is only given by `sequence`.
7. **MongoDB adapter is not yet tested.** Only `memoryAdapter` is covered by the test suite; SQL adapters should work but are not exercised in CI.
8. **Webhook delivery is at-most-once.** Failures are reported through `onError`; there is no retry or on-disk queue.

### Webhook signature scheme

`webhookSink({ url, secret })` refuses redirects (`redirect: "error"`) and requires `https://` unless `allowInsecureHttp` is set. Every request carries:

- `X-Audit-Timestamp: <unix seconds>`
- `X-Audit-Signature: t=<unix seconds>,v1=<hex>` where `v1 = HMAC_SHA256(secret, "<timestamp>.<raw request body>")` (only when `secret` is set)

Receivers must compute the HMAC over the **raw** body bytes, compare `v1` in constant time, and reject requests whose timestamp differs from the current time by more than a short tolerance (for example 5 minutes) to prevent replays.

---

## Development

```bash
npm install
npm run lint
npm run typecheck
npm run test
npm run build
```

---

## Support & Sponsor

If `better-auth-audit-trail` helps harden your authentication stack:

- ⭐ **Star this repository**
- ❤️ **[Sponsor @duc99nd on GitHub Sponsors](https://github.com/sponsors/duc99nd)** to support open-source TypeScript, auth, and AI security tools.

## License

MIT — see [LICENSE](LICENSE). Built by [Trinh Van Duc (@duc99nd)](https://github.com/duc99nd).
