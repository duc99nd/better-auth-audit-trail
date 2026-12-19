import crypto from "node:crypto";
import {
  APIError,
  createAuthEndpoint,
  createAuthMiddleware,
  getSessionFromCtx,
  isAPIError,
  sessionMiddleware,
} from "better-auth/api";
import type { BetterAuthPlugin, DBAdapter, Where } from "better-auth/types";
import { z } from "zod";
import { auditEntriesToCsv } from "./csv.js";
import { BUILTIN_ROUTE_AUDIT_MAP } from "./events.js";
import {
  canonicalJson,
  checkHeadAnchor,
  computeEntryHash,
  GENESIS_HASH,
  verifyAuditChain,
} from "./hash-chain.js";
import { extractRequestMetadata } from "./ip.js";
import { redactSensitiveData } from "./redact.js";
import { createAuditLogSchema } from "./schema.js";
import type {
  AuditCategory,
  AuditEntry,
  AuditEntryInput,
  AuditOutcome,
  AuditSeverity,
  AuditTrailAuthorizationContext,
  AuditTrailOptions,
  AuditTrailVerifyResponse,
} from "./types.js";

const FIELD_LIMITS = {
  action: 120,
  actorId: 256,
  actorEmail: 256,
  actorName: 256,
  targetType: 64,
  targetId: 256,
  targetLabel: 256,
  ipAddress: 64,
  userAgent: 512,
  metadataChars: 16_384,
} as const;

const MIN_SIGNING_SECRET_LENGTH = 32;

const PRE_CAPTURE_ACTOR_PATHS = new Set<string>([
  "/sign-out",
  "/admin/stop-impersonating",
  "/two-factor/verify-totp",
  "/two-factor/verify-backup-code",
]);

interface PreCapturedActor {
  user: {
    id: string;
    email?: string | null;
    name?: string | null;
  };
  sessionId: string | null;
  impersonatedBy: string | null;
}

function asRecord(value: unknown): Record<string, unknown> {
  if (typeof value === "object" && value !== null && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return {};
}

function getString(obj: Record<string, unknown>, key: string): string | null {
  const val = obj[key];
  return typeof val === "string" && val.length > 0 ? val : null;
}

function nonEmptyString(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 ? value : null;
}

function sanitizeField(value: string | null | undefined, maxLen: number): string | null {
  if (typeof value !== "string" || value.length === 0) {
    return null;
  }
  const sliced = value.length > maxLen ? value.slice(0, maxLen) : value;
  let cleaned = "";
  for (let i = 0; i < sliced.length; i += 1) {
    const code = sliced.charCodeAt(i);
    cleaned += code < 0x20 || code === 0x7f ? " " : sliced[i]!;
  }
  return cleaned;
}

function sanitizeRequiredField(value: string, maxLen: number): string {
  return sanitizeField(value, maxLen) ?? "";
}

function toWholeSecondDate(date: Date): Date {
  const ms = date.getTime();
  if (!Number.isFinite(ms)) {
    return new Date(Math.floor(Date.now() / 1000) * 1000);
  }
  return new Date(Math.floor(ms / 1000) * 1000);
}

function invalidMarker(value: unknown): string {
  return `<invalid-type:${value === null || value === undefined ? "null" : typeof value}>`;
}

function rawString(value: unknown): string {
  return typeof value === "string" ? value : invalidMarker(value);
}

function rawNullableString(value: unknown): string | null {
  if (value === null || value === undefined) {
    return null;
  }
  return typeof value === "string" ? value : invalidMarker(value);
}

/**
 * Maps a raw DB row into an `AuditEntry` WITHOUT repairing corrupted fields, so tampering with
 * any hashed column is faithfully detected by `verifyAuditChain()`: strings stay exactly as
 * stored, `null` stays `null`, and a wrong-typed value becomes a marker string that can never
 * match the hash computed at write time. Only `createdAt` is converted (to a `Date`).
 */
function normalizeStoredEntry(raw: Record<string, unknown>): AuditEntry {
  const createdAtRaw = raw.createdAt;
  const createdAt =
    createdAtRaw instanceof Date
      ? createdAtRaw
      : typeof createdAtRaw === "string" || typeof createdAtRaw === "number"
        ? new Date(createdAtRaw)
        : new Date(Number.NaN);

  const rawSeq = raw.sequence;
  const sequence =
    typeof rawSeq === "number" ? rawSeq : typeof rawSeq === "string" ? Number(rawSeq) : Number.NaN;

  return {
    id: rawString(raw.id),
    sequence,
    action: rawString(raw.action),
    category: rawString(raw.category) as AuditCategory,
    severity: rawString(raw.severity) as AuditSeverity,
    outcome: rawString(raw.outcome) as AuditOutcome,
    actorId: rawNullableString(raw.actorId),
    actorEmail: rawNullableString(raw.actorEmail),
    actorName: rawNullableString(raw.actorName),
    targetType: rawNullableString(raw.targetType),
    targetId: rawNullableString(raw.targetId),
    targetLabel: rawNullableString(raw.targetLabel),
    ipAddress: rawNullableString(raw.ipAddress),
    userAgent: rawNullableString(raw.userAgent),
    metadata: rawString(raw.metadata),
    prevHash: rawString(raw.prevHash),
    entryHash: rawString(raw.entryHash),
    createdAt,
  };
}

function userHasAllowedRole(roleValue: unknown, allowedRoles: ReadonlyArray<string>): boolean {
  if (typeof roleValue !== "string" || roleValue.trim().length === 0) {
    return false;
  }
  const userRoles = roleValue
    .split(",")
    .map((r) => r.trim().toLowerCase())
    .filter(Boolean);
  const allowedSet = new Set(allowedRoles.map((r) => r.toLowerCase()));
  return userRoles.some((r) => allowedSet.has(r));
}

function isUniqueConstraintError(err: unknown, depth = 0): boolean {
  if (!(err instanceof Error) || depth > 4) {
    return false;
  }
  const msg = err.message.toLowerCase();
  const code = String((err as { code?: unknown }).code ?? "").toLowerCase();
  return (
    code === "23505" ||
    code === "er_dup_entry" ||
    code === "sqlite_constraint_unique" ||
    code === "p2002" ||
    msg.includes("unique constraint") ||
    msg.includes("duplicate key") ||
    msg.includes("duplicate entry") ||
    isUniqueConstraintError((err as { cause?: unknown }).cause, depth + 1)
  );
}

interface ChainState {
  initialized: boolean;
  sequence: number;
  headHash: string;
  queue: Promise<void>;
  /**
   * Highest entry this process has committed. Never decreases, even when the chain is
   * re-read from the database, so a truncated tail cannot be silently adopted as the new head.
   */
  committedSequence: number;
  committedHeadHash: string;
}

const listQuerySchema = z.object({
  action: z.string().trim().max(120).optional(),
  category: z
    .enum(["auth", "security", "session", "users", "organization", "profile", "custom"])
    .optional(),
  severity: z.enum(["info", "warning", "critical"]).optional(),
  outcome: z.enum(["success", "failure"]).optional(),
  actorId: z.string().trim().max(128).optional(),
  targetId: z.string().trim().max(128).optional(),
  limit: z.coerce.number().int().min(1).max(200).optional().default(50),
  offset: z.coerce.number().int().min(0).optional().default(0),
});

const verifyQuerySchema = z.object({
  /** Number of entries to verify per call. */
  limit: z.coerce.number().int().min(1).max(5000).optional().default(1000),
  /** First sequence to verify. When omitted, the most recent `limit` entries (the tail) are verified. */
  fromSequence: z.coerce.number().int().min(1).optional(),
  /** Optional externally stored hash of entry `fromSequence - 1` (overrides the DB lookup). */
  expectedPrevHash: z.string().trim().max(128).optional(),
  /** Externally anchored `entryHash` of the newest entry. */
  expectedHeadHash: z.string().trim().max(128).optional(),
  /** Externally anchored newest sequence. */
  expectedHeadSequence: z.coerce.number().int().min(0).optional(),
});

const exportQuerySchema = z.object({
  format: z.enum(["csv", "json"]).optional().default("csv"),
  action: z.string().trim().max(120).optional(),
  category: z
    .enum(["auth", "security", "session", "users", "organization", "profile", "custom"])
    .optional(),
  severity: z.enum(["info", "warning", "critical"]).optional(),
  limit: z.coerce.number().int().min(1).max(2000).optional().default(500),
});

function buildWhereClause(filters: {
  action?: string;
  category?: string;
  severity?: string;
  outcome?: string;
  actorId?: string;
  targetId?: string;
}): Where[] {
  const where: Where[] = [];
  if (filters.action) {
    where.push({ field: "action", operator: "eq", value: filters.action });
  }
  if (filters.category) {
    where.push({ field: "category", operator: "eq", value: filters.category });
  }
  if (filters.severity) {
    where.push({ field: "severity", operator: "eq", value: filters.severity });
  }
  if (filters.outcome) {
    where.push({ field: "outcome", operator: "eq", value: filters.outcome });
  }
  if (filters.actorId) {
    where.push({ field: "actorId", operator: "eq", value: filters.actorId });
  }
  if (filters.targetId) {
    where.push({ field: "targetId", operator: "eq", value: filters.targetId });
  }
  return where;
}

/**
 * Tamper-evident audit trail plugin for Better Auth.
 *
 * Automatically records auth, 2FA, session, RBAC admin, and organization lifecycle events
 * with SHA-256 / HMAC-SHA256 hash chaining, recursive PII/secret redaction, non-blocking
 * pluggable sinks, and RBAC-protected query/cursor-verify/CSV-export endpoints.
 */
export function auditTrail(options: AuditTrailOptions = {}): BetterAuthPlugin {
  const modelName = options.modelName ?? "auditLog";
  const hashChainEnabled = options.hashChain ?? true;
  const signingSecret =
    typeof options.signingSecret === "string" && options.signingSecret.trim().length > 0
      ? options.signingSecret
      : undefined;
  if (signingSecret !== undefined && signingSecret.length < MIN_SIGNING_SECRET_LENGTH) {
    throw new Error(
      `[better-auth-audit-trail] \`signingSecret\` must be at least ${MIN_SIGNING_SECRET_LENGTH} characters long (received ${signingSecret.length}). Use a high-entropy random value, e.g. \`openssl rand -hex 32\`.`
    );
  }
  const persistToDatabase = options.persistToDatabase ?? true;
  const enableEndpoints = options.enableEndpoints ?? true;
  const trustProxy = options.trustProxy ?? false;
  const allowedRoles = options.allowedRoles ?? ["admin"];
  const extraRedactKeys = options.redactKeys ?? [];
  const excludedPathSet = new Set(options.excludePaths ?? []);
  const sinks = options.sinks ?? [];
  const awaitSinks = options.awaitSinks ?? false;

  if (hashChainEnabled && !signingSecret && !options.allowUnsignedHashChain) {
    console.warn(
      "[better-auth-audit-trail] hashChain is enabled without `signingSecret`. The chain is plain SHA-256, so anyone with database write access can recompute it and deliberate tampering is NOT detected (only accidental corruption). Configure a high-entropy `signingSecret` (>= 32 chars, HMAC-SHA256) and externally anchor `(latestSequence, headHash)`."
    );
  }

  const preCapturedActors = new WeakMap<object, PreCapturedActor>();

  const chainState: ChainState = {
    initialized: false,
    sequence: 0,
    headHash: GENESIS_HASH,
    queue: Promise.resolve(),
    committedSequence: 0,
    committedHeadHash: GENESIS_HASH,
  };

  function reportError(
    err: unknown,
    context: { sink: string; action: string; entry?: AuditEntry }
  ): void {
    try {
      options.onError?.(err, context);
    } catch {
      // A throwing error callback must never break authentication flows.
    }
  }

  async function ensureChainInitialized(adapter: DBAdapter): Promise<void> {
    if (chainState.initialized) {
      return;
    }
    if (persistToDatabase) {
      try {
        const latest = await adapter.findMany<Record<string, unknown>>({
          model: modelName,
          limit: 1,
          sortBy: { field: "sequence", direction: "desc" },
        });
        const head = latest[0];
        if (head) {
          const normalized = normalizeStoredEntry(head);
          if (!Number.isFinite(normalized.sequence)) {
            throw new Error("Audit log head entry has invalid numeric sequence");
          }
          chainState.sequence = normalized.sequence;
          chainState.headHash = normalized.entryHash || GENESIS_HASH;
        } else {
          chainState.sequence = 0;
          chainState.headHash = GENESIS_HASH;
        }
        if (chainState.sequence < chainState.committedSequence) {
          // The DB lost entries this process already committed. Keep chaining from the
          // committed head so the gap stays visible to `verify` instead of being overwritten.
          reportError(
            new Error(
              `Audit log tail truncated: database head is sequence ${chainState.sequence}, but this process committed up to ${chainState.committedSequence}`
            ),
            { sink: "database-init", action: "init" }
          );
          chainState.sequence = chainState.committedSequence;
          chainState.headHash = chainState.committedHeadHash;
        }
      } catch (err) {
        reportError(err, { sink: "database-init", action: "init" });
        // Do NOT mark initialized on DB error — retrying prevents silently forking from sequence 0.
        throw err;
      }
    }
    chainState.initialized = true;
  }

  function dispatchSinks(entry: AuditEntry): Promise<void> {
    if (sinks.length === 0) {
      return Promise.resolve();
    }
    const asyncDeliveries: Promise<void>[] = [];
    for (const sink of sinks) {
      try {
        const result = sink.write(entry);
        if (result && typeof (result as Promise<void>).then === "function") {
          asyncDeliveries.push(
            Promise.resolve(result).catch((err: unknown) => {
              reportError(err, { sink: sink.name, action: entry.action });
            })
          );
        }
      } catch (err) {
        reportError(err, { sink: sink.name, action: entry.action });
      }
    }
    return asyncDeliveries.length > 0
      ? Promise.all(asyncDeliveries).then(() => undefined)
      : Promise.resolve();
  }

  function buildBoundedMetadata(rawMeta: Record<string, unknown> | undefined): string {
    const redacted = redactSensitiveData(rawMeta ?? {}, extraRedactKeys);
    const serialized = canonicalJson(redacted);
    if (serialized.length <= FIELD_LIMITS.metadataChars) {
      return serialized;
    }
    return canonicalJson({
      _truncated: true,
      path: typeof redacted.path === "string" ? redacted.path.slice(0, 128) : undefined,
    });
  }

  function persistSerializedEntry(adapter: DBAdapter, input: AuditEntryInput): Promise<AuditEntry> {
    let resolveEntry!: (entry: AuditEntry) => void;
    let rejectEntry!: (reason: unknown) => void;
    const resultPromise = new Promise<AuditEntry>((resolve, reject) => {
      resolveEntry = resolve;
      rejectEntry = reject;
    });

    chainState.queue = chainState.queue
      .catch(() => undefined)
      .then(async () => {
        try {
          const id = crypto.randomUUID();
          const createdAt = toWholeSecondDate(input.createdAt ?? new Date());
          const metadataStr = buildBoundedMetadata(input.metadata);
          const sanitizedCommon = {
            id,
            action: sanitizeRequiredField(input.action, FIELD_LIMITS.action),
            category: input.category,
            severity: input.severity ?? ("info" as AuditSeverity),
            outcome: input.outcome ?? ("success" as AuditOutcome),
            actorId: sanitizeField(input.actorId, FIELD_LIMITS.actorId),
            actorEmail: sanitizeField(input.actorEmail, FIELD_LIMITS.actorEmail),
            actorName: sanitizeField(input.actorName, FIELD_LIMITS.actorName),
            targetType: sanitizeField(input.targetType, FIELD_LIMITS.targetType),
            targetId: sanitizeField(input.targetId, FIELD_LIMITS.targetId),
            targetLabel: sanitizeField(input.targetLabel, FIELD_LIMITS.targetLabel),
            ipAddress: sanitizeField(input.ipAddress, FIELD_LIMITS.ipAddress),
            userAgent: sanitizeField(input.userAgent, FIELD_LIMITS.userAgent),
            metadata: metadataStr,
            createdAt,
          };

          const maxAttempts = persistToDatabase ? 3 : 1;
          for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
            await ensureChainInitialized(adapter);

            const nextSequence = chainState.sequence + 1;
            const prevHash = hashChainEnabled ? chainState.headHash : GENESIS_HASH;
            const basePayload = {
              ...sanitizedCommon,
              sequence: nextSequence,
              prevHash,
            };
            const entryHash = hashChainEnabled ? computeEntryHash(basePayload, signingSecret) : "";
            const entry: AuditEntry = {
              ...basePayload,
              entryHash,
            };

            if (!persistToDatabase) {
              chainState.sequence = nextSequence;
              if (hashChainEnabled) {
                chainState.headHash = entryHash;
              }
              resolveEntry(entry);
              return;
            }

            try {
              await adapter.create({
                model: modelName,
                data: {
                  ...entry,
                },
                forceAllowId: true,
              });
              chainState.sequence = nextSequence;
              if (hashChainEnabled) {
                chainState.headHash = entryHash;
              }
              if (nextSequence > chainState.committedSequence) {
                chainState.committedSequence = nextSequence;
                chainState.committedHeadHash = entryHash;
              }
              resolveEntry(entry);
              return;
            } catch (err) {
              chainState.initialized = false;
              if (attempt < maxAttempts && isUniqueConstraintError(err)) {
                continue;
              }
              reportError(err, { sink: "database", action: entry.action, entry });
              // Abort without dispatching uncommitted sequence numbers to sinks.
              rejectEntry(err);
              return;
            }
          }
        } catch (err) {
          reportError(err, { sink: "audit-trail", action: input.action });
          rejectEntry(err);
        }
      });

    return resultPromise;
  }

  async function recordEntry(
    adapter: DBAdapter,
    input: AuditEntryInput,
    runInBackground?: (promise: Promise<unknown>) => void
  ): Promise<AuditEntry> {
    // Only the DB write is serialized (chain-critical). If it fails, nothing reaches the sinks.
    const entry = await persistSerializedEntry(adapter, input);
    // Sinks run OUTSIDE the chain queue and, by default, outside the request: Better Auth's
    // `runInBackground` (honours `advanced.backgroundTasks.handler`, e.g. `waitUntil`).
    const sinkPromise = dispatchSinks(entry);
    if (awaitSinks) {
      await sinkPromise;
    } else if (runInBackground) {
      runInBackground(sinkPromise);
    } else {
      sinkPromise.catch(() => undefined);
    }
    return entry;
  }

  async function assertAuthorized(authCtx: AuditTrailAuthorizationContext): Promise<void> {
    if (options.authorize) {
      const ok = await options.authorize(authCtx);
      if (!ok) {
        throw new APIError("FORBIDDEN", {
          message: "Forbidden: insufficient privileges to access audit trail.",
        });
      }
      return;
    }
    if (!userHasAllowedRole(authCtx.user.role, allowedRoles)) {
      throw new APIError("FORBIDDEN", {
        message: "Forbidden: administrator role required to access audit trail.",
      });
    }
  }

  const endpoints = enableEndpoints
    ? {
        listAuditLogs: createAuthEndpoint(
          "/audit-trail/list",
          {
            method: "GET",
            query: listQuerySchema,
            use: [sessionMiddleware],
          },
          async (ctx) => {
            await assertAuthorized({
              user: ctx.context.session.user as AuditTrailAuthorizationContext["user"],
              session: ctx.context.session.session as AuditTrailAuthorizationContext["session"],
            });

            const where = buildWhereClause(ctx.query);
            const [rows, total] = await Promise.all([
              ctx.context.adapter.findMany<Record<string, unknown>>({
                model: modelName,
                where: where.length > 0 ? where : undefined,
                limit: ctx.query.limit,
                offset: ctx.query.offset,
                sortBy: { field: "sequence", direction: "desc" },
              }),
              ctx.context.adapter.count({
                model: modelName,
                where: where.length > 0 ? where : undefined,
              }),
            ]);

            return ctx.json({
              entries: rows.map(normalizeStoredEntry),
              total,
              limit: ctx.query.limit,
              offset: ctx.query.offset,
            });
          }
        ),

        verifyAuditTrail: createAuthEndpoint(
          "/audit-trail/verify",
          {
            method: "GET",
            query: verifyQuerySchema,
            use: [sessionMiddleware],
          },
          async (ctx) => {
            await assertAuthorized({
              user: ctx.context.session.user as AuditTrailAuthorizationContext["user"],
              session: ctx.context.session.session as AuditTrailAuthorizationContext["session"],
            });

            const adapter = ctx.context.adapter;
            const limit = ctx.query.limit;

            // Newest stored row: anchors the window, the response, and tail-truncation checks.
            const latestRows = await adapter.findMany<Record<string, unknown>>({
              model: modelName,
              limit: 1,
              sortBy: { field: "sequence", direction: "desc" },
            });
            const latestRow = latestRows[0] ? normalizeStoredEntry(latestRows[0]) : null;
            const latestSequence =
              latestRow && Number.isFinite(latestRow.sequence) ? latestRow.sequence : 0;

            // Default window = the newest `limit` entries (the tail), so new rows are always checked.
            const fromSequence = ctx.query.fromSequence ?? Math.max(1, latestSequence - limit + 1);

            const fetched = await adapter.findMany<Record<string, unknown>>({
              model: modelName,
              where: [{ field: "sequence", operator: "gte", value: fromSequence }],
              limit,
              sortBy: { field: "sequence", direction: "asc" },
            });
            const entries = fetched.map(normalizeStoredEntry);

            let expectedInitialPrevHash = GENESIS_HASH;
            if (fromSequence > 1) {
              if (ctx.query.expectedPrevHash) {
                expectedInitialPrevHash = ctx.query.expectedPrevHash;
              } else {
                const boundary = await adapter.findOne<Record<string, unknown>>({
                  model: modelName,
                  where: [{ field: "sequence", operator: "eq", value: fromSequence - 1 }],
                });
                expectedInitialPrevHash = boundary
                  ? normalizeStoredEntry(boundary).entryHash
                  : "<missing-boundary>";
              }
            }

            const result = verifyAuditChain(entries, {
              signingSecret,
              expectedInitialPrevHash,
              expectedInitialSequence: fromSequence,
            });
            const errors = [...result.errors];

            // Head checks run against the newest stored row, independent of the verified window.
            const head = latestRow && Number.isFinite(latestRow.sequence) ? latestRow : null;
            errors.push(
              ...checkHeadAnchor(
                head,
                {
                  hash: ctx.query.expectedHeadHash,
                  sequence: ctx.query.expectedHeadSequence,
                },
                entries.length
              )
            );
            // Tail truncation: this process already committed a higher sequence than the DB holds.
            // Uses the monotonic committed mark, so it still fires after a failed write reset
            // `initialized` and after the head was re-read from a truncated database.
            if (persistToDatabase && chainState.committedSequence > 0) {
              if (latestSequence < chainState.committedSequence) {
                errors.push({
                  index: entries.length,
                  entryId: head?.id ?? "<empty>",
                  reason: "tail_truncated",
                  expected: String(chainState.committedSequence),
                  actual: String(latestSequence),
                });
              } else if (
                hashChainEnabled &&
                head &&
                latestSequence === chainState.committedSequence &&
                head.entryHash !== chainState.committedHeadHash
              ) {
                errors.push({
                  index: entries.length,
                  entryId: head.id,
                  reason: "head_hash_mismatch",
                  expected: chainState.committedHeadHash,
                  actual: head.entryHash,
                });
              }
            }

            const toSequence = result.lastSequence;
            const response: AuditTrailVerifyResponse = {
              valid: errors.length === 0,
              checkedCount: result.checkedCount,
              fromSequence,
              toSequence,
              latestSequence,
              nextFromSequence:
                toSequence !== null && toSequence < latestSequence ? toSequence + 1 : null,
              headHash: head?.entryHash ?? null,
              signingMode: result.signingMode,
              errors,
            };
            return ctx.json(response);
          }
        ),

        exportAuditLogs: createAuthEndpoint(
          "/audit-trail/export",
          {
            method: "GET",
            query: exportQuerySchema,
            use: [sessionMiddleware],
          },
          async (ctx) => {
            await assertAuthorized({
              user: ctx.context.session.user as AuditTrailAuthorizationContext["user"],
              session: ctx.context.session.session as AuditTrailAuthorizationContext["session"],
            });

            const where = buildWhereClause(ctx.query);
            const rows = await ctx.context.adapter.findMany<Record<string, unknown>>({
              model: modelName,
              where: where.length > 0 ? where : undefined,
              limit: ctx.query.limit,
              sortBy: { field: "sequence", direction: "asc" },
            });
            const entries = rows.map(normalizeStoredEntry);

            if (ctx.query.format === "json") {
              return ctx.json({
                exportedAt: new Date().toISOString(),
                count: entries.length,
                entries,
              });
            }

            const csv = auditEntriesToCsv(entries, { includeSensitiveContext: true });
            return new Response(csv, {
              status: 200,
              headers: {
                "Content-Type": "text/csv; charset=utf-8",
                "Content-Disposition": 'attachment; filename="audit-trail.csv"',
                "Cache-Control": "no-store",
              },
            });
          }
        ),
      }
    : undefined;

  return {
    id: "audit-trail",
    schema: persistToDatabase ? createAuditLogSchema(modelName) : undefined,
    endpoints,
    hooks: {
      before: [
        {
          matcher(ctx) {
            if (!ctx.path || excludedPathSet.has(ctx.path)) {
              return false;
            }
            return PRE_CAPTURE_ACTOR_PATHS.has(ctx.path);
          },
          handler: createAuthMiddleware(async (ctx) => {
            const reqKey = (ctx.request ?? ctx.headers) as object | undefined;
            if (!reqKey) return;

            try {
              const current = await getSessionFromCtx(ctx).catch(() => null);
              if (current?.user) {
                const sess = asRecord(current.session);
                preCapturedActors.set(reqKey, {
                  user: {
                    id: String(current.user.id),
                    email: typeof current.user.email === "string" ? current.user.email : null,
                    name: typeof current.user.name === "string" ? current.user.name : null,
                  },
                  sessionId: typeof sess.id === "string" ? sess.id : null,
                  impersonatedBy:
                    typeof sess.impersonatedBy === "string" ? sess.impersonatedBy : null,
                });
                return;
              }

              if (
                ctx.path === "/two-factor/verify-totp" ||
                ctx.path === "/two-factor/verify-backup-code"
              ) {
                const twoFactorCookie = ctx.context.createAuthCookie("two_factor");
                const signedCookie = await ctx
                  .getSignedCookie(twoFactorCookie.name, ctx.context.secret)
                  .catch(() => null);
                if (!signedCookie) return;
                const verification = await ctx.context.internalAdapter
                  .findVerificationValue(signedCookie)
                  .catch(() => null);
                if (!verification || new Date(verification.expiresAt).getTime() <= Date.now()) {
                  return;
                }
                const pendingUser = await ctx.context.internalAdapter
                  .findUserById(verification.value)
                  .catch(() => null);
                if (pendingUser) {
                  preCapturedActors.set(reqKey, {
                    user: {
                      id: String(pendingUser.id),
                      email: typeof pendingUser.email === "string" ? pendingUser.email : null,
                      name: typeof pendingUser.name === "string" ? pendingUser.name : null,
                    },
                    sessionId: null,
                    impersonatedBy: null,
                  });
                }
              }
            } catch {
              // Never break auth flows during pre-capture.
            }
          }),
        },
      ],
      after: [
        {
          matcher(ctx) {
            if (!ctx.path || excludedPathSet.has(ctx.path)) {
              return false;
            }
            return Object.prototype.hasOwnProperty.call(BUILTIN_ROUTE_AUDIT_MAP, ctx.path);
          },
          handler: createAuthMiddleware(async (ctx) => {
            const path = ctx.path;
            if (!path) return;
            const descriptor = BUILTIN_ROUTE_AUDIT_MAP[path];
            if (!descriptor) return;

            const reqKey = (ctx.request ?? ctx.headers) as object | undefined;
            const preCaptured = reqKey ? preCapturedActors.get(reqKey) : undefined;
            if (reqKey) {
              preCapturedActors.delete(reqKey);
            }

            const returned = ctx.context.returned;
            const failed = isAPIError(returned) || returned instanceof Error;
            if (failed && !descriptor.captureFailure) {
              return;
            }

            const body = asRecord(ctx.body);
            const { ipAddress, userAgent } = extractRequestMetadata(ctx.headers, { trustProxy });

            // The caller's own session wins: for `/admin/impersonate-user` the acting admin is
            // `ctx.context.session`, whereas `newSession` is the IMPERSONATED user's fresh session.
            // `newSession` is only the actor when there was no prior session (sign-in / sign-up).
            const callerSession = ctx.context.session;
            const effectiveUser =
              preCaptured?.user ?? callerSession?.user ?? ctx.context.newSession?.user;
            const impersonatedBy =
              preCaptured?.impersonatedBy ??
              nonEmptyString(asRecord(callerSession?.session).impersonatedBy) ??
              null;

            let actor: { id: string; email?: string | null; name?: string | null } | undefined =
              effectiveUser;
            if (impersonatedBy) {
              // Any action taken while impersonating (including stop-impersonating) is
              // attributed to the REAL admin; the impersonated user is `effectiveUserId`.
              let admin: { id: string; email?: string | null; name?: string | null } | null = null;
              try {
                const found = await ctx.context.internalAdapter.findUserById(impersonatedBy);
                if (found) {
                  admin = {
                    id: String(found.id),
                    email: typeof found.email === "string" ? found.email : null,
                    name: typeof found.name === "string" ? found.name : null,
                  };
                }
              } catch {
                // Fall back to the bare id below.
              }
              actor = admin ?? { id: impersonatedBy, email: null, name: null };
            }

            const sessionIdForTarget =
              callerSession?.session.id ??
              preCaptured?.sessionId ??
              ctx.context.newSession?.session.id ??
              null;

            const attemptedEmail = getString(body, "email") ?? getString(body, "username");
            const targetUserId = getString(body, "userId") ?? getString(body, "memberId");
            const action = failed
              ? (descriptor.failedAction ?? `${descriptor.action}_failed`)
              : descriptor.action;
            const severity = failed
              ? (descriptor.failedSeverity ?? "warning")
              : descriptor.severity;

            const rawMeta: Record<string, unknown> = {
              path,
            };

            if (failed) {
              rawMeta.reason =
                returned instanceof Error ? returned.message : "authentication_error";
            }
            if (getString(body, "role")) {
              rawMeta.role = getString(body, "role");
            }
            if (getString(body, "banReason")) {
              rawMeta.banReason = getString(body, "banReason");
            }
            if (typeof body.revokeOtherSessions === "boolean") {
              rawMeta.revokeOtherSessions = body.revokeOtherSessions;
            }
            if (getString(body, "organizationId")) {
              rawMeta.organizationId = getString(body, "organizationId");
            }
            if (impersonatedBy && effectiveUser && effectiveUser.id !== impersonatedBy) {
              rawMeta.effectiveUserId = effectiveUser.id;
            }

            const targetId =
              path === "/admin/stop-impersonating"
                ? (effectiveUser?.id ?? targetUserId ?? actor?.id ?? null)
                : (targetUserId ??
                  (descriptor.targetType === "session"
                    ? sessionIdForTarget
                    : (effectiveUser?.id ?? actor?.id ?? null)));

            const targetLabel =
              path === "/admin/impersonate-user"
                ? (ctx.context.newSession?.user.email ?? targetUserId ?? null)
                : path === "/admin/stop-impersonating"
                  ? (effectiveUser?.email ?? effectiveUser?.id ?? null)
                  : (getString(body, "email") ??
                    targetUserId ??
                    effectiveUser?.email ??
                    attemptedEmail ??
                    null);

            try {
              await recordEntry(
                ctx.context.adapter,
                {
                  action,
                  category: descriptor.category,
                  severity,
                  outcome: failed ? "failure" : "success",
                  actorId: actor?.id ?? null,
                  actorEmail: actor?.email ?? attemptedEmail ?? null,
                  actorName: actor?.name ?? attemptedEmail ?? null,
                  targetType: descriptor.targetType ?? null,
                  targetId,
                  targetLabel,
                  ipAddress,
                  userAgent,
                  metadata: rawMeta,
                },
                ctx.context.runInBackground
              );
            } catch {
              // Fail-safe: audit persistence errors must never break authentication responses.
            }
          }),
        },
      ],
    },
  } satisfies BetterAuthPlugin;
}
