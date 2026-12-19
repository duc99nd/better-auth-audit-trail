import crypto from "node:crypto";
import type { AuditEntry, ChainVerificationError, ChainVerificationResult } from "./types.js";

export const GENESIS_HASH = "GENESIS";

/**
 * Deterministic canonical JSON serialization with recursively sorted object keys.
 * Ensures hash verification produces identical digests regardless of DB driver
 * or JS object property insertion order.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || value === undefined) {
    return "null";
  }
  if (value instanceof Date) {
    return JSON.stringify(value.toISOString());
  }
  if (typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  const pairs = keys
    .filter((k) => obj[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`);
  return `{${pairs.join(",")}}`;
}

export interface HashableAuditPayload {
  id: string;
  sequence: number;
  action: string;
  category: string;
  severity: string;
  outcome: string;
  actorId: string | null;
  actorEmail: string | null;
  actorName: string | null;
  targetType: string | null;
  targetId: string | null;
  targetLabel: string | null;
  ipAddress: string | null;
  userAgent: string | null;
  metadata: string;
  prevHash: string;
  createdAt: Date | string;
}

/**
 * Normalizes a timestamp to whole-second UTC ISO precision (`YYYY-MM-DDTHH:MM:SS.000Z`)
 * so databases that truncate sub-second precision (such as MySQL `DATETIME`) produce
 * identical hashes on read-back. Invalid dates return `"INVALID_DATE"` instead of throwing.
 */
export function normalizeAuditTimestamp(createdAt: Date | string): string {
  const date = createdAt instanceof Date ? createdAt : new Date(createdAt);
  const ms = date.getTime();
  if (!Number.isFinite(ms)) {
    return "INVALID_DATE";
  }
  const wholeSecondMs = Math.floor(ms / 1000) * 1000;
  return new Date(wholeSecondMs).toISOString();
}

/**
 * Computes a deterministic SHA-256 (or HMAC-SHA256 when `signingSecret` is provided)
 * digest binding the entry fields to `prevHash`.
 */
export function computeEntryHash(payload: HashableAuditPayload, signingSecret?: string): string {
  const createdAtIso = normalizeAuditTimestamp(payload.createdAt);

  const canonical = canonicalJson({
    id: payload.id,
    sequence: payload.sequence,
    action: payload.action,
    category: payload.category,
    severity: payload.severity,
    outcome: payload.outcome,
    actorId: payload.actorId,
    actorEmail: payload.actorEmail,
    actorName: payload.actorName,
    targetType: payload.targetType,
    targetId: payload.targetId,
    targetLabel: payload.targetLabel,
    ipAddress: payload.ipAddress,
    userAgent: payload.userAgent,
    metadata: payload.metadata,
    prevHash: payload.prevHash,
    createdAt: createdAtIso,
  });

  if (signingSecret && signingSecret.length > 0) {
    return crypto.createHmac("sha256", signingSecret).update(canonical, "utf8").digest("hex");
  }
  return crypto.createHash("sha256").update(canonical, "utf8").digest("hex");
}

function constantTimeHexEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Compares the newest known entry (`null` when the table is empty) with an externally anchored
 * head. A newest sequence BELOW the anchor is reported as `tail_truncated` (rows deleted from
 * the end of the chain or the table wiped); a sequence above it as `head_sequence_mismatch`.
 */
export function checkHeadAnchor(
  head: { id: string; sequence: number; entryHash: string } | null,
  expected: { hash?: string; sequence?: number },
  index = 0
): ChainVerificationError[] {
  const errors: ChainVerificationError[] = [];
  const entryId = head?.id ?? "<empty>";
  if (
    expected.hash &&
    (head ? !constantTimeHexEqual(head.entryHash, expected.hash) : expected.hash !== GENESIS_HASH)
  ) {
    errors.push({
      index,
      entryId,
      reason: "head_hash_mismatch",
      expected: expected.hash,
      actual: head?.entryHash ?? "<empty>",
    });
  }
  if (expected.sequence !== undefined) {
    const actualSeq = head?.sequence ?? 0;
    if (actualSeq < expected.sequence) {
      errors.push({
        index,
        entryId,
        reason: "tail_truncated",
        expected: String(expected.sequence),
        actual: String(actualSeq),
      });
    } else if (actualSeq > expected.sequence) {
      errors.push({
        index,
        entryId,
        reason: "head_sequence_mismatch",
        expected: String(expected.sequence),
        actual: String(actualSeq),
      });
    }
  }
  return errors;
}

/**
 * Verifies the cryptographic integrity of an ordered sequence of audit entries
 * (ascending by `sequence`). Detects modified payloads, deleted rows (gaps),
 * reordered records, forged digests, and — when `expectedHeadHash` / `expectedHeadSequence`
 * are anchored externally — tail truncation and full table wipes.
 */
export function verifyAuditChain(
  entries: ReadonlyArray<AuditEntry>,
  options?: {
    signingSecret?: string;
    expectedInitialPrevHash?: string;
    expectedInitialSequence?: number;
    expectedHeadHash?: string;
    expectedHeadSequence?: number;
  }
): ChainVerificationResult {
  const signingMode =
    options?.signingSecret && options.signingSecret.length > 0 ? "hmac-sha256" : "sha256-unsigned";
  const errors: ChainVerificationError[] = [];

  if (entries.length === 0) {
    errors.push(
      ...checkHeadAnchor(null, {
        hash: options?.expectedHeadHash,
        sequence: options?.expectedHeadSequence,
      })
    );
    return {
      valid: errors.length === 0,
      checkedCount: 0,
      headHash: null,
      lastSequence: null,
      signingMode,
      errors,
    };
  }

  let expectedPrevHash = options?.expectedInitialPrevHash ?? GENESIS_HASH;
  let expectedSequence = options?.expectedInitialSequence ?? entries[0]?.sequence ?? 1;

  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i]!;

    if (entry.sequence !== expectedSequence) {
      errors.push({
        index: i,
        entryId: entry.id,
        reason: "sequence_gap",
        expected: String(expectedSequence),
        actual: String(entry.sequence),
      });
    }

    if (!constantTimeHexEqual(entry.prevHash, expectedPrevHash)) {
      errors.push({
        index: i,
        entryId: entry.id,
        reason: "prev_hash_mismatch",
        expected: expectedPrevHash,
        actual: entry.prevHash,
      });
    }

    const recomputed = computeEntryHash(entry, options?.signingSecret);
    if (!constantTimeHexEqual(entry.entryHash, recomputed)) {
      errors.push({
        index: i,
        entryId: entry.id,
        reason: "entry_hash_mismatch",
        expected: recomputed,
        actual: entry.entryHash,
      });
    }

    expectedPrevHash = entry.entryHash;
    expectedSequence = entry.sequence + 1;
  }

  const lastEntry = entries[entries.length - 1]!;
  errors.push(
    ...checkHeadAnchor(lastEntry, {
      hash: options?.expectedHeadHash,
      sequence: options?.expectedHeadSequence,
    })
  );

  return {
    valid: errors.length === 0,
    checkedCount: entries.length,
    headHash: lastEntry.entryHash,
    lastSequence: lastEntry.sequence,
    signingMode,
    errors,
  };
}
