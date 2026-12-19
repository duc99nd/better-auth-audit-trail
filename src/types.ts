export type AuditSeverity = "info" | "warning" | "critical";

export type AuditCategory =
  "auth" | "security" | "session" | "users" | "organization" | "profile" | "custom";

export type AuditOutcome = "success" | "failure";

export interface AuditEntry {
  id: string;
  sequence: number;
  action: string;
  category: AuditCategory;
  severity: AuditSeverity;
  outcome: AuditOutcome;
  actorId: string | null;
  actorEmail: string | null;
  actorName: string | null;
  targetType: string | null;
  targetId: string | null;
  targetLabel: string | null;
  ipAddress: string | null;
  userAgent: string | null;
  /** Redacted, canonicalized JSON string */
  metadata: string;
  /** SHA-256 or HMAC-SHA256 hash of the previous entry ("GENESIS" for first entry) */
  prevHash: string;
  /** Cryptographic hash of this entry's canonical payload + prevHash */
  entryHash: string;
  createdAt: Date;
}

export interface AuditEntryInput {
  action: string;
  category: AuditCategory;
  severity?: AuditSeverity;
  outcome?: AuditOutcome;
  actorId?: string | null;
  actorEmail?: string | null;
  actorName?: string | null;
  targetType?: string | null;
  targetId?: string | null;
  targetLabel?: string | null;
  ipAddress?: string | null;
  userAgent?: string | null;
  metadata?: Record<string, unknown>;
  createdAt?: Date;
}

export interface AuditSink {
  name: string;
  write(entry: AuditEntry): Promise<void> | void;
}

export interface ChainVerificationError {
  index: number;
  entryId: string;
  reason:
    | "prev_hash_mismatch"
    | "entry_hash_mismatch"
    | "sequence_gap"
    | "head_hash_mismatch"
    | "head_sequence_mismatch"
    | "tail_truncated";
  expected: string;
  actual: string;
}

export interface ChainVerificationResult {
  valid: boolean;
  checkedCount: number;
  headHash: string | null;
  lastSequence: number | null;
  signingMode: "hmac-sha256" | "sha256-unsigned";
  errors: ChainVerificationError[];
}

/** JSON body returned by `GET /audit-trail/verify`. */
export interface AuditTrailVerifyResponse {
  valid: boolean;
  /** Number of entries hashed in this call. */
  checkedCount: number;
  /** First sequence of the verified window. */
  fromSequence: number;
  /** Last sequence actually verified (`null` when the window is empty). */
  toSequence: number | null;
  /** Newest sequence currently stored in the database (`0` when the table is empty). */
  latestSequence: number;
  /** Pass as `fromSequence` to continue verification; `null` when the head has been reached. */
  nextFromSequence: number | null;
  /** `entryHash` of the newest stored row (anchor this externally). `null` when the table is empty. */
  headHash: string | null;
  signingMode: ChainVerificationResult["signingMode"];
  errors: ChainVerificationError[];
}

export interface AuditTrailAuthorizationContext {
  user: {
    id: string;
    email?: string | null;
    role?: string | null;
    [key: string]: unknown;
  };
  session: {
    id: string;
    userId: string;
    [key: string]: unknown;
  };
}

export interface AuditTrailOptions {
  /**
   * Custom model/table name in Better Auth's database adapter.
   * @default "auditLog"
   */
  modelName?: string;

  /**
   * Enable cryptographic SHA-256 / HMAC-SHA256 hash chaining across entries.
   * @default true
   */
  hashChain?: boolean;

  /**
   * Secret key (minimum 32 characters, otherwise the plugin throws) for HMAC-SHA256 signing of
   * each audit entry. REQUIRED for tamper evidence: without it the chain is plain SHA-256 and
   * anyone with database write access can recompute it, so deliberate tampering is not detected.
   */
  signingSecret?: string;

  /**
   * Suppress the startup warning when `hashChain` is enabled without `signingSecret`.
   * @default false
   */
  allowUnsignedHashChain?: boolean;

  /**
   * Persist entries to Better Auth's configured database adapter.
   * @default true
   */
  persistToDatabase?: boolean;

  /**
   * Additional sinks (e.g. SIEM webhook, stdout JSON logger, Datadog, Loki).
   * Dispatched outside the DB chain lock and without blocking authentication responses by default.
   */
  sinks?: AuditSink[];

  /**
   * Wait for async sinks to finish before resolving the auth hook (NOT recommended in production).
   * @default false
   */
  awaitSinks?: boolean;

  /**
   * Extra field names (case-insensitive substring match) to redact in metadata.
   */
  redactKeys?: string[];

  /**
   * Trust `x-forwarded-for` / `x-real-ip` / `cf-connecting-ip` headers.
   * Keep `false` unless your app runs behind a trusted reverse proxy that strips
   * client-supplied forwarding headers.
   * @default false
   */
  trustProxy?: boolean;

  /**
   * Roles permitted to call `/audit-trail/list`, `/audit-trail/verify`, and `/audit-trail/export`.
   * @default ["admin"]
   */
  allowedRoles?: string[];

  /**
   * Custom authorization predicate for audit-trail query endpoints.
   * Overrides `allowedRoles` when provided.
   */
  authorize?: (ctx: AuditTrailAuthorizationContext) => Promise<boolean> | boolean;

  /**
   * Disable built-in REST endpoints (`/audit-trail/*`) if you only want server-side recording.
   * @default true
   */
  enableEndpoints?: boolean;

  /**
   * Paths to exclude from automatic `hooks.after` capture (e.g. `["/get-session"]`).
   */
  excludePaths?: string[];

  /**
   * Error callback invoked if a sink or DB write fails. Audit failures never block auth flows.
   */
  onError?: (
    error: unknown,
    context: {
      sink: string;
      action: string;
      /** The entry that failed to persist (set when `sink` is `"database"`). */
      entry?: AuditEntry;
    }
  ) => void;
}
