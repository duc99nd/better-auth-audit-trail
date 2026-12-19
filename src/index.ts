export { auditTrail } from "./plugin.js";
export { auditTrailClient } from "./client.js";
export { BUILTIN_ROUTE_AUDIT_MAP, type RouteAuditDescriptor } from "./events.js";
export {
  GENESIS_HASH,
  canonicalJson,
  checkHeadAnchor,
  computeEntryHash,
  normalizeAuditTimestamp,
  verifyAuditChain,
  type HashableAuditPayload,
} from "./hash-chain.js";
export { redactSensitiveData } from "./redact.js";
export { extractRequestMetadata } from "./ip.js";
export { auditEntriesToCsv, escapeCsvCell } from "./csv.js";
export { createAuditLogSchema } from "./schema.js";
export { consoleJsonSink, webhookSink, type WebhookSinkOptions } from "./sinks.js";
export type {
  AuditCategory,
  AuditEntry,
  AuditEntryInput,
  AuditOutcome,
  AuditSeverity,
  AuditSink,
  AuditTrailAuthorizationContext,
  AuditTrailOptions,
  AuditTrailVerifyResponse,
  ChainVerificationError,
  ChainVerificationResult,
} from "./types.js";
