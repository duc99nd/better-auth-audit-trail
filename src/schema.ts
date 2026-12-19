import type { BetterAuthPlugin } from "better-auth/types";

export function createAuditLogSchema(
  modelName = "auditLog"
): NonNullable<BetterAuthPlugin["schema"]> {
  return {
    [modelName]: {
      fields: {
        sequence: {
          type: "number",
          required: true,
          unique: true,
          index: true,
        },
        action: {
          type: "string",
          required: true,
          index: true,
        },
        category: {
          type: "string",
          required: true,
          index: true,
        },
        severity: {
          type: "string",
          required: true,
          defaultValue: "info",
        },
        outcome: {
          type: "string",
          required: true,
          defaultValue: "success",
        },
        actorId: {
          type: "string",
          required: false,
          index: true,
        },
        actorEmail: {
          type: "string",
          required: false,
        },
        actorName: {
          type: "string",
          required: false,
        },
        targetType: {
          type: "string",
          required: false,
        },
        targetId: {
          type: "string",
          required: false,
        },
        targetLabel: {
          type: "string",
          required: false,
        },
        ipAddress: {
          type: "string",
          required: false,
        },
        userAgent: {
          type: "string",
          required: false,
        },
        metadata: {
          type: "string",
          required: true,
          defaultValue: "{}",
        },
        prevHash: {
          type: "string",
          required: true,
        },
        entryHash: {
          type: "string",
          required: true,
        },
        createdAt: {
          type: "date",
          required: true,
        },
      },
    },
  };
}
