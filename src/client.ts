import type { BetterAuthClientPlugin } from "better-auth/client";
import type { auditTrail } from "./plugin.js";

/**
 * Typed Better Auth client plugin exposing `authClient.auditTrail.list`,
 * `authClient.auditTrail.verify`, and `authClient.auditTrail.export`.
 */
export function auditTrailClient(): BetterAuthClientPlugin {
  return {
    id: "audit-trail",
    $InferServerPlugin: {} as ReturnType<typeof auditTrail>,
    pathMethods: {
      "/audit-trail/list": "GET",
      "/audit-trail/verify": "GET",
      "/audit-trail/export": "GET",
    },
  };
}
