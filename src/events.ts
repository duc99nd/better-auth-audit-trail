import type { AuditCategory, AuditSeverity } from "./types.js";

export interface RouteAuditDescriptor {
  action: string;
  failedAction?: string;
  category: AuditCategory;
  severity: AuditSeverity;
  failedSeverity?: AuditSeverity;
  captureFailure?: boolean;
  targetType?: string;
}

/**
 * Built-in mapping of Better Auth core, two-factor, session, admin, and organization routes
 * to structured audit descriptors.
 */
export const BUILTIN_ROUTE_AUDIT_MAP: Readonly<Record<string, RouteAuditDescriptor>> = {
  "/sign-in/email": {
    action: "auth.sign_in",
    failedAction: "auth.sign_in_failed",
    category: "auth",
    severity: "info",
    failedSeverity: "warning",
    captureFailure: true,
    targetType: "session",
  },
  "/sign-in/username": {
    action: "auth.sign_in",
    failedAction: "auth.sign_in_failed",
    category: "auth",
    severity: "info",
    failedSeverity: "warning",
    captureFailure: true,
    targetType: "session",
  },
  "/sign-up/email": {
    action: "auth.sign_up",
    category: "auth",
    severity: "info",
    targetType: "user",
  },
  "/sign-out": {
    action: "auth.sign_out",
    category: "auth",
    severity: "info",
    targetType: "session",
  },
  "/request-password-reset": {
    action: "auth.password_reset_requested",
    category: "auth",
    severity: "warning",
    targetType: "user",
  },
  "/forget-password": {
    action: "auth.password_reset_requested",
    category: "auth",
    severity: "warning",
    targetType: "user",
  },
  "/reset-password": {
    action: "security.password_reset_completed",
    failedAction: "security.password_reset_failed",
    category: "security",
    severity: "warning",
    failedSeverity: "warning",
    captureFailure: true,
    targetType: "account",
  },
  "/change-password": {
    action: "security.password_changed",
    failedAction: "security.password_change_failed",
    category: "security",
    severity: "warning",
    failedSeverity: "warning",
    captureFailure: true,
    targetType: "account",
  },
  "/change-email": {
    action: "profile.email_changed",
    category: "profile",
    severity: "warning",
    targetType: "user",
  },
  "/update-user": {
    action: "profile.updated",
    category: "profile",
    severity: "info",
    targetType: "user",
  },
  "/delete-user": {
    action: "profile.deleted",
    category: "security",
    severity: "critical",
    targetType: "user",
  },
  "/two-factor/enable": {
    action: "security.2fa_enabled",
    category: "security",
    severity: "info",
    targetType: "account",
  },
  "/two-factor/disable": {
    action: "security.2fa_disabled",
    category: "security",
    severity: "warning",
    targetType: "account",
  },
  "/two-factor/verify-totp": {
    action: "security.2fa_verified",
    failedAction: "security.2fa_failed",
    category: "security",
    severity: "info",
    failedSeverity: "warning",
    captureFailure: true,
    targetType: "account",
  },
  "/two-factor/verify-backup-code": {
    action: "security.2fa_backup_code_used",
    failedAction: "security.2fa_failed",
    category: "security",
    severity: "warning",
    failedSeverity: "warning",
    captureFailure: true,
    targetType: "account",
  },
  "/two-factor/generate-backup-codes": {
    action: "security.backup_codes_regenerated",
    category: "security",
    severity: "warning",
    targetType: "account",
  },
  "/revoke-session": {
    action: "session.revoked",
    category: "session",
    severity: "warning",
    targetType: "session",
  },
  "/revoke-sessions": {
    action: "session.revoked_all",
    category: "session",
    severity: "warning",
    targetType: "session",
  },
  "/revoke-other-sessions": {
    action: "session.revoked_others",
    category: "session",
    severity: "warning",
    targetType: "session",
  },
  "/admin/create-user": {
    action: "user.created",
    category: "users",
    severity: "info",
    targetType: "user",
  },
  "/admin/set-role": {
    action: "user.role_updated",
    category: "users",
    severity: "warning",
    targetType: "user",
  },
  "/admin/ban-user": {
    action: "user.banned",
    category: "users",
    severity: "critical",
    targetType: "user",
  },
  "/admin/unban-user": {
    action: "user.unbanned",
    category: "users",
    severity: "info",
    targetType: "user",
  },
  "/admin/remove-user": {
    action: "user.removed",
    category: "users",
    severity: "critical",
    targetType: "user",
  },
  "/admin/impersonate-user": {
    action: "user.impersonated",
    category: "security",
    severity: "critical",
    targetType: "user",
  },
  "/admin/stop-impersonating": {
    action: "user.impersonation_stopped",
    category: "security",
    severity: "info",
    targetType: "user",
  },
  "/admin/revoke-user-session": {
    action: "session.admin_revoked",
    category: "session",
    severity: "warning",
    targetType: "session",
  },
  "/admin/revoke-user-sessions": {
    action: "session.admin_revoked_all",
    category: "session",
    severity: "warning",
    targetType: "session",
  },
  "/organization/create": {
    action: "organization.created",
    category: "organization",
    severity: "info",
    targetType: "organization",
  },
  "/organization/delete": {
    action: "organization.deleted",
    category: "organization",
    severity: "critical",
    targetType: "organization",
  },
  "/organization/invite-member": {
    action: "organization.member_invited",
    category: "organization",
    severity: "info",
    targetType: "member",
  },
  "/organization/remove-member": {
    action: "organization.member_removed",
    category: "organization",
    severity: "warning",
    targetType: "member",
  },
  "/organization/update-member-role": {
    action: "organization.member_role_updated",
    category: "organization",
    severity: "warning",
    targetType: "member",
  },
};
