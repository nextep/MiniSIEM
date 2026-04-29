/**
 * MiniSIEM — Categorizer
 *
 * Automatic severity mapping and SCC category classification.
 * Extracted from AI_mainsite's gcpSecurityLogger.ts.
 *
 * The categorizer knows which event types are dangerous and assigns
 * appropriate severity levels automatically, so developers don't have to.
 */

import type { Severity, SecurityEventType } from "./events.js";

// ============================================================================
// Severity Auto-Mapping
// ============================================================================

/**
 * Default severity levels for built-in event types.
 * These are the same mappings used in the production MumboJumbo system.
 */
const DEFAULT_SEVERITY_MAP: Record<string, Severity> = {
    // CRITICAL — Attacks that can compromise the server
    "security.command_injection": "CRITICAL",
    "security.ssrf_attempt": "CRITICAL",
    "security.prompt_injection": "CRITICAL",

    // ERROR — Serious attacks
    "security.sql_injection": "ERROR",
    "security.xss_attempt": "ERROR",
    "security.brute_force": "ERROR",

    // WARNING — Suspicious activity
    "security.path_traversal": "WARNING",
    "security.ip_blocked": "WARNING",
    "security.rate_limit_exceeded": "WARNING",

    // INFO — Normal audit events
    "audit.login_success": "INFO",
    "audit.login_failure": "NOTICE",
    "audit.logout": "INFO",
    "audit.token_issued": "INFO",
    "audit.token_refreshed": "INFO",
    "audit.token_revoked": "NOTICE",
    "audit.scan_completed": "INFO",
    "audit.document_access": "INFO",
    "audit.document_created": "INFO",
    "audit.document_deleted": "NOTICE",
    "audit.admin_action": "WARNING",
};

/**
 * Get the appropriate severity level for an event type.
 *
 * Priority:
 * 1. Developer overrides (passed at init)
 * 2. Built-in severity map
 * 3. Smart fallback based on prefix (security.* → WARNING, audit.* → INFO)
 * 4. Default: INFO
 *
 * @param eventType - Event type string
 * @param overrides - Optional developer-provided severity overrides
 * @returns Appropriate severity level
 */
export function getSeverity(
    eventType: string,
    overrides?: Record<string, Severity>
): Severity {
    // 1. Check developer overrides first
    if (overrides?.[eventType]) {
        return overrides[eventType];
    }

    // 2. Check built-in map
    if (DEFAULT_SEVERITY_MAP[eventType]) {
        return DEFAULT_SEVERITY_MAP[eventType];
    }

    // 3. Smart fallback based on prefix
    if (eventType.startsWith("security.")) return "WARNING";
    if (eventType.startsWith("audit.")) return "INFO";

    // 4. Default
    return "INFO";
}

/**
 * Get severity for a specific attack type string.
 * Used when the developer passes `attackType` in options.
 *
 * @param attackType - Attack type label (e.g. "xss", "sql_injection")
 * @returns Appropriate severity level
 */
export function getSeverityForAttack(attackType: string): Severity {
    switch (attackType) {
        case "prompt_injection":
        case "command_injection":
        case "ssrf":
            return "CRITICAL";
        case "sql_injection":
        case "xss":
        case "brute_force":
            return "ERROR";
        case "path_traversal":
            return "WARNING";
        default:
            return "WARNING";
    }
}

// ============================================================================
// SCC Category Mapping
// ============================================================================

/**
 * Map a security event type to a Security Command Center finding category.
 * These categories appear in the GCP Security Command Center dashboard.
 *
 * @param eventType - Security event type
 * @returns SCC finding category string
 */
export function mapToSCCCategory(eventType: string): string {
    switch (eventType) {
        case "security.prompt_injection":
            return "PROMPT_INJECTION";
        case "security.xss_attempt":
            return "CROSS_SITE_SCRIPTING";
        case "security.sql_injection":
            return "SQL_INJECTION";
        case "security.command_injection":
            return "COMMAND_INJECTION";
        case "security.ssrf_attempt":
            return "SERVER_SIDE_REQUEST_FORGERY";
        case "security.path_traversal":
            return "PATH_TRAVERSAL";
        case "security.brute_force":
            return "BRUTE_FORCE_ATTEMPT";
        default:
            return "EXPLOIT_DETECTED";
    }
}

/**
 * Map a MiniSIEM severity to SCC severity.
 * SCC only supports LOW, MEDIUM, HIGH, CRITICAL.
 *
 * @param severity - MiniSIEM severity
 * @returns SCC-compatible severity
 */
export function mapToSCCSeverity(
    severity: Severity
): "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" {
    switch (severity) {
        case "CRITICAL":
        case "ALERT":
        case "EMERGENCY":
            return "CRITICAL";
        case "ERROR":
            return "HIGH";
        case "WARNING":
        case "NOTICE":
            return "MEDIUM";
        default:
            return "LOW";
    }
}
