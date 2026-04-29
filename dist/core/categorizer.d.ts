/**
 * MiniSIEM — Categorizer
 *
 * Automatic severity mapping and SCC category classification.
 * Extracted from AI_mainsite's gcpSecurityLogger.ts.
 *
 * The categorizer knows which event types are dangerous and assigns
 * appropriate severity levels automatically, so developers don't have to.
 */
import type { Severity } from "./events.js";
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
export declare function getSeverity(eventType: string, overrides?: Record<string, Severity>): Severity;
/**
 * Get severity for a specific attack type string.
 * Used when the developer passes `attackType` in options.
 *
 * @param attackType - Attack type label (e.g. "xss", "sql_injection")
 * @returns Appropriate severity level
 */
export declare function getSeverityForAttack(attackType: string): Severity;
/**
 * Map a security event type to a Security Command Center finding category.
 * These categories appear in the GCP Security Command Center dashboard.
 *
 * @param eventType - Security event type
 * @returns SCC finding category string
 */
export declare function mapToSCCCategory(eventType: string): string;
/**
 * Map a MiniSIEM severity to SCC severity.
 * SCC only supports LOW, MEDIUM, HIGH, CRITICAL.
 *
 * @param severity - MiniSIEM severity
 * @returns SCC-compatible severity
 */
export declare function mapToSCCSeverity(severity: Severity): "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
//# sourceMappingURL=categorizer.d.ts.map