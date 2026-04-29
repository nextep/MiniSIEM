/**
 * MiniSIEM — GCP Cloud Logging Writer
 *
 * The core engine that sends structured events to Google Cloud Logging
 * and optionally creates Security Command Center findings.
 *
 * Extracted from AI_mainsite's gcpSecurityLogger.ts.
 *
 * Design decisions:
 * - Lazy-loads GCP client libraries (so the package doesn't explode if
 *   you're developing locally without GCP credentials)
 * - Always falls back to console.log — you never lose events
 * - Non-blocking: fire-and-forget by default (errors logged, not thrown)
 */
import type { MiniSIEMEvent, MiniSIEMConfig, EventContext, EventOptions } from "./events.js";
/**
 * Build a full MiniSIEMEvent from inputs.
 */
export declare function buildEvent(eventType: string, context: EventContext, options: EventOptions, config: MiniSIEMConfig): MiniSIEMEvent;
/**
 * Send an event to all configured destinations.
 *
 * This is the core "fire event" function. It:
 * 1. Builds the structured event
 * 2. Writes to console (if enabled)
 * 3. Writes to GCP Cloud Logging (if available)
 * 4. Creates SCC finding (for critical security events)
 *
 * All writes are fire-and-forget — errors are logged but never thrown.
 */
export declare function sendEvent(eventType: string, context: EventContext, options: EventOptions, config: MiniSIEMConfig): Promise<void>;
/**
 * Check GCP connectivity status.
 */
export declare function checkHealth(config: MiniSIEMConfig): Promise<{
    cloudLogging: boolean;
    securityCenter: boolean;
}>;
/**
 * Reset GCP state (useful for testing).
 */
export declare function resetGCPState(): void;
//# sourceMappingURL=logger.d.ts.map