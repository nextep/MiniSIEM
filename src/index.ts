/**
 * MiniSIEM — Main Entry Point
 *
 * Dead-simple security event monitoring for Node.js applications.
 * Fire events with one line of code, see them in Google Cloud Logging.
 *
 * ## Quick Start
 *
 * ```ts
 * import { MiniSIEM } from "minisiem";
 *
 * // 1. Initialize (once, at app startup)
 * const siem = MiniSIEM.init({
 *   gcpProjectId: "my-project",
 *   gcpLogName: "my-app-security",
 *   serviceName: "my-express-api",
 * });
 *
 * // 2. Fire events (anywhere in your code)
 * siem.alert("security.xss_attempt", { ip: req.ip, blocked: true });
 * siem.audit("audit.login_success", { userId: user.id, ip: req.ip });
 *
 * // 3. That's it. Check Google Cloud Logging or start the Console viewer.
 * ```
 *
 * ## With Express Middleware
 *
 * ```ts
 * import { miniSIEMMiddleware } from "minisiem/express";
 *
 * app.use(miniSIEMMiddleware(siem));
 *
 * // Now every route has req.siem:
 * app.post("/login", (req, res) => {
 *   if (!valid) req.siem.alert("audit.login_failure");
 * });
 * ```
 *
 * @module minisiem
 */

// Re-export types
export type {
    Severity,
    SecurityEventType,
    AuditEventType,
    BuiltInEventType,
    EventContext,
    MiniSIEMEvent,
    EventOptions,
    GCPCredentials,
    MiniSIEMConfig,
} from "./core/events.js";

// Re-export utilities
export { getSeverity, getSeverityForAttack, mapToSCCCategory, mapToSCCSeverity } from "./core/categorizer.js";
export { redactSensitiveData } from "./core/redactor.js";
export { buildEvent, sendEvent, checkHealth, resetGCPState } from "./core/logger.js";
export { buildContext } from "./helpers/standalone.js";
export { fromRequest, miniSIEMMiddleware } from "./helpers/express.js";

// Core imports for the class
import type { MiniSIEMConfig, EventContext, EventOptions } from "./core/events.js";
import { sendEvent, checkHealth as checkGCPHealth } from "./core/logger.js";
import { buildContext } from "./helpers/standalone.js";

// ============================================================================
// The MiniSIEM Class — The "Stupid Easy" API
// ============================================================================

/**
 * MiniSIEM — your one-stop security event logger.
 *
 * Create one instance at app startup, then call `.alert()` or `.audit()`
 * anywhere you detect something interesting.
 *
 * @example
 * ```ts
 * const siem = MiniSIEM.init({
 *   gcpProjectId: "my-project",
 *   serviceName: "api-server",
 * });
 *
 * // Security event — something bad happened
 * siem.alert("security.sql_injection", {
 *   ip: "1.2.3.4",
 *   blocked: true,
 *   matchedPattern: "' OR 1=1",
 * });
 *
 * // Audit event — something normal but worth tracking
 * siem.audit("audit.login_success", { userId: "user123" });
 *
 * // Custom event — your own business logic
 * siem.track("custom.high_value_order", {
 *   userId: "user123",
 *   additionalData: { amount: 9999 },
 * });
 * ```
 */
export class MiniSIEM {
    private config: MiniSIEMConfig;

    private constructor(config: MiniSIEMConfig) {
        this.config = config;
    }

    /**
     * Initialize MiniSIEM.
     *
     * Call this once at application startup. The returned instance can be
     * passed around or stored as a singleton.
     *
     * @param config - Configuration options (all optional — sensible defaults used)
     * @returns A configured MiniSIEM instance
     *
     * @example
     * ```ts
     * // Minimal — reads everything from env vars
     * const siem = MiniSIEM.init();
     *
     * // Explicit configuration
     * const siem = MiniSIEM.init({
     *   gcpProjectId: "my-project",
     *   gcpLogName: "security-events",
     *   serviceName: "payment-api",
     *   environment: "production",
     * });
     * ```
     */
    static init(config: MiniSIEMConfig = {}): MiniSIEM {
        const instance = new MiniSIEM(config);

        const env = config.environment || process.env.NODE_ENV || "development";
        const svc = config.serviceName || process.env.SERVICE_NAME || "app";
        const proj = config.gcpProjectId || process.env.GCP_PROJECT_ID || "(not set)";

        console.log(
            `[MiniSIEM] Initialized — service: ${svc}, env: ${env}, project: ${proj}`
        );

        return instance;
    }

    /**
     * Fire a security alert event.
     *
     * Use this when you detect something suspicious or malicious:
     * - Attack patterns (XSS, SQL injection, etc.)
     * - Brute force attempts
     * - Rate limit violations
     * - Abnormal input
     *
     * Security events get elevated severity and may trigger SCC findings.
     *
     * @param eventType - Event type (e.g. "security.xss_attempt" or "custom.my_alert")
     * @param options - Event details (IP, blocked status, etc.)
     * @param context - Optional pre-built context (from Express middleware or buildContext)
     *
     * @example
     * ```ts
     * // Simple — just the event type and IP
     * siem.alert("security.xss_attempt", { ip: req.ip, blocked: true });
     *
     * // Detailed — with pattern match and extra data
     * siem.alert("security.sql_injection", {
     *   ip: req.ip,
     *   blocked: true,
     *   attackType: "sql_injection",
     *   matchedPattern: "' OR 1=1",
     *   userId: req.user?.id,
     *   path: req.path,
     *   method: req.method,
     * });
     * ```
     */
    async alert(
        eventType: string,
        options: EventOptions = {},
        context?: EventContext
    ): Promise<void> {
        const ctx = context || buildContext({ ipAddress: options.ip });
        await sendEvent(eventType, ctx, options, this.config);
    }

    /**
     * Fire an audit event.
     *
     * Use this for normal operations that are worth tracking:
     * - Authentication events (login, logout, token refresh)
     * - Document/resource access
     * - Admin actions
     * - Business milestones
     *
     * Audit events get lower severity (INFO/NOTICE) by default.
     *
     * @param eventType - Event type (e.g. "audit.login_success")
     * @param options - Event details
     * @param context - Optional pre-built context
     *
     * @example
     * ```ts
     * siem.audit("audit.login_success", {
     *   userId: user.id,
     *   ip: req.ip,
     *   additionalData: { method: "oauth" },
     * });
     * ```
     */
    async audit(
        eventType: string,
        options: EventOptions = {},
        context?: EventContext
    ): Promise<void> {
        const ctx = context || buildContext({ ipAddress: options.ip });
        await sendEvent(eventType, ctx, options, this.config);
    }

    /**
     * Fire a custom tracking event.
     *
     * Alias for alert() — use whichever name reads better in your code.
     * Good for business logic events that aren't strictly "security" or "audit".
     *
     * @param eventType - Event type (e.g. "custom.high_value_order")
     * @param options - Event details
     * @param context - Optional pre-built context
     *
     * @example
     * ```ts
     * siem.track("custom.unusual_transfer", {
     *   userId: user.id,
     *   severity: "WARNING",
     *   additionalData: { amount: 50000, currency: "USD" },
     * });
     * ```
     */
    async track(
        eventType: string,
        options: EventOptions = {},
        context?: EventContext
    ): Promise<void> {
        const ctx = context || buildContext({ ipAddress: options.ip });
        await sendEvent(eventType, ctx, options, this.config);
    }

    /**
     * Check if GCP Cloud Logging and Security Command Center are connected.
     *
     * @returns Connection status for each service
     *
     * @example
     * ```ts
     * const health = await siem.checkHealth();
     * console.log(health);
     * // { cloudLogging: true, securityCenter: false }
     * ```
     */
    async checkHealth(): Promise<{
        cloudLogging: boolean;
        securityCenter: boolean;
    }> {
        return checkGCPHealth(this.config);
    }

    /**
     * Get the current configuration (read-only).
     */
    getConfig(): Readonly<MiniSIEMConfig> {
        return { ...this.config };
    }
}
