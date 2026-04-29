/**
 * MiniSIEM — Event Types & Interfaces
 *
 * Defines the canonical event shape, severity levels, and built-in event types.
 * Extracted from AI_mainsite's gcpSecurityLogger.ts and auditLog.ts.
 *
 * Developers can use built-in types or register custom ones — the library
 * accepts any string as an event type, but built-in types get automatic
 * severity mapping and SCC categorization.
 */

// ============================================================================
// Severity Levels
// ============================================================================

/**
 * GCP Cloud Logging severity levels.
 * These map directly to Cloud Logging severity values.
 *
 * | Level     | When to use                                    |
 * |-----------|------------------------------------------------|
 * | DEBUG     | Verbose diagnostic info (dev only)              |
 * | INFO      | Normal operations (login success, page view)    |
 * | NOTICE    | Notable but non-error events                    |
 * | WARNING   | Potential issues (rate limit approached)         |
 * | ERROR     | Errors that need attention (attack detected)     |
 * | CRITICAL  | Critical attacks (command injection, SSRF)       |
 * | ALERT     | Immediate action required                       |
 * | EMERGENCY | System is unusable                              |
 */
export type Severity =
    | "DEBUG"
    | "INFO"
    | "NOTICE"
    | "WARNING"
    | "ERROR"
    | "CRITICAL"
    | "ALERT"
    | "EMERGENCY";

// ============================================================================
// Built-in Event Types
// ============================================================================

/**
 * Security event types — attacks and threats.
 * These automatically get elevated severity and SCC findings.
 */
export type SecurityEventType =
    | "security.xss_attempt"
    | "security.sql_injection"
    | "security.command_injection"
    | "security.path_traversal"
    | "security.ssrf_attempt"
    | "security.prompt_injection"
    | "security.brute_force"
    | "security.ip_blocked"
    | "security.rate_limit_exceeded";

/**
 * Audit event types — normal operations worth tracking.
 * These get INFO/NOTICE severity by default.
 */
export type AuditEventType =
    | "audit.login_success"
    | "audit.login_failure"
    | "audit.logout"
    | "audit.token_issued"
    | "audit.token_refreshed"
    | "audit.token_revoked"
    | "audit.scan_completed"
    | "audit.document_access"
    | "audit.document_created"
    | "audit.document_deleted"
    | "audit.admin_action";

/**
 * All built-in event types.
 * Developers can also pass any custom string like "custom.high_value_tx".
 */
export type BuiltInEventType = SecurityEventType | AuditEventType;

// ============================================================================
// Event Context — What happened, who, where
// ============================================================================

/**
 * Request context for an event.
 * This is framework-agnostic — you can build it from Express, Fastify, Koa, etc.
 */
export interface EventContext {
    /** Client IP address */
    ipAddress?: string;
    /** User agent string */
    userAgent?: string;
    /** Request path (e.g. "/api/login") */
    requestPath?: string;
    /** HTTP method (e.g. "POST") */
    requestMethod?: string;
    /** Serialized request body (for evidence capture) */
    requestPayload?: string;
    /** Serialized query parameters */
    requestQuery?: string;
    /** Authenticated user ID, if known */
    userId?: string;
}

// ============================================================================
// The Event — The core data structure
// ============================================================================

/**
 * A MiniSIEM event — the canonical shape that gets sent to GCP.
 *
 * This is what you see in Cloud Logging and in the Console viewer.
 */
export interface MiniSIEMEvent {
    /** Event type identifier (e.g. "security.xss_attempt" or "custom.my_event") */
    event: string;
    /** ISO 8601 timestamp */
    timestamp: string;
    /** Severity level */
    severity: Severity;
    /** Service that generated this event */
    serviceName: string;
    /** Environment (development, staging, production) */
    environment: string;

    // --- Context ---
    /** Client IP address */
    ipAddress: string;
    /** User agent string */
    userAgent?: string;
    /** Request path */
    requestPath?: string;
    /** HTTP method */
    requestMethod?: string;
    /** Serialized request body (evidence) */
    requestPayload?: string;
    /** Serialized query params (evidence) */
    requestQuery?: string;
    /** User ID if authenticated */
    userId?: string;

    // --- Security details ---
    /** Specific attack type (e.g. "xss", "sql_injection") */
    attackType?: string;
    /** The pattern/rule that matched */
    matchedPattern?: string;
    /** Whether the request was blocked */
    blocked?: boolean;
    /** Whether this is report-only (not actually blocked) */
    reportOnly?: boolean;
    /** How long the IP is blocked for (seconds) */
    blockDuration?: number;

    // --- Extensibility ---
    /** Any additional data the developer wants to attach */
    additionalData?: Record<string, unknown>;
}

// ============================================================================
// Event Options — What the developer passes to alert()/audit()
// ============================================================================

/**
 * Options for firing an event.
 * Only the fields you care about — everything else has smart defaults.
 */
export interface EventOptions {
    /** Attack type label (e.g. "xss", "brute_force") */
    attackType?: string;
    /** The specific pattern that matched */
    matchedPattern?: string;
    /** Was the request blocked? Default: false */
    blocked?: boolean;
    /** Report-only mode? Default: false */
    reportOnly?: boolean;
    /** Block duration in seconds */
    blockDuration?: number;
    /** Override auto-detected severity */
    severity?: Severity;
    /** User ID (overrides context) */
    userId?: string;
    /** Client IP (overrides context) */
    ip?: string;
    /** Request path (overrides context) */
    path?: string;
    /** HTTP method (overrides context) */
    method?: string;
    /** Any extra data to attach */
    additionalData?: Record<string, unknown>;
}

// ============================================================================
// Configuration
// ============================================================================

/**
 * GCP credentials — pass explicitly or let the library read from env vars.
 */
export interface GCPCredentials {
    type?: string;
    project_id?: string;
    private_key_id?: string;
    private_key?: string;
    client_email?: string;
    client_id?: string;
    auth_uri?: string;
    token_uri?: string;
    auth_provider_x509_cert_url?: string;
    client_x509_cert_url?: string;
    universe_domain?: string;
}

/**
 * MiniSIEM initialization config.
 */
export interface MiniSIEMConfig {
    /** GCP Project ID. Falls back to env GCP_PROJECT_ID */
    gcpProjectId?: string;
    /** Log name in Cloud Logging. Falls back to env GCP_LOG_NAME. Default: "minisiem" */
    gcpLogName?: string;
    /** Your service/app name. Falls back to env SERVICE_NAME. Default: "app" */
    serviceName?: string;
    /** Environment. Falls back to env NODE_ENV. Default: "development" */
    environment?: string;
    /** SCC source ID for Security Command Center findings. Falls back to env SCC_SOURCE_ID */
    sccSourceId?: string;
    /** Explicit GCP credentials. If not provided, reads from env vars. */
    credentials?: GCPCredentials;
    /** If true, also console.log every event (useful for dev). Default: true in development */
    consoleOutput?: boolean;
    /** Custom severity overrides for event types */
    severityOverrides?: Record<string, Severity>;
}
