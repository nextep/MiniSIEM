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

import type {
    MiniSIEMEvent,
    MiniSIEMConfig,
    Severity,
    EventContext,
    EventOptions,
    GCPCredentials,
} from "./events.js";
import { getSeverity, getSeverityForAttack, mapToSCCCategory, mapToSCCSeverity } from "./categorizer.js";
import { redactSensitiveData } from "./redactor.js";

// ============================================================================
// Internal State
// ============================================================================

let loggingClient: any = null;
let sccClient: any = null;
let gcpInitialized = false;
let gcpAvailable = false;

// ============================================================================
// GCP Client Initialization
// ============================================================================

/**
 * Build credentials object from config or environment variables.
 */
function resolveCredentials(config: MiniSIEMConfig): GCPCredentials | undefined {
    // Explicit credentials take priority
    if (config.credentials) return config.credentials;

    // Try environment variables (same pattern as the production system)
    const clientEmail = process.env.GCP_SERVICE_ACCOUNT_CLIENT_EMAIL;
    const privateKey = process.env.GCP_SERVICE_ACCOUNT_PRIVATE_KEY;

    if (clientEmail && privateKey) {
        return {
            type: process.env.GCP_SERVICE_ACCOUNT_TYPE,
            project_id: process.env.GCP_SERVICE_ACCOUNT_PROJECT_ID,
            private_key_id: process.env.GCP_SERVICE_ACCOUNT_PRIVATE_KEY_ID,
            private_key: privateKey.replace(/\\n/g, "\n"),
            client_email: clientEmail,
            client_id: process.env.GCP_SERVICE_ACCOUNT_CLIENT_ID,
            auth_uri: process.env.GCP_SERVICE_ACCOUNT_AUTH_URI,
            token_uri: process.env.GCP_SERVICE_ACCOUNT_TOKEN_URI,
            auth_provider_x509_cert_url:
                process.env.GCP_SERVICE_ACCOUNT_AUTH_PROVIDER_CERT_URL,
            client_x509_cert_url:
                process.env.GCP_SERVICE_ACCOUNT_CLIENT_CERT_URL,
            universe_domain: process.env.GCP_SERVICE_ACCOUNT_UNIVERSE_DOMAIN,
        };
    }

    return undefined;
}

/**
 * Initialize GCP clients lazily.
 * This allows MiniSIEM to work in local dev without GCP.
 */
async function initializeGCP(config: MiniSIEMConfig): Promise<boolean> {
    if (gcpInitialized) return gcpAvailable;
    gcpInitialized = true;

    const projectId =
        config.gcpProjectId || process.env.GCP_PROJECT_ID;

    if (!projectId) {
        console.log(
            "[MiniSIEM] No GCP_PROJECT_ID — events will only be logged to console"
        );
        return false;
    }

    try {
        const credentials = resolveCredentials(config);
        const clientOptions: any = { projectId };
        if (credentials) {
            clientOptions.credentials = credentials;
        }

        // Dynamic import — avoids requiring the package if not using GCP
        const { Logging } = await import("@google-cloud/logging");
        loggingClient = new Logging(clientOptions);

        const sccSourceId =
            config.sccSourceId || process.env.SCC_SOURCE_ID;
        if (sccSourceId) {
            const { SecurityCenterClient } = await import(
                "@google-cloud/security-center"
            );
            sccClient = new SecurityCenterClient(
                credentials ? { credentials: credentials as any } : {}
            );
        }

        gcpAvailable = true;
        console.log("[MiniSIEM] [SUCCESS] Cloud Logging initialized");
        if (sccClient) {
            console.log("[MiniSIEM] [SUCCESS] Security Command Center initialized");
        }
        return true;
    } catch (error) {
        console.log(
            "[MiniSIEM] GCP not available, using console logging:",
            error instanceof Error ? error.message : "Unknown error"
        );
        return false;
    }
}

// ============================================================================
// Cloud Logging Writer
// ============================================================================

/**
 * Write a structured event to GCP Cloud Logging.
 */
async function writeToCloudLogging(
    event: MiniSIEMEvent,
    config: MiniSIEMConfig
): Promise<void> {
    if (!loggingClient) return;

    const logName = config.gcpLogName || process.env.GCP_LOG_NAME || "minisiem";
    const projectId = config.gcpProjectId || process.env.GCP_PROJECT_ID;

    try {
        const log = loggingClient.log(logName);

        const metadata = {
            severity: event.severity,
            labels: {
                service: event.serviceName,
                environment: event.environment,
                event_type: event.event,
            },
            resource: {
                type: "global",
                labels: {
                    project_id: projectId,
                },
            },
            httpRequest: event.requestMethod
                ? {
                      requestMethod: event.requestMethod,
                      requestUrl: event.requestPath,
                      userAgent: event.userAgent,
                      remoteIp: event.ipAddress,
                      status: event.blocked ? 403 : 200,
                  }
                : undefined,
        };

        const entry = log.entry(metadata, {
            ...event,
        });

        await log.write(entry);
    } catch (error) {
        console.error("[MiniSIEM] Failed to write to Cloud Logging:", error);
    }
}

// ============================================================================
// Security Command Center Writer
// ============================================================================

/**
 * Create an SCC finding for critical security events.
 */
async function writeSCCFinding(
    event: MiniSIEMEvent,
    config: MiniSIEMConfig
): Promise<void> {
    const sccSourceId =
        config.sccSourceId || process.env.SCC_SOURCE_ID;
    const projectId =
        config.gcpProjectId || process.env.GCP_PROJECT_ID;

    if (!sccClient || !sccSourceId || !projectId) return;

    try {
        const sourceName = `projects/${projectId}/sources/${sccSourceId}`;
        const category = mapToSCCCategory(event.event);
        const findingId = `${category.toLowerCase()}-${Date.now()}`;

        await sccClient.createFinding({
            parent: sourceName,
            findingId,
            finding: {
                state: "ACTIVE",
                category,
                severity: mapToSCCSeverity(event.severity),
                resourceName: `projects/${projectId}/locations/global/services/${event.serviceName}`,
                eventTime: {
                    seconds: Math.floor(Date.now() / 1000),
                },
                sourceProperties: {
                    sourceIp: { stringValue: event.ipAddress },
                    description: {
                        stringValue: `${event.event}: ${event.attackType || "Unknown"} from ${event.ipAddress}`,
                    },
                },
            },
        });

        console.log(`[MiniSIEM] SCC finding created: ${findingId}`);
    } catch (error) {
        console.error("[MiniSIEM] Failed to create SCC finding:", error);
    }
}

// ============================================================================
// Console Writer
// ============================================================================

/**
 * Write a structured event to the console.
 * Uses error/warn/log based on severity for easy filtering.
 */
function writeToConsole(event: MiniSIEMEvent): void {
    const output = {
        timestamp: event.timestamp,
        event: event.event,
        severity: event.severity,
        service: event.serviceName,
        ip: event.ipAddress,
        userId: event.userId,
        path: event.requestPath,
        method: event.requestMethod,
        blocked: event.blocked,
        attackType: event.attackType,
        matchedPattern: event.matchedPattern,
        additionalData: event.additionalData,
        httpRequest: event.requestMethod
            ? {
                  requestMethod: event.requestMethod,
                  requestUrl: event.requestPath,
                  userAgent: event.userAgent,
                  remoteIp: event.ipAddress,
                  status: event.blocked ? 403 : 200,
              }
            : undefined,
    };

    const severity = event.severity;
    if (
        severity === "CRITICAL" ||
        severity === "ALERT" ||
        severity === "EMERGENCY"
    ) {
        console.error("[MiniSIEM Event]", JSON.stringify(output));
    } else if (severity === "ERROR" || severity === "WARNING") {
        console.warn("[MiniSIEM Event]", JSON.stringify(output));
    } else {
        console.log("[MiniSIEM Event]", JSON.stringify(output));
    }
}

// ============================================================================
// Public API
// ============================================================================

/**
 * Build a full MiniSIEMEvent from inputs.
 */
export function buildEvent(
    eventType: string,
    context: EventContext,
    options: EventOptions,
    config: MiniSIEMConfig
): MiniSIEMEvent {
    // Determine severity
    const severity =
        options.severity ||
        (options.attackType
            ? getSeverityForAttack(options.attackType)
            : getSeverity(eventType, config.severityOverrides));

    // Redact additional data if present
    const additionalData = options.additionalData
        ? (redactSensitiveData(
              options.additionalData as Record<string, unknown>
          ) as Record<string, unknown>)
        : undefined;

    return {
        event: eventType,
        timestamp: new Date().toISOString(),
        severity,
        serviceName:
            config.serviceName || process.env.SERVICE_NAME || "app",
        environment:
            config.environment || process.env.NODE_ENV || "development",
        ipAddress: options.ip || context.ipAddress || "unknown",
        userAgent: context.userAgent,
        requestPath: options.path || context.requestPath,
        requestMethod: options.method || context.requestMethod,
        requestPayload: context.requestPayload,
        requestQuery: context.requestQuery,
        userId: options.userId || context.userId,
        attackType: options.attackType,
        matchedPattern: options.matchedPattern,
        blocked: options.blocked ?? false,
        reportOnly: options.reportOnly,
        blockDuration: options.blockDuration,
        additionalData,
    };
}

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
export async function sendEvent(
    eventType: string,
    context: EventContext,
    options: EventOptions,
    config: MiniSIEMConfig
): Promise<void> {
    const event = buildEvent(eventType, context, options, config);

    // Console output
    const shouldConsole =
        config.consoleOutput ??
        ((config.environment || process.env.NODE_ENV) !== "production" ||
        event.severity === "CRITICAL" ||
        event.severity === "ERROR");

    if (shouldConsole) {
        writeToConsole(event);
    }

    // GCP Cloud Logging
    const gcpReady = await initializeGCP(config);
    if (gcpReady) {
        await writeToCloudLogging(event, config);

        // Create SCC finding for critical/error security events that were blocked
        const isSecurityEvent = eventType.startsWith("security.");
        if (
            isSecurityEvent &&
            (event.severity === "CRITICAL" || event.severity === "ERROR") &&
            event.blocked
        ) {
            await writeSCCFinding(event, config);
        }
    }
}

/**
 * Check GCP connectivity status.
 */
export async function checkHealth(
    config: MiniSIEMConfig
): Promise<{ cloudLogging: boolean; securityCenter: boolean }> {
    await initializeGCP(config);
    return {
        cloudLogging: loggingClient !== null,
        securityCenter: sccClient !== null,
    };
}

/**
 * Reset GCP state (useful for testing).
 */
export function resetGCPState(): void {
    loggingClient = null;
    sccClient = null;
    gcpInitialized = false;
    gcpAvailable = false;
}
