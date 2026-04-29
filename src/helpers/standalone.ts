/**
 * MiniSIEM — Standalone Helper
 *
 * For non-Express environments: scripts, cron jobs, serverless functions,
 * CLI tools, or any Node.js code that doesn't use Express.
 *
 * ```ts
 * import { MiniSIEM } from "minisiem";
 *
 * const siem = MiniSIEM.init({ ... });
 *
 * // In a batch job:
 * siem.alert("custom.anomaly_detected", {
 *   ip: "10.0.0.1",
 *   userId: "batch-processor",
 *   additionalData: { anomalyScore: 0.95 }
 * });
 * ```
 */

import type { EventContext } from "../core/events.js";

/**
 * Build a minimal EventContext for non-HTTP scenarios.
 *
 * @param overrides - Values to set on the context
 * @returns EventContext ready for use with siem.alert() / siem.audit()
 *
 * @example
 * ```ts
 * const ctx = buildContext({
 *   ipAddress: "10.0.0.1",
 *   userId: "cron-job",
 *   requestPath: "/batch/process-payments"
 * });
 * siem.alert("custom.anomaly", {}, ctx);
 * ```
 */
export function buildContext(
    overrides: Partial<EventContext> = {}
): EventContext {
    return {
        ipAddress: overrides.ipAddress || "system",
        userAgent: overrides.userAgent || `MiniSIEM/${process.version}`,
        requestPath: overrides.requestPath || "standalone",
        requestMethod: overrides.requestMethod || "INTERNAL",
        requestPayload: overrides.requestPayload,
        requestQuery: overrides.requestQuery,
        userId: overrides.userId || "system",
    };
}
