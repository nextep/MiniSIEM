/**
 * MiniSIEM — PII Redactor
 *
 * Scrubs sensitive data from event payloads before they hit Cloud Logging.
 * Extracted from AI_mainsite's auditLog.ts redactSensitiveData().
 *
 * This ensures passwords, tokens, API keys, and PII never make it
 * into your log stream — even if a developer accidentally includes them.
 */
/**
 * Redact sensitive data from a payload object.
 *
 * - Recursively walks nested objects
 * - Replaces values whose keys match sensitive patterns with "[REDACTED]"
 * - Returns a new object (does not mutate the original)
 *
 * @param data - The object to redact
 * @param extraSensitiveKeys - Additional keys to consider sensitive
 * @returns A new object with sensitive values replaced
 *
 * @example
 * ```ts
 * redactSensitiveData({ username: "alice", password: "s3cret" })
 * // → { username: "alice", password: "[REDACTED]" }
 * ```
 */
export declare function redactSensitiveData(data: Record<string, unknown>, extraSensitiveKeys?: string[]): Record<string, unknown>;
//# sourceMappingURL=redactor.d.ts.map