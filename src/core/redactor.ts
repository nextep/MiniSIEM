/**
 * MiniSIEM — PII Redactor
 *
 * Scrubs sensitive data from event payloads before they hit Cloud Logging.
 * Extracted from AI_mainsite's auditLog.ts redactSensitiveData().
 *
 * This ensures passwords, tokens, API keys, and PII never make it
 * into your log stream — even if a developer accidentally includes them.
 */

// ============================================================================
// Default Sensitive Keys
// ============================================================================

/**
 * Keys that are automatically redacted from event payloads.
 * Case-insensitive partial matching — if a key *contains* any of these
 * strings, the value is replaced with "[REDACTED]".
 */
const DEFAULT_SENSITIVE_KEYS = [
    "password",
    "passwd",
    "secret",
    "token",
    "accesstoken",
    "refreshtoken",
    "apikey",
    "api_key",
    "authorization",
    "cookie",
    "session",
    "ssn",
    "creditcard",
    "credit_card",
    "cardnumber",
    "card_number",
    "cvv",
    "privatekey",
    "private_key",
];

// ============================================================================
// Redaction
// ============================================================================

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
export function redactSensitiveData(
    data: Record<string, unknown>,
    extraSensitiveKeys: string[] = []
): Record<string, unknown> {
    const allSensitive = [...DEFAULT_SENSITIVE_KEYS, ...extraSensitiveKeys];
    return redactRecursive(data, allSensitive);
}

function redactRecursive(
    data: Record<string, unknown>,
    sensitiveKeys: string[]
): Record<string, unknown> {
    const result: Record<string, unknown> = {};

    for (const key in data) {
        if (!Object.prototype.hasOwnProperty.call(data, key)) continue;

        const value = data[key];
        const keyLower = key.toLowerCase();

        // Check if this key matches any sensitive pattern
        const isSensitive = sensitiveKeys.some((sensitive) =>
            keyLower.includes(sensitive.toLowerCase())
        );

        if (isSensitive) {
            result[key] = "[REDACTED]";
        } else if (
            value !== null &&
            typeof value === "object" &&
            !Array.isArray(value)
        ) {
            // Recurse into nested objects
            result[key] = redactRecursive(
                value as Record<string, unknown>,
                sensitiveKeys
            );
        } else if (Array.isArray(value)) {
            // Recurse into arrays of objects
            result[key] = value.map((item) =>
                item !== null && typeof item === "object" && !Array.isArray(item)
                    ? redactRecursive(
                          item as Record<string, unknown>,
                          sensitiveKeys
                      )
                    : item
            );
        } else {
            result[key] = value;
        }
    }

    return result;
}
