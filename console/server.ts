/**
 * MiniSIEM Console — Standalone Log Viewer Server
 *
 * A self-contained Express server that reads events from Google Cloud Logging
 * and serves a web-based log viewer UI.
 *
 * Extracted from AI_Admin_Site's admin-server/src/routes/logging.ts
 * and admin-server/src/services/logging.ts.
 *
 * Start with: npm run dev:console
 * Then open: http://localhost:4000
 */

import express from "express";
import path from "path";
import { fileURLToPath } from "url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// ============================================================================
// Configuration
// ============================================================================

const PORT = parseInt(process.env.CONSOLE_PORT || "4000", 10);
const GCP_PROJECT_ID = process.env.GCP_PROJECT_ID || "";

// ============================================================================
// GCP Logging Client (Reader)
// ============================================================================

interface LogEntry {
    timestamp: string;
    severity: string;
    textPayload?: string;
    jsonPayload?: Record<string, any>;
    resource?: { type: string; labels: Record<string, string> };
    logName: string;
    insertId: string;
}

interface GetLogsResponse {
    entries: LogEntry[];
    nextPageToken?: string;
}

let loggingClient: any = null;

async function initLoggingReader(): Promise<boolean> {
    if (loggingClient) return true;

    if (!GCP_PROJECT_ID) {
        console.warn("[Console] GCP_PROJECT_ID not set — cannot read logs");
        return false;
    }

    try {
        const { Logging } = await import("@google-cloud/logging");
        const options: any = { projectId: GCP_PROJECT_ID };

        if (
            process.env.GCP_SERVICE_ACCOUNT_CLIENT_EMAIL &&
            process.env.GCP_SERVICE_ACCOUNT_PRIVATE_KEY
        ) {
            options.credentials = {
                client_email: process.env.GCP_SERVICE_ACCOUNT_CLIENT_EMAIL,
                private_key:
                    process.env.GCP_SERVICE_ACCOUNT_PRIVATE_KEY.replace(
                        /\\n/g,
                        "\n"
                    ),
            };
        }

        loggingClient = new Logging(options);
        console.log("[Console] [SUCCESS] Google Cloud Logging reader initialized");
        return true;
    } catch (error) {
        console.error("[Console] Failed to initialize logging reader:", error);
        return false;
    }
}

/**
 * Recursively normalize Protobuf Struct fields.
 * Extracted from AI_Admin_Site's LoggingService.
 */
function normalizePayload(payload: any): any {
    if (!payload || typeof payload !== "object") return payload;

    if (payload.fields && typeof payload.fields === "object") {
        const normalized: Record<string, any> = {};
        for (const [key, value] of Object.entries(
            payload.fields as Record<string, any>
        )) {
            normalized[key] = normalizePayload(value);
        }
        return normalized;
    }

    if (
        payload.kind &&
        Object.keys(payload).length === 2
    ) {
        if (payload.stringValue !== undefined) return payload.stringValue;
        if (payload.boolValue !== undefined) return payload.boolValue;
        if (payload.numberValue !== undefined) return payload.numberValue;
        if (payload.structValue !== undefined)
            return normalizePayload(payload.structValue);
        if (payload.listValue !== undefined)
            return normalizePayload(payload.listValue);
    }

    if (payload.values && Array.isArray(payload.values)) {
        return payload.values.map(normalizePayload);
    }

    if (Array.isArray(payload)) {
        return payload.map(normalizePayload);
    }

    const result: Record<string, any> = {};
    for (const [key, value] of Object.entries(payload)) {
        result[key] = normalizePayload(value);
    }
    return result;
}

async function getLogs(options: {
    filter?: string;
    pageSize?: number;
    pageToken?: string;
}): Promise<GetLogsResponse> {
    if (!loggingClient) {
        return { entries: [] };
    }

    try {
        const [entries, nextQuery] = await loggingClient.getEntries({
            filter: options.filter,
            pageSize: options.pageSize || 50,
            pageToken: options.pageToken,
            orderBy: "timestamp desc",
            resourceNames: [`projects/${GCP_PROJECT_ID}`],
        });

        const mapped: LogEntry[] = entries.map((entry: any) => {
            const dataIsObject =
                typeof entry.data === "object" && entry.data !== null;
            let rawPayload = entry.metadata.jsonPayload
                ? (entry.metadata.jsonPayload as Record<string, any>)
                : dataIsObject
                  ? (entry.data as Record<string, any>)
                  : undefined;

            if (rawPayload && rawPayload.fields) {
                rawPayload = normalizePayload(rawPayload);
            }

            return {
                timestamp:
                    entry.metadata.timestamp?.toString() ||
                    new Date().toISOString(),
                severity:
                    (entry.metadata.severity as string) || "DEFAULT",
                textPayload: !dataIsObject
                    ? (entry.data as string)
                    : undefined,
                jsonPayload: rawPayload,
                resource: entry.metadata.resource
                    ? {
                          type:
                              entry.metadata.resource.type || "unknown",
                          labels: entry.metadata.resource.labels || {},
                      }
                    : undefined,
                logName: entry.metadata.logName || "unknown",
                insertId: entry.metadata.insertId || "unknown",
            };
        });

        return {
            entries: mapped,
            nextPageToken: nextQuery?.pageToken || undefined,
        };
    } catch (error) {
        console.error("[Console] Error fetching logs:", error);
        throw error;
    }
}

// ============================================================================
// Input Sanitization
// ============================================================================

function sanitizeLogTextFilter(input: string): string {
    return input.replace(/[^\w\s\-./:@]/g, "").slice(0, 200);
}

// ============================================================================
// Express App
// ============================================================================

const app = express();

// Serve static client files
app.use(express.static(path.join(__dirname, "client")));

// API: Fetch logs
app.get("/api/logs", async (req, res) => {
    try {
        const severity = (req.query.severity as string) || undefined;
        const textFilter = (req.query.filter as string) || undefined;
        const page = (req.query.page as string) || undefined;
        const limit = parseInt((req.query.limit as string) || "50", 10);

        const filters: string[] = [];

        if (severity && severity !== "DEFAULT") {
            filters.push(`severity >= "${severity}"`);
        }

        if (textFilter) {
            const safe = sanitizeLogTextFilter(textFilter);
            if (!safe.trim()) {
                return res.status(400).json({ message: "Invalid filter" });
            }
            filters.push(
                `(textPayload:"${safe}" OR jsonPayload:"${safe}")`
            );
        }

        const filterString = filters.join(" AND ");

        const result = await getLogs({
            filter: filterString,
            pageSize: limit,
            pageToken: page,
        });

        res.json(result);
    } catch (error) {
        console.error("[Console] API error:", error);
        res.status(500).json({ message: "Failed to fetch logs" });
    }
});

// API: Health check
app.get("/api/health", async (_req, res) => {
    const hasClient = loggingClient !== null;
    res.json({
        status: hasClient ? "connected" : "disconnected",
        gcpProjectId: GCP_PROJECT_ID || "(not set)",
    });
});

// Catch-all: serve index.html for SPA routing
app.get("*path", (_req, res) => {
    res.sendFile(path.join(__dirname, "client", "index.html"));
});

// ============================================================================
// Start
// ============================================================================

async function start() {
    await initLoggingReader();

    app.listen(PORT, () => {
        console.log(`\n  ┌─────────────────────────────────────────┐`);
        console.log(`  │                                         │`);
        console.log(`  │   [SEC] MiniSIEM Console                │`);
        console.log(`  │   http://localhost:${PORT}                │`);
        console.log(`  │                                         │`);
        console.log(`  └─────────────────────────────────────────┘\n`);
    });
}

start().catch(console.error);
