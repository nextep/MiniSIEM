/**
 * MiniSIEM — Express Example
 *
 * A minimal Express app demonstrating MiniSIEM integration.
 * Run: npx tsx examples/express-basic/index.ts
 *
 * This example shows:
 * 1. Initializing MiniSIEM
 * 2. Using the Express middleware (auto-context on every request)
 * 3. Firing security alerts on bad input
 * 4. Firing audit events on login
 * 5. Firing custom business events
 */

import express from "express";
import { MiniSIEM } from "../../src/index.js";
import { miniSIEMMiddleware } from "../../src/helpers/express.js";

const app = express();
app.use(express.json());

// ─── Step 1: Initialize MiniSIEM ─────────────────────────────
const siem = MiniSIEM.init({
    // These can also come from env vars:
    //   GCP_PROJECT_ID, GCP_LOG_NAME, SERVICE_NAME
    gcpProjectId: process.env.GCP_PROJECT_ID,
    gcpLogName: "example-app-security",
    serviceName: "express-example",
});

// ─── Step 2: Add middleware ──────────────────────────────────
// This attaches req.siem.alert() and req.siem.audit() to every request
app.use(miniSIEMMiddleware(siem));

// ─── Routes ──────────────────────────────────────────────────

// Example: Login endpoint with audit events
app.post("/login", (req, res) => {
    const { username, password } = req.body;

    // Fake auth check
    if (username === "admin" && password === "admin123") {
        // Audit: successful login
        req.siem.audit("audit.login_success", {
            userId: "user_001",
            additionalData: { method: "password" },
        });
        return res.json({ message: "Welcome!", token: "fake-jwt" });
    }

    // Audit: failed login
    req.siem.audit("audit.login_failure", {
        additionalData: { username, reason: "invalid_credentials" },
    });
    return res.status(401).json({ error: "Invalid credentials" });
});

// Example: Input validation with security alerts
app.post("/search", (req, res) => {
    const { query } = req.body;

    // Check for SQL injection patterns
    if (query && /'.*OR.*'.*=.*'/i.test(query)) {
        // Alert: SQL injection attempt
        req.siem.alert("security.sql_injection", {
            blocked: true,
            attackType: "sql_injection",
            matchedPattern: "' OR '1'='1",
            additionalData: { rawQuery: query },
        });
        return res.status(403).json({ error: "Forbidden" });
    }

    // Check for XSS
    if (query && /<script/i.test(query)) {
        // Alert: XSS attempt
        req.siem.alert("security.xss_attempt", {
            blocked: true,
            attackType: "xss",
            matchedPattern: "<script>",
        });
        return res.status(403).json({ error: "Forbidden" });
    }

    return res.json({ results: [`Result for: ${query}`] });
});

// Example: Business logic event
app.post("/transfer", (req, res) => {
    const { amount, toAccount } = req.body;

    if (amount > 10000) {
        // Track: high-value transaction
        req.siem.alert("custom.high_value_transfer", {
            severity: "WARNING",
            userId: "user_001",
            additionalData: { amount, toAccount, currency: "USD" },
        });
    }

    return res.json({ status: "Transfer initiated" });
});

// Example: Rate limiting
const requestCounts = new Map<string, number>();
app.use("/api", (req, res, next) => {
    const ip = req.ip || "unknown";
    const count = (requestCounts.get(ip) || 0) + 1;
    requestCounts.set(ip, count);

    if (count > 100) {
        // Alert: rate limit exceeded
        req.siem.alert("security.rate_limit_exceeded", {
            blocked: true,
            additionalData: { requestCount: count, window: "1min" },
        });
        return res.status(429).json({ error: "Too many requests" });
    }

    next();
});

// ─── Start ───────────────────────────────────────────────────
const PORT = 3333;
app.listen(PORT, () => {
    console.log(`\n  Example app running on http://localhost:${PORT}`);
    console.log(`  Try: curl -X POST http://localhost:${PORT}/login -H "Content-Type: application/json" -d '{"username":"admin","password":"wrong"}'\n`);
});
