/**
 * MiniSIEM — Standalone Script Example
 *
 * Demonstrates using MiniSIEM without Express — perfect for:
 * - Batch jobs
 * - Cron tasks
 * - CLI tools
 * - Serverless functions
 *
 * Run: npx tsx examples/standalone-script/detect.ts
 */

import { MiniSIEM } from "../../src/index.js";

// Initialize
const siem = MiniSIEM.init({
    serviceName: "batch-processor",
    gcpLogName: "batch-security",
});

// ─── Simulate batch processing ──────────────────────────────

async function processBatch() {
    console.log("Starting batch processing...\n");

    // Simulate processing items
    const items = [
        { id: 1, email: "alice@example.com", amount: 500 },
        { id: 2, email: "bob@example.com", amount: 15000 },      // High value!
        { id: 3, email: "'; DROP TABLE users;--", amount: 100 },  // SQL injection!
        { id: 4, email: "carol@example.com", amount: 200 },
        { id: 5, email: "<script>alert('xss')</script>", amount: 50 }, // XSS!
    ];

    for (const item of items) {
        console.log(`Processing item ${item.id}: ${item.email}`);

        // Check for suspicious email patterns
        if (item.email.includes("DROP") || item.email.includes("DELETE")) {
            await siem.alert("security.sql_injection", {
                blocked: true,
                attackType: "sql_injection",
                matchedPattern: "DROP TABLE",
                userId: `batch-item-${item.id}`,
                additionalData: {
                    itemId: item.id,
                    suspiciousField: "email",
                    rawValue: item.email,
                },
            });
            console.log(`  [BLOCKED] SQL injection detected in item ${item.id}`);
            continue;
        }

        if (item.email.includes("<script")) {
            await siem.alert("security.xss_attempt", {
                blocked: true,
                attackType: "xss",
                matchedPattern: "<script>",
                userId: `batch-item-${item.id}`,
                additionalData: {
                    itemId: item.id,
                    suspiciousField: "email",
                },
            });
            console.log(`  [BLOCKED] XSS detected in item ${item.id}`);
            continue;
        }

        // Check for high-value transactions
        if (item.amount > 10000) {
            await siem.track("custom.high_value_transaction", {
                severity: "WARNING",
                userId: item.email,
                additionalData: {
                    itemId: item.id,
                    amount: item.amount,
                    currency: "USD",
                },
            });
            console.log(`  [FLAGGED] High-value transaction ($${item.amount})`);
        }

        // Normal processing audit
        await siem.audit("audit.document_created", {
            userId: item.email,
            additionalData: { itemId: item.id, amount: item.amount },
        });
        console.log(`  [SUCCESS] Processed successfully`);
    }

    console.log("\nBatch processing complete!");
    console.log("Check Google Cloud Logging or run the Console to see events.\n");
}

processBatch().catch(console.error);
