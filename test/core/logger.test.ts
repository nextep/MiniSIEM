import { describe, it, expect, vi, beforeEach } from "vitest";
import { sendEvent, resetGCPState } from "../../src/core/logger.js";
import type { EventContext, MiniSIEMConfig } from "../../src/core/events.js";

// Mock console.log, error, warn
const consoleLogSpy = vi.spyOn(console, "log").mockImplementation(() => {});
const consoleWarnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
const consoleErrorSpy = vi.spyOn(console, "error").mockImplementation(() => {});

describe("logger.ts (sendEvent)", () => {
    beforeEach(() => {
        vi.clearAllMocks();
        resetGCPState();
    });

    const ctx: EventContext = { ipAddress: "127.0.0.1" };
    const config: MiniSIEMConfig = { serviceName: "test-service", consoleOutput: true };

    it("falls back to console when logging", async () => {
        await sendEvent("audit.login", ctx, {}, config);
        
        const logCall = consoleLogSpy.mock.calls.find(c => typeof c[0] === 'string' && c[0].includes("[MiniSIEM Event]"));
        expect(logCall).toBeDefined();
        expect(logCall![1]).toContain("audit.login");
    });

    it("redacts sensitive data in additionalData", async () => {
        await sendEvent("audit.category", ctx, {
            additionalData: { password: "secret_password", username: "admin" }
        }, config);

        const logCall = consoleLogSpy.mock.calls.find(c => typeof c[0] === 'string' && c[0].includes("[MiniSIEM Event]"));
        expect(logCall).toBeDefined();
        expect(logCall![1]).toContain("[REDACTED]");
        expect(logCall![1]).not.toContain("secret_password");
        expect(logCall![1]).toContain("admin");
    });

    it("logs alerts with elevated severity", async () => {
        await sendEvent("security.xss_attempt", ctx, { blocked: true }, config);
        
        const logCall = consoleWarnSpy.mock.calls.find(c => typeof c[0] === 'string' && c[0].includes("[MiniSIEM Event]"));
        expect(logCall).toBeDefined();
        expect(logCall![1]).toContain("ERROR"); // mapped severity for xss_attempt
    });
});

