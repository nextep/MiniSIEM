import { describe, it, expect, vi, beforeEach } from "vitest";
import { MiniSIEM } from "../src/index.js";
import { sendEvent } from "../src/core/logger.js";

// Mock the logger to prevent actual logging during tests
vi.mock("../src/core/logger.js", () => {
    return {
        sendEvent: vi.fn().mockResolvedValue(undefined),
        checkHealth: vi.fn().mockResolvedValue({ cloudLogging: true, securityCenter: false }),
        resetGCPState: vi.fn(),
    };
});

// Mock console.log
vi.spyOn(console, "log").mockImplementation(() => {});

describe("MiniSIEM (Facade)", () => {
    beforeEach(() => {
        vi.clearAllMocks();
    });

    it("initializes an instance", () => {
        const instance = MiniSIEM.init({ serviceName: "test-service" });
        expect(instance).toBeInstanceOf(MiniSIEM);
    });

    it("delegates methods to sendEvent", async () => {
        const siem = MiniSIEM.init({ serviceName: "test-service" });

        await siem.alert("test.alert");
        expect(sendEvent).toHaveBeenCalledWith("test.alert", expect.any(Object), {}, expect.any(Object));

        await siem.audit("test.audit");
        expect(sendEvent).toHaveBeenCalledWith("test.audit", expect.any(Object), {}, expect.any(Object));

        await siem.track("test.track");
        expect(sendEvent).toHaveBeenCalledWith("test.track", expect.any(Object), {}, expect.any(Object));
    });
});
