import { describe, it, expect } from "vitest";
import { getSeverity } from "../../src/core/categorizer.js";

describe("getSeverity", () => {
    it("maps exact known categories", () => {
        expect(getSeverity("security.sql_injection")).toBe("ERROR");
        expect(getSeverity("security.xss_attempt")).toBe("ERROR");
        expect(getSeverity("audit.login_success")).toBe("INFO");
        expect(getSeverity("audit.login_failure")).toBe("NOTICE");
    });

    it("maps prefixes correctly", () => {
        expect(getSeverity("security.unknown")).toBe("WARNING");
        expect(getSeverity("audit.unknown")).toBe("INFO");
    });

    it("returns INFO for unknown categories by default", () => {
        expect(getSeverity("unknown.category")).toBe("INFO");
        expect(getSeverity("random_string")).toBe("INFO");
        expect(getSeverity("")).toBe("INFO");
    });
});
