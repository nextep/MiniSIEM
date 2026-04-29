import { describe, it, expect, vi } from "vitest";
import { fromRequest, miniSIEMMiddleware } from "../../src/helpers/express.js";
import { MiniSIEM } from "../../src/index.js";

describe("Express Helper", () => {
    describe("fromRequest", () => {
        it("extracts basic context", () => {
            const req = {
                ip: "192.168.1.1",
                headers: { "user-agent": "test-agent" },
                path: "/api/test",
                method: "GET",
            } as any;

            const context = fromRequest(req);

            expect(context).toMatchObject({
                ipAddress: "192.168.1.1",
                userAgent: "test-agent",
                requestPath: "/api/test",
                requestMethod: "GET",
            });
        });

        it("handles x-forwarded-for header", () => {
            const req = {
                headers: { "x-forwarded-for": "10.0.0.1, 10.0.0.2" },
            } as any;

            const context = fromRequest(req);
            expect(context.ipAddress).toBe("10.0.0.1");
        });

        it("serializes body and query", () => {
            const req = {
                headers: {},
                body: { key: "value" },
                query: { search: "test" },
            } as any;

            const context = fromRequest(req);
            expect(context.requestPayload).toBe('{"key":"value"}');
            expect(context.requestQuery).toBe('{"search":"test"}');
        });

        it("extracts userId from common fields", () => {
            const req = {
                headers: {},
                user: { id: "user_123" },
            } as any;

            const context = fromRequest(req);
            expect(context.userId).toBe("user_123");
        });
    });

    describe("miniSIEMMiddleware", () => {
        it("attaches siem object to request", () => {
            const siem = {
                alert: vi.fn(),
                audit: vi.fn(),
            } as unknown as MiniSIEM;

            const req = { headers: {} } as any;
            const next = vi.fn();

            const middleware = miniSIEMMiddleware(siem);
            middleware(req, {} as any, next);

            expect(req.siem).toBeDefined();
            expect(typeof req.siem.alert).toBe("function");
            expect(typeof req.siem.audit).toBe("function");
            expect(next).toHaveBeenCalled();

            // Test calling the injected function
            req.siem.alert("test.event", { blocked: true });
            expect(siem.alert).toHaveBeenCalledWith(
                "test.event",
                { blocked: true },
                req.siem.context
            );
        });
    });
});
