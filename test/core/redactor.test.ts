import { describe, it, expect } from "vitest";
import { redactSensitiveData } from "../../src/core/redactor.js";

describe("redactSensitiveData", () => {
    it("redacts default sensitive keys", () => {
        const payload = {
            username: "user1",
            password: "supersecretpassword",
            apiKey: "12345-abcde",
            normalField: "hello",
        };

        const result = redactSensitiveData(payload);

        expect(result).toEqual({
            username: "user1",
            password: "[REDACTED]",
            apiKey: "[REDACTED]",
            normalField: "hello",
        });
    });

    it("redacts custom sensitive keys", () => {
        const payload = {
            customSecretField: "hide_me",
            visibleField: "show_me",
        };

        const result = redactSensitiveData(payload, ["customSecret"]);

        expect(result).toEqual({
            customSecretField: "[REDACTED]",
            visibleField: "show_me",
        });
    });

    it("redacts nested objects", () => {
        const payload = {
            user: {
                name: "John",
                creditCard: "1111-2222-3333-4444",
            },
            metadata: {
                token: "abcd",
                nested: {
                    private_key: "my_key",
                },
            },
        };

        const result = redactSensitiveData(payload);

        expect(result).toEqual({
            user: {
                name: "John",
                creditCard: "[REDACTED]",
            },
            metadata: {
                token: "[REDACTED]",
                nested: {
                    private_key: "[REDACTED]",
                },
            },
        });
    });

    it("redacts arrays of objects", () => {
        const payload = {
            users: [
                { id: 1, password: "pw1" },
                { id: 2, password: "pw2" },
            ],
            strings: ["password", "token"], // should not redact primitive arrays unless the key itself is sensitive
        };

        const result = redactSensitiveData(payload);

        expect(result).toEqual({
            users: [
                { id: 1, password: "[REDACTED]" },
                { id: 2, password: "[REDACTED]" },
            ],
            strings: ["password", "token"],
        });
    });

    it("handles nulls and arrays properly", () => {
        const payload = {
            nullField: null,
            arrayField: [1, 2, 3],
        };

        const result = redactSensitiveData(payload);

        expect(result).toEqual({
            nullField: null,
            arrayField: [1, 2, 3],
        });
    });

    it("does not mutate original object", () => {
        const payload = { password: "123" };
        redactSensitiveData(payload);
        expect(payload.password).toBe("123");
    });
});
