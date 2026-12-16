import { beforeEach, describe, expect, it } from "vitest";
import { availabilityTone, duration, percentDown } from "../src/pages/DomainExtras";
import { describeEvent } from "../src/pages/Events";
import { eventLabel, eventTone } from "../src/format";
import { fromBase64url, toBase64url } from "../src/webauthn";
import { setLang } from "../src/i18n";

beforeEach(() => setLang("en"));

describe("durations and availability", () => {
    it.each([
        [42, "42s"],
        [60, "1m"],
        [3599, "59m"],
        [3600, "1h"],
        [5400, "1h 30m"],
        [3 * 86400 + 7200, "3d 2h"],
    ])("%d seconds is %s", (s, want) => {
        expect(duration(s)).toBe(want);
    });

    it("never rounds an outage up to 100 %", () => {
        expect(percentDown(99.99876, 2)).toBe("99.99");
        expect(percentDown(100, 2)).toBe("100.00");
    });

    it("colours availability", () => {
        expect(availabilityTone(100)).toBe("ok");
        expect(availabilityTone(99.95)).toBe("ok");
        expect(availabilityTone(99.5)).toBe("warn");
        expect(availabilityTone(97)).toBe("bad");
    });
});

describe("base64url", () => {
    it("round-trips any bytes without padding", () => {
        const bytes = new Uint8Array([0, 1, 250, 251, 252, 253, 254, 255, 62, 63]);
        const encoded = toBase64url(bytes.buffer);
        expect(encoded).not.toMatch(/[+/=]/);
        expect(new Uint8Array(fromBase64url(encoded))).toEqual(bytes);
    });

    it("reads what the server sends", () => {
        expect(new TextDecoder().decode(fromBase64url("aGVsbG8"))).toBe("hello");
    });
});

describe("new timeline entries", () => {
    it("summarises an outage report", () => {
        expect(
            describeEvent({
                id: 1, type: "outage_report", created_at: "2026-12-16T10:00:00Z", domain_name: "client.example",
                data: { domain: "client.example", duration_seconds: 2520, held: 17, delivered: 17, pending: 0 },
            }),
        ).toBe("client.example · down for 42m · 17 held, 17 delivered");
        expect(eventLabel("outage_report")).toBe("Outage report");
        expect(eventTone("outage_report")).toBe("ok");
    });

    it("summarises a bulk action and a sync", () => {
        expect(
            describeEvent({
                id: 2, type: "admin_bulk_action", created_at: "2026-12-16T10:00:00Z", user: "admin@x.example",
                data: { action: "delete", messages: 12, skipped: 0 },
            }),
        ).toBe("delete on 12 message(s) · by admin@x.example");
        expect(
            describeEvent({
                id: 3, type: "recipients_synced", created_at: "2026-12-16T10:00:00Z",
                data: { domain: "client.example", count: 40, added: 2, removed: 1 },
            }),
        ).toBe("client.example · 40 addresses (+2 −1)");
        expect(eventTone("recipients_sync_failed")).toBe("warn");
    });
});
