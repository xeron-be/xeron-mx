import { beforeEach, describe, expect, it } from "vitest";
import { usageCSVURL, type Status, type UsageReport } from "../src/api";
import { eventLabel, eventTone } from "../src/format";
import { setLang, t } from "../src/i18n";
import { queueBreakdown } from "../src/pages/Dashboard";
import { flushSummary } from "../src/pages/DomainAccess";
import { describeEvent } from "../src/pages/Events";
import { usageTotals } from "../src/pages/Usage";

beforeEach(() => setLang("en"));

function status(pending: number, quarantined?: number): Status {
    return {
        queue: { pending, pending_bytes: 0, total: pending, pending_quarantined: quarantined },
    } as unknown as Status;
}

describe("the dashboard's stuck banner", () => {
    it("does not count quarantined mail as stuck", () => {
        expect(queueBreakdown(status(3, 3))).toEqual({ stuck: 0, inQuarantine: 3 });
        expect(queueBreakdown(status(5, 2))).toEqual({ stuck: 3, inQuarantine: 2 });
    });

    it("still works against a server that does not send the count", () => {
        expect(queueBreakdown(status(4))).toEqual({ stuck: 4, inQuarantine: 0 });
    });
});

describe("usage", () => {
    const day = (received: number, failed = 0, expired = 0) => ({
        day: "2026-12-16", received, received_bytes: received * 1000, delivered: received - failed - expired,
        failed, expired, sent: 0, peak_held: received, outage_seconds: 0,
    });

    it("adds up every domain", () => {
        const report: UsageReport = {
            from: "2026-12-01", to: "2026-12-16",
            domains: [
                { id: 1, name: "a.example", totals: day(10, 1), days: [] },
                { id: 2, name: "b.example", totals: day(5, 0, 2), days: [] },
            ],
        };
        expect(usageTotals(report)).toEqual({ received: 15, bytes: 15000, delivered: 12, lost: 3 });
    });

    it("builds export links for a window or a month", () => {
        expect(usageCSVURL({ days: 30 })).toBe("/api/v1/usage?days=30&format=csv");
        expect(usageCSVURL({ month: "2026-11" }, 7)).toBe("/api/v1/domains/7/usage?month=2026-11&format=csv");
    });
});

describe("flush", () => {
    it("says what happened", () => {
        expect(flushSummary({ domain: "a.example", primary_up: true, pulled_forward: 4, pending: 4 }, t))
            .toBe("The primary answers: 4 message(s) sent for delivery now, 4 still queued.");
        expect(flushSummary({ domain: "a.example", primary_up: false, pulled_forward: 0, pending: 9 }, t))
            .toBe("The primary still does not answer, so its 9 message(s) stay queued.");
    });
});

describe("new timeline entries", () => {
    it("describes an emergency read", () => {
        expect(
            describeEvent({
                id: 1, type: "emergency_access", created_at: "2026-12-16T10:00:00Z", domain_name: "a.example",
                data: { domain: "a.example", recipient: "ceo@a.example", action: "download", attachment: "plan.pdf", ip: "198.51.100.7" },
            }),
        ).toBe("a.example · attachment downloaded for ceo@a.example · plan.pdf · from 198.51.100.7");
        expect(eventTone("emergency_access")).toBe("warn");
    });

    it("describes a takeover and a hand-back", () => {
        expect(
            describeEvent({
                id: 2, type: "replicas_taken_over", created_at: "2026-12-16T10:00:00Z",
                data: { origin: "mx1", messages: 12 },
            }),
        ).toBe("12 message(s) of mx1");
        expect(
            describeEvent({
                id: 3, type: "mail_handed_over", created_at: "2026-12-16T10:00:00Z",
                data: { node: "mx2", messages: 12 },
            }),
        ).toBe("12 message(s) already delivered by mx2");
        expect(eventLabel("replicas_taken_over")).toBe("Took over a silent node's mail");
    });

    it("describes a flush through the URL", () => {
        expect(
            describeEvent({
                id: 4, type: "domain_flushed", created_at: "2026-12-16T10:00:00Z", domain_name: "a.example",
                data: { domain: "a.example", primary_up: true, pulled_forward: 3, via: "flush_url", ip: "203.0.113.9" },
            }),
        ).toBe("a.example · primary up, 3 message(s) pulled forward · through the flush URL · from 203.0.113.9");
    });

    it("is translated", () => {
        setLang("fr");
        expect(eventLabel("emergency_access")).toBe("Lecture de secours");
    });
});
