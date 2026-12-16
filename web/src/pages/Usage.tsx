import { useState } from "react";
import { api, usageCSVURL, type UsageReport, type UsageWindow } from "../api";
import { bytes } from "../format";
import { Alert, Card, PageHead, Stat } from "../components/ui";
import { useAsync } from "../useAsync";
import { useT } from "../i18n";
import { UsageTable, UsageWindowPicker } from "./DomainAccess";

export function usageTotals(report: UsageReport) {
    return report.domains.reduce(
        (acc, d) => ({
            received: acc.received + d.totals.received,
            bytes: acc.bytes + d.totals.received_bytes,
            delivered: acc.delivered + d.totals.delivered,
            lost: acc.lost + d.totals.failed + d.totals.expired,
        }),
        { received: 0, bytes: 0, delivered: 0, lost: 0 },
    );
}

export function Usage({ refreshKey }: { refreshKey: number }) {
    const t = useT();
    const [win, setWin] = useState<UsageWindow>({ days: 30 });
    const report = useAsync<UsageReport>(() => api.usage(win), [refreshKey, JSON.stringify(win)]);
    const sum = report.data ? usageTotals(report.data) : null;

    return (
        <>
            <PageHead
                title={t("pa.usagePage")}
                subtitle={t("pa.usageSubtitle")}
                actions={
                    <>
                        <UsageWindowPicker value={win} onChange={setWin} />
                        <a className="btn-sm" href={usageCSVURL(win)} download>
                            {t("pa.usageExport")}
                        </a>
                    </>
                }
            />
            {report.error && <Alert>{report.error}</Alert>}
            {sum && (
                <div className="grid" style={{ marginBottom: "1.5rem" }}>
                    <Stat label={t("pa.usageReceived")} value={sum.received} note={bytes(sum.bytes)} />
                    <Stat label={t("pa.usageDelivered")} value={sum.delivered} />
                    <Stat label={t("pa.usageLost")} value={sum.lost} />
                </div>
            )}
            {report.data && (
                <Card>
                    <UsageTable report={report.data} perDay={false} />
                </Card>
            )}
        </>
    );
}
