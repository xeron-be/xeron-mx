import { useEffect, useState, type FormEvent } from "react";
import {
    api,
    usageCSVURL,
    type Domain,
    type EmergencyAccess,
    type FlushResult,
    type FlushToken,
    type StatusPage,
    type UsageReport,
    type UsageWindow,
} from "../api";
import { absolute, bytes, relative } from "../format";
import { Alert, Pill } from "../components/ui";
import { useT } from "../i18n";
import { duration } from "./DomainExtras";

function message(err: unknown, fallback: string): string {
    return err instanceof Error ? err.message : fallback;
}

function CopyField({ value }: { value: string }) {
    const t = useT();
    const [copied, setCopied] = useState(false);
    return (
        <div className="row" style={{ gap: ".4rem", alignItems: "center" }}>
            <input readOnly value={value} className="mono" style={{ flex: 1 }} onFocus={(e) => e.target.select()} />
            <button
                type="button"
                className="btn-sm"
                onClick={() => {
                    navigator.clipboard?.writeText(value).then(() => setCopied(true));
                }}
            >
                {copied ? t("pa.copied") : t("pa.copy")}
            </button>
        </div>
    );
}

export function flushSummary(r: FlushResult, t: ReturnType<typeof useT>): string {
    if (!r.primary_up) return t("pa.flushDown", { n: String(r.pending ?? 0) });
    return t("pa.flushUp", { sent: String(r.pulled_forward), left: String(r.pending ?? 0) });
}

export function FlushSection({ domain, canFlush, canEdit }: { domain: Domain; canFlush: boolean; canEdit: boolean }) {
    const t = useT();
    const [token, setToken] = useState<FlushToken | null>(null);
    const [result, setResult] = useState<FlushResult | null>(null);
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState("");

    useEffect(() => {
        api.getFlushToken(domain.id).then(setToken).catch((err) => setError(message(err, t("common.somethingWrong"))));
    }, [domain.id]);

    async function act(fn: () => Promise<void>) {
        setBusy(true);
        setError("");
        try {
            await fn();
        } catch (err) {
            setError(message(err, t("common.somethingWrong")));
        } finally {
            setBusy(false);
        }
    }

    return (
        <div style={{ marginTop: "1rem" }}>
            <h3 style={{ margin: "0 0 .4rem" }}>{t("pa.flushTitle")}</h3>
            <p className="hint">{t("pa.flushHint")}</p>
            {error && <Alert>{error}</Alert>}
            {result && <Alert tone={result.primary_up ? "ok" : "warn"}>{flushSummary(result, t)}{result.last_error ? ` (${result.last_error})` : ""}</Alert>}
            {canFlush && (
                <button className="btn-sm" disabled={busy} onClick={() => act(async () => setResult(await api.flushDomain(domain.id)))}>
                    {busy ? t("pa.flushing") : t("pa.flushNow")}
                </button>
            )}
            <h4 style={{ margin: "1rem 0 .3rem" }}>{t("pa.flushURLTitle")}</h4>
            <p className="hint">{t("pa.flushURLHint")}</p>
            {token?.url && (
                <>
                    <Alert tone="ok">{t("pa.shownOnce")}</Alert>
                    <CopyField value={token.url} />
                    <pre className="mono" style={{ whiteSpace: "pre-wrap", margin: ".4rem 0" }}>{`curl -fsS -X POST ${token.url}`}</pre>
                </>
            )}
            {token && !token.url && (
                <p style={{ fontSize: ".9rem" }}>
                    {token.configured ? (
                        <>
                            <Pill tone="ok">{t("pa.flushURLOn", { prefix: token.prefix ?? "" })}</Pill>{" "}
                            {token.last_used_at
                                ? t("pa.lastUsed", { when: relative(token.last_used_at) })
                                : t("pa.neverUsed")}
                        </>
                    ) : (
                        <Pill tone="mute">{t("pa.flushURLOff")}</Pill>
                    )}
                </p>
            )}
            {canEdit && token && (
                <div className="row" style={{ gap: ".4rem" }}>
                    <button
                        className="btn-sm"
                        disabled={busy}
                        onClick={() => {
                            if (token.configured && !confirm(t("pa.flushURLReplace"))) return;
                            act(async () => setToken(await api.createFlushToken(domain.id)));
                        }}
                    >
                        {token.configured ? t("pa.newURL") : t("pa.createURL")}
                    </button>
                    {token.configured && (
                        <button
                            className="btn-sm btn-danger"
                            disabled={busy}
                            onClick={() => act(async () => setToken(await api.deleteFlushToken(domain.id)))}
                        >
                            {t("pa.removeURL")}
                        </button>
                    )}
                </div>
            )}
        </div>
    );
}

export function StatusPageSection({ domain, canEdit }: { domain: Domain; canEdit: boolean }) {
    const t = useT();
    const [page, setPage] = useState<StatusPage | null>(null);
    const [title, setTitle] = useState("");
    const [showCounts, setShowCounts] = useState(true);
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState("");
    const [saved, setSaved] = useState(false);

    function load(p: StatusPage) {
        setPage(p);
        setTitle(p.title ?? "");
        setShowCounts(p.show_counts ?? true);
    }

    useEffect(() => {
        api.getStatusPage(domain.id).then(load).catch((err) => setError(message(err, t("common.somethingWrong"))));
    }, [domain.id]);

    async function save(e: FormEvent, newLink = false) {
        e.preventDefault();
        setBusy(true);
        setError("");
        setSaved(false);
        try {
            load(await api.setStatusPage(domain.id, { title, show_counts: showCounts, new_link: newLink }));
            setSaved(true);
        } catch (err) {
            setError(message(err, t("common.somethingWrong")));
        } finally {
            setBusy(false);
        }
    }

    async function remove() {
        if (!confirm(t("pa.statusRemoveConfirm"))) return;
        setBusy(true);
        try {
            load(await api.deleteStatusPage(domain.id));
        } catch (err) {
            setError(message(err, t("common.somethingWrong")));
        } finally {
            setBusy(false);
        }
    }

    return (
        <div style={{ marginTop: "1rem" }}>
            <h3 style={{ margin: "0 0 .4rem" }}>{t("pa.statusTitle")}</h3>
            <p className="hint">{t("pa.statusHint")}</p>
            {error && <Alert>{error}</Alert>}
            {page?.enabled && page.url && (
                <div style={{ marginBottom: ".6rem" }}>
                    <CopyField value={page.url} />
                    <a href={page.path} target="_blank" rel="noreferrer" style={{ fontSize: ".85rem" }}>
                        {t("pa.statusOpen")}
                    </a>
                </div>
            )}
            {page && !page.enabled && <p><Pill tone="mute">{t("pa.statusOff")}</Pill></p>}
            {canEdit && page && (
                <form onSubmit={(e) => save(e)} className="stack">
                    <div className="field">
                        <label htmlFor={`sp-title-${domain.id}`}>{t("pa.statusPageTitle")}</label>
                        <input
                            id={`sp-title-${domain.id}`}
                            value={title}
                            maxLength={80}
                            placeholder={domain.name}
                            onChange={(e) => setTitle(e.target.value)}
                        />
                    </div>
                    <div className="field">
                        <label className="row" style={{ alignItems: "center", gap: ".4rem" }}>
                            <input type="checkbox" checked={showCounts} onChange={(e) => setShowCounts(e.target.checked)} style={{ width: "auto" }} />
                            {t("pa.statusShowCounts")}
                        </label>
                    </div>
                    <div className="row" style={{ gap: ".4rem" }}>
                        <button type="submit" className="btn-sm" disabled={busy}>
                            {page.enabled ? t("common.save") : t("pa.statusPublish")}
                        </button>
                        {page.enabled && (
                            <>
                                <button type="button" className="btn-sm" disabled={busy} onClick={(e) => save(e, true)}>
                                    {t("pa.statusNewLink")}
                                </button>
                                <button type="button" className="btn-sm btn-danger" disabled={busy} onClick={remove}>
                                    {t("pa.statusRemove")}
                                </button>
                            </>
                        )}
                        {saved && <span className="hint">{t("dx.saved")}</span>}
                    </div>
                </form>
            )}
        </div>
    );
}

export function EmergencySection({ domain, canEdit }: { domain: Domain; canEdit: boolean }) {
    const t = useT();
    const [data, setData] = useState<EmergencyAccess | null>(null);
    const [recipient, setRecipient] = useState("");
    const [hours, setHours] = useState(24);
    const [created, setCreated] = useState<{ url: string; recipient: string; expires_at: string } | null>(null);
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState("");

    useEffect(() => {
        api.getEmergency(domain.id).then(setData).catch((err) => setError(message(err, t("common.somethingWrong"))));
    }, [domain.id]);

    async function act(fn: () => Promise<void>) {
        setBusy(true);
        setError("");
        try {
            await fn();
        } catch (err) {
            setError(message(err, t("common.somethingWrong")));
        } finally {
            setBusy(false);
        }
    }

    function toggle() {
        if (!data) return;
        const on = !data.enabled;
        if (!confirm(on ? t("pa.emOnConfirm", { domain: domain.name }) : t("pa.emOffConfirm"))) return;
        act(async () => {
            setCreated(null);
            setData(await api.setEmergency(domain.id, on));
        });
    }

    function create(e: FormEvent) {
        e.preventDefault();
        const rcpt = recipient.includes("@") ? recipient : `${recipient}@${domain.name}`;
        act(async () => {
            const link = await api.createEmergencyLink(domain.id, rcpt, hours);
            setCreated(link);
            setRecipient("");
            setData(await api.getEmergency(domain.id));
        });
    }

    return (
        <div style={{ marginTop: "1rem" }}>
            <h3 style={{ margin: "0 0 .4rem" }}>{t("pa.emTitle")}</h3>
            <p className="hint">{t("pa.emHint")}</p>
            {error && <Alert>{error}</Alert>}
            {data && (
                <div className="stack">
                    <div className="row" style={{ gap: ".5rem", alignItems: "center" }}>
                        <Pill tone={data.enabled ? "warn" : "mute"}>{data.enabled ? t("pa.emOn") : t("pa.emOff")}</Pill>
                        {canEdit && (
                            <button className={data.enabled ? "btn-sm btn-danger" : "btn-sm"} disabled={busy} onClick={toggle}>
                                {data.enabled ? t("pa.emTurnOff") : t("pa.emTurnOn")}
                            </button>
                        )}
                    </div>
                    {created && (
                        <>
                            <Alert tone="ok">
                                {t("pa.emCreated", { recipient: created.recipient, when: absolute(created.expires_at) })}
                            </Alert>
                            <CopyField value={created.url} />
                        </>
                    )}
                    {canEdit && data.enabled && (
                        <form onSubmit={create} className="row" style={{ gap: ".4rem", alignItems: "flex-end", flexWrap: "wrap" }}>
                            <div className="field" style={{ flex: 1, minWidth: "14rem" }}>
                                <label htmlFor={`em-rcpt-${domain.id}`}>{t("pa.emRecipient")}</label>
                                <input
                                    id={`em-rcpt-${domain.id}`}
                                    value={recipient}
                                    required
                                    placeholder={`ceo@${domain.name}`}
                                    onChange={(e) => setRecipient(e.target.value)}
                                />
                            </div>
                            <div className="field">
                                <label htmlFor={`em-hours-${domain.id}`}>{t("pa.emValidity")}</label>
                                <select id={`em-hours-${domain.id}`} value={hours} onChange={(e) => setHours(Number(e.target.value))}>
                                    {[1, 4, 12, 24, 48, data.max_hours].filter((h, i, a) => h <= data.max_hours && a.indexOf(h) === i).map((h) => (
                                        <option key={h} value={h}>{t("pa.emHours", { n: String(h) })}</option>
                                    ))}
                                </select>
                            </div>
                            <button type="submit" className="btn-sm" disabled={busy}>{t("pa.emCreate")}</button>
                        </form>
                    )}
                    {data.links.length > 0 && (
                        <div className="table-wrap">
                            <table>
                                <thead>
                                    <tr>
                                        <th>{t("pa.emRecipient")}</th>
                                        <th>{t("pa.emState")}</th>
                                        <th>{t("pa.emViews")}</th>
                                        <th>{t("pa.emCreatedBy")}</th>
                                        {canEdit && <th />}
                                    </tr>
                                </thead>
                                <tbody>
                                    {data.links.map((l) => (
                                        <tr key={l.id}>
                                            <td className="mono">{l.recipient}</td>
                                            <td className="nowrap">
                                                {l.active ? (
                                                    <Pill tone="warn">{t("pa.emUntil", { when: relative(l.expires_at) })}</Pill>
                                                ) : l.revoked_at ? (
                                                    <Pill tone="mute">{t("pa.emRevoked")}</Pill>
                                                ) : (
                                                    <Pill tone="mute">{t("pa.emExpired")}</Pill>
                                                )}
                                            </td>
                                            <td title={l.last_used_at ? absolute(l.last_used_at) : ""}>
                                                {l.views}
                                                {l.last_used_at && <div className="stat-note">{relative(l.last_used_at)}</div>}
                                            </td>
                                            <td>
                                                {l.created_by}
                                                <div className="stat-note">{relative(l.created_at)}</div>
                                            </td>
                                            {canEdit && (
                                                <td className="right">
                                                    {l.active && (
                                                        <button
                                                            className="btn-sm btn-danger"
                                                            disabled={busy}
                                                            onClick={() =>
                                                                act(async () => {
                                                                    await api.revokeEmergencyLink(domain.id, l.id);
                                                                    setData(await api.getEmergency(domain.id));
                                                                })
                                                            }
                                                        >
                                                            {t("pa.emRevoke")}
                                                        </button>
                                                    )}
                                                </td>
                                            )}
                                        </tr>
                                    ))}
                                </tbody>
                            </table>
                        </div>
                    )}
                    {data.enabled && <p className="hint">{t("pa.emLogged")}</p>}
                </div>
            )}
        </div>
    );
}

export function UsageTable({ report, perDay }: { report: UsageReport; perDay: boolean }) {
    const t = useT();
    const rows = perDay
        ? report.domains.flatMap((d) => d.days.map((day) => ({ key: `${d.id}-${day.day}`, label: day.day, u: day })))
        : report.domains.map((d) => ({ key: String(d.id), label: d.name, u: d.totals }));
    if (rows.length === 0) return <p className="hint">{t("pa.usageEmpty")}</p>;
    return (
        <div className="table-wrap">
            <table>
                <thead>
                    <tr>
                        <th>{perDay ? t("pa.usageDay") : t("pa.usageDomain")}</th>
                        <th className="right">{t("pa.usageReceived")}</th>
                        <th className="right">{t("pa.usageVolume")}</th>
                        <th className="right">{t("pa.usageDelivered")}</th>
                        <th className="right">{t("pa.usageFailed")}</th>
                        <th className="right">{t("pa.usageExpired")}</th>
                        <th className="right">{t("pa.usageSent")}</th>
                        <th className="right">{t("pa.usagePeak")}</th>
                        <th className="right">{t("pa.usageOutage")}</th>
                    </tr>
                </thead>
                <tbody>
                    {rows.map(({ key, label, u }) => (
                        <tr key={key}>
                            <td className="nowrap">{label}</td>
                            <td className="right">{u.received}</td>
                            <td className="right nowrap">{bytes(u.received_bytes)}</td>
                            <td className="right">{u.delivered}</td>
                            <td className="right">{u.failed}</td>
                            <td className="right">{u.expired}</td>
                            <td className="right">{u.sent}</td>
                            <td className="right">{u.peak_held}</td>
                            <td className="right nowrap">{u.outage_seconds ? duration(u.outage_seconds) : "—"}</td>
                        </tr>
                    ))}
                </tbody>
            </table>
        </div>
    );
}

export function UsageWindowPicker({ value, onChange }: { value: UsageWindow; onChange: (w: UsageWindow) => void }) {
    const t = useT();
    const months: string[] = [];
    const now = new Date();
    for (let i = 0; i < 12; i++) {
        const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - i, 1));
        months.push(`${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, "0")}`);
    }
    const current = "days" in value ? `d${value.days}` : `m${value.month}`;
    return (
        <select
            value={current}
            style={{ width: "auto", fontSize: ".85rem" }}
            onChange={(e) => {
                const v = e.target.value;
                onChange(v.startsWith("d") ? { days: Number(v.slice(1)) } : { month: v.slice(1) });
            }}
        >
            {[7, 30, 90].map((d) => (
                <option key={d} value={`d${d}`}>{t("dx.lastDays", { n: String(d) })}</option>
            ))}
            {months.map((m) => (
                <option key={m} value={`m${m}`}>{m}</option>
            ))}
        </select>
    );
}

export function UsageSection({ domain }: { domain: Domain }) {
    const t = useT();
    const [win, setWin] = useState<UsageWindow>({ days: 30 });
    const [report, setReport] = useState<UsageReport | null>(null);
    const [error, setError] = useState("");

    useEffect(() => {
        let live = true;
        api.domainUsage(domain.id, win)
            .then((r) => live && setReport(r))
            .catch((err) => live && setError(message(err, t("common.somethingWrong"))));
        return () => {
            live = false;
        };
    }, [domain.id, JSON.stringify(win)]);

    const totals = report?.domains[0]?.totals;
    return (
        <div style={{ marginTop: "1rem" }}>
            <h3 style={{ margin: "0 0 .4rem" }}>
                {t("pa.usageTitle")} <UsageWindowPicker value={win} onChange={setWin} />{" "}
                <a href={usageCSVURL(win, domain.id)} download style={{ fontSize: ".85rem", fontWeight: 400 }}>CSV</a>
            </h3>
            {error && <Alert>{error}</Alert>}
            {totals && (
                <p className="hint">
                    {t("pa.usageSummary", {
                        received: String(totals.received),
                        volume: bytes(totals.received_bytes),
                        delivered: String(totals.delivered),
                        peak: String(totals.peak_held),
                    })}
                </p>
            )}
            {report && <UsageTable report={report} perDay />}
        </div>
    );
}
