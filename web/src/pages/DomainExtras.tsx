import { useEffect, useState, type FormEvent } from "react";
import { api, type Domain, type MTASTSCheck, type OutageHistory, type RecipientSource } from "../api";
import { absolute, relative } from "../format";
import { Alert, Pill } from "../components/ui";
import { useT } from "../i18n";

function lines(text: string): string[] {
    return text
        .split(/[\s,]+/)
        .map((l) => l.trim())
        .filter(Boolean);
}

export function duration(seconds: number): string {
    if (seconds < 60) return `${seconds}s`;
    const m = Math.floor(seconds / 60);
    if (m < 60) return `${m}m`;
    const h = Math.floor(m / 60);
    if (h < 48) return `${h}h${m % 60 ? ` ${m % 60}m` : ""}`;
    return `${Math.floor(h / 24)}d ${h % 24}h`;
}

export function percentDown(percent: number, digits: number): string {
    const f = 10 ** digits;
    return (Math.floor(percent * f) / f).toFixed(digits);
}

export function availabilityTone(percent: number): "ok" | "warn" | "bad" {
    if (percent >= 99.9) return "ok";
    if (percent >= 99) return "warn";
    return "bad";
}

export function AdvancedSection({ domain, onChanged }: { domain: Domain; onChanged: () => void }) {
    const t = useT();
    const [fallback, setFallback] = useState(domain.fallback_hosts.join("\n"));
    const [probe, setProbe] = useState(domain.probe_interval_seconds ? String(domain.probe_interval_seconds) : "");
    const [mode, setMode] = useState(domain.accept_mode);
    const [verify, setVerify] = useState(domain.verify_recipients);
    const [mx, setMx] = useState(domain.mx_hostname);
    const [reportTo, setReportTo] = useState(domain.report_to.join("\n"));
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState("");
    const [saved, setSaved] = useState(false);

    async function save(e: FormEvent) {
        e.preventDefault();
        setBusy(true);
        setError("");
        setSaved(false);
        try {
            const n = Number.parseInt(probe, 10);
            await api.updateDomain(domain.id, {
                fallback_hosts: lines(fallback),
                probe_interval_seconds: Number.isNaN(n) ? 0 : n,
                accept_mode: mode,
                verify_recipients: verify,
                mx_hostname: mx.trim(),
                report_to: lines(reportTo),
            });
            setSaved(true);
            onChanged();
        } catch (err) {
            setError(err instanceof Error ? err.message : t("domains.couldNotUpdate"));
        } finally {
            setBusy(false);
        }
    }

    return (
        <form onSubmit={save} style={{ marginTop: "1rem" }}>
            <h3 style={{ margin: "0 0 .6rem" }}>{t("dx.advancedTitle")}</h3>
            {error && <Alert>{error}</Alert>}
            {saved && <Alert tone="ok">{t("dx.saved")}</Alert>}
            <div className="field">
                <label htmlFor={`fb-${domain.id}`}>{t("dx.fallbackLabel")}</label>
                <textarea id={`fb-${domain.id}`} className="mono" rows={2} value={fallback} spellCheck={false}
                    placeholder={`mail2.${domain.name}\nbackup.${domain.name}:2525`} onChange={(e) => setFallback(e.target.value)} />
                <div className="hint">{t("dx.fallbackHint")}</div>
            </div>
            <div className="field">
                <label htmlFor={`am-${domain.id}`}>{t("dx.acceptLabel")}</label>
                <select id={`am-${domain.id}`} value={mode} onChange={(e) => setMode(e.target.value as Domain["accept_mode"])}>
                    <option value="always">{t("dx.acceptAlways")}</option>
                    <option value="outage">{t("dx.acceptOutage")}</option>
                </select>
                <div className="hint">{t("dx.acceptHint")}</div>
            </div>
            <div className="field">
                <label className="row" style={{ alignItems: "center", gap: ".4rem" }}>
                    <input type="checkbox" checked={verify} onChange={(e) => setVerify(e.target.checked)} style={{ width: "auto" }} />
                    {t("dx.verifyLabel")}
                </label>
                <div className="hint">{t("dx.verifyHint")}</div>
            </div>
            <div className="field">
                <label htmlFor={`pi-${domain.id}`}>{t("dx.probeLabel")}</label>
                <input id={`pi-${domain.id}`} type="number" min={10} max={86400} value={probe}
                    placeholder={t("dx.probeDefault")} onChange={(e) => setProbe(e.target.value)} />
                <div className="hint">{t("dx.probeHint")}</div>
            </div>
            <div className="field">
                <label htmlFor={`mx-${domain.id}`}>{t("dx.mxLabel")}</label>
                <input id={`mx-${domain.id}`} className="mono" value={mx} placeholder="mx.reseller.example"
                    onChange={(e) => setMx(e.target.value)} />
                <div className="hint">{t("dx.mxHint")}</div>
                {domain.mx_certificate && (
                    <div className="hint">
                        <Pill tone={domain.mx_certificate.issued ? "ok" : "warn"}>
                            {domain.mx_certificate.issued ? t("dx.certIssued") : t("dx.certPending")}
                        </Pill>{" "}
                        {domain.mx_certificate.last_error && <span className="mono">{domain.mx_certificate.last_error}</span>}
                    </div>
                )}
            </div>
            <div className="field">
                <label htmlFor={`rt-${domain.id}`}>{t("dx.reportLabel")}</label>
                <textarea id={`rt-${domain.id}`} className="mono" rows={2} value={reportTo} spellCheck={false}
                    placeholder={`it@${domain.name}`} onChange={(e) => setReportTo(e.target.value)} />
                <div className="hint">{t("dx.reportHint")}</div>
            </div>
            <button type="submit" className="btn-sm" disabled={busy}>{busy ? t("common.working") : t("common.save")}</button>
        </form>
    );
}

export function OutagesSection({ domain }: { domain: Domain }) {
    const t = useT();
    const [days, setDays] = useState(30);
    const [data, setData] = useState<OutageHistory | null>(null);
    const [error, setError] = useState("");

    useEffect(() => {
        let live = true;
        api.outages(domain.id, days)
            .then((d) => live && setData(d))
            .catch((err) => live && setError(err instanceof Error ? err.message : t("common.somethingWrong")));
        return () => {
            live = false;
        };
    }, [domain.id, days]);

    return (
        <div style={{ marginTop: "1rem" }}>
            <h3 style={{ margin: "0 0 .4rem" }}>
                {t("dx.outagesTitle")}{" "}
                <select value={days} onChange={(e) => setDays(Number(e.target.value))} style={{ width: "auto", fontSize: ".85rem" }}>
                    {[7, 30, 90, 365].map((d) => (
                        <option key={d} value={d}>{t("dx.lastDays", { n: String(d) })}</option>
                    ))}
                </select>
            </h3>
            {error && <Alert>{error}</Alert>}
            {data && (
                <>
                    <p style={{ fontSize: ".9rem", margin: "0 0 .6rem" }}>
                        <Pill tone={availabilityTone(data.availability.percent)}>
                            {percentDown(data.availability.percent, 3)} %
                        </Pill>{" "}
                        {t("dx.availabilitySummary", {
                            outages: String(data.availability.outages),
                            downtime: duration(data.availability.downtime_seconds),
                        })}
                    </p>
                    {data.outages.length === 0 ? (
                        <p className="hint">{t("dx.noOutage")}</p>
                    ) : (
                        <div className="table-wrap">
                            <table>
                                <thead>
                                    <tr>
                                        <th>{t("dx.thStarted")}</th>
                                        <th>{t("dx.thDuration")}</th>
                                        <th>{t("dx.thHeld")}</th>
                                        <th>{t("dx.thDelivered")}</th>
                                        <th>{t("dx.thWaiting")}</th>
                                        <th>{t("dx.thCause")}</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {data.outages.map((o) => (
                                        <tr key={o.id}>
                                            <td className="nowrap" title={absolute(o.started_at)}>{relative(o.started_at)}</td>
                                            <td className="nowrap">
                                                {duration(o.duration_seconds)}
                                                {!o.ended_at && <> <Pill tone="bad">{t("dx.ongoing")}</Pill></>}
                                            </td>
                                            <td>{o.messages?.held ?? 0}</td>
                                            <td>{o.messages?.delivered ?? 0}</td>
                                            <td>{(o.messages?.pending ?? 0) + (o.messages?.quarantined ?? 0)}</td>
                                            <td className="cell-text mono" title={o.error}><div className="clip">{o.error}</div></td>
                                        </tr>
                                    ))}
                                </tbody>
                            </table>
                        </div>
                    )}
                </>
            )}
        </div>
    );
}

export function MTASTSSection({ domain }: { domain: Domain }) {
    const t = useT();
    const [data, setData] = useState<MTASTSCheck | null>(null);
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState("");

    async function run() {
        setBusy(true);
        setError("");
        try {
            setData(await api.checkMTASTS(domain.id));
        } catch (err) {
            setError(err instanceof Error ? err.message : t("common.somethingWrong"));
        } finally {
            setBusy(false);
        }
    }

    useEffect(() => {
        run();
    }, [domain.id]);

    return (
        <div style={{ marginTop: "1rem" }}>
            <h3 style={{ margin: "0 0 .4rem" }}>{t("dx.stsTitle")}</h3>
            <p className="hint">{t("dx.stsHint")}</p>
            {error && <Alert>{error}</Alert>}
            {busy && !data && <p className="hint">{t("common.loading")}</p>}
            {data && (
                <div className="stack">
                    <div className="row" style={{ gap: ".4rem" }}>
                        <Pill tone={data.policy.found ? "ok" : "mute"}>
                            {data.policy.found ? t("dx.stsMode", { mode: data.policy.mode ?? "" }) : t("dx.stsNone")}
                        </Pill>
                        <Pill tone={data.tls_rpt.found ? "ok" : "mute"}>
                            {data.tls_rpt.found ? t("dx.rptOn") : t("dx.rptOff")}
                        </Pill>
                        {data.covers_xeronmx === true && <Pill tone="ok">{t("dx.stsCovered", { mx: data.mx_hostname })}</Pill>}
                    </div>
                    {data.record.error && <Alert tone="warn">{data.record.error}</Alert>}
                    {data.policy.error && <Alert tone="warn">{data.policy.error}</Alert>}
                    {data.problems.map((p, i) => (
                        <Alert key={i} tone="warn">{p}</Alert>
                    ))}
                    <div>
                        <strong>{t("dx.stsSuggested")}</strong>
                        <pre className="mono" style={{ whiteSpace: "pre-wrap", margin: ".4rem 0" }}>{data.suggested_policy}</pre>
                    </div>
                    {data.suggested_records.map((r, i) => (
                        <div key={i} className="dns-record">
                            {r.name} {r.type === "HTTPS" ? "" : `IN ${r.type} `}
                            {r.type === "HTTPS" ? "" : r.value}
                            {r.note && <div className="note">{r.note}</div>}
                        </div>
                    ))}
                    <button className="btn-sm" onClick={run} disabled={busy}>{busy ? t("common.working") : t("dx.stsRecheck")}</button>
                </div>
            )}
        </div>
    );
}

export function RecipientSourceBlock({ domain, canEdit, onSynced }: { domain: Domain; canEdit: boolean; onSynced: () => void }) {
    const t = useT();
    const [src, setSrc] = useState<RecipientSource | null>(null);
    const [editing, setEditing] = useState(false);
    const [provider, setProvider] = useState("mailcow");
    const [url, setUrl] = useState("");
    const [username, setUsername] = useState("");
    const [secret, setSecret] = useState("");
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState("");
    const [note, setNote] = useState("");

    useEffect(() => {
        api.getRecipientSource(domain.id).then(setSrc).catch(() => {});
    }, [domain.id]);

    function edit() {
        setProvider(src?.provider ?? "mailcow");
        setUrl(src?.url ?? "");
        setUsername(src?.username ?? "");
        setSecret("");
        setEditing(true);
    }

    async function act(f: () => Promise<RecipientSource | void>) {
        setBusy(true);
        setError("");
        setNote("");
        try {
            const res = await f();
            if (res) setSrc(res);
        } catch (err) {
            setError(err instanceof Error ? err.message : t("common.somethingWrong"));
        } finally {
            setBusy(false);
        }
    }

    async function save(e: FormEvent) {
        e.preventDefault();
        await act(async () => {
            const res = await api.setRecipientSource(domain.id, { provider, url, username, secret: secret || undefined });
            setEditing(false);
            return res;
        });
    }

    async function sync() {
        await act(async () => {
            const res = await api.syncRecipientSource(domain.id);
            if (res.outcome.error) setError(res.outcome.error);
            else if (res.outcome.catch_all) setNote(t("dx.srcCatchAll"));
            else setNote(t("dx.srcSynced", { count: String(res.outcome.count), added: String(res.outcome.added), removed: String(res.outcome.removed) }));
            onSynced();
            return res.source;
        });
    }

    const needsUser = provider === "posteio" || provider === "stalwart" || provider === "url";
    return (
        <div style={{ margin: ".6rem 0 1rem" }}>
            <strong>{t("dx.srcTitle")}</strong>{" "}
            {src?.configured ? <Pill tone={src.last_error ? "warn" : "ok"}>{src.provider}</Pill> : <Pill tone="mute">{t("dx.srcManual")}</Pill>}
            <div className="hint">{t("dx.srcHint")}</div>
            {error && <Alert>{error}</Alert>}
            {note && <Alert tone="ok">{note}</Alert>}
            {src?.configured && !editing && (
                <div style={{ fontSize: ".88rem", margin: ".4rem 0" }}>
                    <span className="mono">{src.url}</span> · {t("dx.srcLastSync", { when: src.last_sync_at ? relative(src.last_sync_at) : t("common.never") })}
                    {" "}· {t("domains.recipientsCount", { n: src.last_count ?? 0 })}
                    {src.last_error && <div className="mono" style={{ color: "var(--bad)" }}>{src.last_error}</div>}
                </div>
            )}
            {canEdit && editing && (
                <form onSubmit={save} className="stack" style={{ marginTop: ".5rem" }}>
                    <div className="row">
                        <select value={provider} onChange={(e) => setProvider(e.target.value)} style={{ width: "auto" }}>
                            <option value="mailcow">Mailcow</option>
                            <option value="posteio">Poste.io</option>
                            <option value="stalwart">Stalwart</option>
                            <option value="url">{t("dx.srcURL")}</option>
                        </select>
                        <input className="mono" value={url} onChange={(e) => setUrl(e.target.value)} required
                            placeholder={provider === "url" ? "https://intranet.example/recipients.txt" : "https://mail.example.com"} style={{ flex: 1 }} />
                    </div>
                    {needsUser && (
                        <input value={username} onChange={(e) => setUsername(e.target.value)} placeholder={t("dx.srcUsername")} autoComplete="off" />
                    )}
                    <input type="password" value={secret} onChange={(e) => setSecret(e.target.value)} autoComplete="new-password"
                        placeholder={src?.has_secret ? t("dx.srcSecretKeep") : provider === "mailcow" ? t("dx.srcApiKey") : t("dx.srcSecret")} />
                    <div className="hint">{t(provider === "mailcow" ? "dx.srcHelpMailcow" : provider === "posteio" ? "dx.srcHelpPosteio" : provider === "stalwart" ? "dx.srcHelpStalwart" : "dx.srcHelpURL")}</div>
                    <div className="row">
                        <button type="submit" className="btn-sm" disabled={busy}>{t("common.save")}</button>
                        <button type="button" className="btn-sm" onClick={() => setEditing(false)}>{t("common.cancel")}</button>
                    </div>
                </form>
            )}
            {canEdit && !editing && (
                <div className="row" style={{ marginTop: ".4rem" }}>
                    <button className="btn-sm" onClick={edit}>{src?.configured ? t("common.edit") : t("dx.srcConfigure")}</button>
                    {src?.configured && (
                        <>
                            <button className="btn-sm" onClick={sync} disabled={busy}>{busy ? t("common.working") : t("dx.srcSyncNow")}</button>
                            <button className="btn-sm btn-danger" disabled={busy}
                                onClick={() => confirm(t("dx.srcRemoveConfirm")) && act(() => api.deleteRecipientSource(domain.id))}>
                                {t("dx.srcRemove")}
                            </button>
                        </>
                    )}
                </div>
            )}
        </div>
    );
}

export function CalloutCache({ domain, canEdit, onChanged }: { domain: Domain; canEdit: boolean; onChanged: () => void }) {
    const t = useT();
    if (!domain.verify_recipients) return null;
    const c = domain.recipient_checks ?? { valid: 0, invalid: 0 };
    return (
        <p className="hint" style={{ margin: ".2rem 0 .8rem" }}>
            {t("dx.calloutCache", { valid: String(c.valid), invalid: String(c.invalid) })}{" "}
            {canEdit && (c.valid > 0 || c.invalid > 0) && (
                <button className="btn-sm" onClick={() => api.clearRecipientChecks(domain.id).then(onChanged).catch(() => {})}>
                    {t("dx.calloutClear")}
                </button>
            )}
        </p>
    );
}
