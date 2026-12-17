import { Fragment, useEffect, useState, type FormEvent } from "react";
import { api, type TimelineEvent } from "../api";
import { absolute, eventLabel, eventTone, eventTypesLabelled, relative } from "../format";
import { Alert, Card, Empty, PageHead, Pager, Pill } from "../components/ui";
import { useAsync } from "../useAsync";
import { t as translate, useT } from "../i18n";
import { en, type TranslationKey } from "../locales/en";
import { duration } from "./DomainExtras";

export const EVENTS_PAGE_SIZE = 25;

export function Events({ refreshKey }: { refreshKey: number }) {
    const t = useT();
    const [open, setOpen] = useState<number | null>(null);
    const [draft, setDraft] = useState("");
    const [search, setSearch] = useState("");
    const [page, setPage] = useState(0);
    const [oldestFirst, setOldestFirst] = useState(false);

    const list = useAsync<{ events: TimelineEvent[]; count: number; total: number }>(
        () =>
            api.listEvents({
                limit: EVENTS_PAGE_SIZE,
                offset: page * EVENTS_PAGE_SIZE,
                q: search || undefined,
                types: search ? eventTypesLabelled(search) : undefined,
                order: oldestFirst ? "asc" : "desc",
            }),
        [refreshKey, search, page, oldestFirst],
    );

    useEffect(() => setOpen(null), [search, page, oldestFirst]);

    const shown = list.data?.events ?? [];
    const total = list.data?.total ?? shown.length;

    useEffect(() => {
        if (list.data && page > 0 && page * EVENTS_PAGE_SIZE >= total) {
            setPage(Math.max(0, Math.ceil(total / EVENTS_PAGE_SIZE) - 1));
        }
    }, [list.data, page, total]);

    function submitSearch(e: FormEvent) {
        e.preventDefault();
        setPage(0);
        setSearch(draft.trim());
    }

    return (
        <>
            <PageHead title={t("events.title")} subtitle={t("events.subtitle")} />

            {list.error && <Alert>{list.error}</Alert>}

            <Card>
                <form className="row" onSubmit={submitSearch} style={{ marginBottom: ".75rem", alignItems: "center" }}>
                    <input
                        type="search"
                        value={draft}
                        aria-label={t("events.searchPlaceholder")}
                        placeholder={t("events.searchPlaceholder")}
                        onChange={(e) => {
                            setDraft(e.target.value);
                            if (e.target.value === "") {
                                setPage(0);
                                setSearch("");
                            }
                        }}
                        style={{ flex: 1, minWidth: "14rem" }}
                    />
                    <button type="submit" className="btn-sm">{t("queue.search")}</button>
                    {list.data && (
                        <span className="hint">{t("queue.matching", { shown: String(shown.length), total: String(total) })}</span>
                    )}
                </form>

                {!shown.length ? (
                    list.data && (
                        <Empty
                            title={search ? t("events.noMatch") : t("events.nothingRecorded")}
                            hint={search ? t("events.noMatchHint") : undefined}
                        />
                    )
                ) : (
                    <>
                        <div className="table-wrap">
                            <table className="events-table">
                                <thead>
                                    <tr>
                                        <th aria-sort={oldestFirst ? "ascending" : "descending"}>
                                            <button
                                                type="button"
                                                className="th-sort"
                                                title={oldestFirst ? t("events.sortNewest") : t("events.sortOldest")}
                                                onClick={() => {
                                                    setPage(0);
                                                    setOldestFirst(!oldestFirst);
                                                }}
                                            >
                                                {t("events.thDate")} {oldestFirst ? "▲" : "▼"}
                                            </button>
                                        </th>
                                        <th>{t("events.thEvent")}</th>
                                        <th className="col-subject">{t("events.thDomain")}</th>
                                        <th className="col-detail">{t("events.thDetail")}</th>
                                        <th className="col-by">{t("events.thBy")}</th>
                                        <th />
                                    </tr>
                                </thead>
                                <tbody>
                                    {shown.map((e) => {
                                        const p = eventParts(e);
                                        const detail = eventDetail(e);
                                        const isOpen = open === e.id;
                                        return (
                                            <Fragment key={e.id}>
                                                <tr onClick={() => setOpen(isOpen ? null : e.id)} style={{ cursor: "pointer" }}>
                                                    <td className="nowrap" title={absolute(e.created_at)}>{relative(e.created_at)}</td>
                                                    <td className="nowrap">
                                                        <Pill tone={eventTone(e.type)}>{timelineLabel(e)}</Pill>
                                                    </td>
                                                    <td className="cell-text" title={p.subject}>
                                                        <div className="clip">{p.subject || <span style={{ opacity: 0.5 }}>—</span>}</div>
                                                    </td>
                                                    <td className="cell-text cell-wide" title={detail}>
                                                        <div className="clip">{detail || <span style={{ opacity: 0.5 }}>—</span>}</div>
                                                    </td>
                                                    <td className="cell-text" title={p.by.join(" · ")}>
                                                        <div className="clip">{p.by.join(" · ") || <span style={{ opacity: 0.5 }}>—</span>}</div>
                                                    </td>
                                                    <td className="nowrap" onClick={(ev) => ev.stopPropagation()}>
                                                        <button
                                                            className="btn-sm"
                                                            aria-expanded={isOpen}
                                                            onClick={() => setOpen(isOpen ? null : e.id)}
                                                        >
                                                            {isOpen ? t("events.hideDetails") : t("events.details")}
                                                        </button>
                                                    </td>
                                                </tr>
                                                {isOpen && (
                                                    <tr className="events-details">
                                                        <td colSpan={6}>
                                                            <Details e={e} />
                                                        </td>
                                                    </tr>
                                                )}
                                            </Fragment>
                                        );
                                    })}
                                </tbody>
                            </table>
                        </div>
                        <Pager page={page} pageSize={EVENTS_PAGE_SIZE} total={total} onPage={setPage} />
                    </>
                )}
            </Card>
        </>
    );
}

function known(key: string): key is TranslationKey {
    return key in en;
}

function label(prefix: string, value: string): string {
    const key = `${prefix}.${value}`;
    return known(key) ? translate(key) : value;
}

function text(v: unknown): string {
    if (v === null || v === undefined) return "";
    if (Array.isArray(v)) return v.map(text).join(", ");
    if (typeof v === "object") return JSON.stringify(v);
    return String(v);
}

type Change = { from?: unknown; to?: unknown };

function changes(d: Record<string, unknown>): [string, string][] {
    const c = d.changes;
    if (!c || typeof c !== "object" || Array.isArray(c)) return [];
    return Object.entries(c as Record<string, Change>)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([k, v]) => [k, `${text(v?.from) || "—"} → ${text(v?.to) || "—"}`]);
}

export function timelineLabel(e: TimelineEvent): string {
    if (e.type === "mail_delivered" && e.data?.direction === "outbound") return translate("ev.mail_sent");
    return eventLabel(e.type);
}

export type EventParts = { subject: string; what: string[]; by: string[]; how: string[] };

export function eventParts(e: TimelineEvent): EventParts {
    const d = e.data ?? {};
    const str = (k: string) => (typeof d[k] === "string" && d[k] ? (d[k] as string) : "");
    const parts: string[] = [];
    const subject = e.domain_name || str("domain") || str("name");
    const done = (): EventParts => ({ subject, what: parts, by: [], how: [] });
    const num = (k: string) => (typeof d[k] === "number" ? (d[k] as number) : 0);
    if (e.type === "outage_report") {
        parts.push(translate("events.outageReport", {
            duration: duration(num("duration_seconds")),
            held: String(num("held")),
            delivered: String(num("delivered")),
        }));
        return done();
    }
    if (e.type === "admin_bulk_action") {
        parts.push(translate("events.bulk", { action: str("action"), n: String(num("messages")) }));
    }
    if (e.type === "recipients_synced") {
        parts.push(translate("events.synced", {
            count: String(num("count")), added: String(num("added")), removed: String(num("removed")),
        }));
        return done();
    }
    if (e.type === "emergency_access") {
        parts.push(translate("events.emergency", { action: label("events.emAction", str("action")), recipient: str("recipient") }));
        if (str("attachment")) parts.push(str("attachment"));
        if (str("ip")) parts.push(translate("events.fromIp", { value: str("ip") }));
        return done();
    }
    if (e.type === "replicas_taken_over") {
        parts.push(translate("events.takenOver", { node: str("origin"), n: String(num("messages")) }));
        return done();
    }
    if (e.type === "mail_handed_over") {
        parts.push(translate("events.handedOver", { node: str("node"), n: String(num("messages")) }));
        return done();
    }
    if (e.type === "domain_flushed") {
        parts.push(translate(d.primary_up ? "events.flushedUp" : "events.flushedDown", { n: String(num("pulled_forward")) }));
        if (str("via") === "flush_url") parts.push(translate("events.viaFlushURL"));
    }
    if (e.type === "emergency_link_created" && str("recipient")) parts.push(str("recipient"));
    if (e.type === "cluster_node_forgotten" && str("node")) parts.push(str("node"));
    if (str("destination")) parts.push(str("destination"));
    if (str("username")) parts.push(str("username"));
    if ((e.type === "dkim_key_updated" || e.type === "smtp_user_updated") && typeof d.enabled === "boolean") {
        parts.push(translate(d.enabled ? "events.turnedOn" : "events.turnedOff"));
    }
    for (const [k, v] of changes(d)) parts.push(`${k}: ${v}`);
    if (d.relay_password_changed === true) parts.push(translate("events.relayPassword"));
    if (e.type === "login_failed" || !str("by")) {
        if (str("email")) parts.push(str("email"));
    }
    if (str("reason")) parts.push(label("events.reason", str("reason")));
    if (str("zone")) parts.push(translate("events.listedOn", { value: str("zone") }));
    if (str("filter")) parts.push(translate("events.filter", { value: str("filter") }));
    if (str("virus")) parts.push(translate("events.virus", { value: str("virus") }));
    if (typeof d.score === "number") parts.push(translate("events.score", { value: d.score }));
    if (str("from")) parts.push(translate("events.from", { value: str("from") }));
    if (Array.isArray(d.to) && d.to.length) parts.push(translate("events.to", { value: d.to.join(", ") }));
    if (str("host")) parts.push(str("host"));
    if (str("error")) parts.push(str("error"));
    if (str("last_error")) parts.push(str("last_error"));
    if (typeof d.attempts === "number" && d.attempts > 0) parts.push(translate("events.attempts", { n: d.attempts }));
    if (typeof d.discarded === "number" && d.discarded > 0) parts.push(translate("events.discarded", { n: d.discarded }));
    if (typeof d.pending === "number" && e.type !== "admin_bulk_action") parts.push(translate("events.pending", { n: d.pending }));

    const by: string[] = [];
    const actor = str("by") || e.user || "";
    if (actor) by.push(actor);
    if (str("via_token")) by.push(translate("events.viaToken", { value: str("via_token") }));
    const how: string[] = [];
    if (str("second_factor")) how.push(label("events.2fa", str("second_factor")));
    if (str("during") === "account_change") how.push(translate("events.duringAccountChange"));
    const where = str("remote") || str("ip");
    if (where) how.push(translate("events.fromIp", { value: str("helo") ? `${where} (${str("helo")})` : where }));
    return { subject, what: parts, by, how };
}

export function describeEvent(e: TimelineEvent): string {
    const p = eventParts(e);
    const by = p.by.length ? [translate("events.by", { value: p.by[0] }), ...p.by.slice(1)] : [];
    return [p.subject, ...p.what, ...by, ...p.how].filter(Boolean).join(" · ");
}

export function eventDetail(e: TimelineEvent): string {
    const p = eventParts(e);
    return [...p.what, ...p.how].join(" · ");
}

export function detailRows(e: TimelineEvent): [string, string][] {
    const rows: [string, string][] = [];
    const add = (key: string, value: unknown) => {
        const v = text(value);
        if (v !== "") rows.push([label("events.field", key), v]);
    };
    const data = e.data ?? {};
    if (data.by !== e.user) add("user", e.user);
    add("domain_name", e.domain_name);
    add("queue_id", e.queue_id);
    for (const [k, v] of Object.entries(data)) {
        if (k === "domain" && v === e.domain_name) continue;
        if (k === "changes") {
            for (const [field, change] of changes(data)) add(field, change);
            continue;
        }
        add(k, k === "reason" && typeof v === "string" ? `${label("events.reason", v)} (${v})` : v);
    }
    return rows;
}

function Details({ e }: { e: TimelineEvent }) {
    const rows = detailRows(e);
    return (
        <dl
            style={{
                flexBasis: "100%",
                display: "grid",
                gridTemplateColumns: "max-content 1fr",
                gap: ".25rem 1rem",
                margin: ".5rem 0 .25rem",
                padding: ".6rem .8rem",
                background: "var(--bg)",
                border: "1px solid var(--border)",
                borderRadius: ".5rem",
                fontSize: ".82rem",
            }}
        >
            {rows.map(([k, v], i) => (
                <div key={i} style={{ display: "contents" }}>
                    <dt style={{ color: "var(--muted)" }}>{k}</dt>
                    <dd style={{ margin: 0, wordBreak: "break-word", fontFamily: "var(--mono, monospace)" }}>{v}</dd>
                </div>
            ))}
        </dl>
    );
}
