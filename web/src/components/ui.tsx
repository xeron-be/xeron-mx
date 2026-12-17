import type { ReactNode } from "react";
import { useT } from "../i18n";

export function Pill({
    tone,
    children,
}: {
    tone: "ok" | "warn" | "bad" | "mute";
    children: ReactNode;
}) {
    return <span className={`pill pill-${tone}`}>{children}</span>;
}

export function Card({ children, className = "" }: { children: ReactNode; className?: string }) {
    return <div className={`card ${className}`}>{children}</div>;
}

export function Stat({
    label,
    value,
    note,
}: {
    label: string;
    value: ReactNode;
    note?: ReactNode;
}) {
    return (
        <Card>
            <div className="stat-label">{label}</div>
            <div className="stat-value">{value}</div>
            {note && <div className="stat-note">{note}</div>}
        </Card>
    );
}

export function Alert({
    tone = "bad",
    children,
}: {
    tone?: "ok" | "warn" | "bad";
    children: ReactNode;
}) {
    return <div className={`alert alert-${tone}`}>{children}</div>;
}

export function Empty({ title, hint }: { title: string; hint?: ReactNode }) {
    return (
        <div className="empty">
            <div style={{ fontWeight: 550, marginBottom: ".35rem" }}>{title}</div>
            {hint && <div style={{ fontSize: ".88rem" }}>{hint}</div>}
        </div>
    );
}

export function PageHead({
    title,
    subtitle,
    actions,
}: {
    title: string;
    subtitle?: ReactNode;
    actions?: ReactNode;
}) {
    return (
        <div className="page-head">
            <div>
                <h1>{title}</h1>
                {subtitle && <p>{subtitle}</p>}
            </div>
            {actions && <div className="row">{actions}</div>}
        </div>
    );
}

export function Pager({
    page,
    pageSize,
    total,
    onPage,
}: {
    page: number;
    pageSize: number;
    total: number;
    onPage: (page: number) => void;
}) {
    const t = useT();
    const pages = Math.max(1, Math.ceil(total / pageSize));
    if (total <= pageSize) return null;
    const from = page * pageSize + 1;
    const to = Math.min(total, (page + 1) * pageSize);
    return (
        <nav className="pager" aria-label={t("pager.label")}>
            <button className="btn-sm" disabled={page === 0} onClick={() => onPage(0)} aria-label={t("pager.first")}>«</button>
            <button className="btn-sm" disabled={page === 0} onClick={() => onPage(page - 1)}>{t("pager.previous")}</button>
            <span className="hint">
                {t("pager.page", { page: String(page + 1), pages: String(pages) })} ·{" "}
                {t("pager.range", { from: String(from), to: String(to), total: String(total) })}
            </span>
            <button className="btn-sm" disabled={page >= pages - 1} onClick={() => onPage(page + 1)}>{t("pager.next")}</button>
            <button className="btn-sm" disabled={page >= pages - 1} onClick={() => onPage(pages - 1)} aria-label={t("pager.last")}>»</button>
        </nav>
    );
}
