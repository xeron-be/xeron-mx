import { translateApiError } from "./i18n";

const BASE = "/api/v1";

export class ApiError extends Error {
    constructor(
        message: string,
        readonly status: number,
        readonly code: string = "",
        readonly body: Record<string, unknown> = {},
    ) {
        super(message);
    }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const res = await fetch(BASE + path, {
        ...init,
        headers: {
            ...(init.body ? { "Content-Type": "application/json" } : {}),
            ...init.headers,
        },
        credentials: "same-origin",
    });

    if (res.status === 204) return undefined as T;

    let body: unknown;
    const text = await res.text();
    try {
        body = text ? JSON.parse(text) : {};
    } catch {
        body = { error: text || res.statusText };
    }

    if (!res.ok) {
        const raw =
            typeof body === "object" && body !== null && "error" in body
                ? String((body as { error: unknown }).error)
                : "";
        const message = translateApiError(raw) || raw || `Request failed (${res.status})`;
        if (raw === "second_factor_setup_required") {
            window.dispatchEvent(new CustomEvent("xeronmx:second-factor-setup"));
        }
        throw new ApiError(message, res.status, raw, (body ?? {}) as Record<string, unknown>);
    }
    return body as T;
}

const post = <T,>(path: string, body?: unknown) =>
    request<T>(path, { method: "POST", body: body ? JSON.stringify(body) : undefined });

export interface SetupStatus {
    needs_setup: boolean;
    version: string;
    password_login: boolean;
    oidc: { enabled: boolean; ready?: boolean };
}

export interface User {
    id: number;
    email: string;
    role: "admin" | "operator" | "viewer";
    allowed_domains?: string[];
    last_login_at?: string | null;
    from_directory?: boolean;
    has_password?: boolean;
    totp_enabled?: boolean;
    recovery_codes_left?: number;
    webauthn_credentials?: number;
    second_factor_setup_required?: boolean;
}

export interface SecurityKey {
    id: number;
    name: string;
    created_at: string;
    last_used_at?: string | null;
}

export interface WebAuthnAssertion {
    credential_id: string;
    client_data_json: string;
    authenticator_data: string;
    signature: string;
}

export interface TOTPSetup {
    secret: string;
    uri: string;
    qr_code: string;
}

export interface UserAccount {
    id: number;
    email: string;
    role: "admin" | "operator" | "viewer";
    allowed_domains?: string[];
    has_password: boolean;
    is_sso: boolean;
    totp_enabled: boolean;
    security_keys?: number;
    created_at: string;
    last_login_at?: string | null;
}

export interface ApiToken {
    id: number;
    name: string;
    prefix: string;
    role: "admin" | "viewer";
    created_at: string;
    expires_at?: string | null;
    last_used_at?: string | null;
    expired: boolean;
}

export interface Webhook {
    id: number;
    name: string;
    url: string;
    events: string[];
    enabled: boolean;
    signed: boolean;
    created_at: string;
    last_error?: string;
    last_success_at?: string | null;
}

export interface Delivery {
    id: number;
    webhook_id: number;
    webhook_name: string;
    event: string;
    status: "pending" | "delivered" | "failed";
    attempts: number;
    status_code?: number;
    last_error?: string;
    created_at: string;
    next_attempt_at?: string | null;
    delivered_at?: string | null;
}

export interface EventCategory {
    name: string;
    types: string[];
}

export interface ClusterNode {
    node_id: string;
    advertise_url?: string;
    version?: string;
    role: "primary" | "follower";
    config_hash?: string;
    queue_pending: number;
    queue_bytes: number;
    domains: number;
    first_seen: string;
    last_seen: string;
    healthy: boolean;
    self: boolean;
    config_drift: boolean;
}

export interface ClusterState {
    enabled: boolean;
    node_id?: string;
    role?: "primary" | "follower";
    healthy_after?: number;
    nodes: ClusterNode[];
    healthy?: number;
    drifted?: number;
    queue_is_shared?: boolean;
}

export interface PrimaryState {
    is_up: boolean;
    last_check?: string | null;
    last_up?: string | null;
    last_down?: string | null;
    last_error?: string;
}

export interface Domain {
    id: number;
    name: string;
    primary_host: string;
    primary_port: number;
    primary_tls: "none" | "opportunistic" | "starttls" | "tls";
    retention_hours: number;
    max_queue_messages: number | null;
    monthly_send_limit: number | null;
    sent_this_month?: number;
    enabled: boolean;
    created_at: string;
    primary?: PrimaryState;
    pending?: number;
    recipients_count?: number;
    ses_status?: SESStatus;
    sending_level?: SendingLevel;
    fallback_hosts: string[];
    probe_interval_seconds: number | null;
    accept_mode: "always" | "outage";
    verify_recipients: boolean;
    mx_hostname: string;
    report_to: string[];
    availability_30d?: { percent: number; outages: number; downtime_seconds: number };
    recipient_checks?: { valid: number; invalid: number };
    mx_certificate?: { name: string; issued: boolean; last_error?: string };
}

export interface OutageMessages {
    held: number;
    delivered: number;
    pending: number;
    failed: number;
    expired: number;
    quarantined: number;
}

export interface Outage {
    id: number;
    started_at: string;
    ended_at: string | null;
    duration_seconds: number;
    error: string;
    reported_at?: string | null;
    messages?: OutageMessages;
}

export interface OutageHistory {
    days: number;
    availability: { percent: number; outages: number; downtime_seconds: number };
    outages: Outage[];
}

export interface MTASTSCheck {
    domain: string;
    mx_hostname: string;
    record: { found: boolean; id?: string; raw?: string; error?: string };
    policy: { found: boolean; mode?: string; mx?: string[]; max_age?: number; error?: string };
    covers_xeronmx?: boolean;
    tls_rpt: { found: boolean; rua?: string[]; raw?: string; error?: string };
    suggested_policy: string;
    suggested_records: DnsRecord[];
    problems: string[];
}

export interface RecipientSource {
    configured: boolean;
    provider?: "mailcow" | "posteio" | "stalwart" | "url";
    url?: string;
    username?: string;
    has_secret?: boolean;
    last_sync_at?: string | null;
    last_error?: string;
    last_count?: number;
}

export interface SyncOutcome {
    count: number;
    added: number;
    removed: number;
    catch_all: boolean;
    error?: string;
}

export interface ARCInfo {
    domain: string;
    enabled: boolean;
    key: null | {
        selector: string;
        algorithm: string;
        active: boolean;
        created_at: string;
        record: DnsRecord;
    };
}

export interface BulkResult {
    action: string;
    dry_run: boolean;
    matched: number;
    done: number;
    skipped: number;
}

export interface QueueFilter {
    status?: string;
    domain_id?: number;
    direction?: string;
    quarantined?: boolean;
    q?: string;
}

export type SendingLevel = "ok" | "warning" | "suspended";

export interface SendingLimits {
    window_hours: number;
    warn_bounce_percent: number;
    warn_min_bounces: number;
    suspend_bounce_percent: number;
    suspend_min_bounces: number;
    warn_complaints: number;
    suspend_complaints: number;
}

export interface SendingFeedback {
    kind: "bounce" | "complaint";
    sender: string;
    recipient: string;
    detail: string;
    occurred_at: string;
}

export interface SendingInfo {
    domain: string;
    monitored: boolean;
    suspended: boolean;
    suspended_at?: string | null;
    suspended_reason?: string;
    suspended_by?: string;
    level: SendingLevel;
    since?: string;
    sent?: number;
    bounces?: number;
    complaints?: number;
    bounce_percent?: number;
    limits?: SendingLimits;
    feedback?: SendingFeedback[];
}

export type SESStatus = "unknown" | "pending" | "verified" | "failed" | "error";

export interface SESRecord {
    type: string;
    name: string;
    value: string;
}

export interface SESInfo {
    enabled: boolean;
    domain: string;
    region?: string;
    status?: SESStatus;
    identity?: string;
    inherited?: boolean;
    managed?: boolean;
    records?: SESRecord[];
    last_error?: string;
    checked_at?: string | null;
    deletable?: boolean;
    dependents?: string[];
}

export interface SESOverview {
    enabled: boolean;
    region?: string;
    bounce_sender?: {
        sender: string;
        identity?: string;
        status: SESStatus;
        error?: string;
        checked_at?: string | null;
    };
    events?: {
        queue_url: string;
        last_poll_at?: string | null;
        last_error?: string;
        recorded: number;
    };
    protection?: SendingLimits;
}

export interface DKIMInfo {
    domain: string;
    configured: boolean;
    selector?: string;
    algorithm?: string;
    enabled?: boolean;
    created_at?: string;
    record?: {
        type: string;
        name: string;
        value: string;
        note?: string;
    };
}

export interface DKIMCheckResult {
    valid: boolean;
    found: boolean;
    matched: boolean;
    record_name: string;
    records?: string[];
    status?: string;
    error?: string;
}

export interface DMARCDNSCheck {
    valid: boolean;
    found: boolean;
    record_name?: string;
    records?: string[];
    policy?: string;
    subdomain_policy?: string;
    rua?: string[];
    adkim?: string;
    aspf?: string;
    status?: string;
    error?: string;
}

export interface DMARCInfo {
    domain: string;
    record: {
        type: string;
        name: string;
        value: string;
        note?: string;
    };
    dns: DMARCDNSCheck | null;
    arc_enabled: boolean;
}

export interface SecurityStatus {
    dnsbl: {
        enabled: boolean;
        zones: string[];
    };
    clamav: {
        enabled: boolean;
        addr?: string;
        status: "online" | "offline" | "disabled";
        action?: string;
    };
    rspamd: {
        enabled: boolean;
    };
}

export interface DNSBLTestResult {
    ip: string;
    listed: boolean;
    zone?: string;
    record?: string;
    duration?: number;
    details?: {
        zone: string;
        listed: boolean;
        record?: string;
        error?: string;
    }[];
}

export interface DomainStatus {
    id: number;
    name: string;
    enabled: boolean;
    is_up: boolean;
    since?: string | null;
    pending: number;
    last_error?: string;
    last_check?: string | null;
}

export interface Status {
    version: string;
    commit: string;
    draining?: boolean;
    disk?: {
        min_free_bytes: number;
        guard_enabled: boolean;
        available_bytes?: number;
        is_low?: boolean;
    };
    queue: {
        pending: number;
        pending_bytes: number;
        total: number;
        pending_quarantined?: number;
        max_messages: number;
        max_bytes: number;
        retention: string;
    };
    domains: DomainStatus[];
    all_primaries_up: boolean;
    dashboards_watching: number;
    quarantined: number;
    tls?: {
        source: "acme" | "self-signed";
        domain: string;
        since: string;
        last_error?: string;
    };
}

export interface Filter {
    id: number;
    name: string;
    field: "from" | "to" | "subject";
    pattern: string;
    action: "reject" | "quarantine" | "allow";
    enabled: boolean;
    priority: number;
    match_count: number;
    last_match_at?: string | null;
    created_at: string;
}

export interface FilterTestResult {
    matched: boolean;
    filter?: string;
    id?: number;
    field?: string;
    action?: string;
    value?: string;
    reason?: string;
}

export interface SMTPUser {
    id: number;
    username: string;
    allowed_domains: string[];
    enabled: boolean;
    created_at: string;
    last_used_at?: string | null;
}

export interface Message {
    quarantined_at?: string | null;
    quarantine_reason?: string;
    id: string;
    domain_id: number;
    from: string;
    to: string[];
    subject: string;
    size_bytes: number;
    received_at: string;
    expires_at: string;
    status: "queued" | "delivering" | "delivered" | "failed" | "expired";
    attempts: number;
    next_retry_at: string;
    last_error: string;
    delivered_at?: string | null;
    received_from: string;
    direction: "inbound" | "outbound";
    spam_action?: string;
    spam_score?: number | null;
    auth_results?: string;
    sender_authenticated?: boolean;
    malware_scan?: string;
}

export interface TimelineEvent {
    id: number;
    type: string;
    domain_id?: number | null;
    queue_id?: string | null;
    user_id?: number | null;
    user?: string;
    domain_name?: string;
    data?: Record<string, unknown>;
    created_at: string;
}

export interface DnsRecord {
    type: string;
    name: string;
    value: string;
    priority?: string;
    note?: string;
}

export interface DnsGuide {
    records: DnsRecord[];
    checklist: string[];
}

export interface ProbeResult {
    reachable: boolean;
    took_ms: number;
    error?: string;
    hint?: string;
}

export interface DomainInput {
    name?: string;
    primary_host?: string;
    primary_port?: number;
    primary_tls?: string;
    retention_hours?: number;
    monthly_send_limit?: number;
    enabled?: boolean;
    fallback_hosts?: string[];
    probe_interval_seconds?: number;
    accept_mode?: string;
    verify_recipients?: boolean;
    mx_hostname?: string;
    report_to?: string[];
}

export interface FlushResult {
    domain: string;
    primary_up: boolean;
    pulled_forward: number;
    pending?: number;
    last_check?: string;
    last_error?: string;
}

export interface FlushToken {
    configured: boolean;
    prefix?: string;
    created_at?: string;
    last_used_at?: string | null;
    token?: string;
    url?: string;
}

export interface StatusPage {
    enabled: boolean;
    title?: string;
    show_counts?: boolean;
    created_at?: string;
    path?: string;
    url?: string;
}

export interface EmergencyLink {
    id: number;
    recipient: string;
    created_by: string;
    created_at: string;
    expires_at: string;
    revoked_at?: string | null;
    last_used_at?: string | null;
    views: number;
    active: boolean;
}

export interface EmergencyAccess {
    enabled: boolean;
    max_hours: number;
    links: EmergencyLink[];
}

export interface UsageDay {
    day: string;
    received: number;
    received_bytes: number;
    delivered: number;
    failed: number;
    expired: number;
    sent: number;
    peak_held: number;
    outage_seconds: number;
}

export interface DomainUsage {
    id: number;
    name: string;
    totals: UsageDay;
    days: UsageDay[];
}

export interface UsageReport {
    from: string;
    to: string;
    domains: DomainUsage[];
}

export type UsageWindow = { days: number } | { month: string };

export interface ReplicationStatus {
    enabled: boolean;
    required?: boolean;
    takeover_after_seconds?: number;
    own?: { replicated: number; unreplicated: number };
    holding: { node: string; messages: number; bytes: number; oldest_stored_at: string }[];
}

function usageQuery(w: UsageWindow, csv = false): string {
    const q = new URLSearchParams("days" in w ? { days: String(w.days) } : { month: w.month });
    if (csv) q.set("format", "csv");
    return q.toString();
}

export function usageCSVURL(w: UsageWindow, domainId?: number): string {
    const path = domainId ? `/domains/${domainId}/usage` : "/usage";
    return `${BASE}${path}?${usageQuery(w, true)}`;
}

export const api = {
    setupStatus: () => request<SetupStatus>("/setup"),
    setup: (email: string, password: string) => post<User>("/setup", { email, password }),

    login: (email: string, password: string, code?: string, webauthn?: WebAuthnAssertion) =>
        post<User>("/auth/login", { email, password, ...(code ? { code } : {}), ...(webauthn ? { webauthn } : {}) }),
    securityKeys: () => request<{ credentials: SecurityKey[] }>("/auth/webauthn"),
    securityKeyBegin: (password: string) =>
        post<{ publicKey: Record<string, unknown> }>("/auth/webauthn/register/begin", { password }),
    securityKeyFinish: (body: { name: string; client_data_json: string; attestation_object: string }) =>
        post<SecurityKey>("/auth/webauthn/register/finish", body),
    deleteSecurityKey: (id: number, password: string) =>
        request<{ deleted: number }>(`/auth/webauthn/${id}`, { method: "DELETE", body: JSON.stringify({ password }) }),
    changePassword: (current_password: string, new_password: string) =>
        post<{ changed: boolean }>("/auth/password", { current_password, new_password }),
    totpSetup: (password: string) => post<TOTPSetup>("/auth/totp/setup", { password }),
    totpEnable: (code: string) => post<{ recovery_codes: string[] }>("/auth/totp/enable", { code }),
    totpDisable: (password: string, code: string) =>
        post<{ enabled: boolean }>("/auth/totp/disable", { password, code }),
    totpRecoveryCodes: (password: string, code: string) =>
        post<{ recovery_codes: string[] }>("/auth/totp/recovery-codes", { password, code }),
    logout: () => post<{ status: string }>("/auth/logout"),
    me: () => request<User>("/auth/me"),

    status: () => request<Status>("/status"),

    listDomains: () => request<{ domains: Domain[] }>("/domains"),
    createDomain: (input: DomainInput) => post<Domain>("/domains", input),
    updateDomain: (id: number, input: DomainInput) =>
        request<Domain>(`/domains/${id}`, { method: "PATCH", body: JSON.stringify(input) }),
    deleteDomain: (id: number, force = false, deleteSESIdentity = false) => {
        const params = new URLSearchParams();
        if (force) params.set("force", "true");
        if (deleteSESIdentity) params.set("ses_identity", "delete");
        const query = params.toString();
        return request<{ deleted: string }>(`/domains/${id}${query ? `?${query}` : ""}`, {
            method: "DELETE",
        });
    },
    sesOverview: () => request<SESOverview>("/ses"),
    getSES: (id: number) => request<SESInfo>(`/domains/${id}/ses`),
    checkSES: (id: number) => post<SESInfo>(`/domains/${id}/ses/check`),
    getSending: (id: number) => request<SendingInfo>(`/domains/${id}/sending`),
    suspendSending: (id: number) => post<SendingInfo>(`/domains/${id}/sending/suspend`),
    resumeSending: (id: number) => post<SendingInfo>(`/domains/${id}/sending/resume`),
    testDomain: (id: number) => post<ProbeResult>(`/domains/${id}/test`),
    domainDns: (id: number) => request<DnsGuide>(`/domains/${id}/dns`),
    getDKIM: (id: number) => request<DKIMInfo>(`/domains/${id}/dkim`),
    checkDKIM: (id: number) =>
        request<DKIMCheckResult>(`/domains/${id}/dkim/check`, { method: "POST" }),
    createDKIM: (id: number, body?: { selector?: string; algorithm?: string }) =>
        post<DKIMInfo>(`/domains/${id}/dkim`, body ?? {}),
    updateDKIM: (id: number, enabled: boolean, force = false) =>
        request<DKIMInfo>(`/domains/${id}/dkim`, {
            method: "PATCH",
            body: JSON.stringify({ enabled, force }),
        }),
    deleteDKIM: (id: number) =>
        request<{ status: string }>(`/domains/${id}/dkim`, { method: "DELETE" }),
    getRecipients: (id: number) => request<{ recipients: string[] }>(`/domains/${id}/recipients`),
    setRecipients: (id: number, recipients: string[]) =>
        request<{ recipients: string[] }>(`/domains/${id}/recipients`, {
            method: "PUT",
            body: JSON.stringify({ recipients }),
        }),
    outages: (id: number, days = 30) => request<OutageHistory>(`/domains/${id}/outages?days=${days}`),
    checkMTASTS: (id: number) => request<MTASTSCheck>(`/domains/${id}/mta-sts`),
    flushDomain: (id: number) => post<FlushResult>(`/domains/${id}/flush`),
    getFlushToken: (id: number) => request<FlushToken>(`/domains/${id}/flush-token`),
    createFlushToken: (id: number) => post<FlushToken>(`/domains/${id}/flush-token`),
    deleteFlushToken: (id: number) => request<FlushToken>(`/domains/${id}/flush-token`, { method: "DELETE" }),
    getStatusPage: (id: number) => request<StatusPage>(`/domains/${id}/status-page`),
    setStatusPage: (id: number, body: { title?: string; show_counts?: boolean; new_link?: boolean }) =>
        request<StatusPage>(`/domains/${id}/status-page`, { method: "PUT", body: JSON.stringify(body) }),
    deleteStatusPage: (id: number) => request<StatusPage>(`/domains/${id}/status-page`, { method: "DELETE" }),
    getEmergency: (id: number) => request<EmergencyAccess>(`/domains/${id}/emergency`),
    setEmergency: (id: number, enabled: boolean) =>
        request<EmergencyAccess>(`/domains/${id}/emergency`, { method: "PUT", body: JSON.stringify({ enabled }) }),
    createEmergencyLink: (id: number, recipient: string, hours: number) =>
        post<{ id: number; recipient: string; expires_at: string; url: string }>(`/domains/${id}/emergency/links`, {
            recipient,
            hours,
        }),
    revokeEmergencyLink: (id: number, link: number) =>
        request<unknown>(`/domains/${id}/emergency/links/${link}`, { method: "DELETE" }),
    usage: (w: UsageWindow) => request<UsageReport>(`/usage?${usageQuery(w)}`),
    domainUsage: (id: number, w: UsageWindow) => request<UsageReport>(`/domains/${id}/usage?${usageQuery(w)}`),
    clearRecipientChecks: (id: number) =>
        request<{ cleared: boolean }>(`/domains/${id}/recipient-checks`, { method: "DELETE" }),
    getRecipientSource: (id: number) => request<RecipientSource>(`/domains/${id}/recipient-source`),
    setRecipientSource: (id: number, body: { provider: string; url: string; username?: string; secret?: string }) =>
        request<RecipientSource>(`/domains/${id}/recipient-source`, { method: "PUT", body: JSON.stringify(body) }),
    deleteRecipientSource: (id: number) =>
        request<RecipientSource>(`/domains/${id}/recipient-source`, { method: "DELETE" }),
    syncRecipientSource: (id: number) =>
        post<{ outcome: SyncOutcome; source: RecipientSource }>(`/domains/${id}/recipient-source/sync`),
    getDMARC: (id: number) => request<DMARCInfo>(`/domains/${id}/dmarc`),
    checkDMARC: (id: number) =>
        request<DMARCDNSCheck>(`/domains/${id}/dmarc/check`, { method: "POST" }),

    listQueue: (
        params: {
            status?: string;
            domain_id?: number;
            direction?: string;
            limit?: number;
            offset?: number;
            quarantined?: boolean;
            q?: string;
        } = {},
    ) => {
        const q = new URLSearchParams();
        if (params.q) q.set("q", params.q);
        if (params.offset) q.set("offset", String(params.offset));
        if (params.status) q.set("status", params.status);
        if (params.domain_id) q.set("domain_id", String(params.domain_id));
        if (params.direction) q.set("direction", params.direction);
        if (params.limit) q.set("limit", String(params.limit));
        if (params.quarantined !== undefined) q.set("quarantined", String(params.quarantined));
        const suffix = q.toString() ? `?${q}` : "";
        return request<{ messages: Message[]; count: number; total: number }>(`/queue${suffix}`);
    },
    bulkQueue: (body: {
        action: "retry" | "delete" | "release";
        ids?: string[];
        filter?: { domain_id?: number; status?: string; direction?: string; quarantined?: string; q?: string };
        dry_run?: boolean;
    }) => post<BulkResult>("/queue/bulk", body),
    retryMessage: (id: string) => post<{ status: string }>(`/queue/${id}/retry`),
    deleteMessage: (id: string) =>
        request<{ deleted: string }>(`/queue/${id}`, { method: "DELETE" }),
    rawMessageUrl: (id: string) => `${BASE}/queue/${id}/raw`,
    releaseMessage: (id: string) => post<{ released: string }>(`/queue/${id}/release`),

    listFilters: () => request<{ filters: Filter[] }>("/filters"),
    createFilter: (f: {
        name: string;
        field: string;
        pattern: string;
        action: string;
        priority?: number;
    }) => post<Filter>("/filters", f),
    updateFilter: (id: number, changes: Partial<Filter>) =>
        request<Filter>(`/filters/${id}`, {
            method: "PATCH",
            body: JSON.stringify(changes),
        }),
    deleteFilter: (id: number) =>
        request<{ deleted: number }>(`/filters/${id}`, { method: "DELETE" }),
    testFilters: (body: {
        from?: string;
        to?: string[];
        subject?: string;
        pattern?: string;
        field?: string;
    }) => post<FilterTestResult>("/filters/test", body),

    listEvents: (params: { limit?: number; offset?: number; q?: string; types?: string[]; order?: "asc" | "desc" } = {}) => {
        const q = new URLSearchParams();
        q.set("limit", String(params.limit ?? 100));
        if (params.offset) q.set("offset", String(params.offset));
        if (params.q) q.set("q", params.q);
        if (params.q && params.types?.length) q.set("types", params.types.join(","));
        if (params.order === "asc") q.set("order", "asc");
        return request<{ events: TimelineEvent[]; count: number; total: number }>(`/events?${q}`);
    },

    listSMTPUsers: () => request<{ accounts: SMTPUser[] }>("/smtp-users"),
    createSMTPUser: (username: string, password: string, allowedDomains: string[]) =>
        post<SMTPUser>("/smtp-users", {
            username,
            password,
            allowed_domains: allowedDomains,
        }),
    updateSMTPUser: (id: number, enabled: boolean) =>
        request<{ id: number }>(`/smtp-users/${id}`, {
            method: "PATCH",
            body: JSON.stringify({ enabled }),
        }),
    deleteSMTPUser: (id: number) =>
        request<{ deleted: number }>(`/smtp-users/${id}`, { method: "DELETE" }),

    listTokens: () => request<{ tokens: ApiToken[] }>("/tokens"),
    createToken: (body: { name: string; role: string; expires_in?: string }) =>
        post<{ token: ApiToken; secret: string; notice: string }>("/tokens", body),
    deleteToken: (id: number) =>
        request<{ deleted: number }>(`/tokens/${id}`, { method: "DELETE" }),

    listUsers: () => request<{ users: UserAccount[] }>("/users"),
    createUser: (body: { email: string; role: string; password?: string; allowed_domains?: string[] }) =>
        post<UserAccount>("/users", body),
    updateUser: (id: number, body: { role?: string; allowed_domains?: string[]; reset_totp?: boolean }) =>
        request<UserAccount>(`/users/${id}`, {
            method: "PATCH",
            body: JSON.stringify(body),
        }),
    updateUserRole: (id: number, role: string) =>
        request<UserAccount>(`/users/${id}`, {
            method: "PATCH",
            body: JSON.stringify({ role }),
        }),
    deleteUser: (id: number) =>
        request<{ ok: boolean }>(`/users/${id}`, { method: "DELETE" }),

    listWebhooks: () => request<{ webhooks: Webhook[]; enabled: boolean }>("/webhooks"),
    webhookEventTypes: () =>
        request<{ categories: EventCategory[] }>("/webhooks/events"),
    createWebhook: (body: {
        name: string;
        url: string;
        events: string[];
        secret?: string | null;
    }) => post<{ webhook: Webhook; secret?: string; notice?: string }>("/webhooks", body),
    updateWebhook: (id: number, changes: Record<string, unknown>) =>
        request<{ webhook: Webhook; secret?: string }>(`/webhooks/${id}`, {
            method: "PATCH",
            body: JSON.stringify(changes),
        }),
    deleteWebhook: (id: number) =>
        request<{ deleted: number }>(`/webhooks/${id}`, { method: "DELETE" }),
    testWebhook: (id: number) =>
        post<{ ok: boolean; status: number; error?: string }>(`/webhooks/${id}/test`),
    listDeliveries: (webhookId?: number, limit = 30) => {
        const q = new URLSearchParams({ limit: String(limit) });
        if (webhookId) q.set("webhook_id", String(webhookId));
        return request<{ deliveries: Delivery[] }>(`/webhooks/deliveries?${q}`);
    },

    cluster: () => request<ClusterState>("/cluster"),
    replication: () => request<ReplicationStatus>("/cluster/replication"),
    forgetNode: (id: string) =>
        request<{ forgotten: string }>(`/cluster/nodes/${encodeURIComponent(id)}`, {
            method: "DELETE",
        }),

    getARC: () => request<ARCInfo>("/arc"),
    createARC: (algorithm: string) => post<ARCInfo>("/arc", { algorithm }),
    setARCActive: (enabled: boolean, force = false) =>
        request<ARCInfo>("/arc", { method: "PATCH", body: JSON.stringify({ enabled, force }) }),
    deleteARC: () => request<ARCInfo>("/arc", { method: "DELETE" }),
    checkARC: () => post<DKIMCheckResult>("/arc/check"),

    getSecurityStatus: () => request<SecurityStatus>("/security/status"),
    testDNSBL: (ip: string) => post<DNSBLTestResult>("/security/dnsbl/test", { ip }),

    getDrain: () =>
        request<{ draining: boolean; pending: number; pending_bytes: number }>("/maintenance/drain"),
    setDrain: (enabled: boolean) =>
        post<{ draining: boolean; pending: number; pending_bytes: number }>("/maintenance/drain", { enabled }),
};

export const ssoLoginURL = `${BASE}/auth/oidc/login`;

export function subscribeLive(onEvent: (type: string) => void): () => void {
    const source = new EventSource(`${BASE}/live`);
    source.onmessage = (e) => {
        try {
            const parsed = JSON.parse(e.data) as { type?: string };
            if (parsed.type) onEvent(parsed.type);
        } catch {
        }
    };
    return () => source.close();
}
