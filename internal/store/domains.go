package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

func (db *DB) CreateDomain(ctx context.Context, d *Domain) (int64, error) {
	now := time.Now().UTC()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("store: begin create domain: %w", err)
	}
	defer tx.Rollback()

	fallback, reportTo := listJSON(d.FallbackHosts), listJSON(d.ReportTo)
	res, err := tx.ExecContext(ctx, `
		INSERT INTO domains (name, primary_host, primary_port, primary_tls,
		                     max_queue_messages, monthly_send_limit, retention_hours, enabled,
		                     created_at, updated_at,
		                     fallback_hosts, probe_interval_seconds, accept_mode,
		                     verify_recipients, mx_hostname, report_to)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		normalizeDomain(d.Name), d.PrimaryHost, d.PrimaryPort, d.PrimaryTLS,
		d.MaxQueueMessages, d.MonthlySendLimit, d.RetentionHours, boolToInt(d.Enabled),
		formatTime(now), formatTime(now),
		fallback, d.ProbeInterval, acceptMode(d.AcceptMode),
		boolToInt(d.VerifyRecipients), normalizeDomain(d.MXHostname), reportTo)
	if err != nil {
		return 0, fmt.Errorf("store: create domain: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO primary_status (domain_id, is_up) VALUES (?, 0)`, id); err != nil {
		return 0, fmt.Errorf("store: seed primary status: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}

func (db *DB) DomainByName(ctx context.Context, name string) (*Domain, error) {
	return db.scanDomain(db.QueryRowContext(ctx, domainCols+` WHERE name = ?`, normalizeDomain(name)))
}

func (db *DB) DomainByID(ctx context.Context, id int64) (*Domain, error) {
	return db.scanDomain(db.QueryRowContext(ctx, domainCols+` WHERE id = ?`, id))
}

func (db *DB) ListDomains(ctx context.Context) ([]*Domain, error) {
	rows, err := db.QueryContext(ctx, domainCols+` ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("store: list domains: %w", err)
	}
	defer rows.Close()

	var out []*Domain
	for rows.Next() {
		d, err := scanDomainRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (db *DB) UpdateDomain(ctx context.Context, d *Domain) error {
	return db.exec(ctx, `
		UPDATE domains
		SET primary_host = ?, primary_port = ?, primary_tls = ?,
		    max_queue_messages = ?, monthly_send_limit = ?, retention_hours = ?, enabled = ?,
		    updated_at = ?,
		    fallback_hosts = ?, probe_interval_seconds = ?, accept_mode = ?,
		    verify_recipients = ?, mx_hostname = ?, report_to = ?
		WHERE id = ?`,
		d.PrimaryHost, d.PrimaryPort, d.PrimaryTLS, d.MaxQueueMessages, d.MonthlySendLimit,
		d.RetentionHours, boolToInt(d.Enabled), formatTime(time.Now().UTC()),
		listJSON(d.FallbackHosts), d.ProbeInterval, acceptMode(d.AcceptMode),
		boolToInt(d.VerifyRecipients), normalizeDomain(d.MXHostname), listJSON(d.ReportTo), d.ID)
}

func (db *DB) DeleteDomain(ctx context.Context, id int64) error {
	return db.exec(ctx, `DELETE FROM domains WHERE id = ?`, id)
}

const domainCols = `
	SELECT id, name, primary_host, primary_port, primary_tls,
	       max_queue_messages, monthly_send_limit, retention_hours, enabled, created_at, updated_at,
	       fallback_hosts, probe_interval_seconds, accept_mode, verify_recipients, mx_hostname, report_to
	FROM domains`

type rowScanner interface {
	Scan(dest ...any) error
}

func (db *DB) scanDomain(row rowScanner) (*Domain, error) {
	d, err := scanDomainRow(row)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	return d, err
}

func scanDomainRow(row rowScanner) (*Domain, error) {
	var (
		d        Domain
		maxQueue sql.NullInt64
		maxSent  sql.NullInt64
		enabled  int
		created  string
		updated  string
		fallback string
		probe    sql.NullInt64
		verify   int
		reportTo string
	)
	if err := row.Scan(&d.ID, &d.Name, &d.PrimaryHost, &d.PrimaryPort, &d.PrimaryTLS,
		&maxQueue, &maxSent, &d.RetentionHours, &enabled, &created, &updated,
		&fallback, &probe, &d.AcceptMode, &verify, &d.MXHostname, &reportTo); err != nil {
		if err == sql.ErrNoRows {
			return nil, sql.ErrNoRows
		}
		return nil, fmt.Errorf("store: scan domain: %w", err)
	}
	if maxQueue.Valid {
		d.MaxQueueMessages = &maxQueue.Int64
	}
	if maxSent.Valid {
		d.MonthlySendLimit = &maxSent.Int64
	}
	d.Enabled = enabled != 0
	d.VerifyRecipients = verify != 0
	if probe.Valid {
		n := int(probe.Int64)
		d.ProbeInterval = &n
	}
	d.FallbackHosts = parseList(fallback)
	d.ReportTo = parseList(reportTo)
	var err error
	if d.CreatedAt, err = parseTime(created); err != nil {
		return nil, err
	}
	if d.UpdatedAt, err = parseTime(updated); err != nil {
		return nil, err
	}
	return &d, nil
}

func (db *DB) RecordProbe(ctx context.Context, domainID int64, ok bool, probeErr string, failureThreshold, successThreshold int, now time.Time) (flipped bool, isUp bool, err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, false, fmt.Errorf("store: begin probe: %w", err)
	}
	defer tx.Rollback()

	var (
		wasUp        int
		failures     int
		success      int
		neverProbed  int
		failingSince sql.NullString
	)
	err = tx.QueryRowContext(ctx, `
		SELECT is_up, consecutive_failures, consecutive_success, last_check IS NULL, failing_since
		FROM primary_status WHERE domain_id = ?`, domainID).
		Scan(&wasUp, &failures, &success, &neverProbed, &failingSince)
	if err == sql.ErrNoRows {
		return false, false, ErrNotFound
	}
	if err != nil {
		return false, false, fmt.Errorf("store: read probe state: %w", err)
	}

	isUp = wasUp != 0
	if ok {
		success++
		failures = 0
		if !isUp && success >= successThreshold {
			isUp, flipped = true, true
		}
	} else {
		failures++
		success = 0
		switch {
		case isUp && failures >= failureThreshold:
			isUp, flipped = false, true
		case neverProbed != 0:
			flipped = true
		}
	}

	since := now
	if ok {
		failingSince = sql.NullString{}
	} else if failingSince.Valid && failures > 1 {
		if t, perr := parseTime(failingSince.String); perr == nil {
			since = t
		}
	} else {
		failingSince = sql.NullString{String: formatTime(now), Valid: true}
	}

	set := `is_up = ?, last_check = ?, consecutive_failures = ?, consecutive_success = ?, last_error = ?, failing_since = ?`
	args := []any{boolToInt(isUp), formatTime(now), failures, success, truncate(probeErr, 500), failingSince}
	if flipped {
		if isUp {
			set += `, last_up = ?`
		} else {
			set += `, last_down = ?`
		}
		args = append(args, formatTime(now))
	}
	args = append(args, domainID)

	if _, err := tx.ExecContext(ctx,
		`UPDATE primary_status SET `+set+` WHERE domain_id = ?`, args...); err != nil {
		return false, false, fmt.Errorf("store: update probe state: %w", err)
	}
	if flipped {
		if isUp {
			err = closeOutage(ctx, tx, domainID, now)
		} else {
			err = openOutage(ctx, tx, domainID, since, probeErr)
		}
		if err != nil {
			return false, false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, false, err
	}
	return flipped, isUp, nil
}

func (db *DB) PrimaryStatusFor(ctx context.Context, domainID int64) (*PrimaryStatus, error) {
	var (
		s                           PrimaryStatus
		isUp                        int
		lastCheck, lastUp, lastDown sql.NullString
	)
	err := db.QueryRowContext(ctx, `
		SELECT domain_id, is_up, last_check, last_up, last_down,
		       consecutive_failures, consecutive_success, last_error
		FROM primary_status WHERE domain_id = ?`, domainID).
		Scan(&s.DomainID, &isUp, &lastCheck, &lastUp, &lastDown,
			&s.ConsecutiveFailures, &s.ConsecutiveSuccess, &s.LastError)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: primary status: %w", err)
	}
	s.IsUp = isUp != 0
	if s.LastCheck, err = nullTime(lastCheck); err != nil {
		return nil, err
	}
	if s.LastUp, err = nullTime(lastUp); err != nil {
		return nil, err
	}
	if s.LastDown, err = nullTime(lastDown); err != nil {
		return nil, err
	}
	return &s, nil
}

const (
	EventMailReceived         = "mail_received"
	EventMailDelivered        = "mail_delivered"
	EventMailDeferred         = "mail_deferred"
	EventMailFailed           = "mail_failed"
	EventMailExpired          = "mail_expired"
	EventMailRejected         = "mail_rejected"
	EventMailQuarantined      = "mail_quarantined"
	EventPrimaryUp            = "primary_up"
	EventPrimaryDown          = "primary_down"
	EventQueueFull            = "queue_full"
	EventAdminRead            = "admin_read_message"
	EventAdminDelete          = "admin_delete_message"
	EventAdminRetry           = "admin_retry_message"
	EventLogin                = "login"
	EventLoginFailed          = "login_failed"
	EventStartup              = "startup"
	EventMaintenanceDrain     = "maintenance_drain"
	EventSendLimitReached     = "send_limit_reached"
	EventSESVerified          = "ses_identity_verified"
	EventSESFailed            = "ses_identity_failed"
	EventSESDeleted           = "ses_identity_deleted"
	EventSendingWarning       = "sending_reputation_warning"
	EventSendingSuspended     = "sending_suspended"
	EventSendingResumed       = "sending_resumed"
	EventOutageReport         = "outage_report"
	EventBulkAction           = "admin_bulk_action"
	EventRecipientsSynced     = "recipients_synced"
	EventRecipientsSyncFailed = "recipients_sync_failed"
)

type Event struct {
	ID        int64          `json:"id"`
	Type      string         `json:"type"`
	DomainID  *int64         `json:"domain_id,omitempty"`
	QueueID   *string        `json:"queue_id,omitempty"`
	UserID    *int64         `json:"user_id,omitempty"`
	Data      map[string]any `json:"data,omitempty"`
	CreatedAt time.Time      `json:"created_at"`

	User       string `json:"user,omitempty"`
	DomainName string `json:"domain_name,omitempty"`
}

func (db *DB) RecordEvent(ctx context.Context, e *Event) error {
	data := "{}"
	if e.Data != nil {
		raw, err := json.Marshal(e.Data)
		if err != nil {
			return fmt.Errorf("store: marshal event data: %w", err)
		}
		data = string(raw)
	}
	_, err := db.ExecContext(ctx, `
		INSERT INTO events (type, domain_id, queue_id, user_id, data, created_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		e.Type, e.DomainID, e.QueueID, e.UserID, data, formatTime(time.Now().UTC()))
	if err != nil {
		return fmt.Errorf("store: record event: %w", err)
	}
	return nil
}

func (db *DB) ListEvents(ctx context.Context, limit int) ([]*Event, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := db.QueryContext(ctx, `
		SELECT id, type, domain_id, queue_id, user_id, data, created_at
		FROM events ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("store: list events: %w", err)
	}
	defer rows.Close()
	return scanEvents(rows)
}

func (db *DB) ListEventsForDomains(ctx context.Context, domainIDs []int64, limit int) ([]*Event, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	if len(domainIDs) == 0 {
		return []*Event{}, nil
	}
	placeholders := make([]string, len(domainIDs))
	args := make([]any, len(domainIDs))
	for i, id := range domainIDs {
		placeholders[i] = "?"
		args[i] = id
	}
	args = append(args, limit)
	query := fmt.Sprintf(`
		SELECT id, type, domain_id, queue_id, user_id, data, created_at
		FROM events
		WHERE domain_id IN (%s)
		ORDER BY id DESC LIMIT ?`, strings.Join(placeholders, ","))
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list events for domains: %w", err)
	}
	defer rows.Close()
	return scanEvents(rows)
}

type EventFilter struct {
	DomainIDs   []int64
	Search      string
	SearchTypes []string
	Limit       int
	Offset      int
	OldestFirst bool
}

func (f EventFilter) where() (string, []any) {
	var args []any
	query := ` WHERE 1=1`
	if f.DomainIDs != nil {
		if len(f.DomainIDs) == 0 {
			return ` WHERE 1=0`, nil
		}
		placeholders := make([]string, len(f.DomainIDs))
		for i, id := range f.DomainIDs {
			placeholders[i] = "?"
			args = append(args, id)
		}
		query += fmt.Sprintf(` AND domain_id IN (%s)`, strings.Join(placeholders, ","))
	}
	if term := strings.TrimSpace(f.Search); term != "" {
		like := "%" + likeEscaper.Replace(strings.ToLower(term)) + "%"
		cond := `lower(type) LIKE ? ESCAPE '\' OR lower(data) LIKE ? ESCAPE '\'
			OR lower(coalesce(queue_id, '')) LIKE ? ESCAPE '\'
			OR domain_id IN (SELECT id FROM domains WHERE lower(name) LIKE ? ESCAPE '\')
			OR user_id IN (SELECT id FROM users WHERE lower(email) LIKE ? ESCAPE '\')`
		args = append(args, like, like, like, like, like)
		if len(f.SearchTypes) > 0 {
			placeholders := make([]string, len(f.SearchTypes))
			for i, t := range f.SearchTypes {
				placeholders[i] = "?"
				args = append(args, t)
			}
			cond += fmt.Sprintf(` OR type IN (%s)`, strings.Join(placeholders, ","))
		}
		query += ` AND (` + cond + `)`
	}
	return query, args
}

func (db *DB) ListEventsPage(ctx context.Context, f EventFilter) ([]*Event, error) {
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 100
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	where, args := f.where()
	order := ` ORDER BY id DESC`
	if f.OldestFirst {
		order = ` ORDER BY id ASC`
	}
	args = append(args, f.Limit, f.Offset)
	rows, err := db.QueryContext(ctx, `
		SELECT id, type, domain_id, queue_id, user_id, data, created_at
		FROM events`+where+order+` LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list events: %w", err)
	}
	defer rows.Close()
	return scanEvents(rows)
}

func (db *DB) CountEvents(ctx context.Context, f EventFilter) (int64, error) {
	where, args := f.where()
	var n int64
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM events`+where, args...).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: count events: %w", err)
	}
	return n, nil
}

func scanEvents(rows *sql.Rows) ([]*Event, error) {
	var out []*Event
	for rows.Next() {
		var (
			e        Event
			domainID sql.NullInt64
			queueID  sql.NullString
			userID   sql.NullInt64
			data     string
			created  string
		)
		if err := rows.Scan(&e.ID, &e.Type, &domainID, &queueID, &userID, &data, &created); err != nil {
			return nil, fmt.Errorf("store: scan event: %w", err)
		}
		if domainID.Valid {
			e.DomainID = &domainID.Int64
		}
		if queueID.Valid {
			e.QueueID = &queueID.String
		}
		if userID.Valid {
			e.UserID = &userID.Int64
		}
		if err := json.Unmarshal([]byte(data), &e.Data); err != nil {
			e.Data = map[string]any{}
		}
		var err error
		if e.CreatedAt, err = parseTime(created); err != nil {
			return nil, err
		}
		out = append(out, &e)
	}
	return out, rows.Err()
}

func (db *DB) PurgeEvents(ctx context.Context, keep int64) (int64, error) {
	res, err := db.ExecContext(ctx, `
		DELETE FROM events WHERE id <= (
			SELECT COALESCE(MIN(id), 0) FROM (
				SELECT id FROM events ORDER BY id DESC LIMIT ?
			)
		) - 1`, keep)
	if err != nil {
		return 0, fmt.Errorf("store: purge events: %w", err)
	}
	return res.RowsAffected()
}

func normalizeDomain(s string) string {
	return strings.ToLower(strings.TrimSpace(strings.TrimSuffix(s, ".")))
}

func listJSON(list []string) string {
	clean := make([]string, 0, len(list))
	for _, v := range list {
		if v = strings.TrimSpace(v); v != "" {
			clean = append(clean, v)
		}
	}
	raw, err := json.Marshal(clean)
	if err != nil {
		return "[]"
	}
	return string(raw)
}

func parseList(raw string) []string {
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil
	}
	return out
}

func acceptMode(m string) string {
	if m == AcceptOutage {
		return AcceptOutage
	}
	return AcceptAlways
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

const (
	EventDomainAdded    = "domain_added"
	EventDomainDeleted  = "domain_deleted"
	EventMailReleased   = "mail_released"
	EventFilterCreated  = "filter_created"
	EventFilterDeleted  = "filter_deleted"
	EventDKIMCreated    = "dkim_key_created"
	EventDKIMDeleted    = "dkim_key_deleted"
	EventRouteCreated   = "route_created"
	EventRouteDeleted   = "route_deleted"
	EventSMTPUserAdded  = "smtp_user_created"
	EventSMTPUserGone   = "smtp_user_deleted"
	EventConfigImported = "config_imported"
	EventTokenCreated   = "api_token_created"
	EventTokenDeleted   = "api_token_deleted"
	EventWebhookCreated = "webhook_created"
	EventWebhookUpdated = "webhook_updated"
	EventWebhookDeleted = "webhook_deleted"
	EventClusterSynced  = "cluster_config_synced"

	EventDomainFlushed      = "domain_flushed"
	EventReplicasTakenOver  = "replicas_taken_over"
	EventMailHandedOver     = "mail_handed_over"
	EventEmergencyAccess    = "emergency_access"
	EventEmergencyLinkMade  = "emergency_link_created"
	EventEmergencyLinkGone  = "emergency_link_revoked"
	EventEmergencyAccessSet = "emergency_access_set"
	EventStatusPageSet      = "status_page_set"
	EventStatusPageDeleted  = "status_page_deleted"
	EventFlushTokenCreated  = "flush_token_created"
	EventFlushTokenDeleted  = "flush_token_deleted"

	EventDomainUpdated          = "domain_updated"
	EventSMTPUserUpdated        = "smtp_user_updated"
	EventDKIMUpdated            = "dkim_key_updated"
	EventRouteUpdated           = "route_updated"
	EventFilterUpdated          = "filter_updated"
	EventRecipientChecksCleared = "recipient_checks_cleared"
	EventNodeForgotten          = "cluster_node_forgotten"
)

type EventCategory struct {
	Name  string   `json:"name"`
	Types []string `json:"types"`
}

func EventCatalogue() []EventCategory {
	return []EventCategory{
		{Name: "mail", Types: []string{
			EventMailReceived, EventMailDelivered, EventMailDeferred,
			EventMailFailed, EventMailExpired, EventMailRejected,
			EventMailQuarantined, EventMailReleased,
		}},
		{Name: "health", Types: []string{
			EventPrimaryUp, EventPrimaryDown, EventQueueFull, EventStartup,
			EventSESVerified, EventSESFailed,
			EventSendingWarning, EventSendingSuspended,
			EventOutageReport, EventRecipientsSynced, EventRecipientsSyncFailed,
			EventReplicasTakenOver, EventMailHandedOver, EventDomainFlushed,
		}},
		{Name: "admin", Types: []string{
			EventLogin, EventLoginFailed, EventAdminRead, EventAdminDelete,
			EventAdminRetry, EventDomainAdded, EventDomainDeleted,
			EventSMTPUserAdded, EventSMTPUserGone, EventFilterCreated,
			EventFilterDeleted, EventDKIMCreated, EventDKIMDeleted,
			EventRouteCreated, EventRouteDeleted, EventConfigImported,
			EventTokenCreated, EventTokenDeleted, EventWebhookCreated,
			EventWebhookUpdated, EventWebhookDeleted, EventClusterSynced,
			EventSESDeleted, EventSendingResumed, EventBulkAction,
			EventEmergencyAccess, EventEmergencyLinkMade, EventEmergencyLinkGone,
			EventEmergencyAccessSet, EventStatusPageSet, EventStatusPageDeleted,
			EventFlushTokenCreated, EventFlushTokenDeleted,
			EventDomainUpdated, EventSMTPUserUpdated, EventDKIMUpdated,
			EventRouteUpdated, EventFilterUpdated, EventRecipientChecksCleared,
			EventNodeForgotten,
		}},
	}
}

func KnownEventType(t string) bool {
	for _, cat := range EventCatalogue() {
		for _, known := range cat.Types {
			if known == t {
				return true
			}
		}
	}
	return false
}
