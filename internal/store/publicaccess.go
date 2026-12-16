package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

type StatusPage struct {
	DomainID   int64
	Token      string
	Title      string
	ShowCounts bool
	CreatedAt  time.Time
}

func (db *DB) SaveStatusPage(ctx context.Context, p *StatusPage) error {
	_, err := db.ExecContext(ctx, `
		INSERT INTO domain_status_pages (domain_id, token, title, show_counts, created_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (domain_id) DO UPDATE SET token = excluded.token, title = excluded.title,
			show_counts = excluded.show_counts`,
		p.DomainID, p.Token, p.Title, boolToInt(p.ShowCounts), formatTime(time.Now().UTC()))
	if err != nil {
		return fmt.Errorf("store: save status page: %w", err)
	}
	return nil
}

func (db *DB) scanStatusPage(row rowScanner) (*StatusPage, error) {
	var (
		p       StatusPage
		show    int
		created string
	)
	err := row.Scan(&p.DomainID, &p.Token, &p.Title, &show, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: status page: %w", err)
	}
	p.ShowCounts = show != 0
	if p.CreatedAt, err = parseTime(created); err != nil {
		return nil, err
	}
	return &p, nil
}

const statusPageCols = `SELECT domain_id, token, title, show_counts, created_at FROM domain_status_pages`

func (db *DB) StatusPageFor(ctx context.Context, domainID int64) (*StatusPage, error) {
	return db.scanStatusPage(db.QueryRowContext(ctx, statusPageCols+` WHERE domain_id = ?`, domainID))
}

func (db *DB) StatusPageByToken(ctx context.Context, token string) (*StatusPage, error) {
	return db.scanStatusPage(db.QueryRowContext(ctx, statusPageCols+` WHERE token = ?`, token))
}

func (db *DB) DeleteStatusPage(ctx context.Context, domainID int64) error {
	return db.exec(ctx, `DELETE FROM domain_status_pages WHERE domain_id = ?`, domainID)
}

type FlushToken struct {
	DomainID   int64      `json:"domain_id"`
	Prefix     string     `json:"prefix"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
}

func (db *DB) SaveFlushToken(ctx context.Context, domainID int64, hash, prefix string) error {
	_, err := db.ExecContext(ctx, `
		INSERT INTO domain_flush_tokens (domain_id, token_hash, prefix, created_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT (domain_id) DO UPDATE SET token_hash = excluded.token_hash,
			prefix = excluded.prefix, created_at = excluded.created_at, last_used_at = NULL`,
		domainID, hash, prefix, formatTime(time.Now().UTC()))
	if err != nil {
		return fmt.Errorf("store: save flush token: %w", err)
	}
	return nil
}

func (db *DB) scanFlushToken(row rowScanner) (*FlushToken, error) {
	var (
		t       FlushToken
		created string
		used    sql.NullString
	)
	err := row.Scan(&t.DomainID, &t.Prefix, &created, &used)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: flush token: %w", err)
	}
	if t.CreatedAt, err = parseTime(created); err != nil {
		return nil, err
	}
	if t.LastUsedAt, err = nullTime(used); err != nil {
		return nil, err
	}
	return &t, nil
}

func (db *DB) FlushTokenFor(ctx context.Context, domainID int64) (*FlushToken, error) {
	return db.scanFlushToken(db.QueryRowContext(ctx, `
		SELECT domain_id, prefix, created_at, last_used_at FROM domain_flush_tokens WHERE domain_id = ?`, domainID))
}

func (db *DB) UseFlushToken(ctx context.Context, hash string, at time.Time) (int64, error) {
	var domainID int64
	err := db.QueryRowContext(ctx, `
		UPDATE domain_flush_tokens SET last_used_at = ? WHERE token_hash = ? RETURNING domain_id`,
		formatTime(at), hash).Scan(&domainID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, fmt.Errorf("store: use flush token: %w", err)
	}
	return domainID, nil
}

func (db *DB) DeleteFlushToken(ctx context.Context, domainID int64) error {
	return db.exec(ctx, `DELETE FROM domain_flush_tokens WHERE domain_id = ?`, domainID)
}

func (db *DB) EmergencyEnabled(ctx context.Context, domainID int64) (bool, error) {
	var n int
	err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM emergency_domains WHERE domain_id = ?`, domainID).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("store: emergency setting: %w", err)
	}
	return n > 0, nil
}

func (db *DB) SetEmergencyEnabled(ctx context.Context, domainID int64, enabled bool, by string) error {
	var err error
	if enabled {
		_, err = db.ExecContext(ctx, `
			INSERT INTO emergency_domains (domain_id, enabled_at, enabled_by) VALUES (?, ?, ?)
			ON CONFLICT (domain_id) DO NOTHING`, domainID, formatTime(time.Now().UTC()), by)
	} else {
		tx, txErr := db.BeginTx(ctx, nil)
		if txErr != nil {
			return fmt.Errorf("store: emergency setting: %w", txErr)
		}
		defer tx.Rollback()
		now := formatTime(time.Now().UTC())
		if _, err = tx.ExecContext(ctx, `DELETE FROM emergency_domains WHERE domain_id = ?`, domainID); err == nil {
			_, err = tx.ExecContext(ctx, `
				UPDATE emergency_links SET revoked_at = ?
				WHERE domain_id = ? AND revoked_at IS NULL`, now, domainID)
		}
		if err == nil {
			err = tx.Commit()
		}
	}
	if err != nil {
		return fmt.Errorf("store: emergency setting: %w", err)
	}
	return nil
}

type EmergencyLink struct {
	ID         int64      `json:"id"`
	DomainID   int64      `json:"domain_id"`
	Recipient  string     `json:"recipient"`
	CreatedBy  string     `json:"created_by"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	RevokedAt  *time.Time `json:"revoked_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	Views      int64      `json:"views"`
}

func (l *EmergencyLink) Active(now time.Time) bool {
	return l.RevokedAt == nil && now.Before(l.ExpiresAt)
}

func (db *DB) CreateEmergencyLink(ctx context.Context, l *EmergencyLink, hash string) (int64, error) {
	now := time.Now().UTC()
	res, err := db.ExecContext(ctx, `
		INSERT INTO emergency_links (domain_id, recipient, token_hash, created_by, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		l.DomainID, l.Recipient, hash, l.CreatedBy, formatTime(now), formatTime(l.ExpiresAt))
	if err != nil {
		return 0, fmt.Errorf("store: create emergency link: %w", err)
	}
	return res.LastInsertId()
}

const emergencyCols = `
	SELECT id, domain_id, recipient, created_by, created_at, expires_at, revoked_at, last_used_at, views
	FROM emergency_links`

func scanEmergencyLink(row rowScanner) (*EmergencyLink, error) {
	var (
		l                EmergencyLink
		created, expires string
		revoked, used    sql.NullString
	)
	err := row.Scan(&l.ID, &l.DomainID, &l.Recipient, &l.CreatedBy, &created, &expires, &revoked, &used, &l.Views)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: emergency link: %w", err)
	}
	if l.CreatedAt, err = parseTime(created); err != nil {
		return nil, err
	}
	if l.ExpiresAt, err = parseTime(expires); err != nil {
		return nil, err
	}
	if l.RevokedAt, err = nullTime(revoked); err != nil {
		return nil, err
	}
	if l.LastUsedAt, err = nullTime(used); err != nil {
		return nil, err
	}
	return &l, nil
}

func (db *DB) ListEmergencyLinks(ctx context.Context, domainID int64) ([]*EmergencyLink, error) {
	rows, err := db.QueryContext(ctx, emergencyCols+` WHERE domain_id = ? ORDER BY created_at DESC LIMIT 200`, domainID)
	if err != nil {
		return nil, fmt.Errorf("store: list emergency links: %w", err)
	}
	defer rows.Close()
	out := []*EmergencyLink{}
	for rows.Next() {
		l, err := scanEmergencyLink(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func (db *DB) EmergencyLinkByID(ctx context.Context, domainID, id int64) (*EmergencyLink, error) {
	return scanEmergencyLink(db.QueryRowContext(ctx, emergencyCols+` WHERE domain_id = ? AND id = ?`, domainID, id))
}

func (db *DB) EmergencyLinkByHash(ctx context.Context, hash string) (*EmergencyLink, error) {
	return scanEmergencyLink(db.QueryRowContext(ctx, emergencyCols+` WHERE token_hash = ?`, hash))
}

func (db *DB) TouchEmergencyLink(ctx context.Context, id int64, at time.Time) error {
	return db.exec(ctx, `UPDATE emergency_links SET last_used_at = ?, views = views + 1 WHERE id = ?`,
		formatTime(at), id)
}

func (db *DB) RevokeEmergencyLink(ctx context.Context, domainID, id int64) error {
	return db.exec(ctx, `
		UPDATE emergency_links SET revoked_at = ?
		WHERE domain_id = ? AND id = ? AND revoked_at IS NULL`, formatTime(time.Now().UTC()), domainID, id)
}

func (db *DB) PurgeEmergencyLinks(ctx context.Context, before time.Time) (int64, error) {
	res, err := db.ExecContext(ctx, `DELETE FROM emergency_links WHERE expires_at < ?`, formatTime(before))
	if err != nil {
		return 0, fmt.Errorf("store: purge emergency links: %w", err)
	}
	return res.RowsAffected()
}

func (db *DB) HeldFor(ctx context.Context, domainID int64, recipient string, limit int) ([]*Message, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT id, domain_id, envelope_from, envelope_to, subject, size_bytes,
		       received_at, expires_at, status, attempts, next_retry_at,
		       last_error, delivered_at, remote_addr, direction,
		       spam_score, spam_action, quarantined_at, quarantine_reason,
		       auth_results, sender_authenticated, malware_scan
		FROM queue
		WHERE domain_id = ? AND direction = 'inbound' AND status IN ('queued','delivering')
		  AND quarantined_at IS NULL
		  AND EXISTS (SELECT 1 FROM json_each(queue.envelope_to) WHERE lower(json_each.value) = lower(?))
		ORDER BY received_at DESC LIMIT ?`, domainID, recipient, limit)
	if err != nil {
		return nil, fmt.Errorf("store: held for recipient: %w", err)
	}
	defer rows.Close()
	return scanMessages(rows)
}

func AddressedTo(m *Message, recipient string) bool {
	for _, r := range m.EnvelopeTo {
		if strings.EqualFold(r, recipient) {
			return true
		}
	}
	return false
}
