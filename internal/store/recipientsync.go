package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

type RecipientCheck struct {
	Valid     bool
	CheckedAt time.Time
}

func (db *DB) RecipientCheckFor(ctx context.Context, domainID int64, addr string) (*RecipientCheck, error) {
	var (
		valid   int
		checked string
	)
	err := db.QueryRowContext(ctx,
		`SELECT valid, checked_at FROM recipient_checks WHERE domain_id = ? AND address = ?`,
		domainID, NormalizeRecipient(addr)).Scan(&valid, &checked)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: read recipient check: %w", err)
	}
	at, err := parseTime(checked)
	if err != nil {
		return nil, err
	}
	return &RecipientCheck{Valid: valid != 0, CheckedAt: at}, nil
}

func (db *DB) RecordRecipientCheck(ctx context.Context, domainID int64, addr string, valid bool, at time.Time) error {
	_, err := db.ExecContext(ctx, `
		INSERT INTO recipient_checks (domain_id, address, valid, checked_at) VALUES (?, ?, ?, ?)
		ON CONFLICT(domain_id, address) DO UPDATE SET valid = excluded.valid, checked_at = excluded.checked_at`,
		domainID, NormalizeRecipient(addr), boolToInt(valid), formatTime(at))
	if err != nil {
		return fmt.Errorf("store: record recipient check: %w", err)
	}
	return nil
}

func (db *DB) CountRecipientChecks(ctx context.Context, domainID int64) (valid, invalid int64, err error) {
	err = db.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(valid = 1), 0), COALESCE(SUM(valid = 0), 0)
		FROM recipient_checks WHERE domain_id = ?`, domainID).Scan(&valid, &invalid)
	if err != nil {
		return 0, 0, fmt.Errorf("store: count recipient checks: %w", err)
	}
	return valid, invalid, nil
}

func (db *DB) ClearRecipientChecks(ctx context.Context, domainID int64) error {
	_, err := db.ExecContext(ctx, `DELETE FROM recipient_checks WHERE domain_id = ?`, domainID)
	if err != nil {
		return fmt.Errorf("store: clear recipient checks: %w", err)
	}
	return nil
}

func (db *DB) PurgeRecipientChecks(ctx context.Context, validBefore, invalidBefore time.Time) (int64, error) {
	res, err := db.ExecContext(ctx, `
		DELETE FROM recipient_checks
		WHERE (valid = 1 AND checked_at < ?) OR (valid = 0 AND checked_at < ?)`,
		formatTime(validBefore), formatTime(invalidBefore))
	if err != nil {
		return 0, fmt.Errorf("store: purge recipient checks: %w", err)
	}
	return res.RowsAffected()
}

const (
	SourceMailcow  = "mailcow"
	SourcePosteio  = "posteio"
	SourceStalwart = "stalwart"
	SourceURL      = "url"
)

func ValidRecipientProvider(p string) bool {
	switch p {
	case SourceMailcow, SourcePosteio, SourceStalwart, SourceURL:
		return true
	}
	return false
}

type RecipientSource struct {
	DomainID   int64
	Provider   string
	URL        string
	Username   string
	Secret     []byte
	LastSyncAt *time.Time
	LastError  string
	LastCount  int
	CreatedAt  time.Time
}

func (db *DB) SaveRecipientSource(ctx context.Context, src *RecipientSource) error {
	_, err := db.ExecContext(ctx, `
		INSERT INTO recipient_sources (domain_id, provider, url, username, secret, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(domain_id) DO UPDATE SET
			provider = excluded.provider,
			url = excluded.url,
			username = excluded.username,
			secret = excluded.secret,
			last_error = '',
			last_sync_at = NULL,
			last_count = 0`,
		src.DomainID, src.Provider, strings.TrimSpace(src.URL), strings.TrimSpace(src.Username),
		src.Secret, formatTime(time.Now().UTC()))
	if err != nil {
		return fmt.Errorf("store: save recipient source: %w", err)
	}
	return nil
}

const sourceCols = `SELECT domain_id, provider, url, username, secret, last_sync_at, last_error, last_count, created_at
	FROM recipient_sources`

func scanSource(row rowScanner) (*RecipientSource, error) {
	var (
		s       RecipientSource
		synced  sql.NullString
		created string
	)
	if err := row.Scan(&s.DomainID, &s.Provider, &s.URL, &s.Username, &s.Secret,
		&synced, &s.LastError, &s.LastCount, &created); err != nil {
		return nil, err
	}
	var err error
	if s.LastSyncAt, err = nullTime(synced); err != nil {
		return nil, err
	}
	if s.CreatedAt, err = parseTime(created); err != nil {
		return nil, err
	}
	return &s, nil
}

func (db *DB) RecipientSourceFor(ctx context.Context, domainID int64) (*RecipientSource, error) {
	s, err := scanSource(db.QueryRowContext(ctx, sourceCols+` WHERE domain_id = ?`, domainID))
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: read recipient source: %w", err)
	}
	return s, nil
}

func (db *DB) ListRecipientSources(ctx context.Context) ([]*RecipientSource, error) {
	rows, err := db.QueryContext(ctx, sourceCols+` ORDER BY domain_id`)
	if err != nil {
		return nil, fmt.Errorf("store: list recipient sources: %w", err)
	}
	defer rows.Close()
	var out []*RecipientSource
	for rows.Next() {
		s, err := scanSource(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan recipient source: %w", err)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (db *DB) DeleteRecipientSource(ctx context.Context, domainID int64) error {
	return db.exec(ctx, `DELETE FROM recipient_sources WHERE domain_id = ?`, domainID)
}

func (db *DB) RecordRecipientSync(ctx context.Context, domainID int64, at time.Time, count int, syncErr string) error {
	if syncErr != "" {
		return db.exec(ctx, `UPDATE recipient_sources SET last_sync_at = ?, last_error = ? WHERE domain_id = ?`,
			formatTime(at), truncate(syncErr, 500), domainID)
	}
	return db.exec(ctx, `UPDATE recipient_sources SET last_sync_at = ?, last_error = '', last_count = ? WHERE domain_id = ?`,
		formatTime(at), count, domainID)
}
