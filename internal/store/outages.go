package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

type Outage struct {
	ID           int64
	DomainID     int64
	StartedAt    time.Time
	EndedAt      *time.Time
	Error        string
	ReportSentAt *time.Time
}

func (o *Outage) Duration(now time.Time) time.Duration {
	end := now
	if o.EndedAt != nil {
		end = *o.EndedAt
	}
	if end.Before(o.StartedAt) {
		return 0
	}
	return end.Sub(o.StartedAt)
}

type OutageStats struct {
	Held        int64 `json:"held"`
	Delivered   int64 `json:"delivered"`
	Pending     int64 `json:"pending"`
	Failed      int64 `json:"failed"`
	Expired     int64 `json:"expired"`
	Quarantined int64 `json:"quarantined"`
}

func openOutage(ctx context.Context, tx *sql.Tx, domainID int64, at time.Time, reason string) error {
	var open int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM outages WHERE domain_id = ? AND ended_at IS NULL`, domainID).Scan(&open); err != nil {
		return fmt.Errorf("store: read open outage: %w", err)
	}
	if open > 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO outages (domain_id, started_at, error) VALUES (?, ?, ?)`,
		domainID, formatTime(at), truncate(reason, 500)); err != nil {
		return fmt.Errorf("store: open outage: %w", err)
	}
	return nil
}

func closeOutage(ctx context.Context, tx *sql.Tx, domainID int64, at time.Time) error {
	if _, err := tx.ExecContext(ctx,
		`UPDATE outages SET ended_at = ? WHERE domain_id = ? AND ended_at IS NULL`,
		formatTime(at), domainID); err != nil {
		return fmt.Errorf("store: close outage: %w", err)
	}
	return nil
}

const outageCols = `SELECT id, domain_id, started_at, ended_at, error, report_sent_at FROM outages`

func scanOutages(rows *sql.Rows) ([]*Outage, error) {
	var out []*Outage
	for rows.Next() {
		var (
			o                 Outage
			started           string
			ended, reportedAt sql.NullString
		)
		if err := rows.Scan(&o.ID, &o.DomainID, &started, &ended, &o.Error, &reportedAt); err != nil {
			return nil, fmt.Errorf("store: scan outage: %w", err)
		}
		var err error
		if o.StartedAt, err = parseTime(started); err != nil {
			return nil, err
		}
		if o.EndedAt, err = nullTime(ended); err != nil {
			return nil, err
		}
		if o.ReportSentAt, err = nullTime(reportedAt); err != nil {
			return nil, err
		}
		out = append(out, &o)
	}
	return out, rows.Err()
}

func (db *DB) ListOutages(ctx context.Context, domainID int64, since time.Time, limit int) ([]*Outage, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := db.QueryContext(ctx, outageCols+`
		WHERE domain_id = ? AND (ended_at IS NULL OR ended_at >= ?)
		ORDER BY started_at DESC LIMIT ?`, domainID, formatTime(since), limit)
	if err != nil {
		return nil, fmt.Errorf("store: list outages: %w", err)
	}
	defer rows.Close()
	return scanOutages(rows)
}

func (db *DB) OutagesAwaitingReport(ctx context.Context) ([]*Outage, error) {
	rows, err := db.QueryContext(ctx, outageCols+`
		WHERE ended_at IS NOT NULL AND report_sent_at IS NULL
		ORDER BY ended_at`)
	if err != nil {
		return nil, fmt.Errorf("store: outages awaiting report: %w", err)
	}
	defer rows.Close()
	return scanOutages(rows)
}

func (db *DB) MarkOutageReported(ctx context.Context, id int64, at time.Time) error {
	return db.exec(ctx, `UPDATE outages SET report_sent_at = ? WHERE id = ?`, formatTime(at), id)
}

func (db *DB) PurgeOutages(ctx context.Context, before time.Time) (int64, error) {
	res, err := db.ExecContext(ctx,
		`DELETE FROM outages WHERE ended_at IS NOT NULL AND ended_at < ?`, formatTime(before))
	if err != nil {
		return 0, fmt.Errorf("store: purge outages: %w", err)
	}
	return res.RowsAffected()
}

func (db *DB) OutageMessages(ctx context.Context, domainID int64, from, to time.Time) (OutageStats, error) {
	var s OutageStats
	err := db.QueryRowContext(ctx, `
		SELECT COUNT(*),
		       COALESCE(SUM(status = 'delivered'), 0),
		       COALESCE(SUM(status IN ('queued','delivering') AND quarantined_at IS NULL), 0),
		       COALESCE(SUM(status = 'failed'), 0),
		       COALESCE(SUM(status = 'expired'), 0),
		       COALESCE(SUM(quarantined_at IS NOT NULL AND status IN ('queued','delivering')), 0)
		FROM queue
		WHERE domain_id = ? AND direction = 'inbound' AND received_at >= ? AND received_at <= ?`,
		domainID, formatTime(from), formatTime(to)).
		Scan(&s.Held, &s.Delivered, &s.Pending, &s.Failed, &s.Expired, &s.Quarantined)
	if err != nil {
		return s, fmt.Errorf("store: outage messages: %w", err)
	}
	return s, nil
}

type Availability struct {
	Window   time.Duration `json:"-"`
	Downtime time.Duration `json:"-"`
	Outages  int           `json:"outages"`
	Percent  float64       `json:"percent"`
}

func (db *DB) AvailabilityFor(ctx context.Context, domainID int64, window time.Duration, now time.Time) (Availability, error) {
	since := now.Add(-window)
	outages, err := db.ListOutages(ctx, domainID, since, 1000)
	if err != nil {
		return Availability{}, err
	}
	a := Availability{Window: window}
	for _, o := range outages {
		start := o.StartedAt
		if start.Before(since) {
			start = since
		}
		end := now
		if o.EndedAt != nil {
			end = *o.EndedAt
		}
		if end.After(start) {
			a.Downtime += end.Sub(start)
			a.Outages++
		}
	}
	if a.Downtime > window {
		a.Downtime = window
	}
	a.Percent = 100 * float64(window-a.Downtime) / float64(window)
	return a, nil
}
