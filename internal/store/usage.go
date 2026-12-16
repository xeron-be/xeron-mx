package store

import (
	"context"
	"fmt"
	"strings"
	"time"
)

type UsageDay struct {
	DomainID      int64  `json:"domain_id"`
	Day           string `json:"day"`
	Received      int64  `json:"received"`
	ReceivedBytes int64  `json:"received_bytes"`
	Delivered     int64  `json:"delivered"`
	Failed        int64  `json:"failed"`
	Expired       int64  `json:"expired"`
	Sent          int64  `json:"sent"`
	PeakHeld      int64  `json:"peak_held"`
	OutageSeconds int64  `json:"outage_seconds"`
}

func (u *UsageDay) Add(o *UsageDay) {
	u.Received += o.Received
	u.ReceivedBytes += o.ReceivedBytes
	u.Delivered += o.Delivered
	u.Failed += o.Failed
	u.Expired += o.Expired
	u.Sent += o.Sent
	u.OutageSeconds += o.OutageSeconds
	if o.PeakHeld > u.PeakHeld {
		u.PeakHeld = o.PeakHeld
	}
}

const usageDayFmt = "2006-01-02"

func UsageDayOf(t time.Time) string { return t.UTC().Format(usageDayFmt) }

var usageColumns = map[string]bool{
	"received": true, "delivered": true, "failed": true, "expired": true, "sent": true,
}

func (db *DB) bumpUsage(ctx context.Context, domainID int64, at time.Time, column string, bytes int64) {
	if !usageColumns[column] || domainID == 0 {
		return
	}
	extra := ""
	if column == "received" {
		extra = ", received_bytes = received_bytes + excluded.received_bytes"
	}
	db.ExecContext(ctx, `
		INSERT INTO usage_daily (domain_id, day, `+column+`, received_bytes)
		VALUES (?, ?, 1, ?)
		ON CONFLICT (domain_id, day) DO UPDATE SET `+column+` = `+column+` + 1`+extra,
		domainID, UsageDayOf(at), bytes)
}

func (db *DB) notePeakHeld(ctx context.Context, domainID int64, at time.Time) {
	db.ExecContext(ctx, `
		INSERT INTO usage_daily (domain_id, day, peak_held)
		VALUES (?, ?, (SELECT COUNT(*) FROM queue WHERE domain_id = ? AND direction = 'inbound'
		               AND status IN ('queued','delivering')))
		ON CONFLICT (domain_id, day) DO UPDATE SET peak_held = MAX(peak_held, excluded.peak_held)`,
		domainID, UsageDayOf(at), domainID)
}

func (db *DB) usageForFinished(ctx context.Context, domainID int64, direction, from string, at time.Time, inboundColumn string) {
	switch {
	case direction == string(DirectionInbound):
		db.bumpUsage(ctx, domainID, at, inboundColumn, 0)
	case inboundColumn == "delivered" && from != "":
		db.bumpUsage(ctx, domainID, at, "sent", 0)
	}
}

func (db *DB) Usage(ctx context.Context, domainIDs []int64, from, to time.Time) ([]*UsageDay, error) {
	query := `
		SELECT domain_id, day, received, received_bytes, delivered, failed, expired, sent, peak_held
		FROM usage_daily WHERE day >= ? AND day <= ?`
	args := []any{UsageDayOf(from), UsageDayOf(to)}
	if domainIDs != nil {
		if len(domainIDs) == 0 {
			return []*UsageDay{}, nil
		}
		marks := make([]string, len(domainIDs))
		for i, id := range domainIDs {
			marks[i] = "?"
			args = append(args, id)
		}
		query += ` AND domain_id IN (` + strings.Join(marks, ",") + `)`
	}
	rows, err := db.QueryContext(ctx, query+` ORDER BY domain_id, day`, args...)
	if err != nil {
		return nil, fmt.Errorf("store: usage: %w", err)
	}
	defer rows.Close()
	out := []*UsageDay{}
	for rows.Next() {
		var u UsageDay
		if err := rows.Scan(&u.DomainID, &u.Day, &u.Received, &u.ReceivedBytes, &u.Delivered,
			&u.Failed, &u.Expired, &u.Sent, &u.PeakHeld); err != nil {
			return nil, fmt.Errorf("store: scan usage: %w", err)
		}
		out = append(out, &u)
	}
	return out, rows.Err()
}

func (db *DB) OutageSecondsByDay(ctx context.Context, domainID int64, from, to, now time.Time) (map[string]int64, error) {
	rows, err := db.QueryContext(ctx, outageCols+`
		WHERE domain_id = ? AND started_at <= ? AND (ended_at IS NULL OR ended_at >= ?)`,
		domainID, formatTime(to), formatTime(from))
	if err != nil {
		return nil, fmt.Errorf("store: outage days: %w", err)
	}
	defer rows.Close()
	outages, err := scanOutages(rows)
	if err != nil {
		return nil, err
	}
	out := map[string]int64{}
	for _, o := range outages {
		start, end := o.StartedAt, now
		if o.EndedAt != nil {
			end = *o.EndedAt
		}
		if start.Before(from) {
			start = from
		}
		if end.After(to) {
			end = to
		}
		for start.Before(end) {
			dayEnd := time.Date(start.Year(), start.Month(), start.Day()+1, 0, 0, 0, 0, time.UTC)
			stop := end
			if dayEnd.Before(stop) {
				stop = dayEnd
			}
			out[UsageDayOf(start)] += int64(stop.Sub(start).Seconds())
			start = stop
		}
	}
	return out, nil
}

func (db *DB) PurgeUsage(ctx context.Context, before time.Time) (int64, error) {
	res, err := db.ExecContext(ctx, `DELETE FROM usage_daily WHERE day < ?`, UsageDayOf(before))
	if err != nil {
		return 0, fmt.Errorf("store: purge usage: %w", err)
	}
	return res.RowsAffected()
}
