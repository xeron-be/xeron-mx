package health

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/xeron-be/xeron-mx/internal/store"
)

const OutageHistory = 400 * 24 * time.Hour

type Reporter struct {
	db      *store.DB
	log     *slog.Logger
	notify  Notifier
	maxWait time.Duration
	every   time.Duration
	now     func() time.Time
}

func NewReporter(db *store.DB, log *slog.Logger, notify Notifier, maxWait time.Duration) *Reporter {
	if maxWait <= 0 {
		maxWait = time.Hour
	}
	return &Reporter{db: db, log: log, notify: notify, maxWait: maxWait, every: time.Minute, now: time.Now}
}

func (r *Reporter) Run(ctx context.Context) {
	ticker := time.NewTicker(r.every)
	defer ticker.Stop()
	purge := time.NewTicker(24 * time.Hour)
	defer purge.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.Pass(ctx)
		case <-purge.C:
			if _, err := r.db.PurgeOutages(ctx, r.now().Add(-OutageHistory)); err != nil {
				r.log.Warn("outage history purge failed", "error", err)
			}
		}
	}
}

func (r *Reporter) Pass(ctx context.Context) int {
	outages, err := r.db.OutagesAwaitingReport(ctx)
	if err != nil {
		r.log.Error("outage reports: list failed", "error", err)
		return 0
	}
	now := r.now().UTC()
	sent := 0
	for _, o := range outages {
		d, err := r.db.DomainByID(ctx, o.DomainID)
		if errors.Is(err, store.ErrNotFound) {
			r.db.MarkOutageReported(ctx, o.ID, now)
			continue
		}
		if err != nil {
			r.log.Warn("outage reports: domain lookup failed", "error", err)
			continue
		}
		stats, err := r.db.OutageMessages(ctx, o.DomainID, o.StartedAt, *o.EndedAt)
		if err != nil {
			r.log.Warn("outage reports: counting held mail failed", "domain", d.Name, "error", err)
			continue
		}
		if stats.Pending > 0 && now.Sub(*o.EndedAt) < r.maxWait {
			continue
		}
		r.send(ctx, d, o, stats, now)
		sent++
	}
	return sent
}

func (r *Reporter) send(ctx context.Context, d *store.Domain, o *store.Outage, stats store.OutageStats, now time.Time) {
	duration := o.Duration(now)
	data := map[string]any{
		"domain":           d.Name,
		"outage_id":        o.ID,
		"started_at":       o.StartedAt,
		"ended_at":         o.EndedAt,
		"duration_seconds": int64(duration.Seconds()),
		"error":            o.Error,
		"held":             stats.Held,
		"delivered":        stats.Delivered,
		"pending":          stats.Pending,
		"failed":           stats.Failed,
		"expired":          stats.Expired,
		"quarantined":      stats.Quarantined,
	}
	domainID := d.ID
	if err := r.db.RecordEvent(ctx, &store.Event{Type: store.EventOutageReport, DomainID: &domainID, Data: data}); err != nil {
		r.log.Warn("outage report event not recorded", "domain", d.Name, "error", err)
	}
	if err := r.db.MarkOutageReported(ctx, o.ID, now); err != nil {
		r.log.Error("outage report sent but not marked", "domain", d.Name, "error", err)
	}
	r.log.Info("outage report", "domain", d.Name, "duration", duration.Round(time.Second),
		"held", stats.Held, "delivered", stats.Delivered, "pending", stats.Pending)
	if r.notify != nil {
		payload := make(map[string]any, len(data)+1)
		for k, v := range data {
			payload[k] = v
		}
		if len(d.ReportTo) > 0 {
			payload["report_to"] = append([]string(nil), d.ReportTo...)
		}
		r.notify.Notify(store.EventOutageReport, payload)
	}
}
