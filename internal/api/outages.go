package api

import (
	"net/http"
	"time"
)

func (s *Server) handleListOutages(w http.ResponseWriter, r *http.Request) {
	d, ok := s.lookupDomain(w, r)
	if !ok {
		return
	}
	days := queryInt(r, "days", 30)
	if days < 1 || days > 365 {
		days = 30
	}
	ctx := r.Context()
	now := time.Now().UTC()
	window := time.Duration(days) * 24 * time.Hour

	avail, err := s.db.AvailabilityFor(ctx, d.ID, window, now)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, ErrOutagesReadFailed)
		return
	}
	outages, err := s.db.ListOutages(ctx, d.ID, now.Add(-window), 200)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, ErrOutagesReadFailed)
		return
	}
	list := make([]map[string]any, 0, len(outages))
	for _, o := range outages {
		end := now
		if o.EndedAt != nil {
			end = *o.EndedAt
		}
		item := map[string]any{
			"id": o.ID, "started_at": o.StartedAt, "ended_at": o.EndedAt,
			"duration_seconds": int64(o.Duration(now).Seconds()), "error": o.Error,
			"reported_at": o.ReportSentAt,
		}
		if stats, err := s.db.OutageMessages(ctx, d.ID, o.StartedAt, end); err == nil {
			item["messages"] = stats
		}
		list = append(list, item)
	}
	s.ok(w, http.StatusOK, map[string]any{
		"days": days,
		"availability": map[string]any{
			"percent": avail.Percent, "outages": avail.Outages,
			"downtime_seconds": int64(avail.Downtime.Seconds()),
		},
		"outages": list,
	})
}
