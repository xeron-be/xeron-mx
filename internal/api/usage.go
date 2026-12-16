package api

import (
	"encoding/csv"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"time"

	"github.com/xeron-be/xeron-mx/internal/store"
)

const maxUsageDays = 400

func usageWindow(r *http.Request) (time.Time, time.Time, bool) {
	now := time.Now().UTC()
	to := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	q := r.URL.Query()
	if v := q.Get("month"); v != "" {
		m, err := time.Parse("2006-01", v)
		if err != nil {
			return time.Time{}, time.Time{}, false
		}
		from := m.UTC()
		return from, from.AddDate(0, 1, -1), true
	}
	days := queryInt(r, "days", 30)
	if days < 1 || days > maxUsageDays {
		return time.Time{}, time.Time{}, false
	}
	return to.AddDate(0, 0, -(days - 1)), to, true
}

type domainUsage struct {
	ID     int64             `json:"id"`
	Name   string            `json:"name"`
	Totals store.UsageDay    `json:"totals"`
	Days   []*store.UsageDay `json:"days"`
}

func (s *Server) buildUsage(r *http.Request, domains []*store.Domain, from, to time.Time) ([]*domainUsage, error) {
	ctx := r.Context()
	ids := make([]int64, len(domains))
	byID := map[int64]*domainUsage{}
	out := make([]*domainUsage, 0, len(domains))
	for i, d := range domains {
		ids[i] = d.ID
		u := &domainUsage{ID: d.ID, Name: d.Name, Days: []*store.UsageDay{}}
		byID[d.ID] = u
		out = append(out, u)
	}
	rows, err := s.db.Usage(ctx, ids, from, to)
	if err != nil {
		return nil, err
	}
	days := map[int64]map[string]*store.UsageDay{}
	for _, row := range rows {
		if days[row.DomainID] == nil {
			days[row.DomainID] = map[string]*store.UsageDay{}
		}
		days[row.DomainID][row.Day] = row
	}
	now := time.Now().UTC()
	end := to.Add(24 * time.Hour)
	for _, u := range out {
		outage, err := s.db.OutageSecondsByDay(ctx, u.ID, from, end, now)
		if err != nil {
			return nil, err
		}
		for day, secs := range outage {
			if days[u.ID] == nil {
				days[u.ID] = map[string]*store.UsageDay{}
			}
			row := days[u.ID][day]
			if row == nil {
				row = &store.UsageDay{DomainID: u.ID, Day: day}
				days[u.ID][day] = row
			}
			row.OutageSeconds = secs
		}
		for _, row := range days[u.ID] {
			u.Days = append(u.Days, row)
			u.Totals.Add(row)
		}
		sort.Slice(u.Days, func(i, j int) bool { return u.Days[i].Day < u.Days[j].Day })
		u.Totals.DomainID, u.Totals.Day = u.ID, ""
	}
	return out, nil
}

func (s *Server) writeUsage(w http.ResponseWriter, r *http.Request, list []*domainUsage, from, to time.Time) {
	if r.URL.Query().Get("format") == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="xeronmx-usage-%s-%s.csv"`,
			store.UsageDayOf(from), store.UsageDayOf(to)))
		cw := csv.NewWriter(w)
		cw.Write([]string{"domain", "day", "received", "received_bytes", "delivered", "failed", "expired",
			"sent", "peak_held", "outage_seconds"})
		for _, u := range list {
			for _, d := range u.Days {
				cw.Write([]string{u.Name, d.Day, i64(d.Received), i64(d.ReceivedBytes), i64(d.Delivered),
					i64(d.Failed), i64(d.Expired), i64(d.Sent), i64(d.PeakHeld), i64(d.OutageSeconds)})
			}
		}
		cw.Flush()
		return
	}
	s.ok(w, http.StatusOK, map[string]any{
		"from": store.UsageDayOf(from), "to": store.UsageDayOf(to), "domains": list,
	})
}

func i64(n int64) string { return strconv.FormatInt(n, 10) }

func (s *Server) handleUsage(w http.ResponseWriter, r *http.Request) {
	from, to, ok := usageWindow(r)
	if !ok {
		s.fail(w, r, http.StatusBadRequest, ErrInvalidUsageWindow)
		return
	}
	domains, err := s.domainsForUser(r.Context(), userFrom(r))
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, ErrDomainListFailed)
		return
	}
	list, err := s.buildUsage(r, domains, from, to)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, ErrUsageReadFailed)
		return
	}
	s.writeUsage(w, r, list, from, to)
}

func (s *Server) handleDomainUsage(w http.ResponseWriter, r *http.Request) {
	d, ok := s.lookupDomain(w, r)
	if !ok {
		return
	}
	from, to, ok := usageWindow(r)
	if !ok {
		s.fail(w, r, http.StatusBadRequest, ErrInvalidUsageWindow)
		return
	}
	list, err := s.buildUsage(r, []*store.Domain{d}, from, to)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, ErrUsageReadFailed)
		return
	}
	s.writeUsage(w, r, list, from, to)
}
