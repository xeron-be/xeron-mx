package api

import (
	"errors"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/xeron-be/xeron-mx/internal/auth"
	"github.com/xeron-be/xeron-mx/internal/store"
)

const maxStatusTitle = 80

func (s *Server) statusPageJSON(r *http.Request, p *store.StatusPage) map[string]any {
	if p == nil {
		return map[string]any{"enabled": false}
	}
	path := "/status/" + p.Token
	return map[string]any{
		"enabled": true, "title": p.Title, "show_counts": p.ShowCounts, "created_at": p.CreatedAt,
		"path": path, "url": s.absoluteURL(r, path),
	}
}

func (s *Server) handleGetStatusPage(w http.ResponseWriter, r *http.Request) {
	d, ok := s.lookupDomain(w, r)
	if !ok {
		return
	}
	p, err := s.db.StatusPageFor(r.Context(), d.ID)
	if errors.Is(err, store.ErrNotFound) {
		s.ok(w, http.StatusOK, s.statusPageJSON(r, nil))
		return
	}
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, ErrDomainReadFailed)
		return
	}
	s.ok(w, http.StatusOK, s.statusPageJSON(r, p))
}

type statusPageReq struct {
	Title      string `json:"title"`
	ShowCounts *bool  `json:"show_counts"`
	NewLink    bool   `json:"new_link"`
}

func (s *Server) handleSetStatusPage(w http.ResponseWriter, r *http.Request) {
	d, ok := s.lookupDomain(w, r)
	if !ok {
		return
	}
	var req statusPageReq
	if err := decode(w, r, &req); err != nil {
		s.fail(w, r, http.StatusBadRequest, ErrInvalidBody)
		return
	}
	req.Title = strings.TrimSpace(req.Title)
	if len([]rune(req.Title)) > maxStatusTitle || strings.ContainsAny(req.Title, "\r\n") {
		s.fail(w, r, http.StatusBadRequest, ErrInvalidStatusPage)
		return
	}
	p := &store.StatusPage{DomainID: d.ID, Title: req.Title, ShowCounts: true}
	existing, err := s.db.StatusPageFor(r.Context(), d.ID)
	switch {
	case err == nil:
		p.Token, p.ShowCounts = existing.Token, existing.ShowCounts
	case !errors.Is(err, store.ErrNotFound):
		s.fail(w, r, http.StatusInternalServerError, ErrDomainReadFailed)
		return
	}
	if req.ShowCounts != nil {
		p.ShowCounts = *req.ShowCounts
	}
	if p.Token == "" || req.NewLink {
		raw, _, err := auth.NewSessionToken()
		if err != nil {
			s.fail(w, r, http.StatusInternalServerError, ErrInternal)
			return
		}
		p.Token = raw[:32]
	}
	if err := s.db.SaveStatusPage(r.Context(), p); err != nil {
		s.fail(w, r, http.StatusInternalServerError, ErrDomainUpdateFailed)
		return
	}
	s.audit(r.Context(), r, &store.Event{Type: store.EventStatusPageSet, DomainID: &d.ID,
		Data: map[string]any{"domain": d.Name, "new_link": req.NewLink || existing == nil, "show_counts": p.ShowCounts}})
	saved, _ := s.db.StatusPageFor(r.Context(), d.ID)
	s.ok(w, http.StatusOK, s.statusPageJSON(r, saved))
}

func (s *Server) handleDeleteStatusPage(w http.ResponseWriter, r *http.Request) {
	d, ok := s.lookupDomain(w, r)
	if !ok {
		return
	}
	if err := s.db.DeleteStatusPage(r.Context(), d.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.fail(w, r, http.StatusInternalServerError, ErrDomainUpdateFailed)
		return
	}
	s.audit(r.Context(), r, &store.Event{Type: store.EventStatusPageDeleted, DomainID: &d.ID,
		Data: map[string]any{"domain": d.Name}})
	s.ok(w, http.StatusOK, s.statusPageJSON(r, nil))
}

const statusHistoryDays = 90

type statusDay struct {
	Level   string
	Label   string
	Detail  string
	Uptime  string
	Edge    string
	Recent  bool
	Seconds int64
	Day     string
}

type statusIncident struct {
	Start    time.Time
	Duration string
	Ongoing  bool
}

type statusView struct {
	L            publicLang
	Title        string
	Domain       string
	State        string
	DownSince    string
	downAt       *time.Time
	ShowCounts   bool
	Held         int64
	Availability string
	Days         []statusDay
	Incidents    []statusIncident
	Now          time.Time
	ProjectURL   string
	CompanyURL   string
}

const (
	statusProjectURL = "https://github.com/xeron-be/xeron-mx"
	statusCompanyURL = "https://xeron.be"
)

var statusTemplate = template.Must(template.New("status").Parse(`<!DOCTYPE html>
<html lang="{{.L.Code}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="60"><meta name="robots" content="noindex">
<title>{{.Title}}</title><style>` + publicStyle + statusStyle + `</style></head><body><main class="sp">
<header class="sp-head"><div><h1>{{.Title}}</h1><div class="muted">{{.Domain}}</div></div></header>

<section class="banner {{.State}}" role="status">
<span class="icon" aria-hidden="true">{{if eq .State "ok"}}&#10003;{{else if eq .State "bad"}}!{{else}}?{{end}}</span>
<div><div class="banner-title">{{if eq .State "ok"}}{{.L.T "status.allOk"}}{{else if eq .State "bad"}}{{.L.T "status.majorOutage"}}{{else}}{{.L.T "status.checking"}}{{end}}</div>
<div class="banner-text">{{if eq .State "ok"}}{{.L.T "status.up"}}{{else if eq .State "bad"}}{{.L.T "status.down"}}{{if .DownSince}} {{.L.T "status.downSince" .DownSince}}{{end}}{{else}}{{.L.T "status.unknown"}}{{end}}</div></div>
</section>

<section class="panel">
<div class="comp">
<div class="comp-row"><span class="comp-name">{{.L.T "status.componentPrimary"}}</span>
<span class="pill {{.State}}">{{if eq .State "ok"}}{{.L.T "status.operational"}}{{else if eq .State "bad"}}{{.L.T "status.outage"}}{{else}}{{.L.T "status.unknownShort"}}{{end}}</span></div>
<div class="bars" role="list">{{range .Days}}<span class="bar {{.Level}}{{if .Edge}} {{.Edge}}{{end}}{{if .Recent}} recent{{end}}" role="listitem" tabindex="0" aria-label="{{.Label}}: {{.Detail}}"><span class="tip"><strong>{{.Label}}</strong><span>{{.Detail}}</span>{{if .Uptime}}<span class="muted">{{.Uptime}}</span>{{end}}</span></span>{{end}}</div>
<div class="axis muted"><span><span class="wide">{{.L.T "status.daysAgo" 90}}</span><span class="narrow">{{.L.T "status.daysAgo" 30}}</span></span>
<span class="rule"></span>{{if .Availability}}<span>{{.L.T "status.uptime" .Availability}}</span><span class="rule"></span>{{end}}<span>{{.L.T "status.today"}}</span></div>
</div>
<div class="comp">
<div class="comp-row"><span class="comp-name">{{.L.T "status.componentBackup"}}</span><span class="pill ok">{{.L.T "status.operational"}}</span></div>
<div class="muted small">{{.L.T "status.backupNote"}}{{if .ShowCounts}} {{.L.T "status.held" .Held}}{{end}}</div>
</div>
</section>

<section><h2>{{.L.T "status.history"}}</h2>
{{if .Incidents}}<div class="panel">{{range .Incidents}}<article class="incident{{if .Ongoing}} live{{end}}">
<div class="inc-date">{{$.L.When .Start}}</div>
<div class="inc-title">{{$.L.T "status.incident"}}</div>
<div class="muted small">{{if .Ongoing}}{{$.L.T "status.investigating"}}{{else}}{{$.L.T "status.resolved" .Duration}}{{end}}</div>
</article>{{end}}</div>
{{else}}<div class="panel empty muted">{{.L.T "status.noIncidents"}}</div>{{end}}
</section>

<footer class="sp-foot muted"><div>{{.L.T "status.updated" (.L.When .Now)}}</div>
<div class="brand">{{.L.T "status.poweredBy"}} <a href="{{.ProjectURL}}" target="_blank" rel="noopener">XeronMX</a> · {{.L.T "status.madeBy"}} <a href="{{.CompanyURL}}" target="_blank" rel="noopener">Xeron</a></div></footer>
</main></body></html>`))

const statusStyle = `
.sp{max-width:860px;padding-top:40px}
.sp-head{display:flex;justify-content:space-between;align-items:flex-end;margin-bottom:22px}.sp-head h1{font-size:26px}
.banner{display:flex;gap:14px;align-items:center;border-radius:10px;padding:18px 22px;color:#fff;background:var(--muted)}
.banner.ok{background:var(--ok-strong)}.banner.bad{background:var(--bad-strong)}
.banner .icon{flex:none;width:30px;height:30px;border-radius:50%;background:rgba(255,255,255,.22);display:grid;place-items:center;font-weight:700}
.banner-title{font-size:18px;font-weight:650}.banner-text{opacity:.92;font-size:14px}
.panel{background:var(--card);border:1px solid var(--line);border-radius:10px;margin-top:18px}
.comp{padding:18px 22px}.comp+.comp{border-top:1px solid var(--line)}
.comp-row{display:flex;justify-content:space-between;align-items:center;margin-bottom:10px}.comp-name{font-weight:600}
.pill{font-size:13px;font-weight:600}.pill.ok{color:var(--ok)}.pill.bad{color:var(--bad)}.pill.unknown{color:var(--muted)}
.bars{display:flex;gap:2px;height:34px;align-items:stretch}
.bar{position:relative;flex:1;border-radius:2px;background:var(--lvl-none);outline:none;transition:opacity .15s}
.bar.ok{background:var(--lvl-ok)}.bar.minor{background:var(--lvl-minor)}.bar.partial{background:var(--lvl-partial)}.bar.major{background:var(--lvl-major)}
.bars:hover .bar{opacity:.55}.bars .bar:hover,.bars .bar:focus-visible{opacity:1}
.bar:focus-visible{box-shadow:0 0 0 2px var(--fg)}
.tip{display:none;position:absolute;z-index:2;bottom:calc(100% + 10px);left:50%;transform:translateX(-50%);min-width:170px;
background:var(--card);color:var(--fg);border:1px solid var(--line);border-radius:8px;padding:9px 11px;font-size:13px;line-height:1.45;
box-shadow:0 6px 24px rgba(0,0,0,.18);white-space:nowrap;flex-direction:column;gap:2px;pointer-events:none}
.bar:hover .tip,.bar:focus .tip{display:flex}
.bar.start .tip{left:0;transform:none}.bar.end .tip{left:auto;right:0;transform:none}
.axis{display:flex;align-items:center;gap:10px;font-size:12px;margin-top:8px}.axis .rule{flex:1;height:1px;background:var(--line)}
.narrow{display:none}.small{font-size:13px}
h2{font-size:17px;margin:34px 0 0}
.incident{padding:16px 22px}.incident+.incident{border-top:1px solid var(--line)}
.inc-date{font-size:13px;color:var(--muted)}.inc-title{font-weight:600;margin:2px 0}
.incident.live .inc-title{color:var(--bad)}.empty{padding:18px 22px}
.sp-foot{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;border-top:1px solid var(--line);padding-top:16px;margin-top:36px}
.brand a{font-weight:600;text-decoration:none;border-bottom:1px solid var(--line)}.brand a:hover{border-color:currentColor}
@media (max-width:640px){.bar:not(.recent){display:none}.wide{display:none}.narrow{display:inline}.bars{gap:3px}
.sp-head h1{font-size:22px}.banner{padding:16px}}`

func (s *Server) statusDays(r *http.Request, d *store.Domain, l publicLang, now time.Time) ([]statusDay, string) {
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	from := today.AddDate(0, 0, -(statusHistoryDays - 1))
	down, _ := s.db.OutageSecondsByDay(r.Context(), d.ID, from, now, now)
	firstDay := time.Date(d.CreatedAt.Year(), d.CreatedAt.Month(), d.CreatedAt.Day(), 0, 0, 0, 0, time.UTC)
	days := make([]statusDay, 0, statusHistoryDays)
	var tracked, lost float64
	for i := 0; i < statusHistoryDays; i++ {
		day := from.AddDate(0, 0, i)
		key := store.UsageDayOf(day)
		v := statusDay{Day: key, Label: day.Format("2006-01-02"), Recent: i >= statusHistoryDays-30}
		switch {
		case i < 6:
			v.Edge = "start"
		case i >= statusHistoryDays-6:
			v.Edge = "end"
		}
		if !d.CreatedAt.IsZero() && day.Before(firstDay) {
			v.Level, v.Detail = "none", l.T("status.noData")
			days = append(days, v)
			continue
		}
		span := 24 * time.Hour
		if day.Equal(today) {
			span = now.Sub(today)
		}
		if !d.CreatedAt.IsZero() && day.Equal(firstDay) && d.CreatedAt.After(day) {
			span -= d.CreatedAt.Sub(day)
		}
		secs := down[key]
		v.Seconds = secs
		if span > 0 {
			tracked += span.Seconds()
			lost += float64(secs)
			pct := 100 * (1 - float64(secs)/span.Seconds())
			if pct < 0 {
				pct = 0
			}
			v.Uptime = l.T("status.uptime", formatPercent(pct))
		}
		switch {
		case secs == 0:
			v.Level, v.Detail = "ok", l.T("status.noDowntime")
		case secs < 30*60:
			v.Level = "minor"
		case secs < 4*3600:
			v.Level = "partial"
		default:
			v.Level = "major"
		}
		if secs > 0 {
			v.Detail = l.T("status.downtime", l.Duration(time.Duration(secs)*time.Second))
		}
		days = append(days, v)
	}
	if tracked == 0 {
		return days, ""
	}
	return days, formatPercent(100 * (1 - lost/tracked))
}

func (s *Server) handlePublicStatus(w http.ResponseWriter, r *http.Request) {
	if s.publicBlocked(w, r, "status") {
		return
	}
	ctx := r.Context()
	p, err := s.db.StatusPageByToken(ctx, r.PathValue("token"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.publicMiss(r, "status")
		}
		http.NotFound(w, r)
		return
	}
	d, err := s.db.DomainByID(ctx, p.DomainID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	now := time.Now().UTC()
	l := pickLanguage(r)
	v := statusView{L: l, Title: p.Title, Domain: d.Name, State: "unknown", ShowCounts: p.ShowCounts, Now: now,
		ProjectURL: statusProjectURL, CompanyURL: statusCompanyURL}
	if v.Title == "" {
		v.Title = l.T("status.title")
	}
	if st, err := s.db.PrimaryStatusFor(ctx, d.ID); err == nil && st.LastCheck != nil {
		if st.IsUp {
			v.State = "ok"
		} else {
			v.State = "bad"
		}
	}
	outages, _ := s.db.ListOutages(ctx, d.ID, now.AddDate(0, 0, -statusHistoryDays), 50)
	for _, o := range outages {
		v.Incidents = append(v.Incidents, statusIncident{Start: o.StartedAt, Duration: l.Duration(o.Duration(now)), Ongoing: o.EndedAt == nil})
		if o.EndedAt == nil && v.State == "bad" {
			start := o.StartedAt
			v.downAt, v.DownSince = &start, l.When(start)
		}
	}
	v.Days, v.Availability = s.statusDays(r, d, l, now)
	var availability30 string
	if a, err := s.db.AvailabilityFor(ctx, d.ID, 30*24*time.Hour, now); err == nil {
		availability30 = formatPercent(a.Percent)
	}
	if p.ShowCounts {
		if st, err := s.db.StatsForDomains(ctx, []int64{d.ID}); err == nil {
			v.Held = st.Pending - st.PendingQuarantined
		}
	}

	if r.URL.Query().Get("format") == "json" || strings.Contains(r.Header.Get("Accept"), "application/json") {
		out := map[string]any{"domain": d.Name, "title": v.Title, "state": map[string]string{
			"ok": "up", "bad": "down", "unknown": "unknown"}[v.State], "down_since": v.downAt,
			"availability_30d": availability30, "availability_90d": v.Availability, "checked_at": now}
		list := make([]map[string]any, 0, len(outages))
		for _, o := range outages {
			list = append(list, map[string]any{"started_at": o.StartedAt, "ended_at": o.EndedAt,
				"duration_seconds": int64(o.Duration(now).Seconds())})
		}
		out["outages"] = list
		days := make([]map[string]any, 0, len(v.Days))
		for _, day := range v.Days {
			if day.Level == "none" {
				continue
			}
			days = append(days, map[string]any{"day": day.Day, "downtime_seconds": day.Seconds})
		}
		out["days"] = days
		if p.ShowCounts {
			out["held"] = v.Held
		}
		s.ok(w, http.StatusOK, out)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	if err := statusTemplate.Execute(w, v); err != nil {
		s.log.Warn("status page render failed", "error", err)
	}
}

func formatPercent(p float64) string {
	if p >= 99.995 {
		return "100 %"
	}
	return strings.TrimRight(strings.TrimRight(strconv.FormatFloat(p, 'f', 2, 64), "0"), ".") + " %"
}
