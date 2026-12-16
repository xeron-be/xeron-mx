package api

import (
	"errors"
	"html/template"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/xeron-be/xeron-mx/internal/auth"
	"github.com/xeron-be/xeron-mx/internal/mailview"
	"github.com/xeron-be/xeron-mx/internal/store"
)

const (
	emergencyTokenPrefix = "xem_"
	emergencyMaxHours    = 72
	emergencyDefaultHrs  = 24
	emergencyMaxLinks    = 50
	emergencyListLimit   = 200
)

func (s *Server) handleGetEmergency(w http.ResponseWriter, r *http.Request) {
	d, ok := s.lookupDomain(w, r)
	if !ok {
		return
	}
	on, err := s.db.EmergencyEnabled(r.Context(), d.ID)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, ErrDomainReadFailed)
		return
	}
	links, err := s.db.ListEmergencyLinks(r.Context(), d.ID)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, ErrDomainReadFailed)
		return
	}
	now := time.Now().UTC()
	out := make([]map[string]any, 0, len(links))
	for _, l := range links {
		out = append(out, map[string]any{
			"id": l.ID, "recipient": l.Recipient, "created_by": l.CreatedBy, "created_at": l.CreatedAt,
			"expires_at": l.ExpiresAt, "revoked_at": l.RevokedAt, "last_used_at": l.LastUsedAt,
			"views": l.Views, "active": l.Active(now),
		})
	}
	s.ok(w, http.StatusOK, map[string]any{"enabled": on, "max_hours": emergencyMaxHours, "links": out})
}

func (s *Server) handleSetEmergency(w http.ResponseWriter, r *http.Request) {
	d, ok := s.lookupDomain(w, r)
	if !ok {
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decode(w, r, &req); err != nil {
		s.fail(w, r, http.StatusBadRequest, ErrInvalidBody)
		return
	}
	u := userFrom(r)
	if err := s.db.SetEmergencyEnabled(r.Context(), d.ID, req.Enabled, u.Email); err != nil {
		s.fail(w, r, http.StatusInternalServerError, ErrDomainUpdateFailed)
		return
	}
	s.audit(r.Context(), r, &store.Event{Type: store.EventEmergencyAccessSet, DomainID: &d.ID,
		Data: map[string]any{"domain": d.Name, "enabled": req.Enabled}})
	s.handleGetEmergency(w, r)
}

func (s *Server) handleCreateEmergencyLink(w http.ResponseWriter, r *http.Request) {
	d, ok := s.lookupDomain(w, r)
	if !ok {
		return
	}
	var req struct {
		Recipient string `json:"recipient"`
		Hours     int    `json:"hours"`
	}
	if err := decode(w, r, &req); err != nil {
		s.fail(w, r, http.StatusBadRequest, ErrInvalidBody)
		return
	}
	ctx := r.Context()
	on, err := s.db.EmergencyEnabled(ctx, d.ID)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, ErrDomainReadFailed)
		return
	}
	if !on {
		s.fail(w, r, http.StatusConflict, ErrEmergencyDisabled)
		return
	}
	req.Recipient = strings.ToLower(strings.TrimSpace(req.Recipient))
	if !isEmail(req.Recipient) || !strings.HasSuffix(req.Recipient, "@"+d.Name) {
		s.fail(w, r, http.StatusBadRequest, ErrInvalidEmergencyLink)
		return
	}
	if req.Hours == 0 {
		req.Hours = emergencyDefaultHrs
	}
	if req.Hours < 1 || req.Hours > emergencyMaxHours {
		s.fail(w, r, http.StatusBadRequest, ErrInvalidEmergencyLink)
		return
	}
	links, err := s.db.ListEmergencyLinks(ctx, d.ID)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, ErrDomainReadFailed)
		return
	}
	active := 0
	for _, l := range links {
		if l.Active(time.Now()) {
			active++
		}
	}
	if active >= emergencyMaxLinks {
		s.fail(w, r, http.StatusConflict, ErrInvalidEmergencyLink)
		return
	}

	raw, _, err := auth.NewSessionToken()
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, ErrInternal)
		return
	}
	token := emergencyTokenPrefix + raw
	u := userFrom(r)
	expires := time.Now().UTC().Add(time.Duration(req.Hours) * time.Hour)
	id, err := s.db.CreateEmergencyLink(ctx, &store.EmergencyLink{
		DomainID: d.ID, Recipient: req.Recipient, CreatedBy: u.Email, ExpiresAt: expires,
	}, auth.HashToken(token))
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, ErrDomainUpdateFailed)
		return
	}
	s.audit(ctx, r, &store.Event{Type: store.EventEmergencyLinkMade, DomainID: &d.ID,
		Data: map[string]any{"domain": d.Name, "recipient": req.Recipient, "hours": req.Hours, "link": id}})
	s.ok(w, http.StatusCreated, map[string]any{
		"id": id, "recipient": req.Recipient, "expires_at": expires,
		"url": s.absoluteURL(r, "/emergency/"+token),
	})
}

func (s *Server) handleRevokeEmergencyLink(w http.ResponseWriter, r *http.Request) {
	d, ok := s.lookupDomain(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("link"), 10, 64)
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, ErrInvalidEmergencyLink)
		return
	}
	if err := s.db.RevokeEmergencyLink(r.Context(), d.ID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.fail(w, r, http.StatusNotFound, ErrEmergencyLinkNotFound)
			return
		}
		s.fail(w, r, http.StatusInternalServerError, ErrDomainUpdateFailed)
		return
	}
	s.audit(r.Context(), r, &store.Event{Type: store.EventEmergencyLinkGone, DomainID: &d.ID,
		Data: map[string]any{"domain": d.Name, "link": id}})
	s.handleGetEmergency(w, r)
}

type emergencyContext struct {
	link   *store.EmergencyLink
	domain *store.Domain
	token  string
	lang   publicLang
}

func (s *Server) emergencyLink(w http.ResponseWriter, r *http.Request) (*emergencyContext, bool) {
	if s.publicBlocked(w, r, "emergency") {
		return nil, false
	}
	lang := pickLanguage(r)
	token := r.PathValue("token")
	if !strings.HasPrefix(token, emergencyTokenPrefix) {
		s.publicMiss(r, "emergency")
		http.NotFound(w, r)
		return nil, false
	}
	ctx := r.Context()
	link, err := s.db.EmergencyLinkByHash(ctx, auth.HashToken(token))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.publicMiss(r, "emergency")
		}
		http.NotFound(w, r)
		return nil, false
	}
	now := time.Now().UTC()
	on, _ := s.db.EmergencyEnabled(ctx, link.DomainID)
	d, derr := s.db.DomainByID(ctx, link.DomainID)
	if !link.Active(now) || !on || derr != nil {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusGone)
		emergencyTemplate.ExecuteTemplate(w, "gone", map[string]any{"L": lang, "Message": ""})
		return nil, false
	}
	return &emergencyContext{link: link, domain: d, token: token, lang: lang}, true
}

func (s *Server) logEmergency(r *http.Request, ec *emergencyContext, action, messageID string, extra map[string]any) {
	data := map[string]any{
		"domain": ec.domain.Name, "recipient": ec.link.Recipient, "link": ec.link.ID,
		"action": action, "ip": clientIP(r), "user_agent": truncateUA(r.UserAgent()),
	}
	for k, v := range extra {
		data[k] = v
	}
	e := &store.Event{Type: store.EventEmergencyAccess, DomainID: &ec.domain.ID, Data: data}
	if messageID != "" {
		e.QueueID = &messageID
	}
	if err := s.db.RecordEvent(r.Context(), e); err != nil {
		s.log.Warn("emergency access not recorded", "error", err)
	}
	s.db.TouchEmergencyLink(r.Context(), ec.link.ID, time.Now().UTC())
}

func truncateUA(ua string) string {
	if len(ua) > 200 {
		return ua[:200]
	}
	return ua
}

var emergencyTemplate = template.Must(template.New("emergency").Parse(`
{{define "head"}}<!DOCTYPE html><html lang="{{.L.Code}}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>{{.L.T "em.title"}}</title><style>` + publicStyle + `</style></head><body><main>{{end}}
{{define "foot"}}</main></body></html>{{end}}
{{define "gone"}}{{template "head" .}}<h1>{{.L.T "em.title"}}</h1><div class="card">{{if .Message}}{{.Message}}{{else}}{{.L.T "em.gone"}}{{end}}</div>{{template "foot" .}}{{end}}
{{define "inbox"}}{{template "head" .}}<h1>{{.L.T "em.title"}}</h1>
<div class="muted">{{.L.T "em.for" .Recipient}}</div>
<div class="card">{{if .Messages}}<table>{{range .Messages}}<tr>
<td style="white-space:nowrap">{{$.L.When .ReceivedAt}}</td><td>{{.EnvelopeFrom}}</td>
<td><a href="/emergency/{{$.Token}}/{{.ID}}">{{if .Subject}}{{.Subject}}{{else}}—{{end}}</a></td></tr>{{end}}</table>
{{else}}{{.L.T "em.none"}}{{end}}</div>
<footer class="muted">{{.L.T "em.expires" (.L.When .Expires)}}</footer>{{template "foot" .}}{{end}}
{{define "message"}}{{template "head" .}}<p><a href="/emergency/{{.Token}}">← {{.L.T "em.back"}}</a></p>
<h1>{{if .View.Subject}}{{.View.Subject}}{{else}}—{{end}}</h1>
<div class="card"><table>
<tr><th>{{.L.T "em.from"}}</th><td>{{.View.From}}</td></tr>
<tr><th>{{.L.T "em.to"}}</th><td>{{.View.To}}</td></tr>
{{if .View.Cc}}<tr><th>{{.L.T "em.cc"}}</th><td>{{.View.Cc}}</td></tr>{{end}}
<tr><th>{{.L.T "em.date"}}</th><td>{{.L.When .Date}}</td></tr>
{{if .View.Attachments}}<tr><th>{{.L.T "em.attachments"}}</th><td>{{range .View.Attachments}}
<div><a href="/emergency/{{$.Token}}/{{$.ID}}/{{.Index}}">{{.Name}}</a> <span class="muted">({{.Type}}, {{.Size}} B)</span></div>{{end}}</td></tr>{{end}}
</table></div>
<div class="card">{{if .View.Text}}<pre>{{.View.Text}}</pre>{{else}}<span class="muted">{{.L.T "em.noText"}}</span>{{end}}</div>
{{if .View.FromHTML}}<footer class="muted">{{.L.T "em.fromHTML"}}</footer>{{end}}
{{if .View.Truncated}}<footer class="muted">{{.L.T "em.truncated"}}</footer>{{end}}
{{template "foot" .}}{{end}}
`))

func (s *Server) handleEmergencyInbox(w http.ResponseWriter, r *http.Request) {
	ec, ok := s.emergencyLink(w, r)
	if !ok {
		return
	}
	msgs, err := s.db.HeldFor(r.Context(), ec.domain.ID, ec.link.Recipient, emergencyListLimit)
	if err != nil {
		http.Error(w, "Temporarily unavailable", http.StatusInternalServerError)
		return
	}
	s.logEmergency(r, ec, "list", "", map[string]any{"messages": len(msgs)})
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	emergencyTemplate.ExecuteTemplate(w, "inbox", map[string]any{
		"L": ec.lang, "Recipient": ec.link.Recipient, "Messages": msgs, "Token": ec.token,
		"Expires": ec.link.ExpiresAt,
	})
}

func (s *Server) emergencyMessage(w http.ResponseWriter, r *http.Request, ec *emergencyContext) (*store.Message, bool) {
	m, err := s.db.GetMessage(r.Context(), r.PathValue("message"))
	if err != nil || m.DomainID != ec.domain.ID || m.Direction != store.DirectionInbound ||
		m.QuarantinedAt != nil || !store.AddressedTo(m, ec.link.Recipient) {
		http.NotFound(w, r)
		return nil, false
	}
	if m.Status != store.StatusQueued && m.Status != store.StatusDelivering {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusGone)
		emergencyTemplate.ExecuteTemplate(w, "gone", map[string]any{"L": ec.lang, "Message": ec.lang.T("em.notHeld")})
		return nil, false
	}
	return m, true
}

func (s *Server) handleEmergencyMessage(w http.ResponseWriter, r *http.Request) {
	ec, ok := s.emergencyLink(w, r)
	if !ok {
		return
	}
	m, ok := s.emergencyMessage(w, r, ec)
	if !ok {
		return
	}
	body, err := s.blobs.Get(m.ID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	view, err := mailview.Parse(body)
	body.Close()
	if err != nil {
		http.Error(w, "This message could not be read", http.StatusUnprocessableEntity)
		return
	}
	s.counters.EmergencyReads.Add(1)
	s.logEmergency(r, ec, "read", m.ID, nil)
	date := view.Date
	if date.IsZero() {
		date = m.ReceivedAt
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	emergencyTemplate.ExecuteTemplate(w, "message", map[string]any{
		"L": ec.lang, "View": view, "Token": ec.token, "ID": m.ID, "Date": date,
	})
}

func (s *Server) handleEmergencyAttachment(w http.ResponseWriter, r *http.Request) {
	ec, ok := s.emergencyLink(w, r)
	if !ok {
		return
	}
	m, ok := s.emergencyMessage(w, r, ec)
	if !ok {
		return
	}
	index, err := strconv.Atoi(r.PathValue("part"))
	if err != nil || index < 0 {
		http.NotFound(w, r)
		return
	}
	body, err := s.blobs.Get(m.ID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	att, data, err := mailview.Part(body, index)
	body.Close()
	if err != nil {
		http.NotFound(w, r)
		return
	}
	s.logEmergency(r, ec, "download", m.ID, map[string]any{"attachment": att.Name})
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": att.Name}))
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Write(data)
}
