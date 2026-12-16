package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/xeron-be/xeron-mx/internal/auth"
	"github.com/xeron-be/xeron-mx/internal/metrics"
	"github.com/xeron-be/xeron-mx/internal/store"
)

const (
	publicMaxMisses = 30
	publicWindow    = 15 * time.Minute

	flushTokenPrefix = "xfl_"
	flushWait        = 20 * time.Second
)

type Rechecker interface {
	Recheck(ctx context.Context, d *store.Domain, wait bool)
}

func (s *Server) SetDelivery(r Rechecker, wake chan<- int64, counters *metrics.Counters) {
	s.rechecker, s.wake = r, wake
	if counters != nil {
		s.counters = counters
	}
}

func (s *Server) publicBlocked(w http.ResponseWriter, r *http.Request, kind string) bool {
	if s.publicHits.Blocked(kind + ":" + clientIP(r)) {
		w.Header().Set("Retry-After", "900")
		http.Error(w, "Too many requests", http.StatusTooManyRequests)
		return true
	}
	return false
}

func (s *Server) publicMiss(r *http.Request, kind string) {
	s.publicHits.Allow(kind + ":" + clientIP(r))
}

func (s *Server) flushDomain(ctx context.Context, d *store.Domain) map[string]any {
	if s.rechecker != nil {
		checkCtx, cancel := context.WithTimeout(ctx, flushWait)
		s.rechecker.Recheck(checkCtx, d, true)
		cancel()
	}
	out := map[string]any{"domain": d.Name, "primary_up": false, "pulled_forward": 0}
	st, err := s.db.PrimaryStatusFor(ctx, d.ID)
	if err == nil {
		out["primary_up"] = st.IsUp
		out["last_check"] = st.LastCheck
		if st.LastError != "" && !st.IsUp {
			out["last_error"] = st.LastError
		}
	}
	if err == nil && st.IsUp {
		if n, err := s.db.RetryDomainNow(ctx, d.ID, time.Now().UTC()); err == nil {
			out["pulled_forward"] = n
		}
		if s.wake != nil {
			select {
			case s.wake <- d.ID:
			default:
			}
		}
	}
	if n, err := s.db.CountPendingForDomain(ctx, d.ID); err == nil {
		out["pending"] = n
	}
	return out
}

func (s *Server) handleFlushDomain(w http.ResponseWriter, r *http.Request) {
	d, ok := s.lookupDomain(w, r)
	if !ok {
		return
	}
	s.counters.FlushRequests.Add(1)
	out := s.flushDomain(r.Context(), d)
	s.audit(r.Context(), r, &store.Event{Type: store.EventDomainFlushed, DomainID: &d.ID,
		Data: map[string]any{"domain": d.Name, "primary_up": out["primary_up"], "pulled_forward": out["pulled_forward"]}})
	s.ok(w, http.StatusOK, out)
}

func (s *Server) handlePublicFlush(w http.ResponseWriter, r *http.Request) {
	if s.publicBlocked(w, r, "flush") {
		return
	}
	token := r.PathValue("token")
	if !strings.HasPrefix(token, flushTokenPrefix) {
		s.publicMiss(r, "flush")
		s.fail(w, r, http.StatusNotFound, ErrNotFound)
		return
	}
	domainID, err := s.db.UseFlushToken(r.Context(), auth.HashToken(token), time.Now().UTC())
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.fail(w, r, http.StatusInternalServerError, ErrInternal)
			return
		}
		s.publicMiss(r, "flush")
		s.fail(w, r, http.StatusNotFound, ErrNotFound)
		return
	}
	d, err := s.db.DomainByID(r.Context(), domainID)
	if err != nil || !d.Enabled {
		s.fail(w, r, http.StatusNotFound, ErrNotFound)
		return
	}
	s.counters.FlushRequests.Add(1)
	out := s.flushDomain(r.Context(), d)
	s.db.RecordEvent(r.Context(), &store.Event{Type: store.EventDomainFlushed, DomainID: &d.ID,
		Data: map[string]any{"domain": d.Name, "via": "flush_url", "ip": clientIP(r),
			"primary_up": out["primary_up"], "pulled_forward": out["pulled_forward"]}})
	s.log.Info("flush requested through the domain's flush URL", "domain", d.Name,
		"ip", clientIP(r), "primary_up", out["primary_up"], "pulled_forward", out["pulled_forward"])
	s.ok(w, http.StatusOK, out)
}

func (s *Server) absoluteURL(r *http.Request, path string) string {
	if base := strings.TrimRight(strings.TrimSpace(s.cfg.BaseURL), "/"); base != "" {
		return base + path
	}
	scheme := "http"
	if r.TLS != nil || s.secure() {
		scheme = "https"
	}
	return scheme + "://" + r.Host + path
}

func flushTokenJSON(t *store.FlushToken) map[string]any {
	if t == nil {
		return map[string]any{"configured": false}
	}
	return map[string]any{"configured": true, "prefix": t.Prefix, "created_at": t.CreatedAt, "last_used_at": t.LastUsedAt}
}

func (s *Server) handleGetFlushToken(w http.ResponseWriter, r *http.Request) {
	d, ok := s.lookupDomain(w, r)
	if !ok {
		return
	}
	t, err := s.db.FlushTokenFor(r.Context(), d.ID)
	if errors.Is(err, store.ErrNotFound) {
		s.ok(w, http.StatusOK, flushTokenJSON(nil))
		return
	}
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, ErrDomainReadFailed)
		return
	}
	s.ok(w, http.StatusOK, flushTokenJSON(t))
}

func (s *Server) handleCreateFlushToken(w http.ResponseWriter, r *http.Request) {
	d, ok := s.lookupDomain(w, r)
	if !ok {
		return
	}
	raw, _, err := auth.NewSessionToken()
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, ErrInternal)
		return
	}
	token := flushTokenPrefix + raw
	if err := s.db.SaveFlushToken(r.Context(), d.ID, auth.HashToken(token), token[:len(flushTokenPrefix)+6]); err != nil {
		s.fail(w, r, http.StatusInternalServerError, ErrDomainUpdateFailed)
		return
	}
	s.audit(r.Context(), r, &store.Event{Type: store.EventFlushTokenCreated, DomainID: &d.ID,
		Data: map[string]any{"domain": d.Name}})
	t, _ := s.db.FlushTokenFor(r.Context(), d.ID)
	out := flushTokenJSON(t)
	out["token"] = token
	out["url"] = s.absoluteURL(r, "/flush/"+token)
	s.ok(w, http.StatusCreated, out)
}

func (s *Server) handleDeleteFlushToken(w http.ResponseWriter, r *http.Request) {
	d, ok := s.lookupDomain(w, r)
	if !ok {
		return
	}
	if err := s.db.DeleteFlushToken(r.Context(), d.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.fail(w, r, http.StatusInternalServerError, ErrDomainUpdateFailed)
		return
	}
	s.audit(r.Context(), r, &store.Event{Type: store.EventFlushTokenDeleted, DomainID: &d.ID,
		Data: map[string]any{"domain": d.Name}})
	s.ok(w, http.StatusOK, flushTokenJSON(nil))
}
