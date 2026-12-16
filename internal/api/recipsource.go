package api

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/xeron-be/xeron-mx/internal/recipsync"
	"github.com/xeron-be/xeron-mx/internal/store"
)

func (s *Server) SetRecipientSync(r *recipsync.Syncer) { s.recipSync = r }

func sourceJSON(src *store.RecipientSource) map[string]any {
	if src == nil {
		return map[string]any{"configured": false}
	}
	return map[string]any{
		"configured": true, "provider": src.Provider, "url": src.URL, "username": src.Username,
		"has_secret": len(src.Secret) > 0, "last_sync_at": src.LastSyncAt, "last_error": src.LastError,
		"last_count": src.LastCount,
	}
}

func (s *Server) handleGetRecipientSource(w http.ResponseWriter, r *http.Request) {
	d, ok := s.lookupDomain(w, r)
	if !ok {
		return
	}
	src, err := s.db.RecipientSourceFor(r.Context(), d.ID)
	if errors.Is(err, store.ErrNotFound) {
		s.ok(w, http.StatusOK, sourceJSON(nil))
		return
	}
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, ErrRecipientSourceFailed)
		return
	}
	s.ok(w, http.StatusOK, sourceJSON(src))
}

type recipientSourceReq struct {
	Provider string `json:"provider"`
	URL      string `json:"url"`
	Username string `json:"username"`
	Secret   string `json:"secret"`
}

func (s *Server) handleSetRecipientSource(w http.ResponseWriter, r *http.Request) {
	d, ok := s.lookupDomain(w, r)
	if !ok {
		return
	}
	var req recipientSourceReq
	if err := decode(w, r, &req); err != nil {
		s.fail(w, r, http.StatusBadRequest, ErrInvalidBody)
		return
	}
	req.URL = strings.TrimSpace(req.URL)
	u, err := url.Parse(req.URL)
	if !store.ValidRecipientProvider(req.Provider) || err != nil || (u.Scheme != "https" && u.Scheme != "http") ||
		u.Host == "" || u.User != nil || len(req.URL) > 2000 {
		s.fail(w, r, http.StatusBadRequest, ErrInvalidRecipientSource)
		return
	}
	if (req.Provider == store.SourceMailcow || req.Provider == store.SourcePosteio) && req.Secret == "" {
		if existing, err := s.db.RecipientSourceFor(r.Context(), d.ID); err != nil ||
			existing.Provider != req.Provider || len(existing.Secret) == 0 {
			s.fail(w, r, http.StatusBadRequest, ErrInvalidRecipientSource)
			return
		}
	}
	if req.Provider == store.SourcePosteio && strings.TrimSpace(req.Username) == "" {
		s.fail(w, r, http.StatusBadRequest, ErrInvalidRecipientSource)
		return
	}

	src := &store.RecipientSource{DomainID: d.ID, Provider: req.Provider, URL: req.URL, Username: req.Username}
	if req.Secret != "" {
		sealed, err := s.blobs.Seal([]byte(req.Secret))
		if err != nil {
			s.fail(w, r, http.StatusInternalServerError, ErrRecipientSourceFailed)
			return
		}
		src.Secret = sealed
	} else if existing, err := s.db.RecipientSourceFor(r.Context(), d.ID); err == nil && existing.Provider == req.Provider {
		src.Secret = existing.Secret
	}
	if err := s.db.SaveRecipientSource(r.Context(), src); err != nil {
		s.fail(w, r, http.StatusInternalServerError, ErrRecipientSourceFailed)
		return
	}
	admin := userFrom(r)
	s.audit(r.Context(), r, &store.Event{Type: "recipient_source_set", DomainID: &d.ID, UserID: &admin.ID,
		Data: map[string]any{"domain": d.Name, "provider": req.Provider, "url": req.URL}})
	if s.recipSync != nil {
		s.recipSync.Trigger()
	}
	stored, _ := s.db.RecipientSourceFor(r.Context(), d.ID)
	s.ok(w, http.StatusOK, sourceJSON(stored))
}

func (s *Server) handleDeleteRecipientSource(w http.ResponseWriter, r *http.Request) {
	d, ok := s.lookupDomain(w, r)
	if !ok {
		return
	}
	if err := s.db.DeleteRecipientSource(r.Context(), d.ID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.fail(w, r, http.StatusNotFound, ErrRecipientSourceNotFound)
			return
		}
		s.fail(w, r, http.StatusInternalServerError, ErrRecipientSourceFailed)
		return
	}
	admin := userFrom(r)
	s.audit(r.Context(), r, &store.Event{Type: "recipient_source_deleted", DomainID: &d.ID, UserID: &admin.ID,
		Data: map[string]any{"domain": d.Name}})
	s.ok(w, http.StatusOK, sourceJSON(nil))
}

func (s *Server) handleSyncRecipientSource(w http.ResponseWriter, r *http.Request) {
	d, ok := s.lookupDomain(w, r)
	if !ok {
		return
	}
	src, err := s.db.RecipientSourceFor(r.Context(), d.ID)
	if errors.Is(err, store.ErrNotFound) {
		s.fail(w, r, http.StatusNotFound, ErrRecipientSourceNotFound)
		return
	}
	if err != nil || s.recipSync == nil {
		s.fail(w, r, http.StatusInternalServerError, ErrRecipientSyncFailed)
		return
	}
	out := s.recipSync.SyncOne(r.Context(), src)
	fresh, _ := s.db.RecipientSourceFor(r.Context(), d.ID)
	s.ok(w, http.StatusOK, map[string]any{"outcome": out, "source": sourceJSON(fresh)})
}
