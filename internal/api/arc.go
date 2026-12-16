package api

import (
	"errors"
	"net/http"
	"time"

	"github.com/xeron-be/xeron-mx/internal/dkim"
	"github.com/xeron-be/xeron-mx/internal/store"
)

func (s *Server) SetARCDomain(domain string) { s.arcDomain = domain }

func (s *Server) arcJSON(k *store.NodeKey) map[string]any {
	out := map[string]any{"domain": s.arcDomain, "enabled": s.arcDomain != "", "key": nil}
	if k == nil {
		return out
	}
	out["key"] = map[string]any{
		"selector": k.Selector, "algorithm": k.Algorithm, "active": k.Enabled, "created_at": k.CreatedAt,
		"record": map[string]string{
			"type":  "TXT",
			"name":  dkim.RecordName(k.Selector, s.arcDomain),
			"value": dkim.RecordValue(k.Algorithm, k.PublicKey),
			"note": "Publish this once. Every domain without a DKIM key of its own is then sealed " +
				"with d=" + s.arcDomain + "; tell the primaries to trust that domain as an ARC sealer.",
		},
	}
	return out
}

func (s *Server) handleGetARC(w http.ResponseWriter, r *http.Request) {
	k, err := s.db.NodeKeyFor(r.Context(), store.NodeKeyARC)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.fail(w, r, http.StatusInternalServerError, ErrARCKeyFailed)
		return
	}
	s.ok(w, http.StatusOK, s.arcJSON(k))
}

func (s *Server) handleCreateARC(w http.ResponseWriter, r *http.Request) {
	if s.arcDomain == "" {
		s.fail(w, r, http.StatusConflict, ErrARCDisabled)
		return
	}
	var req dkimRequest
	if err := decode(w, r, &req); err != nil && err.Error() != "EOF" {
		s.fail(w, r, http.StatusBadRequest, ErrInvalidBody)
		return
	}
	if req.Algorithm != "" && !store.ValidDKIMAlgorithm(req.Algorithm) {
		s.fail(w, r, http.StatusBadRequest, ErrInvalidAlgorithm)
		return
	}
	selector := req.Selector
	if selector == "" {
		selector = "arc" + time.Now().UTC().Format("200601")
	}
	key, err := dkim.Generate(selector, req.Algorithm)
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, ErrInvalidAlgorithm)
		return
	}
	sealed, err := s.blobs.Seal(key.PrivatePEM)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, ErrARCKeyFailed)
		return
	}
	if err := s.db.SaveNodeKey(r.Context(), &store.NodeKey{
		Purpose: store.NodeKeyARC, Selector: key.Selector, Algorithm: key.Algorithm,
		PrivateKey: sealed, PublicKey: key.PublicB64,
	}); err != nil {
		s.fail(w, r, http.StatusInternalServerError, ErrARCKeyFailed)
		return
	}
	admin := userFrom(r)
	s.log.Info("node arc key generated", "domain", s.arcDomain, "selector", key.Selector, "by", admin.Email)
	s.audit(r.Context(), r, &store.Event{
		Type: store.EventDKIMCreated, UserID: &admin.ID,
		Data: map[string]any{"domain": s.arcDomain, "selector": key.Selector, "algorithm": key.Algorithm, "purpose": "arc"},
	})
	k, _ := s.db.NodeKeyFor(r.Context(), store.NodeKeyARC)
	s.ok(w, http.StatusCreated, s.arcJSON(k))
}

func (s *Server) handleUpdateARC(w http.ResponseWriter, r *http.Request) {
	var req dkimRequest
	if err := decode(w, r, &req); err != nil || req.Enabled == nil {
		s.fail(w, r, http.StatusBadRequest, ErrInvalidBody)
		return
	}
	k, err := s.db.NodeKeyFor(r.Context(), store.NodeKeyARC)
	if errors.Is(err, store.ErrNotFound) {
		s.fail(w, r, http.StatusNotFound, ErrARCKeyNotFound)
		return
	}
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, ErrARCKeyFailed)
		return
	}
	if *req.Enabled && !req.Force {
		check, err := dkim.CheckDNS(r.Context(), s.arcDomain, k.Selector, k.PublicKey)
		if err != nil || (check != nil && !check.Valid) {
			s.fail(w, r, http.StatusUnprocessableEntity, ErrDKIMDNSMissing)
			return
		}
	}
	if err := s.db.SetNodeKeyEnabled(r.Context(), store.NodeKeyARC, *req.Enabled); err != nil {
		s.fail(w, r, http.StatusInternalServerError, ErrARCKeyFailed)
		return
	}
	s.log.Info("node arc key toggled", "active", *req.Enabled)
	s.audit(r.Context(), r, &store.Event{
		Type: store.EventDKIMUpdated,
		Data: map[string]any{"domain": s.arcDomain, "selector": k.Selector, "enabled": *req.Enabled,
			"forced": req.Force, "purpose": "arc"},
	})
	k, _ = s.db.NodeKeyFor(r.Context(), store.NodeKeyARC)
	s.ok(w, http.StatusOK, s.arcJSON(k))
}

func (s *Server) handleDeleteARC(w http.ResponseWriter, r *http.Request) {
	if err := s.db.DeleteNodeKey(r.Context(), store.NodeKeyARC); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.fail(w, r, http.StatusNotFound, ErrARCKeyNotFound)
			return
		}
		s.fail(w, r, http.StatusInternalServerError, ErrARCKeyFailed)
		return
	}
	admin := userFrom(r)
	s.audit(r.Context(), r, &store.Event{
		Type: store.EventDKIMDeleted, UserID: &admin.ID, Data: map[string]any{"domain": s.arcDomain, "purpose": "arc"},
	})
	s.ok(w, http.StatusOK, s.arcJSON(nil))
}

func (s *Server) handleCheckARC(w http.ResponseWriter, r *http.Request) {
	k, err := s.db.NodeKeyFor(r.Context(), store.NodeKeyARC)
	if errors.Is(err, store.ErrNotFound) {
		s.fail(w, r, http.StatusNotFound, ErrARCKeyNotFound)
		return
	}
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, ErrARCKeyFailed)
		return
	}
	check, err := dkim.CheckDNS(r.Context(), s.arcDomain, k.Selector, k.PublicKey)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, ErrARCKeyFailed)
		return
	}
	s.ok(w, http.StatusOK, check)
}
