package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/xeron-be/xeron-mx/internal/replica"
)

func (s *Server) SetReplication(r *replica.Service) { s.replicas = r }

func (s *Server) replicationOn(w http.ResponseWriter, r *http.Request) bool {
	if s.cluster == nil || !s.cluster.Enabled() || !s.replicas.Enabled() {
		s.fail(w, r, http.StatusNotFound, ErrNotFound)
		return false
	}
	return true
}

func (s *Server) handleStoreReplica(w http.ResponseWriter, r *http.Request) {
	if !s.replicationOn(w, r) {
		return
	}
	if s.minDisk > 0 && s.diskCheck != nil && s.diskPath != "" {
		if avail, err := s.diskCheck(s.diskPath); err == nil && avail < uint64(s.minDisk) {
			s.fail(w, r, http.StatusInsufficientStorage, ErrInsufficientStorage)
			return
		}
	}
	id, err := s.replicas.Receive(r, s.smtp.MaxMessageBytes+64<<10)
	switch {
	case err == nil:
		s.ok(w, http.StatusOK, map[string]any{"stored": id})
	case errors.Is(err, replica.ErrUnauthorized):
		s.log.Warn("cluster: refused a copy", "ip", clientIP(r), "reason", err)
		s.fail(w, r, http.StatusUnauthorized, ErrClusterUnauthorized)
	case errors.Is(err, replica.ErrBadRequest), errors.Is(err, replica.ErrDigest):
		s.fail(w, r, http.StatusBadRequest, ErrInvalidReplica)
	case errors.Is(err, replica.ErrConflict):
		s.fail(w, r, http.StatusConflict, ErrInvalidReplica)
	default:
		s.log.Error("cluster: could not store a copy", "error", err)
		s.fail(w, r, http.StatusInternalServerError, ErrReplicaStoreFailed)
	}
}

func (s *Server) replicaPeerCall(w http.ResponseWriter, r *http.Request, dst any) (string, bool) {
	if !s.replicationOn(w, r) {
		return "", false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxClusterBody))
	if err != nil {
		s.fail(w, r, http.StatusRequestEntityTooLarge, ErrRequestTooLarge)
		return "", false
	}
	peer, err := s.replicas.VerifyPeer(r, body)
	if err != nil {
		s.fail(w, r, http.StatusUnauthorized, ErrClusterUnauthorized)
		return "", false
	}
	if err := json.Unmarshal(body, dst); err != nil {
		s.fail(w, r, http.StatusBadRequest, ErrInvalidBody)
		return "", false
	}
	return peer, true
}

func (s *Server) handleReplicasHeld(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs []string `json:"ids"`
	}
	if _, ok := s.replicaPeerCall(w, r, &req); !ok {
		return
	}
	if len(req.IDs) > 1000 {
		s.fail(w, r, http.StatusBadRequest, ErrInvalidBody)
		return
	}
	held, err := s.replicas.StillHeld(r.Context(), req.IDs)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, ErrQueueListFailed)
		return
	}
	s.ok(w, http.StatusOK, map[string]any{"held": held})
}

func (s *Server) handleReplicasPromoted(w http.ResponseWriter, r *http.Request) {
	var req struct{}
	peer, ok := s.replicaPeerCall(w, r, &req)
	if !ok {
		return
	}
	ids, err := s.replicas.PromotedFor(r.Context(), peer)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, ErrQueueListFailed)
		return
	}
	s.ok(w, http.StatusOK, map[string]any{"ids": ids})
}

func (s *Server) handleReplicationStatus(w http.ResponseWriter, r *http.Request) {
	if s.replicas == nil {
		s.ok(w, http.StatusOK, map[string]any{"enabled": false, "holding": []any{}})
		return
	}
	st, err := s.replicas.Status(r.Context())
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, ErrQueueListFailed)
		return
	}
	s.ok(w, http.StatusOK, st)
}
