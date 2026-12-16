package api

import (
	"errors"
	"net/http"
	"time"

	"github.com/xeron-be/xeron-mx/internal/store"
)

const maxBulk = 5000

type bulkRequest struct {
	Action string   `json:"action"`
	IDs    []string `json:"ids"`
	Filter *struct {
		DomainID    int64  `json:"domain_id"`
		Status      string `json:"status"`
		Direction   string `json:"direction"`
		Quarantined string `json:"quarantined"`
		Search      string `json:"q"`
	} `json:"filter"`
	DryRun bool `json:"dry_run"`
}

func (s *Server) handleBulkQueue(w http.ResponseWriter, r *http.Request) {
	var req bulkRequest
	if err := decode(w, r, &req); err != nil {
		s.fail(w, r, http.StatusBadRequest, ErrInvalidBody)
		return
	}
	switch req.Action {
	case "retry", "delete", "release":
	default:
		s.fail(w, r, http.StatusBadRequest, ErrInvalidBulkAction)
		return
	}
	if (len(req.IDs) == 0) == (req.Filter == nil) {
		s.fail(w, r, http.StatusBadRequest, ErrInvalidBulkAction)
		return
	}
	if len(req.IDs) > maxBulk {
		s.fail(w, r, http.StatusBadRequest, ErrBulkTooMany)
		return
	}

	ctx := r.Context()
	ids := req.IDs
	if req.Filter != nil {
		f := store.ListFilter{
			DomainID:    req.Filter.DomainID,
			Status:      store.Status(req.Filter.Status),
			Direction:   store.Direction(req.Filter.Direction),
			Quarantined: quarantineFilter(req.Filter.Quarantined),
			Search:      req.Filter.Search,
		}
		f, visible, err := s.queueFilter(r, f)
		if err != nil {
			s.fail(w, r, http.StatusInternalServerError, ErrInternal)
			return
		}
		if !visible {
			ids = nil
		} else {
			n, err := s.db.CountMessages(ctx, f)
			if err != nil {
				s.fail(w, r, http.StatusInternalServerError, ErrBulkFailed)
				return
			}
			if n > maxBulk {
				s.fail(w, r, http.StatusBadRequest, ErrBulkTooMany)
				return
			}
			if ids, err = s.db.MatchingMessageIDs(ctx, f, maxBulk); err != nil {
				s.fail(w, r, http.StatusInternalServerError, ErrBulkFailed)
				return
			}
		}
	}

	u := userFrom(r)
	var done, skipped int
	var domains = map[int64]bool{}
	now := time.Now().UTC()
	for _, id := range ids {
		m, err := s.db.GetMessage(ctx, id)
		if err != nil {
			skipped++
			continue
		}
		if can, err := u.CanAccessDomainID(ctx, s.db, m.DomainID); err != nil || !can {
			skipped++
			continue
		}
		if req.DryRun {
			if bulkApplies(req.Action, m) {
				done++
			} else {
				skipped++
			}
			continue
		}
		switch req.Action {
		case "retry":
			err = s.db.RetryNow(ctx, m.ID, now)
		case "release":
			err = s.db.Release(ctx, m.ID, now)
		case "delete":
			if m.Status == store.StatusDelivering {
				err = store.ErrNotFound
				break
			}
			if err = s.db.DeleteMessage(ctx, m.ID); err == nil {
				s.blobs.Delete(m.ID)
			}
		}
		if errors.Is(err, store.ErrNotFound) {
			skipped++
			continue
		}
		if err != nil {
			s.log.Error("bulk action failed on a message", "action", req.Action, "id", m.ID, "error", err)
			skipped++
			continue
		}
		done++
		domains[m.DomainID] = true
	}

	if !req.DryRun && done > 0 {
		s.log.Warn("bulk queue action", "action", req.Action, "messages", done, "by", u.Email)
		data := map[string]any{"action": req.Action, "messages": done, "skipped": skipped}
		if req.Filter != nil {
			data["filter"] = req.Filter
		}
		e := &store.Event{Type: store.EventBulkAction, UserID: &u.ID, Data: data}
		if len(domains) == 1 {
			for id := range domains {
				e.DomainID = &id
			}
		}
		s.audit(ctx, r, e)
		if req.Action == "retry" || req.Action == "release" {
			s.hub.Notify("queue_changed", map[string]any{"action": req.Action, "messages": done})
		}
	}
	s.ok(w, http.StatusOK, map[string]any{
		"action": req.Action, "dry_run": req.DryRun, "matched": len(ids), "done": done, "skipped": skipped,
	})
}

func bulkApplies(action string, m *store.Message) bool {
	switch action {
	case "retry":
		return m.Status == store.StatusQueued || m.Status == store.StatusFailed || m.Status == store.StatusExpired
	case "release":
		return m.QuarantinedAt != nil
	case "delete":
		return m.Status != store.StatusDelivering
	}
	return false
}
