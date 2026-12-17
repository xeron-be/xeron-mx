package api

import (
	"context"
	"net/http"
	"reflect"

	"github.com/xeron-be/xeron-mx/internal/store"
)

func (s *Server) audit(ctx context.Context, r *http.Request, e *store.Event) error {
	if e.Data == nil {
		e.Data = map[string]any{}
	}
	if u := userFrom(r); u != nil {
		if e.UserID == nil {
			id := u.ID
			e.UserID = &id
		}
		if _, set := e.Data["by"]; !set {
			e.Data["by"] = u.Email
		}
	}
	if tok := tokenFrom(r); tok != nil {
		e.Data["via_token"] = tok.Name
	}
	if _, set := e.Data["ip"]; !set {
		e.Data["ip"] = clientIP(r)
	}
	err := s.db.RecordEvent(ctx, e)
	if err != nil {
		s.log.Warn("event not recorded", "type", e.Type, "error", err)
	}
	return err
}

func auditChanges(before, after map[string]any) map[string]any {
	out := map[string]any{}
	for k, a := range after {
		b := before[k]
		if !reflect.DeepEqual(b, a) {
			out[k] = map[string]any{"from": b, "to": a}
		}
	}
	return out
}

func auditList(xs []string) []string {
	if xs == nil {
		return []string{}
	}
	return xs
}

func auditInt64(p *int64) any {
	if p == nil {
		return nil
	}
	return *p
}

func auditInt(p *int) any {
	if p == nil {
		return nil
	}
	return *p
}

func domainAuditFields(d *store.Domain) map[string]any {
	return map[string]any{
		"primary_host":           d.PrimaryHost,
		"primary_port":           d.PrimaryPort,
		"primary_tls":            d.PrimaryTLS,
		"fallback_hosts":         auditList(d.FallbackHosts),
		"max_queue_messages":     auditInt64(d.MaxQueueMessages),
		"monthly_send_limit":     auditInt64(d.MonthlySendLimit),
		"retention_hours":        d.RetentionHours,
		"enabled":                d.Enabled,
		"probe_interval_seconds": auditInt(d.ProbeInterval),
		"accept_mode":            auditAcceptMode(d.AcceptMode),
		"verify_recipients":      d.VerifyRecipients,
		"mx_hostname":            d.MXHostname,
		"report_to":              auditList(d.ReportTo),
	}
}

func auditAcceptMode(m string) string {
	if m == store.AcceptOutage {
		return store.AcceptOutage
	}
	return store.AcceptAlways
}

func filterAuditFields(f *store.Filter) map[string]any {
	return map[string]any{
		"name": f.Name, "field": f.Field, "pattern": f.Pattern,
		"action": f.Action, "enabled": f.Enabled, "priority": f.Priority,
	}
}

func routeAuditFields(rt *store.Route) map[string]any {
	return map[string]any{
		"destination": rt.Destination, "mode": rt.Mode,
		"relay_host": rt.RelayHost, "relay_port": rt.RelayPort,
		"relay_tls": rt.RelayTLS, "relay_username": rt.RelayUsername,
		"enabled": rt.Enabled,
	}
}
