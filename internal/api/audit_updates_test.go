package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/xeron-be/xeron-mx/internal/store"
)

func (a *testAPI) eventsOf(t *testing.T, typ string) []*store.Event {
	t.Helper()
	all, err := a.db.ListEvents(context.Background(), 500)
	if err != nil {
		t.Fatal(err)
	}
	var out []*store.Event
	for _, e := range all {
		if e.Type == typ {
			out = append(out, e)
		}
	}
	return out
}

func change(t *testing.T, e *store.Event, field string) map[string]any {
	t.Helper()
	changes, ok := e.Data["changes"].(map[string]any)
	if !ok {
		t.Fatalf("%s has no changes: %v", e.Type, e.Data)
	}
	c, ok := changes[field].(map[string]any)
	if !ok {
		t.Fatalf("%s does not list %s: %v", e.Type, field, changes)
	}
	return c
}

func TestDomainChangesAreAuditedWithBeforeAndAfter(t *testing.T) {
	a := newTestAPI(t)
	tn := twoTenants(t, a)
	path := "/api/v1/domains/" + itoa(tn.alphaID)

	rec := a.do(t, "PATCH", path, map[string]any{
		"accept_mode": "outage", "fallback_hosts": []string{"mx2.alpha.example"},
	}, tn.admin)
	if rec.Code != http.StatusOK {
		t.Fatalf("update = %d %s", rec.Code, rec.Body.String())
	}
	events := a.eventsOf(t, store.EventDomainUpdated)
	if len(events) != 1 {
		t.Fatalf("%d domain_updated events, want 1", len(events))
	}
	e := events[0]
	if e.DomainID == nil || *e.DomainID != tn.alphaID || e.Data["by"] == nil || e.Data["name"] != "alpha.example" {
		t.Fatalf("event = %+v", e)
	}
	if c := change(t, e, "accept_mode"); c["from"] != "always" || c["to"] != "outage" {
		t.Fatalf("accept_mode change = %v", c)
	}
	if c := change(t, e, "fallback_hosts"); len(c["from"].([]any)) != 0 || c["to"].([]any)[0] != "mx2.alpha.example" {
		t.Fatalf("fallback_hosts change = %v", c)
	}
	if changes := e.Data["changes"].(map[string]any); len(changes) != 2 {
		t.Fatalf("unchanged fields were logged: %v", changes)
	}

	rec = a.do(t, "PATCH", path, map[string]any{"accept_mode": "outage"}, tn.admin)
	if rec.Code != http.StatusOK {
		t.Fatalf("repeat update = %d", rec.Code)
	}
	if n := len(a.eventsOf(t, store.EventDomainUpdated)); n != 1 {
		t.Fatalf("an update that changed nothing was logged (%d events)", n)
	}

	rec = a.do(t, "PATCH", path, map[string]any{"accept_mode": "always"}, tn.scoped)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("an operator changed a domain: %d", rec.Code)
	}
	if n := len(a.eventsOf(t, store.EventDomainUpdated)); n != 1 {
		t.Fatalf("a refused update was logged (%d events)", n)
	}
}

func TestOtherSettingChangesAreAudited(t *testing.T) {
	a := newTestAPI(t)
	tn := twoTenants(t, a)
	admin := tn.admin

	rec := a.do(t, "POST", "/api/v1/filters", map[string]any{
		"name": "no lottery", "field": store.FieldSubject, "pattern": "lottery", "action": store.FilterReject,
	}, admin)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create filter = %d %s", rec.Code, rec.Body.String())
	}
	filterID := int64(decodeBody(t, rec)["id"].(float64))
	if rec := a.do(t, "PATCH", "/api/v1/filters/"+itoa(filterID), map[string]any{"enabled": false}, admin); rec.Code != http.StatusOK {
		t.Fatalf("update filter = %d %s", rec.Code, rec.Body.String())
	}
	fe := a.eventsOf(t, store.EventFilterUpdated)
	if len(fe) != 1 || fe[0].Data["filter"] != "no lottery" {
		t.Fatalf("filter events = %v", fe)
	}
	if c := change(t, fe[0], "enabled"); c["from"] != true || c["to"] != false {
		t.Fatalf("filter change = %v", c)
	}

	rec = a.do(t, "POST", "/api/v1/routes", map[string]any{
		"destination": "partner.example", "relay_host": "relay.example.net",
	}, admin)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create route = %d %s", rec.Code, rec.Body.String())
	}
	routeID := int64(decodeBody(t, rec)["id"].(float64))
	secret := "a relay secret that must not be logged"
	rec = a.do(t, "PATCH", "/api/v1/routes/"+itoa(routeID), map[string]any{
		"relay_port": 2525, "relay_password": secret,
	}, admin)
	if rec.Code != http.StatusOK {
		t.Fatalf("update route = %d %s", rec.Code, rec.Body.String())
	}
	re := a.eventsOf(t, store.EventRouteUpdated)
	if len(re) != 1 || re[0].Data["relay_password_changed"] != true || re[0].Data["destination"] != "partner.example" {
		t.Fatalf("route events = %v", re)
	}
	if c := change(t, re[0], "relay_port"); c["from"] != float64(587) || c["to"] != float64(2525) {
		t.Fatalf("route change = %v", c)
	}

	rec = a.do(t, "POST", "/api/v1/smtp-users", map[string]any{
		"username": "mailserver", "password": "a long submission password",
	}, admin)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create smtp user = %d %s", rec.Code, rec.Body.String())
	}
	userID := int64(decodeBody(t, rec)["id"].(float64))
	if rec := a.do(t, "PATCH", "/api/v1/smtp-users/"+itoa(userID), map[string]any{"enabled": false}, admin); rec.Code != http.StatusOK {
		t.Fatalf("update smtp user = %d %s", rec.Code, rec.Body.String())
	}
	ue := a.eventsOf(t, store.EventSMTPUserUpdated)
	if len(ue) != 1 || ue[0].Data["username"] != "mailserver" || ue[0].Data["enabled"] != false {
		t.Fatalf("smtp user events = %v", ue)
	}

	domainPath := "/api/v1/domains/" + itoa(tn.alphaID)
	if rec := a.do(t, "POST", domainPath+"/dkim", map[string]any{}, admin); rec.Code != http.StatusCreated {
		t.Fatalf("create dkim = %d %s", rec.Code, rec.Body.String())
	}
	rec = a.do(t, "PATCH", domainPath+"/dkim", map[string]any{"enabled": true, "force": true}, admin)
	if rec.Code != http.StatusOK {
		t.Fatalf("toggle dkim = %d %s", rec.Code, rec.Body.String())
	}
	de := a.eventsOf(t, store.EventDKIMUpdated)
	if len(de) != 1 || de[0].Data["enabled"] != true || de[0].Data["forced"] != true ||
		de[0].DomainID == nil || *de[0].DomainID != tn.alphaID {
		t.Fatalf("dkim events = %v", de)
	}

	if rec := a.do(t, "DELETE", domainPath+"/recipient-checks", nil, admin); rec.Code != http.StatusOK {
		t.Fatalf("clear recipient checks = %d %s", rec.Code, rec.Body.String())
	}
	if ce := a.eventsOf(t, store.EventRecipientChecksCleared); len(ce) != 1 || *ce[0].DomainID != tn.alphaID {
		t.Fatalf("recipient check events = %v", ce)
	}

	for _, e := range []string{store.EventFilterUpdated, store.EventRouteUpdated, store.EventSMTPUserUpdated,
		store.EventDKIMUpdated, store.EventRecipientChecksCleared} {
		if !store.KnownEventType(e) {
			t.Fatalf("%s is missing from the event catalogue", e)
		}
	}
	all, _ := a.db.ListEvents(context.Background(), 500)
	raw, err := json.Marshal(all)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), secret) {
		t.Fatal("the relay password reached the timeline")
	}
}

func TestForgettingANodeIsAudited(t *testing.T) {
	a := newTestAPI(t)
	cookie := a.setup(t)
	a.withCluster(t, clusterSecret, "mx-0")
	now := time.Now().UTC()
	if err := a.db.UpsertNode(context.Background(), &store.Node{
		ID: "mx-9", AdvertiseURL: "https://mx-9.example", FirstSeen: now, LastSeen: now,
	}); err != nil {
		t.Fatal(err)
	}
	if rec := a.do(t, "DELETE", "/api/v1/cluster/nodes/mx-9", nil, cookie); rec.Code != http.StatusOK {
		t.Fatalf("forget = %d %s", rec.Code, rec.Body.String())
	}
	if ev := a.eventsOf(t, store.EventNodeForgotten); len(ev) != 1 || ev[0].Data["node"] != "mx-9" {
		t.Fatalf("forget events = %v", ev)
	}
}
