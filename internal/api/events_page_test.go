package api

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"github.com/xeron-be/xeron-mx/internal/store"
)

func eventIDs(t *testing.T, body map[string]any) []int64 {
	t.Helper()
	raw, ok := body["events"].([]any)
	if !ok {
		t.Fatalf("no events list: %v", body)
	}
	out := make([]int64, 0, len(raw))
	for _, e := range raw {
		out = append(out, int64(e.(map[string]any)["id"].(float64)))
	}
	return out
}

func TestTheTimelineIsPagedSearchableAndSortable(t *testing.T) {
	a := newTestAPI(t)
	tn := twoTenants(t, a)
	ctx := context.Background()
	for i := 0; i < 30; i++ {
		id := tn.alphaID
		if i%3 == 0 {
			id = tn.betaID
		}
		if err := a.db.RecordEvent(ctx, &store.Event{
			Type: store.EventMailRejected, DomainID: &id,
			Data: map[string]any{"reason": "spam", "from": fmt.Sprintf("sender%02d@far.example", i)},
		}); err != nil {
			t.Fatal(err)
		}
	}
	all, err := a.db.CountEvents(ctx, store.EventFilter{})
	if err != nil {
		t.Fatal(err)
	}

	rec := a.do(t, "GET", "/api/v1/events?limit=25", nil, tn.admin)
	if rec.Code != http.StatusOK {
		t.Fatalf("list = %d %s", rec.Code, rec.Body.String())
	}
	first := decodeBody(t, rec)
	ids := eventIDs(t, first)
	if len(ids) != 25 || int64(first["total"].(float64)) != all || first["count"].(float64) != 25 {
		t.Fatalf("first page: %d events, total %v, count %v (want 25 of %d)", len(ids), first["total"], first["count"], all)
	}
	for i := 1; i < len(ids); i++ {
		if ids[i] >= ids[i-1] {
			t.Fatalf("not newest first: %v", ids)
		}
	}

	second := eventIDs(t, decodeBody(t, a.do(t, "GET", "/api/v1/events?limit=25&offset=25", nil, tn.admin)))
	if int64(len(second)) != all-25 || second[0] >= ids[len(ids)-1] {
		t.Fatalf("second page = %v after %v", second, ids)
	}

	oldest := eventIDs(t, decodeBody(t, a.do(t, "GET", "/api/v1/events?limit=5&order=asc", nil, tn.admin)))
	for i := 1; i < len(oldest); i++ {
		if oldest[i] <= oldest[i-1] {
			t.Fatalf("not oldest first: %v", oldest)
		}
	}

	found := decodeBody(t, a.do(t, "GET", "/api/v1/events?q=SENDER07%40far", nil, tn.admin))
	if found["total"].(float64) != 1 {
		t.Fatalf("search by sender = %v", found)
	}
	if got := decodeBody(t, a.do(t, "GET", "/api/v1/events?q=beta.example", nil, tn.admin)); got["total"].(float64) < 10 {
		t.Fatalf("search by domain name found %v", got["total"])
	}
	if got := decodeBody(t, a.do(t, "GET", "/api/v1/events?q=50%25_off", nil, tn.admin)); got["total"].(float64) != 0 {
		t.Fatalf("LIKE wildcards were not escaped: %v", got["total"])
	}
	byLabel := decodeBody(t, a.do(t, "GET", "/api/v1/events?q=Domaine+ajout%C3%A9&types=domain_added", nil, tn.admin))
	if byLabel["total"].(float64) != 2 {
		t.Fatalf("search by translated label found %v, want the 2 domain_added", byLabel["total"])
	}
	if got := decodeBody(t, a.do(t, "GET", "/api/v1/events?types=domain_added", nil, tn.admin)); int64(got["total"].(float64)) != all {
		t.Fatalf("types without a search narrowed the list: %v", got["total"])
	}
	if got := decodeBody(t, a.do(t, "GET", "/api/v1/events?q=zzz&types=x')+OR+1=1--", nil, tn.admin)); got["total"].(float64) != 0 {
		t.Fatalf("a malformed type changed the query: %v", got["total"])
	}

	scoped := decodeBody(t, a.do(t, "GET", "/api/v1/events?limit=100", nil, tn.scoped))
	for _, e := range scoped["events"].([]any) {
		if d := e.(map[string]any)["domain_id"]; d == nil || int64(d.(float64)) != tn.alphaID {
			t.Fatalf("a scoped operator saw another tenant's event: %v", e)
		}
	}
	if got := decodeBody(t, a.do(t, "GET", "/api/v1/events?q=beta", nil, tn.scoped)); got["total"].(float64) != 0 {
		t.Fatalf("a scoped operator's search reached another tenant: %v", got["total"])
	}
	if got := decodeBody(t, a.do(t, "GET", "/api/v1/events", nil, tn.unscoped)); got["total"].(float64) < 30 {
		t.Fatalf("an operator for every domain saw only %v events", got["total"])
	}
	if got := decodeBody(t, a.do(t, "GET", "/api/v1/events", nil, tn.scoped)); got["total"].(float64) >= 30 {
		t.Fatalf("the scoped total counts other tenants: %v", got["total"])
	}
}
