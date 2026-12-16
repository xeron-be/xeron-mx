package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/xeron-be/xeron-mx/internal/store"
)

type fakeRechecker struct{ calls int }

func (f *fakeRechecker) Recheck(context.Context, *store.Domain, bool) { f.calls++ }

func (a *testAPI) get(t *testing.T, path string, header map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("GET", path, nil)
	req.RemoteAddr = "198.51.100.7:4000"
	for k, v := range header {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	a.handler.ServeHTTP(rec, req)
	return rec
}

func (a *testAPI) holdFor(t *testing.T, domainID int64, id, to, body string) {
	t.Helper()
	n, err := a.blobs.Put(id, strings.NewReader(body), 0)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := a.db.Enqueue(context.Background(), &store.Message{ID: id, DomainID: domainID,
		EnvelopeFrom: "sender@far.example", EnvelopeTo: []string{to}, Subject: "subject " + id,
		SizeBytes: n, ReceivedAt: now, ExpiresAt: now.Add(time.Hour), NextRetryAt: now.Add(time.Hour),
		Direction: store.DirectionInbound}); err != nil {
		t.Fatal(err)
	}
}

func TestTheFlushURLRechecksAndPullsMailForward(t *testing.T) {
	a := newTestAPI(t)
	tn := twoTenants(t, a)
	rc := &fakeRechecker{}
	wake := make(chan int64, 4)
	a.SetDelivery(rc, wake, nil)
	a.holdFor(t, tn.alphaID, "f1", "x@alpha.example", "Subject: a\r\n\r\nb\r\n")
	if _, _, err := a.db.RecordProbe(context.Background(), tn.alphaID, true, "", 1, 1, time.Now()); err != nil {
		t.Fatal(err)
	}

	rec := a.do(t, "POST", "/api/v1/domains/"+itoa(tn.alphaID)+"/flush-token", nil, tn.scoped)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("an operator created a flush token: %d", rec.Code)
	}
	rec = a.do(t, "POST", "/api/v1/domains/"+itoa(tn.alphaID)+"/flush-token", nil, tn.admin)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create flush token = %d %s", rec.Code, rec.Body.String())
	}
	created := decodeBody(t, rec)
	token := created["token"].(string)
	if !strings.HasPrefix(token, flushTokenPrefix) || !strings.HasSuffix(created["url"].(string), "/flush/"+token) {
		t.Fatalf("created = %v", created)
	}
	rec = a.do(t, "GET", "/api/v1/domains/"+itoa(tn.alphaID)+"/flush-token", nil, tn.scoped)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), token) {
		t.Fatalf("the token can be read back: %d %s", rec.Code, rec.Body.String())
	}

	rec = a.do(t, "POST", "/flush/"+token, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("flush = %d %s", rec.Code, rec.Body.String())
	}
	out := decodeBody(t, rec)
	if out["primary_up"] != true || out["pulled_forward"].(float64) != 1 || rc.calls != 1 {
		t.Fatalf("flush = %v, rechecks = %d", out, rc.calls)
	}
	if got := <-wake; got != tn.alphaID {
		t.Fatalf("woke domain %d", got)
	}

	rec = a.do(t, "POST", "/api/v1/domains/"+itoa(tn.betaID)+"/flush", nil, tn.scoped)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("a scoped operator flushed another tenant: %d", rec.Code)
	}
	rec = a.do(t, "POST", "/api/v1/domains/"+itoa(tn.alphaID)+"/flush", nil, tn.scoped)
	if rec.Code != http.StatusOK {
		t.Fatalf("operator flush = %d", rec.Code)
	}

	for i := 0; i < publicMaxMisses; i++ {
		if rec := a.do(t, "POST", "/flush/xfl_wrong"+itoa(int64(i)), nil, nil); rec.Code != http.StatusNotFound {
			t.Fatalf("wrong token %d = %d", i, rec.Code)
		}
	}
	if rec := a.do(t, "POST", "/flush/"+token, nil, nil); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("after many wrong tokens = %d", rec.Code)
	}
}

func TestTheStatusPageIsPublicEscapedAndRotatable(t *testing.T) {
	a := newTestAPI(t)
	tn := twoTenants(t, a)
	a.holdFor(t, tn.alphaID, "s1", "x@alpha.example", "Subject: a\r\n\r\nb\r\n")
	a.holdFor(t, tn.alphaID, "s2", "y@alpha.example", "Subject: spam\r\n\r\nb\r\n")
	a.db.Quarantine(context.Background(), "s2", "spam")
	start := time.Now().Add(-2 * time.Hour)
	a.db.RecordProbe(context.Background(), tn.alphaID, true, "", 1, 1, start)
	a.db.RecordProbe(context.Background(), tn.alphaID, false, "connection refused", 1, 1, start.Add(time.Minute))

	path := "/api/v1/domains/" + itoa(tn.alphaID) + "/status-page"
	if rec := a.do(t, "PUT", path, map[string]any{"title": "x"}, tn.scoped); rec.Code != http.StatusForbidden {
		t.Fatalf("an operator published a status page: %d", rec.Code)
	}
	if rec := a.do(t, "PUT", path, map[string]any{"title": strings.Repeat("x", 81)}, tn.admin); rec.Code != http.StatusBadRequest {
		t.Fatalf("an overlong title = %d", rec.Code)
	}
	rec := a.do(t, "PUT", path, map[string]any{"title": "<script>alert(1)</script> Acme"}, tn.admin)
	if rec.Code != http.StatusOK {
		t.Fatalf("publish = %d %s", rec.Code, rec.Body.String())
	}
	page := decodeBody(t, rec)["path"].(string)

	html := a.get(t, page, map[string]string{"Accept-Language": "fr-BE,fr;q=0.9"})
	body := html.Body.String()
	if html.Code != http.StatusOK || strings.Contains(body, "<script>alert") || !strings.Contains(body, "&lt;script&gt;") {
		t.Fatalf("status page = %d %s", html.Code, body)
	}
	if !strings.Contains(body, "injoignable") || !strings.Contains(body, "Messages en attente : 1") {
		t.Fatalf("the French page does not show the outage: %s", body)
	}
	if !strings.Contains(body, "Panne du serveur de messagerie") || strings.Count(body, `class="bar `) != statusHistoryDays {
		t.Fatalf("the banner or the %d daily bars are missing: %s", statusHistoryDays, body)
	}
	if !strings.Contains(body, `href="https://github.com/xeron-be/xeron-mx"`) || !strings.Contains(body, `href="https://xeron.be"`) ||
		!strings.Contains(body, `rel="noopener"`) {
		t.Fatal("the page does not credit XeronMX and Xeron")
	}
	if strings.Contains(body, "<script") {
		t.Fatal("the public page carries a script")
	}
	if strings.Contains(body, "connection refused") || strings.Contains(body, "mail.alpha.example") {
		t.Fatal("the public page leaks the probe error or the primary's address")
	}

	js := a.get(t, page+"?format=json", nil)
	got := decodeBody(t, js)
	if days, _ := got["days"].([]any); len(days) == 0 || days[len(days)-1].(map[string]any)["downtime_seconds"].(float64) <= 0 {
		t.Fatalf("json days = %v", got["days"])
	}
	if got["state"] != "down" || got["held"].(float64) != 1 || got["down_since"] == nil {
		t.Fatalf("json = %v", got)
	}

	rec = a.do(t, "PUT", path, map[string]any{"show_counts": false, "new_link": true}, tn.admin)
	rotated := decodeBody(t, rec)["path"].(string)
	if rotated == page {
		t.Fatal("the link was not rotated")
	}
	if rec := a.get(t, page, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("the old link still works: %d", rec.Code)
	}
	if body := a.get(t, rotated, nil).Body.String(); strings.Contains(body, "Messages waiting") {
		t.Fatal("hidden counts are shown")
	}
	if rec := a.do(t, "DELETE", path, nil, tn.admin); rec.Code != http.StatusOK {
		t.Fatalf("delete = %d", rec.Code)
	}
	if rec := a.get(t, rotated, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("a deleted page still answers: %d", rec.Code)
	}
}

const emergencyMail = "From: Boss <boss@far.example>\r\nTo: ceo@alpha.example\r\nSubject: Urgent\r\n" +
	"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n" +
	"--b\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nCall me <now>.\r\n" +
	"--b\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=\"plan.pdf\"\r\n" +
	"Content-Transfer-Encoding: base64\r\n\r\nJVBERi0x\r\n--b--\r\n"

func TestEmergencyLinksShowOnlyTheirRecipientsHeldMailAndAreLogged(t *testing.T) {
	a := newTestAPI(t)
	tn := twoTenants(t, a)
	base := "/api/v1/domains/" + itoa(tn.alphaID) + "/emergency"

	if rec := a.do(t, "POST", base+"/links", map[string]any{"recipient": "ceo@alpha.example"}, tn.admin); rec.Code != http.StatusConflict {
		t.Fatalf("a link while access is off = %d", rec.Code)
	}
	if rec := a.do(t, "PUT", base, map[string]any{"enabled": true}, tn.scoped); rec.Code != http.StatusForbidden {
		t.Fatalf("an operator turned emergency access on: %d", rec.Code)
	}
	if rec := a.do(t, "PUT", base, map[string]any{"enabled": true}, tn.admin); rec.Code != http.StatusOK {
		t.Fatalf("enable = %d", rec.Code)
	}
	for _, bad := range []map[string]any{
		{"recipient": "ceo@beta.example"},
		{"recipient": "not an address"},
		{"recipient": "ceo@alpha.example", "hours": 73},
	} {
		if rec := a.do(t, "POST", base+"/links", bad, tn.admin); rec.Code != http.StatusBadRequest {
			t.Fatalf("link %v = %d", bad, rec.Code)
		}
	}
	rec := a.do(t, "POST", base+"/links", map[string]any{"recipient": "CEO@alpha.example", "hours": 2}, tn.admin)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create link = %d %s", rec.Code, rec.Body.String())
	}
	link := decodeBody(t, rec)
	path := link["url"].(string)[strings.Index(link["url"].(string), "/emergency/"):]

	a.holdFor(t, tn.alphaID, "mine", "ceo@alpha.example", emergencyMail)
	a.holdFor(t, tn.alphaID, "other", "cfo@alpha.example", "Subject: secret\r\n\r\nno\r\n")
	a.holdFor(t, tn.alphaID, "held", "ceo@alpha.example", "Subject: spam\r\n\r\nx\r\n")
	a.db.Quarantine(context.Background(), "held", "spam")

	inbox := a.get(t, path, nil).Body.String()
	if !strings.Contains(inbox, "subject mine") || strings.Contains(inbox, "subject other") || strings.Contains(inbox, "subject held") {
		t.Fatalf("inbox = %s", inbox)
	}
	msg := a.get(t, path+"/mine", nil)
	if msg.Code != http.StatusOK || !strings.Contains(msg.Body.String(), "Call me &lt;now&gt;.") ||
		!strings.Contains(msg.Body.String(), "plan.pdf") {
		t.Fatalf("message = %d %s", msg.Code, msg.Body.String())
	}
	att := a.get(t, path+"/mine/0", nil)
	if att.Code != http.StatusOK || att.Body.String() != "%PDF-1" ||
		att.Header().Get("Content-Type") != "application/octet-stream" ||
		!strings.Contains(att.Header().Get("Content-Disposition"), "plan.pdf") {
		t.Fatalf("attachment = %d %q %v", att.Code, att.Body.String(), att.Header())
	}
	for _, p := range []string{path + "/other", path + "/held", path + "/mine/7"} {
		if rec := a.get(t, p, nil); rec.Code != http.StatusNotFound {
			t.Fatalf("%s = %d", p, rec.Code)
		}
	}

	events, _ := a.db.ListEvents(context.Background(), 50)
	reads := map[string]int{}
	for _, e := range events {
		if e.Type == store.EventEmergencyAccess {
			reads[e.Data["action"].(string)]++
		}
	}
	if reads["list"] != 1 || reads["read"] != 1 || reads["download"] != 1 {
		t.Fatalf("logged accesses = %v", reads)
	}

	if err := a.db.MarkDelivered(context.Background(), "mine", time.Now()); err != nil {
		t.Fatal(err)
	}
	if rec := a.get(t, path+"/mine", nil); rec.Code != http.StatusGone {
		t.Fatalf("a delivered message = %d", rec.Code)
	}

	id := itoa(int64(link["id"].(float64)))
	if rec := a.do(t, "DELETE", base+"/links/"+id, nil, tn.admin); rec.Code != http.StatusOK {
		t.Fatalf("revoke = %d", rec.Code)
	}
	if rec := a.get(t, path, nil); rec.Code != http.StatusGone {
		t.Fatalf("a revoked link = %d", rec.Code)
	}
	list := decodeBody(t, a.do(t, "GET", base, nil, tn.admin))
	if l := list["links"].([]any)[0].(map[string]any); l["active"] != false || l["views"].(float64) < 3 {
		t.Fatalf("link listing = %v", l)
	}
}

func TestUsageIsScopedAndExportsCSV(t *testing.T) {
	a := newTestAPI(t)
	tn := twoTenants(t, a)
	a.holdFor(t, tn.alphaID, "u1", "x@alpha.example", "Subject: a\r\n\r\nb\r\n")
	a.holdFor(t, tn.betaID, "u2", "x@beta.example", "Subject: a\r\n\r\nb\r\n")
	a.db.MarkDelivered(context.Background(), "u1", time.Now())

	all := decodeBody(t, a.do(t, "GET", "/api/v1/usage?days=7", nil, tn.admin))
	if len(all["domains"].([]any)) != 2 {
		t.Fatalf("admin usage = %v", all)
	}
	mine := decodeBody(t, a.do(t, "GET", "/api/v1/usage?days=7", nil, tn.scoped))
	domains := mine["domains"].([]any)
	if len(domains) != 1 {
		t.Fatalf("scoped usage = %v", mine)
	}
	totals := domains[0].(map[string]any)["totals"].(map[string]any)
	if totals["received"].(float64) != 1 || totals["delivered"].(float64) != 1 {
		t.Fatalf("totals = %v", totals)
	}
	if rec := a.do(t, "GET", "/api/v1/domains/"+itoa(tn.betaID)+"/usage", nil, tn.scoped); rec.Code != http.StatusNotFound {
		t.Fatalf("scoped user read another tenant's usage: %d", rec.Code)
	}
	csv := a.do(t, "GET", "/api/v1/usage?month="+time.Now().UTC().Format("2006-01")+"&format=csv", nil, tn.admin)
	if !strings.HasPrefix(csv.Body.String(), "domain,day,received") || !strings.Contains(csv.Body.String(), "alpha.example,") {
		t.Fatalf("csv = %s", csv.Body.String())
	}
	for _, q := range []string{"days=0", "days=401", "month=2026-13"} {
		if rec := a.do(t, "GET", "/api/v1/usage?"+q, nil, tn.admin); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s = %d", q, rec.Code)
		}
	}
}

func TestReplicationEndpointsAreClosedWhenItIsOff(t *testing.T) {
	a := newTestAPI(t)
	admin := a.setup(t)
	if rec := a.do(t, "POST", "/api/v1/cluster/replicas", nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("store copy = %d", rec.Code)
	}
	st := decodeBody(t, a.do(t, "GET", "/api/v1/cluster/replication", nil, admin))
	if st["enabled"] != false {
		t.Fatalf("status = %v", st)
	}
}

func TestTheStatusSeparatesQuarantinedMailFromStuckMail(t *testing.T) {
	a := newTestAPI(t)
	tn := twoTenants(t, a)
	a.holdFor(t, tn.alphaID, "q1", "x@alpha.example", "Subject: a\r\n\r\nb\r\n")
	a.holdFor(t, tn.alphaID, "q2", "y@alpha.example", "Subject: a\r\n\r\nb\r\n")
	a.holdFor(t, tn.betaID, "q3", "z@beta.example", "Subject: a\r\n\r\nb\r\n")
	a.db.Quarantine(context.Background(), "q1", "spam")
	a.db.Quarantine(context.Background(), "q3", "spam")

	queue := decodeBody(t, a.do(t, "GET", "/api/v1/status", nil, tn.admin))["queue"].(map[string]any)
	if queue["pending"].(float64) != 3 || queue["pending_quarantined"].(float64) != 2 {
		t.Fatalf("admin queue = %v", queue)
	}
	queue = decodeBody(t, a.do(t, "GET", "/api/v1/status", nil, tn.scoped))["queue"].(map[string]any)
	if queue["pending"].(float64) != 2 || queue["pending_quarantined"].(float64) != 1 {
		t.Fatalf("scoped queue = %v", queue)
	}
}
