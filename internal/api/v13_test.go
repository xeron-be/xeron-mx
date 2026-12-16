package api

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/xeron-be/xeron-mx/internal/mtasts"
	"github.com/xeron-be/xeron-mx/internal/recipsync"
	"github.com/xeron-be/xeron-mx/internal/store"
)

func TestDomainCarriesTheNewSettings(t *testing.T) {
	a := newTestAPI(t)
	cookie := a.setup(t)

	rec := a.do(t, "POST", "/api/v1/domains", map[string]any{
		"name": "multi.example", "primary_host": "mx1.multi.example",
		"fallback_hosts":         []string{"mx2.multi.example", "mx3.multi.example:2525", " "},
		"probe_interval_seconds": 600, "accept_mode": "outage", "verify_recipients": true,
		"mx_hostname": "MX.Reseller.Example.", "report_to": []string{"boss@multi.example"},
	}, cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	body := decodeBody(t, rec)
	if hosts := body["fallback_hosts"].([]any); len(hosts) != 2 || hosts[1] != "mx3.multi.example:2525" {
		t.Fatalf("fallback_hosts = %v", body["fallback_hosts"])
	}
	if body["probe_interval_seconds"] != float64(600) || body["accept_mode"] != "outage" ||
		body["verify_recipients"] != true || body["mx_hostname"] != "mx.reseller.example" {
		t.Fatalf("body = %v", body)
	}
	if avail, ok := body["availability_30d"].(map[string]any); !ok || avail["percent"] != float64(100) {
		t.Fatalf("availability_30d = %v", body["availability_30d"])
	}
	id := itoa(int64(body["id"].(float64)))

	rec = a.do(t, "PATCH", "/api/v1/domains/"+id, map[string]any{
		"probe_interval_seconds": 0, "fallback_hosts": []string{}, "accept_mode": "always",
	}, cookie)
	body = decodeBody(t, rec)
	if body["probe_interval_seconds"] != nil || len(body["fallback_hosts"].([]any)) != 0 ||
		body["accept_mode"] != "always" || body["verify_recipients"] != true {
		t.Fatalf("patch result = %v", body)
	}

	bad := []struct {
		field any
		key   string
		code  string
	}{
		{[]string{"bad host!"}, "fallback_hosts", ErrInvalidFallbackHosts},
		{[]string{"a.x", "b.x", "c.x", "d.x", "e.x", "f.x"}, "fallback_hosts", ErrInvalidFallbackHosts},
		{[]string{"mx2.test.example"}, "fallback_hosts", ErrDomainLoop},
		{5, "probe_interval_seconds", ErrInvalidProbeInterval},
		{100000, "probe_interval_seconds", ErrInvalidProbeInterval},
		{"sometimes", "accept_mode", ErrInvalidAcceptMode},
		{"nodot", "mx_hostname", ErrInvalidMXHostname},
		{"mx1.multi.example", "mx_hostname", ErrInvalidMXHostname},
		{[]string{"not an address"}, "report_to", ErrInvalidReportTo},
	}
	for _, b := range bad {
		rec := a.do(t, "PATCH", "/api/v1/domains/"+id, map[string]any{b.key: b.field}, cookie)
		if rec.Code != http.StatusBadRequest || decodeBody(t, rec)["error"] != b.code {
			t.Errorf("%s=%v: %d %s; want %s", b.key, b.field, rec.Code, rec.Body.String(), b.code)
		}
	}
}

func TestNewSettingsSurviveExportAndImport(t *testing.T) {
	a := newTestAPI(t)
	cookie := a.setup(t)
	a.do(t, "POST", "/api/v1/domains", map[string]any{
		"name": "cfg.example", "primary_host": "mx1.cfg.example",
		"fallback_hosts": []string{"mx2.cfg.example"}, "accept_mode": "outage", "verify_recipients": true,
		"probe_interval_seconds": 300, "mx_hostname": "mx.white.example", "report_to": []string{"a@cfg.example"},
	}, cookie)
	exported := getRaw(t, a, "/api/v1/config", cookie).Body.String()
	for _, want := range []string{"fallback_hosts:", "accept_mode: outage", "recipient_verification: true",
		"probe_interval_seconds: 300", "mx_hostname: mx.white.example", "- a@cfg.example"} {
		if !strings.Contains(exported, want) {
			t.Fatalf("export lacks %q:\n%s", want, exported)
		}
	}
	again := decodeBody(t, postYAML(t, a, "/api/v1/config?dry_run=true", exported, cookie))
	if n, _ := again["changed"].(float64); n != 0 {
		t.Fatalf("re-importing the export would change %v things", again["changed"])
	}

	changed := strings.Replace(exported, "accept_mode: outage", "accept_mode: always", 1)
	if rec := postYAML(t, a, "/api/v1/config", changed, cookie); rec.Code != http.StatusOK {
		t.Fatalf("import: %d %s", rec.Code, rec.Body.String())
	}
	d, _ := a.db.DomainByName(context.Background(), "cfg.example")
	if d.AcceptMode != store.AcceptAlways || !d.VerifyRecipients || d.FallbackHosts[0] != "mx2.cfg.example" {
		t.Fatalf("after import: %+v", d)
	}

	partial := "version: 1\ndomains:\n  - name: cfg.example\n    primary_host: mx1.cfg.example\n"
	postYAML(t, a, "/api/v1/config", partial, cookie)
	d, _ = a.db.DomainByName(context.Background(), "cfg.example")
	if !d.VerifyRecipients || len(d.FallbackHosts) != 1 || d.MXHostname != "mx.white.example" {
		t.Fatalf("a field left out of the document must be kept: %+v", d)
	}
}

func TestOutageHistoryEndpoint(t *testing.T) {
	a := newTestAPI(t)
	cookie := a.setup(t)
	rec := a.do(t, "POST", "/api/v1/domains", map[string]any{"name": "o.example", "primary_host": "mail.o.example"}, cookie)
	id := int64(decodeBody(t, rec)["id"].(float64))
	ctx := context.Background()
	start := time.Now().UTC().Add(-2 * time.Hour)
	a.db.RecordProbe(ctx, id, true, "", 1, 1, start)
	a.db.RecordProbe(ctx, id, false, "timeout", 1, 1, start.Add(time.Minute))
	a.db.Enqueue(ctx, &store.Message{ID: "held1", DomainID: id, EnvelopeFrom: "a@b.example",
		EnvelopeTo: []string{"c@o.example"}, SizeBytes: 1, ReceivedAt: start.Add(5 * time.Minute),
		ExpiresAt: start.Add(time.Hour), NextRetryAt: start})
	a.db.RecordProbe(ctx, id, true, "", 1, 1, start.Add(61*time.Minute))

	rec = a.do(t, "GET", "/api/v1/domains/"+itoa(id)+"/outages?days=7", nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("outages: %d %s", rec.Code, rec.Body.String())
	}
	body := decodeBody(t, rec)
	list := body["outages"].([]any)
	if len(list) != 1 {
		t.Fatalf("outages = %v", list)
	}
	o := list[0].(map[string]any)
	if o["duration_seconds"] != float64(3600) || o["error"] != "timeout" {
		t.Fatalf("outage = %v", o)
	}
	if msgs := o["messages"].(map[string]any); msgs["held"] != float64(1) || msgs["pending"] != float64(1) {
		t.Fatalf("messages = %v", msgs)
	}
	avail := body["availability"].(map[string]any)
	if avail["outages"] != float64(1) || avail["downtime_seconds"] != float64(3600) {
		t.Fatalf("availability = %v", avail)
	}
}

func TestOutagesAndBulkRespectDomainScope(t *testing.T) {
	a := newTestAPI(t)
	tn := twoTenants(t, a)
	scoped := tn.scoped
	if rec := a.do(t, "GET", "/api/v1/domains/"+itoa(tn.betaID)+"/outages", nil, scoped); rec.Code != http.StatusNotFound {
		t.Fatalf("SECURITY: another domain's outages: %d", rec.Code)
	}
	now := time.Now().UTC()
	for _, m := range []struct {
		id  string
		dom int64
	}{{"a1", tn.alphaID}, {"b1", tn.betaID}} {
		a.db.Enqueue(context.Background(), &store.Message{ID: m.id, DomainID: m.dom, EnvelopeFrom: "x@y.example",
			EnvelopeTo: []string{"z@example"}, SizeBytes: 1, ReceivedAt: now, ExpiresAt: now.Add(time.Hour), NextRetryAt: now})
	}
	rec := a.do(t, "POST", "/api/v1/queue/bulk", map[string]any{"action": "delete", "ids": []string{"a1", "b1"}}, scoped)
	body := decodeBody(t, rec)
	if body["done"] != float64(1) || body["skipped"] != float64(1) {
		t.Fatalf("SECURITY: bulk by id crossed domains: %v", body)
	}
	if _, err := a.db.GetMessage(context.Background(), "b1"); err != nil {
		t.Fatal("SECURITY: another domain's message was deleted")
	}
	rec = a.do(t, "POST", "/api/v1/queue/bulk", map[string]any{"action": "delete", "filter": map[string]any{}}, scoped)
	if body := decodeBody(t, rec); body["matched"] != float64(0) {
		t.Fatalf("SECURITY: bulk by filter reached another domain: %v", body)
	}
	rec = a.do(t, "GET", "/api/v1/queue?q=b1", nil, scoped)
	if body := decodeBody(t, rec); body["total"] != float64(0) {
		t.Fatalf("SECURITY: search found another domain's message: %v", body)
	}
}

func TestQueueSearchAndBulkActions(t *testing.T) {
	a := newTestAPI(t)
	cookie := a.setup(t)
	rec := a.do(t, "POST", "/api/v1/domains", map[string]any{"name": "q.example", "primary_host": "mail.q.example"}, cookie)
	id := int64(decodeBody(t, rec)["id"].(float64))
	ctx := context.Background()
	now := time.Now().UTC()
	for i, from := range []string{"alice@spam.example", "alice@spam.example", "bob@ok.example"} {
		mid := "m" + itoa(int64(i))
		a.db.Enqueue(ctx, &store.Message{ID: mid, DomainID: id, EnvelopeFrom: from, EnvelopeTo: []string{"x@q.example"},
			SizeBytes: 1, ReceivedAt: now, ExpiresAt: now.Add(time.Hour), NextRetryAt: now.Add(time.Hour)})
	}
	a.db.Quarantine(ctx, "m0", "filter")

	rec = a.do(t, "GET", "/api/v1/queue?q=SPAM.example&limit=1", nil, cookie)
	body := decodeBody(t, rec)
	if body["count"] != float64(1) || body["total"] != float64(2) {
		t.Fatalf("search = %v", body)
	}

	rec = a.do(t, "POST", "/api/v1/queue/bulk", map[string]any{
		"action": "delete", "filter": map[string]any{"q": "spam.example"}, "dry_run": true,
	}, cookie)
	if body := decodeBody(t, rec); body["done"] != float64(2) {
		t.Fatalf("dry run = %v", body)
	}
	if n, _ := a.db.CountMessages(ctx, store.ListFilter{}); n != 3 {
		t.Fatal("a dry run deleted mail")
	}

	rec = a.do(t, "POST", "/api/v1/queue/bulk", map[string]any{
		"action": "release", "filter": map[string]any{"quarantined": "true"},
	}, cookie)
	if body := decodeBody(t, rec); body["done"] != float64(1) {
		t.Fatalf("release = %v", body)
	}

	rec = a.do(t, "POST", "/api/v1/queue/bulk", map[string]any{"action": "retry", "ids": []string{"m1", "m2", "nope"}}, cookie)
	if body := decodeBody(t, rec); body["done"] != float64(2) || body["skipped"] != float64(1) {
		t.Fatalf("retry = %v", body)
	}
	m, _ := a.db.GetMessage(ctx, "m2")
	if m.NextRetryAt.After(time.Now().Add(time.Minute)) {
		t.Fatal("retry did not pull the message forward")
	}

	rec = a.do(t, "POST", "/api/v1/queue/bulk", map[string]any{
		"action": "delete", "filter": map[string]any{"q": "spam.example"},
	}, cookie)
	if body := decodeBody(t, rec); body["done"] != float64(2) {
		t.Fatalf("delete = %v", body)
	}
	if n, _ := a.db.CountMessages(ctx, store.ListFilter{}); n != 1 {
		t.Fatalf("%d messages left; want 1", n)
	}
	events, _ := a.db.ListEvents(ctx, 50)
	found := 0
	for _, e := range events {
		if e.Type == store.EventBulkAction {
			found++
		}
	}
	if found != 3 {
		t.Fatalf("%d bulk audit events; want 3", found)
	}

	for _, bad := range []map[string]any{
		{"action": "explode", "ids": []string{"m2"}},
		{"action": "retry"},
		{"action": "retry", "ids": []string{"m2"}, "filter": map[string]any{}},
	} {
		if rec := a.do(t, "POST", "/api/v1/queue/bulk", bad, cookie); rec.Code != http.StatusBadRequest {
			t.Errorf("%v: %d", bad, rec.Code)
		}
	}
}

func TestViewerCannotRunBulkActions(t *testing.T) {
	a := newTestAPI(t)
	cookie := a.setup(t)
	token := a.mintToken(t, cookie, "ro", store.RoleViewer)
	rec := a.doAuth(t, "POST", "/api/v1/queue/bulk", token, map[string]any{"action": "delete", "filter": map[string]any{}})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("SECURITY: a viewer ran a bulk delete: %d", rec.Code)
	}
}

func TestNodeARCKeyLifecycle(t *testing.T) {
	a := newTestAPI(t)
	cookie := a.setup(t)

	if rec := a.do(t, "POST", "/api/v1/arc", nil, cookie); rec.Code != http.StatusConflict {
		t.Fatalf("without arc.domain a key must be refused: %d", rec.Code)
	}
	a.SetARCDomain("xeron.example")
	body := decodeBody(t, a.do(t, "GET", "/api/v1/arc", nil, cookie))
	if body["enabled"] != true || body["key"] != nil {
		t.Fatalf("before a key: %v", body)
	}
	rec := a.do(t, "POST", "/api/v1/arc", map[string]any{"algorithm": "ed25519"}, cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	key := decodeBody(t, rec)["key"].(map[string]any)
	if key["active"] != false || !strings.HasPrefix(key["selector"].(string), "arc") {
		t.Fatalf("key = %v", key)
	}
	record := key["record"].(map[string]any)
	if !strings.HasSuffix(record["name"].(string), "._domainkey.xeron.example.") ||
		!strings.Contains(record["value"].(string), "k=ed25519") {
		t.Fatalf("record = %v", record)
	}
	rec = a.do(t, "PATCH", "/api/v1/arc", map[string]any{"enabled": true, "force": true}, cookie)
	if k := decodeBody(t, rec)["key"].(map[string]any); k["active"] != true {
		t.Fatalf("enable: %v", k)
	}
	stored, err := a.db.NodeKeyFor(context.Background(), store.NodeKeyARC)
	if err != nil || !stored.Enabled {
		t.Fatalf("stored = %+v, %v", stored, err)
	}
	if _, err := a.blobs.Unseal(stored.PrivateKey); err != nil {
		t.Fatal("the private key is not sealed with the master key")
	}
	if strings.Contains(rec.Body.String(), "PRIVATE") {
		t.Fatal("SECURITY: the private key left the server")
	}
	rec = a.do(t, "POST", "/api/v1/arc", nil, cookie)
	if k := decodeBody(t, rec)["key"].(map[string]any); k["active"] != false {
		t.Fatal("a rotated key must wait for its record before it seals")
	}
	if rec := a.do(t, "DELETE", "/api/v1/arc", nil, cookie); rec.Code != http.StatusOK {
		t.Fatalf("delete: %d", rec.Code)
	}
	if rec := a.do(t, "DELETE", "/api/v1/arc", nil, cookie); rec.Code != http.StatusNotFound {
		t.Fatalf("delete twice: %d", rec.Code)
	}
}

func TestNodeARCKeyIsNotForScopedAccounts(t *testing.T) {
	a := newTestAPI(t)
	tn := twoTenants(t, a)
	a.SetARCDomain("xeron.example")
	if rec := a.do(t, "GET", "/api/v1/arc", nil, tn.scoped); rec.Code != http.StatusForbidden {
		t.Fatalf("SECURITY: a domain-scoped account read the node key: %d", rec.Code)
	}
	if rec := a.do(t, "POST", "/api/v1/arc", nil, tn.unscoped); rec.Code != http.StatusForbidden {
		t.Fatalf("SECURITY: an operator generated the node key: %d", rec.Code)
	}
}

type fakeTXT map[string][]string

func (f fakeTXT) LookupTXT(_ context.Context, name string) ([]string, error) {
	if v, ok := f[name]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func TestMTASTSCheckFindsAMissingBackupMX(t *testing.T) {
	a := newTestAPI(t)
	cookie := a.setup(t)
	rec := a.do(t, "POST", "/api/v1/domains", map[string]any{"name": "sts.example", "primary_host": "mail.sts.example",
		"fallback_hosts": []string{"mail2.sts.example"}}, cookie)
	id := itoa(int64(decodeBody(t, rec)["id"].(float64)))

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "version: STSv1\nmode: enforce\nmx: mail.sts.example\nmax_age: 86400\n")
	}))
	defer srv.Close()
	f := mtasts.NewFetcher()
	f.Resolver = fakeTXT{
		"_mta-sts.sts.example":   {"v=STSv1; id=1"},
		"_smtp._tls.sts.example": {"v=TLSRPTv1; rua=mailto:r@sts.example"},
	}
	f.HTTP = srv.Client()
	f.URL = func(string) string { return srv.URL }
	a.SetMTASTSFetcher(f)

	body := decodeBody(t, a.do(t, "GET", "/api/v1/domains/"+id+"/mta-sts", nil, cookie))
	if body["covers_xeronmx"] != false {
		t.Fatalf("covers_xeronmx = %v", body["covers_xeronmx"])
	}
	problems := fmt.Sprint(body["problems"])
	for _, want := range []string{"mx2.test.example is not in the policy", "mail2.sts.example (a primary)", "no certificate"} {
		if !strings.Contains(problems, want) {
			t.Errorf("problems %s lack %q", problems, want)
		}
	}
	suggested := body["suggested_policy"].(string)
	for _, want := range []string{"mode: enforce", "mx: mail.sts.example", "mx: mail2.sts.example", "mx: mx2.test.example"} {
		if !strings.Contains(suggested, want) {
			t.Errorf("suggested policy lacks %q:\n%s", want, suggested)
		}
	}
	if rpt := body["tls_rpt"].(map[string]any); rpt["found"] != true {
		t.Fatalf("tls_rpt = %v", rpt)
	}

	f.Resolver = fakeTXT{}
	body = decodeBody(t, a.do(t, "GET", "/api/v1/domains/"+id+"/mta-sts", nil, cookie))
	if body["record"].(map[string]any)["found"] != false || !strings.Contains(body["suggested_policy"].(string), "mode: testing") {
		t.Fatalf("without a policy: %v", body)
	}
}

func TestWhiteLabelDNSRecords(t *testing.T) {
	a := newTestAPI(t)
	cookie := a.setup(t)
	rec := a.do(t, "POST", "/api/v1/domains", map[string]any{"name": "wl.example", "primary_host": "mail.wl.example",
		"mx_hostname": "backup.reseller.example"}, cookie)
	id := itoa(int64(decodeBody(t, rec)["id"].(float64)))
	body := decodeBody(t, a.do(t, "GET", "/api/v1/domains/"+id+"/dns", nil, cookie))
	got := fmt.Sprint(body["records"])
	if !strings.Contains(got, "value:backup.reseller.example.") || !strings.Contains(got, "type:CNAME") ||
		!strings.Contains(got, "value:mx2.test.example.") {
		t.Fatalf("records = %s", got)
	}
	if !strings.Contains(fmt.Sprint(body["checklist"]), "PTR) of this server's IP resolves to mx2.test.example") {
		t.Fatalf("the PTR must stay the node's own name: %v", body["checklist"])
	}
}

func TestRecipientSourceLifecycle(t *testing.T) {
	a := newTestAPI(t)
	cookie := a.setup(t)
	syncer := recipsync.NewSyncer(a.db, a.blobs, a.log, nil, time.Hour)
	a.SetRecipientSync(syncer)
	rec := a.do(t, "POST", "/api/v1/domains", map[string]any{"name": "src.example", "primary_host": "mail.src.example"}, cookie)
	id := itoa(int64(decodeBody(t, rec)["id"].(float64)))
	path := "/api/v1/domains/" + id + "/recipient-source"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "mailcow-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/mailbox/all") {
			io.WriteString(w, `[{"username":"a@src.example","active":1}]`)
			return
		}
		io.WriteString(w, `[{"address":"b@src.example","active":1}]`)
	}))
	defer srv.Close()

	for _, bad := range []map[string]any{
		{"provider": "exchange", "url": srv.URL},
		{"provider": "mailcow", "url": "ftp://x"},
		{"provider": "mailcow", "url": srv.URL},
		{"provider": "url", "url": "http://user:pw@host.example/list"},
		{"provider": "posteio", "url": srv.URL, "secret": "x"},
	} {
		if rec := a.do(t, "PUT", path, bad, cookie); rec.Code != http.StatusBadRequest {
			t.Errorf("%v: %d", bad, rec.Code)
		}
	}

	rec = a.do(t, "PUT", path, map[string]any{"provider": "mailcow", "url": srv.URL, "secret": "mailcow-key"}, cookie)
	body := decodeBody(t, rec)
	if rec.Code != http.StatusOK || body["has_secret"] != true || strings.Contains(rec.Body.String(), "mailcow-key") {
		t.Fatalf("set: %d %s", rec.Code, rec.Body.String())
	}
	stored, _ := a.db.RecipientSourceFor(context.Background(), int64(mustAtoi(id)))
	if strings.Contains(string(stored.Secret), "mailcow-key") {
		t.Fatal("SECURITY: the secret is stored in clear")
	}

	rec = a.do(t, "POST", path+"/sync", nil, cookie)
	body = decodeBody(t, rec)
	if out := body["outcome"].(map[string]any); out["count"] != float64(2) {
		t.Fatalf("sync = %v", body)
	}
	list, _ := a.db.DomainRecipients(context.Background(), int64(mustAtoi(id)))
	if len(list) != 2 {
		t.Fatalf("recipients = %v", list)
	}

	rec = a.do(t, "PUT", path, map[string]any{"provider": "mailcow", "url": srv.URL + "/"}, cookie)
	if rec.Code != http.StatusOK || decodeBody(t, rec)["has_secret"] != true {
		t.Fatalf("an update without a secret must keep the stored one: %d %s", rec.Code, rec.Body.String())
	}
	if rec := a.do(t, "DELETE", path, nil, cookie); rec.Code != http.StatusOK {
		t.Fatalf("delete: %d", rec.Code)
	}
	if body := decodeBody(t, a.do(t, "GET", path, nil, cookie)); body["configured"] != false {
		t.Fatalf("after delete: %v", body)
	}
}

func mustAtoi(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}
