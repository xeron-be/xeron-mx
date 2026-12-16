package recipsync

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/xeron-be/xeron-mx/internal/blob"
	"github.com/xeron-be/xeron-mx/internal/store"
)

func serve(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

func TestMailcowMailboxesAliasesAndCatchAll(t *testing.T) {
	catchAll := false
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/get/mailbox/all":
			io.WriteString(w, `[{"username":"Alice@client.example","active":1},{"username":"off@client.example","active":0},
				{"username":"bob@other.example","active":"1"}]`)
		case "/api/v1/get/alias/all":
			aliases := `[{"address":"sales@client.example","active":1}`
			if catchAll {
				aliases += `,{"address":"@client.example","active":1}`
			}
			io.WriteString(w, aliases+"]")
		default:
			http.NotFound(w, r)
		}
	})
	f := NewFetcher()
	src := Source{Provider: store.SourceMailcow, URL: srv.URL + "/", Secret: "key"}
	res, err := f.Fetch(context.Background(), src, "client.example")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(res.Addresses, ",") != "alice@client.example,sales@client.example" {
		t.Fatalf("addresses = %v", res.Addresses)
	}

	catchAll = true
	res, err = f.Fetch(context.Background(), src, "client.example")
	if err != nil || !res.CatchAll || len(res.Addresses) != 0 {
		t.Fatalf("a catch-all must leave no list: %+v, %v", res, err)
	}

	src.Secret = "wrong"
	if _, err := f.Fetch(context.Background(), src, "client.example"); err == nil || !strings.Contains(err.Error(), "credentials") {
		t.Fatalf("wrong key: %v", err)
	}
}

func TestPosteioPages(t *testing.T) {
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		user, pass, _ := r.BasicAuth()
		if user != "admin@client.example" || pass != "secret" || r.URL.Path != "/admin/api/v1/boxes" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		var results []map[string]string
		n := 100
		if page == 2 {
			n = 3
		}
		for i := 0; i < n; i++ {
			results = append(results, map[string]string{"address": "u" + strconv.Itoa(page) + "-" + strconv.Itoa(i) + "@client.example"})
		}
		json.NewEncoder(w).Encode(map[string]any{"page": page, "last_page": 2, "results": results})
	})
	res, err := NewFetcher().Fetch(context.Background(),
		Source{Provider: store.SourcePosteio, URL: srv.URL, Username: "admin@client.example", Secret: "secret"}, "client.example")
	if err != nil || len(res.Addresses) != 103 {
		t.Fatalf("addresses = %d, %v", len(res.Addresses), err)
	}
}

func TestStalwartLegacyPrincipals(t *testing.T) {
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/jmap/" {
			w.WriteHeader(http.StatusBadRequest)
			io.WriteString(w, `{"type":"urn:ietf:params:jmap:error:unknownCapability","status":400}`)
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok" || r.URL.Path != "/api/principal" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		io.WriteString(w, `{"data":{"items":[{"name":"a","emails":["a@client.example","alias@client.example"]},
			{"name":"b","emails":"b@client.example"},{"name":"c"}],"total":3}}`)
	})
	res, err := NewFetcher().Fetch(context.Background(), Source{Provider: store.SourceStalwart, URL: srv.URL, Secret: "tok"}, "client.example")
	if err != nil || len(res.Addresses) != 3 {
		t.Fatalf("addresses = %v, %v", res, err)
	}
}

func TestPlainURLFormats(t *testing.T) {
	bodies := map[string]string{
		"/text":   "# staff\na@client.example\n\nb@client.example\nc@other.example\n",
		"/array":  `["a@client.example","B@client.example"]`,
		"/object": `{"recipients":["a@client.example","b@client.example"]}`,
		"/bad":    `{"users":[]}`,
		"/empty":  "x@other.example\n",
	}
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, bodies[r.URL.Path]) })
	f := NewFetcher()
	for _, path := range []string{"/text", "/array", "/object"} {
		res, err := f.Fetch(context.Background(), Source{Provider: store.SourceURL, URL: srv.URL + path}, "client.example")
		if err != nil || len(res.Addresses) != 2 {
			t.Errorf("%s: %v, %v", path, res, err)
		}
	}
	if _, err := f.Fetch(context.Background(), Source{Provider: store.SourceURL, URL: srv.URL + "/bad"}, "client.example"); err == nil {
		t.Error("an unknown JSON shape was accepted")
	}
	if _, err := f.Fetch(context.Background(), Source{Provider: store.SourceURL, URL: srv.URL + "/empty"}, "client.example"); !errors.Is(err, ErrEmpty) {
		t.Errorf("empty result: %v", err)
	}
}

func TestErrorsDoNotLeakCredentialsInTheURL(t *testing.T) {
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusInternalServerError) })
	_, err := NewFetcher().Fetch(context.Background(),
		Source{Provider: store.SourceURL, URL: strings.Replace(srv.URL, "http://", "http://user:pw@", 1) + "/list?token=abc"}, "client.example")
	if err == nil || strings.Contains(err.Error(), "pw@") || strings.Contains(err.Error(), "token=abc") {
		t.Fatalf("err = %v", err)
	}
}

type recorder struct{ events []string }

func (r *recorder) Notify(event string, _ map[string]any) { r.events = append(r.events, event) }

func TestSyncerKeepsTheListWhenTheSourceFails(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := store.Open(ctx, filepath.Join(dir, "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	blobs, err := blob.Open(filepath.Join(dir, "spool"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	id, _ := db.CreateDomain(ctx, &store.Domain{Name: "client.example", PrimaryHost: "mail.client.example",
		PrimaryPort: 25, PrimaryTLS: "none", RetentionHours: 1, Enabled: true})

	list := "a@client.example\nb@client.example\n"
	status := http.StatusOK
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer s3cret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(status)
		io.WriteString(w, list)
	})
	sealed, _ := blobs.Seal([]byte("s3cret"))
	db.SaveRecipientSource(ctx, &store.RecipientSource{DomainID: id, Provider: store.SourceURL, URL: srv.URL, Secret: sealed})

	rec := &recorder{}
	s := NewSyncer(db, blobs, slog.New(slog.NewTextHandler(io.Discard, nil)), rec, time.Hour)
	s.Pass(ctx, false)
	got, _ := db.DomainRecipients(ctx, id)
	if len(got) != 2 {
		t.Fatalf("after the first sync: %v", got)
	}

	list = "a@client.example\nc@client.example\nd@client.example\n"
	s.Pass(ctx, false)
	if got, _ := db.DomainRecipients(ctx, id); len(got) != 2 {
		t.Fatal("synced again before the interval")
	}
	src, _ := db.RecipientSourceFor(ctx, id)
	out := s.SyncOne(ctx, src)
	if out.Added != 2 || out.Removed != 1 || out.Count != 3 {
		t.Fatalf("outcome = %+v", out)
	}

	status = http.StatusBadGateway
	for i := 0; i < 2; i++ {
		src, _ = db.RecipientSourceFor(ctx, id)
		if out := s.SyncOne(ctx, src); out.Error == "" {
			t.Fatal("a failing source reported success")
		}
	}
	if got, _ := db.DomainRecipients(ctx, id); len(got) != 3 {
		t.Fatalf("a failed sync changed the list: %v", got)
	}
	failures := 0
	for _, e := range rec.events {
		if e == store.EventRecipientsSyncFailed {
			failures++
		}
	}
	if failures != 1 {
		t.Fatalf("%d failure events for two failures in a row; want one", failures)
	}
	src, _ = db.RecipientSourceFor(ctx, id)
	if src.LastError == "" || src.LastCount != 3 {
		t.Fatalf("source state = %+v", src)
	}
}

func TestStalwartJMAPManagement(t *testing.T) {
	var calls []string
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		user, pass, _ := r.BasicAuth()
		if r.URL.Path != "/jmap/" || user != "admin@client.example" || pass != "pw" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var req struct {
			MethodCalls [][]json.RawMessage `json:"methodCalls"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		var method string
		json.Unmarshal(req.MethodCalls[0][0], &method)
		calls = append(calls, method)
		answers := map[string]string{
			"x:Domain/query":      `{"ids":["b","c"],"total":2}`,
			"x:Domain/get":        `{"list":[{"name":"client.example","id":"b"},{"name":"other.example","id":"c"}]}`,
			"x:Account/query":     `{"ids":["d","e","f"],"total":3}`,
			"x:Account/get":       `{"list":[{"emailAddress":"alice@client.example","aliases":{"0":{"enable":true,"name":"sales","domainId":"b"},"1":{"enable":false,"name":"old","domainId":"b"},"2":{"name":"x","domainId":"c"}},"id":"d"},{"emailAddress":"support@client.example","aliases":{},"id":"e"},{"emailAddress":"bob@other.example","aliases":{},"id":"f"}]}`,
			"x:MailingList/query": `{"ids":["b"],"total":1}`,
			"x:MailingList/get":   `{"list":[{"emailAddress":"team@client.example","aliases":{},"recipients":{"alice@client.example":true},"id":"b"}]}`,
		}
		io.WriteString(w, `{"methodResponses":[["`+method+`",`+answers[method]+`,"c1"]],"sessionState":"x"}`)
	})
	res, err := NewFetcher().Fetch(context.Background(),
		Source{Provider: store.SourceStalwart, URL: srv.URL, Username: "admin@client.example", Secret: "pw"}, "client.example")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(res.Addresses, ",") != "alice@client.example,sales@client.example,support@client.example,team@client.example" {
		t.Fatalf("addresses = %v (calls %v)", res.Addresses, calls)
	}
}

func TestStalwartJMAPForbidden(t *testing.T) {
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"methodResponses":[["error",{"type":"forbidden"},"c1"]]}`)
	})
	_, err := NewFetcher().Fetch(context.Background(),
		Source{Provider: store.SourceStalwart, URL: srv.URL, Secret: "key"}, "client.example")
	if err == nil || !strings.Contains(err.Error(), "permissions") {
		t.Fatalf("err = %v", err)
	}
}
