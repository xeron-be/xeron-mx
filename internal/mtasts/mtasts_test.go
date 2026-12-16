package mtasts

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParsePolicy(t *testing.T) {
	p, err := ParsePolicy("version: STSv1\r\nmode: enforce\r\nmx: mail.example.com\r\nmx: *.backup.example.com.\r\nmax_age: 604800\r\n")
	if err != nil {
		t.Fatal(err)
	}
	if p.Mode != ModeEnforce || len(p.MX) != 2 || p.MaxAge != 604800 {
		t.Fatalf("policy = %+v", p)
	}
	for host, want := range map[string]bool{
		"mail.example.com":           true,
		"MAIL.example.com.":          true,
		"mx2.backup.example.com":     true,
		"a.mx2.backup.example.com":   false,
		"backup.example.com":         false,
		"evil-mail.example.com":      false,
		"mail.example.com.evil.test": false,
	} {
		if got := p.Matches(host); got != want {
			t.Errorf("Matches(%q) = %v; want %v", host, got, want)
		}
	}
	if !strings.Contains(p.String(), "mx: *.backup.example.com\n") {
		t.Fatalf("String() = %q", p.String())
	}

	for _, bad := range []string{
		"mode: enforce\nmx: a.example\nmax_age: 1\n",
		"version: STSv1\nmode: sometimes\nmx: a.example\nmax_age: 1\n",
		"version: STSv1\nmode: enforce\nmax_age: 1\n",
		"version: STSv1\nmode: enforce\nmx: a.example\nmax_age: soon\n",
		"version: STSv1\ngarbage\n",
	} {
		if _, err := ParsePolicy(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if p, err := ParsePolicy("version: STSv1\nmode: none\nmax_age: 99999999999\n"); err != nil || p.MaxAge != maxMaxAge {
		t.Fatalf("none policy / capped max_age: %+v, %v", p, err)
	}
}

type txt map[string][]string

func (t txt) LookupTXT(_ context.Context, name string) ([]string, error) {
	if v, ok := t[name]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func policyServer(t *testing.T, body, contentType string, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/.well-known/mta-sts.txt" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func fetcherFor(srv *httptest.Server, records txt) *Fetcher {
	f := NewFetcher()
	f.Resolver = records
	client := srv.Client()
	client.CheckRedirect = f.HTTP.CheckRedirect
	f.HTTP = client
	f.URL = func(string) string { return srv.URL + "/.well-known/mta-sts.txt" }
	return f
}

func TestFetchRecordPolicyAndTLSRPT(t *testing.T) {
	var hits atomic.Int32
	srv := policyServer(t, "version: STSv1\nmode: testing\nmx: mx.example.com\nmax_age: 86400\n", "text/plain; charset=utf-8", &hits)
	f := fetcherFor(srv, txt{
		"_mta-sts.example.com":   {"v=STSv1; id=20261201"},
		"_smtp._tls.example.com": {"v=TLSRPTv1; rua=mailto:tls@example.com,https://r.example/x"},
	})
	ctx := context.Background()
	rec, err := f.Record(ctx, "example.com")
	if err != nil || rec.ID != "20261201" {
		t.Fatalf("record = %+v, %v", rec, err)
	}
	p, err := f.Policy(ctx, "example.com")
	if err != nil || p.Mode != ModeTesting {
		t.Fatalf("policy = %+v, %v", p, err)
	}
	rpt, err := f.TLSRPT(ctx, "example.com")
	if err != nil || rpt == nil || len(rpt.RUA) != 2 {
		t.Fatalf("tls-rpt = %+v, %v", rpt, err)
	}
	if _, err := f.Record(ctx, "none.example"); err != ErrNoRecord {
		t.Fatalf("missing record: %v", err)
	}
	if rpt, err := f.TLSRPT(ctx, "none.example"); rpt != nil || err != nil {
		t.Fatalf("missing tls-rpt: %+v, %v", rpt, err)
	}
}

func TestPolicyFetchRefusesTheWrongContentTypeAndRecordShapes(t *testing.T) {
	var hits atomic.Int32
	srv := policyServer(t, "version: STSv1\nmode: enforce\nmx: a.example\nmax_age: 1\n", "text/html", &hits)
	f := fetcherFor(srv, txt{
		"_mta-sts.two.example":  {"v=STSv1; id=1", "v=STSv1; id=2"},
		"_mta-sts.noid.example": {"v=STSv1;"},
	})
	if _, err := f.Policy(context.Background(), "x.example"); err == nil {
		t.Fatal("a policy served as text/html was accepted")
	}
	if _, err := f.Record(context.Background(), "two.example"); err == nil {
		t.Fatal("two records were accepted")
	}
	if _, err := f.Record(context.Background(), "noid.example"); err == nil {
		t.Fatal("a record without id was accepted")
	}
}

func TestCacheFollowsTheRecordID(t *testing.T) {
	var hits atomic.Int32
	srv := policyServer(t, "version: STSv1\nmode: enforce\nmx: mx.example.com\nmax_age: 86400\n", "text/plain", &hits)
	records := txt{"_mta-sts.example.com": {"v=STSv1; id=1"}}
	c := NewCache(fetcherFor(srv, records))
	now := time.Now()
	c.now = func() time.Time { return now }
	ctx := context.Background()

	for i := 0; i < 3; i++ {
		if p, err := c.PolicyFor(ctx, "Example.com."); err != nil || p.Mode != ModeEnforce {
			t.Fatalf("policy = %+v, %v", p, err)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("fetched %d times; want 1", hits.Load())
	}

	now = now.Add(2 * time.Hour)
	c.PolicyFor(ctx, "example.com")
	if hits.Load() != 1 {
		t.Fatal("the same id must not refetch the policy")
	}
	records["_mta-sts.example.com"] = []string{"v=STSv1; id=2"}
	now = now.Add(2 * time.Hour)
	c.PolicyFor(ctx, "example.com")
	if hits.Load() != 2 {
		t.Fatal("a new id must refetch the policy")
	}

	delete(records, "_mta-sts.example.com")
	now = now.Add(2 * time.Hour)
	if p, _ := c.PolicyFor(ctx, "example.com"); p == nil {
		t.Fatal("a cached policy must outlive a missing record until max_age")
	}
	now = now.Add(48 * time.Hour)
	if p, err := c.PolicyFor(ctx, "example.com"); p != nil || err != nil {
		t.Fatalf("an expired policy without a record: %+v, %v", p, err)
	}
}
