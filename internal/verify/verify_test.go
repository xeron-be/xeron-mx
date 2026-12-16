package verify

import (
	"context"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emersion/go-smtp"

	"github.com/xeron-be/xeron-mx/internal/config"
	"github.com/xeron-be/xeron-mx/internal/metrics"
	"github.com/xeron-be/xeron-mx/internal/store"
)

type primary struct {
	known      map[string]bool
	refuseNull bool
	tempfail   bool
	policy     bool
	calls      atomic.Int32
	mu         sync.Mutex
	from       []string
	host       string
	port       int
}

type session struct{ p *primary }

func (s *session) Mail(from string, _ *smtp.MailOptions) error {
	s.p.mu.Lock()
	s.p.from = append(s.p.from, from)
	s.p.mu.Unlock()
	if s.p.refuseNull && from == "" {
		return &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 7, 1}, Message: "no null sender"}
	}
	return nil
}

func (s *session) Rcpt(to string, _ *smtp.RcptOptions) error {
	s.p.calls.Add(1)
	switch {
	case s.p.tempfail:
		return &smtp.SMTPError{Code: 450, EnhancedCode: smtp.EnhancedCode{4, 2, 0}, Message: "try later"}
	case s.p.policy:
		return &smtp.SMTPError{Code: 554, EnhancedCode: smtp.EnhancedCode{5, 7, 1}, Message: "relay denied"}
	case s.p.known[strings.ToLower(to)]:
		return nil
	}
	return &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 1, 1}, Message: "no such user"}
}

func (s *session) Data(io.Reader) error { return nil }
func (s *session) Reset()               {}
func (s *session) Logout() error        { return nil }

func startPrimary(t *testing.T, p *primary) *primary {
	t.Helper()
	srv := smtp.NewServer(smtp.BackendFunc(func(*smtp.Conn) (smtp.Session, error) { return &session{p: p}, nil }))
	srv.Domain = "primary.test"
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	p.host = host
	p.port, _ = strconv.Atoi(port)
	return p
}

type observed struct{ n atomic.Int32 }

func (o *observed) Observe(context.Context, *store.Domain) { o.n.Add(1) }

func setup(t *testing.T, p *primary, perMinute int) (*Verifier, *store.Domain, *store.DB, *observed) {
	t.Helper()
	db, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "v.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	d := &store.Domain{Name: "v.test", PrimaryHost: p.host, PrimaryPort: p.port, PrimaryTLS: "none",
		RetentionHours: 1, Enabled: true, VerifyRecipients: true}
	if d.ID, err = db.CreateDomain(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	cfg := config.RecipientVerificationConfig{Timeout: 5 * time.Second, ValidTTL: 24 * time.Hour,
		InvalidTTL: time.Hour, MaxPerMinute: perMinute}
	v := New(cfg, true, db, slog.New(slog.NewTextHandler(io.Discard, nil)), &metrics.Counters{})
	o := &observed{}
	v.SetObserver(o)
	return v, d, db, o
}

func TestKnownAndUnknownRecipientsAreCachedAndNullSenderIsUsed(t *testing.T) {
	p := startPrimary(t, &primary{known: map[string]bool{"alice@v.test": true}})
	v, d, _, o := setup(t, p, 0)
	ctx := context.Background()

	if got := v.Check(ctx, d, "alice@v.test", true); got != Accept {
		t.Fatalf("known recipient = %s", got)
	}
	if got := v.Check(ctx, d, "nobody@v.test", true); got != Reject {
		t.Fatalf("unknown recipient = %s", got)
	}
	for i := 0; i < 3; i++ {
		v.Check(ctx, d, "alice@v.test", true)
		v.Check(ctx, d, "NOBODY@v.test", true)
	}
	if n := p.calls.Load(); n != 2 {
		t.Fatalf("the primary was asked %d times; the answers should be cached", n)
	}
	if o.n.Load() != 2 {
		t.Fatalf("each successful callout should count as contact with the primary: %d", o.n.Load())
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, f := range p.from {
		if f != "" {
			t.Fatalf("callout used MAIL FROM:<%s>; want the null sender", f)
		}
	}
}

func TestDuringAnOutageOnlyACachedRefusalRefuses(t *testing.T) {
	p := startPrimary(t, &primary{known: map[string]bool{"alice@v.test": true}})
	v, d, db, _ := setup(t, p, 0)
	ctx := context.Background()
	old := time.Now().Add(-30 * 24 * time.Hour)
	db.RecordRecipientCheck(ctx, d.ID, "alice@v.test", true, old)
	db.RecordRecipientCheck(ctx, d.ID, "gone@v.test", false, time.Now().Add(-10*time.Minute))
	db.RecordRecipientCheck(ctx, d.ID, "stale@v.test", false, time.Now().Add(-2*time.Hour))

	cases := map[string]Verdict{
		"alice@v.test":   Accept,
		"gone@v.test":    Reject,
		"stale@v.test":   Accept,
		"never@v.test":   Accept,
		"unknown@v.test": Accept,
	}
	for addr, want := range cases {
		if got := v.Check(ctx, d, addr, false); got != want {
			t.Errorf("%s during an outage = %s; want %s", addr, got, want)
		}
	}
	if n := p.calls.Load(); n != 0 {
		t.Fatalf("called a primary that is down %d times", n)
	}
	if got := v.Check(ctx, d, "alice@v.test", true); got != Accept || p.calls.Load() != 1 {
		t.Fatal("an expired positive answer must be checked again once the primary is up")
	}
}

func TestNoDefiniteAnswerAccepts(t *testing.T) {
	for name, p := range map[string]*primary{
		"tempfail":    {tempfail: true},
		"policy":      {policy: true},
		"null sender": {refuseNull: true},
	} {
		t.Run(name, func(t *testing.T) {
			p := startPrimary(t, p)
			v, d, db, _ := setup(t, p, 0)
			if got := v.Check(context.Background(), d, "x@v.test", true); got != Accept {
				t.Fatalf("got %s", got)
			}
			if _, err := db.RecipientCheckFor(context.Background(), d.ID, "x@v.test"); err == nil {
				t.Fatal("an indefinite answer was cached")
			}
		})
	}
}

func TestUnreachablePrimaryAccepts(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	v, d, _, o := setup(t, &primary{host: "127.0.0.1", port: port}, 0)
	if got := v.Check(context.Background(), d, "x@v.test", true); got != Accept {
		t.Fatalf("got %s", got)
	}
	if o.n.Load() != 0 {
		t.Fatal("a failed connection counted as contact")
	}
}

func TestTheCalloutRateIsCappedPerDomain(t *testing.T) {
	p := startPrimary(t, &primary{})
	v, d, _, _ := setup(t, p, 2)
	now := time.Now()
	v.now = func() time.Time { return now }
	ctx := context.Background()
	v.Check(ctx, d, "a@v.test", true)
	v.Check(ctx, d, "b@v.test", true)
	if got := v.Check(ctx, d, "c@v.test", true); got != TempFail {
		t.Fatalf("third callout in a minute = %s; want tempfail", got)
	}
	if got := v.Check(ctx, d, "a@v.test", true); got != Reject {
		t.Fatalf("a cached answer must not count against the limit: %s", got)
	}
	now = now.Add(time.Minute)
	if got := v.Check(ctx, d, "c@v.test", true); got != Reject {
		t.Fatalf("after a minute the limit resets: %s", got)
	}
}

func TestUnknownUser(t *testing.T) {
	cases := []struct {
		err  smtp.SMTPError
		want bool
	}{
		{smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 1, 1}}, true},
		{smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 1, 10}}, true},
		{smtp.SMTPError{Code: 550}, true},
		{smtp.SMTPError{Code: 553}, true},
		{smtp.SMTPError{Code: 554}, false},
		{smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 7, 1}}, false},
		{smtp.SMTPError{Code: 552, EnhancedCode: smtp.EnhancedCode{5, 2, 2}}, false},
		{smtp.SMTPError{Code: 450, EnhancedCode: smtp.EnhancedCode{4, 1, 1}}, false},
	}
	for _, c := range cases {
		err := c.err
		if got := UnknownUser(&err); got != c.want {
			t.Errorf("UnknownUser(%d %v) = %v; want %v", c.err.Code, c.err.EnhancedCode, got, c.want)
		}
	}
}

func TestPurgeKeepsPositiveAnswersForOutages(t *testing.T) {
	p := startPrimary(t, &primary{})
	v, d, db, _ := setup(t, p, 0)
	ctx := context.Background()
	now := time.Now()
	db.RecordRecipientCheck(ctx, d.ID, "recent@v.test", true, now.Add(-20*24*time.Hour))
	db.RecordRecipientCheck(ctx, d.ID, "ancient@v.test", true, now.Add(-40*24*time.Hour))
	db.RecordRecipientCheck(ctx, d.ID, "bad@v.test", false, now.Add(-2*time.Hour))
	v.Purge(ctx)
	valid, invalid, _ := db.CountRecipientChecks(ctx, d.ID)
	if valid != 1 || invalid != 0 {
		t.Fatalf("after purge: %d valid, %d invalid", valid, invalid)
	}
}
