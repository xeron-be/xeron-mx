package smtpd

import (
	"context"
	"io"
	"log/slog"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/emersion/go-smtp"

	"github.com/xeron-be/xeron-mx/internal/config"
	"github.com/xeron-be/xeron-mx/internal/store"
	"github.com/xeron-be/xeron-mx/internal/verify"
)

func (h *harness) setDomain(t *testing.T, id int64, change func(*store.Domain)) {
	t.Helper()
	d, err := h.db.DomainByID(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	change(d)
	if err := h.db.UpdateDomain(context.Background(), d); err != nil {
		t.Fatal(err)
	}
}

func (h *harness) probe(t *testing.T, id int64, ok bool, at time.Time) {
	t.Helper()
	if _, _, err := h.db.RecordProbe(context.Background(), id, ok, "", 1, 1, at); err != nil {
		t.Fatal(err)
	}
}

func rcptCode(t *testing.T, h *harness, to string) int {
	t.Helper()
	c := h.dial(t)
	if err := c.Mail("sender@example.net", nil); err != nil {
		t.Fatal(err)
	}
	err := c.Rcpt(to, nil)
	if err == nil {
		return 250
	}
	var se *smtp.SMTPError
	if !asSMTPError(err, &se) {
		t.Fatalf("RCPT: %v", err)
	}
	return se.Code
}

func TestOutageOnlyDomainDefersWhileThePrimaryIsUp(t *testing.T) {
	h := newHarness(t)
	id := h.addDomain(t, "outage.example", true)
	h.setDomain(t, id, func(d *store.Domain) { d.AcceptMode = store.AcceptOutage })

	if code := rcptCode(t, h, "a@outage.example"); code != 250 {
		t.Fatalf("never probed: RCPT = %d; an unknown state must accept", code)
	}

	h.probe(t, id, true, time.Now())
	if code := rcptCode(t, h, "a@outage.example"); code != 451 {
		t.Fatalf("primary up: RCPT = %d; want 451", code)
	}
	if h.srv.count.DeferredPrimaryUp.Load() != 1 {
		t.Fatal("the deferral was not counted")
	}

	h.probe(t, id, false, time.Now())
	if code := rcptCode(t, h, "a@outage.example"); code != 250 {
		t.Fatalf("after a failed probe: RCPT = %d; want 250", code)
	}

	h.probe(t, id, true, time.Now().Add(-time.Hour))
	if code := rcptCode(t, h, "a@outage.example"); code != 250 {
		t.Fatalf("stale up state: RCPT = %d; want 250", code)
	}

	other := h.addDomain(t, "always.example", true)
	h.probe(t, other, true, time.Now())
	if code := rcptCode(t, h, "a@always.example"); code != 250 {
		t.Fatalf("an always domain with its primary up: RCPT = %d", code)
	}
}

type calloutSession struct{}

func (calloutSession) Mail(string, *smtp.MailOptions) error { return nil }
func (calloutSession) Rcpt(to string, _ *smtp.RcptOptions) error {
	if to == "real@verify.example" {
		return nil
	}
	return &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 1, 1}, Message: "unknown"}
}
func (calloutSession) Data(io.Reader) error { return nil }
func (calloutSession) Reset()               {}
func (calloutSession) Logout() error        { return nil }

func TestUnknownRecipientsAreRefusedAfterAskingThePrimary(t *testing.T) {
	h := newHarness(t)
	srv := smtp.NewServer(smtp.BackendFunc(func(*smtp.Conn) (smtp.Session, error) { return calloutSession{}, nil }))
	srv.Domain = "primary.verify.example"
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(port)

	id := h.addDomain(t, "verify.example", true)
	h.setDomain(t, id, func(d *store.Domain) {
		d.PrimaryHost, d.PrimaryPort, d.VerifyRecipients = "127.0.0.1", p, true
	})
	cfg := config.Default().SMTP.RecipientVerification
	h.srv.SetVerifier(verify.New(cfg, true, h.db, slog.New(slog.NewTextHandler(io.Discard, nil)), h.srv.count))

	h.probe(t, id, true, time.Now())
	if code := rcptCode(t, h, "real@verify.example"); code != 250 {
		t.Fatalf("known recipient: %d", code)
	}
	if code := rcptCode(t, h, "ghost@verify.example"); code != 550 {
		t.Fatalf("unknown recipient: %d; want 550", code)
	}

	h.probe(t, id, false, time.Now())
	if code := rcptCode(t, h, "ghost@verify.example"); code != 550 {
		t.Fatalf("a recent refusal must hold during an outage: %d", code)
	}
	if code := rcptCode(t, h, "new@verify.example"); code != 250 {
		t.Fatalf("an unchecked address during an outage must be accepted: %d", code)
	}

	if err := h.db.SetDomainRecipients(context.Background(), id, []string{"ghost@verify.example"}); err != nil {
		t.Fatal(err)
	}
	if code := rcptCode(t, h, "ghost@verify.example"); code != 250 {
		t.Fatalf("an explicit list of known recipients takes precedence over callouts: %d", code)
	}
}

type fakeRechecker struct {
	h      *harness
	id     int64
	calls  int
	waited int
	goDown bool
}

func (f *fakeRechecker) Recheck(_ context.Context, _ *store.Domain, wait bool) {
	f.calls++
	if wait {
		f.waited++
	}
	if f.goDown {
		f.h.db.RecordProbe(context.Background(), f.id, false, "refused", 1, 1, time.Now())
	}
}

func TestMailAtTheBackupMXTriggersARecheck(t *testing.T) {
	h := newHarness(t)
	id := h.addDomain(t, "recheck.example", true)
	h.probe(t, id, true, time.Now())
	r := &fakeRechecker{h: h, id: id}
	h.srv.SetRechecker(r)

	if code := rcptCode(t, h, "a@recheck.example"); code != 250 || r.calls != 1 || r.waited != 0 {
		t.Fatalf("always mode: code %d, %d calls, %d waited", code, r.calls, r.waited)
	}

	h.setDomain(t, id, func(d *store.Domain) { d.AcceptMode = store.AcceptOutage })
	r.goDown = true
	if code := rcptCode(t, h, "a@recheck.example"); code != 250 || r.waited != 1 {
		t.Fatalf("outage mode must wait for the probe and accept once the primary is found down: %d", code)
	}
}
