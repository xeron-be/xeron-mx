package health

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/xeron-be/xeron-mx/internal/store"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func adaptive(h *harness, c *clock) {
	h.checker.cfg.Interval = 30 * time.Second
	h.checker.cfg.IdleInterval = 2 * time.Minute
	h.checker.cfg.SuccessThreshold = 1
	h.checker.now = c.now
}

func TestAHealthyPrimaryIsProbedAtTheIdleInterval(t *testing.T) {
	h := newHarness(t)
	c := &clock{t: time.Now().UTC()}
	adaptive(h, c)
	p := startPrimary(t)
	h.domain(p.host, p.port, true)

	h.checker.checkDue(context.Background())
	if got := p.accepted.Load(); got != 1 {
		t.Fatalf("first pass probed %d times; a never-checked primary is due", got)
	}
	for _, step := range []time.Duration{30 * time.Second, 60 * time.Second, 90 * time.Second} {
		c.t = c.t.Add(30 * time.Second)
		h.checker.checkDue(context.Background())
		if got := p.accepted.Load(); got != 1 {
			t.Fatalf("probed again %s after a success; the idle interval is 2m", step)
		}
	}
	c.t = c.t.Add(30 * time.Second)
	h.checker.checkDue(context.Background())
	if got := p.accepted.Load(); got != 2 {
		t.Fatalf("not probed after the idle interval: %d", got)
	}
}

func TestPendingMailOrAFailureUsesTheShortInterval(t *testing.T) {
	h := newHarness(t)
	c := &clock{t: time.Now().UTC()}
	adaptive(h, c)
	p := startPrimary(t)
	id := h.domain(p.host, p.port, true)
	h.checker.checkDue(context.Background())

	now := time.Now().UTC()
	if err := h.db.Enqueue(context.Background(), &store.Message{
		ID: "held", DomainID: id, EnvelopeFrom: "a@b.test", EnvelopeTo: []string{"c@example.test"},
		SizeBytes: 1, ReceivedAt: now, ExpiresAt: now.Add(time.Hour), NextRetryAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	c.t = c.t.Add(30 * time.Second)
	h.checker.checkDue(context.Background())
	if got := p.accepted.Load(); got != 2 {
		t.Fatalf("mail is waiting but the primary was not probed at the short interval: %d", got)
	}

	h.db.ExecContext(context.Background(), `DELETE FROM queue`)
	p.refuse.Store(true)
	c.t = c.t.Add(30 * time.Second)
	h.checker.checkDue(context.Background())
	if got := p.accepted.Load(); got != 2 {
		t.Fatalf("probed at the short interval with nothing waiting: %d", got)
	}
	c.t = c.t.Add(90 * time.Second)
	h.checker.checkDue(context.Background())
	if h.status(id).ConsecutiveFailures != 1 {
		t.Fatal("the failing probe was not recorded")
	}
	c.t = c.t.Add(30 * time.Second)
	h.checker.checkDue(context.Background())
	if h.status(id).ConsecutiveFailures != 2 {
		t.Fatal("after a failure the primary must be watched at the short interval")
	}
}

func TestADomainCanAskForLongerProbes(t *testing.T) {
	h := newHarness(t)
	c := &clock{t: time.Now().UTC()}
	adaptive(h, c)
	p := startPrimary(t)
	id := h.domain(p.host, p.port, true)
	d, _ := h.db.DomainByID(context.Background(), id)
	ten := 600
	d.ProbeInterval = &ten
	h.db.UpdateDomain(context.Background(), d)

	h.checker.checkDue(context.Background())
	c.t = c.t.Add(5 * time.Minute)
	h.checker.checkDue(context.Background())
	if got := p.accepted.Load(); got != 1 {
		t.Fatalf("probed before the domain's own 10m interval: %d", got)
	}
	c.t = c.t.Add(5 * time.Minute)
	h.checker.checkDue(context.Background())
	if got := p.accepted.Load(); got != 2 {
		t.Fatalf("not probed after 10m: %d", got)
	}

	st := h.status(id)
	short := 5
	d.ProbeInterval = &short
	if got := h.checker.IntervalFor(d, st, false); got != 30*time.Second {
		t.Fatalf("a per-domain interval below health.interval must not apply: %s", got)
	}
}

func TestADeliveryCountsAsAProbe(t *testing.T) {
	h := newHarness(t)
	c := &clock{t: time.Now().UTC()}
	adaptive(h, c)
	p := startPrimary(t)
	id := h.domain(p.host, p.port, true)
	h.named("sibling.test", p.host, p.port, true)
	h.checker.checkDue(context.Background())

	c.t = c.t.Add(110 * time.Second)
	d, _ := h.db.DomainByID(context.Background(), id)
	h.checker.Observe(context.Background(), d)

	c.t = c.t.Add(30 * time.Second)
	h.checker.checkDue(context.Background())
	if got := p.accepted.Load(); got != 1 {
		t.Fatalf("a delivery 30s ago should postpone the probe of every domain sharing the primary: %d", got)
	}
}

func TestIdleIntervalBelowIntervalMeansNoChange(t *testing.T) {
	h := newHarness(t)
	h.checker.cfg.Interval = 2 * time.Minute
	h.checker.cfg.IdleInterval = 30 * time.Second
	if got := h.checker.idleInterval(); got != 2*time.Minute {
		t.Fatalf("idle interval = %s", got)
	}
	if got := h.checker.tickEvery(); got != 5*time.Second {
		t.Fatalf("tick = %s", got)
	}
}

func TestPrimaryKeyIncludesFallbacks(t *testing.T) {
	a := &store.Domain{PrimaryHost: "MX1.example.", PrimaryPort: 25, PrimaryTLS: "none"}
	b := &store.Domain{PrimaryHost: "mx1.example", PrimaryPort: 25, PrimaryTLS: "none", FallbackHosts: []string{"mx2.example"}}
	if primaryKey(a) == primaryKey(b) {
		t.Fatal("domains with different fallbacks share one probe")
	}
	if primaryKey(a) != primaryKey(&store.Domain{PrimaryHost: "mx1.example", PrimaryPort: 25, PrimaryTLS: "none"}) {
		t.Fatal("case and trailing dot should not split a shared primary")
	}
}

func TestOutageReportWaitsForTheQueueThenSendsOnce(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	id := h.named("rep.test", "127.0.0.1", 1, true)
	d, _ := h.db.DomainByID(ctx, id)
	d.ReportTo = []string{"client@rep.test"}
	h.db.UpdateDomain(ctx, d)

	start := time.Now().UTC().Add(-time.Hour)
	h.db.RecordProbe(ctx, id, true, "", 1, 1, start)
	h.db.RecordProbe(ctx, id, false, "refused", 1, 1, start.Add(time.Minute))
	h.db.Enqueue(ctx, &store.Message{
		ID: "held", DomainID: id, EnvelopeFrom: "a@b.test", EnvelopeTo: []string{"c@rep.test"},
		SizeBytes: 1, ReceivedAt: start.Add(2 * time.Minute), ExpiresAt: start.Add(time.Hour), NextRetryAt: start,
	})
	end := start.Add(10 * time.Minute)
	h.db.RecordProbe(ctx, id, true, "", 1, 1, end)

	r := NewReporter(h.db, slog.New(slog.NewTextHandler(io.Discard, nil)), h.notify, time.Hour)
	r.now = func() time.Time { return end.Add(time.Minute) }
	if n := r.Pass(ctx); n != 0 {
		t.Fatal("reported while held mail is still being delivered")
	}

	h.db.MarkDelivered(ctx, "held", end.Add(time.Minute))
	if n := r.Pass(ctx); n != 1 {
		t.Fatal("not reported once the queue drained")
	}
	if n := r.Pass(ctx); n != 0 {
		t.Fatal("reported twice")
	}

	var payload map[string]any
	for _, n := range h.notify.sent {
		if n.event == store.EventOutageReport {
			payload = n.payload
		}
	}
	if payload == nil {
		t.Fatal("no outage_report notification")
	}
	if payload["held"] != int64(1) || payload["delivered"] != int64(1) || payload["duration_seconds"] != int64(540) {
		t.Fatalf("payload = %v", payload)
	}
	if to, _ := payload["report_to"].([]string); len(to) != 1 || to[0] != "client@rep.test" {
		t.Fatalf("report_to = %v", payload["report_to"])
	}
	events, _ := h.db.ListEvents(ctx, 50)
	found := false
	for _, e := range events {
		if e.Type == store.EventOutageReport {
			found = true
			if _, leaked := e.Data["report_to"]; leaked {
				t.Fatal("the stored event carries the report addresses")
			}
		}
	}
	if !found {
		t.Fatal("no outage_report event on the timeline")
	}
}

func TestOutageReportGivesUpWaitingAfterMaxWait(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	id := h.named("slow.test", "127.0.0.1", 1, true)
	start := time.Now().UTC().Add(-3 * time.Hour)
	h.db.RecordProbe(ctx, id, false, "refused", 1, 1, start)
	h.db.Enqueue(ctx, &store.Message{
		ID: "stuck", DomainID: id, EnvelopeFrom: "a@b.test", EnvelopeTo: []string{"c@slow.test"},
		SizeBytes: 1, ReceivedAt: start.Add(time.Minute), ExpiresAt: start.Add(48 * time.Hour), NextRetryAt: start,
	})
	end := start.Add(time.Hour)
	h.db.RecordProbe(ctx, id, true, "", 1, 1, end)

	r := NewReporter(h.db, slog.New(slog.NewTextHandler(io.Discard, nil)), h.notify, time.Hour)
	r.now = func() time.Time { return end.Add(61 * time.Minute) }
	if n := r.Pass(ctx); n != 1 {
		t.Fatal("a report must go out after report_max_wait even with mail still waiting")
	}
}

func TestRecheckProbesAtOnceButNotTooOften(t *testing.T) {
	h := newHarness(t)
	c := &clock{t: time.Now().UTC()}
	adaptive(h, c)
	h.checker.cfg.FailureThreshold = 1
	p := startPrimary(t)
	id := h.domain(p.host, p.port, true)
	h.checker.checkDue(context.Background())
	d, _ := h.db.DomainByID(context.Background(), id)

	p.refuse.Store(true)
	h.checker.Recheck(context.Background(), d, true)
	if p.accepted.Load() != 1 {
		t.Fatal("a recheck right after a probe must not probe again")
	}
	c.t = c.t.Add(31 * time.Second)
	h.checker.Recheck(context.Background(), d, true)
	if p.accepted.Load() != 2 || h.status(id).IsUp {
		t.Fatalf("the recheck did not see the primary go down: %d probes", p.accepted.Load())
	}
}

func TestConcurrentRechecksShareOneProbe(t *testing.T) {
	h := newHarness(t)
	c := &clock{t: time.Now().UTC()}
	adaptive(h, c)
	p := startPrimary(t)
	id := h.domain(p.host, p.port, true)
	d, _ := h.db.DomainByID(context.Background(), id)
	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func() {
			h.checker.Recheck(context.Background(), d, true)
			done <- struct{}{}
		}()
	}
	for i := 0; i < 8; i++ {
		<-done
	}
	if n := p.accepted.Load(); n < 1 || n > 2 {
		t.Fatalf("%d probes for 8 simultaneous rechecks", n)
	}
}
