package smtpd

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/emersion/go-smtp"

	"github.com/xeron-be/xeron-mx/internal/store"
)

type fakeReplicator struct {
	required bool
	fail     bool
	got      []*store.Message
}

func (f *fakeReplicator) Enabled() bool  { return true }
func (f *fakeReplicator) Required() bool { return f.required }
func (f *fakeReplicator) Replicate(_ context.Context, m *store.Message, domain string) (string, error) {
	if domain != "copy.example" {
		return "", errors.New("wrong domain")
	}
	f.got = append(f.got, m)
	if f.fail {
		return "", errors.New("no peer")
	}
	return "node-b", nil
}

func onlyMessage(t *testing.T, h *harness) *store.Message {
	t.Helper()
	list, err := h.db.ListMessages(context.Background(), store.ListFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("queue holds %d messages", len(list))
	}
	return list[0]
}

func TestAcceptedMailIsCopiedBeforeTheAnswer(t *testing.T) {
	h := newHarness(t)
	h.addDomain(t, "copy.example", true)
	rep := &fakeReplicator{}
	h.srv.SetReplicator(rep)

	if err := h.send(t, "a@far.example", "b@copy.example", "Subject: x\r\n\r\nhello\r\n"); err != nil {
		t.Fatal(err)
	}
	m := onlyMessage(t, h)
	if len(rep.got) != 1 || rep.got[0].ID != m.ID {
		t.Fatalf("replicated %d messages", len(rep.got))
	}
	if node, _ := h.db.ReplicaNodeOf(context.Background(), m.ID); node != "node-b" {
		t.Fatalf("replica node = %q", node)
	}
}

func TestRequiredReplicationRefusesMailNoPeerTook(t *testing.T) {
	h := newHarness(t)
	h.addDomain(t, "copy.example", true)
	h.srv.SetReplicator(&fakeReplicator{required: true, fail: true})

	err := h.send(t, "a@far.example", "b@copy.example", "Subject: x\r\n\r\nhello\r\n")
	var se *smtp.SMTPError
	if !asSMTPError(err, &se) || se.Code != 451 {
		t.Fatalf("DATA = %v, want 451", err)
	}
	if n, _ := h.db.CountMessages(context.Background(), store.ListFilter{}); n != 0 {
		t.Fatalf("a refused message was queued: %d", n)
	}
	rows, _ := h.db.Usage(context.Background(), nil, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if len(rows) != 0 {
		t.Fatalf("a refused message was counted: %+v", rows[0])
	}
}

func TestBestEffortReplicationStillAccepts(t *testing.T) {
	h := newHarness(t)
	h.addDomain(t, "copy.example", true)
	h.srv.SetReplicator(&fakeReplicator{fail: true})

	if err := h.send(t, "a@far.example", "b@copy.example", "Subject: x\r\n\r\nhello\r\n"); err != nil {
		t.Fatal(err)
	}
	m := onlyMessage(t, h)
	if node, _ := h.db.ReplicaNodeOf(context.Background(), m.ID); node != "" {
		t.Fatalf("replica node = %q for a copy that failed", node)
	}
}

func TestQuarantinedMailIsNotCopied(t *testing.T) {
	h := newHarness(t)
	h.addDomain(t, "copy.example", true)
	h.addFilter(t, "hold", "subject", "hold me", "quarantine")
	rep := &fakeReplicator{required: true, fail: true}
	h.srv.SetReplicator(rep)

	if err := h.send(t, "a@far.example", "b@copy.example", "Subject: hold me\r\n\r\nx\r\n"); err != nil {
		t.Fatalf("quarantined mail was refused: %v", err)
	}
	if len(rep.got) != 0 {
		t.Fatal("quarantined mail was copied")
	}
}

func TestAcceptedMailIsCountedInUsage(t *testing.T) {
	h := newHarness(t)
	h.addDomain(t, "copy.example", true)
	for i := 0; i < 3; i++ {
		if err := h.send(t, "a@far.example", "b@copy.example", "Subject: x\r\n\r\nhello\r\n"); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := h.db.Usage(context.Background(), nil, time.Now().Add(-24*time.Hour), time.Now().Add(24*time.Hour))
	if err != nil || len(rows) != 1 {
		t.Fatalf("usage = %v, %v", rows, err)
	}
	if rows[0].Received != 3 || rows[0].ReceivedBytes <= 0 || rows[0].PeakHeld != 3 {
		t.Fatalf("usage = %+v", rows[0])
	}
}
