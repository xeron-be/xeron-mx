package acme

import (
	"context"
	"crypto/tls"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestWhiteLabelNamesGetTheirOwnCertificate(t *testing.T) {
	m := newManager(t, "mx2.test.example")
	white, err := selfSigned([]string{"mx.reseller.example"})
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	m.extra.fetch = func(_ context.Context, name string) (*tls.Certificate, error) {
		calls.Add(1)
		if name == "mx.reseller.example" {
			return white, nil
		}
		return nil, errors.New("dns does not point here")
	}
	m.extra.source = func(context.Context) []string {
		return []string{"MX.Reseller.Example.", "broken.example", "mx2.test.example", ""}
	}
	m.refreshExtra(context.Background())

	if calls.Load() != 2 {
		t.Fatalf("fetched %d names; the node's own name and empty names must be skipped", calls.Load())
	}
	cert, err := handshake(t, m.SMTPTLSConfig(), "mx.reseller.example")
	if err != nil || cert.Subject.CommonName != "mx.reseller.example" {
		t.Fatalf("white-label handshake served %v, %v", cert, err)
	}
	cert, err = handshake(t, m.SMTPTLSConfig(), "broken.example")
	if err != nil || cert.Subject.CommonName != "mx2.test.example" {
		t.Fatalf("a name without its certificate must fall back to the node's: %v, %v", cert, err)
	}

	policy := m.mgr.HostPolicy
	if err := policy(context.Background(), "mx.reseller.example"); err != nil {
		t.Fatalf("host policy refuses a configured white-label name: %v", err)
	}
	if err := policy(context.Background(), "evil.example"); err == nil {
		t.Fatal("SECURITY: host policy accepts a name no domain uses")
	}

	states := m.ExtraStates()
	if len(states) != 2 {
		t.Fatalf("states = %+v", states)
	}

	m.refreshExtra(context.Background())
	if calls.Load() != 3 {
		t.Fatalf("a failed name must wait before it is tried again: %d calls", calls.Load())
	}
	m.extra.now = func() time.Time { return time.Now().Add(time.Hour) }
	m.refreshExtra(context.Background())
	if calls.Load() != 5 {
		t.Fatalf("after its delay the failed name is tried again: %d calls", calls.Load())
	}

	m.extra.source = func(context.Context) []string { return nil }
	m.refreshExtra(context.Background())
	if err := policy(context.Background(), "mx.reseller.example"); err == nil {
		t.Fatal("SECURITY: a name no longer used is still accepted by the host policy")
	}
	if cert, _ := handshake(t, m.SMTPTLSConfig(), "mx.reseller.example"); cert.Subject.CommonName != "mx2.test.example" {
		t.Fatal("a removed name keeps its certificate")
	}
}
