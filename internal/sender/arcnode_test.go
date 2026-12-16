package sender

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/xeron-be/xeron-mx/internal/dkim"
	"github.com/xeron-be/xeron-mx/internal/store"
)

func storeNodeKey(t *testing.T, h *harness, enabled bool) {
	t.Helper()
	key, err := dkim.Generate("arc202612", store.AlgorithmEd25519)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := h.blobs.Seal(key.PrivatePEM)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := h.db.SaveNodeKey(ctx, &store.NodeKey{Purpose: store.NodeKeyARC, Selector: key.Selector,
		Algorithm: key.Algorithm, PrivateKey: sealed, PublicKey: key.PublicB64}); err != nil {
		t.Fatal(err)
	}
	if err := h.db.SetNodeKeyEnabled(ctx, store.NodeKeyARC, enabled); err != nil {
		t.Fatal(err)
	}
}

func TestTheNodeARCKeySealsDomainsWithoutTheirOwn(t *testing.T) {
	p := startPrimary(t)
	h := newHarnessFor(t, p)
	h.sender.SetARCDomain("xeron.test")
	storeNodeKey(t, h, true)
	h.enqueue(24*time.Hour, "alice@example.test")
	h.pass()

	body := p.transactions()[0].body
	if !strings.HasPrefix(body, "ARC-Seal: i=1; a=ed25519-sha256;") || !strings.Contains(body, "d=xeron.test; s=arc202612;") {
		t.Fatalf("not sealed with the node key: %q", body[:min(len(body), 300)])
	}
}

func TestTheDomainKeyWinsOverTheNodeKey(t *testing.T) {
	p := startPrimary(t)
	h := newHarnessFor(t, p)
	h.sender.SetARCDomain("xeron.test")
	storeNodeKey(t, h, true)
	storeKey(t, h.db, h.blobs, h.domainID, true)
	h.enqueue(24*time.Hour, "alice@example.test")
	h.pass()

	body := p.transactions()[0].body
	if strings.Contains(body, "d=xeron.test") || !strings.Contains(body, "s=mail;") {
		t.Fatalf("a domain with its own key was sealed with the node key: %q", body[:min(len(body), 300)])
	}
}

func TestAnInactiveOrUnconfiguredNodeKeySealsNothing(t *testing.T) {
	for name, setup := range map[string]func(*harness){
		"inactive":  func(h *harness) { h.sender.SetARCDomain("xeron.test"); storeNodeKey(t, h, false) },
		"no domain": func(h *harness) { storeNodeKey(t, h, true) },
	} {
		t.Run(name, func(t *testing.T) {
			p := startPrimary(t)
			h := newHarnessFor(t, p)
			setup(h)
			h.enqueue(24*time.Hour, "alice@example.test")
			h.pass()
			if body := p.transactions()[0].body; strings.Contains(body, "ARC-Seal") {
				t.Fatal("sealed without an active node key and arc.domain")
			}
		})
	}
}
