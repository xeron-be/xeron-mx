package replica

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xeron-be/xeron-mx/internal/blob"
	"github.com/xeron-be/xeron-mx/internal/cluster"
	"github.com/xeron-be/xeron-mx/internal/config"
	"github.com/xeron-be/xeron-mx/internal/store"
)

const secret = "a-long-cluster-secret-for-tests"

type node struct {
	id    string
	db    *store.DB
	blobs *blob.Store
	svc   *Service
	srv   *httptest.Server
	wake  chan int64
}

func newNode(t *testing.T, id string) *node {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(context.Background(), filepath.Join(dir, "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	blobs, err := blob.Open(filepath.Join(dir, "spool"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateDomain(context.Background(), &store.Domain{Name: "rep.test", PrimaryHost: "mail.rep.test",
		PrimaryPort: 25, PrimaryTLS: "opportunistic", RetentionHours: 24, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	n := &node{id: id, db: db, blobs: blobs, wake: make(chan int64, 16)}
	cc := config.ClusterConfig{Enabled: true, Secret: secret, Interval: time.Second,
		Replication: config.ReplicationConfig{Enabled: true, TakeoverAfter: time.Minute, Timeout: 5 * time.Second}}
	n.svc = New(cc, id, 90*time.Second, db, blobs, slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, n.wake)

	mux := http.NewServeMux()
	mux.HandleFunc("POST "+StorePath, func(w http.ResponseWriter, r *http.Request) {
		got, err := n.svc.Receive(r, 1<<20)
		switch {
		case errors.Is(err, ErrUnauthorized):
			w.WriteHeader(http.StatusUnauthorized)
		case errors.Is(err, ErrDigest), errors.Is(err, ErrBadRequest):
			w.WriteHeader(http.StatusBadRequest)
		case errors.Is(err, ErrConflict):
			w.WriteHeader(http.StatusConflict)
		case err != nil:
			w.WriteHeader(http.StatusInternalServerError)
		default:
			json.NewEncoder(w).Encode(map[string]string{"stored": got})
		}
	})
	mux.HandleFunc("POST "+HeldPath, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if _, err := n.svc.VerifyPeer(r, body); err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var req struct{ IDs []string }
		json.Unmarshal(body, &req)
		held, _ := n.svc.StillHeld(r.Context(), req.IDs)
		json.NewEncoder(w).Encode(map[string]any{"held": held})
	})
	mux.HandleFunc("POST "+PromotedPath, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		peer, err := n.svc.VerifyPeer(r, body)
		if err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		ids, _ := n.svc.PromotedFor(r.Context(), peer)
		json.NewEncoder(w).Encode(map[string]any{"ids": ids})
	})
	n.srv = httptest.NewServer(mux)
	t.Cleanup(n.srv.Close)
	return n
}

func (n *node) knows(t *testing.T, other *node) {
	t.Helper()
	if err := n.db.UpsertNode(context.Background(), &store.Node{ID: other.id, AdvertiseURL: other.srv.URL,
		Role: store.NodeFollower}); err != nil {
		t.Fatal(err)
	}
}

func (n *node) accept(t *testing.T, id, body string) *store.Message {
	t.Helper()
	ctx := context.Background()
	written, err := n.blobs.Put(id, strings.NewReader(body), 0)
	if err != nil {
		t.Fatal(err)
	}
	d, _ := n.db.DomainByName(ctx, "rep.test")
	now := time.Now().UTC()
	m := &store.Message{ID: id, DomainID: d.ID, EnvelopeFrom: "a@far.example", EnvelopeTo: []string{"b@rep.test"},
		Subject: "hello", SizeBytes: written, ReceivedAt: now, ExpiresAt: now.Add(24 * time.Hour),
		NextRetryAt: now, Direction: store.DirectionInbound}
	if err := n.db.Enqueue(ctx, m); err != nil {
		t.Fatal(err)
	}
	return m
}

func readBlob(t *testing.T, b *blob.Store, id string) string {
	t.Helper()
	r, err := b.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	raw, _ := io.ReadAll(r)
	return string(raw)
}

const msgID = "0123456789abcdef0123456789abcdef"

func TestACopyReachesThePeerAndIsDroppedOnceDelivered(t *testing.T) {
	ctx := context.Background()
	a, b := newNode(t, "node-a"), newNode(t, "node-b")
	a.knows(t, b)
	b.knows(t, a)

	body := "Subject: hello\r\n\r\n" + strings.Repeat("payload line\r\n", 5000)
	m := a.accept(t, msgID, body)
	peer, err := a.svc.Replicate(ctx, m, "rep.test")
	if err != nil || peer != "node-b" {
		t.Fatalf("replicate = %q, %v", peer, err)
	}
	r, err := b.db.ReplicaByID(ctx, msgID)
	if err != nil || r.OriginNode != "node-a" || r.Envelope.To[0] != "b@rep.test" || r.SizeBytes != int64(len(body)) {
		t.Fatalf("replica = %+v, %v", r, err)
	}
	if got := readBlob(t, b.blobs, msgID); got != body {
		t.Fatal("the copy's body differs from the original")
	}

	b.svc.Round(ctx)
	if _, err := b.db.ReplicaByID(ctx, msgID); err != nil {
		t.Fatalf("a copy of mail still held was dropped: %v", err)
	}

	if err := a.db.MarkDelivered(ctx, msgID, time.Now()); err != nil {
		t.Fatal(err)
	}
	b.svc.Round(ctx)
	if _, err := b.db.ReplicaByID(ctx, msgID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the copy outlived delivery: %v", err)
	}
	if _, err := b.blobs.Get(msgID); err == nil {
		t.Fatal("the copy's body outlived delivery")
	}
}

func TestASilentNodesMailIsTakenOverAndHandedBack(t *testing.T) {
	ctx := context.Background()
	a, b := newNode(t, "node-a"), newNode(t, "node-b")
	a.knows(t, b)
	b.knows(t, a)

	m := a.accept(t, msgID, "Subject: hi\r\n\r\nbody\r\n")
	node, err := a.svc.Replicate(ctx, m, "rep.test")
	if err != nil {
		t.Fatal(err)
	}
	a.db.SetReplicaNode(ctx, msgID, node)

	b.svc.now = func() time.Time { return time.Now().Add(30 * time.Second) }
	b.svc.Round(ctx)
	if _, err := b.db.ReplicaByID(ctx, msgID); err != nil {
		t.Fatalf("taken over too early: %v", err)
	}

	b.svc.now = func() time.Time { return time.Now().Add(10 * time.Minute) }
	b.svc.Round(ctx)
	taken, err := b.db.GetMessage(ctx, msgID)
	if err != nil || taken.Status != store.StatusQueued || taken.EnvelopeTo[0] != "b@rep.test" {
		t.Fatalf("taken over = %+v, %v", taken, err)
	}
	select {
	case <-b.wake:
	default:
		t.Fatal("the sender was not woken for the taken-over mail")
	}
	events, _ := b.db.ListEvents(ctx, 10)
	if len(events) == 0 || events[0].Type != store.EventReplicasTakenOver {
		t.Fatalf("no takeover event: %+v", events)
	}

	a.svc.Round(ctx)
	mine, _ := a.db.GetMessage(ctx, msgID)
	if mine.Status != store.StatusFailed || !strings.Contains(mine.LastError, "node-b") {
		t.Fatalf("the returning node kept its copy: %+v", mine)
	}
	if _, err := a.blobs.Get(msgID); err == nil {
		t.Fatal("the returning node kept the body")
	}
}

func TestUnsignedTamperedAndConflictingCopiesAreRefused(t *testing.T) {
	ctx := context.Background()
	a, b := newNode(t, "node-a"), newNode(t, "node-b")
	a.knows(t, b)

	line := []byte(`{"id":"` + msgID + `","domain":"rep.test","envelope":{"to":["b@rep.test"]},"size":4}` + "\n")
	payload := append(append([]byte{}, line...), "body"...)

	post := func(body []byte, digest string, sign bool) int {
		req, _ := http.NewRequest(http.MethodPost, b.srv.URL+StorePath, bytes.NewReader(body))
		req.Header.Set(DigestHeader, digest)
		if sign {
			cluster.SignRequestDigest(req, secret, "node-a", digest)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	good := cluster.BodyDigest(payload)
	if code := post(payload, good, false); code != http.StatusUnauthorized {
		t.Fatalf("unsigned copy = %d", code)
	}
	tampered := append(append([]byte{}, line...), "evil"...)
	if code := post(tampered, good, true); code != http.StatusBadRequest {
		t.Fatalf("tampered copy = %d", code)
	}
	if _, err := b.db.ReplicaByID(ctx, msgID); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("a tampered copy was kept")
	}
	if code := post(payload, good, true); code != http.StatusOK {
		t.Fatalf("good copy = %d", code)
	}
	if code := post(payload, good, true); code != http.StatusOK {
		t.Fatalf("a resent copy = %d", code)
	}

	b.accept(t, "ffffffffffffffffffffffffffffffff", "x")
	other := []byte(`{"id":"ffffffffffffffffffffffffffffffff","domain":"rep.test","envelope":{"to":["b@rep.test"]},"size":1}` + "\nx")
	if code := post(other, cluster.BodyDigest(other), true); code != http.StatusConflict {
		t.Fatalf("a copy of the receiver's own mail = %d", code)
	}
	bad := []byte(`{"id":"../../etc/passwd","domain":"rep.test","envelope":{"to":["b@rep.test"]},"size":1}` + "\nx")
	if code := post(bad, cluster.BodyDigest(bad), true); code != http.StatusBadRequest {
		t.Fatalf("a path in the id = %d", code)
	}
}

func TestReplicationWithoutAHealthyPeerFails(t *testing.T) {
	ctx := context.Background()
	a := newNode(t, "node-a")
	m := a.accept(t, msgID, "x")
	if _, err := a.svc.Replicate(ctx, m, "rep.test"); !errors.Is(err, ErrNoPeer) {
		t.Fatalf("replicate with no peer: %v", err)
	}
	if a.svc.count.ReplicasFailed.Load() != 1 {
		t.Fatal("the failure was not counted")
	}
}

func TestCatchUpCopiesMailAcceptedWhileThePeerWasAway(t *testing.T) {
	ctx := context.Background()
	a, b := newNode(t, "node-a"), newNode(t, "node-b")
	a.accept(t, msgID, "Subject: late\r\n\r\nx\r\n")
	a.knows(t, b)

	a.svc.now = func() time.Time { return time.Now().Add(time.Minute) }
	a.svc.Round(ctx)
	if node, _ := a.db.ReplicaNodeOf(ctx, msgID); node != "node-b" {
		t.Fatalf("replica node = %q", node)
	}
	if _, err := b.db.ReplicaByID(ctx, msgID); err != nil {
		t.Fatalf("the late copy did not arrive: %v", err)
	}
}

func TestARestartedNodeAsksBeforeItDelivers(t *testing.T) {
	ctx := context.Background()
	a, b := newNode(t, "node-a"), newNode(t, "node-b")
	a.knows(t, b)
	b.knows(t, a)

	m := a.accept(t, msgID, "Subject: hi\r\n\r\nbody\r\n")
	if _, err := a.svc.Replicate(ctx, m, "rep.test"); err != nil {
		t.Fatal(err)
	}
	a.db.SetReplicaNode(ctx, msgID, "node-b")
	if _, err := a.db.ClaimBatch(ctx, "worker", 10, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	b.svc.now = func() time.Time { return time.Now().Add(10 * time.Minute) }
	b.svc.Round(ctx)
	if _, err := b.db.GetMessage(ctx, msgID); err != nil {
		t.Fatalf("not taken over: %v", err)
	}

	old := time.Now().Add(-time.Hour)
	if err := a.db.UpsertNode(ctx, &store.Node{ID: "node-b", AdvertiseURL: b.srv.URL, Role: store.NodeFollower, LastSeen: old}); err != nil {
		t.Fatal(err)
	}
	a.svc.ReclaimAtStartup(ctx)
	mine, _ := a.db.GetMessage(ctx, msgID)
	if mine.Status != store.StatusFailed {
		t.Fatalf("a message left claimed by the crashed process was not handed over: %+v", mine)
	}
}
