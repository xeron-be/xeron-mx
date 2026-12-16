package replica

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/xeron-be/xeron-mx/internal/blob"
	"github.com/xeron-be/xeron-mx/internal/cluster"
	"github.com/xeron-be/xeron-mx/internal/config"
	"github.com/xeron-be/xeron-mx/internal/metrics"
	"github.com/xeron-be/xeron-mx/internal/store"
)

const (
	StorePath    = "/api/v1/cluster/replicas"
	HeldPath     = "/api/v1/cluster/replicas/held"
	PromotedPath = "/api/v1/cluster/replicas/promoted"

	DigestHeader = "X-XeronMX-Content-SHA256"

	maxHeaderLine = 64 << 10
	checkBatch    = 500
	catchUpBatch  = 20
	catchUpDelay  = 15 * time.Second
	expiredGrace  = 24 * time.Hour
	keepPromoted  = 7 * 24 * time.Hour
	maxJSONReply  = 4 << 20
)

var (
	ErrNoPeer       = errors.New("replica: no healthy cluster node to copy the message to")
	ErrUnauthorized = errors.New("replica: the request is not signed by a cluster node")
	ErrBadRequest   = errors.New("replica: the copy is malformed")
	ErrDigest       = errors.New("replica: the copy does not match its digest")
	ErrConflict     = errors.New("replica: this node already holds that message as its own")
)

var idPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

type Header struct {
	ID         string                `json:"id"`
	Domain     string                `json:"domain"`
	Envelope   store.ReplicaEnvelope `json:"envelope"`
	Size       int64                 `json:"size"`
	ReceivedAt time.Time             `json:"received_at"`
	ExpiresAt  time.Time             `json:"expires_at"`
}

type Notifier interface {
	Notify(event string, payload map[string]any)
}

type Service struct {
	cfg           config.ReplicationConfig
	nodeID        string
	secret        string
	interval      time.Duration
	healthyWithin time.Duration

	db     *store.DB
	blobs  *blob.Store
	log    *slog.Logger
	count  *metrics.Counters
	notify Notifier
	wake   chan<- int64

	client *http.Client
	now    func() time.Time
}

func New(cc config.ClusterConfig, nodeID string, healthyWithin time.Duration, db *store.DB, blobs *blob.Store,
	log *slog.Logger, count *metrics.Counters, notify Notifier, wake chan<- int64) *Service {
	interval := cc.Interval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	if count == nil {
		count = &metrics.Counters{}
	}
	return &Service{
		cfg: cc.Replication, nodeID: nodeID, secret: cc.Secret, interval: interval,
		healthyWithin: healthyWithin, db: db, blobs: blobs, log: log, count: count,
		notify: notify, wake: wake,
		client: &http.Client{},
		now:    time.Now,
	}
}

func (s *Service) Enabled() bool { return s != nil && s.cfg.Enabled }

func (s *Service) Required() bool { return s.Enabled() && s.cfg.Required }

func (s *Service) Peers(ctx context.Context) ([]*store.Node, error) {
	nodes, err := s.db.ListNodes(ctx)
	if err != nil {
		return nil, err
	}
	now := s.now().UTC()
	var out []*store.Node
	for _, n := range nodes {
		if n.ID == s.nodeID || n.AdvertiseURL == "" || !n.Healthy(now, s.healthyWithin) {
			continue
		}
		out = append(out, n)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].QueuePending < out[j].QueuePending })
	return out, nil
}

func (s *Service) Replicate(ctx context.Context, m *store.Message, domain string) (string, error) {
	peers, err := s.Peers(ctx)
	if err != nil {
		return "", err
	}
	if len(peers) == 0 {
		s.count.ReplicasFailed.Add(1)
		return "", ErrNoPeer
	}
	line, err := json.Marshal(Header{
		ID: m.ID, Domain: domain, Envelope: store.EnvelopeOf(m), Size: m.SizeBytes,
		ReceivedAt: m.ReceivedAt, ExpiresAt: m.ExpiresAt,
	})
	if err != nil {
		return "", err
	}
	line = append(line, '\n')
	digest, err := s.digest(line, m.ID)
	if err != nil {
		return "", err
	}

	var lastErr error
	for _, peer := range peers {
		if lastErr = s.send(ctx, peer, line, digest, m); lastErr == nil {
			s.count.ReplicasSent.Add(1)
			return peer.ID, nil
		}
		s.log.Warn("a cluster node did not take a copy", "id", m.ID, "peer", peer.ID, "error", lastErr)
	}
	s.count.ReplicasFailed.Add(1)
	return "", lastErr
}

func (s *Service) digest(line []byte, id string) (string, error) {
	h := sha256.New()
	h.Write(line)
	body, err := s.blobs.Get(id)
	if err != nil {
		return "", fmt.Errorf("replica: read the spooled body: %w", err)
	}
	defer body.Close()
	if _, err := io.Copy(h, body); err != nil {
		return "", fmt.Errorf("replica: read the spooled body: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (s *Service) send(ctx context.Context, peer *store.Node, line []byte, digest string, m *store.Message) error {
	body, err := s.blobs.Get(m.ID)
	if err != nil {
		return err
	}
	defer body.Close()

	ctx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	defer cancel()
	url := strings.TrimRight(peer.AdvertiseURL, "/") + StorePath
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, io.MultiReader(bytes.NewReader(line), body))
	if err != nil {
		return err
	}
	req.ContentLength = int64(len(line)) + m.SizeBytes
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("User-Agent", "XeronMX")
	req.Header.Set(DigestHeader, digest)
	cluster.SignRequestDigest(req, s.secret, s.nodeID, digest)

	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxJSONReply))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %d: %s", url, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var reply struct {
		Stored string `json:"stored"`
	}
	if err := json.Unmarshal(raw, &reply); err != nil || reply.Stored != m.ID {
		return fmt.Errorf("%s did not confirm the copy", url)
	}
	return nil
}

func (s *Service) Receive(r *http.Request, maxBytes int64) (string, error) {
	digest := strings.ToLower(r.Header.Get(DigestHeader))
	if len(digest) != sha256.Size*2 {
		return "", ErrUnauthorized
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return "", ErrUnauthorized
	}
	peer, err := cluster.VerifyDigest(r, s.secret, s.nodeID, digest)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrUnauthorized, err)
	}

	h := sha256.New()
	br := bufio.NewReaderSize(io.TeeReader(io.LimitReader(r.Body, maxBytes+maxHeaderLine+1), h), maxHeaderLine)
	line, err := br.ReadSlice('\n')
	if err != nil {
		return "", ErrBadRequest
	}
	var hdr Header
	if err := json.Unmarshal(line, &hdr); err != nil || !idPattern.MatchString(hdr.ID) ||
		hdr.Domain == "" || hdr.Size <= 0 || hdr.Size > maxBytes || len(hdr.Envelope.To) == 0 {
		return "", ErrBadRequest
	}

	ctx := r.Context()
	if _, err := s.db.GetMessage(ctx, hdr.ID); err == nil {
		return "", ErrConflict
	} else if !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	s.blobs.Delete(hdr.ID)

	written, err := s.blobs.Put(hdr.ID, io.LimitReader(br, hdr.Size), hdr.Size)
	if err != nil {
		s.blobs.Delete(hdr.ID)
		return "", fmt.Errorf("replica: spool the copy: %w", err)
	}
	extra, _ := io.Copy(io.Discard, br)
	if written != hdr.Size || extra != 0 || hex.EncodeToString(h.Sum(nil)) != digest {
		s.blobs.Delete(hdr.ID)
		return "", ErrDigest
	}

	if err := s.db.SaveReplica(ctx, &store.Replica{
		ID: hdr.ID, OriginNode: peer, DomainName: hdr.Domain, Envelope: hdr.Envelope,
		SizeBytes: hdr.Size, ReceivedAt: hdr.ReceivedAt, ExpiresAt: hdr.ExpiresAt,
	}); err != nil {
		s.blobs.Delete(hdr.ID)
		return "", err
	}
	s.log.Debug("holding a copy for another node", "id", hdr.ID, "origin", peer, "domain", hdr.Domain)
	return hdr.ID, nil
}

func (s *Service) Run(ctx context.Context) {
	if !s.Enabled() {
		return
	}
	s.log.Info("replication enabled", "required", s.cfg.Required, "takeover_after", s.cfg.TakeoverAfter)
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.Round(ctx)
		}
	}
}

func (s *Service) Round(ctx context.Context) {
	s.catchUp(ctx)
	s.reconcile(ctx)
	s.reclaim(ctx)
	s.expire(ctx)
}

func (s *Service) catchUp(ctx context.Context) {
	peers, err := s.Peers(ctx)
	if err != nil || len(peers) == 0 {
		return
	}
	msgs, err := s.db.UnreplicatedHeld(ctx, s.now().UTC().Add(-catchUpDelay), catchUpBatch)
	if err != nil {
		s.log.Warn("could not list mail without a copy", "error", err)
		return
	}
	for _, m := range msgs {
		d, err := s.db.DomainByID(ctx, m.DomainID)
		if err != nil {
			continue
		}
		node, err := s.Replicate(ctx, m, d.Name)
		if err != nil {
			return
		}
		if err := s.db.SetReplicaNode(ctx, m.ID, node); err != nil {
			s.log.Warn("copy stored but not recorded", "id", m.ID, "peer", node, "error", err)
		}
	}
}

func (s *Service) reconcile(ctx context.Context) {
	origins, err := s.db.ReplicaOrigins(ctx)
	if err != nil || len(origins) == 0 {
		return
	}
	nodes, err := s.db.ListNodes(ctx)
	if err != nil {
		return
	}
	byID := map[string]*store.Node{}
	for _, n := range nodes {
		byID[n.ID] = n
	}
	now := s.now().UTC()
	for _, o := range origins {
		node := byID[o.Node]
		if node != nil && node.AdvertiseURL != "" && node.Healthy(now, s.healthyWithin) {
			s.checkWithOrigin(ctx, node)
			continue
		}
		silentSince := o.OldestStore
		if node != nil && node.LastSeen.After(silentSince) {
			silentSince = node.LastSeen
		}
		if now.Sub(silentSince) >= s.cfg.TakeoverAfter {
			s.takeOver(ctx, o.Node, now.Sub(silentSince))
		}
	}
}

func (s *Service) checkWithOrigin(ctx context.Context, node *store.Node) {
	list, err := s.db.ReplicasFrom(ctx, node.ID, 1<<20)
	if err != nil {
		return
	}
	for start := 0; start < len(list); start += checkBatch {
		end := min(start+checkBatch, len(list))
		ids := make([]string, 0, end-start)
		for _, r := range list[start:end] {
			ids = append(ids, r.ID)
		}
		var reply struct {
			Held []string `json:"held"`
		}
		if err := s.call(ctx, node.AdvertiseURL, HeldPath, map[string]any{"ids": ids}, &reply); err != nil {
			s.log.Warn("could not ask a node which copies it still needs", "peer", node.ID, "error", err)
			return
		}
		held := map[string]bool{}
		for _, id := range reply.Held {
			held[id] = true
		}
		var done, still []string
		for _, id := range ids {
			if held[id] {
				still = append(still, id)
			} else {
				done = append(done, id)
			}
		}
		if _, err := s.db.DeleteReplicas(ctx, done); err == nil {
			for _, id := range done {
				s.blobs.Delete(id)
			}
		}
		s.db.MarkReplicasChecked(ctx, still, s.now().UTC())
	}
}

func (s *Service) takeOver(ctx context.Context, origin string, silent time.Duration) {
	list, err := s.db.ReplicasFrom(ctx, origin, 1<<20)
	if err != nil || len(list) == 0 {
		return
	}
	now := s.now().UTC()
	var (
		promoted int
		unknown  = map[string]bool{}
	)
	for _, r := range list {
		m, err := s.db.PromoteReplica(ctx, r, now)
		if errors.Is(err, store.ErrReplicaDomainUnknown) {
			unknown[r.DomainName] = true
			continue
		}
		if err != nil {
			s.log.Error("could not take over a copy", "id", r.ID, "origin", origin, "error", err)
			continue
		}
		promoted++
		s.count.ReplicasPromoted.Add(1)
		if s.wake != nil {
			select {
			case s.wake <- m.DomainID:
			default:
			}
		}
	}
	if promoted == 0 && len(unknown) == 0 {
		return
	}
	missing := make([]string, 0, len(unknown))
	for d := range unknown {
		missing = append(missing, d)
	}
	sort.Strings(missing)
	s.log.Warn("took over the mail of a silent cluster node", "origin", origin,
		"silent_for", silent.Round(time.Second), "messages", promoted, "unknown_domains", missing)
	data := map[string]any{"origin": origin, "messages": promoted, "silent_seconds": int64(silent.Seconds())}
	if len(missing) > 0 {
		data["unknown_domains"] = missing
	}
	if err := s.db.RecordEvent(ctx, &store.Event{Type: store.EventReplicasTakenOver, Data: data}); err != nil {
		s.log.Warn("takeover event not recorded", "error", err)
	}
	if s.notify != nil {
		s.notify.Notify(store.EventReplicasTakenOver, data)
	}
}

func (s *Service) reclaim(ctx context.Context) {
	peers, err := s.Peers(ctx)
	if err != nil {
		return
	}
	for _, peer := range peers {
		s.reclaimFrom(ctx, peer, false)
	}
}

func (s *Service) ReclaimAtStartup(ctx context.Context) {
	if !s.Enabled() {
		return
	}
	held, err := s.db.ReplicaNodesHeld(ctx)
	if err != nil || len(held) == 0 {
		return
	}
	nodes, err := s.db.ListNodes(ctx)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 2*s.cfg.Timeout)
	defer cancel()
	byID := make(map[string]*store.Node, len(nodes))
	for _, n := range nodes {
		byID[n.ID] = n
	}
	for _, id := range held {
		peer := byID[id]
		if peer == nil || peer.AdvertiseURL == "" || id == s.nodeID {
			continue
		}
		if err := s.reclaimFrom(ctx, peer, true); err != nil {
			s.log.Warn("could not ask the node holding our copies what it took over; delivering anyway",
				"peer", id, "error", err)
		}
	}
}

func (s *Service) reclaimFrom(ctx context.Context, peer *store.Node, atStartup bool) error {
	var reply struct {
		IDs []string `json:"ids"`
	}
	if err := s.call(ctx, peer.AdvertiseURL, PromotedPath, map[string]any{}, &reply); err != nil {
		return err
	}
	if len(reply.IDs) == 0 {
		return nil
	}
	handed, err := s.db.HandOver(ctx, reply.IDs, peer.ID, atStartup)
	if err != nil || len(handed) == 0 {
		return err
	}
	for _, id := range handed {
		s.blobs.Delete(id)
	}
	s.log.Warn("another node delivered mail this one still held; dropped the local copies",
		"peer", peer.ID, "messages", len(handed))
	s.db.RecordEvent(ctx, &store.Event{Type: store.EventMailHandedOver,
		Data: map[string]any{"node": peer.ID, "messages": len(handed)}})
	return nil
}

func (s *Service) expire(ctx context.Context) {
	now := s.now().UTC()
	if ids, err := s.db.ExpiredReplicas(ctx, now.Add(-expiredGrace)); err == nil && len(ids) > 0 {
		if _, err := s.db.DeleteReplicas(ctx, ids); err == nil {
			for _, id := range ids {
				s.blobs.Delete(id)
			}
			s.log.Info("dropped copies past their retention", "messages", len(ids))
		}
	}
	s.db.PurgePromotions(ctx, now.Add(-keepPromoted))
}

func (s *Service) call(ctx context.Context, base, path string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	defer cancel()
	url := strings.TrimRight(base, "/") + path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "XeronMX")
	cluster.SignRequest(req, s.secret, s.nodeID, body)
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxJSONReply))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %d", url, resp.StatusCode)
	}
	return json.Unmarshal(raw, out)
}

func (s *Service) VerifyPeer(r *http.Request, body []byte) (string, error) {
	return cluster.Verify(r, s.secret, s.nodeID, body)
}

func (s *Service) StillHeld(ctx context.Context, ids []string) ([]string, error) {
	return s.db.StillHeld(ctx, ids)
}

func (s *Service) PromotedFor(ctx context.Context, origin string) ([]string, error) {
	return s.db.PromotedFrom(ctx, origin, 5000)
}

type Status struct {
	Enabled       bool                   `json:"enabled"`
	Required      bool                   `json:"required"`
	TakeoverAfter int64                  `json:"takeover_after_seconds"`
	Own           store.ReplicationStats `json:"own"`
	Holding       []*store.ReplicaOrigin `json:"holding"`
}

func (s *Service) Status(ctx context.Context) (Status, error) {
	st := Status{Enabled: s.Enabled(), Required: s.Required(), Holding: []*store.ReplicaOrigin{}}
	if !st.Enabled {
		return st, nil
	}
	st.TakeoverAfter = int64(s.cfg.TakeoverAfter.Seconds())
	var err error
	if st.Own, err = s.db.ReplicationStats(ctx); err != nil {
		return st, err
	}
	if st.Holding, err = s.db.ReplicaOrigins(ctx); err != nil {
		return st, err
	}
	return st, nil
}
