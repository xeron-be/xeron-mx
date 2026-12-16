package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

type ReplicaEnvelope struct {
	From                string   `json:"from"`
	To                  []string `json:"to"`
	Subject             string   `json:"subject"`
	RemoteAddr          string   `json:"remote_addr"`
	AuthResults         string   `json:"auth_results"`
	SenderAuthenticated bool     `json:"sender_authenticated"`
	SpamScore           *float64 `json:"spam_score,omitempty"`
	SpamAction          string   `json:"spam_action"`
	MalwareScan         string   `json:"malware_scan"`
}

type Replica struct {
	ID         string          `json:"id"`
	OriginNode string          `json:"origin_node"`
	DomainName string          `json:"domain"`
	Envelope   ReplicaEnvelope `json:"envelope"`
	SizeBytes  int64           `json:"size_bytes"`
	ReceivedAt time.Time       `json:"received_at"`
	ExpiresAt  time.Time       `json:"expires_at"`
	StoredAt   time.Time       `json:"stored_at"`
	CheckedAt  *time.Time      `json:"checked_at"`
}

func EnvelopeOf(m *Message) ReplicaEnvelope {
	return ReplicaEnvelope{
		From: m.EnvelopeFrom, To: m.EnvelopeTo, Subject: m.Subject, RemoteAddr: m.RemoteAddr,
		AuthResults: m.AuthResults, SenderAuthenticated: m.SenderAuthenticated,
		SpamScore: m.SpamScore, SpamAction: m.SpamAction, MalwareScan: m.MalwareScan,
	}
}

func (db *DB) SaveReplica(ctx context.Context, r *Replica) error {
	env, err := json.Marshal(r.Envelope)
	if err != nil {
		return fmt.Errorf("store: marshal replica envelope: %w", err)
	}
	_, err = db.ExecContext(ctx, `
		INSERT INTO replicas (id, origin_node, domain_name, envelope, size_bytes, received_at, expires_at, stored_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET origin_node = excluded.origin_node, domain_name = excluded.domain_name,
			envelope = excluded.envelope, size_bytes = excluded.size_bytes, received_at = excluded.received_at,
			expires_at = excluded.expires_at, stored_at = excluded.stored_at, checked_at = NULL`,
		r.ID, r.OriginNode, normalizeDomain(r.DomainName), string(env), r.SizeBytes,
		formatTime(r.ReceivedAt), formatTime(r.ExpiresAt), formatTime(time.Now().UTC()))
	if err != nil {
		return fmt.Errorf("store: save replica: %w", err)
	}
	return nil
}

const replicaCols = `
	SELECT id, origin_node, domain_name, envelope, size_bytes, received_at, expires_at, stored_at, checked_at
	FROM replicas`

func scanReplicas(rows *sql.Rows) ([]*Replica, error) {
	out := []*Replica{}
	for rows.Next() {
		var (
			r                         Replica
			env                       string
			received, expires, stored string
			checked                   sql.NullString
		)
		if err := rows.Scan(&r.ID, &r.OriginNode, &r.DomainName, &env, &r.SizeBytes,
			&received, &expires, &stored, &checked); err != nil {
			return nil, fmt.Errorf("store: scan replica: %w", err)
		}
		if err := json.Unmarshal([]byte(env), &r.Envelope); err != nil {
			return nil, fmt.Errorf("store: replica %s envelope: %w", r.ID, err)
		}
		var err error
		if r.ReceivedAt, err = parseTime(received); err != nil {
			return nil, err
		}
		if r.ExpiresAt, err = parseTime(expires); err != nil {
			return nil, err
		}
		if r.StoredAt, err = parseTime(stored); err != nil {
			return nil, err
		}
		if r.CheckedAt, err = nullTime(checked); err != nil {
			return nil, err
		}
		out = append(out, &r)
	}
	return out, rows.Err()
}

func (db *DB) ReplicasFrom(ctx context.Context, origin string, limit int) ([]*Replica, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := db.QueryContext(ctx, replicaCols+` WHERE origin_node = ? ORDER BY stored_at LIMIT ?`, origin, limit)
	if err != nil {
		return nil, fmt.Errorf("store: list replicas: %w", err)
	}
	defer rows.Close()
	return scanReplicas(rows)
}

func (db *DB) ReplicaByID(ctx context.Context, id string) (*Replica, error) {
	rows, err := db.QueryContext(ctx, replicaCols+` WHERE id = ?`, id)
	if err != nil {
		return nil, fmt.Errorf("store: replica: %w", err)
	}
	defer rows.Close()
	list, err := scanReplicas(rows)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, ErrNotFound
	}
	return list[0], nil
}

type ReplicaOrigin struct {
	Node        string    `json:"node"`
	Messages    int64     `json:"messages"`
	Bytes       int64     `json:"bytes"`
	OldestStore time.Time `json:"oldest_stored_at"`
}

func (db *DB) ReplicaOrigins(ctx context.Context) ([]*ReplicaOrigin, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT origin_node, COUNT(*), COALESCE(SUM(size_bytes), 0), MIN(stored_at)
		FROM replicas GROUP BY origin_node ORDER BY origin_node`)
	if err != nil {
		return nil, fmt.Errorf("store: replica origins: %w", err)
	}
	defer rows.Close()
	out := []*ReplicaOrigin{}
	for rows.Next() {
		var (
			o      ReplicaOrigin
			oldest string
		)
		if err := rows.Scan(&o.Node, &o.Messages, &o.Bytes, &oldest); err != nil {
			return nil, err
		}
		var err error
		if o.OldestStore, err = parseTime(oldest); err != nil {
			return nil, err
		}
		out = append(out, &o)
	}
	return out, rows.Err()
}

func inList(n int) string {
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}

func idArgs(ids []string) []any {
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	return args
}

func (db *DB) DeleteReplicas(ctx context.Context, ids []string) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	res, err := db.ExecContext(ctx, `DELETE FROM replicas WHERE id IN (`+inList(len(ids))+`)`, idArgs(ids)...)
	if err != nil {
		return 0, fmt.Errorf("store: delete replicas: %w", err)
	}
	return res.RowsAffected()
}

func (db *DB) MarkReplicasChecked(ctx context.Context, ids []string, at time.Time) error {
	if len(ids) == 0 {
		return nil
	}
	args := append([]any{formatTime(at)}, idArgs(ids)...)
	_, err := db.ExecContext(ctx, `UPDATE replicas SET checked_at = ? WHERE id IN (`+inList(len(ids))+`)`, args...)
	if err != nil {
		return fmt.Errorf("store: mark replicas checked: %w", err)
	}
	return nil
}

var ErrReplicaDomainUnknown = errors.New("store: the replica's domain is not configured on this node")

func (db *DB) PromoteReplica(ctx context.Context, r *Replica, now time.Time) (*Message, error) {
	d, err := db.DomainByName(ctx, r.DomainName)
	if errors.Is(err, ErrNotFound) {
		return nil, ErrReplicaDomainUnknown
	}
	if err != nil {
		return nil, err
	}
	m := &Message{
		ID: r.ID, DomainID: d.ID, EnvelopeFrom: r.Envelope.From, EnvelopeTo: r.Envelope.To,
		Subject: r.Envelope.Subject, SizeBytes: r.SizeBytes, ReceivedAt: r.ReceivedAt,
		ExpiresAt: r.ExpiresAt, NextRetryAt: now, RemoteAddr: r.Envelope.RemoteAddr,
		Direction: DirectionInbound, SpamScore: r.Envelope.SpamScore, SpamAction: r.Envelope.SpamAction,
		AuthResults: r.Envelope.AuthResults, SenderAuthenticated: r.Envelope.SenderAuthenticated,
		MalwareScan: r.Envelope.MalwareScan,
	}
	if m.ExpiresAt.Before(now) {
		m.ExpiresAt = now.Add(time.Hour)
	}
	if _, err := db.GetMessage(ctx, m.ID); errors.Is(err, ErrNotFound) {
		if err := db.enqueue(ctx, m, false); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM replicas WHERE id = ?`, r.ID); err != nil {
		return nil, fmt.Errorf("store: promote replica: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO replica_promotions (id, origin_node, promoted_at) VALUES (?, ?, ?)
		ON CONFLICT (id) DO NOTHING`, r.ID, r.OriginNode, formatTime(now)); err != nil {
		return nil, fmt.Errorf("store: record promotion: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return m, nil
}

func (db *DB) PromotedFrom(ctx context.Context, origin string, limit int) ([]string, error) {
	if limit <= 0 {
		limit = 1000
	}
	rows, err := db.QueryContext(ctx, `
		SELECT id FROM replica_promotions WHERE origin_node = ? ORDER BY promoted_at LIMIT ?`, origin, limit)
	if err != nil {
		return nil, fmt.Errorf("store: promoted replicas: %w", err)
	}
	defer rows.Close()
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (db *DB) ForgetPromotions(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := db.ExecContext(ctx, `DELETE FROM replica_promotions WHERE id IN (`+inList(len(ids))+`)`, idArgs(ids)...)
	return err
}

func (db *DB) PurgePromotions(ctx context.Context, before time.Time) (int64, error) {
	res, err := db.ExecContext(ctx, `DELETE FROM replica_promotions WHERE promoted_at < ?`, formatTime(before))
	if err != nil {
		return 0, fmt.Errorf("store: purge promotions: %w", err)
	}
	return res.RowsAffected()
}

func (db *DB) SetReplicaNode(ctx context.Context, id, node string) error {
	return db.exec(ctx, `UPDATE queue SET replica_node = ? WHERE id = ?`, node, id)
}

func (db *DB) ReplicaNodeOf(ctx context.Context, id string) (string, error) {
	var node string
	err := db.QueryRowContext(ctx, `SELECT replica_node FROM queue WHERE id = ?`, id).Scan(&node)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return node, err
}

func (db *DB) StillHeld(ctx context.Context, ids []string) ([]string, error) {
	if len(ids) == 0 {
		return []string{}, nil
	}
	rows, err := db.QueryContext(ctx, `
		SELECT id FROM queue WHERE status IN ('queued','delivering') AND id IN (`+inList(len(ids))+`)`,
		idArgs(ids)...)
	if err != nil {
		return nil, fmt.Errorf("store: still held: %w", err)
	}
	defer rows.Close()
	held := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		held = append(held, id)
	}
	return held, rows.Err()
}

func (db *DB) HandOver(ctx context.Context, ids []string, node string, includeClaimed bool) ([]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	statuses := "'queued'"
	if includeClaimed {
		statuses = "'queued','delivering'"
	}
	args := append([]any{"taken over by cluster node " + node}, idArgs(ids)...)
	rows, err := db.QueryContext(ctx, `
		UPDATE queue SET status = 'failed', last_error = ?, claimed_at = NULL, claimed_by = ''
		WHERE status IN (`+statuses+`) AND id IN (`+inList(len(ids))+`)
		RETURNING id`, args...)
	if err != nil {
		return nil, fmt.Errorf("store: hand over: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (db *DB) ReplicaNodesHeld(ctx context.Context) ([]string, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT DISTINCT replica_node FROM queue
		WHERE replica_node != '' AND status IN ('queued','delivering')
		ORDER BY replica_node`)
	if err != nil {
		return nil, fmt.Errorf("store: replica nodes held: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

type ReplicationStats struct {
	Replicated   int64 `json:"replicated"`
	Unreplicated int64 `json:"unreplicated"`
}

func (db *DB) ReplicationStats(ctx context.Context) (ReplicationStats, error) {
	var s ReplicationStats
	err := db.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(CASE WHEN replica_node != '' THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN replica_node = '' THEN 1 ELSE 0 END), 0)
		FROM queue WHERE direction = 'inbound' AND status IN ('queued','delivering')`).
		Scan(&s.Replicated, &s.Unreplicated)
	if err != nil {
		return s, fmt.Errorf("store: replication stats: %w", err)
	}
	return s, nil
}

func (db *DB) UnreplicatedHeld(ctx context.Context, receivedBefore time.Time, limit int) ([]*Message, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT id, domain_id, envelope_from, envelope_to, subject, size_bytes,
		       received_at, expires_at, status, attempts, next_retry_at,
		       last_error, delivered_at, remote_addr, direction,
		       spam_score, spam_action, quarantined_at, quarantine_reason,
		       auth_results, sender_authenticated, malware_scan
		FROM queue
		WHERE direction = 'inbound' AND status = 'queued' AND quarantined_at IS NULL
		  AND replica_node = '' AND received_at <= ?
		ORDER BY received_at LIMIT ?`, formatTime(receivedBefore), limit)
	if err != nil {
		return nil, fmt.Errorf("store: unreplicated: %w", err)
	}
	defer rows.Close()
	return scanMessages(rows)
}

func (db *DB) ExpiredReplicas(ctx context.Context, before time.Time) ([]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT id FROM replicas WHERE expires_at < ?`, formatTime(before))
	if err != nil {
		return nil, fmt.Errorf("store: expired replicas: %w", err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
