package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

type WebAuthnCredential struct {
	ID           int64
	UserID       int64
	CredentialID []byte
	PublicKey    []byte
	SignCount    uint32
	Name         string
	CreatedAt    time.Time
	LastUsedAt   *time.Time
}

func (db *DB) AddWebAuthnCredential(ctx context.Context, c *WebAuthnCredential) (int64, error) {
	res, err := db.ExecContext(ctx, `
		INSERT INTO webauthn_credentials (user_id, credential_id, public_key, sign_count, name, created_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		c.UserID, c.CredentialID, c.PublicKey, int64(c.SignCount), strings.TrimSpace(c.Name),
		formatTime(time.Now().UTC()))
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return 0, ErrDuplicate
		}
		return 0, fmt.Errorf("store: add webauthn credential: %w", err)
	}
	return res.LastInsertId()
}

var ErrDuplicate = errors.New("store: already exists")

const webauthnCols = `SELECT id, user_id, credential_id, public_key, sign_count, name, created_at, last_used_at
	FROM webauthn_credentials`

func scanWebAuthn(rows *sql.Rows) ([]*WebAuthnCredential, error) {
	var out []*WebAuthnCredential
	for rows.Next() {
		var (
			c        WebAuthnCredential
			count    int64
			created  string
			lastUsed sql.NullString
		)
		if err := rows.Scan(&c.ID, &c.UserID, &c.CredentialID, &c.PublicKey, &count, &c.Name,
			&created, &lastUsed); err != nil {
			return nil, fmt.Errorf("store: scan webauthn credential: %w", err)
		}
		c.SignCount = uint32(count)
		var err error
		if c.CreatedAt, err = parseTime(created); err != nil {
			return nil, err
		}
		if c.LastUsedAt, err = nullTime(lastUsed); err != nil {
			return nil, err
		}
		out = append(out, &c)
	}
	return out, rows.Err()
}

func (db *DB) WebAuthnCredentialsFor(ctx context.Context, userID int64) ([]*WebAuthnCredential, error) {
	rows, err := db.QueryContext(ctx, webauthnCols+` WHERE user_id = ? ORDER BY id`, userID)
	if err != nil {
		return nil, fmt.Errorf("store: list webauthn credentials: %w", err)
	}
	defer rows.Close()
	return scanWebAuthn(rows)
}

func (db *DB) CountWebAuthnCredentials(ctx context.Context, userID int64) (int, error) {
	var n int
	if err := db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM webauthn_credentials WHERE user_id = ?`, userID).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: count webauthn credentials: %w", err)
	}
	return n, nil
}

func (db *DB) TouchWebAuthnCredential(ctx context.Context, id int64, signCount uint32, at time.Time) error {
	return db.exec(ctx, `UPDATE webauthn_credentials SET sign_count = ?, last_used_at = ? WHERE id = ?`,
		int64(signCount), formatTime(at), id)
}

func (db *DB) DeleteWebAuthnCredential(ctx context.Context, userID, id int64) error {
	return db.exec(ctx, `DELETE FROM webauthn_credentials WHERE id = ? AND user_id = ?`, id, userID)
}

func (db *DB) DeleteWebAuthnCredentials(ctx context.Context, userID int64) error {
	_, err := db.ExecContext(ctx, `DELETE FROM webauthn_credentials WHERE user_id = ?`, userID)
	if err != nil {
		return fmt.Errorf("store: delete webauthn credentials: %w", err)
	}
	return nil
}

type NodeKey struct {
	Purpose    string
	Selector   string
	Algorithm  string
	PrivateKey []byte
	PublicKey  string
	Enabled    bool
	CreatedAt  time.Time
}

const NodeKeyARC = "arc"

func (db *DB) SaveNodeKey(ctx context.Context, k *NodeKey) error {
	_, err := db.ExecContext(ctx, `
		INSERT INTO node_keys (purpose, selector, algorithm, private_key, public_key, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(purpose) DO UPDATE SET
			selector = excluded.selector,
			algorithm = excluded.algorithm,
			private_key = excluded.private_key,
			public_key = excluded.public_key,
			enabled = 0,
			created_at = excluded.created_at`,
		k.Purpose, strings.TrimSpace(k.Selector), k.Algorithm, k.PrivateKey, k.PublicKey,
		formatTime(time.Now().UTC()))
	if err != nil {
		return fmt.Errorf("store: save node key: %w", err)
	}
	return nil
}

func (db *DB) NodeKeyFor(ctx context.Context, purpose string) (*NodeKey, error) {
	var (
		k       NodeKey
		enabled int
		created string
	)
	err := db.QueryRowContext(ctx, `
		SELECT purpose, selector, algorithm, private_key, public_key, enabled, created_at
		FROM node_keys WHERE purpose = ?`, purpose).
		Scan(&k.Purpose, &k.Selector, &k.Algorithm, &k.PrivateKey, &k.PublicKey, &enabled, &created)
	k.Enabled = enabled != 0
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: read node key: %w", err)
	}
	if k.CreatedAt, err = parseTime(created); err != nil {
		return nil, err
	}
	return &k, nil
}

func (db *DB) SetNodeKeyEnabled(ctx context.Context, purpose string, enabled bool) error {
	return db.exec(ctx, `UPDATE node_keys SET enabled = ? WHERE purpose = ?`, boolToInt(enabled), purpose)
}

func (db *DB) DeleteNodeKey(ctx context.Context, purpose string) error {
	return db.exec(ctx, `DELETE FROM node_keys WHERE purpose = ?`, purpose)
}
