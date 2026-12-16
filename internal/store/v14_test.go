package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func v14Domain(t *testing.T, db *DB, name string) int64 {
	t.Helper()
	id, err := db.CreateDomain(context.Background(), &Domain{
		Name: name, PrimaryHost: "mail." + name, PrimaryPort: 25, PrimaryTLS: "opportunistic",
		RetentionHours: 24, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func v14Message(id string, domainID int64, to string, at time.Time) *Message {
	return &Message{
		ID: id, DomainID: domainID, EnvelopeFrom: "sender@far.example", EnvelopeTo: []string{to},
		Subject: "hello", SizeBytes: 1000, ReceivedAt: at, ExpiresAt: at.Add(24 * time.Hour),
		NextRetryAt: at, Direction: DirectionInbound,
	}
}

func TestAVersion13DatabaseUpgradesToVersion14(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "v13.db")
	raw, err := sql.Open("sqlite", path+"?_pragma=foreign_keys(ON)")
	if err != nil {
		t.Fatal(err)
	}
	for _, script := range []string{schemaSQL, schemaV2SQL, schemaV3SQL, schemaV4SQL, schemaV5SQL,
		schemaV6SQL, schemaV7SQL, schemaV8SQL, schemaV9SQL, schemaV10SQL, schemaV11SQL, schemaV12SQL, schemaV13SQL} {
		if _, err := raw.ExecContext(ctx, script); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := raw.ExecContext(ctx, `PRAGMA user_version = 13`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.ExecContext(ctx, `
		INSERT INTO domains (name, primary_host, primary_port, primary_tls, retention_hours, enabled, created_at, updated_at)
		VALUES ('old.example', 'mail.old.example', 25, 'opportunistic', 168, 1, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.ExecContext(ctx, `
		INSERT INTO queue (id, domain_id, envelope_from, envelope_to, subject, size_bytes, received_at, expires_at,
		                   status, attempts, next_retry_at)
		VALUES ('m1', 1, 'a@b.example', '["x@old.example"]', 's', 10, '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z',
		        'queued', 0, '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	raw.Close()

	db, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("upgrade from v13: %v", err)
	}
	defer db.Close()
	node, err := db.ReplicaNodeOf(ctx, "m1")
	if err != nil || node != "" {
		t.Fatalf("existing mail has replica node %q, %v", node, err)
	}
	if _, err := db.StatusPageFor(ctx, 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an upgraded domain has a status page: %v", err)
	}
	if on, err := db.EmergencyEnabled(ctx, 1); err != nil || on {
		t.Fatalf("an upgraded domain has emergency access on: %v %v", on, err)
	}
}

func TestUsageIsCountedWhereMailChangesState(t *testing.T) {
	db := newDB(t)
	ctx := context.Background()
	d := v14Domain(t, db, "usage.test")
	day := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)

	for _, id := range []string{"u1", "u2", "u3", "u4"} {
		if err := db.Enqueue(ctx, v14Message(id, d, "a@usage.test", day)); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Enqueue(ctx, &Message{ID: "out1", DomainID: d, EnvelopeFrom: "me@usage.test",
		EnvelopeTo: []string{"x@far.example"}, SizeBytes: 50, ReceivedAt: day, ExpiresAt: day.Add(time.Hour),
		NextRetryAt: day, Direction: DirectionOutbound}); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkDelivered(ctx, "u1", day.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkFailed(ctx, "u2", "550 no"); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkDelivered(ctx, "out1", day.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExpireOverdue(ctx, day.Add(48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkDelivered(ctx, "missing", day); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delivering an unknown message: %v", err)
	}

	rows, err := db.Usage(ctx, nil, day.Add(-24*time.Hour), time.Now().Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var total UsageDay
	for _, r := range rows {
		total.Add(r)
	}
	if total.Received != 4 || total.ReceivedBytes != 4000 || total.Delivered != 1 || total.Sent != 1 {
		t.Fatalf("usage = %+v", total)
	}
	if total.Expired != 2 {
		t.Fatalf("expired = %d, want the two messages still queued", total.Expired)
	}
	if total.Failed != 1 || total.PeakHeld != 4 {
		t.Fatalf("failed = %d, peak = %d", total.Failed, total.PeakHeld)
	}
	if rows[0].Day != "2026-12-10" {
		t.Fatalf("first day = %s", rows[0].Day)
	}

	if scoped, err := db.Usage(ctx, []int64{}, day, day); err != nil || len(scoped) != 0 {
		t.Fatalf("an empty domain list sees usage: %v %v", scoped, err)
	}
}

func TestOutageSecondsAreSplitAcrossDays(t *testing.T) {
	db := newDB(t)
	ctx := context.Background()
	d := v14Domain(t, db, "split.test")
	start := time.Date(2026, 12, 10, 23, 0, 0, 0, time.UTC)
	if _, err := db.ExecContext(ctx, `INSERT INTO outages (domain_id, started_at, ended_at) VALUES (?, ?, ?)`,
		d, formatTime(start), formatTime(start.Add(3*time.Hour))); err != nil {
		t.Fatal(err)
	}
	got, err := db.OutageSecondsByDay(ctx, d, start.Add(-48*time.Hour), start.Add(48*time.Hour), start.Add(72*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if got["2026-12-10"] != 3600 || got["2026-12-11"] != 7200 || len(got) != 2 {
		t.Fatalf("outage seconds = %v", got)
	}
}

func TestStatusPageAndFlushTokenRoundTrip(t *testing.T) {
	db := newDB(t)
	ctx := context.Background()
	d := v14Domain(t, db, "page.test")

	if err := db.SaveStatusPage(ctx, &StatusPage{DomainID: d, Token: "tok1", Title: "Acme mail", ShowCounts: true}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveStatusPage(ctx, &StatusPage{DomainID: d, Token: "tok2", Title: "Acme", ShowCounts: false}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.StatusPageByToken(ctx, "tok1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an old status token still works: %v", err)
	}
	p, err := db.StatusPageByToken(ctx, "tok2")
	if err != nil || p.DomainID != d || p.Title != "Acme" || p.ShowCounts {
		t.Fatalf("status page = %+v, %v", p, err)
	}

	if err := db.SaveFlushToken(ctx, d, "hash1", "xfl_abcd"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.UseFlushToken(ctx, "nope", time.Now()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unknown flush token: %v", err)
	}
	got, err := db.UseFlushToken(ctx, "hash1", time.Now())
	if err != nil || got != d {
		t.Fatalf("flush token domain = %d, %v", got, err)
	}
	ft, err := db.FlushTokenFor(ctx, d)
	if err != nil || ft.LastUsedAt == nil || ft.Prefix != "xfl_abcd" {
		t.Fatalf("flush token = %+v, %v", ft, err)
	}
	if err := db.DeleteDomain(ctx, d); err != nil {
		t.Fatal(err)
	}
	if _, err := db.UseFlushToken(ctx, "hash1", time.Now()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a deleted domain's flush token still works: %v", err)
	}
}

func TestEmergencyLinksAreScopedAndRevokedWhenAccessIsTurnedOff(t *testing.T) {
	db := newDB(t)
	ctx := context.Background()
	d := v14Domain(t, db, "sos.test")
	now := time.Now().UTC()

	if err := db.SetEmergencyEnabled(ctx, d, true, "admin@x"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetEmergencyEnabled(ctx, d, true, "admin@x"); err != nil {
		t.Fatalf("enabling twice: %v", err)
	}
	id, err := db.CreateEmergencyLink(ctx, &EmergencyLink{DomainID: d, Recipient: "ceo@sos.test",
		CreatedBy: "admin@x", ExpiresAt: now.Add(time.Hour)}, "h1")
	if err != nil {
		t.Fatal(err)
	}
	l, err := db.EmergencyLinkByHash(ctx, "h1")
	if err != nil || l.ID != id || !l.Active(now) {
		t.Fatalf("link = %+v, %v", l, err)
	}
	if err := db.TouchEmergencyLink(ctx, id, now); err != nil {
		t.Fatal(err)
	}

	for i, m := range []*Message{
		v14Message("e1", d, "ceo@sos.test", now),
		v14Message("e2", d, "other@sos.test", now),
		v14Message("e3", d, "CEO@sos.test", now),
	} {
		if err := db.Enqueue(ctx, m); err != nil {
			t.Fatal(i, err)
		}
	}
	if err := db.Quarantine(ctx, "e3", "spam"); err != nil {
		t.Fatal(err)
	}
	held, err := db.HeldFor(ctx, d, "Ceo@Sos.Test", 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(held) != 1 || held[0].ID != "e1" {
		t.Fatalf("held for the recipient = %d messages", len(held))
	}

	if err := db.SetEmergencyEnabled(ctx, d, false, ""); err != nil {
		t.Fatal(err)
	}
	l, _ = db.EmergencyLinkByHash(ctx, "h1")
	if l.Active(now) || l.Views != 1 {
		t.Fatalf("turning access off left the link usable: %+v", l)
	}
	if err := db.RevokeEmergencyLink(ctx, d, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoking an already revoked link: %v", err)
	}
}

func TestReplicasArePromotedOnceAndHandedBack(t *testing.T) {
	db := newDB(t)
	ctx := context.Background()
	d := v14Domain(t, db, "rep.test")
	now := time.Now().UTC()

	r := &Replica{ID: "r1", OriginNode: "node-a", DomainName: "REP.test",
		Envelope:  ReplicaEnvelope{From: "a@far.example", To: []string{"b@rep.test"}, Subject: "hi"},
		SizeBytes: 42, ReceivedAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := db.SaveReplica(ctx, r); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveReplica(ctx, &Replica{ID: "r2", OriginNode: "node-a", DomainName: "gone.test",
		SizeBytes: 1, ReceivedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	origins, err := db.ReplicaOrigins(ctx)
	if err != nil || len(origins) != 1 || origins[0].Messages != 2 || origins[0].Bytes != 43 {
		t.Fatalf("origins = %+v, %v", origins, err)
	}

	list, err := db.ReplicasFrom(ctx, "node-a", 10)
	if err != nil || len(list) != 2 {
		t.Fatalf("replicas = %v, %v", list, err)
	}
	m, err := db.PromoteReplica(ctx, list[0], now)
	if err != nil {
		t.Fatal(err)
	}
	if m.DomainID != d || m.EnvelopeTo[0] != "b@rep.test" {
		t.Fatalf("promoted = %+v", m)
	}
	if _, err := db.PromoteReplica(ctx, list[1], now); !errors.Is(err, ErrReplicaDomainUnknown) {
		t.Fatalf("promoting for an unknown domain: %v", err)
	}
	if _, err := db.PromoteReplica(ctx, list[0], now); err != nil {
		t.Fatalf("promoting twice must be harmless: %v", err)
	}
	ids, err := db.PromotedFrom(ctx, "node-a", 10)
	if err != nil || len(ids) != 1 || ids[0] != "r1" {
		t.Fatalf("promoted ids = %v, %v", ids, err)
	}

	rows, _ := db.Usage(ctx, nil, now.Add(-time.Hour), now.Add(time.Hour))
	for _, u := range rows {
		if u.Received != 0 {
			t.Fatalf("a promoted replica was counted as newly received: %+v", u)
		}
	}

	if err := db.Enqueue(ctx, v14Message("mine", d, "b@rep.test", now)); err != nil {
		t.Fatal(err)
	}
	if err := db.SetReplicaNode(ctx, "mine", "node-b"); err != nil {
		t.Fatal(err)
	}
	stats, err := db.ReplicationStats(ctx)
	if err != nil || stats.Replicated != 1 || stats.Unreplicated != 1 {
		t.Fatalf("stats = %+v, %v", stats, err)
	}
	held, err := db.StillHeld(ctx, []string{"mine", "r1", "nothing"})
	if err != nil || len(held) != 2 {
		t.Fatalf("still held = %v, %v", held, err)
	}
	gone, err := db.HandOver(ctx, []string{"mine"}, "node-b", false)
	if err != nil || len(gone) != 1 {
		t.Fatalf("handed over = %v, %v", gone, err)
	}
	if held, _ := db.StillHeld(ctx, []string{"mine"}); len(held) != 0 {
		t.Fatal("a handed-over message is still held")
	}
}
