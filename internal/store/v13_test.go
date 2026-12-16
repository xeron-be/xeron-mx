package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestAVersion12DatabaseUpgradesWithDefaults(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "v12.db")
	raw, err := sql.Open("sqlite", path+"?_pragma=foreign_keys(ON)")
	if err != nil {
		t.Fatal(err)
	}
	for _, script := range []string{schemaSQL, schemaV2SQL, schemaV3SQL, schemaV4SQL, schemaV5SQL,
		schemaV6SQL, schemaV7SQL, schemaV8SQL, schemaV9SQL, schemaV10SQL, schemaV11SQL, schemaV12SQL} {
		if _, err := raw.ExecContext(ctx, script); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := raw.ExecContext(ctx, `PRAGMA user_version = 12`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.ExecContext(ctx, `
		INSERT INTO domains (name, primary_host, primary_port, primary_tls, retention_hours, enabled, created_at, updated_at)
		VALUES ('old.example', 'mail.old.example', 25, 'opportunistic', 168, 1, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	raw.Close()

	db, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("upgrade from v12: %v", err)
	}
	defer db.Close()
	d, err := db.DomainByName(ctx, "old.example")
	if err != nil {
		t.Fatal(err)
	}
	if d.AcceptMode != AcceptAlways || d.VerifyRecipients || len(d.FallbackHosts) != 0 ||
		d.ProbeInterval != nil || d.MXHostname != "" || len(d.ReportTo) != 0 {
		t.Fatalf("an upgraded domain changed behaviour: %+v", d)
	}
	if hosts := d.Hosts(); len(hosts) != 1 || hosts[0] != "mail.old.example" {
		t.Fatalf("hosts = %v", hosts)
	}
}

func TestNewDomainFieldsRoundTrip(t *testing.T) {
	db := newDB(t)
	ctx := context.Background()
	probe := 300
	id, err := db.CreateDomain(ctx, &Domain{
		Name: "multi.test", PrimaryHost: "mx1.multi.test", PrimaryPort: 25, PrimaryTLS: "starttls",
		RetentionHours: 24, Enabled: true,
		FallbackHosts: []string{"mx2.multi.test", " ", "mx3.multi.test"},
		ProbeInterval: &probe, AcceptMode: AcceptOutage, VerifyRecipients: true,
		MXHostname: "MX.Reseller.Example.", ReportTo: []string{"ops@multi.test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	d, err := db.DomainByID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if got := d.Hosts(); len(got) != 3 || got[1] != "mx2.multi.test" || got[2] != "mx3.multi.test" {
		t.Fatalf("hosts = %v", got)
	}
	if d.ProbeInterval == nil || *d.ProbeInterval != 300 || d.AcceptMode != AcceptOutage ||
		!d.VerifyRecipients || d.MXHostname != "mx.reseller.example" || d.ReportTo[0] != "ops@multi.test" {
		t.Fatalf("round trip lost a field: %+v", d)
	}

	d.FallbackHosts = nil
	d.ProbeInterval = nil
	d.AcceptMode = "anything else"
	d.VerifyRecipients = false
	if err := db.UpdateDomain(ctx, d); err != nil {
		t.Fatal(err)
	}
	d, _ = db.DomainByID(ctx, id)
	if len(d.FallbackHosts) != 0 || d.ProbeInterval != nil || d.AcceptMode != AcceptAlways || d.VerifyRecipients {
		t.Fatalf("update did not clear: %+v", d)
	}
}

func TestProbeFlipsOpenAndCloseOutages(t *testing.T) {
	db := newDB(t)
	ctx := context.Background()
	id := newDomain(t, db, "out.test")
	start := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	db.RecordProbe(ctx, id, true, "", 2, 1, start)
	for i := 1; i <= 3; i++ {
		db.RecordProbe(ctx, id, false, "connection refused", 2, 1, start.Add(time.Duration(i)*time.Minute))
	}
	list, err := db.ListOutages(ctx, id, start.Add(-time.Hour), 10)
	if err != nil || len(list) != 1 {
		t.Fatalf("outages = %v, %v", list, err)
	}
	if list[0].EndedAt != nil || !list[0].StartedAt.Equal(start.Add(time.Minute)) || list[0].Error != "connection refused" {
		t.Fatalf("open outage = %+v", list[0])
	}

	inside := start.Add(5 * time.Minute)
	for i, status := range []string{"delivered", "queued", "failed"} {
		enqueueAt(t, db, id, []string{"a", "b", "c"}[i], inside)
		if status != "queued" {
			db.ExecContext(ctx, `UPDATE queue SET status = ? WHERE id = ?`, status, []string{"a", "b", "c"}[i])
		}
	}
	enqueueAt(t, db, id, "before", start.Add(-time.Hour))

	end := start.Add(32 * time.Minute)
	flipped, up, _ := db.RecordProbe(ctx, id, true, "", 2, 1, end)
	if !flipped || !up {
		t.Fatal("the primary did not come back")
	}
	waiting, err := db.OutagesAwaitingReport(ctx)
	if err != nil || len(waiting) != 1 || waiting[0].Duration(time.Now()) != 31*time.Minute {
		t.Fatalf("awaiting report = %v, %v", waiting, err)
	}
	stats, err := db.OutageMessages(ctx, id, waiting[0].StartedAt, *waiting[0].EndedAt)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Held != 3 || stats.Delivered != 1 || stats.Pending != 1 || stats.Failed != 1 {
		t.Fatalf("stats = %+v", stats)
	}
	if err := db.MarkOutageReported(ctx, waiting[0].ID, end); err != nil {
		t.Fatal(err)
	}
	if waiting, _ := db.OutagesAwaitingReport(ctx); len(waiting) != 0 {
		t.Fatal("a reported outage is reported again")
	}

	a, err := db.AvailabilityFor(ctx, id, 10*time.Hour, start.Add(10*time.Hour-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if a.Outages != 1 || a.Downtime != 31*time.Minute || a.Percent < 94.8 || a.Percent > 94.9 {
		t.Fatalf("availability = %+v", a)
	}

	db.RecordProbe(ctx, id, false, "down again", 1, 1, end.Add(time.Hour))
	db.RecordProbe(ctx, id, false, "still down", 1, 1, end.Add(2*time.Hour))
	list, _ = db.ListOutages(ctx, id, start, 10)
	if len(list) != 2 || list[0].EndedAt != nil {
		t.Fatalf("a second outage should be open: %+v", list)
	}
	a, _ = db.AvailabilityFor(ctx, id, 24*time.Hour, end.Add(3*time.Hour))
	if a.Outages != 2 || a.Downtime != 31*time.Minute+2*time.Hour {
		t.Fatalf("an open outage counts until now: %+v", a)
	}
}

func enqueueAt(t *testing.T, db *DB, domainID int64, id string, at time.Time) {
	t.Helper()
	err := db.Enqueue(context.Background(), &Message{
		ID: id, DomainID: domainID, EnvelopeFrom: "s@example.net", EnvelopeTo: []string{"r@out.test"},
		SizeBytes: 10, ReceivedAt: at, ExpiresAt: at.Add(time.Hour), NextRetryAt: at,
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRecipientChecksAndSources(t *testing.T) {
	db := newDB(t)
	ctx := context.Background()
	id := newDomain(t, db, "rc.test")
	now := time.Now().UTC()

	if _, err := db.RecipientCheckFor(ctx, id, "a@rc.test"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown address: %v", err)
	}
	db.RecordRecipientCheck(ctx, id, " A@RC.test ", true, now.Add(-48*time.Hour))
	db.RecordRecipientCheck(ctx, id, "b@rc.test", false, now.Add(-2*time.Hour))
	db.RecordRecipientCheck(ctx, id, "c@rc.test", false, now)
	c, err := db.RecipientCheckFor(ctx, id, "a@rc.test")
	if err != nil || !c.Valid {
		t.Fatalf("check = %+v, %v", c, err)
	}
	valid, invalid, _ := db.CountRecipientChecks(ctx, id)
	if valid != 1 || invalid != 2 {
		t.Fatalf("counts = %d/%d", valid, invalid)
	}
	n, err := db.PurgeRecipientChecks(ctx, now.Add(-24*time.Hour), now.Add(-time.Hour))
	if err != nil || n != 2 {
		t.Fatalf("purged %d, %v", n, err)
	}

	if err := db.SaveRecipientSource(ctx, &RecipientSource{
		DomainID: id, Provider: SourceMailcow, URL: " https://mail.rc.test ", Secret: []byte("sealed"),
	}); err != nil {
		t.Fatal(err)
	}
	db.RecordRecipientSync(ctx, id, now, 42, "")
	db.RecordRecipientSync(ctx, id, now, 0, "boom")
	src, err := db.RecipientSourceFor(ctx, id)
	if err != nil || src.URL != "https://mail.rc.test" || src.LastCount != 42 || src.LastError != "boom" {
		t.Fatalf("source = %+v, %v", src, err)
	}
	all, _ := db.ListRecipientSources(ctx)
	if len(all) != 1 {
		t.Fatalf("sources = %d", len(all))
	}
	if err := db.DeleteRecipientSource(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RecipientSourceFor(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatal("source survived its deletion")
	}
}

func TestWebAuthnCredentialsAndNodeKeys(t *testing.T) {
	db := newDB(t)
	ctx := context.Background()
	uid, err := db.CreateUser(ctx, "a@x.test", "hash", "admin")
	if err != nil {
		t.Fatal(err)
	}
	id, err := db.AddWebAuthnCredential(ctx, &WebAuthnCredential{
		UserID: uid, CredentialID: []byte{1, 2, 3}, PublicKey: []byte{9}, SignCount: 4, Name: "key",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.AddWebAuthnCredential(ctx, &WebAuthnCredential{
		UserID: uid, CredentialID: []byte{1, 2, 3}, PublicKey: []byte{9},
	}); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate credential: %v", err)
	}
	if err := db.TouchWebAuthnCredential(ctx, id, 9, time.Now()); err != nil {
		t.Fatal(err)
	}
	list, _ := db.WebAuthnCredentialsFor(ctx, uid)
	if len(list) != 1 || list[0].SignCount != 9 || list[0].LastUsedAt == nil {
		t.Fatalf("credentials = %+v", list)
	}
	if err := db.DeleteWebAuthnCredential(ctx, uid+1, id); !errors.Is(err, ErrNotFound) {
		t.Fatal("deleted another user's credential")
	}
	if n, _ := db.CountWebAuthnCredentials(ctx, uid); n != 1 {
		t.Fatal("count")
	}
	db.DeleteWebAuthnCredentials(ctx, uid)
	if n, _ := db.CountWebAuthnCredentials(ctx, uid); n != 0 {
		t.Fatal("credentials survived")
	}

	if _, err := db.NodeKeyFor(ctx, NodeKeyARC); !errors.Is(err, ErrNotFound) {
		t.Fatal("node key before creation")
	}
	db.SaveNodeKey(ctx, &NodeKey{Purpose: NodeKeyARC, Selector: "a1", Algorithm: "rsa", PrivateKey: []byte{1}, PublicKey: "p"})
	db.SaveNodeKey(ctx, &NodeKey{Purpose: NodeKeyARC, Selector: "a2", Algorithm: "ed25519", PrivateKey: []byte{2}, PublicKey: "q"})
	k, err := db.NodeKeyFor(ctx, NodeKeyARC)
	if err != nil || k.Selector != "a2" || k.Algorithm != "ed25519" {
		t.Fatalf("node key = %+v, %v", k, err)
	}
}

func TestSearchAndCountMessages(t *testing.T) {
	db := newDB(t)
	ctx := context.Background()
	id := newDomain(t, db, "s.test")
	other := newDomain(t, db, "other.test")
	now := time.Now().UTC()
	for _, m := range []*Message{
		{ID: "m1", DomainID: id, EnvelopeFrom: "alice@example.net", EnvelopeTo: []string{"bob@s.test"}, Subject: "Invoice 100%"},
		{ID: "m2", DomainID: id, EnvelopeFrom: "carol@example.net", EnvelopeTo: []string{"dave@s.test"}, Subject: "Hello"},
		{ID: "m3", DomainID: other, EnvelopeFrom: "alice@example.net", EnvelopeTo: []string{"x@other.test"}, Subject: "x_y"},
	} {
		m.SizeBytes, m.ReceivedAt, m.ExpiresAt, m.NextRetryAt = 1, now, now.Add(time.Hour), now
		if err := db.Enqueue(ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		f    ListFilter
		want int64
	}{
		{ListFilter{Search: "ALICE"}, 2},
		{ListFilter{Search: "alice", DomainID: id}, 1},
		{ListFilter{Search: "dave@"}, 1},
		{ListFilter{Search: "100%"}, 1},
		{ListFilter{Search: "%"}, 1},
		{ListFilter{Search: "_"}, 1},
		{ListFilter{Search: "m2"}, 1},
		{ListFilter{Search: "alice", DomainIDs: []int64{}}, 0},
		{ListFilter{}, 3},
	}
	for _, c := range cases {
		n, err := db.CountMessages(ctx, c.f)
		if err != nil || n != c.want {
			t.Errorf("count %+v = %d, %v; want %d", c.f, n, err, c.want)
		}
		list, _ := db.ListMessages(ctx, c.f)
		if int64(len(list)) != c.want {
			t.Errorf("list %+v = %d; want %d", c.f, len(list), c.want)
		}
	}
	ids, err := db.MatchingMessageIDs(ctx, ListFilter{Search: "alice"}, 1)
	if err != nil || len(ids) != 1 {
		t.Fatalf("ids = %v, %v", ids, err)
	}
}

func TestAnOutageStartsAtTheFirstFailedProbe(t *testing.T) {
	db := newDB(t)
	ctx := context.Background()
	id := newDomain(t, db, "early.test")
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	db.RecordProbe(ctx, id, true, "", 3, 1, t0)
	db.RecordProbe(ctx, id, false, "timeout", 3, 1, t0.Add(time.Minute))
	db.RecordProbe(ctx, id, true, "", 3, 1, t0.Add(2*time.Minute))
	for i := 3; i <= 5; i++ {
		db.RecordProbe(ctx, id, false, "timeout", 3, 1, t0.Add(time.Duration(i)*time.Minute))
	}
	list, _ := db.ListOutages(ctx, id, t0, 10)
	if len(list) != 1 || !list[0].StartedAt.Equal(t0.Add(3*time.Minute)) {
		t.Fatalf("outage = %+v; it must start at the first failure of the streak that took the primary down", list)
	}
}
