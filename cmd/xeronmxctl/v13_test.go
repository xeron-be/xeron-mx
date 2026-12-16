package main

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/xeron-be/xeron-mx/internal/store"
)

func TestCLIDomainSettingsOutagesAndBulk(t *testing.T) {
	env := setupTestEnv(t)
	t.Setenv("AppData", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	base := []string{"--url", env.ts.URL, "--token", env.token}
	ctx := context.Background()

	out, _, err := runArgs(t, append(base, "domains", "add", "cli.example", "mx1.cli.example",
		"--fallback", "mx2.cli.example, mx3.cli.example:2525", "--accept-mode", "outage", "--verify-recipients")...)
	if err != nil || !strings.Contains(out, "Added cli.example") {
		t.Fatalf("add: %v %s", err, out)
	}
	d, err := env.db.DomainByName(ctx, "cli.example")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.FallbackHosts) != 2 || d.AcceptMode != store.AcceptOutage || !d.VerifyRecipients {
		t.Fatalf("add did not carry the flags: %+v", d)
	}
	id := itoa(d.ID)

	out, _, err = runArgs(t, append(base, "domains", "set", id, "--accept-mode", "always", "--probe-interval", "300",
		"--mx-hostname", "mx.white.example")...)
	if err != nil || !strings.Contains(out, "accept mode         always") || !strings.Contains(out, "mx.white.example") {
		t.Fatalf("set: %v %s", err, out)
	}
	d, _ = env.db.DomainByID(ctx, d.ID)
	if d.AcceptMode != store.AcceptAlways || *d.ProbeInterval != 300 || !d.VerifyRecipients || len(d.FallbackHosts) != 2 {
		t.Fatalf("set changed what it was not asked to: %+v", d)
	}
	if _, _, err := runArgs(t, append(base, "domains", "set", id)...); err == nil {
		t.Fatal("set without flags must refuse")
	}

	start := time.Now().UTC().Add(-3 * time.Hour)
	env.db.RecordProbe(ctx, d.ID, false, "connection refused", 1, 1, start)
	env.db.RecordProbe(ctx, d.ID, true, "", 1, 1, start.Add(90*time.Minute))
	out, _, err = runArgs(t, append(base, "domains", "outages", id, "--days", "7")...)
	if err != nil || !strings.Contains(out, "1 outage(s), 1h30m0s down") || !strings.Contains(out, "connection refused") {
		t.Fatalf("outages: %v %s", err, out)
	}

	now := time.Now().UTC()
	for _, mid := range []string{"spam-1", "spam-2", "keep-1"} {
		from := "spammer@bad.example"
		if mid == "keep-1" {
			from = "friend@good.example"
		}
		env.db.Enqueue(ctx, &store.Message{ID: mid, DomainID: d.ID, EnvelopeFrom: from, EnvelopeTo: []string{"a@cli.example"},
			SizeBytes: 1, ReceivedAt: now, ExpiresAt: now.Add(time.Hour), NextRetryAt: now})
	}
	out, _, err = runArgs(t, append(base, "queue", "list", "--search", "bad.example")...)
	if err != nil || !strings.Contains(out, "2 shown of 2 matching") {
		t.Fatalf("search: %v %s", err, out)
	}
	if _, _, err := runArgs(t, append(base, "queue", "bulk", "rm")...); err == nil ||
		!strings.Contains(err.Error(), "whole queue") {
		t.Fatalf("an unfiltered bulk delete must be refused: %v", err)
	}
	out, _, err = runArgs(t, append(base, "queue", "bulk", "rm", "--search", "bad.example", "--dry-run")...)
	if err != nil || !strings.Contains(out, "Would rm 2 of 2") {
		t.Fatalf("dry run: %v %s", err, out)
	}
	out, _, err = runArgs(t, append(base, "queue", "bulk", "rm", "--search", "bad.example")...)
	if err != nil || !strings.Contains(out, "rm: 2 done") {
		t.Fatalf("bulk rm: %v %s", err, out)
	}
	if n, _ := env.db.CountMessages(ctx, store.ListFilter{}); n != 1 {
		t.Fatalf("%d messages left", n)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func TestCLIUsersAndARC(t *testing.T) {
	env := setupTestEnv(t)
	t.Setenv("AppData", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	base := []string{"--url", env.ts.URL, "--token", env.token}
	ctx := context.Background()

	uid, err := env.db.CreateUser(ctx, "locked@test.example", "hash", store.RoleOperator)
	if err != nil {
		t.Fatal(err)
	}
	env.db.AddWebAuthnCredential(ctx, &store.WebAuthnCredential{UserID: uid, CredentialID: []byte("k"), PublicKey: []byte{1}})

	out, _, err := runArgs(t, append(base, "users", "list")...)
	if err != nil || !strings.Contains(out, "locked@test.example") || !strings.Contains(out, "1 key(s)") {
		t.Fatalf("users list: %v %s", err, out)
	}
	out, _, err = runArgs(t, append(base, "users", "reset-totp", "LOCKED@test.example")...)
	if err != nil || !strings.Contains(out, "Second factor of locked@test.example reset") {
		t.Fatalf("reset-totp: %v %s", err, out)
	}
	if n, _ := env.db.CountWebAuthnCredentials(ctx, uid); n != 0 {
		t.Fatal("the key survived the reset")
	}
	if _, _, err := runArgs(t, append(base, "users", "reset-totp", "nobody@test.example")...); err == nil {
		t.Fatal("reset of an unknown account must fail")
	}

	out, _, err = runArgs(t, append(base, "arc")...)
	if err != nil || !strings.Contains(out, "set arc.domain") {
		t.Fatalf("arc show without a domain: %v %s", err, out)
	}
}

func TestCLIRecipientSource(t *testing.T) {
	env := setupTestEnv(t)
	t.Setenv("AppData", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	base := []string{"--url", env.ts.URL, "--token", env.token}
	ctx := context.Background()
	id, _ := env.db.CreateDomain(ctx, &store.Domain{Name: "src.example", PrimaryHost: "mail.src.example",
		PrimaryPort: 25, PrimaryTLS: "none", RetentionHours: 24, Enabled: true})
	sid := itoa(id)

	out, _, err := runArgs(t, append(base, "domains", "source", sid)...)
	if err != nil || !strings.Contains(out, "managed by hand") {
		t.Fatalf("show: %v %s", err, out)
	}
	t.Setenv("STALWART_TOKEN", "tok")
	out, _, err = runArgs(t, append(base, "domains", "source", sid, "--provider", "stalwart",
		"--url", "https://mail.src.example", "--secret-env", "STALWART_TOKEN")...)
	if err != nil || !strings.Contains(out, "provider    stalwart") || !strings.Contains(out, "secret      true") {
		t.Fatalf("set: %v %s", err, out)
	}
	if _, _, err := runArgs(t, append(base, "domains", "source", sid, "--provider", "url", "--url", "https://x.example",
		"--secret-env", "UNSET_VARIABLE_FOR_TEST")...); err == nil {
		t.Fatal("an unset --secret-env must fail")
	}
	out, _, err = runArgs(t, append(base, "domains", "source", sid, "--rm")...)
	if err != nil || !strings.Contains(out, "managed by hand") {
		t.Fatalf("rm: %v %s", err, out)
	}
}
