package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/xeron-be/xeron-mx/internal/store"
)

func TestCLIUsageAndFlush(t *testing.T) {
	env := setupTestEnv(t)
	t.Setenv("AppData", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	base := []string{"--url", env.ts.URL, "--token", env.token}
	ctx := context.Background()

	if _, _, err := runArgs(t, append(base, "domains", "add", "use.example", "mx1.use.example")...); err != nil {
		t.Fatal(err)
	}
	d, err := env.db.DomainByName(ctx, "use.example")
	if err != nil {
		t.Fatal(err)
	}
	id := itoa(d.ID)
	now := time.Now().UTC()
	for _, mid := range []string{"u-1", "u-2"} {
		if err := env.db.Enqueue(ctx, &store.Message{ID: mid, DomainID: d.ID, EnvelopeFrom: "a@far.example",
			EnvelopeTo: []string{"b@use.example"}, SizeBytes: 2048, ReceivedAt: now, ExpiresAt: now.Add(time.Hour),
			NextRetryAt: now, Direction: store.DirectionInbound}); err != nil {
			t.Fatal(err)
		}
	}
	env.db.MarkDelivered(ctx, "u-1", now)

	out, _, err := runArgs(t, append(base, "usage", "--days", "7")...)
	if err != nil || !strings.Contains(out, "use.example") || !strings.Contains(out, "4.0 KiB") {
		t.Fatalf("usage: %v %s", err, out)
	}
	out, _, err = runArgs(t, append(base, "usage", "--csv")...)
	if err != nil || !strings.HasPrefix(out, "domain,day,received") || !strings.Contains(out, "use.example,"+now.Format("2006-01-02")+",2,4096,1") {
		t.Fatalf("usage csv: %v %s", err, out)
	}

	out, _, err = runArgs(t, append(base, "domains", "flush-url", id)...)
	if err != nil || !strings.Contains(out, "No flush URL") {
		t.Fatalf("flush-url: %v %s", err, out)
	}
	out, _, err = runArgs(t, append(base, "domains", "flush-url", id, "--new")...)
	if err != nil || !strings.Contains(out, "/flush/xfl_") {
		t.Fatalf("flush-url --new: %v %s", err, out)
	}
	out, _, err = runArgs(t, append(base, "domains", "flush-url", id)...)
	if err != nil || !strings.Contains(out, "A flush URL exists (xfl_") || strings.Contains(out, "/flush/") {
		t.Fatalf("flush-url again: %v %s", err, out)
	}

	_, errOut, err := runArgs(t, append(base, "domains", "flush", id)...)
	if err != nil || !strings.Contains(errOut, "still does not answer") {
		t.Fatalf("flush with the primary down: %v %s", err, errOut)
	}
	env.db.RecordProbe(ctx, d.ID, true, "", 1, 1, time.Now())
	out, _, err = runArgs(t, append(base, "domains", "flush", id)...)
	if err != nil || !strings.Contains(out, "is up") {
		t.Fatalf("flush with the primary up: %v %s", err, out)
	}
}
