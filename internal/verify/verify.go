package verify

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/emersion/go-smtp"

	"github.com/xeron-be/xeron-mx/internal/config"
	"github.com/xeron-be/xeron-mx/internal/metrics"
	"github.com/xeron-be/xeron-mx/internal/smtpclient"
	"github.com/xeron-be/xeron-mx/internal/store"
)

type Verdict int

const (
	Accept Verdict = iota
	Reject
	TempFail
)

func (v Verdict) String() string {
	switch v {
	case Reject:
		return "reject"
	case TempFail:
		return "tempfail"
	}
	return "accept"
}

type Observer interface {
	Observe(ctx context.Context, d *store.Domain)
}

type DialFunc func(ctx context.Context, d *store.Domain, helo string) (*smtp.Client, error)

type Verifier struct {
	cfg   config.RecipientVerificationConfig
	db    *store.DB
	log   *slog.Logger
	count *metrics.Counters

	observer Observer
	dial     DialFunc
	now      func() time.Time

	mu      sync.Mutex
	windows map[int64]*window
}

type window struct {
	start time.Time
	n     int
}

func New(cfg config.RecipientVerificationConfig, allowPrivate bool, db *store.DB, log *slog.Logger, count *metrics.Counters) *Verifier {
	if count == nil {
		count = &metrics.Counters{}
	}
	return &Verifier{
		cfg: cfg, db: db, log: log, count: count, now: time.Now,
		windows: map[int64]*window{},
		dial: func(ctx context.Context, d *store.Domain, helo string) (*smtp.Client, error) {
			return smtpclient.Dial(ctx, d, helo, smtpclient.PublicOnly(!allowPrivate))
		},
	}
}

func (v *Verifier) SetObserver(o Observer) { v.observer = o }

func (v *Verifier) SetDial(f DialFunc) { v.dial = f }

func (v *Verifier) Check(ctx context.Context, d *store.Domain, addr string, primaryUp bool) Verdict {
	now := v.now().UTC()
	cached, err := v.db.RecipientCheckFor(ctx, d.ID, addr)
	switch {
	case err == nil && !cached.Valid && now.Sub(cached.CheckedAt) < v.cfg.InvalidTTL:
		return Reject
	case err == nil && cached.Valid && (now.Sub(cached.CheckedAt) < v.cfg.ValidTTL || !primaryUp):
		return Accept
	case err != nil && !errors.Is(err, store.ErrNotFound):
		v.log.Warn("recipient check cache unreadable, accepting", "domain", d.Name, "error", err)
		return Accept
	}
	if !primaryUp {
		return Accept
	}
	if !v.allow(d.ID, now) {
		v.count.RecipientCheckLimit.Add(1)
		return TempFail
	}

	v.count.RecipientChecks.Add(1)
	valid, known := v.callout(ctx, d, addr)
	if !known {
		return Accept
	}
	if err := v.db.RecordRecipientCheck(ctx, d.ID, addr, valid, now); err != nil {
		v.log.Warn("recipient check not cached", "domain", d.Name, "error", err)
	}
	if !valid {
		v.count.RecipientsUnknown.Add(1)
		return Reject
	}
	return Accept
}

func (v *Verifier) allow(domainID int64, now time.Time) bool {
	if v.cfg.MaxPerMinute <= 0 {
		return true
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	w := v.windows[domainID]
	if w == nil || now.Sub(w.start) >= time.Minute {
		w = &window{start: now}
		v.windows[domainID] = w
	}
	if w.n >= v.cfg.MaxPerMinute {
		return false
	}
	w.n++
	return true
}

func (v *Verifier) callout(ctx context.Context, d *store.Domain, addr string) (valid, known bool) {
	ctx, cancel := context.WithTimeout(ctx, v.cfg.Timeout)
	defer cancel()

	client, err := v.dial(ctx, d, smtpclient.HelloName(d))
	if err != nil {
		v.log.Debug("recipient callout: primary unreachable, accepting", "domain", d.Name, "error", err)
		return false, false
	}
	defer client.Close()
	if v.observer != nil {
		v.observer.Observe(ctx, d)
	}

	if err := client.Mail("", nil); err != nil {
		v.log.Warn("recipient callout: the primary refuses the null sender, cannot verify",
			"domain", d.Name, "error", err)
		return false, false
	}
	err = client.Rcpt(addr, nil)
	_ = client.Reset()
	_ = client.Quit()

	if err == nil {
		return true, true
	}
	var reply *smtp.SMTPError
	if errors.As(err, &reply) && UnknownUser(reply) {
		return false, true
	}
	v.log.Debug("recipient callout: no definite answer, accepting", "domain", d.Name, "error", err)
	return false, false
}

func UnknownUser(reply *smtp.SMTPError) bool {
	if reply.Code < 500 || reply.Code > 599 {
		return false
	}
	ec := reply.EnhancedCode
	if ec[0] == 5 && ec[1] == 1 {
		return ec[2] == 1 || ec[2] == 0 || ec[2] == 6 || ec[2] == 10
	}
	if ec != smtp.NoEnhancedCode && ec != (smtp.EnhancedCode{}) {
		return false
	}
	return reply.Code == 550 || reply.Code == 551 || reply.Code == 553
}

func (v *Verifier) Run(ctx context.Context) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			v.Purge(ctx)
		}
	}
}

func (v *Verifier) Purge(ctx context.Context) {
	now := v.now().UTC()
	keepValid := 4 * v.cfg.ValidTTL
	if keepValid < 30*24*time.Hour {
		keepValid = 30 * 24 * time.Hour
	}
	if n, err := v.db.PurgeRecipientChecks(ctx, now.Add(-keepValid), now.Add(-v.cfg.InvalidTTL)); err != nil {
		v.log.Warn("recipient check purge failed", "error", err)
	} else if n > 0 {
		v.log.Debug("old recipient checks purged", "rows", n)
	}
}
