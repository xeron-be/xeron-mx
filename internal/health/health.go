package health

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/xeron-be/xeron-mx/internal/config"
	"github.com/xeron-be/xeron-mx/internal/metrics"
	"github.com/xeron-be/xeron-mx/internal/smtpclient"
	"github.com/xeron-be/xeron-mx/internal/store"
)

type Notifier interface {
	Notify(event string, payload map[string]any)
}

type Checker struct {
	cfg          config.HealthConfig
	allowPrivate bool
	db           *store.DB
	log          *slog.Logger
	notify       Notifier

	wake  chan<- int64
	count *metrics.Counters

	tick time.Duration
	now  func() time.Time

	mu       sync.Mutex
	inflight map[string]chan struct{}
}

func New(cfg config.HealthConfig, allowPrivate bool, db *store.DB, log *slog.Logger, notify Notifier, wake chan<- int64, count *metrics.Counters) *Checker {
	return &Checker{cfg: cfg, allowPrivate: allowPrivate, db: db, log: log, notify: notify, wake: wake, count: count,
		now: time.Now}
}

func (c *Checker) Run(ctx context.Context) {
	c.log.Info("health checker started",
		"interval", c.cfg.Interval,
		"idle_interval", c.idleInterval(),
		"failure_threshold", c.cfg.FailureThreshold,
		"success_threshold", c.cfg.SuccessThreshold)

	ticker := time.NewTicker(c.tickEvery())
	defer ticker.Stop()

	c.checkAll(ctx)
	for {
		select {
		case <-ctx.Done():
			c.log.Info("health checker stopped")
			return
		case <-ticker.C:
			c.checkDue(ctx)
		}
	}
}

func (c *Checker) tickEvery() time.Duration {
	if c.tick > 0 {
		return c.tick
	}
	t := c.cfg.Interval / 6
	if t < time.Second {
		t = time.Second
	}
	if t > 5*time.Second {
		t = 5 * time.Second
	}
	return t
}

func (c *Checker) idleInterval() time.Duration {
	if c.cfg.IdleInterval > c.cfg.Interval {
		return c.cfg.IdleInterval
	}
	return c.cfg.Interval
}

func (c *Checker) groups(ctx context.Context) ([]string, map[string][]*store.Domain, error) {
	domains, err := c.db.ListDomains(ctx)
	if err != nil {
		return nil, nil, err
	}
	var order []string
	groups := map[string][]*store.Domain{}
	for _, d := range domains {
		if !d.Enabled {
			continue
		}
		key := primaryKey(d)
		if _, seen := groups[key]; !seen {
			order = append(order, key)
		}
		groups[key] = append(groups[key], d)
	}
	return order, groups, nil
}

func (c *Checker) checkAll(ctx context.Context) {
	order, groups, err := c.groups(ctx)
	if err != nil {
		c.log.Error("health: list domains failed", "error", err)
		return
	}
	c.probeGroups(ctx, order, groups)
}

func (c *Checker) checkDue(ctx context.Context) {
	order, groups, err := c.groups(ctx)
	if err != nil {
		c.log.Error("health: list domains failed", "error", err)
		return
	}
	pending, err := c.db.PendingInboundByDomain(ctx)
	if err != nil {
		c.log.Error("health: count pending mail failed", "error", err)
		pending = nil
	}
	now := c.now()
	var due []string
	for _, key := range order {
		if c.groupDue(ctx, groups[key], pending, now) {
			due = append(due, key)
		}
	}
	c.probeGroups(ctx, due, groups)
}

func (c *Checker) groupDue(ctx context.Context, sharing []*store.Domain, pending map[int64]int64, now time.Time) bool {
	interval := time.Duration(0)
	var oldest *time.Time
	for _, d := range sharing {
		st, err := c.db.PrimaryStatusFor(ctx, d.ID)
		if err != nil || st.LastCheck == nil {
			return true
		}
		if oldest == nil || st.LastCheck.Before(*oldest) {
			oldest = st.LastCheck
		}
		want := c.IntervalFor(d, st, pending == nil || pending[d.ID] > 0)
		if interval == 0 || want < interval {
			interval = want
		}
	}
	return oldest == nil || !now.Before(oldest.Add(interval))
}

func (c *Checker) IntervalFor(d *store.Domain, st *store.PrimaryStatus, hasPending bool) time.Duration {
	if st == nil || !st.IsUp || st.ConsecutiveFailures > 0 || hasPending {
		return c.cfg.Interval
	}
	if d.ProbeInterval != nil && *d.ProbeInterval > 0 {
		if own := time.Duration(*d.ProbeInterval) * time.Second; own > c.cfg.Interval {
			return own
		}
		return c.cfg.Interval
	}
	return c.idleInterval()
}

func (c *Checker) probeGroups(ctx context.Context, order []string, groups map[string][]*store.Domain) {
	var wg sync.WaitGroup
	for _, key := range order {
		wg.Add(1)
		go func(sharing []*store.Domain) {
			defer wg.Done()
			probeErr := c.probe(ctx, sharing[0])
			for _, d := range sharing {
				c.apply(ctx, d, probeErr)
			}
		}(groups[key])
	}
	wg.Wait()
}

func (c *Checker) Recheck(ctx context.Context, d *store.Domain, wait bool) {
	if d == nil || !d.Enabled {
		return
	}
	gate := c.cfg.Interval
	if wait && gate > 10*time.Second {
		gate = 10 * time.Second
	}
	st, err := c.db.PrimaryStatusFor(ctx, d.ID)
	if err == nil && st.LastCheck != nil && c.now().Sub(*st.LastCheck) < gate {
		return
	}
	key := primaryKey(d)
	c.mu.Lock()
	if c.inflight == nil {
		c.inflight = map[string]chan struct{}{}
	}
	done, running := c.inflight[key]
	if !running {
		done = make(chan struct{})
		c.inflight[key] = done
	}
	c.mu.Unlock()

	if !running {
		run := func() {
			defer func() {
				c.mu.Lock()
				delete(c.inflight, key)
				c.mu.Unlock()
				close(done)
			}()
			pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.cfg.Timeout+time.Second)
			defer cancel()
			_, groups, err := c.groups(pctx)
			if err != nil || len(groups[key]) == 0 {
				return
			}
			c.probeGroups(pctx, []string{key}, groups)
		}
		go run()
	}
	if wait {
		select {
		case <-done:
		case <-ctx.Done():
		}
	}
}

func (c *Checker) Observe(ctx context.Context, d *store.Domain) {
	if d == nil || !d.Enabled {
		return
	}
	key := primaryKey(d)
	_, groups, err := c.groups(ctx)
	if err != nil {
		c.apply(ctx, d, nil)
		return
	}
	for _, other := range groups[key] {
		c.apply(ctx, other, nil)
	}
}

func primaryKey(d *store.Domain) string {
	hosts := d.Hosts()
	for i, h := range hosts {
		hosts[i] = strings.ToLower(strings.TrimSuffix(h, "."))
	}
	return fmt.Sprintf("%s|%d|%s", strings.Join(hosts, ","), d.PrimaryPort, d.PrimaryTLS)
}

func (c *Checker) probe(ctx context.Context, d *store.Domain) error {
	probeErr := Probe(ctx, d, c.cfg.Timeout, c.allowPrivate)
	c.count.ProbesTotal.Add(1)
	if probeErr != nil {
		c.count.ProbesFailed.Add(1)
	}
	return probeErr
}

func (c *Checker) apply(ctx context.Context, d *store.Domain, probeErr error) {
	ok := probeErr == nil
	msg := ""
	if probeErr != nil {
		msg = probeErr.Error()
	}

	flipped, isUp, err := c.db.RecordProbe(ctx, d.ID, ok, msg,
		c.cfg.FailureThreshold, c.cfg.SuccessThreshold, c.now().UTC())
	if err != nil {
		c.log.Error("health: record probe failed", "domain", d.Name, "error", err)
		return
	}
	if !flipped {
		return
	}

	event := store.EventPrimaryDown
	if isUp {
		event = store.EventPrimaryUp
	}
	c.log.Info("primary state changed", "domain", d.Name, "up", isUp, "error", msg)

	domainID := d.ID
	if err := c.db.RecordEvent(ctx, &store.Event{
		Type:     event,
		DomainID: &domainID,
		Data:     map[string]any{"host": d.PrimaryHost, "port": d.PrimaryPort, "error": msg},
	}); err != nil {
		c.log.Warn("health: event not recorded", "error", err)
	}
	if c.notify != nil {
		c.notify.Notify(event, map[string]any{
			"domain": d.Name, "up": isUp, "error": msg,
		})
	}

	if isUp {
		if n, err := c.db.RetryDomainNow(ctx, d.ID, time.Now().UTC()); err != nil {
			c.log.Warn("health: could not pull retries forward", "domain", d.Name, "error", err)
		} else if n > 0 {
			c.log.Info("primary recovered, queue pulled forward", "domain", d.Name, "messages", n)
		}
		if c.wake != nil {
			select {
			case c.wake <- d.ID:
			default:
			}
		}
	}
}

func Probe(ctx context.Context, d *store.Domain, timeout time.Duration, allowPrivate bool) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	client, err := smtpclient.Dial(ctx, d, smtpclient.HelloName(d), smtpclient.PublicOnly(!allowPrivate))
	if err != nil {
		return err
	}
	defer client.Close()

	if err := client.Quit(); err != nil {
		return fmt.Errorf("QUIT: %w", err)
	}
	return nil
}
