package acme

import (
	"context"
	"crypto/tls"
	"strings"
	"sync"
	"time"
)

type NameSource func(ctx context.Context) []string

type extraState struct {
	cert    *tls.Certificate
	lastErr string
	retry   time.Time
	delay   time.Duration
}

type extras struct {
	mu      sync.RWMutex
	source  NameSource
	allowed map[string]bool
	certs   map[string]*extraState
	kick    chan struct{}
	fetch   func(ctx context.Context, name string) (*tls.Certificate, error)
	now     func() time.Time
}

func (m *Manager) SetExtraNames(src NameSource) {
	m.extra.mu.Lock()
	m.extra.source = src
	m.extra.mu.Unlock()
	m.RefreshExtra()
}

func (m *Manager) RefreshExtra() {
	select {
	case m.extra.kick <- struct{}{}:
	default:
	}
}

func (m *Manager) extraAllowed(host string) bool {
	m.extra.mu.RLock()
	defer m.extra.mu.RUnlock()
	return m.extra.allowed[strings.ToLower(host)]
}

func (m *Manager) extraCert(host string) *tls.Certificate {
	m.extra.mu.RLock()
	defer m.extra.mu.RUnlock()
	if st := m.extra.certs[strings.ToLower(host)]; st != nil {
		return st.cert
	}
	return nil
}

type ExtraState struct {
	Name      string `json:"name"`
	Issued    bool   `json:"issued"`
	LastError string `json:"last_error,omitempty"`
}

func (m *Manager) ExtraStates() []ExtraState {
	m.extra.mu.RLock()
	defer m.extra.mu.RUnlock()
	out := make([]ExtraState, 0, len(m.extra.certs))
	for name, st := range m.extra.certs {
		out = append(out, ExtraState{Name: name, Issued: st.cert != nil, LastError: st.lastErr})
	}
	return out
}

func (m *Manager) refreshExtra(ctx context.Context) {
	m.extra.mu.RLock()
	src := m.extra.source
	m.extra.mu.RUnlock()
	if src == nil {
		return
	}
	wanted := map[string]bool{}
	for _, n := range src(ctx) {
		n = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), "."))
		if n != "" && !m.isPrimaryName(n) {
			wanted[n] = true
		}
	}

	m.extra.mu.Lock()
	m.extra.allowed = wanted
	for name := range m.extra.certs {
		if !wanted[name] {
			delete(m.extra.certs, name)
		}
	}
	var due []string
	now := m.extra.now()
	for name := range wanted {
		st := m.extra.certs[name]
		if st == nil {
			st = &extraState{delay: retryInitial}
			m.extra.certs[name] = st
		}
		if st.cert == nil && now.Before(st.retry) {
			continue
		}
		due = append(due, name)
	}
	fetch := m.extra.fetch
	m.extra.mu.Unlock()

	for _, name := range due {
		cctx, cancel := context.WithTimeout(ctx, obtainTimeout)
		cert, err := fetch(cctx, name)
		cancel()

		m.extra.mu.Lock()
		st := m.extra.certs[name]
		if st == nil {
			m.extra.mu.Unlock()
			continue
		}
		if err != nil {
			st.lastErr = err.Error()
			st.retry = m.extra.now().Add(st.delay)
			st.delay = min(st.delay*2, 24*time.Hour)
			m.extra.mu.Unlock()
			m.log.Warn("no certificate for a white-label MX name yet", "name", name, "error", err,
				"next_attempt_in", st.retry.Sub(m.extra.now()).Round(time.Second).String())
			continue
		}
		fresh := st.cert == nil
		st.cert, st.lastErr, st.delay = cert, "", retryInitial
		m.extra.mu.Unlock()
		if fresh {
			m.log.Info("certificate ready for a white-label MX name", "name", name)
		}
	}
}

func (m *Manager) isPrimaryName(n string) bool {
	for _, d := range m.domains {
		if d == n {
			return true
		}
	}
	return false
}

func (m *Manager) runExtra(ctx context.Context) {
	ticker := time.NewTicker(refreshInterval)
	defer ticker.Stop()
	retry := time.NewTicker(retryInitial)
	defer retry.Stop()
	m.refreshExtra(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.extra.kick:
			m.refreshExtra(ctx)
		case <-ticker.C:
			m.refreshExtra(ctx)
		case <-retry.C:
			m.refreshExtra(ctx)
		}
	}
}
