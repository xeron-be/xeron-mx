package mtasts

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	ModeEnforce = "enforce"
	ModeTesting = "testing"
	ModeNone    = "none"

	maxPolicyBytes = 64 << 10
	maxMaxAge      = 31557600
)

type Policy struct {
	Mode   string   `json:"mode"`
	MX     []string `json:"mx"`
	MaxAge int      `json:"max_age"`
}

func ParsePolicy(body string) (*Policy, error) {
	p := &Policy{}
	version := ""
	sc := bufio.NewScanner(strings.NewReader(body))
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("mta-sts: malformed line %q", line)
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		switch key {
		case "version":
			version = value
		case "mode":
			p.Mode = value
		case "mx":
			p.MX = append(p.MX, strings.ToLower(strings.TrimSuffix(value, ".")))
		case "max_age":
			n, err := strconv.Atoi(value)
			if err != nil || n < 0 {
				return nil, fmt.Errorf("mta-sts: max_age %q is not a number", value)
			}
			if n > maxMaxAge {
				n = maxMaxAge
			}
			p.MaxAge = n
		}
	}
	if version != "STSv1" {
		return nil, errors.New("mta-sts: the policy does not say version: STSv1")
	}
	switch p.Mode {
	case ModeEnforce, ModeTesting, ModeNone:
	default:
		return nil, fmt.Errorf("mta-sts: unknown mode %q", p.Mode)
	}
	if p.Mode != ModeNone && len(p.MX) == 0 {
		return nil, errors.New("mta-sts: the policy lists no mx")
	}
	return p, nil
}

func (p *Policy) Matches(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, pattern := range p.MX {
		if pattern == host {
			return true
		}
		if rest, ok := strings.CutPrefix(pattern, "*."); ok {
			if i := strings.IndexByte(host, '.'); i > 0 && host[i+1:] == rest {
				return true
			}
		}
	}
	return false
}

func (p *Policy) String() string {
	var b strings.Builder
	b.WriteString("version: STSv1\n")
	fmt.Fprintf(&b, "mode: %s\n", p.Mode)
	for _, mx := range p.MX {
		fmt.Fprintf(&b, "mx: %s\n", mx)
	}
	fmt.Fprintf(&b, "max_age: %d\n", p.MaxAge)
	return b.String()
}

type TXTResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

type Fetcher struct {
	Resolver TXTResolver
	HTTP     *http.Client
	URL      func(domain string) string
}

func NewFetcher() *Fetcher {
	return &Fetcher{
		Resolver: net.DefaultResolver,
		HTTP: &http.Client{
			Timeout: 15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("mta-sts: the policy host must not redirect")
			},
			Transport: &http.Transport{
				TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
				TLSHandshakeTimeout: 10 * time.Second,
			},
		},
	}
}

type Record struct {
	ID  string `json:"id"`
	Raw string `json:"raw"`
}

var ErrNoRecord = errors.New("mta-sts: no _mta-sts TXT record")

func (f *Fetcher) Record(ctx context.Context, domain string) (*Record, error) {
	txts, err := f.Resolver.LookupTXT(ctx, "_mta-sts."+domain)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return nil, ErrNoRecord
		}
		return nil, err
	}
	var found []*Record
	for _, txt := range txts {
		if !strings.HasPrefix(txt, "v=STSv1") {
			continue
		}
		rec := &Record{Raw: txt}
		for _, part := range strings.Split(txt, ";") {
			if k, v, ok := strings.Cut(strings.TrimSpace(part), "="); ok && k == "id" {
				rec.ID = v
			}
		}
		if rec.ID == "" {
			return nil, fmt.Errorf("mta-sts: %q has no id", txt)
		}
		found = append(found, rec)
	}
	switch len(found) {
	case 0:
		return nil, ErrNoRecord
	case 1:
		return found[0], nil
	}
	return nil, errors.New("mta-sts: more than one v=STSv1 record, which senders must ignore")
}

func (f *Fetcher) Policy(ctx context.Context, domain string) (*Policy, error) {
	url := "https://mta-sts." + domain + "/.well-known/mta-sts.txt"
	if f.URL != nil {
		url = f.URL(domain)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "XeronMX")
	resp, err := f.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("mta-sts: fetch %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("mta-sts: %s answered %d", url, resp.StatusCode)
	}
	if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || mt != "text/plain" {
		return nil, fmt.Errorf("mta-sts: %s is served as %q, not text/plain", url, resp.Header.Get("Content-Type"))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPolicyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("mta-sts: read %s: %w", url, err)
	}
	if len(body) > maxPolicyBytes {
		return nil, fmt.Errorf("mta-sts: %s is larger than 64 KiB", url)
	}
	return ParsePolicy(string(body))
}

type TLSRPT struct {
	Raw string   `json:"raw"`
	RUA []string `json:"rua"`
}

func (f *Fetcher) TLSRPT(ctx context.Context, domain string) (*TLSRPT, error) {
	txts, err := f.Resolver.LookupTXT(ctx, "_smtp._tls."+domain)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return nil, nil
		}
		return nil, err
	}
	for _, txt := range txts {
		if !strings.HasPrefix(txt, "v=TLSRPTv1") {
			continue
		}
		out := &TLSRPT{Raw: txt}
		for _, part := range strings.Split(txt, ";") {
			if k, v, ok := strings.Cut(strings.TrimSpace(part), "="); ok && k == "rua" {
				for _, u := range strings.Split(v, ",") {
					if u = strings.TrimSpace(u); u != "" {
						out.RUA = append(out.RUA, u)
					}
				}
			}
		}
		return out, nil
	}
	return nil, nil
}

type cached struct {
	id      string
	policy  *Policy
	expires time.Time
	checked time.Time
}

type Cache struct {
	f   *Fetcher
	now func() time.Time

	mu      sync.Mutex
	entries map[string]*cached
}

func NewCache(f *Fetcher) *Cache {
	return &Cache{f: f, now: time.Now, entries: map[string]*cached{}}
}

const recheckEvery = time.Hour

func (c *Cache) PolicyFor(ctx context.Context, domain string) (*Policy, error) {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	now := c.now()

	c.mu.Lock()
	entry := c.entries[domain]
	c.mu.Unlock()
	if entry != nil && now.Before(entry.expires) && now.Sub(entry.checked) < recheckEvery {
		return entry.policy, nil
	}

	rec, err := c.f.Record(ctx, domain)
	if err != nil {
		if entry != nil && now.Before(entry.expires) {
			return entry.policy, nil
		}
		if errors.Is(err, ErrNoRecord) {
			return nil, nil
		}
		return nil, err
	}
	if entry != nil && entry.id == rec.ID && now.Before(entry.expires) {
		c.mu.Lock()
		entry.checked = now
		c.mu.Unlock()
		return entry.policy, nil
	}
	pol, err := c.f.Policy(ctx, domain)
	if err != nil {
		if entry != nil && now.Before(entry.expires) {
			return entry.policy, nil
		}
		return nil, err
	}
	c.mu.Lock()
	c.entries[domain] = &cached{id: rec.ID, policy: pol, checked: now,
		expires: now.Add(time.Duration(pol.MaxAge) * time.Second)}
	c.mu.Unlock()
	return pol, nil
}
