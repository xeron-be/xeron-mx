package alert

import (
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-smtp"

	"github.com/xeron-be/xeron-mx/internal/config"
	"github.com/xeron-be/xeron-mx/internal/store"
)

type relayMail struct {
	to   []string
	body string
}

type relay struct {
	mu   sync.Mutex
	got  []relayMail
	ch   chan struct{}
	host string
	port int
}

type relaySession struct {
	r    *relay
	rcpt []string
}

func (s *relaySession) Mail(string, *smtp.MailOptions) error { return nil }
func (s *relaySession) Rcpt(to string, _ *smtp.RcptOptions) error {
	s.rcpt = append(s.rcpt, to)
	return nil
}
func (s *relaySession) Data(r io.Reader) error {
	b, _ := io.ReadAll(r)
	s.r.mu.Lock()
	s.r.got = append(s.r.got, relayMail{to: s.rcpt, body: string(b)})
	s.r.mu.Unlock()
	s.r.ch <- struct{}{}
	return nil
}
func (s *relaySession) Reset()        { s.rcpt = nil }
func (s *relaySession) Logout() error { return nil }

func startRelay(t *testing.T) *relay {
	t.Helper()
	r := &relay{ch: make(chan struct{}, 8)}
	srv := smtp.NewServer(smtp.BackendFunc(func(*smtp.Conn) (smtp.Session, error) {
		return &relaySession{r: r}, nil
	}))
	srv.Domain = "relay.test"
	srv.AllowInsecureAuth = true
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	r.host = host
	r.port, _ = strconv.Atoi(port)
	return r
}

func (r *relay) wait(t *testing.T, n int) []relayMail {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		r.mu.Lock()
		if len(r.got) >= n {
			out := append([]relayMail(nil), r.got...)
			r.mu.Unlock()
			return out
		}
		r.mu.Unlock()
		select {
		case <-r.ch:
		case <-deadline:
			t.Fatalf("only %d mail(s) reached the relay, want %d", len(r.got), n)
		}
	}
}

func reportPayload() map[string]any {
	return map[string]any{
		"domain": "client.test", "outage_id": int64(7), "duration_seconds": int64(2520),
		"held": int64(17), "delivered": int64(17), "pending": int64(0),
		"report_to": []string{"boss@client.test"},
	}
}

func TestAnOutageReportGoesToTheOperatorAndTheDomain(t *testing.T) {
	r := startRelay(t)
	a := start(t, config.AlertConfig{
		OutageReport: true,
		Email: config.AlertEmailConfig{To: []string{"ops@xeron.test"}, From: "mx@xeron.test",
			Host: r.host, Port: r.port, TLS: "none"},
	})
	a.Notify(store.EventOutageReport, reportPayload())
	got := r.wait(t, 2)

	var ops, client *relayMail
	for i := range got {
		switch got[i].to[0] {
		case "ops@xeron.test":
			ops = &got[i]
		case "boss@client.test":
			client = &got[i]
		}
	}
	if ops == nil || client == nil {
		t.Fatalf("recipients = %+v", got)
	}
	if !strings.Contains(client.body, "Subject: Outage report for client.test\r\n") {
		t.Errorf("the client's copy has no plain subject:\n%s", client.body)
	}
	if !strings.Contains(ops.body, "[XeronMX INFO]") {
		t.Errorf("the operator's copy lost its alert prefix:\n%s", ops.body)
	}
	if !strings.Contains(client.body, "42m0s") || !strings.Contains(client.body, "all of them have been delivered") {
		t.Errorf("summary missing:\n%s", client.body)
	}
	if strings.Contains(client.body, "report_to: ") {
		t.Error("the addresses leak into the report body")
	}
}

func TestOutageReportsCanBeTurnedOff(t *testing.T) {
	c, srv := newCapture()
	defer srv.Close()
	a := start(t, config.AlertConfig{OutageReport: false, Webhook: config.WebhookConfig{URL: srv.URL}})
	a.Notify(store.EventOutageReport, reportPayload())
	a.Notify(store.EventQueueFull, map[string]any{})
	c.wait(t, 1)
	time.Sleep(100 * time.Millisecond)
	if c.count() != 1 || c.got[0].Key != "queue_full" {
		t.Fatalf("got %+v", c.got)
	}
}

func TestOutageSummary(t *testing.T) {
	cases := []struct {
		p    map[string]any
		want string
	}{
		{map[string]any{"domain": "a.test", "duration_seconds": int64(60), "held": int64(0)},
			"No mail arrived"},
		{map[string]any{"domain": "a.test", "duration_seconds": float64(60), "held": float64(5), "delivered": float64(2),
			"pending": float64(1), "quarantined": float64(1), "failed": float64(1)},
			"5 message(s) meanwhile: 2 delivered, 1 still waiting, 1 in quarantine, 1 refused by the primary."},
	}
	for _, c := range cases {
		if got := OutageSummary(c.p); !strings.Contains(got, c.want) {
			t.Errorf("OutageSummary = %q; want it to contain %q", got, c.want)
		}
	}
}
