package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/xeron-be/xeron-mx/internal/config"
)

func (a *testAPI) loginFrom(t *testing.T, forwardedFor string) int {
	t.Helper()
	raw, _ := json.Marshal(map[string]string{
		"email": "admin@test.example", "password": "wrong password entirely",
	})
	req := httptest.NewRequest("POST", "/api/v1/auth/login", bytes.NewReader(raw))
	req.RemoteAddr = "192.0.2.10:1234"
	req.Header.Set("Content-Type", "application/json")
	if forwardedFor != "" {
		req.Header.Set("X-Forwarded-For", forwardedFor)
	}
	rec := httptest.NewRecorder()
	a.handler.ServeHTTP(rec, req)
	return rec.Code
}

func exhaustLogins(t *testing.T, a *testAPI, forwardedFor string) {
	t.Helper()
	for i := 0; i < loginMaxTries+3; i++ {
		if a.loginFrom(t, forwardedFor) == http.StatusTooManyRequests {
			return
		}
	}
	t.Fatalf("%d failed logins from %q were never throttled", loginMaxTries+3, forwardedFor)
}

func TestSessionCookieIsSecureBehindAnHTTPSBaseURL(t *testing.T) {
	a := newTestAPIWith(t, func(c *config.Config) { c.HTTP.BaseURL = "https://mx.test.example" })
	cookie := a.setup(t)
	if !cookie.Secure {
		t.Fatal("SECURITY: the session cookie lacks Secure although the panel is served over https")
	}
	rec := a.do(t, "GET", "/api/v1/setup", nil, nil)
	if rec.Header().Get("Strict-Transport-Security") == "" {
		t.Fatal("no Strict-Transport-Security header although the panel is served over https")
	}
}

func TestSessionCookieStaysUsableOverPlainHTTP(t *testing.T) {
	a := newTestAPIWith(t, func(c *config.Config) { c.HTTP.BaseURL = "http://mx.test.example" })
	if cookie := a.setup(t); cookie.Secure {
		t.Fatal("the session cookie is Secure on a panel served over plain http; the browser would drop it")
	}
	if rec := a.do(t, "GET", "/api/v1/setup", nil, nil); rec.Header().Get("Strict-Transport-Security") != "" {
		t.Fatal("Strict-Transport-Security sent on a panel served over plain http")
	}
}

func TestLoginLimitIsPerClientBehindATrustedProxy(t *testing.T) {
	a := newTestAPIWith(t, func(c *config.Config) { c.HTTP.TrustedProxies = []string{"192.0.2.10"} })
	a.setup(t)

	exhaustLogins(t, a, "203.0.113.5")
	if code := a.loginFrom(t, "203.0.113.6"); code == http.StatusTooManyRequests {
		t.Fatal("one client behind the proxy locked every other client out of the login")
	}
}

func TestForwardedForIsIgnoredFromAnUntrustedPeer(t *testing.T) {
	a := newTestAPI(t)
	a.setup(t)

	exhaustLogins(t, a, "203.0.113.5")
	if code := a.loginFrom(t, "203.0.113.6"); code != http.StatusTooManyRequests {
		t.Fatalf("SECURITY: a forged X-Forwarded-For from an untrusted peer escaped the login limit (%d)", code)
	}
}

func TestForwardedClientIsTheFirstUntrustedHopFromTheRight(t *testing.T) {
	a := newTestAPIWith(t, func(c *config.Config) {
		c.HTTP.TrustedProxies = []string{"192.0.2.10", "10.0.0.0/8"}
	})
	cases := []struct {
		header string
		want   string
	}{
		{"", ""},
		{"203.0.113.5", "203.0.113.5"},
		{"198.51.100.1, 203.0.113.5, 10.0.0.2", "203.0.113.5"},
		{"10.0.0.3, 10.0.0.2", "10.0.0.3"},
		{"not-an-ip", ""},
	}
	for _, tc := range cases {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = "192.0.2.10:1234"
		if tc.header != "" {
			req.Header.Set("X-Forwarded-For", tc.header)
		}
		if got := a.forwardedClient(req); got != tc.want {
			t.Errorf("X-Forwarded-For %q gave %q, want %q", tc.header, got, tc.want)
		}
	}
}

func TestOpenMetricsAreNotServedThroughAProxy(t *testing.T) {
	a := newTestAPI(t)

	if rec := a.do(t, "GET", "/metrics", nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("direct scrape returned %d", rec.Code)
	}
	for _, header := range []string{"X-Forwarded-For", "Forwarded", "X-Real-Ip"} {
		req := httptest.NewRequest("GET", "/metrics", nil)
		req.RemoteAddr = "192.0.2.10:1234"
		req.Header.Set(header, "203.0.113.5")
		rec := httptest.NewRecorder()
		a.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("SECURITY: /metrics without a token answered %d through a proxy (%s)", rec.Code, header)
		}
	}
}
