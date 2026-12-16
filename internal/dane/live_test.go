package dane

import (
	"context"
	"crypto/tls"
	"net"
	"net/textproto"
	"os"
	"testing"
	"time"
)

func TestLiveDANEThroughAValidatingResolver(t *testing.T) {
	server := os.Getenv("XERONMX_LIVE_DANE_RESOLVER")
	if server == "" {
		t.Skip("set XERONMX_LIVE_DANE_RESOLVER to a DNSSEC-validating resolver (host:port)")
	}
	r := &Resolver{Server: server, Timeout: 10 * time.Second}
	ctx := context.Background()

	hosts, secure, err := r.LookupMX(ctx, "nlnetlabs.nl")
	if err != nil || !secure || len(hosts) == 0 {
		t.Fatalf("nlnetlabs.nl MX = %v, secure %v, %v", hosts, secure, err)
	}
	t.Logf("nlnetlabs.nl MX (validated): %v", hosts)
	recs, secure, err := r.LookupTLSA(ctx, hosts[0], 25)
	if err != nil || !secure || !Usable(recs) {
		t.Fatalf("TLSA of %s = %v, secure %v, %v", hosts[0], recs, secure, err)
	}
	for _, rec := range recs {
		t.Logf("_25._tcp.%s TLSA %s", hosts[0], rec)
	}

	if _, secure, err := r.LookupMX(ctx, "gmail.com"); err != nil || secure {
		t.Fatalf("gmail.com is not signed but its MX came back secure=%v (%v)", secure, err)
	}

	if os.Getenv("XERONMX_LIVE_DANE_HANDSHAKE") == "" {
		return
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(hosts[0], "25"), 10*time.Second)
	if err != nil {
		t.Skipf("port 25 is not reachable from here: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	tp := textproto.NewConn(conn)
	if _, _, err := tp.ReadResponse(220); err != nil {
		t.Fatal(err)
	}
	tp.PrintfLine("EHLO xeronmx.test")
	if _, _, err := tp.ReadResponse(250); err != nil {
		t.Fatal(err)
	}
	tp.PrintfLine("STARTTLS")
	if _, _, err := tp.ReadResponse(220); err != nil {
		t.Fatal(err)
	}
	tc := tls.Client(conn, &tls.Config{ServerName: hosts[0], InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := Verify(tc.ConnectionState(), hosts[0], recs); err != nil {
		t.Fatalf("the certificate of %s does not match its TLSA records: %v", hosts[0], err)
	}
	t.Logf("certificate of %s matches its TLSA records", hosts[0])
	tc.Close()
}
