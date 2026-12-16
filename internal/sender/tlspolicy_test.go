package sender

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emersion/go-smtp"

	"github.com/xeron-be/xeron-mx/internal/dane"
	"github.com/xeron-be/xeron-mx/internal/mtasts"
	"github.com/xeron-be/xeron-mx/internal/store"
)

type tlsMX struct {
	port      int
	delivered atomic.Int32
	overTLS   atomic.Int32
}

type tlsSession struct {
	mx  *tlsMX
	tls bool
}

func (s *tlsSession) Mail(string, *smtp.MailOptions) error { return nil }
func (s *tlsSession) Rcpt(string, *smtp.RcptOptions) error { return nil }
func (s *tlsSession) Data(r io.Reader) error {
	io.Copy(io.Discard, r)
	s.mx.delivered.Add(1)
	if s.tls {
		s.mx.overTLS.Add(1)
	}
	return nil
}
func (s *tlsSession) Reset()        {}
func (s *tlsSession) Logout() error { return nil }

func startTLSMX(t *testing.T, cert *tls.Certificate) *tlsMX {
	t.Helper()
	mx := &tlsMX{}
	srv := smtp.NewServer(smtp.BackendFunc(func(c *smtp.Conn) (smtp.Session, error) {
		_, isTLS := c.TLSConnectionState()
		return &tlsSession{mx: mx, tls: isTLS}, nil
	}))
	srv.Domain = "mx.dest.test"
	if cert != nil {
		srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{*cert}}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	mx.port = ln.Addr().(*net.TCPAddr).Port
	return mx
}

type testCA struct {
	pool *x509.CertPool
	cert *tls.Certificate
	leaf *x509.Certificate
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "mx.dest.test"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"mx.dest.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return &testCA{pool: pool, leaf: leaf, cert: &tls.Certificate{Certificate: [][]byte{der, caDER}, PrivateKey: key}}
}

type fixedSTS struct{ p *mtasts.Policy }

func (f fixedSTS) PolicyFor(context.Context, string) (*mtasts.Policy, error) { return f.p, nil }

type fakeDANE struct {
	secureMX   bool
	secureTLSA bool
	tlsa       []dane.TLSA
	tlsaErr    error
}

func (f fakeDANE) LookupMX(context.Context, string) ([]string, bool, error) {
	return []string{"mx.dest.test"}, f.secureMX, nil
}
func (f fakeDANE) LookupTLSA(context.Context, string, int) ([]dane.TLSA, bool, error) {
	return f.tlsa, f.secureTLSA, f.tlsaErr
}

func policyHarness(t *testing.T, mx *tlsMX) (*harness, string) {
	t.Helper()
	h := directHarness(t)
	direct(h, &fakeMX{mx: map[string][]*net.MX{"dest.test": {{Host: "mx.dest.test", Pref: 10}}}},
		map[string]int{"mx.dest.test": mx.port})
	id := h.enqueueMessage(testBody, 24*time.Hour, outbound, "carol@dest.test")
	return h, id
}

func enforce(hosts ...string) fixedSTS {
	return fixedSTS{&mtasts.Policy{Mode: mtasts.ModeEnforce, MX: hosts, MaxAge: 86400}}
}

func TestMTASTSEnforcedWithAValidCertificateDeliversOverTLS(t *testing.T) {
	ca := newTestCA(t)
	mx := startTLSMX(t, ca.cert)
	h, id := policyHarness(t, mx)
	h.sender.SetMTASTS(enforce("mx.dest.test"))
	h.sender.SetTLSRoots(ca.pool)
	h.pass()
	if got := h.message(id); got.Status != store.StatusDelivered || mx.overTLS.Load() != 1 {
		t.Fatalf("status %s (%s), over TLS %d", got.Status, got.LastError, mx.overTLS.Load())
	}
}

func TestMTASTSEnforcedRefusesAnUntrustedCertificate(t *testing.T) {
	ca := newTestCA(t)
	mx := startTLSMX(t, ca.cert)
	h, id := policyHarness(t, mx)
	h.sender.SetMTASTS(enforce("mx.dest.test"))
	h.pass()
	got := h.message(id)
	if got.Status != store.StatusQueued || mx.delivered.Load() != 0 || !strings.Contains(got.LastError, "mta-sts") {
		t.Fatalf("status %s (%s), delivered %d; want deferred", got.Status, got.LastError, mx.delivered.Load())
	}
}

func TestMTASTSEnforcedRefusesPlaintext(t *testing.T) {
	mx := startTLSMX(t, nil)
	h, id := policyHarness(t, mx)
	h.sender.SetMTASTS(enforce("mx.dest.test"))
	h.pass()
	if got := h.message(id); got.Status != store.StatusQueued || mx.delivered.Load() != 0 {
		t.Fatalf("status %s, delivered %d; plaintext under an enforced policy", got.Status, mx.delivered.Load())
	}
}

func TestMTASTSEnforcedSkipsAnMXOutsideThePolicy(t *testing.T) {
	ca := newTestCA(t)
	mx := startTLSMX(t, ca.cert)
	h, id := policyHarness(t, mx)
	h.sender.SetMTASTS(enforce("*.elsewhere.test"))
	h.sender.SetTLSRoots(ca.pool)
	h.pass()
	got := h.message(id)
	if got.Status != store.StatusQueued || !strings.Contains(got.LastError, "satisfies") {
		t.Fatalf("status %s (%s)", got.Status, got.LastError)
	}
}

func TestMTASTSTestingModeOnlyLogs(t *testing.T) {
	mx := startTLSMX(t, nil)
	h, id := policyHarness(t, mx)
	h.sender.SetMTASTS(fixedSTS{&mtasts.Policy{Mode: mtasts.ModeTesting, MX: []string{"other.test"}}})
	h.pass()
	if got := h.message(id); got.Status != store.StatusDelivered {
		t.Fatalf("status %s (%s)", got.Status, got.LastError)
	}
}

func TestDANEAuthenticatesAServerNoCAWouldTrust(t *testing.T) {
	ca := newTestCA(t)
	mx := startTLSMX(t, ca.cert)
	h, id := policyHarness(t, mx)
	spki := sha256.Sum256(ca.leaf.RawSubjectPublicKeyInfo)
	h.sender.SetDANE(fakeDANE{secureMX: true, secureTLSA: true, tlsa: []dane.TLSA{{Usage: 3, Selector: 1, MatchingType: 1, Data: spki[:]}}})
	h.sender.SetMTASTS(enforce("nothing.test"))
	h.pass()
	if got := h.message(id); got.Status != store.StatusDelivered || mx.overTLS.Load() != 1 {
		t.Fatalf("status %s (%s); DANE must win over MTA-STS and authenticate the key", got.Status, got.LastError)
	}
}

func TestDANEMismatchDefers(t *testing.T) {
	ca := newTestCA(t)
	mx := startTLSMX(t, ca.cert)
	h, id := policyHarness(t, mx)
	h.sender.SetDANE(fakeDANE{secureMX: true, secureTLSA: true, tlsa: []dane.TLSA{{Usage: 3, Selector: 1, MatchingType: 1, Data: make([]byte, 32)}}})
	h.pass()
	if got := h.message(id); got.Status != store.StatusQueued || mx.delivered.Load() != 0 {
		t.Fatalf("status %s, delivered %d; a TLSA mismatch must not deliver", got.Status, mx.delivered.Load())
	}
}

func TestDANEIgnoresUnvalidatedRecords(t *testing.T) {
	mx := startTLSMX(t, nil)
	h, id := policyHarness(t, mx)
	h.sender.SetDANE(fakeDANE{secureMX: true, secureTLSA: false, tlsa: []dane.TLSA{{Usage: 3, Selector: 1, MatchingType: 1, Data: make([]byte, 32)}}})
	h.pass()
	if got := h.message(id); got.Status != store.StatusDelivered {
		t.Fatalf("status %s (%s)", got.Status, got.LastError)
	}
}

func TestDANELookupFailureDefers(t *testing.T) {
	mx := startTLSMX(t, nil)
	h, id := policyHarness(t, mx)
	h.sender.SetDANE(fakeDANE{secureMX: true, tlsaErr: errors.New("SERVFAIL")})
	h.pass()
	if got := h.message(id); got.Status != store.StatusQueued || mx.delivered.Load() != 0 {
		t.Fatalf("status %s; a failed TLSA lookup must not fall back to plaintext", got.Status)
	}
}
