package dane

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type fakeDNS struct {
	addr   string
	secure bool
	tlsa   map[string][]TLSA
	mx     map[string][]string
	seenAD atomic.Bool
	seenDO atomic.Bool
	mu     sync.Mutex
}

func (f *fakeDNS) setSecure(v bool) {
	f.mu.Lock()
	f.secure = v
	f.mu.Unlock()
}

func startDNS(t *testing.T, f *fakeDNS) *fakeDNS {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	f.addr = pc.LocalAddr().String()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var q dnsmessage.Message
			if q.Unpack(buf[:n]) != nil || len(q.Questions) != 1 {
				continue
			}
			f.seenAD.Store(q.Header.AuthenticData)
			for _, a := range q.Additionals {
				if a.Header.Type == dnsmessage.TypeOPT && a.Header.DNSSECAllowed() {
					f.seenDO.Store(true)
				}
			}
			pc.WriteTo(f.answer(q), from)
		}
	}()
	return f
}

func (f *fakeDNS) answer(q dnsmessage.Message) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	question := q.Questions[0]
	name := strings.TrimSuffix(question.Name.String(), ".")
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: q.Header.ID, Response: true, AuthenticData: f.secure,
		RecursionAvailable: true})
	b.StartQuestions()
	b.Question(question)
	b.StartAnswers()
	hdr := dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 60}
	switch question.Type {
	case typeTLSA:
		for _, r := range f.tlsa[name] {
			h := hdr
			h.Type = typeTLSA
			data := append([]byte{r.Usage, r.Selector, r.MatchingType}, r.Data...)
			b.UnknownResource(h, dnsmessage.UnknownResource{Type: typeTLSA, Data: data})
		}
	case dnsmessage.TypeMX:
		for i, host := range f.mx[name] {
			n, _ := dnsmessage.NewName(host + ".")
			b.MXResource(hdr, dnsmessage.MXResource{Pref: uint16(20 - i), MX: n})
		}
	}
	out, _ := b.Finish()
	return out
}

func TestLookupsReadTheADBitAndAskForDNSSEC(t *testing.T) {
	f := startDNS(t, &fakeDNS{secure: true,
		tlsa: map[string][]TLSA{"_25._tcp.mx.example": {{3, 1, 1, []byte{1, 2, 3}}}},
		mx:   map[string][]string{"example": {"mx2.example", "mx1.example"}},
	})
	r := &Resolver{Server: f.addr, Timeout: 2 * time.Second}
	ctx := context.Background()

	recs, secure, err := r.LookupTLSA(ctx, "mx.example.", 25)
	if err != nil || !secure || len(recs) != 1 || recs[0].String() != "3 1 1 010203" {
		t.Fatalf("tlsa = %v, %v, %v", recs, secure, err)
	}
	if !f.seenAD.Load() || !f.seenDO.Load() {
		t.Fatal("the query must set AD and EDNS0 DO so the resolver validates")
	}
	hosts, secure, err := r.LookupMX(ctx, "example")
	if err != nil || !secure || len(hosts) != 2 || hosts[0] != "mx1.example" {
		t.Fatalf("mx = %v, %v, %v", hosts, secure, err)
	}

	f.setSecure(false)
	if _, secure, _ := r.LookupTLSA(ctx, "mx.example", 25); secure {
		t.Fatal("an unvalidated answer was reported secure")
	}
	if recs, _, err := r.LookupTLSA(ctx, "none.example", 25); err != nil || len(recs) != 0 {
		t.Fatalf("no records: %v, %v", recs, err)
	}
}

func TestAnUnreachableResolverIsAnError(t *testing.T) {
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	addr := pc.LocalAddr().String()
	pc.Close()
	r := &Resolver{Server: addr, Timeout: 300 * time.Millisecond}
	if _, _, err := r.LookupTLSA(context.Background(), "mx.example", 25); err == nil {
		t.Fatal("no error from a dead resolver")
	}
}

type pki struct {
	caKey   *ecdsa.PrivateKey
	ca      *x509.Certificate
	leafKey *ecdsa.PrivateKey
	leaf    *x509.Certificate
}

func newPKI(t *testing.T, host string) *pki {
	t.Helper()
	p := &pki{}
	p.caKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &p.caKey.PublicKey, p.caKey)
	p.ca, _ = x509.ParseCertificate(der)
	p.leafKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: host},
		DNSNames: []string{host}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, _ = x509.CreateCertificate(rand.Reader, leafTmpl, p.ca, &p.leafKey.PublicKey, p.caKey)
	p.leaf, _ = x509.ParseCertificate(der)
	return p
}

func (p *pki) state() tls.ConnectionState {
	return tls.ConnectionState{PeerCertificates: []*x509.Certificate{p.leaf, p.ca}}
}

func TestVerifyMatchesEveryUsableForm(t *testing.T) {
	p := newPKI(t, "mx.example")
	spki256 := sha256.Sum256(p.leaf.RawSubjectPublicKeyInfo)
	cert512 := sha512.Sum512(p.leaf.Raw)
	ca256 := sha256.Sum256(p.ca.RawSubjectPublicKeyInfo)

	good := [][]TLSA{
		{{3, 1, 1, spki256[:]}},
		{{3, 0, 2, cert512[:]}},
		{{3, 0, 0, p.leaf.Raw}},
		{{2, 1, 1, ca256[:]}},
		{{0, 1, 1, spki256[:]}, {3, 1, 1, spki256[:]}},
	}
	for _, recs := range good {
		if err := Verify(p.state(), "mx.example", recs); err != nil {
			t.Errorf("%v: %v", recs, err)
		}
	}

	other := newPKI(t, "mx.example")
	otherSPKI := sha256.Sum256(other.leaf.RawSubjectPublicKeyInfo)
	bad := [][]TLSA{
		{{3, 1, 1, otherSPKI[:]}},
		{{1, 1, 1, spki256[:]}},
		{{2, 1, 1, spki256[:]}},
		{{3, 1, 9, spki256[:]}},
	}
	for _, recs := range bad {
		if err := Verify(p.state(), "mx.example", recs); err == nil {
			t.Errorf("%v accepted", recs)
		}
	}
	if err := Verify(p.state(), "other.example", [][]TLSA{{{2, 1, 1, ca256[:]}}}[0]); err == nil {
		t.Error("DANE-TA must check the host name")
	}
	if err := Verify(tls.ConnectionState{}, "mx.example", good[0]); err == nil {
		t.Error("no certificate accepted")
	}
	if Usable([]TLSA{{0, 1, 1, nil}, {1, 0, 0, nil}}) || !Usable([]TLSA{{3, 1, 1, nil}}) {
		t.Error("Usable")
	}
}
