package dane

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const typeTLSA = dnsmessage.Type(52)

type TLSA struct {
	Usage        uint8
	Selector     uint8
	MatchingType uint8
	Data         []byte
}

func (t TLSA) String() string {
	return fmt.Sprintf("%d %d %d %s", t.Usage, t.Selector, t.MatchingType, hex.EncodeToString(t.Data))
}

func (t TLSA) Usable() bool {
	return (t.Usage == 2 || t.Usage == 3) && t.Selector <= 1 && t.MatchingType <= 2
}

var ErrInsecure = errors.New("dane: the answer is not DNSSEC-validated")

type Resolver struct {
	Server  string
	Timeout time.Duration
}

func (r *Resolver) query(ctx context.Context, name string, qtype dnsmessage.Type) (*dnsmessage.Message, error) {
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	qname, err := dnsmessage.NewName(name)
	if err != nil {
		return nil, fmt.Errorf("dane: %q is not a DNS name: %w", name, err)
	}
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return nil, err
	}
	id := binary.BigEndian.Uint16(idb[:])

	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true, AuthenticData: true})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{Name: qname, Type: qtype, Class: dnsmessage.ClassINET}); err != nil {
		return nil, err
	}
	if err := b.StartAdditionals(); err != nil {
		return nil, err
	}
	var opt dnsmessage.ResourceHeader
	if err := opt.SetEDNS0(4096, dnsmessage.RCodeSuccess, true); err != nil {
		return nil, err
	}
	if err := b.OPTResource(opt, dnsmessage.OPTResource{}); err != nil {
		return nil, err
	}
	packet, err := b.Finish()
	if err != nil {
		return nil, err
	}

	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	resp, err := r.exchange(ctx, "udp", packet, id)
	if err == nil && resp.Header.Truncated {
		resp, err = r.exchange(ctx, "tcp", packet, id)
	}
	if err != nil {
		return nil, err
	}
	return resp, nil
}

func (r *Resolver) exchange(ctx context.Context, network string, packet []byte, id uint16) (*dnsmessage.Message, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, r.Server)
	if err != nil {
		return nil, fmt.Errorf("dane: resolver %s: %w", r.Server, err)
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}

	var raw []byte
	if network == "tcp" {
		framed := make([]byte, 2+len(packet))
		binary.BigEndian.PutUint16(framed, uint16(len(packet)))
		copy(framed[2:], packet)
		if _, err := conn.Write(framed); err != nil {
			return nil, err
		}
		var size [2]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return nil, err
		}
		raw = make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(conn, raw); err != nil {
			return nil, err
		}
	} else {
		if _, err := conn.Write(packet); err != nil {
			return nil, err
		}
		buf := make([]byte, 65535)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return nil, fmt.Errorf("dane: resolver %s: %w", r.Server, err)
			}
			if n >= 2 && binary.BigEndian.Uint16(buf[:2]) == id {
				raw = buf[:n]
				break
			}
		}
	}

	var msg dnsmessage.Message
	if err := msg.Unpack(raw); err != nil {
		return nil, fmt.Errorf("dane: malformed answer: %w", err)
	}
	if msg.Header.ID != id || !msg.Header.Response {
		return nil, errors.New("dane: answer does not match the query")
	}
	return &msg, nil
}

func (r *Resolver) answers(msg *dnsmessage.Message) (bool, error) {
	switch msg.Header.RCode {
	case dnsmessage.RCodeSuccess, dnsmessage.RCodeNameError:
	default:
		return false, fmt.Errorf("dane: resolver answered %s", msg.Header.RCode)
	}
	return msg.Header.AuthenticData, nil
}

func (r *Resolver) LookupTLSA(ctx context.Context, host string, port int) ([]TLSA, bool, error) {
	name := "_" + strconv.Itoa(port) + "._tcp." + strings.TrimSuffix(host, ".")
	msg, err := r.query(ctx, name, typeTLSA)
	if err != nil {
		return nil, false, err
	}
	secure, err := r.answers(msg)
	if err != nil {
		return nil, false, err
	}
	var out []TLSA
	for _, a := range msg.Answers {
		if a.Header.Type != typeTLSA {
			continue
		}
		u, ok := a.Body.(*dnsmessage.UnknownResource)
		if !ok || len(u.Data) < 4 {
			continue
		}
		out = append(out, TLSA{Usage: u.Data[0], Selector: u.Data[1], MatchingType: u.Data[2],
			Data: append([]byte(nil), u.Data[3:]...)})
	}
	return out, secure, nil
}

func (r *Resolver) LookupMX(ctx context.Context, domain string) ([]string, bool, error) {
	msg, err := r.query(ctx, domain, dnsmessage.TypeMX)
	if err != nil {
		return nil, false, err
	}
	secure, err := r.answers(msg)
	if err != nil {
		return nil, false, err
	}
	type mx struct {
		pref uint16
		host string
	}
	var list []mx
	for _, a := range msg.Answers {
		if body, ok := a.Body.(*dnsmessage.MXResource); ok {
			list = append(list, mx{body.Pref, strings.TrimSuffix(body.MX.String(), ".")})
		}
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].pref < list[j].pref })
	hosts := make([]string, len(list))
	for i, m := range list {
		hosts[i] = m.host
	}
	return hosts, secure, nil
}

func Verify(cs tls.ConnectionState, host string, records []TLSA) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("dane: the server presented no certificate")
	}
	leaf := cs.PeerCertificates[0]
	var last error = errors.New("dane: no TLSA record matches the certificate")
	for _, rec := range records {
		if !rec.Usable() {
			continue
		}
		switch rec.Usage {
		case 3:
			if matches(rec, leaf) {
				return nil
			}
		case 2:
			for _, ca := range cs.PeerCertificates[1:] {
				if !matches(rec, ca) {
					continue
				}
				if err := chainsTo(cs.PeerCertificates, ca, host); err != nil {
					last = err
					continue
				}
				return nil
			}
		}
	}
	return last
}

func matches(rec TLSA, cert *x509.Certificate) bool {
	var data []byte
	switch rec.Selector {
	case 0:
		data = cert.Raw
	case 1:
		data = cert.RawSubjectPublicKeyInfo
	default:
		return false
	}
	switch rec.MatchingType {
	case 0:
	case 1:
		sum := sha256.Sum256(data)
		data = sum[:]
	case 2:
		sum := sha512.Sum512(data)
		data = sum[:]
	default:
		return false
	}
	return bytes.Equal(data, rec.Data)
}

func chainsTo(chain []*x509.Certificate, anchor *x509.Certificate, host string) error {
	roots := x509.NewCertPool()
	roots.AddCert(anchor)
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	_, err := chain[0].Verify(x509.VerifyOptions{
		DNSName: strings.TrimSuffix(host, "."), Roots: roots, Intermediates: inter,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return fmt.Errorf("dane: the chain does not lead to the DANE-TA certificate for %s: %w", host, err)
	}
	return nil
}

func Usable(records []TLSA) bool {
	for _, r := range records {
		if r.Usable() {
			return true
		}
	}
	return false
}
