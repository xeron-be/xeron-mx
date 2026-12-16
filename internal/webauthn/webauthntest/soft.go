package webauthntest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
)

type Authenticator struct {
	key    *ecdsa.PrivateKey
	CredID []byte
	Count  uint32
}

func New() *Authenticator {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	id := make([]byte, 16)
	rand.Read(id)
	return &Authenticator{key: key, CredID: id}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func cborHead(major byte, n int) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 256:
		return []byte{major<<5 | 24, byte(n)}
	default:
		return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
	}
}

func cborInt(n int) []byte {
	if n >= 0 {
		return cborHead(0, n)
	}
	return cborHead(1, -1-n)
}

func cborBytes(b []byte) []byte { return append(cborHead(2, len(b)), b...) }
func cborText(s string) []byte  { return append(cborHead(3, len(s)), s...) }

func (a *Authenticator) cose() []byte {
	raw, _ := a.key.PublicKey.Bytes()
	x, y := raw[1:33], raw[33:]
	out := cborHead(5, 5)
	out = append(out, cborInt(1)...)
	out = append(out, cborInt(2)...)
	out = append(out, cborInt(3)...)
	out = append(out, cborInt(-7)...)
	out = append(out, cborInt(-1)...)
	out = append(out, cborInt(1)...)
	out = append(out, cborInt(-2)...)
	out = append(out, cborBytes(x)...)
	out = append(out, cborInt(-3)...)
	out = append(out, cborBytes(y)...)
	return out
}

func (a *Authenticator) authData(rpID string, attested bool) []byte {
	h := sha256.Sum256([]byte(rpID))
	flags := byte(0x01)
	if attested {
		flags |= 0x40
	}
	out := append(h[:], flags)
	var c [4]byte
	binary.BigEndian.PutUint32(c[:], a.Count)
	out = append(out, c[:]...)
	if attested {
		out = append(out, make([]byte, 16)...)
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(a.CredID)))
		out = append(out, l[:]...)
		out = append(out, a.CredID...)
		out = append(out, a.cose()...)
	}
	return out
}

func clientData(typ, challenge, origin string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": origin})
	return b
}

func (a *Authenticator) Register(rpID, origin, challenge string) map[string]string {
	att := cborHead(5, 3)
	att = append(att, cborText("fmt")...)
	att = append(att, cborText("none")...)
	att = append(att, cborText("attStmt")...)
	att = append(att, cborHead(5, 0)...)
	att = append(att, cborText("authData")...)
	att = append(att, cborBytes(a.authData(rpID, true))...)
	return map[string]string{
		"client_data_json":   b64(clientData("webauthn.create", challenge, origin)),
		"attestation_object": b64(att),
	}
}

func (a *Authenticator) Sign(rpID, origin, challenge string) map[string]string {
	a.Count++
	cd := clientData("webauthn.get", challenge, origin)
	ad := a.authData(rpID, false)
	h := sha256.Sum256(cd)
	d := sha256.Sum256(append(append([]byte(nil), ad...), h[:]...))
	sig, _ := ecdsa.SignASN1(rand.Reader, a.key, d[:])
	return map[string]string{
		"credential_id":      b64(a.CredID),
		"client_data_json":   b64(cd),
		"authenticator_data": b64(ad),
		"signature":          b64(sig),
	}
}
