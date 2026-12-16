package webauthn

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"sort"
	"testing"
	"time"
)

type kv struct {
	k any
	v any
}

func enc(v any) []byte {
	head := func(major byte, n uint64) []byte {
		switch {
		case n < 24:
			return []byte{major<<5 | byte(n)}
		case n < 256:
			return []byte{major<<5 | 24, byte(n)}
		case n < 65536:
			b := []byte{major<<5 | 25, 0, 0}
			binary.BigEndian.PutUint16(b[1:], uint16(n))
			return b
		default:
			b := []byte{major<<5 | 26, 0, 0, 0, 0}
			binary.BigEndian.PutUint32(b[1:], uint32(n))
			return b
		}
	}
	switch x := v.(type) {
	case int:
		return enc(int64(x))
	case int64:
		if x >= 0 {
			return head(0, uint64(x))
		}
		return head(1, uint64(-1-x))
	case []byte:
		return append(head(2, uint64(len(x))), x...)
	case string:
		return append(head(3, uint64(len(x))), x...)
	case []kv:
		out := head(5, uint64(len(x)))
		for _, e := range x {
			out = append(out, enc(e.k)...)
			out = append(out, enc(e.v)...)
		}
		return out
	}
	panic("enc")
}

type authenticator struct {
	alg    int64
	ec     *ecdsa.PrivateKey
	ed     ed25519.PrivateKey
	rsaKey *rsa.PrivateKey
	credID []byte
	count  uint32
}

func newAuthenticator(t *testing.T, alg int64) *authenticator {
	t.Helper()
	a := &authenticator{alg: alg, credID: []byte("credential-id-0123456789")}
	switch alg {
	case AlgES256:
		a.ec, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case AlgEdDSA:
		_, a.ed, _ = ed25519.GenerateKey(rand.Reader)
	case AlgRS256:
		a.rsaKey, _ = rsa.GenerateKey(rand.Reader, 2048)
	}
	return a
}

func (a *authenticator) cose() []byte {
	switch a.alg {
	case AlgES256:
		raw, _ := a.ec.PublicKey.Bytes()
		x, y := raw[1:33], raw[33:]
		return enc([]kv{{1, 2}, {3, AlgES256}, {-1, 1}, {-2, x}, {-3, y}})
	case AlgEdDSA:
		return enc([]kv{{1, 1}, {3, AlgEdDSA}, {-1, 6}, {-2, []byte(a.ed.Public().(ed25519.PublicKey))}})
	default:
		e := big.NewInt(int64(a.rsaKey.E)).Bytes()
		return enc([]kv{{1, 3}, {3, AlgRS256}, {-1, a.rsaKey.N.Bytes()}, {-2, e}})
	}
}

func (a *authenticator) authData(rpID string, flags byte, attested bool) []byte {
	h := sha256.Sum256([]byte(rpID))
	out := append([]byte(nil), h[:]...)
	out = append(out, flags)
	var c [4]byte
	binary.BigEndian.PutUint32(c[:], a.count)
	out = append(out, c[:]...)
	if attested {
		out = append(out, make([]byte, 16)...)
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(a.credID)))
		out = append(out, l[:]...)
		out = append(out, a.credID...)
		out = append(out, a.cose()...)
	}
	return out
}

func clientJSON(typ string, challenge []byte, origin string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": Encode(challenge), "origin": origin})
	return b
}

func (a *authenticator) register(rpID, origin string, challenge []byte) (cd, att []byte) {
	cd = clientJSON("webauthn.create", challenge, origin)
	att = enc([]kv{{"fmt", "none"}, {"attStmt", []kv{}}, {"authData", a.authData(rpID, flagUP|flagAT, true)}})
	return
}

func (a *authenticator) sign(rpID, origin string, challenge []byte) (cd, ad, sig []byte) {
	a.count++
	cd = clientJSON("webauthn.get", challenge, origin)
	ad = a.authData(rpID, flagUP, false)
	h := sha256.Sum256(cd)
	msg := append(append([]byte(nil), ad...), h[:]...)
	switch a.alg {
	case AlgES256:
		d := sha256.Sum256(msg)
		sig, _ = ecdsa.SignASN1(rand.Reader, a.ec, d[:])
	case AlgEdDSA:
		sig = ed25519.Sign(a.ed, msg)
	default:
		d := sha256.Sum256(msg)
		sig, _ = rsa.SignPKCS1v15(rand.Reader, a.rsaKey, crypto.SHA256, d[:])
	}
	return
}

var rp = RP{ID: "mx2.example.com", Name: "XeronMX", Origins: []string{"https://mx2.example.com"}}

func TestRegisterAndSignInWithEveryAlgorithm(t *testing.T) {
	for _, alg := range []int64{AlgES256, AlgEdDSA, AlgRS256} {
		a := newAuthenticator(t, alg)
		challenge := []byte("registration-challenge-32-bytes!")
		cd, att := a.register(rp.ID, "https://mx2.example.com", challenge)
		cred, err := rp.VerifyRegistration(cd, att, challenge)
		if err != nil {
			t.Fatalf("alg %d: register: %v", alg, err)
		}
		if string(cred.ID) != string(a.credID) {
			t.Fatalf("alg %d: credential id %q", alg, cred.ID)
		}

		for i := 0; i < 2; i++ {
			ch := []byte("login-challenge-" + string(rune('a'+i)))
			cd, ad, sig := a.sign(rp.ID, "https://mx2.example.com", ch)
			count, err := rp.VerifyAssertion(cred, cd, ad, sig, ch)
			if err != nil {
				t.Fatalf("alg %d: assertion %d: %v", alg, i, err)
			}
			cred.SignCount = count
		}
	}
}

func TestAssertionsThatMustFail(t *testing.T) {
	a := newAuthenticator(t, AlgES256)
	reg := []byte("reg")
	cd, att := a.register(rp.ID, "https://mx2.example.com", reg)
	cred, err := rp.VerifyRegistration(cd, att, reg)
	if err != nil {
		t.Fatal(err)
	}
	ch := []byte("challenge")

	cases := map[string]func() ([]byte, []byte, []byte, []byte){
		"wrong challenge": func() ([]byte, []byte, []byte, []byte) {
			cd, ad, sig := a.sign(rp.ID, "https://mx2.example.com", []byte("other"))
			return cd, ad, sig, ch
		},
		"wrong origin": func() ([]byte, []byte, []byte, []byte) {
			cd, ad, sig := a.sign(rp.ID, "https://evil.example", ch)
			return cd, ad, sig, ch
		},
		"wrong rp id": func() ([]byte, []byte, []byte, []byte) {
			cd, ad, sig := a.sign("evil.example", "https://mx2.example.com", ch)
			return cd, ad, sig, ch
		},
		"tampered data": func() ([]byte, []byte, []byte, []byte) {
			cd, ad, sig := a.sign(rp.ID, "https://mx2.example.com", ch)
			ad[33] ^= 0xff
			return cd, ad, sig, ch
		},
		"registration used as login": func() ([]byte, []byte, []byte, []byte) {
			cd, ad, sig := a.sign(rp.ID, "https://mx2.example.com", ch)
			var m map[string]any
			json.Unmarshal(cd, &m)
			m["type"] = "webauthn.create"
			cd, _ = json.Marshal(m)
			return cd, ad, sig, ch
		},
		"no user presence": func() ([]byte, []byte, []byte, []byte) {
			a.count++
			cd := clientJSON("webauthn.get", ch, "https://mx2.example.com")
			ad := a.authData(rp.ID, 0, false)
			h := sha256.Sum256(cd)
			d := sha256.Sum256(append(append([]byte(nil), ad...), h[:]...))
			sig, _ := ecdsa.SignASN1(rand.Reader, a.ec, d[:])
			return cd, ad, sig, ch
		},
		"other key": func() ([]byte, []byte, []byte, []byte) {
			b := newAuthenticator(t, AlgES256)
			b.count = 100
			cd, ad, sig := b.sign(rp.ID, "https://mx2.example.com", ch)
			return cd, ad, sig, ch
		},
	}
	for name, build := range cases {
		cd, ad, sig, want := build()
		if _, err := rp.VerifyAssertion(cred, cd, ad, sig, want); !errors.Is(err, ErrVerify) {
			t.Errorf("%s: err = %v; want a verification failure", name, err)
		}
	}

	cred.SignCount = 1000
	cd2, ad, sig := a.sign(rp.ID, "https://mx2.example.com", ch)
	if _, err := rp.VerifyAssertion(cred, cd2, ad, sig, ch); err == nil {
		t.Error("a counter that went backwards was accepted")
	}
}

func TestRegistrationsThatMustFail(t *testing.T) {
	a := newAuthenticator(t, AlgES256)
	ch := []byte("c")
	cd, att := a.register(rp.ID, "https://mx2.example.com", ch)
	if _, err := rp.VerifyRegistration(cd, att, []byte("d")); err == nil {
		t.Error("wrong challenge accepted")
	}
	if _, err := rp.VerifyRegistration(cd, att[:len(att)-3], ch); err == nil {
		t.Error("truncated attestation accepted")
	}
	noCred := enc([]kv{{"fmt", "none"}, {"attStmt", []kv{}}, {"authData", a.authData(rp.ID, flagUP, false)}})
	if _, err := rp.VerifyRegistration(cd, noCred, ch); err == nil {
		t.Error("registration without a credential accepted")
	}
	a.alg = -999
	bad := enc([]kv{{"fmt", "none"}, {"attStmt", []kv{}}, {"authData", func() []byte {
		h := sha256.Sum256([]byte(rp.ID))
		out := append(h[:], flagUP|flagAT, 0, 0, 0, 0)
		out = append(out, make([]byte, 16)...)
		out = append(out, 0, 1, 'x')
		return append(out, enc([]kv{{1, 2}, {3, -999}})...)
	}()}})
	if _, err := rp.VerifyRegistration(cd, bad, ch); err == nil {
		t.Error("unsupported algorithm accepted")
	}
}

func TestCBORDecoderRejectsHostileInput(t *testing.T) {
	for name, b := range map[string][]byte{
		"empty":         {},
		"indefinite":    {0x9f, 0x01, 0xff},
		"huge array":    {0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		"short bytes":   {0x45, 1, 2},
		"duplicate key": {0xa2, 0x01, 0x01, 0x01, 0x02},
		"float":         {0xfb, 0, 0, 0, 0, 0, 0, 0, 0},
		"nested too far": func() []byte {
			b := make([]byte, 40)
			for i := range b {
				b[i] = 0x81
			}
			return append(b, 0)
		}(),
	} {
		if _, _, err := decodeCBOR(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	v, n, err := decodeCBOR(enc([]kv{{"a", []byte{1}}, {-3, "x"}}))
	if err != nil || n != 8 {
		t.Fatalf("decode = %v, %d, %v", v, n, err)
	}
	m := v.(map[any]any)
	keys := []string{}
	for k := range m {
		keys = append(keys, func() string { s, _ := k.(string); return s }())
	}
	sort.Strings(keys)
	if len(m) != 2 || string(m["a"].([]byte)) != "\x01" || m[int64(-3)] != "x" {
		t.Fatalf("map = %v", m)
	}
}

func TestChallengesAreSingleUseBoundAndExpire(t *testing.T) {
	c := NewChallenges()
	now := time.Now()
	c.now = func() time.Time { return now }
	ch, err := c.New(7, KindLogin)
	if err != nil {
		t.Fatal(err)
	}
	if c.Take(ch, 8, KindLogin) {
		t.Fatal("another user's challenge accepted")
	}
	ch, _ = c.New(7, KindLogin)
	if c.Take(ch, 7, KindRegister) {
		t.Fatal("a login challenge used to register")
	}
	ch, _ = c.New(7, KindLogin)
	if !c.Take(ch, 7, KindLogin) || c.Take(ch, 7, KindLogin) {
		t.Fatal("a challenge must work exactly once")
	}
	ch, _ = c.New(7, KindLogin)
	now = now.Add(ChallengeTTL + time.Second)
	if c.Take(ch, 7, KindLogin) {
		t.Fatal("an expired challenge was accepted")
	}
}
