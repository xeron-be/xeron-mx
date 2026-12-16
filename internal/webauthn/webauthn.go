package webauthn

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	AlgES256 = -7
	AlgEdDSA = -8
	AlgRS256 = -257

	flagUP = 0x01
	flagAT = 0x40
	flagED = 0x80

	ChallengeTTL = 5 * time.Minute
)

var ErrVerify = errors.New("webauthn: verification failed")

func fail(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrVerify, fmt.Sprintf(format, args...))
}

type RP struct {
	ID      string
	Name    string
	Origins []string
}

func (rp RP) originAllowed(origin string) bool {
	for _, o := range rp.Origins {
		if strings.EqualFold(strings.TrimRight(o, "/"), strings.TrimRight(origin, "/")) {
			return true
		}
	}
	return false
}

func Encode(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func Decode(s string) ([]byte, error) {
	s = strings.TrimRight(s, "=")
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(s)
}

type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

func (rp RP) checkClientData(raw []byte, wantType string, challenge []byte) error {
	var cd clientData
	if err := json.Unmarshal(raw, &cd); err != nil {
		return fail("client data is not JSON")
	}
	if cd.Type != wantType {
		return fail("client data type is %q, want %q", cd.Type, wantType)
	}
	got, err := Decode(cd.Challenge)
	if err != nil || subtle.ConstantTimeCompare(got, challenge) != 1 {
		return fail("the challenge does not match")
	}
	if cd.CrossOrigin {
		return fail("cross-origin ceremonies are refused")
	}
	if !rp.originAllowed(cd.Origin) {
		return fail("origin %q is not this server", cd.Origin)
	}
	return nil
}

type authData struct {
	rpIDHash  []byte
	flags     byte
	signCount uint32
	credID    []byte
	coseKey   []byte
}

func parseAuthData(b []byte, wantCredential bool) (*authData, error) {
	if len(b) < 37 {
		return nil, fail("authenticator data too short")
	}
	ad := &authData{rpIDHash: b[:32], flags: b[32], signCount: binary.BigEndian.Uint32(b[33:37])}
	rest := b[37:]
	if ad.flags&flagAT != 0 {
		if len(rest) < 18 {
			return nil, fail("attested credential data too short")
		}
		n := int(binary.BigEndian.Uint16(rest[16:18]))
		rest = rest[18:]
		if n == 0 || n > 1023 || len(rest) < n {
			return nil, fail("bad credential id length")
		}
		ad.credID = rest[:n]
		rest = rest[n:]
		_, used, err := decodeCBOR(rest)
		if err != nil {
			return nil, fail("credential public key is not CBOR")
		}
		ad.coseKey = append([]byte(nil), rest[:used]...)
		rest = rest[used:]
	}
	if ad.flags&flagED != 0 {
		_, used, err := decodeCBOR(rest)
		if err != nil {
			return nil, fail("extensions are not CBOR")
		}
		rest = rest[used:]
	}
	if len(rest) != 0 {
		return nil, fail("trailing bytes after authenticator data")
	}
	if wantCredential && ad.credID == nil {
		return nil, fail("no attested credential in a registration")
	}
	return ad, nil
}

func (rp RP) checkAuthData(ad *authData) error {
	want := sha256.Sum256([]byte(rp.ID))
	if subtle.ConstantTimeCompare(ad.rpIDHash, want[:]) != 1 {
		return fail("the credential is for another site")
	}
	if ad.flags&flagUP == 0 {
		return fail("user presence was not confirmed")
	}
	return nil
}

type Credential struct {
	ID        []byte
	PublicKey []byte
	SignCount uint32
}

func (rp RP) VerifyRegistration(clientDataJSON, attestationObject, challenge []byte) (*Credential, error) {
	if err := rp.checkClientData(clientDataJSON, "webauthn.create", challenge); err != nil {
		return nil, err
	}
	v, used, err := decodeCBOR(attestationObject)
	if err != nil || used != len(attestationObject) {
		return nil, fail("attestation object is not CBOR")
	}
	obj, ok := v.(map[any]any)
	if !ok {
		return nil, fail("attestation object is not a map")
	}
	raw, ok := obj["authData"].([]byte)
	if !ok {
		return nil, fail("attestation object has no authData")
	}
	ad, err := parseAuthData(raw, true)
	if err != nil {
		return nil, err
	}
	if err := rp.checkAuthData(ad); err != nil {
		return nil, err
	}
	if _, err := ParseKey(ad.coseKey); err != nil {
		return nil, err
	}
	return &Credential{ID: append([]byte(nil), ad.credID...), PublicKey: ad.coseKey, SignCount: ad.signCount}, nil
}

func (rp RP) VerifyAssertion(cred *Credential, clientDataJSON, authenticatorData, signature, challenge []byte) (uint32, error) {
	if err := rp.checkClientData(clientDataJSON, "webauthn.get", challenge); err != nil {
		return 0, err
	}
	ad, err := parseAuthData(authenticatorData, false)
	if err != nil {
		return 0, err
	}
	if err := rp.checkAuthData(ad); err != nil {
		return 0, err
	}
	key, err := ParseKey(cred.PublicKey)
	if err != nil {
		return 0, err
	}
	cdHash := sha256.Sum256(clientDataJSON)
	signed := append(append([]byte(nil), authenticatorData...), cdHash[:]...)
	if err := key.verify(signed, signature); err != nil {
		return 0, err
	}
	if (ad.signCount != 0 || cred.SignCount != 0) && ad.signCount <= cred.SignCount {
		return 0, fail("the signature counter went backwards: the key may have been cloned")
	}
	return ad.signCount, nil
}

type PublicKey struct {
	Alg int64
	ec  *ecdsa.PublicKey
	ed  ed25519.PublicKey
	rsa *rsa.PublicKey
}

func ParseKey(cose []byte) (*PublicKey, error) {
	v, _, err := decodeCBOR(cose)
	if err != nil {
		return nil, fail("public key is not CBOR")
	}
	m, ok := v.(map[any]any)
	if !ok {
		return nil, fail("public key is not a COSE map")
	}
	num := func(k int64) (int64, bool) { n, ok := m[k].(int64); return n, ok }
	bin := func(k int64) []byte { b, _ := m[k].([]byte); return b }
	kty, _ := num(1)
	alg, _ := num(3)
	switch alg {
	case AlgES256:
		crv, _ := num(-1)
		x, y := bin(-2), bin(-3)
		if kty != 2 || crv != 1 || len(x) != 32 || len(y) != 32 {
			return nil, fail("bad ES256 key")
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		if err != nil {
			return nil, fail("ES256 key is not on the curve")
		}
		return &PublicKey{Alg: alg, ec: pub}, nil
	case AlgEdDSA:
		crv, _ := num(-1)
		x := bin(-2)
		if kty != 1 || crv != 6 || len(x) != ed25519.PublicKeySize {
			return nil, fail("bad Ed25519 key")
		}
		return &PublicKey{Alg: alg, ed: ed25519.PublicKey(x)}, nil
	case AlgRS256:
		n, e := bin(-1), bin(-2)
		if kty != 3 || len(n) < 256 || len(e) == 0 || len(e) > 4 {
			return nil, fail("bad RS256 key")
		}
		exp := 0
		for _, b := range e {
			exp = exp<<8 | int(b)
		}
		return &PublicKey{Alg: alg, rsa: &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: exp}}, nil
	}
	return nil, fail("unsupported algorithm %d", alg)
}

func (k *PublicKey) verify(msg, sig []byte) error {
	switch {
	case k.ec != nil:
		h := sha256.Sum256(msg)
		if !ecdsa.VerifyASN1(k.ec, h[:], sig) {
			return fail("bad signature")
		}
	case k.ed != nil:
		if !ed25519.Verify(k.ed, msg, sig) {
			return fail("bad signature")
		}
	case k.rsa != nil:
		h := sha256.Sum256(msg)
		if err := rsa.VerifyPKCS1v15(k.rsa, crypto.SHA256, h[:], sig); err != nil {
			return fail("bad signature")
		}
	default:
		return fail("no key")
	}
	return nil
}

const (
	KindRegister = "register"
	KindLogin    = "login"
)

type pending struct {
	userID  int64
	kind    string
	expires time.Time
}

type Challenges struct {
	mu   sync.Mutex
	m    map[string]pending
	now  func() time.Time
	size int
}

func NewChallenges() *Challenges {
	return &Challenges{m: map[string]pending{}, now: time.Now, size: 10000}
}

func (c *Challenges) New(userID int64, kind string) ([]byte, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for k, p := range c.m {
		if now.After(p.expires) {
			delete(c.m, k)
		}
	}
	if len(c.m) >= c.size {
		return nil, errors.New("webauthn: too many ceremonies in progress")
	}
	c.m[string(b)] = pending{userID: userID, kind: kind, expires: now.Add(ChallengeTTL)}
	return b, nil
}

func (c *Challenges) Take(challenge []byte, userID int64, kind string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.m[string(challenge)]
	if !ok {
		return false
	}
	delete(c.m, string(challenge))
	return p.userID == userID && p.kind == kind && !c.now().After(p.expires)
}

func ChallengeFrom(clientDataJSON []byte) ([]byte, error) {
	var cd clientData
	if err := json.Unmarshal(clientDataJSON, &cd); err != nil {
		return nil, fail("client data is not JSON")
	}
	return Decode(cd.Challenge)
}

func OriginOf(baseURL string) string {
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}
