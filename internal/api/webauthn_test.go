package api

import (
	"context"
	"net/http"
	"testing"

	"github.com/xeron-be/xeron-mx/internal/auth"
	"github.com/xeron-be/xeron-mx/internal/config"
	"github.com/xeron-be/xeron-mx/internal/store"
	"github.com/xeron-be/xeron-mx/internal/webauthn/webauthntest"
)

const testOrigin = "https://mx2.test.example"

func withBaseURL(c *config.Config) { c.HTTP.BaseURL = testOrigin }

func registerKey(t *testing.T, a *testAPI, cookie *http.Cookie, key *webauthntest.Authenticator) {
	t.Helper()
	rec := a.do(t, "POST", "/api/v1/auth/webauthn/register/begin", map[string]any{"password": testPassword}, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("begin: %d %s", rec.Code, rec.Body.String())
	}
	pk := decodeBody(t, rec)["publicKey"].(map[string]any)
	if pk["rp"].(map[string]any)["id"] != "mx2.test.example" || pk["attestation"] != "none" {
		t.Fatalf("options = %v", pk)
	}
	body := key.Register("mx2.test.example", testOrigin, pk["challenge"].(string))
	body["name"] = "YubiKey"
	rec = a.do(t, "POST", "/api/v1/auth/webauthn/register/finish", body, cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("finish: %d %s", rec.Code, rec.Body.String())
	}
}

func loginWithKey(t *testing.T, a *testAPI, key *webauthntest.Authenticator, origin string) int {
	t.Helper()
	creds := map[string]any{"email": "admin@test.example", "password": testPassword}
	rec := a.do(t, "POST", "/api/v1/auth/login", creds, nil)
	body := decodeBody(t, rec)
	if rec.Code != http.StatusUnauthorized || body["error"] != ErrSecondFactorRequired {
		t.Fatalf("first step: %d %v", rec.Code, body)
	}
	challenge := body["webauthn"].(map[string]any)["challenge"].(string)
	creds["webauthn"] = key.Sign("mx2.test.example", origin, challenge)
	return a.do(t, "POST", "/api/v1/auth/login", creds, nil).Code
}

func TestSecurityKeyRegistrationAndLogin(t *testing.T) {
	a := newTestAPIWith(t, withBaseURL)
	cookie := a.setup(t)
	key := webauthntest.New()
	registerKey(t, a, cookie, key)

	list := decodeBody(t, a.do(t, "GET", "/api/v1/auth/webauthn", nil, cookie))["credentials"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["name"] != "YubiKey" {
		t.Fatalf("credentials = %v", list)
	}
	if me := decodeBody(t, a.do(t, "GET", "/api/v1/auth/me", nil, cookie)); me["webauthn_credentials"] != float64(1) {
		t.Fatalf("me = %v", me)
	}

	if code := loginWithKey(t, a, key, testOrigin); code != http.StatusOK {
		t.Fatalf("login with the key: %d", code)
	}
	if code := loginWithKey(t, a, key, "https://evil.example"); code != http.StatusUnauthorized {
		t.Fatalf("SECURITY: an assertion from another origin logged in: %d", code)
	}
	if code := loginWithKey(t, a, webauthntest.New(), testOrigin); code != http.StatusUnauthorized {
		t.Fatalf("SECURITY: an unregistered key logged in: %d", code)
	}

	rec := a.do(t, "POST", "/api/v1/auth/login", map[string]any{"email": "admin@test.example", "password": "wrong password here"}, nil)
	if body := decodeBody(t, rec); body["webauthn"] != nil {
		t.Fatal("SECURITY: a challenge was issued before the password was checked")
	}

	creds := map[string]any{"email": "admin@test.example", "password": testPassword}
	body := decodeBody(t, a.do(t, "POST", "/api/v1/auth/login", creds, nil))
	challenge := body["webauthn"].(map[string]any)["challenge"].(string)
	creds["webauthn"] = key.Sign("mx2.test.example", testOrigin, challenge)
	if rec := a.do(t, "POST", "/api/v1/auth/login", creds, nil); rec.Code != http.StatusOK {
		t.Fatalf("login: %d", rec.Code)
	}
	if rec := a.do(t, "POST", "/api/v1/auth/login", creds, nil); rec.Code != http.StatusUnauthorized {
		t.Fatal("SECURITY: a replayed assertion logged in again")
	}
}

func TestRegisteringNeedsThePasswordAndAFreshChallenge(t *testing.T) {
	a := newTestAPIWith(t, withBaseURL)
	cookie := a.setup(t)
	if rec := a.do(t, "POST", "/api/v1/auth/webauthn/register/begin", map[string]any{"password": "nope nope nope"}, cookie); rec.Code != http.StatusUnauthorized {
		t.Fatalf("begin with a wrong password: %d", rec.Code)
	}
	key := webauthntest.New()
	body := key.Register("mx2.test.example", testOrigin, "bm90LWlzc3VlZC1ieS10aGUtc2VydmVy")
	if rec := a.do(t, "POST", "/api/v1/auth/webauthn/register/finish", body, cookie); rec.Code != http.StatusBadRequest {
		t.Fatalf("SECURITY: a key registered against a challenge the server never issued: %d", rec.Code)
	}
	token := a.mintToken(t, cookie, "auto", store.RoleAdmin)
	if rec := a.doAuth(t, "POST", "/api/v1/auth/webauthn/register/begin", token, map[string]any{"password": testPassword}); rec.Code != http.StatusForbidden {
		t.Fatalf("SECURITY: an API token registered a key for its owner: %d", rec.Code)
	}
}

func TestRemovingAKeyNeedsThePassword(t *testing.T) {
	a := newTestAPIWith(t, withBaseURL)
	cookie := a.setup(t)
	registerKey(t, a, cookie, webauthntest.New())
	ctx := context.Background()
	u, _ := a.db.UserByEmail(ctx, "admin@test.example")
	list, _ := a.db.WebAuthnCredentialsFor(ctx, u.ID)
	path := "/api/v1/auth/webauthn/" + itoa(list[0].ID)
	if rec := a.do(t, "DELETE", path, map[string]any{"password": "wrong wrong wrong"}, cookie); rec.Code != http.StatusUnauthorized {
		t.Fatalf("delete with a wrong password: %d", rec.Code)
	}
	if rec := a.do(t, "DELETE", path, map[string]any{"password": testPassword}, cookie); rec.Code != http.StatusOK {
		t.Fatalf("delete: %d", rec.Code)
	}
	if n, _ := a.db.CountWebAuthnCredentials(ctx, u.ID); n != 0 {
		t.Fatal("the key survived")
	}
}

func TestAdminsMustSetUpASecondFactorWhenRequired(t *testing.T) {
	a := newTestAPIWith(t, func(c *config.Config) { withBaseURL(c); c.HTTP.RequireAdmin2FA = true })
	cookie := a.setup(t)

	if rec := a.do(t, "GET", "/api/v1/domains", nil, cookie); rec.Code != http.StatusForbidden ||
		decodeBody(t, rec)["error"] != ErrSecondFactorSetupRequired {
		t.Fatalf("SECURITY: an admin without a second factor reached the panel: %d", rec.Code)
	}
	me := decodeBody(t, a.do(t, "GET", "/api/v1/auth/me", nil, cookie))
	if me["second_factor_setup_required"] != true {
		t.Fatalf("me = %v", me)
	}
	token := a.mintTokenDirect(t, store.RoleAdmin)
	if rec := a.doAuth(t, "GET", "/api/v1/domains", token, nil); rec.Code != http.StatusOK {
		t.Fatalf("API tokens are not held to the panel's rule: %d", rec.Code)
	}

	registerKey(t, a, cookie, webauthntest.New())
	if rec := a.do(t, "GET", "/api/v1/domains", nil, cookie); rec.Code != http.StatusOK {
		t.Fatalf("after registering a key: %d", rec.Code)
	}
	if me := decodeBody(t, a.do(t, "GET", "/api/v1/auth/me", nil, cookie)); me["second_factor_setup_required"] != false {
		t.Fatalf("me = %v", me)
	}
}

func TestResettingASecondFactorAlsoRemovesSecurityKeys(t *testing.T) {
	a := newTestAPIWith(t, withBaseURL)
	cookie := a.setup(t)
	rec := a.do(t, "POST", "/api/v1/users", map[string]any{"email": "second@test.example", "role": "admin", "password": testPassword}, cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create user: %d %s", rec.Code, rec.Body.String())
	}
	id := int64(decodeBody(t, rec)["id"].(float64))
	ctx := context.Background()
	a.db.AddWebAuthnCredential(ctx, &store.WebAuthnCredential{UserID: id, CredentialID: []byte("k"), PublicKey: []byte{1}})

	if rec := a.do(t, "PATCH", "/api/v1/users/"+itoa(id), map[string]any{"reset_totp": true}, cookie); rec.Code != http.StatusOK {
		t.Fatalf("reset: %d %s", rec.Code, rec.Body.String())
	}
	if n, _ := a.db.CountWebAuthnCredentials(ctx, id); n != 0 {
		t.Fatal("the reset left a security key in place")
	}
}

func (a *testAPI) mintTokenDirect(t *testing.T, role string) string {
	t.Helper()
	ctx := context.Background()
	u, err := a.db.UserByEmail(ctx, "admin@test.example")
	if err != nil {
		t.Fatal(err)
	}
	raw, hash, prefix, err := auth.NewAPIToken()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.CreateAPIToken(ctx, &store.APIToken{Name: "direct", Prefix: prefix, Role: role, CreatedBy: &u.ID}, hash); err != nil {
		t.Fatal(err)
	}
	return raw
}
