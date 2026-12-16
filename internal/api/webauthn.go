package api

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/xeron-be/xeron-mx/internal/store"
	"github.com/xeron-be/xeron-mx/internal/webauthn"
)

const (
	EventWebAuthnAdded   = "webauthn_key_added"
	EventWebAuthnRemoved = "webauthn_key_removed"
)

func (s *Server) relyingParty(r *http.Request) webauthn.RP {
	if s.cfg.BaseURL != "" {
		if u, err := url.Parse(s.cfg.BaseURL); err == nil && u.Host != "" {
			return webauthn.RP{ID: u.Hostname(), Name: "XeronMX", Origins: []string{webauthn.OriginOf(s.cfg.BaseURL)}}
		}
	}
	host := r.Host
	name := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		name = h
	}
	return webauthn.RP{ID: name, Name: "XeronMX", Origins: []string{"https://" + host, "http://" + host}}
}

func (s *Server) secondFactorMissing(ctx context.Context, u *store.User) bool {
	if u.TOTPEnabled || !u.HasPassword() {
		return false
	}
	n, err := s.db.CountWebAuthnCredentials(ctx, u.ID)
	return err == nil && n == 0
}

func setupAllowedWithout2FA(path string) bool {
	switch path {
	case "/api/v1/auth/me", "/api/v1/auth/logout", "/api/v1/auth/password":
		return true
	}
	return strings.HasPrefix(path, "/api/v1/auth/totp/") || strings.HasPrefix(path, "/api/v1/auth/webauthn")
}

func (s *Server) mustSetUp2FA(r *http.Request, u *store.User) bool {
	return s.cfg.RequireAdmin2FA && u.Role == store.RoleAdmin && !setupAllowedWithout2FA(r.URL.Path) &&
		s.secondFactorMissing(r.Context(), u)
}

type webauthnCredentialJSON struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	CreatedAt  any    `json:"created_at"`
	LastUsedAt any    `json:"last_used_at"`
}

func (s *Server) handleListWebAuthn(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	list, err := s.db.WebAuthnCredentialsFor(r.Context(), u.ID)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, ErrInternal)
		return
	}
	out := make([]webauthnCredentialJSON, 0, len(list))
	for _, c := range list {
		out = append(out, webauthnCredentialJSON{ID: c.ID, Name: c.Name, CreatedAt: c.CreatedAt, LastUsedAt: c.LastUsedAt})
	}
	s.ok(w, http.StatusOK, map[string]any{"credentials": out})
}

func (s *Server) handleWebAuthnRegisterBegin(w http.ResponseWriter, r *http.Request) {
	u, ok := s.accountGuard(w, r)
	if !ok {
		return
	}
	var req passwordReq
	if err := decode(w, r, &req); err != nil {
		s.fail(w, r, http.StatusBadRequest, ErrInvalidBody)
		return
	}
	if !s.passwordMatches(u, req.Password) {
		s.wrongPassword(w, r, u)
		return
	}
	existing, err := s.db.WebAuthnCredentialsFor(r.Context(), u.ID)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, ErrInternal)
		return
	}
	challenge, err := s.challenges.New(u.ID, webauthn.KindRegister)
	if err != nil {
		s.fail(w, r, http.StatusServiceUnavailable, ErrWebAuthnUnavailable)
		return
	}
	s.limiter.Reset(clientIP(r))
	rp := s.relyingParty(r)
	exclude := make([]map[string]any, 0, len(existing))
	for _, c := range existing {
		exclude = append(exclude, map[string]any{"type": "public-key", "id": webauthn.Encode(c.CredentialID)})
	}
	s.ok(w, http.StatusOK, map[string]any{"publicKey": map[string]any{
		"challenge": webauthn.Encode(challenge),
		"rp":        map[string]string{"id": rp.ID, "name": rp.Name},
		"user": map[string]string{
			"id": webauthn.Encode([]byte(strconv.FormatInt(u.ID, 10))), "name": u.Email, "displayName": u.Email,
		},
		"pubKeyCredParams": []map[string]any{
			{"type": "public-key", "alg": webauthn.AlgES256},
			{"type": "public-key", "alg": webauthn.AlgEdDSA},
			{"type": "public-key", "alg": webauthn.AlgRS256},
		},
		"timeout":                int(webauthn.ChallengeTTL.Milliseconds()),
		"attestation":            "none",
		"excludeCredentials":     exclude,
		"authenticatorSelection": map[string]any{"userVerification": "discouraged", "residentKey": "discouraged"},
	}})
}

type webauthnRegisterReq struct {
	Name              string `json:"name"`
	ClientDataJSON    string `json:"client_data_json"`
	AttestationObject string `json:"attestation_object"`
}

func (s *Server) handleWebAuthnRegisterFinish(w http.ResponseWriter, r *http.Request) {
	u, ok := s.accountGuard(w, r)
	if !ok {
		return
	}
	var req webauthnRegisterReq
	if err := decode(w, r, &req); err != nil {
		s.fail(w, r, http.StatusBadRequest, ErrInvalidBody)
		return
	}
	cd, err1 := webauthn.Decode(req.ClientDataJSON)
	att, err2 := webauthn.Decode(req.AttestationObject)
	if err1 != nil || err2 != nil {
		s.fail(w, r, http.StatusBadRequest, ErrWebAuthnFailed)
		return
	}
	challenge, err := webauthn.ChallengeFrom(cd)
	if err != nil || !s.challenges.Take(challenge, u.ID, webauthn.KindRegister) {
		s.fail(w, r, http.StatusBadRequest, ErrWebAuthnFailed)
		return
	}
	cred, err := s.relyingParty(r).VerifyRegistration(cd, att, challenge)
	if err != nil {
		s.log.Warn("security key registration refused", "email", u.Email, "error", err)
		s.fail(w, r, http.StatusBadRequest, ErrWebAuthnFailed)
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "Security key"
	}
	if len(name) > 64 {
		name = name[:64]
	}
	id, err := s.db.AddWebAuthnCredential(r.Context(), &store.WebAuthnCredential{
		UserID: u.ID, CredentialID: cred.ID, PublicKey: cred.PublicKey, SignCount: cred.SignCount, Name: name,
	})
	if errors.Is(err, store.ErrDuplicate) {
		s.fail(w, r, http.StatusConflict, ErrWebAuthnExists)
		return
	}
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, ErrInternal)
		return
	}
	s.record(r.Context(), r, EventWebAuthnAdded, u, map[string]any{"name": name})
	s.log.Info("security key registered", "email", u.Email, "name", name)
	s.ok(w, http.StatusCreated, webauthnCredentialJSON{ID: id, Name: name})
}

func (s *Server) handleDeleteWebAuthn(w http.ResponseWriter, r *http.Request) {
	u, ok := s.accountGuard(w, r)
	if !ok {
		return
	}
	id, err := pathID(r)
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, ErrWebAuthnNotFound)
		return
	}
	var req passwordReq
	if err := decode(w, r, &req); err != nil {
		s.fail(w, r, http.StatusBadRequest, ErrInvalidBody)
		return
	}
	if !s.passwordMatches(u, req.Password) {
		s.wrongPassword(w, r, u)
		return
	}
	if err := s.db.DeleteWebAuthnCredential(r.Context(), u.ID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.fail(w, r, http.StatusNotFound, ErrWebAuthnNotFound)
			return
		}
		s.fail(w, r, http.StatusInternalServerError, ErrInternal)
		return
	}
	s.limiter.Reset(clientIP(r))
	s.record(r.Context(), r, EventWebAuthnRemoved, u, map[string]any{"credential": id})
	s.ok(w, http.StatusOK, map[string]any{"deleted": id})
}

type assertionReq struct {
	CredentialID      string `json:"credential_id"`
	ClientDataJSON    string `json:"client_data_json"`
	AuthenticatorData string `json:"authenticator_data"`
	Signature         string `json:"signature"`
}

func (s *Server) verifyLoginAssertion(r *http.Request, u *store.User, keys []*store.WebAuthnCredential, a *assertionReq) bool {
	credID, err := webauthn.Decode(a.CredentialID)
	if err != nil {
		return false
	}
	var key *store.WebAuthnCredential
	for _, k := range keys {
		if string(k.CredentialID) == string(credID) {
			key = k
		}
	}
	if key == nil {
		return false
	}
	cd, err1 := webauthn.Decode(a.ClientDataJSON)
	ad, err2 := webauthn.Decode(a.AuthenticatorData)
	sig, err3 := webauthn.Decode(a.Signature)
	if err1 != nil || err2 != nil || err3 != nil {
		return false
	}
	challenge, err := webauthn.ChallengeFrom(cd)
	if err != nil || !s.challenges.Take(challenge, u.ID, webauthn.KindLogin) {
		return false
	}
	count, err := s.relyingParty(r).VerifyAssertion(&webauthn.Credential{
		ID: key.CredentialID, PublicKey: key.PublicKey, SignCount: key.SignCount,
	}, cd, ad, sig, challenge)
	if err != nil {
		s.log.Warn("security key assertion refused", "email", u.Email, "error", err)
		return false
	}
	if err := s.db.TouchWebAuthnCredential(r.Context(), key.ID, count, timeNowUTC()); err != nil {
		s.log.Error("security key counter not stored", "error", err)
	}
	return true
}

func (s *Server) webauthnChallenge(r *http.Request, u *store.User, keys []*store.WebAuthnCredential) (map[string]any, error) {
	challenge, err := s.challenges.New(u.ID, webauthn.KindLogin)
	if err != nil {
		return nil, err
	}
	allow := make([]map[string]any, 0, len(keys))
	for _, k := range keys {
		allow = append(allow, map[string]any{"type": "public-key", "id": webauthn.Encode(k.CredentialID)})
	}
	return map[string]any{
		"challenge": webauthn.Encode(challenge), "rpId": s.relyingParty(r).ID, "allowCredentials": allow,
		"timeout": int(webauthn.ChallengeTTL.Milliseconds()), "userVerification": "discouraged",
	}, nil
}

func timeNowUTC() time.Time { return time.Now().UTC() }
