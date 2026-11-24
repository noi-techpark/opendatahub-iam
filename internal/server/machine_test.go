package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/noi-techpark/opendatahub-iam/internal/cache"
	"github.com/noi-techpark/opendatahub-iam/internal/config"
	"github.com/noi-techpark/opendatahub-iam/internal/directory"
	"github.com/noi-techpark/opendatahub-iam/internal/grants"
	"github.com/noi-techpark/opendatahub-iam/internal/issuer"
	"github.com/noi-techpark/opendatahub-iam/internal/keycloak"
	"github.com/noi-techpark/opendatahub-iam/internal/uma"
)

const fakeRealm = "noi"

// fakeKeycloak serves the realm keys and a client_credentials endpoint that
// answers with a service-account access token.
type fakeKeycloak struct {
	*httptest.Server
	key    *rsa.PrivateKey
	signer jose.Signer
}

func newFakeKeycloak(t *testing.T) *fakeKeycloak {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "k1"}},
		(&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		t.Fatal(err)
	}
	k := &fakeKeycloak{key: key, signer: signer}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /realms/"+fakeRealm+"/protocol/openid-connect/certs", func(w http.ResponseWriter, _ *http.Request) {
		set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}}
		_ = json.NewEncoder(w).Encode(set)
	})
	mux.HandleFunc("POST /realms/"+fakeRealm+"/protocol/openid-connect/token", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": k.token(t, serviceAccountClaims())})
	})
	k.Server = httptest.NewServer(mux)
	t.Cleanup(k.Close)
	return k
}

func serviceAccountClaims() map[string]any {
	return map[string]any{
		"typ":                "Bearer",
		"azp":                "seed",
		"preferred_username": "service-account-seed",
		"aud":                []string{"account", "opendatahub-catalog"},
	}
}

func (k *fakeKeycloak) token(t *testing.T, claims map[string]any) string {
	t.Helper()
	claims["iss"] = k.URL + "/realms/" + fakeRealm
	claims["iat"] = time.Now().Unix()
	claims["exp"] = time.Now().Add(time.Minute).Unix()
	if _, ok := claims["sub"]; !ok {
		claims["sub"] = "sa"
	}
	raw, err := jwt.Signed(k.signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func machineServer(t *testing.T, k *fakeKeycloak) *Server {
	t.Helper()
	s := testServer()
	svc := config.Service{Name: "catalog", Audience: "catalog", Clients: []string{"opendatahub-catalog"}, Key: "svc-key"}
	s.cfg.Services = []config.Service{svc}
	s.cfg.KeycloakURL = k.URL
	s.cfg.KeycloakRealm = fakeRealm
	s.cfg.JWTTTL = time.Minute
	s.cfg.ClientTokenTTL = 5 * time.Minute
	s.http = k.Client()
	s.sessions = keycloak.NewVerifier(context.Background(), k.URL, fakeRealm, k.URL+"/realms/"+fakeRealm, "odh-iam")
	iss, err := issuer.New("http://iam.test", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.issuer = iss
	src := fakeSource{
		machines: map[string]string{"seed": "sa"},
		users: map[string]keycloak.User{
			"sa":     {ID: "sa", Username: "service-account-seed", Enabled: true},
			"person": {ID: "person", Username: "service-account-seed", Enabled: true},
		},
		roles: map[string][]string{
			"sa/opendatahub-catalog":     {"catalog-editor", "pipeline-author"},
			"person/opendatahub-catalog": {"catalog-editor"},
		},
	}
	ids := s.cfg.Policy.APIClientIDs()
	s.dir = directory.New(src, ids, time.Minute, time.Minute,
		cache.NewMemory[directory.Identity](10), cache.NewMemory[*uma.Evaluator](2))
	s.rules = grants.Rules{Clients: ids}
	return s
}

func resolveBody(t *testing.T, s *Server, raw string) resolution {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/v1/resolve", strings.NewReader(`{"token":"`+raw+`"}`))
	req.Header.Set("Authorization", "Bearer svc-key")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	out, _ := decoded[resolution](t, rec)
	return out
}

func claimsOf(t *testing.T, raw string) map[string]any {
	t.Helper()
	tok, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := tok.UnsafeClaimsWithoutVerification(&claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

func TestServiceAccountTokenResolvesLikeTheClientToken(t *testing.T) {
	k := newFakeKeycloak(t)
	s := machineServer(t, k)

	direct := resolveBody(t, s, k.token(t, serviceAccountClaims()))
	if !direct.Active || direct.Principal == nil || direct.Principal.Kind != "client" {
		t.Fatalf("service account token: %+v", direct)
	}

	form := url.Values{"grant_type": {"client_credentials"}}
	req := httptest.NewRequest(http.MethodPost, "/v1/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	issued, _ := decoded[struct {
		AccessToken string `json:"access_token"`
	}](t, rec)

	viaToken := resolveBody(t, s, issued.AccessToken)
	if jsonOf(direct.Principal) != jsonOf(viaToken.Principal) {
		t.Errorf("principal %+v, /v1/token gives %+v", direct.Principal, viaToken.Principal)
	}
	if direct.Principal.Username != "service-account-seed" || direct.Principal.Subject != "sa" {
		t.Errorf("principal %+v", direct.Principal)
	}
	want := grants.Roles{"opendatahub-catalog": {"catalog-editor", "pipeline-author"}}
	if !reflect.DeepEqual(direct.Roles, want) || !reflect.DeepEqual(viaToken.Roles, want) {
		t.Errorf("roles %v, /v1/token gives %v", direct.Roles, viaToken.Roles)
	}

	got, tokenClaims := claimsOf(t, direct.JWT), claimsOf(t, issued.AccessToken)
	for _, claim := range []string{"odh_principal", "preferred_username", "azp", "sub", "resource_access"} {
		if jsonOf(got[claim]) != jsonOf(tokenClaims[claim]) {
			t.Errorf("claim %s: %v, /v1/token gives %v", claim, got[claim], tokenClaims[claim])
		}
	}
	if got["odh_principal"] != "client" {
		t.Errorf("odh_principal %v", got["odh_principal"])
	}
}

func TestAPersonOnTheSameClientStaysASession(t *testing.T) {
	k := newFakeKeycloak(t)
	s := machineServer(t, k)
	for subject, want := range map[string]bool{"sa": true, "person": false} {
		got, err := s.dir.IsServiceAccount(context.Background(), "seed", subject)
		if err != nil || got != want {
			t.Errorf("%s: %v %v", subject, got, err)
		}
	}
}

func TestIAMJWTKeepsItsPrincipalKind(t *testing.T) {
	k := newFakeKeycloak(t)
	s := machineServer(t, k)
	raw, err := s.issuer.Sign("sa", []string{"catalog"}, time.Minute, map[string]any{
		"odh_principal":      "client",
		"preferred_username": "service-account-seed",
		"resource_access":    map[string]any{"opendatahub-catalog": map[string]any{"roles": []string{"catalog-editor"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if out := resolveBody(t, s, raw); out.Principal == nil || out.Principal.Kind != "client" {
		t.Fatalf("%+v", out)
	}
}

func TestSelfServiceRefusesServiceAccounts(t *testing.T) {
	k := newFakeKeycloak(t)
	s := machineServer(t, k)
	handler := s.Handler()
	withOwnAudience := serviceAccountClaims()
	withOwnAudience["aud"] = []string{"odh-iam"}
	for name, claims := range map[string]map[string]any{
		"other audience": serviceAccountClaims(),
		"iam audience":   withOwnAudience,
	} {
		for _, path := range []string{"/v1/me", "/v1/me/tokens", "/v1/me/data"} {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.Header.Set("Authorization", "Bearer "+k.token(t, claims))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "session_required") {
				t.Errorf("%s %s: %d %s", name, path, rec.Code, rec.Body)
			}
		}
	}
}

func jsonOf(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
