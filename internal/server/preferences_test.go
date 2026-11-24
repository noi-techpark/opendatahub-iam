package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/noi-techpark/opendatahub-iam/internal/keycloak"
	"github.com/noi-techpark/opendatahub-iam/internal/token"
)

func putAs(s *Server, subject, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPut, "/v1/me/preferences", strings.NewReader(body))
	req = req.WithContext(context.WithValue(req.Context(), sessionKey{}, keycloak.Session{Subject: subject}))
	rec := httptest.NewRecorder()
	s.putPreferences(rec, req)
	return rec
}

func TestPreferencesStartUnset(t *testing.T) {
	s := testServer()
	if _, raw := decoded[preferencesView](t, asUser(s, s.getPreferences, "editor")); raw != `{"locale":null}`+"\n" {
		t.Errorf("got %q", raw)
	}
}

func TestPreferencesRoundTrip(t *testing.T) {
	s := testServer()
	got, _ := decoded[preferencesView](t, putAs(s, "editor", `{"locale":"it"}`))
	if got.Locale == nil || *got.Locale != "it" {
		t.Fatalf("put answered %v", got.Locale)
	}
	got, _ = decoded[preferencesView](t, asUser(s, s.getPreferences, "editor"))
	if got.Locale == nil || *got.Locale != "it" {
		t.Fatalf("get after put: %v", got.Locale)
	}
	if other, _ := decoded[preferencesView](t, asUser(s, s.getPreferences, "user")); other.Locale != nil {
		t.Errorf("another user sees %q", *other.Locale)
	}

	me, _ := decoded[meView](t, asUser(s, s.me, "editor"))
	if me.Locale == nil || *me.Locale != "it" {
		t.Errorf("/v1/me locale: %v", me.Locale)
	}

	decoded[preferencesView](t, putAs(s, "editor", `{"locale":null}`))
	if got, _ = decoded[preferencesView](t, asUser(s, s.getPreferences, "editor")); got.Locale != nil {
		t.Errorf("not cleared: %q", *got.Locale)
	}
}

func TestPreferencesAreValidated(t *testing.T) {
	for name, body := range map[string]string{
		"unsupported locale": `{"locale":"fr"}`,
		"wrong case":         `{"locale":"IT"}`,
		"empty locale":       `{"locale":""}`,
		"not a string":       `{"locale":7}`,
		"unknown field":      `{"locale":"it","theme":"dark"}`,
		"locale omitted":     `{}`,
		"not an object":      `["it"]`,
		"not json":           `it`,
		"trailing data":      `{"locale":"it"} {}`,
		"stray brace":        `{"locale":"it"}}`,
		"stray bracket":      `{"locale":"it"}]`,
		"empty body":         ``,
	} {
		t.Run(name, func(t *testing.T) {
			s := testServer()
			rec := putAs(s, "editor", body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status %d: %s", rec.Code, rec.Body)
			}
			if got, _ := decoded[preferencesView](t, asUser(s, s.getPreferences, "editor")); got.Locale != nil {
				t.Errorf("a refused request stored %q", *got.Locale)
			}
		})
	}
}

func TestPreferencesFollowTheConfiguredLocales(t *testing.T) {
	s := testServer()
	s.cfg.Preferences.Locales = []string{"en", "fr"}
	if rec := putAs(s, "editor", `{"locale":"fr"}`); rec.Code != http.StatusOK {
		t.Errorf("configured locale refused: %d", rec.Code)
	}
	if rec := putAs(s, "editor", `{"locale":"it"}`); rec.Code != http.StatusBadRequest {
		t.Errorf("unconfigured locale accepted: %d", rec.Code)
	}
}

func TestPreferencesStoreFailureIsAnInternalError(t *testing.T) {
	s := testServer()
	s.prefs = &fakePrefs{err: errors.New("db down")}
	if rec := putAs(s, "editor", `{"locale":"it"}`); rec.Code != http.StatusInternalServerError {
		t.Errorf("put: %d", rec.Code)
	}
	if rec := asUser(s, s.getPreferences, "editor"); rec.Code != http.StatusInternalServerError {
		t.Errorf("get: %d", rec.Code)
	}
}

func TestPreferencesRefuseAPITokensAndAnonymous(t *testing.T) {
	handler := testServer().Handler()
	_, secret, _ := token.New()
	for _, method := range []string{http.MethodGet, http.MethodPut} {
		for bearer, want := range map[string]int{"": http.StatusUnauthorized, secret: http.StatusForbidden} {
			req := httptest.NewRequest(method, "/v1/me/preferences", strings.NewReader(`{"locale":"it"}`))
			if bearer != "" {
				req.Header.Set("Authorization", "Bearer "+bearer)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != want {
				t.Errorf("%s with bearer %q: %d, want %d", method, bearer, rec.Code, want)
			}
		}
	}
}

func TestAnUnsupportedStoredLocaleReadsAsUnset(t *testing.T) {
	s := testServer()
	stale := "fr"
	s.prefs = &fakePrefs{locales: map[string]*string{"editor": &stale}}
	if got, _ := decoded[preferencesView](t, asUser(s, s.getPreferences, "editor")); got.Locale != nil {
		t.Errorf("preferences returned %q", *got.Locale)
	}
	if got, _ := decoded[meView](t, asUser(s, s.me, "editor")); got.Locale != nil {
		t.Errorf("/v1/me returned %q", *got.Locale)
	}
}
