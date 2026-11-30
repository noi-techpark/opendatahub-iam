package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/noi-techpark/opendatahub-iam/internal/cache"
	"github.com/noi-techpark/opendatahub-iam/internal/config"
	"github.com/noi-techpark/opendatahub-iam/internal/directory"
	"github.com/noi-techpark/opendatahub-iam/internal/grants"
	"github.com/noi-techpark/opendatahub-iam/internal/keycloak"
	"github.com/noi-techpark/opendatahub-iam/internal/ratelimit"
	"github.com/noi-techpark/opendatahub-iam/internal/token"
	"github.com/noi-techpark/opendatahub-iam/internal/uma"
)

type fakeSource struct {
	machines map[string]string
	users    map[string]keycloak.User
	roles    map[string][]string
}

func (f fakeSource) User(_ context.Context, id string) (keycloak.User, error) {
	u, ok := f.users[id]
	if !ok {
		return keycloak.User{}, keycloak.ErrNotFound
	}
	return u, nil
}

func (f fakeSource) UserByUsername(context.Context, string) (keycloak.User, error) {
	return keycloak.User{}, keycloak.ErrNotFound
}

func (f fakeSource) EffectiveClientRoles(_ context.Context, userID, clientID string) ([]string, error) {
	return f.roles[userID+"/"+clientID], nil
}

func (f fakeSource) ServiceAccountUserID(_ context.Context, clientID string) (string, error) {
	return f.machines[clientID], nil
}

func (f fakeSource) AuthzSettings(context.Context, string) ([]byte, error) {
	return nil, errors.New("not in this test")
}

func testServer() *Server {
	clients := []config.APIClient{
		{ClientID: "odh-mobility-v2", Label: "Timeseries API"},
		{ClientID: "opendatahub-parking-control-tower", Label: "Parking API", Tool: &config.Tool{Label: "Parking control tower", URL: "http://localhost:3100", Icon: "car"}},
		{ClientID: "opendatahub-catalog", Label: "Catalog", Tool: &config.Tool{Label: "Catalog backoffice", URL: "https://backoffice.example.org/catalog"}},
		{ClientID: "odh-api-core", Label: "Content API"},
	}
	policy := config.Policy{
		APIClients: clients,
		Tools: []config.Tool{{ID: "databrowser", Label: "Data Browser", URL: "https://databrowser.example.org", Icon: "table",
			Description: map[string]string{"en": "Browse the data", "de": "Daten durchsuchen"}}},
		InheritedRoles: map[string][]string{"odh-mobility-v2": {"ODH_ROLE_BASIC"}},
		Preferences:    config.Preferences{Locales: config.DefaultLocales},
	}
	ids := policy.APIClientIDs()
	src := fakeSource{
		users: map[string]keycloak.User{
			"editor": {ID: "editor", Username: "editor", Email: "editor@example.org", FirstName: "Ed", LastName: "Itor", Enabled: true},
			"user":   {ID: "user", Username: "user", Enabled: true},
			"api":    {ID: "api", Username: "api", Enabled: true},
		},
		roles: map[string][]string{
			"editor/opendatahub-catalog":            {"pipeline-viewer", "catalog-editor"},
			"editor/odh-mobility-v2":                {"ODH_ROLE_BASIC"},
			"api/odh-api-core":                      {"ODH_ROLE_BASIC"},
			"api/opendatahub-parking-control-tower": {"operator"},
		},
	}
	return &Server{
		cfg:   config.Config{Policy: policy},
		rules: grants.Rules{Clients: ids, Inherited: policy.InheritedRoles},
		dir: directory.New(src, ids, time.Minute, time.Minute,
			cache.NewMemory[directory.Identity](10), cache.NewMemory[*uma.Evaluator](2)),
		limit:        ratelimit.New(0),
		accountLimit: ratelimit.New(0),
		prefs:        &fakePrefs{},
		accounts:     &fakeAccounts{users: src.users},
	}
}

type fakePrefs struct {
	locales map[string]*string
	err     error
}

func (f *fakePrefs) Locale(_ context.Context, id string) (*string, error) {
	return f.locales[id], f.err
}

func (f *fakePrefs) SetLocale(_ context.Context, id string, locale *string) error {
	if f.err != nil {
		return f.err
	}
	if f.locales == nil {
		f.locales = map[string]*string{}
	}
	f.locales[id] = locale
	return nil
}

func asUser(s *Server, h http.HandlerFunc, subject string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req = req.WithContext(context.WithValue(req.Context(), sessionKey{}, keycloak.Session{Subject: subject}))
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec
}

func decoded[T any](t *testing.T, rec *httptest.ResponseRecorder) (T, string) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var out T
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%v: %s", err, rec.Body)
	}
	return out, rec.Body.String()
}

func TestMeIsIdentityOnly(t *testing.T) {
	s := testServer()
	got, raw := decoded[map[string]any](t, asUser(s, s.me, "editor"))
	want := map[string]any{"id": "editor", "username": "editor", "email": "editor@example.org", "emailVerified": false,
		"firstName": "Ed", "lastName": "Itor", "name": "Ed Itor", "locale": nil}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %s", raw)
	}

	got, _ = decoded[map[string]any](t, asUser(s, s.me, "user"))
	if got["name"] != "" || got["email"] != "" || got["apis"] != nil {
		t.Errorf("user without a profile: %v", got)
	}
}

func TestMyAppsListsOpenToolsAndToolsWhereTheUserHoldsARole(t *testing.T) {
	s := testServer()
	open := appView{ID: "databrowser", Label: "Data Browser", URL: "https://databrowser.example.org", Icon: ptr("table"),
		Description: map[string]string{"en": "Browse the data", "de": "Daten durchsuchen"}, Open: true}
	for name, tc := range map[string]struct {
		subject string
		want    []appView
	}{
		"roles on a tool and an API": {"editor", []appView{open, {ID: "opendatahub-catalog", Label: "Catalog backoffice", URL: "https://backoffice.example.org/catalog", Description: map[string]string{}}}},
		"no roles at all":            {"user", []appView{open}},
		"a tool with an icon":        {"api", []appView{open, {ID: "opendatahub-parking-control-tower", Label: "Parking control tower", URL: "http://localhost:3100", Icon: ptr("car"), Description: map[string]string{}}}},
	} {
		t.Run(name, func(t *testing.T) {
			got, raw := decoded[[]appView](t, asUser(s, s.myApps, tc.subject))
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %s", raw)
			}
		})
	}

	_, raw := decoded[[]appView](t, asUser(s, s.myApps, "editor"))
	want := `[{"id":"databrowser","label":"Data Browser","url":"https://databrowser.example.org","icon":"table","description":{"de":"Daten durchsuchen","en":"Browse the data"},"open":true},` +
		`{"id":"opendatahub-catalog","label":"Catalog backoffice","url":"https://backoffice.example.org/catalog","icon":null,"description":{},"open":false}]`
	if raw != want+"\n" {
		t.Errorf("wire form %q, want %q", raw, want)
	}
}

func TestMyAccessListsRolesPerClientWithRoles(t *testing.T) {
	s := testServer()
	got, _ := decoded[[]apiView](t, asUser(s, s.myAccess, "editor"))
	want := []apiView{
		{"odh-mobility-v2", "Timeseries API", []roleView{{"ODH_ROLE_BASIC", true}}},
		{"opendatahub-catalog", "Catalog", []roleView{{"catalog-editor", false}, {"pipeline-viewer", false}}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}

	if _, raw := decoded[[]apiView](t, asUser(s, s.myAccess, "user")); raw != "[]\n" {
		t.Errorf("a user without roles gets %q, want []", raw)
	}
}

func TestAPIsListsEveryClientToEveryUser(t *testing.T) {
	s := testServer()
	want := []apiListing{
		{"odh-mobility-v2", "Timeseries API"},
		{"opendatahub-parking-control-tower", "Parking API"},
		{"opendatahub-catalog", "Catalog"},
		{"odh-api-core", "Content API"},
	}
	for _, subject := range []string{"editor", "user"} {
		got, raw := decoded[[]apiListing](t, asUser(s, s.listAPIs, subject))
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %s", subject, raw)
		}
	}
}

func TestSelfServiceViewsRefuseAPITokens(t *testing.T) {
	s := testServer()
	handler := s.Handler()
	_, secret, _ := token.New()
	for _, path := range []string{"/v1/me", "/v1/me/apps", "/v1/me/access", "/v1/apis", "/v1/me/preferences"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s without credentials: %d", path, rec.Code)
		}

		req = httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+secret)
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || !json.Valid(rec.Body.Bytes()) {
			t.Errorf("%s with an API token: %d %s", path, rec.Code, rec.Body)
		}
	}
}

func ptr(s string) *string { return &s }
