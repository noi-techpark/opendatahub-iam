package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/noi-techpark/opendatahub-iam/internal/keycloak"
	"github.com/noi-techpark/opendatahub-iam/internal/store"
)

type entry struct {
	data    json.RawMessage
	version int64
}

// fakeData follows the store's contract for versions and preconditions.
type fakeData struct{ entries map[string]entry }

func (f *fakeData) Data(_ context.Context, user string, namespaces []string) (map[string]json.RawMessage, error) {
	out := map[string]json.RawMessage{}
	for key, e := range f.entries {
		if ns, found := strings.CutPrefix(key, user+"/"); found && (namespaces == nil || ns == namespaces[0]) {
			out[ns] = e.data
		}
	}
	return out, nil
}

func (f *fakeData) DataEntry(_ context.Context, user, ns string) (json.RawMessage, int64, error) {
	e, found := f.entries[user+"/"+ns]
	if !found {
		return nil, 0, store.ErrNotFound
	}
	return e.data, e.version, nil
}

func (f *fakeData) CountData(_ context.Context, user string) (int, error) {
	data, _ := f.Data(context.Background(), user, nil)
	return len(data), nil
}

func (f *fakeData) PutData(_ context.Context, user, ns string, data json.RawMessage, pre store.Precondition) (int64, error) {
	key := user + "/" + ns
	current, exists := f.entries[key]
	if pre.Absent && exists || pre.Exists && !exists || pre.Version != nil && (!exists || *pre.Version != current.version) {
		return 0, store.ErrPrecondition
	}
	if f.entries == nil {
		f.entries = map[string]entry{}
	}
	f.entries[key] = entry{data, current.version + 1}
	return current.version + 1, nil
}

func (f *fakeData) DeleteData(_ context.Context, user, ns string) error {
	delete(f.entries, user+"/"+ns)
	return nil
}

func dataRequest(s *Server, method, body string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/v1/me/data/console.dashboard", strings.NewReader(body))
	req.SetPathValue("namespace", "console.dashboard")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	req = req.WithContext(context.WithValue(req.Context(), sessionKey{}, keycloak.Session{Subject: "editor"}))
	rec := httptest.NewRecorder()
	if method == http.MethodPut {
		s.putData(rec, req)
	} else {
		s.getData(rec, req)
	}
	return rec
}

func dataServer() *Server {
	s := testServer()
	s.data = &fakeData{}
	return s
}

func TestUserDataCarriesAnETagThatCountsTheWrites(t *testing.T) {
	s := dataServer()
	if rec := dataRequest(s, http.MethodGet, "", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("absent: %d", rec.Code)
	}
	rec := dataRequest(s, http.MethodPut, `{"a":1}`, nil)
	if rec.Code != http.StatusOK || rec.Header().Get("ETag") != `"1"` {
		t.Fatalf("first write: %d %q", rec.Code, rec.Header().Get("ETag"))
	}
	rec = dataRequest(s, http.MethodPut, `{"a":2}`, nil)
	if rec.Header().Get("ETag") != `"2"` {
		t.Fatalf("an unconditional write must bump the version: %q", rec.Header().Get("ETag"))
	}
	if got := dataRequest(s, http.MethodGet, "", nil).Header().Get("ETag"); got != `"2"` {
		t.Fatalf("GET ETag: %q", got)
	}
}

func TestUserDataConditionalWrites(t *testing.T) {
	cases := []struct {
		name    string
		seed    bool
		headers map[string]string
		status  int
	}{
		{"If-Match current version", true, map[string]string{"If-Match": `"1"`}, http.StatusOK},
		{"If-Match weak validator of the current version", true, map[string]string{"If-Match": `W/"1"`}, http.StatusOK},
		{"If-Match stale version", true, map[string]string{"If-Match": `"7"`}, http.StatusPreconditionFailed},
		{"If-Match on an absent namespace", false, map[string]string{"If-Match": `"1"`}, http.StatusPreconditionFailed},
		{"If-Match * on an existing namespace", true, map[string]string{"If-Match": "*"}, http.StatusOK},
		{"If-Match * on an absent namespace", false, map[string]string{"If-Match": "*"}, http.StatusPreconditionFailed},
		{"If-None-Match * creates", false, map[string]string{"If-None-Match": "*"}, http.StatusOK},
		{"If-None-Match * over an existing one", true, map[string]string{"If-None-Match": "*"}, http.StatusPreconditionFailed},
		{"If-None-Match with an ETag", true, map[string]string{"If-None-Match": `"1"`}, http.StatusBadRequest},
		{"both headers", true, map[string]string{"If-Match": `"1"`, "If-None-Match": "*"}, http.StatusBadRequest},
		{"unquoted ETag", true, map[string]string{"If-Match": "1"}, http.StatusBadRequest},
		{"not a number", true, map[string]string{"If-Match": `"abc"`}, http.StatusBadRequest},
		{"version zero", true, map[string]string{"If-Match": `"0"`}, http.StatusBadRequest},
		{"no header", true, nil, http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := dataServer()
			if tc.seed {
				dataRequest(s, http.MethodPut, `{"seed":true}`, nil)
			}
			rec := dataRequest(s, http.MethodPut, `{"next":true}`, tc.headers)
			if rec.Code != tc.status {
				t.Fatalf("status %d, want %d: %s", rec.Code, tc.status, rec.Body)
			}
			stored, _, err := s.data.DataEntry(context.Background(), "editor", "console.dashboard")
			wantNext := tc.status == http.StatusOK
			if wantNext && string(stored) != `{"next":true}` {
				t.Errorf("not written: %s %v", stored, err)
			}
			if !wantNext && tc.seed && string(stored) != `{"seed":true}` {
				t.Errorf("a refused write changed the document: %s", stored)
			}
		})
	}
}

func TestUserDataLostUpdateIsRefused(t *testing.T) {
	s := dataServer()
	dataRequest(s, http.MethodPut, `{"doc":"base"}`, map[string]string{"If-None-Match": "*"})
	seen := dataRequest(s, http.MethodGet, "", nil).Header().Get("ETag")
	if rec := dataRequest(s, http.MethodPut, `{"doc":"first"}`, map[string]string{"If-Match": seen}); rec.Code != http.StatusOK {
		t.Fatalf("first writer: %d", rec.Code)
	}
	rec := dataRequest(s, http.MethodPut, `{"doc":"second"}`, map[string]string{"If-Match": seen})
	if rec.Code != http.StatusPreconditionFailed || !strings.Contains(rec.Body.String(), "precondition_failed") {
		t.Fatalf("second writer: %d %s", rec.Code, rec.Body)
	}
}

// A dashboard of 24 widgets, each as large as a realistic map or links widget
// (about 2.5 KB with its three layouts), must fit with margin.
func TestUserDataHoldsADashboardOf24Widgets(t *testing.T) {
	widget := map[string]any{
		"id": "w-0", "type": "odh-databrowser-links",
		"options": map[string]any{"title": strings.Repeat("t", 80), "notes": strings.Repeat("n", 2200)},
		"layout":  map[string]any{"lg": map[string]int{"x": 0, "y": 0, "w": 6, "h": 4}},
		"pinned":  map[string]any{"tool": "databrowser", "kind": "table-view", "at": "2026-11-18T14:03:00.000Z"},
	}
	widgets := make([]any, 24)
	for i := range widgets {
		widgets[i] = widget
	}
	body, _ := json.Marshal(map[string]any{"schema": 1, "widgets": widgets})
	if len(body) < 55<<10 || len(body) > maxDataBytes {
		t.Fatalf("test document is %d bytes, want between 55 KiB and %d", len(body), maxDataBytes)
	}
	s := dataServer()
	if rec := dataRequest(s, http.MethodPut, string(body), nil); rec.Code != http.StatusOK {
		t.Fatalf("%d bytes: status %d", len(body), rec.Code)
	}
	if rec := dataRequest(s, http.MethodPut, fmt.Sprintf(`{"x":%q}`, strings.Repeat("x", maxDataBytes)), nil); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("over the limit: %d", rec.Code)
	}
}
