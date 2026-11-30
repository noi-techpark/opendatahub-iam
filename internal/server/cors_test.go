package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const consoleOrigin = "http://console.localhost:8800"

func serve(origins []string, method, path string, headers map[string]string) *httptest.ResponseRecorder {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	req := httptest.NewRequest(method, path, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	cors(origins, next).ServeHTTP(rec, req)
	return rec
}

func TestCORSPreflight(t *testing.T) {
	origins := []string{consoleOrigin, "http://localhost:5181"}
	preflight := func(origin, path string) *httptest.ResponseRecorder {
		return serve(origins, http.MethodOptions, path, map[string]string{
			"Origin":                         origin,
			"Access-Control-Request-Method":  "PUT",
			"Access-Control-Request-Headers": "authorization,content-type",
		})
	}

	rec := preflight(consoleOrigin, "/v1/me/data/console.dashboard")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status %d", rec.Code)
	}
	for header, want := range map[string]string{
		"Access-Control-Allow-Origin":  consoleOrigin,
		"Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE",
		"Access-Control-Allow-Headers": "Authorization, Content-Type, If-Match, If-None-Match",
		"Access-Control-Max-Age":       "600",
	} {
		if got := rec.Header().Get(header); got != want {
			t.Errorf("%s = %q, want %q", header, got, want)
		}
	}
	if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "" {
		t.Errorf("credentials allowed: %q", got)
	}
	if got := rec.Header().Get("Access-Control-Expose-Headers"); got != "ETag" {
		t.Errorf("ETag not exposed to the browser: %q", got)
	}

	if got := preflight("http://localhost:5181", "/v1/me").Header().Get("Access-Control-Allow-Origin"); got != "http://localhost:5181" {
		t.Errorf("second origin: %q", got)
	}
	for _, path := range []string{"/v1/me/apps", "/v1/me/access", "/v1/me/preferences"} {
		if got := preflight(consoleOrigin, path).Header().Get("Access-Control-Allow-Methods"); got != "GET, POST, PUT, PATCH, DELETE" {
			t.Errorf("%s methods: %q", path, got)
		}
	}
	rec = preflight(consoleOrigin, "/v1/apis")
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != consoleOrigin {
		t.Errorf("/v1/apis preflight: %d %v", rec.Code, rec.Header())
	}
	if got := rec.Header().Get("Access-Control-Allow-Methods"); got != "GET" {
		t.Errorf("/v1/apis methods: %q", got)
	}
	if got := preflight(consoleOrigin, "/.well-known/jwks.json").Header().Get("Access-Control-Allow-Methods"); got != "GET" {
		t.Errorf("discovery methods: %q", got)
	}
}

func TestCORSAnswersActualRequestsAndErrorsFromAllowedOrigins(t *testing.T) {
	rec := serve([]string{consoleOrigin}, http.MethodGet, "/v1/me", map[string]string{"Origin": consoleOrigin})
	if rec.Code != http.StatusTeapot {
		t.Fatalf("the request did not reach the handler: %d", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != consoleOrigin {
		t.Errorf("allow-origin %q", got)
	}
	if got := rec.Header().Get("Vary"); got != "Origin" {
		t.Errorf("vary %q", got)
	}
}

func TestCORSStaysClosed(t *testing.T) {
	origins := []string{consoleOrigin}
	for name, tc := range map[string]struct {
		origins []string
		method  string
		path    string
		origin  string
	}{
		"another origin":        {origins, http.MethodOptions, "/v1/me", "http://evil.example"},
		"a prefix of an origin": {origins, http.MethodOptions, "/v1/me", consoleOrigin + ".evil.example"},
		"no origins":            {nil, http.MethodOptions, "/v1/me", consoleOrigin},
		"operator route":        {origins, http.MethodOptions, "/v1/admin/tokens/x", consoleOrigin},
		"token endpoint":        {origins, http.MethodOptions, "/v1/token", consoleOrigin},
		"service route":         {origins, http.MethodOptions, "/v1/users/s/data/n", consoleOrigin},
		"hook":                  {origins, http.MethodGet, "/v1/forward-auth/catalog", consoleOrigin},
		"a lookalike path":      {origins, http.MethodOptions, "/v1/mellow", consoleOrigin},
		"a path under the list": {origins, http.MethodOptions, "/v1/apis/x", consoleOrigin},
		"no origin header":      {origins, http.MethodGet, "/v1/me", ""},
	} {
		t.Run(name, func(t *testing.T) {
			headers := map[string]string{"Access-Control-Request-Method": "GET"}
			if tc.origin != "" {
				headers["Origin"] = tc.origin
			}
			rec := serve(tc.origins, tc.method, tc.path, headers)
			if rec.Code != http.StatusTeapot {
				t.Errorf("the request was answered by the CORS layer: %d", rec.Code)
			}
			for header := range rec.Header() {
				if strings.HasPrefix(header, "Access-Control") {
					t.Errorf("unexpected header %s", header)
				}
			}
		})
	}
}

func TestCORSVaryOriginOnEveryCORSPathResponse(t *testing.T) {
	origins := []string{consoleOrigin}
	for name, tc := range map[string]struct {
		path    string
		headers map[string]string
		want    bool
	}{
		"no origin header":  {"/v1/me", nil, true},
		"another origin":    {"/v1/me", map[string]string{"Origin": "http://evil.example"}, true},
		"allowed origin":    {"/.well-known/jwks.json", map[string]string{"Origin": consoleOrigin}, true},
		"API list":          {"/v1/apis", map[string]string{"Origin": consoleOrigin}, true},
		"API list, other":   {"/v1/apis", map[string]string{"Origin": "http://evil.example"}, true},
		"path outside CORS": {"/v1/token", map[string]string{"Origin": consoleOrigin}, false},
	} {
		t.Run(name, func(t *testing.T) {
			rec := serve(origins, http.MethodGet, tc.path, tc.headers)
			got := rec.Header().Get("Vary") == "Origin"
			if got != tc.want {
				t.Errorf("Vary = %q, want Origin: %v", rec.Header().Get("Vary"), tc.want)
			}
		})
	}
}
