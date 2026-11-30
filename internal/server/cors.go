package server

import (
	"net/http"
	"slices"
	"strings"
)

// cors lets browser frontends on the configured origins call the
// self-service routes and the API list and read the discovery document and
// keys. Authorization
// is a bearer header, never a cookie, so credentials are not allowed. Other
// routes, including the operator and service ones, are never opened.
func cors(origins []string, next http.Handler) http.Handler {
	if len(origins) == 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		methods := corsMethods(r.URL.Path)
		if methods == "" {
			next.ServeHTTP(w, r)
			return
		}
		h := w.Header()
		// The answer depends on Origin even when this request is refused, so
		// a shared cache must not replay it to another origin.
		h.Add("Vary", "Origin")
		origin := r.Header.Get("Origin")
		if origin == "" || !slices.Contains(origins, origin) {
			next.ServeHTTP(w, r)
			return
		}
		h.Set("Access-Control-Allow-Origin", origin)
		h.Set("Access-Control-Expose-Headers", "ETag")
		if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
			h.Add("Vary", "Access-Control-Request-Method")
			h.Add("Vary", "Access-Control-Request-Headers")
			h.Set("Access-Control-Allow-Methods", methods)
			h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, If-Match, If-None-Match")
			h.Set("Access-Control-Max-Age", "600")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// corsMethods returns the methods the browser-facing routes under path use,
// or "" for a path that is not browser-facing.
func corsMethods(path string) string {
	switch {
	case path == "/v1/me" || strings.HasPrefix(path, "/v1/me/"):
		return "GET, POST, PUT, PATCH, DELETE"
	case path == "/v1/apis" || strings.HasPrefix(path, "/.well-known/"):
		return "GET"
	}
	return ""
}
