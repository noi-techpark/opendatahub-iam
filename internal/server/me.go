package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/noi-techpark/opendatahub-iam/internal/config"
	"github.com/noi-techpark/opendatahub-iam/internal/grants"
	"github.com/noi-techpark/opendatahub-iam/internal/store"
	"github.com/noi-techpark/opendatahub-iam/internal/token"
)

const (
	maxActiveTokens = 50
	maxExpiryDays   = 3650
	maxNamespaces   = 32
	maxDataBytes    = 64 << 10
)

// dataStore is the part of the store the user data routes use.
type dataStore interface {
	Data(ctx context.Context, userID string, namespaces []string) (map[string]json.RawMessage, error)
	DataEntry(ctx context.Context, userID, namespace string) (json.RawMessage, int64, error)
	CountData(ctx context.Context, userID string) (int, error)
	PutData(ctx context.Context, userID, namespace string, data json.RawMessage, pre store.Precondition) (int64, error)
	DeleteData(ctx context.Context, userID, namespace string) error
}

var namespacePattern = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)

type roleView struct {
	Name      string `json:"name"`
	Inherited bool   `json:"inherited"`
}

type apiView struct {
	ClientID string     `json:"clientId"`
	Label    string     `json:"label"`
	Roles    []roleView `json:"roles"`
}

type meView struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	Email    string `json:"email"`
	// EmailVerified is false after an address change until the person follows the mail.
	EmailVerified bool   `json:"emailVerified"`
	FirstName     string `json:"firstName"`
	LastName      string `json:"lastName"`
	Name          string `json:"name"`
	// Locale is the OIDC standard claim name; nil while the user has not chosen.
	Locale *string `json:"locale"`
}

type appView struct {
	ID          string            `json:"id"`
	Label       string            `json:"label"`
	URL         string            `json:"url"`
	Icon        *string           `json:"icon"`
	Description map[string]string `json:"description"`
	// Open tools need no role; the others are listed because the user holds one.
	Open bool `json:"open"`
}

type apiListing struct {
	ClientID string `json:"clientId"`
	Label    string `json:"label"`
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	s.writeMe(w, r, false)
}

// writeMe answers with the person as the directory holds them; fresh reads
// Keycloak first, for an answer to a change just made.
func (s *Server) writeMe(w http.ResponseWriter, r *http.Request, fresh bool) {
	sess := sessionFrom(r)
	id, err := s.dir.Identity(r.Context(), sess.Subject, fresh)
	if err != nil {
		internalError(w, r, err)
		return
	}
	locale, err := s.userLocale(r.Context(), sess.Subject)
	if err != nil {
		internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, meView{
		ID:            sess.Subject,
		Username:      id.User.Username,
		Email:         id.User.Email,
		EmailVerified: id.User.EmailVerified,
		FirstName:     id.User.FirstName,
		LastName:      id.User.LastName,
		Name:          strings.TrimSpace(id.User.FirstName + " " + id.User.LastName),
		Locale:        locale,
	})
}

func (s *Server) myApps(w http.ResponseWriter, r *http.Request) {
	id, err := s.dir.Identity(r.Context(), sessionFrom(r).Subject, false)
	if err != nil {
		internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, s.appViews(id.Roles))
}

func (s *Server) myAccess(w http.ResponseWriter, r *http.Request) {
	id, err := s.dir.Identity(r.Context(), sessionFrom(r).Subject, false)
	if err != nil {
		internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, s.apiViews(id.Roles))
}

// listAPIs is what a console offers as token scopes: every API client, held
// or not.
func (s *Server) listAPIs(w http.ResponseWriter, _ *http.Request) {
	out := make([]apiListing, len(s.cfg.APIClients))
	for i, api := range s.cfg.APIClients {
		out[i] = apiListing{api.ClientID, api.Label}
	}
	writeJSON(w, http.StatusOK, out)
}

// appViews lists the open tools, then the tools of the API clients on which the user holds at
// least one role.
func (s *Server) appViews(held grants.Roles) []appView {
	views := []appView{}
	for _, t := range s.cfg.Tools {
		views = append(views, toolView(t.ID, t, true))
	}
	for _, api := range s.cfg.APIClients {
		if api.Tool == nil || len(held[api.ClientID]) == 0 {
			continue
		}
		views = append(views, toolView(api.ClientID, *api.Tool, false))
	}
	return views
}

func toolView(id string, t config.Tool, open bool) appView {
	view := appView{ID: id, Label: t.Label, URL: t.URL, Description: t.Description, Open: open}
	if view.Description == nil {
		view.Description = map[string]string{}
	}
	if t.Icon != "" {
		view.Icon = &t.Icon
	}
	return view
}

// apiViews lists the API clients the user holds roles on.
func (s *Server) apiViews(held grants.Roles) []apiView {
	views := []apiView{}
	for _, api := range s.cfg.APIClients {
		roles := slices.Clone(held[api.ClientID])
		if len(roles) == 0 {
			continue
		}
		sort.Strings(roles)
		view := apiView{ClientID: api.ClientID, Label: api.Label, Roles: []roleView{}}
		for _, role := range roles {
			view.Roles = append(view.Roles, roleView{role, s.rules.IsInherited(api.ClientID, role)})
		}
		views = append(views, view)
	}
	return views
}

type tokenView struct {
	ID         string        `json:"id"`
	Name       string        `json:"name"`
	Grants     grants.Grants `json:"grants"`
	Effective  grants.Roles  `json:"effective"`
	CreatedAt  time.Time     `json:"createdAt"`
	ExpiresAt  *time.Time    `json:"expiresAt"`
	LastUsedAt *time.Time    `json:"lastUsedAt"`
	Expired    bool          `json:"expired"`
}

func (s *Server) tokenView(t store.Token, held grants.Roles) tokenView {
	return tokenView{
		ID:         t.ID,
		Name:       t.Name,
		Grants:     t.Grants,
		Effective:  s.rules.Effective(t.Grants, held),
		CreatedAt:  t.CreatedAt,
		ExpiresAt:  t.ExpiresAt,
		LastUsedAt: t.LastUsedAt,
		Expired:    t.Expired(time.Now()),
	}
}

func (s *Server) listTokens(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	id, err := s.dir.Identity(r.Context(), sess.Subject, false)
	if err != nil {
		internalError(w, r, err)
		return
	}
	tokens, err := s.store.ActiveTokens(r.Context(), sess.Subject)
	if err != nil {
		internalError(w, r, err)
		return
	}
	out := make([]tokenView, len(tokens))
	for i, t := range tokens {
		out[i] = s.tokenView(t, id.Roles)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	var in struct {
		Name          string        `json:"name"`
		Grants        grants.Grants `json:"grants"`
		ExpiresInDays *int          `json:"expiresInDays"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, maxDataBytes)).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "The request body is not valid JSON.")
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 64 {
		writeError(w, http.StatusBadRequest, "invalid_name", "Give the token a name of at most 64 characters.")
		return
	}
	var expiresAt *time.Time
	if in.ExpiresInDays != nil {
		if *in.ExpiresInDays < 1 || *in.ExpiresInDays > maxExpiryDays {
			writeError(w, http.StatusBadRequest, "invalid_expiry", "Expiry must be between 1 and 3650 days.")
			return
		}
		at := time.Now().Add(time.Duration(*in.ExpiresInDays) * 24 * time.Hour)
		expiresAt = &at
	}

	// Validate against Keycloak directly: a role granted seconds ago must be
	// selectable, and one just removed must not be.
	id, err := s.dir.Identity(r.Context(), sess.Subject, true)
	if err != nil {
		internalError(w, r, err)
		return
	}
	allowed, err := s.rules.Normalize(in.Grants, id.Roles)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_grants", err.Error())
		return
	}

	existing, err := s.store.ActiveTokens(r.Context(), sess.Subject)
	if err != nil {
		internalError(w, r, err)
		return
	}
	if len(existing) >= maxActiveTokens {
		writeError(w, http.StatusConflict, "too_many_tokens", "Revoke a token before creating another.")
		return
	}

	tokenID, secret, hash := token.New()
	created, err := s.store.CreateToken(r.Context(), store.Token{
		ID: tokenID, UserID: sess.Subject, Name: in.Name, SecretHash: hash, Grants: allowed, ExpiresAt: expiresAt,
	})
	if errors.Is(err, store.ErrNameTaken) {
		writeError(w, http.StatusConflict, "name_taken", "You already have a token with that name.")
		return
	}
	if err != nil {
		internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"token":  s.tokenView(created, id.Roles),
		"secret": secret,
	})
}

func (s *Server) revokeToken(w http.ResponseWriter, r *http.Request) {
	err := s.store.RevokeToken(r.Context(), sessionFrom(r).Subject, r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "No such token.")
		return
	}
	if err != nil {
		internalError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) listData(w http.ResponseWriter, r *http.Request) {
	data, err := s.data.Data(r.Context(), sessionFrom(r).Subject, nil)
	if err != nil {
		internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, data)
}

func namespace(w http.ResponseWriter, r *http.Request) (string, bool) {
	ns := r.PathValue("namespace")
	if !namespacePattern.MatchString(ns) {
		writeError(w, http.StatusBadRequest, "invalid_namespace",
			"A namespace starts with a lowercase letter and contains only a-z, 0-9, '_', '.', '-'.")
		return "", false
	}
	return ns, true
}

func (s *Server) getData(w http.ResponseWriter, r *http.Request) {
	ns, ok := namespace(w, r)
	if !ok {
		return
	}
	value, version, err := s.data.DataEntry(r.Context(), sessionFrom(r).Subject, ns)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "Nothing stored under that namespace.")
		return
	}
	if err != nil {
		internalError(w, r, err)
		return
	}
	w.Header().Set("ETag", etag(version))
	writeJSON(w, http.StatusOK, value)
}

func (s *Server) getUserData(w http.ResponseWriter, r *http.Request) {
	ns, ok := namespace(w, r)
	if !ok {
		return
	}
	data, err := s.data.Data(r.Context(), r.PathValue("subject"), []string{ns})
	if err != nil {
		internalError(w, r, err)
		return
	}
	value, found := data[ns]
	if !found {
		writeError(w, http.StatusNotFound, "not_found", "Nothing stored under that namespace.")
		return
	}
	writeJSON(w, http.StatusOK, value)
}

func etag(version int64) string { return `"` + strconv.FormatInt(version, 10) + `"` }

// preconditionOf reads If-Match (an ETag from a GET, or * for "must exist") and
// If-None-Match (* for "must not exist"). A malformed or contradictory header is
// refused rather than ignored, so a client never believes it wrote safely when
// it did not.
func preconditionOf(r *http.Request) (store.Precondition, bool) {
	var pre store.Precondition
	match, none := strings.TrimSpace(r.Header.Get("If-Match")), strings.TrimSpace(r.Header.Get("If-None-Match"))
	switch {
	case match != "" && none != "":
		return pre, false
	case none != "":
		pre.Absent = none == "*"
		return pre, pre.Absent
	case match == "*":
		pre.Exists = true
	case match != "":
		// A proxy may weaken the validator; the version is compared the same way.
		raw, ok := strings.CutPrefix(strings.TrimPrefix(match, "W/"), `"`)
		raw, ok2 := strings.CutSuffix(raw, `"`)
		version, err := strconv.ParseInt(raw, 10, 64)
		if !ok || !ok2 || err != nil || version < 1 {
			return pre, false
		}
		pre.Version = &version
	}
	return pre, true
}

func (s *Server) putData(w http.ResponseWriter, r *http.Request) {
	ns, ok := namespace(w, r)
	if !ok {
		return
	}
	pre, ok := preconditionOf(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_precondition",
			`If-Match takes an ETag from a GET or *, If-None-Match takes *; send one of them at most.`)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxDataBytes+1))
	if err != nil || len(body) > maxDataBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "too_large", "A namespace holds at most 64 KiB.")
		return
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(body, &object); err != nil || object == nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "The body must be a JSON object.")
		return
	}

	user := sessionFrom(r).Subject
	existing, err := s.data.Data(r.Context(), user, []string{ns})
	if err != nil {
		internalError(w, r, err)
		return
	}
	if _, replacing := existing[ns]; !replacing {
		n, err := s.data.CountData(r.Context(), user)
		if err != nil {
			internalError(w, r, err)
			return
		}
		if n >= maxNamespaces {
			writeError(w, http.StatusConflict, "too_many_namespaces", "Delete a namespace before adding another.")
			return
		}
	}
	version, err := s.data.PutData(r.Context(), user, ns, body, pre)
	if errors.Is(err, store.ErrPrecondition) {
		writeError(w, http.StatusPreconditionFailed, "precondition_failed",
			"The namespace changed since you read it; read it again and retry.")
		return
	}
	if err != nil {
		internalError(w, r, err)
		return
	}
	w.Header().Set("ETag", etag(version))
	writeJSON(w, http.StatusOK, json.RawMessage(body))
}

func (s *Server) deleteData(w http.ResponseWriter, r *http.Request) {
	ns, ok := namespace(w, r)
	if !ok {
		return
	}
	if err := s.data.DeleteData(r.Context(), sessionFrom(r).Subject, ns); err != nil {
		internalError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
