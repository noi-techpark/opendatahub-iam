package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
)

const maxPreferencesBytes = 4 << 10

// preferenceStore is the part of the store the user settings use.
type preferenceStore interface {
	Locale(ctx context.Context, userID string) (*string, error)
	SetLocale(ctx context.Context, userID string, locale *string) error
}

type preferencesView struct {
	Locale *string `json:"locale"`
}

// atEnd reports whether the decoder has consumed the whole body; More alone
// misses a stray closing bracket.
func atEnd(dec *json.Decoder) bool {
	_, err := dec.Token()
	return err == io.EOF
}

// userLocale is the stored language if the service still supports it, so a
// tool never receives a language it cannot show after the list shrinks.
func (s *Server) userLocale(ctx context.Context, subject string) (*string, error) {
	locale, err := s.prefs.Locale(ctx, subject)
	if err != nil || locale == nil || !slices.Contains(s.cfg.Preferences.Locales, *locale) {
		return nil, err
	}
	return locale, nil
}

func (s *Server) getPreferences(w http.ResponseWriter, r *http.Request) {
	locale, err := s.userLocale(r.Context(), sessionFrom(r).Subject)
	if err != nil {
		internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, preferencesView{locale})
}

// putPreferences replaces the settings, so the locale key must be present:
// an omitted key is a client mistake, not a request to clear the language.
func (s *Server) putPreferences(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Locale json.RawMessage `json:"locale"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, maxPreferencesBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || !atEnd(dec) || in.Locale == nil {
		writeError(w, http.StatusBadRequest, "invalid_body", `The body must be {"locale": "<language>"} or {"locale": null}.`)
		return
	}
	var locale *string
	if err := json.Unmarshal(in.Locale, &locale); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_locale", "The locale must be a string or null.")
		return
	}
	if locale != nil && !slices.Contains(s.cfg.Preferences.Locales, *locale) {
		writeError(w, http.StatusBadRequest, "invalid_locale", "Unsupported locale; supported: "+strings.Join(s.cfg.Preferences.Locales, ", ")+".")
		return
	}
	user := sessionFrom(r).Subject
	if err := s.prefs.SetLocale(r.Context(), user, locale); err != nil {
		internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, preferencesView{locale})
}
