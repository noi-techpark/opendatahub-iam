package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/noi-techpark/opendatahub-go-sdk/tel/logger"

	"github.com/noi-techpark/opendatahub-iam/internal/account"
	"github.com/noi-techpark/opendatahub-iam/internal/keycloak"
)

const (
	maxAccountBodyBytes = 4 << 10
	maxNameRunes        = 100
	maxEmailBytes       = 254
	maxPasswordBytes    = 256
)

// AccountStore is the identity backend as the self-service routes see it.
// Each method is one intention of the person, keyed by the subject of their
// session; how a backend reaches it is its own business.
type AccountStore interface {
	Capabilities(ctx context.Context, subject string) (account.Capabilities, error)
	// UpdateName changes the fields that are not nil.
	UpdateName(ctx context.Context, subject string, firstName, lastName *string) error
	ChangePassword(ctx context.Context, subject, current, next string) error
	// EndOtherSessions ends every sign-in of the person except keepSession
	// and says how many it ended.
	EndOtherSessions(ctx context.Context, subject, keepSession string) (int, error)
	// CheckPassword returns account.ErrWrongPassword or account.ErrNoPassword
	// unless current is the person's password.
	CheckPassword(ctx context.Context, subject, current string) error
	// EmailInUse says whether an account other than exceptSubject holds the address.
	EmailInUse(ctx context.Context, email, exceptSubject string) (bool, error)
	// SetVerifiedEmail writes an address the person has proved to read;
	// account.ErrEmailTaken when another account holds it.
	SetVerifiedEmail(ctx context.Context, subject, email string) error
}

type accountView struct {
	CanChangeName     bool `json:"canChangeName"`
	CanChangeEmail    bool `json:"canChangeEmail"`
	CanChangePassword bool `json:"canChangePassword"`
}

func (s *Server) myAccount(w http.ResponseWriter, r *http.Request) {
	caps, err := s.accounts.Capabilities(r.Context(), sessionFrom(r).Subject)
	if err != nil {
		s.accountFailure(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, accountView{caps.Name, caps.Email && s.email != nil, caps.Password})
}

func (s *Server) patchMe(w http.ResponseWriter, r *http.Request) {
	var in struct {
		FirstName *string `json:"firstName"`
		LastName  *string `json:"lastName"`
	}
	if !decodeAccountBody(w, r.Body, &in) {
		return
	}
	if in.FirstName == nil && in.LastName == nil {
		writeError(w, http.StatusBadRequest, "invalid_body", `Send "firstName", "lastName" or both.`)
		return
	}
	first, firstOK := trimmedName(in.FirstName)
	last, lastOK := trimmedName(in.LastName)
	if !firstOK || !lastOK {
		writeError(w, http.StatusBadRequest, "invalid_name",
			"A name has 1 to "+strconv.Itoa(maxNameRunes)+" characters and no control characters.")
		return
	}
	sess := sessionFrom(r)
	if err := s.accounts.UpdateName(r.Context(), sess.Subject, first, last); err != nil {
		s.accountFailure(w, r, err)
		return
	}
	s.audit(r, "name")
	s.writeMe(w, r, true)
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	var in struct {
		CurrentPassword string `json:"currentPassword"`
		NewPassword     string `json:"newPassword"`
	}
	if !decodeAccountBody(w, r.Body, &in) {
		return
	}
	if in.CurrentPassword == "" || len(in.CurrentPassword) > maxPasswordBytes {
		writeError(w, http.StatusBadRequest, "invalid_current_password", "Enter your current password.")
		return
	}
	if in.NewPassword == "" || len(in.NewPassword) > maxPasswordBytes || in.NewPassword == in.CurrentPassword {
		writeError(w, http.StatusBadRequest, "invalid_password", "The new password must be set, different from the current one and at most 256 bytes.")
		return
	}
	sess := sessionFrom(r)
	if !s.allowAccountChange(w, sess.Subject) {
		return
	}
	if err := s.accounts.ChangePassword(r.Context(), sess.Subject, in.CurrentPassword, in.NewPassword); err != nil {
		s.accountFailure(w, r, err)
		return
	}
	ended, ok := s.endOtherSessions(r)
	s.audit(r, "password", "sessionsEnded", ended)
	writeJSON(w, http.StatusOK, map[string]bool{"otherSessionsEnded": ok})
}

// endOtherSessions signs the person out everywhere but here after a password
// change. The change itself has been made, so a failure here is reported to
// the person through the answer, not as a failed change.
func (s *Server) endOtherSessions(r *http.Request) (int, bool) {
	sess := sessionFrom(r)
	if sess.SessionID == "" {
		logger.Get(r.Context()).Warn("other sessions not ended: the token has no sid", "subject", sess.Subject)
		return 0, false
	}
	ended, err := s.accounts.EndOtherSessions(r.Context(), sess.Subject, sess.SessionID)
	if err != nil {
		logger.Get(r.Context()).Error("other sessions not ended", "subject", sess.Subject, "err", err)
		return ended, false
	}
	return ended, true
}

func (s *Server) allowAccountChange(w http.ResponseWriter, subject string) bool {
	ok, wait := s.accountLimit.Allow(subject)
	if ok {
		return true
	}
	w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
	writeError(w, http.StatusTooManyRequests, "rate_limited", "Too many attempts; wait a moment.")
	return false
}

// accountFailure answers what the person can act on and keeps the rest to the log.
func (s *Server) accountFailure(w http.ResponseWriter, r *http.Request, err error) {
	var policy *account.PolicyError
	switch {
	case errors.Is(err, account.ErrWrongPassword):
		sess := sessionFrom(r)
		logger.Get(r.Context()).Info("account change refused", "subject", sess.Subject, "username", sess.Username, "reason", "wrong password")
		writeError(w, http.StatusBadRequest, "invalid_current_password", "The current password is not right.")
	case errors.Is(err, account.ErrNoPassword):
		writeError(w, http.StatusConflict, "password_not_set", "This account signs in through another service and has no password here.")
	case errors.As(err, &policy):
		writeError(w, http.StatusBadRequest, "password_policy", policy.Reason)
	case errors.Is(err, account.ErrMailUnavailable):
		writeError(w, http.StatusServiceUnavailable, "mail_unavailable", "The confirmation mail could not be sent; nothing was changed.")
	case errors.Is(err, account.ErrUnavailable):
		logger.Get(r.Context()).Error("account backend refused the service", "err", err)
		writeError(w, http.StatusServiceUnavailable, "account_unavailable", "Account changes are not available right now.")
	case errors.Is(err, keycloak.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "No such account.")
	default:
		internalError(w, r, err)
	}
}

// refreshIdentity reads the person from the backend again, so /v1/me shows a
// change at once instead of after the directory cache expires.
func (s *Server) refreshIdentity(r *http.Request) {
	if _, err := s.dir.Identity(r.Context(), sessionFrom(r).Subject, true); err != nil {
		logger.Get(r.Context()).Warn("identity not refreshed after an account change", "err", err)
	}
}

func (s *Server) audit(r *http.Request, change string, extra ...any) {
	sess := sessionFrom(r)
	logger.Get(r.Context()).Info("account changed", append([]any{
		"subject", sess.Subject, "username", sess.Username, "change", change, "client", sess.Azp,
	}, extra...)...)
}

func decodeAccountBody(w http.ResponseWriter, body io.Reader, into any) bool {
	dec := json.NewDecoder(io.LimitReader(body, maxAccountBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil || !atEnd(dec) {
		writeError(w, http.StatusBadRequest, "invalid_body", "The body is not the JSON this route takes.")
		return false
	}
	return true
}

// trimmedName is the name without surrounding space, or false when it is not a name.
// An absent name stays absent.
func trimmedName(name *string) (*string, bool) {
	if name == nil {
		return nil, true
	}
	trimmed := strings.TrimSpace(*name)
	ok := trimmed != "" && utf8.RuneCountInString(trimmed) <= maxNameRunes &&
		!strings.ContainsFunc(trimmed, unicode.IsControl)
	return &trimmed, ok
}

// validEmail accepts a bare address only; the backend applies its own check as well.
func validEmail(email string) bool {
	if email == "" || len(email) > maxEmailBytes {
		return false
	}
	parsed, err := mail.ParseAddress(email)
	return err == nil && parsed.Address == email && strings.Contains(email[strings.LastIndex(email, "@"):], ".")
}
