package keycloak

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/noi-techpark/opendatahub-go-sdk/tel/logger"
	"github.com/noi-techpark/opendatahub-go-sdk/tel/stdhttp"

	"github.com/noi-techpark/opendatahub-iam/internal/account"
)

// Accounts lets a person change their own name, email and password through
// the Keycloak admin API. The service account behind Admin needs manage-users
// on realm-management; the client it authenticates as needs the direct
// access grant, which is how the current password is checked.
type Accounts struct {
	admin        *Admin
	realmURL     string
	clientID     string
	clientSecret string
	http         *http.Client
}

func NewAccounts(admin *Admin, baseURL, realm, clientID, clientSecret string) *Accounts {
	return &Accounts{
		admin:        admin,
		realmURL:     fmt.Sprintf("%s/realms/%s", baseURL, realm),
		clientID:     clientID,
		clientSecret: clientSecret,
		http:         &http.Client{Timeout: 10 * time.Second, Transport: stdhttp.Transport(nil)},
	}
}

// Capabilities reports a password change and an email change only for a user
// who has a password: both ask for it, and an account that signs in through
// an external identity provider has none here.
func (a *Accounts) Capabilities(ctx context.Context, subject string) (account.Capabilities, error) {
	var credentials []struct {
		Type string `json:"type"`
	}
	if err := a.admin.getJSON(ctx, "/users/"+url.PathEscape(subject)+"/credentials", &credentials); err != nil {
		return account.Capabilities{}, forbiddenAsUnavailable(err)
	}
	password := false
	for _, c := range credentials {
		password = password || c.Type == "password"
	}
	return account.Capabilities{Name: true, Email: password, Password: password}, nil
}

// UpdateName sends the given fields only; Keycloak keeps what a partial body
// does not mention.
func (a *Accounts) UpdateName(ctx context.Context, subject string, firstName, lastName *string) error {
	fields := map[string]any{}
	if firstName != nil {
		fields["firstName"] = *firstName
	}
	if lastName != nil {
		fields["lastName"] = *lastName
	}
	return a.putUser(ctx, subject, fields)
}

func (a *Accounts) ChangePassword(ctx context.Context, subject, current, next string) error {
	if err := a.CheckPassword(ctx, subject, current); err != nil {
		return err
	}
	status, body, err := a.admin.send(ctx, http.MethodPut, "/users/"+url.PathEscape(subject)+"/reset-password",
		map[string]any{"type": "password", "value": next, "temporary": false})
	switch {
	case err != nil:
		return err
	case status == http.StatusBadRequest:
		return &account.PolicyError{Reason: policyReason(body)}
	case status == http.StatusForbidden:
		return account.ErrUnavailable
	case status != http.StatusNoContent:
		return fmt.Errorf("keycloak: reset password: status %d", status)
	}
	return nil
}

// CheckPassword proves the person knows their password without leaving a session behind.
func (a *Accounts) CheckPassword(ctx context.Context, subject, current string) error {
	user, err := a.admin.User(ctx, subject)
	if err != nil {
		return forbiddenAsUnavailable(err)
	}
	return a.verifyPassword(ctx, user, current)
}

// EndOtherSessions deletes every online session of the person but keepSession
// and says how many it ended. Keycloak refuses their refresh tokens from then
// on; an access token already issued lives out its own lifetime.
func (a *Accounts) EndOtherSessions(ctx context.Context, subject, keepSession string) (int, error) {
	var sessions []struct {
		ID string `json:"id"`
	}
	if err := a.admin.getJSON(ctx, "/users/"+url.PathEscape(subject)+"/sessions", &sessions); err != nil {
		return 0, forbiddenAsUnavailable(err)
	}
	ended := 0
	for _, session := range sessions {
		if session.ID == keepSession {
			continue
		}
		status, _, err := a.admin.send(ctx, http.MethodDelete, "/sessions/"+url.PathEscape(session.ID), nil)
		switch {
		case err != nil:
			return ended, err
		case status == http.StatusForbidden:
			return ended, account.ErrUnavailable
		case status != http.StatusNoContent && status != http.StatusNotFound:
			return ended, fmt.Errorf("keycloak: end session: status %d", status)
		}
		ended++
	}
	return ended, nil
}

// EmailInUse looks for another account holding the address; Keycloak keeps
// addresses lower-case and unique across the realm.
func (a *Accounts) EmailInUse(ctx context.Context, email, exceptSubject string) (bool, error) {
	var users []struct {
		ID string `json:"id"`
	}
	query := url.Values{"email": {email}, "exact": {"true"}}
	if err := a.admin.getJSON(ctx, "/users?"+query.Encode(), &users); err != nil {
		return false, forbiddenAsUnavailable(err)
	}
	for _, u := range users {
		if u.ID != exceptSubject {
			return true, nil
		}
	}
	return false, nil
}

// SetVerifiedEmail writes an address the person has proved they read.
func (a *Accounts) SetVerifiedEmail(ctx context.Context, subject, email string) error {
	return a.putUser(ctx, subject, map[string]any{"email": email, "emailVerified": true})
}

func (a *Accounts) putUser(ctx context.Context, subject string, fields map[string]any) error {
	status, body, err := a.admin.send(ctx, http.MethodPut, "/users/"+url.PathEscape(subject), fields)
	switch {
	case err != nil:
		return err
	case status == http.StatusConflict:
		return account.ErrEmailTaken
	case status == http.StatusForbidden:
		return account.ErrUnavailable
	case status == http.StatusNotFound:
		return ErrNotFound
	case status != http.StatusNoContent:
		return fmt.Errorf("keycloak: update user: status %d: %s", status, body)
	}
	return nil
}

// verifyPassword runs a password grant for the user's own username, checks
// that it was the expected user, and ends the session the grant opened.
func (a *Accounts) verifyPassword(ctx context.Context, user User, password string) error {
	form := url.Values{
		"grant_type":    {"password"},
		"client_id":     {a.clientID},
		"client_secret": {a.clientSecret},
		"username":      {user.Username},
		"password":      {password},
	}
	status, body, err := a.form(ctx, "/protocol/openid-connect/token", form)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		failure := passwordGrantFailure(status, body)
		if errors.Is(failure, account.ErrWrongPassword) {
			if caps, err := a.Capabilities(ctx, user.ID); err == nil && !caps.Password {
				return account.ErrNoPassword
			}
		}
		return failure
	}
	var granted struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(body, &granted); err != nil {
		return fmt.Errorf("keycloak: password grant: %w", err)
	}
	a.endSession(ctx, granted.RefreshToken)
	if subjectOf(granted.AccessToken) != user.ID {
		return account.ErrWrongPassword
	}
	return nil
}

func passwordGrantFailure(status int, body []byte) error {
	var failure struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	_ = json.Unmarshal(body, &failure)
	switch {
	case status == http.StatusUnauthorized && failure.Error == "invalid_grant",
		failure.Error == "invalid_grant" && failure.Description == "Invalid user credentials":
		return account.ErrWrongPassword
	case failure.Error == "unauthorized_client" || failure.Error == "invalid_client":
		return account.ErrUnavailable
	}
	return fmt.Errorf("keycloak: password grant: status %d: %s", status, failure.Error+" "+failure.Description)
}

// endSession closes the session of a grant made only to check a password. A
// failure leaves a session that expires on its own; it is logged, not raised.
func (a *Accounts) endSession(ctx context.Context, refreshToken string) {
	if refreshToken == "" {
		return
	}
	status, _, err := a.form(ctx, "/protocol/openid-connect/logout", url.Values{
		"client_id":     {a.clientID},
		"client_secret": {a.clientSecret},
		"refresh_token": {refreshToken},
	})
	if err != nil || status != http.StatusNoContent {
		logger.Get(ctx).Warn("session of a password check not closed", "status", status, "err", err)
	}
}

func (a *Accounts) form(ctx context.Context, path string, form url.Values) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.realmURL+path, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := a.http.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("keycloak: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, nil, fmt.Errorf("keycloak: %w", err)
	}
	return resp.StatusCode, body, nil
}

// subjectOf reads the sub claim of a token Keycloak just handed over on a
// direct call; it is not a verification of a token from anywhere else.
func subjectOf(accessToken string) string {
	parts := strings.Split(accessToken, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Sub string `json:"sub"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return ""
	}
	return claims.Sub
}

// policyReason is Keycloak's own words for the rule a password broke.
func policyReason(body []byte) string {
	var failure struct {
		Description  string `json:"error_description"`
		ErrorMessage string `json:"errorMessage"`
	}
	_ = json.Unmarshal(body, &failure)
	if failure.Description != "" {
		return failure.Description
	}
	if failure.ErrorMessage != "" {
		return failure.ErrorMessage
	}
	return "The password does not meet the requirements."
}

func forbiddenAsUnavailable(err error) error {
	if errors.Is(err, errForbidden) {
		return account.ErrUnavailable
	}
	return err
}

var errForbidden = errors.New("keycloak: forbidden")

// send makes a write to the admin API and returns what Keycloak answered; it
// is for calls whose status the caller reads, so only a transport failure is
// an error.
func (a *Admin) send(ctx context.Context, method, path string, body any) (int, []byte, error) {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.base+path, reader)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.http.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("keycloak: %w", err)
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, nil, fmt.Errorf("keycloak: %w", err)
	}
	return resp.StatusCode, out, nil
}
