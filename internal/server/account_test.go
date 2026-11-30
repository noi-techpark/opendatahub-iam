package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/noi-techpark/opendatahub-iam/internal/account"
	"github.com/noi-techpark/opendatahub-iam/internal/emailchange"
	"github.com/noi-techpark/opendatahub-iam/internal/keycloak"
	"github.com/noi-techpark/opendatahub-iam/internal/mail"
	"github.com/noi-techpark/opendatahub-iam/internal/ratelimit"
	"github.com/noi-techpark/opendatahub-iam/internal/token"
)

// fakeAccounts behaves like a backend with a password policy of eight
// characters, and records whom it was asked about.
type fakeAccounts struct {
	users     map[string]keycloak.User
	passwords map[string]string
	taken     map[string]bool
	err       error

	sessionsDown bool
	subjects     []string
	kept         string
}

func (f *fakeAccounts) record(subject string) { f.subjects = append(f.subjects, subject) }

func (f *fakeAccounts) password(subject string) (string, bool) {
	p, ok := f.passwords[subject]
	return p, ok
}

func (f *fakeAccounts) check(subject, current string) error {
	if f.err != nil {
		return f.err
	}
	stored, ok := f.password(subject)
	switch {
	case !ok:
		return account.ErrNoPassword
	case stored != current:
		return account.ErrWrongPassword
	}
	return nil
}

func (f *fakeAccounts) Capabilities(_ context.Context, subject string) (account.Capabilities, error) {
	f.record(subject)
	_, ok := f.password(subject)
	return account.Capabilities{Name: true, Email: ok, Password: ok}, f.err
}

func (f *fakeAccounts) UpdateName(_ context.Context, subject string, first, last *string) error {
	f.record(subject)
	if f.err != nil {
		return f.err
	}
	u := f.users[subject]
	if first != nil {
		u.FirstName = *first
	}
	if last != nil {
		u.LastName = *last
	}
	f.users[subject] = u
	return nil
}

func (f *fakeAccounts) ChangePassword(_ context.Context, subject, current, next string) error {
	f.record(subject)
	if err := f.check(subject, current); err != nil {
		return err
	}
	if len(next) < 8 {
		return &account.PolicyError{Reason: "Invalid password: minimum length 8."}
	}
	f.passwords[subject] = next
	return nil
}

func (f *fakeAccounts) EndOtherSessions(_ context.Context, subject, keep string) (int, error) {
	f.record(subject)
	f.kept = keep
	if f.err != nil {
		return 0, f.err
	}
	if f.sessionsDown {
		return 0, errors.New("backend down")
	}
	return 2, nil
}

func (f *fakeAccounts) CheckPassword(_ context.Context, subject, current string) error {
	f.record(subject)
	return f.check(subject, current)
}

func (f *fakeAccounts) EmailInUse(_ context.Context, email, _ string) (bool, error) {
	return f.taken[email], f.err
}

func (f *fakeAccounts) SetVerifiedEmail(_ context.Context, subject, email string) error {
	f.record(subject)
	if f.taken[email] {
		return account.ErrEmailTaken
	}
	u := f.users[subject]
	u.Email, u.EmailVerified = email, true
	f.users[subject] = u
	return f.err
}

// sentMail records what the service tried to send.
type sentMail struct {
	sent []mail.Message
	down bool
}

func (m *sentMail) Send(_ context.Context, msg mail.Message) error {
	if m.down {
		return errors.New("smtp down")
	}
	m.sent = append(m.sent, msg)
	return nil
}

func accountServer() (*Server, *fakeAccounts) {
	s, f, _ := accountServerWithMail()
	return s, f
}

func accountServerWithMail() (*Server, *fakeAccounts, *sentMail) {
	s := testServer()
	f := s.accounts.(*fakeAccounts)
	f.passwords = map[string]string{"editor": "correct-horse"}
	f.taken = map[string]bool{"bob@example.org": true}
	s.cfg.ConsoleOrigin = "https://console.example.org"
	tokens, err := emailchange.NewSigner([]byte(strings.Repeat("k", 32)), 24*time.Hour)
	if err != nil {
		panic(err)
	}
	mailer := &sentMail{}
	s.email = &EmailChange{Tokens: tokens, Mailer: mailer}
	return s, f, mailer
}

func send(s *Server, h http.HandlerFunc, method, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/", strings.NewReader(body))
	sess := keycloak.Session{Subject: "editor", Username: "editor", Azp: "opendatahub-console", SessionID: "sid-1"}
	req = req.WithContext(context.WithValue(req.Context(), sessionKey{}, sess))
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec
}

func errorCode(t *testing.T, rec *httptest.ResponseRecorder) (string, string) {
	t.Helper()
	var e apiError
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
		t.Fatalf("%v: %s", err, rec.Body)
	}
	return e.Error, e.Message
}

func TestPatchMeChangesOnlyTheNamesSent(t *testing.T) {
	s, _ := accountServer()
	got, _ := decoded[meView](t, send(s, s.patchMe, http.MethodPatch, `{"firstName":"  Edda "}`))
	if got.FirstName != "Edda" || got.LastName != "Itor" || got.Name != "Edda Itor" {
		t.Errorf("got %+v", got)
	}
	after, _ := decoded[meView](t, asUser(s, s.me, "editor"))
	if after.FirstName != "Edda" {
		t.Errorf("/v1/me still shows %q", after.FirstName)
	}
}

func TestPatchMeRefusesWhatIsNotAName(t *testing.T) {
	for name, body := range map[string]string{
		"nothing":         `{}`,
		"empty":           `{"firstName":"  "}`,
		"control":         `{"lastName":"Itor\u0000"}`,
		"too long":        `{"lastName":"` + strings.Repeat("x", 101) + `"}`,
		"another account": `{"firstName":"Ed","subject":"user"}`,
		"not json":        `firstName=Ed`,
	} {
		t.Run(name, func(t *testing.T) {
			s, f := accountServer()
			rec := send(s, s.patchMe, http.MethodPatch, body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status %d: %s", rec.Code, rec.Body)
			}
			if len(f.subjects) != 0 {
				t.Errorf("the backend was asked: %v", f.subjects)
			}
		})
	}
}

func TestAccountOperationsActOnTheSessionSubjectOnly(t *testing.T) {
	s, f := accountServer()
	send(s, s.patchMe, http.MethodPatch, `{"firstName":"Edda"}`)
	send(s, s.changePassword, http.MethodPut, `{"currentPassword":"correct-horse","newPassword":"a-longer-secret"}`)
	send(s, s.requestEmailChange, http.MethodPost, `{"email":"edda@example.org","currentPassword":"a-longer-secret"}`)
	send(s, s.myAccount, http.MethodGet, ``)
	for _, subject := range f.subjects {
		if subject != "editor" {
			t.Errorf("acted on %q", subject)
		}
	}
	if len(f.subjects) != 5 {
		t.Errorf("calls: %v", f.subjects)
	}
}

func TestChangePassword(t *testing.T) {
	s, f := accountServer()

	rec := send(s, s.changePassword, http.MethodPut, `{"currentPassword":"correct-horse","newPassword":"a-longer-secret"}`)
	if rec.Code != http.StatusOK || f.passwords["editor"] != "a-longer-secret" {
		t.Fatalf("status %d, password %q", rec.Code, f.passwords["editor"])
	}
	if got, _ := decoded[map[string]bool](t, rec); !got["otherSessionsEnded"] || f.kept != "sid-1" {
		t.Errorf("answer %v, session kept %q", got, f.kept)
	}

	for name, tc := range map[string]struct {
		body    string
		status  int
		code    string
		message string
	}{
		"wrong current":   {`{"currentPassword":"nope","newPassword":"a-longer-secret"}`, 400, "invalid_current_password", ""},
		"policy":          {`{"currentPassword":"a-longer-secret","newPassword":"short"}`, 400, "password_policy", "Invalid password: minimum length 8."},
		"unchanged":       {`{"currentPassword":"a-longer-secret","newPassword":"a-longer-secret"}`, 400, "invalid_password", ""},
		"no new password": {`{"currentPassword":"a-longer-secret"}`, 400, "invalid_password", ""},
		"no current":      {`{"newPassword":"another-secret"}`, 400, "invalid_current_password", ""},
		"unknown field":   {`{"currentPassword":"a","newPassword":"b","username":"bob"}`, 400, "invalid_body", ""},
		"oversize new":    {`{"currentPassword":"a","newPassword":"` + strings.Repeat("x", 300) + `"}`, 400, "invalid_password", ""},
	} {
		t.Run(name, func(t *testing.T) {
			rec := send(s, s.changePassword, http.MethodPut, tc.body)
			code, message := errorCode(t, rec)
			if rec.Code != tc.status || code != tc.code || (tc.message != "" && message != tc.message) {
				t.Errorf("%d %s %q", rec.Code, code, message)
			}
		})
	}
	if f.passwords["editor"] != "a-longer-secret" {
		t.Errorf("a refused change altered the password: %q", f.passwords["editor"])
	}
}

func TestChangePasswordOfAnAccountWithoutOne(t *testing.T) {
	s, f := accountServer()
	delete(f.passwords, "editor")
	rec := send(s, s.changePassword, http.MethodPut, `{"currentPassword":"x","newPassword":"another-secret"}`)
	if code, _ := errorCode(t, rec); rec.Code != http.StatusConflict || code != "password_not_set" {
		t.Errorf("%d %s", rec.Code, code)
	}
}

func TestPasswordChecksAreLimitedPerPerson(t *testing.T) {
	s, f := accountServer()
	s.accountLimit = ratelimit.New(2)
	body := `{"currentPassword":"nope","newPassword":"another-secret"}`
	for i := 0; i < 2; i++ {
		if rec := send(s, s.changePassword, http.MethodPut, body); rec.Code != http.StatusBadRequest {
			t.Fatalf("attempt %d: %d", i, rec.Code)
		}
	}
	rec := send(s, s.changePassword, http.MethodPut, body)
	if code, _ := errorCode(t, rec); rec.Code != http.StatusTooManyRequests || code != "rate_limited" || rec.Header().Get("Retry-After") == "" {
		t.Errorf("%d %s %v", rec.Code, code, rec.Header())
	}
	if len(f.subjects) != 2 {
		t.Errorf("the backend saw %d attempts", len(f.subjects))
	}
}

func TestBackendRefusingTheServiceIsReportedAsUnavailable(t *testing.T) {
	s, f := accountServer()
	f.err = account.ErrUnavailable
	rec := send(s, s.patchMe, http.MethodPatch, `{"firstName":"Edda"}`)
	if code, _ := errorCode(t, rec); rec.Code != http.StatusServiceUnavailable || code != "account_unavailable" {
		t.Errorf("%d %s", rec.Code, code)
	}
}

func TestMyAccountReportsWhatCanBeChanged(t *testing.T) {
	s, f := accountServer()
	got, _ := decoded[accountView](t, send(s, s.myAccount, http.MethodGet, ``))
	if got != (accountView{true, true, true}) {
		t.Errorf("with a password: %+v", got)
	}
	delete(f.passwords, "editor")
	got, _ = decoded[accountView](t, send(s, s.myAccount, http.MethodGet, ``))
	if got != (accountView{true, false, false}) {
		t.Errorf("without one: %+v", got)
	}
}

func TestAccountRoutesTakeASessionOnly(t *testing.T) {
	s, _ := accountServer()
	handler := s.Handler()
	_, secret, _ := token.New()
	for _, route := range []struct{ method, path string }{
		{http.MethodPatch, "/v1/me"}, {http.MethodGet, "/v1/me/account"}, {http.MethodPut, "/v1/me/password"},
		{http.MethodPost, "/v1/me/email"}, {http.MethodPost, "/v1/me/email/confirm"},
	} {
		for header, want := range map[string]int{"": http.StatusUnauthorized, "Bearer " + secret: http.StatusForbidden} {
			req := httptest.NewRequest(route.method, route.path, strings.NewReader(`{}`))
			if header != "" {
				req.Header.Set("Authorization", header)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != want {
				t.Errorf("%s %s with %q: %d", route.method, route.path, header, rec.Code)
			}
		}
	}
}
