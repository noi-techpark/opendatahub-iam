package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/noi-techpark/opendatahub-iam/internal/account"
	"github.com/noi-techpark/opendatahub-iam/internal/keycloak"
	"github.com/noi-techpark/opendatahub-iam/internal/ratelimit"
	"github.com/noi-techpark/opendatahub-iam/internal/token"
)

// fakeAccounts behaves like a backend with a password policy of eight
// characters, and records whom it was asked about.
type fakeAccounts struct {
	users     map[string]keycloak.User
	passwords map[string]string
	taken     map[string]bool
	mailDown  bool
	err       error

	subjects []string
	link     account.Link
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

func (f *fakeAccounts) ChangeEmail(_ context.Context, subject, current, email string, link account.Link) error {
	f.record(subject)
	f.link = link
	if err := f.check(subject, current); err != nil {
		return err
	}
	switch {
	case f.taken[email]:
		return account.ErrEmailTaken
	case f.mailDown:
		return account.ErrMailUnavailable
	}
	u := f.users[subject]
	u.Email, u.EmailVerified = email, false
	f.users[subject] = u
	return nil
}

func (f *fakeAccounts) ResendVerification(_ context.Context, subject string, link account.Link) error {
	f.record(subject)
	f.link = link
	return f.err
}

func accountServer() (*Server, *fakeAccounts) {
	s := testServer()
	f := s.accounts.(*fakeAccounts)
	f.passwords = map[string]string{"editor": "correct-horse"}
	f.taken = map[string]bool{"bob@example.org": true}
	s.cfg.CORSOrigins = []string{"https://console.example.org"}
	return s, f
}

func send(s *Server, h http.HandlerFunc, method, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/", strings.NewReader(body))
	sess := keycloak.Session{Subject: "editor", Username: "editor", Azp: "opendatahub-console"}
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
	send(s, s.changeEmail, http.MethodPost, `{"email":"edda@example.org","currentPassword":"a-longer-secret"}`)
	send(s, s.myAccount, http.MethodGet, ``)
	for _, subject := range f.subjects {
		if subject != "editor" {
			t.Errorf("acted on %q", subject)
		}
	}
	if len(f.subjects) != 4 {
		t.Errorf("calls: %v", f.subjects)
	}
}

func TestChangePassword(t *testing.T) {
	s, f := accountServer()

	rec := send(s, s.changePassword, http.MethodPut, `{"currentPassword":"correct-horse","newPassword":"a-longer-secret"}`)
	if rec.Code != http.StatusNoContent || f.passwords["editor"] != "a-longer-secret" {
		t.Fatalf("status %d, password %q", rec.Code, f.passwords["editor"])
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

func TestChangeEmailLeavesItUnverifiedAndAnswersAccepted(t *testing.T) {
	s, _ := accountServer()
	asUser(s, s.me, "editor") // primes the directory cache, which the change must not leave stale
	rec := send(s, s.changeEmail, http.MethodPost, `{"email":"edda@example.org","currentPassword":"correct-horse"}`)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	me, _ := decoded[meView](t, asUser(s, s.me, "editor"))
	if me.Email != "edda@example.org" || me.EmailVerified {
		t.Errorf("got %q verified=%v", me.Email, me.EmailVerified)
	}
}

func TestChangeEmailSaysNothingAboutOtherAccounts(t *testing.T) {
	s, _ := accountServer()
	free := send(s, s.changeEmail, http.MethodPost, `{"email":"edda@example.org","currentPassword":"correct-horse"}`)
	taken := send(s, s.changeEmail, http.MethodPost, `{"email":"bob@example.org","currentPassword":"correct-horse"}`)
	if taken.Code != free.Code || taken.Body.String() != free.Body.String() {
		t.Errorf("taken: %d %s, free: %d %s", taken.Code, taken.Body, free.Code, free.Body)
	}
	me, _ := decoded[meView](t, asUser(s, s.me, "editor"))
	if me.Email != "edda@example.org" {
		t.Errorf("the taken address was applied: %q", me.Email)
	}
}

func TestChangeEmailIsRefusedWithoutTheRightPasswordOrAMail(t *testing.T) {
	for name, tc := range map[string]struct {
		body   string
		mute   func(*fakeAccounts)
		status int
		code   string
	}{
		"wrong password": {`{"email":"edda@example.org","currentPassword":"nope"}`, func(*fakeAccounts) {}, 400, "invalid_current_password"},
		"not an address": {`{"email":"edda","currentPassword":"correct-horse"}`, func(*fakeAccounts) {}, 400, "invalid_email"},
		"with a name":    {`{"email":"Edda <edda@example.org>","currentPassword":"correct-horse"}`, func(*fakeAccounts) {}, 400, "invalid_email"},
		"no domain dot":  {`{"email":"edda@localhost","currentPassword":"correct-horse"}`, func(*fakeAccounts) {}, 400, "invalid_email"},
		"mail is down":   {`{"email":"edda@example.org","currentPassword":"correct-horse"}`, func(f *fakeAccounts) { f.mailDown = true }, 503, "mail_unavailable"},
	} {
		t.Run(name, func(t *testing.T) {
			s, f := accountServer()
			tc.mute(f)
			rec := send(s, s.changeEmail, http.MethodPost, tc.body)
			if code, _ := errorCode(t, rec); rec.Code != tc.status || code != tc.code {
				t.Errorf("%d %s", rec.Code, code)
			}
			if me, _ := decoded[meView](t, asUser(s, s.me, "editor")); me.Email != "editor@example.org" {
				t.Errorf("the address changed to %q", me.Email)
			}
		})
	}
}

func TestVerificationLinkLeadsBackToAConfiguredApp(t *testing.T) {
	s, f := accountServer()
	rec := send(s, s.changeEmail, http.MethodPost,
		`{"email":"edda@example.org","currentPassword":"correct-horse","redirectUri":"https://console.example.org/profile"}`)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if f.link != (account.Link{ClientID: "opendatahub-console", RedirectURI: "https://console.example.org/profile"}) {
		t.Errorf("link %+v", f.link)
	}

	for _, uri := range []string{"https://evil.example/profile", "http://console.example.org/", "https://user@console.example.org/", "//console.example.org/", "javascript:alert(1)"} {
		rec := send(s, s.changeEmail, http.MethodPost,
			`{"email":"x@example.org","currentPassword":"correct-horse","redirectUri":"`+uri+`"}`)
		if code, _ := errorCode(t, rec); rec.Code != http.StatusBadRequest || code != "invalid_redirect" {
			t.Errorf("%s: %d %s", uri, rec.Code, code)
		}
	}
}

func TestResendVerification(t *testing.T) {
	s, f := accountServer()
	u := f.users["editor"]
	u.EmailVerified = true
	f.users["editor"] = u
	if rec := send(s, s.resendVerification, http.MethodPost, ``); rec.Code != http.StatusConflict {
		t.Errorf("a verified address: %d %s", rec.Code, rec.Body)
	}
	u.EmailVerified = false
	f.users["editor"] = u
	if rec := send(s, s.resendVerification, http.MethodPost, ``); rec.Code != http.StatusAccepted {
		t.Errorf("an unverified address: %d %s", rec.Code, rec.Body)
	}
	if rec := send(s, s.resendVerification, http.MethodPost, `{"redirectUri":"https://console.example.org/profile"}`); rec.Code != http.StatusAccepted || f.link.RedirectURI == "" {
		t.Errorf("with a link: %d %s", rec.Code, rec.Body)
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
		{http.MethodPost, "/v1/me/email"}, {http.MethodPost, "/v1/me/email/verification"},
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
