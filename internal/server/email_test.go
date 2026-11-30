package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/noi-techpark/opendatahub-iam/internal/keycloak"
)

const editorPassword = "correct-horse"

func requestChange(s *Server, email, password string) *httptest.ResponseRecorder {
	return send(s, s.requestEmailChange, http.MethodPost, `{"email":"`+email+`","currentPassword":"`+password+`"}`)
}

// tokenIn is the token of the link a message carries.
func tokenIn(t *testing.T, text string) string {
	t.Helper()
	i := strings.Index(text, "https://console.example.org/profile/confirm-email?token=")
	if i < 0 {
		t.Fatalf("no link in %q", text)
	}
	link, _, _ := strings.Cut(text[i:], "\n")
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil {
		t.Fatal(err)
	}
	return u.Query().Get("token")
}

func confirm(s *Server, token string, as keycloak.Session) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"token":"`+token+`"}`))
	req = req.WithContext(context.WithValue(req.Context(), sessionKey{}, as))
	rec := httptest.NewRecorder()
	s.confirmEmailChange(rec, req)
	return rec
}

var editorSession = keycloak.Session{Subject: "editor", Username: "editor", Azp: "opendatahub-console", SessionID: "sid-1"}

func currentEmail(t *testing.T, s *Server) (string, bool) {
	t.Helper()
	me, _ := decoded[meView](t, asUser(s, s.me, "editor"))
	return me.Email, me.EmailVerified
}

func TestRequestingAnEmailChangeMailsTheNewAddressAndChangesNothing(t *testing.T) {
	s, _, mailer := accountServerWithMail()
	asUser(s, s.me, "editor") // primes the directory cache
	rec := requestChange(s, "edda@example.org", editorPassword)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if len(mailer.sent) != 1 || mailer.sent[0].To != "edda@example.org" {
		t.Fatalf("mail: %+v", mailer.sent)
	}
	if token := tokenIn(t, mailer.sent[0].Text); token == "" || strings.Contains(mailer.sent[0].Text, "editor@example.org") {
		t.Errorf("token %q, text %q", token, mailer.sent[0].Text)
	}
	if email, _ := currentEmail(t, s); email != "editor@example.org" {
		t.Errorf("the address moved to %q before the link was followed", email)
	}
}

func TestRequestingAnEmailChangeSaysNothingAboutOtherAccounts(t *testing.T) {
	s, f, mailer := accountServerWithMail()
	u := f.users["editor"]
	u.EmailVerified = true
	f.users["editor"] = u
	free := requestChange(s, "edda@example.org", editorPassword)
	taken := requestChange(s, "bob@example.org", editorPassword)
	own := requestChange(s, "EDITOR@example.org", editorPassword)
	for name, got := range map[string]*httptest.ResponseRecorder{"taken": taken, "own": own} {
		if got.Code != free.Code || got.Body.String() != free.Body.String() {
			t.Errorf("%s: %d %s, free: %d %s", name, got.Code, got.Body, free.Code, free.Body)
		}
	}
	if len(mailer.sent) != 1 || mailer.sent[0].To != "edda@example.org" {
		t.Errorf("mail went to %+v", mailer.sent)
	}
}

func TestRequestingAnEmailChangeIsRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		email, password string
		mute            func(*Server, *sentMail)
		status          int
		code            string
	}{
		"wrong password": {"edda@example.org", "nope", func(*Server, *sentMail) {}, 400, "invalid_current_password"},
		"not an address": {"edda", editorPassword, func(*Server, *sentMail) {}, 400, "invalid_email"},
		"with a name":    {"Edda <edda@example.org>", editorPassword, func(*Server, *sentMail) {}, 400, "invalid_email"},
		"no domain dot":  {"edda@localhost", editorPassword, func(*Server, *sentMail) {}, 400, "invalid_email"},
		"mail is down":   {"edda@example.org", editorPassword, func(_ *Server, m *sentMail) { m.down = true }, 503, "mail_unavailable"},
		"no mail server": {"edda@example.org", editorPassword, func(s *Server, _ *sentMail) { s.email = nil }, 503, "mail_unavailable"},
	} {
		t.Run(name, func(t *testing.T) {
			s, _, mailer := accountServerWithMail()
			tc.mute(s, mailer)
			rec := requestChange(s, tc.email, tc.password)
			if code, _ := errorCode(t, rec); rec.Code != tc.status || code != tc.code {
				t.Errorf("%d %s", rec.Code, code)
			}
			if email, _ := currentEmail(t, s); email != "editor@example.org" {
				t.Errorf("the address changed to %q", email)
			}
		})
	}
}

func TestEmailChangeBodyTakesNoRedirect(t *testing.T) {
	s, _ := accountServer()
	rec := send(s, s.requestEmailChange, http.MethodPost,
		`{"email":"edda@example.org","currentPassword":"correct-horse","redirectUri":"https://evil.example/"}`)
	if code, _ := errorCode(t, rec); rec.Code != http.StatusBadRequest || code != "invalid_body" {
		t.Errorf("%d %s", rec.Code, code)
	}
}

func TestFollowingTheLinkChangesTheAddressAndTellsTheOldOne(t *testing.T) {
	s, _, mailer := accountServerWithMail()
	lang := "it"
	s.prefs.(*fakePrefs).locales = map[string]*string{"editor": &lang}
	requestChange(s, "edda@example.org", editorPassword)
	token := tokenIn(t, mailer.sent[0].Text)

	rec := confirm(s, token, editorSession)
	me, _ := decoded[meView](t, rec)
	if me.Email != "edda@example.org" || !me.EmailVerified {
		t.Fatalf("/v1/me after the link: %q verified=%v", me.Email, me.EmailVerified)
	}
	if len(mailer.sent) != 2 {
		t.Fatalf("mail: %+v", mailer.sent)
	}
	notice := mailer.sent[1]
	if notice.To != "editor@example.org" || !strings.Contains(notice.Text, "edda@example.org") || !strings.Contains(notice.Subject, "cambiata") {
		t.Errorf("notice %+v", notice)
	}
}

func TestALinkWorksOnce(t *testing.T) {
	s, _, mailer := accountServerWithMail()
	requestChange(s, "edda@example.org", editorPassword)
	token := tokenIn(t, mailer.sent[0].Text)
	confirm(s, token, editorSession)
	rec := confirm(s, token, editorSession)
	if code, _ := errorCode(t, rec); rec.Code != http.StatusBadRequest || code != "invalid_token" {
		t.Errorf("%d %s", rec.Code, code)
	}
	if len(mailer.sent) != 2 {
		t.Errorf("a replay sent mail: %d", len(mailer.sent))
	}
}

func TestALinkIsRefusedForAnotherPersonOrAFakeToken(t *testing.T) {
	s, _, mailer := accountServerWithMail()
	requestChange(s, "edda@example.org", editorPassword)
	token := tokenIn(t, mailer.sent[0].Text)
	other := keycloak.Session{Subject: "user", Username: "user"}
	for name, tc := range map[string]struct {
		token string
		as    keycloak.Session
	}{
		"another person": {token, other},
		"garbage":        {"a.b.c", editorSession},
		"empty":          {"", editorSession},
	} {
		rec := confirm(s, tc.token, tc.as)
		if code, _ := errorCode(t, rec); rec.Code != http.StatusBadRequest || code != "invalid_token" {
			t.Errorf("%s: %d %s", name, rec.Code, code)
		}
	}
	if email, _ := currentEmail(t, s); email != "editor@example.org" {
		t.Errorf("the address changed to %q", email)
	}
}

func TestALinkForAnAddressTakenInTheMeantime(t *testing.T) {
	s, f, mailer := accountServerWithMail()
	requestChange(s, "edda@example.org", editorPassword)
	f.taken["edda@example.org"] = true
	rec := confirm(s, tokenIn(t, mailer.sent[0].Text), editorSession)
	if code, _ := errorCode(t, rec); rec.Code != http.StatusConflict || code != "email_taken" {
		t.Errorf("%d %s", rec.Code, code)
	}
	if len(mailer.sent) != 1 {
		t.Errorf("the old address was told of a change that did not happen")
	}
}

func TestAnUnverifiedAddressIsVerifiedByItsOwnLinkWithoutANotice(t *testing.T) {
	s, f, mailer := accountServerWithMail()
	u := f.users["editor"]
	u.EmailVerified = false
	f.users["editor"] = u
	requestChange(s, "editor@example.org", editorPassword)
	if len(mailer.sent) != 1 {
		t.Fatalf("no link was sent: %+v", mailer.sent)
	}
	confirm(s, tokenIn(t, mailer.sent[0].Text), editorSession)
	if email, verified := currentEmail(t, s); email != "editor@example.org" || !verified {
		t.Errorf("%q verified=%v", email, verified)
	}
	if len(mailer.sent) != 1 {
		t.Errorf("a notice went out: %+v", mailer.sent[1:])
	}
}

func TestANoticeThatCannotBeSentDoesNotUndoTheChange(t *testing.T) {
	s, _, mailer := accountServerWithMail()
	requestChange(s, "edda@example.org", editorPassword)
	token := tokenIn(t, mailer.sent[0].Text)
	mailer.down = true
	if rec := confirm(s, token, editorSession); rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if email, verified := currentEmail(t, s); email != "edda@example.org" || !verified {
		t.Errorf("%q verified=%v", email, verified)
	}
}

func TestEmailRoutesWithoutMailAreUnavailable(t *testing.T) {
	s, _ := accountServer()
	s.email = nil
	rec := confirm(s, "a.b.c", editorSession)
	if code, _ := errorCode(t, rec); rec.Code != http.StatusServiceUnavailable || code != "mail_unavailable" {
		t.Errorf("%d %s", rec.Code, code)
	}
	if got, _ := decoded[accountView](t, send(s, s.myAccount, http.MethodGet, ``)); got.CanChangeEmail || !got.CanChangePassword {
		t.Errorf("capabilities %+v", got)
	}
}

func TestAPasswordChangeEndsTheOtherSessionsOnlyWhenTheCurrentOneIsKnown(t *testing.T) {
	body := `{"currentPassword":"correct-horse","newPassword":"a-longer-secret"}`
	for name, tc := range map[string]struct {
		session keycloak.Session
		mute    func(*fakeAccounts)
		ended   bool
		asked   bool
	}{
		"with sid":          {editorSession, func(*fakeAccounts) {}, true, true},
		"token without sid": {keycloak.Session{Subject: "editor", Username: "editor"}, func(*fakeAccounts) {}, false, false},
		"backend failure":   {editorSession, func(f *fakeAccounts) { f.sessionsDown = true }, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			s, f := accountServer()
			tc.mute(f)
			req := httptest.NewRequest(http.MethodPut, "/", strings.NewReader(body))
			req = req.WithContext(context.WithValue(req.Context(), sessionKey{}, tc.session))
			rec := httptest.NewRecorder()
			s.changePassword(rec, req)
			got, _ := decoded[map[string]bool](t, rec)
			if got["otherSessionsEnded"] != tc.ended || (f.kept != "") != tc.asked {
				t.Errorf("answer %v, kept %q", got, f.kept)
			}
			if f.passwords["editor"] != "a-longer-secret" {
				t.Error("the password was not changed")
			}
		})
	}
}

func TestARefusedPasswordChangeEndsNoSession(t *testing.T) {
	s, f := accountServer()
	send(s, s.changePassword, http.MethodPut, `{"currentPassword":"nope","newPassword":"a-longer-secret"}`)
	if f.kept != "" {
		t.Errorf("sessions were ended, keeping %q", f.kept)
	}
}
