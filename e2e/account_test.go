//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

var mailURL = env("E2E_MAIL_URL", "http://localhost:8025")

// accountUser is a user made for one test: the demo users are shared, and an
// account change would leak into the other tests.
type accountUser struct {
	name, password, id string
}

func newAccountUser(t *testing.T) accountUser {
	t.Helper()
	name := fmt.Sprintf("account-e2e-%d", time.Now().UnixNano())
	kc := admin(t)
	kc.do("POST", "/users", map[string]any{
		"username": name, "email": name + "@example.com", "emailVerified": true, "enabled": true,
		"firstName": "Test", "lastName": "Person",
		"credentials": []map[string]any{{"type": "password", "value": name, "temporary": false}},
	}, 201)
	id := kc.userID(name)
	t.Cleanup(func() { admin(t).do("DELETE", "/users/"+id, nil, 204) })
	return accountUser{name: name, password: name, id: id}
}

func (u accountUser) session(t *testing.T) string {
	t.Helper()
	return accessToken(t, tokenRequest(t, realm, url.Values{
		"grant_type": {"password"}, "client_id": {"odh-iam-ui"},
		"username": {u.name}, "password": {u.password},
	}, ""))
}

func (u accountUser) sessions(t *testing.T) int {
	t.Helper()
	var sessions []struct{}
	admin(t).do("GET", "/users/"+u.id+"/sessions", nil, 200).decode(t, &sessions)
	return len(sessions)
}

func (u accountUser) keycloak(t *testing.T) (user struct {
	Email         string `json:"email"`
	EmailVerified bool   `json:"emailVerified"`
	FirstName     string `json:"firstName"`
	LastName      string `json:"lastName"`
}) {
	t.Helper()
	admin(t).do("GET", "/users/"+u.id, nil, 200).decode(t, &user)
	return user
}

func TestAccountNameIsChangedForTheSessionUserOnly(t *testing.T) {
	u := newAccountUser(t)
	other := newAccountUser(t)
	session := u.session(t)

	res := wantStatus(t, call(t, "PATCH", iamURL+"/v1/me", session, map[string]string{"firstName": "  Edda "}), 200)
	var me struct {
		FirstName, LastName, Name string
	}
	res.decode(t, &me)
	if me.FirstName != "Edda" || me.LastName != "Person" || me.Name != "Edda Person" {
		t.Errorf("answer %+v", me)
	}
	if got := u.keycloak(t); got.FirstName != "Edda" || got.LastName != "Person" {
		t.Errorf("Keycloak holds %+v", got)
	}
	if got := other.keycloak(t); got.FirstName != "Test" {
		t.Errorf("another account changed: %+v", got)
	}

	for _, body := range []map[string]any{{}, {"firstName": ""}, {"firstName": "x", "id": other.id}} {
		wantStatus(t, call(t, "PATCH", iamURL+"/v1/me", session, body), 400)
	}
}

func TestAccountPasswordChange(t *testing.T) {
	u := newAccountUser(t)
	session := u.session(t)
	before := u.sessions(t)
	change := func(current, next string) response {
		return call(t, "PUT", iamURL+"/v1/me/password", session, map[string]string{"currentPassword": current, "newPassword": next})
	}

	if r := wantStatus(t, change("not-the-password", "a-new-password"), 400); r.errorCode() != "invalid_current_password" {
		t.Errorf("wrong current password: %s", r.Body)
	}
	if got := u.sessions(t); got != before {
		t.Errorf("the password check left %d sessions behind", got-before)
	}

	admin(t).do("PUT", "", map[string]any{"passwordPolicy": "length(12)"}, 204)
	t.Cleanup(func() { admin(t).do("PUT", "", map[string]any{"passwordPolicy": ""}, 204) })
	r := wantStatus(t, change(u.password, "short"), 400)
	var failure struct{ Error, Message string }
	r.decode(t, &failure)
	if failure.Error != "password_policy" || !strings.Contains(failure.Message, "minimum length 12") {
		t.Errorf("policy refusal: %s", r.Body)
	}
	admin(t).do("PUT", "", map[string]any{"passwordPolicy": ""}, 204)
	if got := u.sessions(t); got != before {
		t.Errorf("a refused change ended sessions: %d, want %d", got, before)
	}

	// Two more sign-ins that the change must end, with the one it was made from kept.
	u.session(t)
	u.session(t)
	var answer struct{ OtherSessionsEnded bool }
	wantStatus(t, change(u.password, "a-new-password"), 200).decode(t, &answer)
	if !answer.OtherSessionsEnded {
		t.Error("IAM did not report the other sessions as ended")
	}
	if got := u.sessions(t); got != 1 {
		t.Errorf("%d sessions after the change, want the one it was made from", got)
	}
	if r := tokenRequest(t, realm, url.Values{"grant_type": {"password"}, "client_id": {"odh-iam-ui"}, "username": {u.name}, "password": {u.password}}, ""); r.Status == http.StatusOK {
		t.Error("the old password still signs in")
	}
	u.password = "a-new-password"
	u.session(t)
}

func TestAccountPasswordChecksAreLimited(t *testing.T) {
	u := newAccountUser(t)
	session := u.session(t)
	var last response
	for i := 0; i < 8; i++ {
		last = call(t, "PUT", iamURL+"/v1/me/password", session, map[string]string{"currentPassword": "guess", "newPassword": "another-password"})
		if last.Status == http.StatusTooManyRequests {
			break
		}
	}
	if wantStatus(t, last, 429); last.errorCode() != "rate_limited" || last.Header.Get("Retry-After") == "" {
		t.Errorf("%s %v", last.Body, last.Header)
	}
}

func TestAccountEmailChangesOnlyAfterTheMailedLinkIsFollowed(t *testing.T) {
	u := newAccountUser(t)
	session := u.session(t)
	oldAddress := u.name + "@example.com"
	address := u.name + "-new@example.com"
	body := func(email, password string) map[string]string {
		return map[string]string{"email": email, "currentPassword": password}
	}

	if r := wantStatus(t, call(t, "POST", iamURL+"/v1/me/email", session, body(address, "wrong")), 400); r.errorCode() != "invalid_current_password" {
		t.Errorf("without the password: %s", r.Body)
	}
	wantStatus(t, call(t, "POST", iamURL+"/v1/me/email", session, body(address, u.password)), 202)
	if got := u.keycloak(t); got.Email != oldAddress || !got.EmailVerified {
		t.Fatalf("the address moved before the link: %+v", got)
	}

	token := confirmationToken(t, address)
	confirm := func(as, token string) response {
		return call(t, "POST", iamURL+"/v1/me/email/confirm", as, map[string]string{"token": token})
	}
	stranger := newAccountUser(t)
	if r := wantStatus(t, confirm(stranger.session(t), token), 400); r.errorCode() != "invalid_token" {
		t.Errorf("another person's session: %s", r.Body)
	}
	if got := u.keycloak(t); got.Email != oldAddress {
		t.Fatalf("another person confirmed the change: %+v", got)
	}

	var me struct {
		Email         string
		EmailVerified bool
	}
	wantStatus(t, confirm(session, token), 200).decode(t, &me)
	if me.Email != address || !me.EmailVerified {
		t.Errorf("/v1/me after the link: %+v", me)
	}
	if got := u.keycloak(t); got.Email != address || !got.EmailVerified {
		t.Errorf("Keycloak holds %+v", got)
	}
	if notice := mailTo(t, oldAddress, "was changed"); !strings.Contains(notice, address) {
		t.Errorf("the notice to the old address does not name the new one: %s", notice)
	}
	if r := wantStatus(t, confirm(session, token), 400); r.errorCode() != "invalid_token" {
		t.Errorf("the link worked twice: %s", r.Body)
	}
}

func TestAccountEmailChangeSaysNothingAboutOtherAccounts(t *testing.T) {
	u := newAccountUser(t)
	session := u.session(t)
	free := call(t, "POST", iamURL+"/v1/me/email", session, map[string]string{"email": u.name + "-free@example.com", "currentPassword": u.password})
	taken := call(t, "POST", iamURL+"/v1/me/email", session, map[string]string{"email": "bob@example.com", "currentPassword": u.password})
	if taken.Status != free.Status || string(taken.Body) != string(free.Body) {
		t.Errorf("taken %d %s, free %d %s", taken.Status, taken.Body, free.Status, free.Body)
	}
	if got := u.keycloak(t); got.Email != u.name+"@example.com" {
		t.Errorf("Keycloak holds %q", got.Email)
	}
}

func TestAccountRoutesRefuseAPITokensAndServiceAccounts(t *testing.T) {
	bob := login(t, "bob")
	tok := createToken(t, bob, "account-refusal", nil)
	for _, route := range []struct{ method, path string }{
		{"PATCH", "/v1/me"}, {"PUT", "/v1/me/password"}, {"POST", "/v1/me/email"}, {"POST", "/v1/me/email/confirm"}, {"GET", "/v1/me/account"},
	} {
		wantStatus(t, call(t, route.method, iamURL+route.path, tok.Secret, map[string]string{"firstName": "x"}), 403)
	}
}

var tokenPattern = regexp.MustCompile(`confirm-email\?token=([A-Za-z0-9._%-]+)`)

// confirmationToken waits for the confirmation mail to address in Mailpit and
// returns the token of the link it carries.
func confirmationToken(t *testing.T, address string) string {
	t.Helper()
	match := tokenPattern.FindStringSubmatch(mailTo(t, address, "confirm"))
	if match == nil {
		t.Fatalf("no confirmation link in the mail to %s", address)
	}
	token, err := url.QueryUnescape(match[1])
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// mailTo waits for a mail to address whose body contains marker and returns its text.
func mailTo(t *testing.T, address, marker string) string {
	t.Helper()
	var text string
	eventually(t, "a mail for "+address, func() bool {
		var found struct {
			Messages []struct{ ID string } `json:"messages"`
		}
		r := call(t, "GET", mailURL+"/api/v1/search?query="+url.QueryEscape("to:"+address), "", nil)
		if r.Status != http.StatusOK {
			return false
		}
		r.decode(t, &found)
		for _, m := range found.Messages {
			resp, err := client.Get(mailURL + "/api/v1/message/" + m.ID)
			if err != nil {
				return false
			}
			raw, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			var message struct{ Text string }
			if json.Unmarshal(raw, &message) == nil && strings.Contains(message.Text, marker) {
				text = message.Text
				return true
			}
		}
		return false
	})
	return text
}
