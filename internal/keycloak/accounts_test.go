package keycloak

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/noi-techpark/opendatahub-iam/internal/account"
)

// fakeKeycloak answers the calls Accounts makes, the way Keycloak 26 does.
type fakeKeycloak struct {
	mu sync.Mutex

	user        map[string]any
	password    string
	hasPassword bool
	otherEmail  string
	smtpDown    bool
	policy      string
	refuse      map[string]int

	puts      []map[string]any
	verifyURL string
	loggedOut []string
	sessions  int
}

func newFakeKeycloak() *fakeKeycloak {
	return &fakeKeycloak{
		user: map[string]any{
			"id": "u1", "username": "bob", "email": "bob@example.com", "emailVerified": true,
			"firstName": "Bob", "lastName": "Gasser", "enabled": true,
		},
		password: "bob-secret", hasPassword: true, otherEmail: "taken@example.com",
		refuse: map[string]int{},
	}
}

func (f *fakeKeycloak) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /realms/noi/protocol/openid-connect/token", f.token)
	mux.HandleFunc("POST /realms/noi/protocol/openid-connect/logout", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		f.loggedOut = append(f.loggedOut, r.PostForm.Get("refresh_token"))
		f.sessions--
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	admin := "/admin/realms/noi/users/u1"
	mux.HandleFunc("GET "+admin, func(w http.ResponseWriter, r *http.Request) { f.json(w, f.user) })
	mux.HandleFunc("GET "+admin+"/credentials", func(w http.ResponseWriter, r *http.Request) {
		if f.hasPassword {
			f.json(w, []map[string]string{{"type": "password"}})
			return
		}
		f.json(w, []map[string]string{})
	})
	mux.HandleFunc("PUT "+admin, f.putUser)
	mux.HandleFunc("PUT "+admin+"/reset-password", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if f.policy != "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalidPasswordMinLengthMessage","error_description":"` + f.policy + `"}`))
			return
		}
		f.mu.Lock()
		f.password = body["value"].(string)
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("PUT "+admin+"/send-verify-email", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.verifyURL = r.URL.RawQuery
		f.mu.Unlock()
		if f.smtpDown {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"errorMessage":"Failed to send verify email"}`))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status := f.refuse[r.Method+" "+r.URL.Path]; status != 0 {
			w.WriteHeader(status)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (f *fakeKeycloak) json(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeKeycloak) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	if r.PostForm.Get("grant_type") == "client_credentials" {
		f.json(w, map[string]any{"access_token": "admin", "token_type": "Bearer", "expires_in": 300})
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.PostForm.Get("username") != "bob" || r.PostForm.Get("password") != f.password {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"Invalid user credentials"}`))
		return
	}
	f.sessions++
	claims, _ := json.Marshal(map[string]string{"sub": "u1"})
	jwt := "e30." + base64.RawURLEncoding.EncodeToString(claims) + ".sig"
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"access_token": jwt, "refresh_token": "refresh-" + jwt[:3]})
}

func (f *fakeKeycloak) putUser(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	f.mu.Lock()
	defer f.mu.Unlock()
	if email, ok := body["email"].(string); ok && email == f.otherEmail {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"errorMessage":"User exists with same email"}`))
		return
	}
	f.puts = append(f.puts, body)
	for k, v := range body {
		f.user[k] = v
	}
	w.WriteHeader(http.StatusNoContent)
}

func accountsAgainst(t *testing.T, f *fakeKeycloak) *Accounts {
	t.Helper()
	srv := httptest.NewServer(f.handler())
	t.Cleanup(srv.Close)
	admin := NewAdmin(srv.URL, "noi", "odh-iam", "secret")
	return NewAccounts(admin, srv.URL, "noi", "odh-iam", "secret")
}

func TestCapabilitiesNeedAPasswordForEmailAndPassword(t *testing.T) {
	f := newFakeKeycloak()
	a := accountsAgainst(t, f)
	got, err := a.Capabilities(t.Context(), "u1")
	if err != nil || got != (account.Capabilities{Name: true, Email: true, Password: true}) {
		t.Fatalf("%+v %v", got, err)
	}
	f.hasPassword = false
	got, _ = a.Capabilities(t.Context(), "u1")
	if got != (account.Capabilities{Name: true}) {
		t.Errorf("an account without a password: %+v", got)
	}
}

func TestUpdateNameSendsOnlyTheFieldsGiven(t *testing.T) {
	f := newFakeKeycloak()
	a := accountsAgainst(t, f)
	last := "Gruber"
	if err := a.UpdateName(t.Context(), "u1", nil, &last); err != nil {
		t.Fatal(err)
	}
	if len(f.puts) != 1 || len(f.puts[0]) != 1 || f.puts[0]["lastName"] != "Gruber" {
		t.Errorf("sent %v", f.puts)
	}
}

func TestChangePasswordChecksTheCurrentOneAndLeavesNoSession(t *testing.T) {
	f := newFakeKeycloak()
	a := accountsAgainst(t, f)

	if err := a.ChangePassword(t.Context(), "u1", "wrong", "new-secret"); !errors.Is(err, account.ErrWrongPassword) {
		t.Fatalf("wrong password: %v", err)
	}
	if f.password != "bob-secret" {
		t.Errorf("the password changed to %q", f.password)
	}
	if err := a.ChangePassword(t.Context(), "u1", "bob-secret", "new-secret"); err != nil {
		t.Fatal(err)
	}
	if f.password != "new-secret" {
		t.Errorf("password %q", f.password)
	}
	if f.sessions != 0 || len(f.loggedOut) != 1 {
		t.Errorf("sessions left %d, logouts %d", f.sessions, len(f.loggedOut))
	}
}

func TestChangePasswordPassesOnThePolicyViolation(t *testing.T) {
	f := newFakeKeycloak()
	f.policy = "Invalid password: minimum length 8."
	a := accountsAgainst(t, f)
	var policy *account.PolicyError
	err := a.ChangePassword(t.Context(), "u1", "bob-secret", "short")
	if !errors.As(err, &policy) || policy.Reason != f.policy {
		t.Errorf("got %v", err)
	}
}

func TestAnAccountWithoutAPasswordIsToldSo(t *testing.T) {
	f := newFakeKeycloak()
	f.hasPassword = false
	a := accountsAgainst(t, f)
	if err := a.ChangePassword(t.Context(), "u1", "anything", "new-secret"); !errors.Is(err, account.ErrNoPassword) {
		t.Errorf("got %v", err)
	}
}

func TestAGrantTheClientMayNotMakeIsUnavailableNotWrong(t *testing.T) {
	f := newFakeKeycloak()
	a := accountsAgainst(t, f)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostForm.Get("grant_type") == "client_credentials" {
			f.json(w, map[string]any{"access_token": "admin", "token_type": "Bearer", "expires_in": 300})
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"unauthorized_client","error_description":"Client not allowed for direct access grants"}`))
	}))
	defer srv.Close()
	a.realmURL = srv.URL + "/realms/noi"
	if err := a.verifyPassword(t.Context(), User{ID: "u1", Username: "bob"}, "x"); !errors.Is(err, account.ErrUnavailable) {
		t.Errorf("got %v", err)
	}
}

func TestChangeEmailMarksItUnverifiedAndSendsTheLink(t *testing.T) {
	f := newFakeKeycloak()
	a := accountsAgainst(t, f)
	link := account.Link{ClientID: "opendatahub-console", RedirectURI: "https://console.example.org/profile"}
	if err := a.ChangeEmail(t.Context(), "u1", "bob-secret", "robert@example.com", link); err != nil {
		t.Fatal(err)
	}
	if f.user["email"] != "robert@example.com" || f.user["emailVerified"] != false {
		t.Errorf("user %v", f.user)
	}
	for _, want := range []string{"client_id=opendatahub-console", "redirect_uri=https%3A%2F%2Fconsole.example.org%2Fprofile"} {
		if !strings.Contains(f.verifyURL, want) {
			t.Errorf("verify query %q lacks %q", f.verifyURL, want)
		}
	}
}

func TestChangeEmailNeedsTheCurrentPassword(t *testing.T) {
	f := newFakeKeycloak()
	a := accountsAgainst(t, f)
	if err := a.ChangeEmail(t.Context(), "u1", "guess", "robert@example.com", account.Link{}); !errors.Is(err, account.ErrWrongPassword) {
		t.Fatalf("got %v", err)
	}
	if f.user["email"] != "bob@example.com" || len(f.puts) != 0 {
		t.Errorf("the address moved: %v", f.user)
	}
}

func TestChangeEmailRestoresTheAddressWhenNoMailCanBeSent(t *testing.T) {
	f := newFakeKeycloak()
	f.smtpDown = true
	a := accountsAgainst(t, f)
	err := a.ChangeEmail(t.Context(), "u1", "bob-secret", "robert@example.com", account.Link{})
	if !errors.Is(err, account.ErrMailUnavailable) {
		t.Fatalf("got %v", err)
	}
	if f.user["email"] != "bob@example.com" || f.user["emailVerified"] != true {
		t.Errorf("not restored: %v", f.user)
	}
}

func TestChangeEmailReportsAnAddressInUse(t *testing.T) {
	f := newFakeKeycloak()
	a := accountsAgainst(t, f)
	if err := a.ChangeEmail(t.Context(), "u1", "bob-secret", f.otherEmail, account.Link{}); !errors.Is(err, account.ErrEmailTaken) {
		t.Errorf("got %v", err)
	}
	if err := a.ChangeEmail(t.Context(), "u1", "bob-secret", "BOB@example.com", account.Link{}); err != nil || len(f.puts) != 0 {
		t.Errorf("the same address: %v, writes %v", err, f.puts)
	}
}

func TestMissingManageUsersIsUnavailable(t *testing.T) {
	f := newFakeKeycloak()
	f.refuse["PUT /admin/realms/noi/users/u1"] = http.StatusForbidden
	a := accountsAgainst(t, f)
	name := "Robert"
	if err := a.UpdateName(t.Context(), "u1", &name, nil); !errors.Is(err, account.ErrUnavailable) {
		t.Errorf("got %v", err)
	}
	f.refuse["GET /admin/realms/noi/users/u1/credentials"] = http.StatusForbidden
	if _, err := a.Capabilities(t.Context(), "u1"); !errors.Is(err, account.ErrUnavailable) {
		t.Errorf("capabilities: %v", err)
	}
}
