package emailchange

import (
	"errors"
	"strings"
	"testing"
	"time"
)

var key = []byte(strings.Repeat("k", 32))

func signer(t *testing.T, now *time.Time) *Signer {
	t.Helper()
	s, err := NewSigner(key, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return *now }
	return s
}

var bob = Account{Subject: "u1", Email: "bob@example.com", Verified: true}

func TestATokenCarriesTheChangeAndOnlyForTheAccountItWasIssuedFor(t *testing.T) {
	now := time.Now()
	s := signer(t, &now)
	raw, err := s.Issue(bob, "robert@example.com")
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Verify(raw, Account{Subject: "u1", Email: "BOB@example.com", Verified: true})
	if err != nil || got.Subject != "u1" || got.NewEmail != "robert@example.com" || got.ID == "" {
		t.Fatalf("got %+v, %v", got, err)
	}
	if strings.Contains(raw, "bob@example.com") {
		t.Error("the token names the current address")
	}
}

func TestATokenIsInvalidOnceTheAccountHasMovedOn(t *testing.T) {
	now := time.Now()
	s := signer(t, &now)
	raw, _ := s.Issue(bob, "robert@example.com")
	for name, account := range map[string]Account{
		"address changed": {Subject: "u1", Email: "robert@example.com", Verified: true},
		"verified flag":   {Subject: "u1", Email: "bob@example.com", Verified: false},
		"another subject": {Subject: "u2", Email: "bob@example.com", Verified: true},
		"another address": {Subject: "u1", Email: "other@example.com", Verified: true},
	} {
		if _, err := s.Verify(raw, account); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestATokenExpires(t *testing.T) {
	now := time.Now()
	s := signer(t, &now)
	raw, _ := s.Issue(bob, "robert@example.com")
	now = now.Add(24*time.Hour - time.Second)
	if _, err := s.Verify(raw, bob); err != nil {
		t.Errorf("just before expiry: %v", err)
	}
	now = now.Add(2 * time.Second)
	if _, err := s.Verify(raw, bob); !errors.Is(err, ErrInvalid) {
		t.Errorf("after expiry: %v", err)
	}
}

func TestATokenFromAnotherKeyOrNotAToken(t *testing.T) {
	now := time.Now()
	s := signer(t, &now)
	other, _ := NewSigner([]byte(strings.Repeat("x", 32)), time.Hour)
	foreign, _ := other.Issue(bob, "robert@example.com")
	raw, _ := s.Issue(bob, "robert@example.com")
	for name, token := range map[string]string{
		"other key": foreign, "empty": "", "garbage": "a.b.c", "tampered": raw[:len(raw)-2] + "AA",
	} {
		if _, err := s.Verify(token, bob); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestTokensDiffer(t *testing.T) {
	now := time.Now()
	s := signer(t, &now)
	a, _ := s.Issue(bob, "robert@example.com")
	b, _ := s.Issue(bob, "robert@example.com")
	if a == b {
		t.Error("two tokens are the same")
	}
}

func TestTheSignerNeedsAStrongKeyAndALifetime(t *testing.T) {
	if _, err := NewSigner([]byte("short"), time.Hour); err == nil {
		t.Error("a short key was accepted")
	}
	if _, err := NewSigner(key, 0); err == nil {
		t.Error("no lifetime was accepted")
	}
}
