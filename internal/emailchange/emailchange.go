// Package emailchange signs and checks the link that proves a person reads
// the mailbox of a new address. The token carries no secret and names no
// address but the new one; the account's current address enters only as a
// keyed hash, which is what makes the link single use.
package emailchange

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	audience     = "odh-iam/email-change"
	MinKeyLength = 32
)

// ErrInvalid covers every way a token can fail, so a caller cannot tell a forged
// link from an expired or spent one.
var ErrInvalid = errors.New("emailchange: the token is not valid")

// Account is the state of the account a link is bound to.
type Account struct {
	Subject  string
	Email    string
	Verified bool
}

// Change is what a valid token asks for.
type Change struct {
	Subject string
	// NewEmail is the address the link was mailed to.
	NewEmail string
	// ID is the token's nonce, for the audit log.
	ID string
}

type claims struct {
	jwt.Claims
	NewEmail string `json:"new"`
	Binding  string `json:"cur"`
}

// Signer issues and verifies tokens with one HMAC key.
type Signer struct {
	key []byte
	ttl time.Duration
	now func() time.Time
}

func NewSigner(key []byte, ttl time.Duration) (*Signer, error) {
	if len(key) < MinKeyLength {
		return nil, fmt.Errorf("emailchange: the key needs at least %d bytes", MinKeyLength)
	}
	if ttl <= 0 {
		return nil, errors.New("emailchange: the lifetime must be positive")
	}
	return &Signer{key: key, ttl: ttl, now: time.Now}, nil
}

// TTL is how long an issued token stays valid.
func (s *Signer) TTL() time.Duration { return s.ttl }

// Issue signs a token that lets the subject of from take newEmail, as long as
// the account still looks like from.
func (s *Signer) Issue(from Account, newEmail string) (string, error) {
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: s.key}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		return "", err
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	now := s.now()
	return jwt.Signed(sig).Claims(claims{
		Claims: jwt.Claims{
			Subject:  from.Subject,
			Audience: jwt.Audience{audience},
			IssuedAt: jwt.NewNumericDate(now),
			Expiry:   jwt.NewNumericDate(now.Add(s.ttl)),
			ID:       base64.RawURLEncoding.EncodeToString(nonce),
		},
		NewEmail: newEmail,
		Binding:  s.binding(from),
	}).Serialize()
}

// Verify accepts a token only for an account still in the state it was issued
// for. It returns ErrInvalid for anything else.
func (s *Signer) Verify(raw string, current Account) (Change, error) {
	parsed, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.HS256})
	if err != nil {
		return Change{}, ErrInvalid
	}
	var c claims
	if err := parsed.Claims(s.key, &c); err != nil {
		return Change{}, ErrInvalid
	}
	expected := jwt.Expected{AnyAudience: jwt.Audience{audience}, Subject: current.Subject, Time: s.now()}
	if err := c.ValidateWithLeeway(expected, 0); err != nil || c.NewEmail == "" || c.Expiry == nil {
		return Change{}, ErrInvalid
	}
	if !hmac.Equal([]byte(c.Binding), []byte(s.binding(current))) {
		return Change{}, ErrInvalid
	}
	return Change{Subject: c.Subject, NewEmail: c.NewEmail, ID: c.ID}, nil
}

// binding is a keyed hash of the account's address and its verified flag; the
// key keeps the old address out of a token that goes to the new one.
func (s *Signer) binding(a Account) string {
	mac := hmac.New(sha256.New, s.key)
	fmt.Fprintf(mac, "binding\x00%s\x00%s\x00%t", a.Subject, strings.ToLower(a.Email), a.Verified)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:16])
}
