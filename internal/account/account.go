// Package account is what the self-service handlers and an account backend
// agree on: the types they exchange and the refusals a backend reports. It
// names no identity provider.
package account

import "errors"

// Capabilities says which changes the backend lets this account make.
type Capabilities struct {
	Name     bool
	Email    bool
	Password bool
}

// Link is where the person lands after following the verification mail.
type Link struct {
	// ClientID is the client the person signed in with.
	ClientID string
	// RedirectURI is absolute and already checked against the configured origins; empty for none.
	RedirectURI string
}

var (
	ErrWrongPassword = errors.New("account: the current password is wrong")
	ErrNoPassword    = errors.New("account: the account has no password here")
	// ErrEmailTaken is the backend's conflict; the handler never lets it reach the client.
	ErrEmailTaken      = errors.New("account: the email address belongs to another account")
	ErrMailUnavailable = errors.New("account: the verification mail could not be sent")
	// ErrUnavailable means the backend refused this service's own credentials.
	ErrUnavailable = errors.New("account: the backend refused the service")
)

// PolicyError is a password the backend's policy rejected, with its own words for the rule.
type PolicyError struct{ Reason string }

func (e *PolicyError) Error() string { return "account: password policy: " + e.Reason }
