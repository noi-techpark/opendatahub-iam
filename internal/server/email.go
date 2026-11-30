package server

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/noi-techpark/opendatahub-go-sdk/tel/logger"

	"github.com/noi-techpark/opendatahub-iam/internal/account"
	"github.com/noi-techpark/opendatahub-iam/internal/emailchange"
	"github.com/noi-techpark/opendatahub-iam/internal/mail"
)

const confirmPath = "/profile/confirm-email"

// EmailChange is what the email change needs besides the account store: the
// signer of the links and the mailer that delivers them. The service runs
// without it, and the email routes then say the mail is unavailable.
type EmailChange struct {
	Tokens *emailchange.Signer
	Mailer mail.Mailer
}

// requestEmailChange mails a confirmation link to the new address and
// changes nothing else. It answers the same 202 whether the address is free,
// held by another account or the person's own, so it says nothing about who
// holds an address.
func (s *Server) requestEmailChange(w http.ResponseWriter, r *http.Request) {
	if !s.emailAvailable(w) {
		return
	}
	var in struct {
		Email           string `json:"email"`
		CurrentPassword string `json:"currentPassword"`
	}
	if !decodeAccountBody(w, r.Body, &in) {
		return
	}
	email := strings.TrimSpace(in.Email)
	if !validEmail(email) {
		writeError(w, http.StatusBadRequest, "invalid_email", "Enter an email address such as name@example.org.")
		return
	}
	if in.CurrentPassword == "" || len(in.CurrentPassword) > maxPasswordBytes {
		writeError(w, http.StatusBadRequest, "invalid_current_password", "Enter your current password.")
		return
	}
	sess := sessionFrom(r)
	if !s.allowAccountChange(w, sess.Subject) {
		return
	}
	if err := s.accounts.CheckPassword(r.Context(), sess.Subject, in.CurrentPassword); err != nil {
		s.accountFailure(w, r, err)
		return
	}
	current, err := s.currentAccount(r)
	if err != nil {
		internalError(w, r, err)
		return
	}
	if reason, err := s.refuseEmailChange(r, current, email); err != nil {
		s.accountFailure(w, r, err)
		return
	} else if reason != "" {
		logger.Get(r.Context()).Info("email change not started", "subject", sess.Subject, "reason", reason)
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "confirmation_sent"})
		return
	}

	token, err := s.email.Tokens.Issue(current, email)
	if err != nil {
		internalError(w, r, err)
		return
	}
	link := s.cfg.ConsoleOrigin + confirmPath + "?token=" + url.QueryEscape(token)
	message := mail.EmailChangeConfirmation(s.mailLocale(r), email, link, s.email.Tokens.TTL())
	if err := s.email.Mailer.Send(r.Context(), message); err != nil {
		logger.Get(r.Context()).Warn("confirmation mail not sent", "subject", sess.Subject, "err", err)
		s.accountFailure(w, r, account.ErrMailUnavailable)
		return
	}
	s.audit(r, "email-confirmation-sent")
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "confirmation_sent"})
}

// refuseEmailChange says, for the log only, why no mail is to be sent.
func (s *Server) refuseEmailChange(r *http.Request, current emailchange.Account, email string) (string, error) {
	sess := sessionFrom(r)
	if strings.EqualFold(email, current.Email) {
		if current.Verified {
			return "address already the account's", nil
		}
		return "", nil
	}
	taken, err := s.accounts.EmailInUse(r.Context(), email, sess.Subject)
	if taken {
		return "address in use", nil
	}
	return "", err
}

// confirmEmailChange applies the change a mailed link asks for, for the
// person it was made for, and tells the old address.
func (s *Server) confirmEmailChange(w http.ResponseWriter, r *http.Request) {
	if !s.emailAvailable(w) {
		return
	}
	var in struct {
		Token string `json:"token"`
	}
	if !decodeAccountBody(w, r.Body, &in) {
		return
	}
	sess := sessionFrom(r)
	current, err := s.currentAccount(r)
	if err != nil {
		internalError(w, r, err)
		return
	}
	change, err := s.email.Tokens.Verify(in.Token, current)
	if err != nil {
		logger.Get(r.Context()).Info("email confirmation refused", "subject", sess.Subject, "reason", "token not valid for this account")
		writeError(w, http.StatusBadRequest, "invalid_token",
			"This link is not valid: it may have expired, been used already, or belong to another account.")
		return
	}
	if err := s.accounts.SetVerifiedEmail(r.Context(), sess.Subject, change.NewEmail); errors.Is(err, account.ErrEmailTaken) {
		logger.Get(r.Context()).Info("email confirmation refused", "subject", sess.Subject, "reason", "address in use")
		writeError(w, http.StatusConflict, "email_taken", "This address now belongs to another account.")
		return
	} else if err != nil {
		s.accountFailure(w, r, err)
		return
	}
	s.audit(r, "email", "jti", change.ID)
	s.notifyOldAddress(r, current, change.NewEmail)
	s.writeMe(w, r, true)
}

// notifyOldAddress is best effort: the change is made and was proved, so a
// mail that cannot be sent is logged, not undone.
func (s *Server) notifyOldAddress(r *http.Request, before emailchange.Account, newEmail string) {
	if before.Email == "" || strings.EqualFold(before.Email, newEmail) {
		return
	}
	notice := mail.EmailChangeNotice(s.mailLocale(r), before.Email, newEmail, s.cfg.HelpEmail)
	if err := s.email.Mailer.Send(r.Context(), notice); err != nil {
		logger.Get(r.Context()).Warn("old address not told of the email change", "subject", before.Subject, "err", err)
	}
}

func (s *Server) emailAvailable(w http.ResponseWriter) bool {
	if s.email != nil {
		return true
	}
	writeError(w, http.StatusServiceUnavailable, "mail_unavailable", "This service sends no mail, so the email address cannot be changed.")
	return false
}

// currentAccount reads the person from the backend, not the cache, because the
// links are bound to the address as it is now.
func (s *Server) currentAccount(r *http.Request) (emailchange.Account, error) {
	subject := sessionFrom(r).Subject
	id, err := s.dir.Identity(r.Context(), subject, true)
	if err != nil {
		return emailchange.Account{}, err
	}
	return emailchange.Account{Subject: subject, Email: id.User.Email, Verified: id.User.EmailVerified}, nil
}

// mailLocale is the language of the person's mail: their stored preference, or English.
func (s *Server) mailLocale(r *http.Request) string {
	locale, err := s.userLocale(r.Context(), sessionFrom(r).Subject)
	if err != nil || locale == nil {
		return ""
	}
	return *locale
}
