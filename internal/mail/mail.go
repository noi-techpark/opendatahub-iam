// Package mail sends the mails this service writes itself: the transport
// behind the Mailer interface and the texts of the email change, in the
// languages the service supports.
package mail

import "context"

// Message is one mail to one recipient, in plain text and HTML.
type Message struct {
	To      string
	Subject string
	Text    string
	HTML    string
}

// Mailer delivers a message or reports why it could not.
type Mailer interface {
	Send(ctx context.Context, msg Message) error
}
