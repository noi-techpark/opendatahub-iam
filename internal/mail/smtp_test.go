package mail

import (
	"bufio"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"strings"
	"testing"
)

// smtpSink is a server that accepts one message and keeps what it was sent.
type smtpSink struct {
	addr       net.Addr
	from, rcpt string
	data       string
	rejectRcpt bool
	done       chan struct{}
}

func newSink(t *testing.T) *smtpSink {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s := &smtpSink{addr: ln.Addr(), done: make(chan struct{})}
	go func() {
		defer close(s.done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		s.serve(conn)
	}()
	return s
}

func (s *smtpSink) serve(conn net.Conn) {
	r := bufio.NewReader(conn)
	say := func(line string) { io.WriteString(conn, line+"\r\n") }
	say("220 sink ready")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "EHLO"):
			say("250 sink")
		case strings.HasPrefix(line, "MAIL FROM:"):
			s.from = strings.Trim(strings.TrimPrefix(line, "MAIL FROM:"), "<>")
			say("250 ok")
		case strings.HasPrefix(line, "RCPT TO:"):
			if s.rejectRcpt {
				say("550 no such user")
				continue
			}
			s.rcpt = strings.Trim(strings.TrimPrefix(line, "RCPT TO:"), "<>")
			say("250 ok")
		case line == "DATA":
			say("354 go on")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil || l == ".\r\n" {
					break
				}
				b.WriteString(strings.TrimPrefix(l, "."))
			}
			s.data = b.String()
			say("250 queued")
		case line == "QUIT":
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

func config(addr net.Addr) SMTPConfig {
	host, port, _ := net.SplitHostPort(addr.String())
	p := 0
	for _, c := range port {
		p = p*10 + int(c-'0')
	}
	return SMTPConfig{Host: host, Port: p, From: "Open Data Hub <noreply@opendatahub.example>", TLS: TLSNone}
}

func TestSMTPDeliversATextAndHTMLMessage(t *testing.T) {
	sink := newSink(t)
	m, err := NewSMTP(config(sink.addr))
	if err != nil {
		t.Fatal(err)
	}
	msg := EmailChangeConfirmation("de", "new@example.org", "https://console.example.org/profile/confirm-email?token=a.b.c", 24*3600e9)
	if err := m.Send(t.Context(), msg); err != nil {
		t.Fatal(err)
	}
	<-sink.done
	if sink.from != "noreply@opendatahub.example" || sink.rcpt != "new@example.org" {
		t.Errorf("envelope %q -> %q", sink.from, sink.rcpt)
	}
	parsed, err := mail.ReadMessage(strings.NewReader(sink.data))
	if err != nil {
		t.Fatal(err)
	}
	if subject, _ := new(mime.WordDecoder).DecodeHeader(parsed.Header.Get("Subject")); subject != msg.Subject {
		t.Errorf("subject %q", subject)
	}
	mediaType, params, err := mime.ParseMediaType(parsed.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/alternative" {
		t.Fatalf("content type %q: %v", mediaType, err)
	}
	reader := multipart.NewReader(parsed.Body, params["boundary"])
	for _, want := range []string{msg.Text, msg.HTML} {
		part, err := reader.NextPart()
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(quotedprintable.NewReader(part))
		if string(got) != strings.ReplaceAll(want, "\n", "\r\n") && string(got) != want {
			t.Errorf("part %s:\n%q\nwant\n%q", part.Header.Get("Content-Type"), got, want)
		}
	}
}

func TestSMTPReportsARefusedRecipient(t *testing.T) {
	sink := newSink(t)
	sink.rejectRcpt = true
	m, _ := NewSMTP(config(sink.addr))
	if err := m.Send(t.Context(), Message{To: "new@example.org", Subject: "s", Text: "t", HTML: "h"}); err == nil {
		t.Error("a refused recipient was reported as sent")
	}
}

func TestSMTPReportsAServerThatIsDown(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	cfg := config(ln.Addr())
	ln.Close()
	m, _ := NewSMTP(cfg)
	if err := m.Send(t.Context(), Message{To: "new@example.org"}); err == nil {
		t.Error("no error")
	}
}

func TestSMTPRefusesABadSenderRecipientOrTLSMode(t *testing.T) {
	if _, err := NewSMTP(SMTPConfig{Host: "h", Port: 25, From: "not an address"}); err == nil {
		t.Error("a bad sender was accepted")
	}
	if _, err := NewSMTP(SMTPConfig{Port: 25, From: "a@example.org"}); err == nil {
		t.Error("no host was accepted")
	}
	m, _ := NewSMTP(SMTPConfig{Host: "127.0.0.1", Port: 1, From: "a@example.org"})
	if err := m.Send(t.Context(), Message{To: "bad\r\nBcc: x@example.org"}); err == nil {
		t.Error("a header injection was accepted")
	}
	if _, err := ParseTLSMode("ssl"); err == nil {
		t.Error("an unknown TLS mode was accepted")
	}
	if mode, err := ParseTLSMode("starttls"); err != nil || mode != TLSStartTLS {
		t.Errorf("starttls: %q, %v", mode, err)
	}
}
