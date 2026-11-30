package mail

import (
	"strings"
	"testing"
	"time"
)

func TestConfirmationIsWrittenInThePersonsLanguage(t *testing.T) {
	link := "https://console.example.org/profile/confirm-email?token=a.b.c"
	for locale, want := range map[string]string{
		"en": "Confirm your new Open Data Hub email address",
		"it": "Conferma il tuo nuovo indirizzo email di Open Data Hub",
		"de": "Bestätigen Sie Ihre neue E-Mail-Adresse bei Open Data Hub",
		"fr": "Confirm your new Open Data Hub email address",
		"":   "Confirm your new Open Data Hub email address",
	} {
		m := EmailChangeConfirmation(locale, "new@example.org", link, 24*time.Hour)
		if m.Subject != want || m.To != "new@example.org" {
			t.Errorf("%q: %q to %q", locale, m.Subject, m.To)
		}
		if !strings.Contains(m.Text, link+"\n") || !strings.Contains(m.HTML, `href="`+link+`"`) {
			t.Errorf("%q: the link is missing:\n%s\n%s", locale, m.Text, m.HTML)
		}
		if !strings.Contains(m.Text, "24") {
			t.Errorf("%q: the validity is missing: %s", locale, m.Text)
		}
	}
}

func TestConfirmationNeverShowsLessThanAnHour(t *testing.T) {
	if m := EmailChangeConfirmation("en", "a@example.org", "https://x", 10*time.Minute); !strings.Contains(m.Text, "1 hours") {
		t.Errorf("got %s", m.Text)
	}
}

func TestNoticeNamesTheNewAddressAndWhereToWrite(t *testing.T) {
	m := EmailChangeNotice("en", "old@example.org", "new@example.org", "help@example.org")
	for _, part := range []string{m.Text, m.HTML} {
		if !strings.Contains(part, "new@example.org") || !strings.Contains(part, "help@example.org") {
			t.Errorf("got %s", part)
		}
	}
	plain := EmailChangeNotice("de", "old@example.org", "new@example.org", "")
	if strings.Contains(plain.Text, "%") || !strings.Contains(plain.Text, "Support") {
		t.Errorf("without a help address: %s", plain.Text)
	}
}

func TestHTMLEscapesWhatIsInserted(t *testing.T) {
	m := EmailChangeNotice("en", "old@example.org", `x"<b>@example.org`, "")
	if strings.Contains(m.HTML, "<b>") {
		t.Errorf("not escaped: %s", m.HTML)
	}
}
