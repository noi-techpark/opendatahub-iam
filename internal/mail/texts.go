package mail

import (
	"fmt"
	"html"
	"strings"
	"time"
)

// wording is everything a person reads in the two mails, in one language.
type wording struct {
	confirmSubject string
	confirmIntro   string
	confirmAction  string
	// confirmExpiry takes the number of hours the link works.
	confirmExpiry string
	confirmIgnore string

	noticeSubject string
	// noticeChanged takes the new address.
	noticeChanged string
	noticeIgnore  string
	noticeAlarm   string
	// noticeAlarmHelp takes the address to write to.
	noticeAlarmHelp string
}

const fallbackLocale = "en"

var wordings = map[string]wording{
	"en": {
		confirmSubject: "Confirm your new Open Data Hub email address",
		confirmIntro:   "This address was given as the new sign-in email of an Open Data Hub account. Open the link to confirm it. Until you do, nothing changes.",
		confirmAction:  "Confirm email address",
		confirmExpiry:  "The link works for %d hours.",
		confirmIgnore:  "If you did not ask for this, ignore this message.",

		noticeSubject:   "Your Open Data Hub sign-in email was changed",
		noticeChanged:   "The sign-in email of your Open Data Hub account was changed to %s.",
		noticeIgnore:    "If you made this change, you do not need to do anything.",
		noticeAlarm:     "If this wasn't you, reset your password at once and contact Open Data Hub support.",
		noticeAlarmHelp: "If this wasn't you, reset your password at once and write to %s.",
	},
	"it": {
		confirmSubject: "Conferma il tuo nuovo indirizzo email di Open Data Hub",
		confirmIntro:   "Questo indirizzo è stato indicato come nuova email di accesso di un account Open Data Hub. Apri il link per confermarlo. Finché non lo fai, non cambia nulla.",
		confirmAction:  "Conferma l'indirizzo email",
		confirmExpiry:  "Il link vale %d ore.",
		confirmIgnore:  "Se non hai chiesto tu questa modifica, ignora questo messaggio.",

		noticeSubject:   "L'email di accesso di Open Data Hub è stata cambiata",
		noticeChanged:   "L'email di accesso del tuo account Open Data Hub è stata cambiata in %s.",
		noticeIgnore:    "Se hai fatto tu questa modifica, non devi fare nulla.",
		noticeAlarm:     "Se non sei stato tu, reimposta subito la password e contatta l'assistenza di Open Data Hub.",
		noticeAlarmHelp: "Se non sei stato tu, reimposta subito la password e scrivi a %s.",
	},
	"de": {
		confirmSubject: "Bestätigen Sie Ihre neue E-Mail-Adresse bei Open Data Hub",
		confirmIntro:   "Diese Adresse wurde als neue Anmelde-E-Mail eines Open-Data-Hub-Kontos angegeben. Öffnen Sie den Link, um sie zu bestätigen. Bis dahin ändert sich nichts.",
		confirmAction:  "E-Mail-Adresse bestätigen",
		confirmExpiry:  "Der Link ist %d Stunden gültig.",
		confirmIgnore:  "Wenn Sie das nicht veranlasst haben, ignorieren Sie diese Nachricht.",

		noticeSubject:   "Ihre Anmelde-E-Mail bei Open Data Hub wurde geändert",
		noticeChanged:   "Die Anmelde-E-Mail Ihres Open-Data-Hub-Kontos wurde auf %s geändert.",
		noticeIgnore:    "Wenn Sie die Änderung selbst vorgenommen haben, müssen Sie nichts tun.",
		noticeAlarm:     "Wenn Sie das nicht waren, setzen Sie sofort Ihr Passwort zurück und wenden Sie sich an den Open-Data-Hub-Support.",
		noticeAlarmHelp: "Wenn Sie das nicht waren, setzen Sie sofort Ihr Passwort zurück und schreiben Sie an %s.",
	},
}

func wordingFor(locale string) wording {
	if w, ok := wordings[locale]; ok {
		return w
	}
	return wordings[fallbackLocale]
}

// EmailChangeConfirmation is the mail to the new address with the link that
// proves the person reads it. An unknown locale gets English.
func EmailChangeConfirmation(locale, to, link string, valid time.Duration) Message {
	w := wordingFor(locale)
	hours := max(1, int((valid+time.Hour-1)/time.Hour))
	expiry := fmt.Sprintf(w.confirmExpiry, hours)
	return Message{
		To:      to,
		Subject: w.confirmSubject,
		Text:    w.confirmIntro + "\n\n" + link + "\n\n" + expiry + "\n\n" + w.confirmIgnore + "\n",
		HTML: layout(w.confirmSubject, []string{
			html.EscapeString(w.confirmIntro),
			`<a href="` + html.EscapeString(link) + `">` + html.EscapeString(w.confirmAction) + `</a>`,
			html.EscapeString(expiry),
			html.EscapeString(w.confirmIgnore),
		}),
	}
}

// EmailChangeNotice is the mail to the old address once the change is done.
// help, when set, is where the person can write if it was not them.
func EmailChangeNotice(locale, to, newAddress, help string) Message {
	w := wordingFor(locale)
	alarm := w.noticeAlarm
	if help != "" {
		alarm = fmt.Sprintf(w.noticeAlarmHelp, help)
	}
	paragraphs := []string{fmt.Sprintf(w.noticeChanged, newAddress), w.noticeIgnore, alarm}
	escaped := make([]string, len(paragraphs))
	for i, p := range paragraphs {
		escaped[i] = html.EscapeString(p)
	}
	return Message{
		To:      to,
		Subject: w.noticeSubject,
		Text:    strings.Join(paragraphs, "\n\n") + "\n",
		HTML:    layout(w.noticeSubject, escaped),
	}
}

// layout wraps already escaped paragraphs; the page carries no remote content.
func layout(title string, paragraphs []string) string {
	var b strings.Builder
	b.WriteString("<!doctype html><html><head><meta charset=\"utf-8\"><title>" + html.EscapeString(title) + "</title></head>")
	b.WriteString("<body style=\"font-family:sans-serif;line-height:1.5;color:#1a1a1a\">")
	for _, p := range paragraphs {
		b.WriteString("<p>" + p + "</p>")
	}
	b.WriteString("</body></html>")
	return b.String()
}
