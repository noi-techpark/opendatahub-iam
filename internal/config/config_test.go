package config

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestOrigins(t *testing.T) {
	for name, tc := range map[string]struct {
		value   string
		want    []string
		invalid bool
	}{
		"unset":                          {value: ""},
		"blanks":                         {value: " , ,"},
		"list":                           {value: "http://console.localhost:8800, https://a.example.org:8443", want: []string{"http://console.localhost:8800", "https://a.example.org:8443"}},
		"wildcard":                       {value: "*", invalid: true},
		"trailing slash":                 {value: "https://a.example.org/", invalid: true},
		"path":                           {value: "https://a.example.org/app", invalid: true},
		"no scheme":                      {value: "a.example.org", invalid: true},
		"another scheme":                 {value: "ftp://a.example.org", invalid: true},
		"credentials":                    {value: "https://u:p@a.example.org", invalid: true},
		"upper-case host":                {value: "https://Console.Example.org", invalid: true},
		"upper-case scheme":              {value: "HTTPS://a.example.org", invalid: true},
		"default http port":              {value: "http://a.example.org:80", invalid: true},
		"default https port":             {value: "https://a.example.org:443", invalid: true},
		"empty port":                     {value: "https://a.example.org:", invalid: true},
		"other port on the other scheme": {value: "http://a.example.org:443, https://a.example.org:80", want: []string{"http://a.example.org:443", "https://a.example.org:80"}},
		"one bad in a list":              {value: "https://a.example.org,nope", invalid: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("IAM_CORS_ORIGINS", tc.value)
			got, err := origins("IAM_CORS_ORIGINS")
			if (err != nil) != tc.invalid {
				t.Fatalf("err = %v, invalid = %v", err, tc.invalid)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestParsePolicyOpenTools(t *testing.T) {
	for name, tc := range map[string]struct {
		tools   string
		invalid bool
	}{
		"an open tool":              {tools: `[{"id":"databrowser","label":"Data Browser","url":"https://databrowser.example.org","icon":"table","description":{"en":"Browse"}}]`},
		"no tools":                  {tools: `[]`},
		"no id":                     {tools: `[{"label":"T","url":"https://a.example.org"}]`, invalid: true},
		"id not kebab-case":         {tools: `[{"id":"Data_Browser","label":"T","url":"https://a.example.org"}]`, invalid: true},
		"id of an api client":       {tools: `[{"id":"a","label":"T","url":"https://a.example.org"}]`, invalid: true},
		"id twice":                  {tools: `[{"id":"t","label":"T","url":"https://a.example.org"},{"id":"t","label":"U","url":"https://b.example.org"}]`, invalid: true},
		"javascript url":            {tools: `[{"id":"t","label":"T","url":"javascript:alert(1)"}]`, invalid: true},
		"description without a tag": {tools: `[{"id":"t","label":"T","url":"https://a.example.org","description":{"":"x"}}]`, invalid: true},
		"empty description":         {tools: `[{"id":"t","label":"T","url":"https://a.example.org","description":{"en":" "}}]`, invalid: true},
	} {
		t.Run(name, func(t *testing.T) {
			raw := []byte(`{"apiClients":[{"clientId":"a","label":"A"}],"tools":` + tc.tools + `}`)
			_, err := ParsePolicy(raw, func(string) string { return "" })
			if (err != nil) != tc.invalid {
				t.Fatalf("err = %v, invalid = %v", err, tc.invalid)
			}
		})
	}
}

func TestParsePolicyTools(t *testing.T) {
	policy := func(client string) []byte {
		return []byte(`{"apiClients":[` + client + `]}`)
	}
	for name, tc := range map[string]struct {
		client  string
		invalid bool
	}{
		"an API without a tool": {client: `{"clientId":"a","label":"A"}`},
		"a tool":                {client: `{"clientId":"a","label":"A","tool":{"label":"T","url":"https://a.example.org/catalog","icon":"database"}}`},
		"a tool without icon":   {client: `{"clientId":"a","label":"A","tool":{"label":"T","url":"http://localhost:5173"}}`},
		"no tool label":         {client: `{"clientId":"a","label":"A","tool":{"url":"https://a.example.org"}}`, invalid: true},
		"no tool url":           {client: `{"clientId":"a","label":"A","tool":{"label":"T"}}`, invalid: true},
		"relative url":          {client: `{"clientId":"a","label":"A","tool":{"label":"T","url":"/catalog"}}`, invalid: true},
		"no host":               {client: `{"clientId":"a","label":"A","tool":{"label":"T","url":"https:///catalog"}}`, invalid: true},
		"another scheme":        {client: `{"clientId":"a","label":"A","tool":{"label":"T","url":"ftp://a.example.org"}}`, invalid: true},
		"javascript url":        {client: `{"clientId":"a","label":"A","tool":{"label":"T","url":"javascript:alert(1)"}}`, invalid: true},
		"empty host with port":  {client: `{"clientId":"a","label":"A","tool":{"label":"T","url":"http://:80"}}`, invalid: true},
		"blank tool label":      {client: `{"clientId":"a","label":"A","tool":{"label":"  ","url":"https://x.example"}}`, invalid: true},
		"credentials in url":    {client: `{"clientId":"a","label":"A","tool":{"label":"T","url":"https://u:p@a.example.org"}}`, invalid: true},
		"upper-case icon":       {client: `{"clientId":"a","label":"A","tool":{"label":"T","url":"https://a.example.org","icon":"Database"}}`, invalid: true},
		"icon with a space":     {client: `{"clientId":"a","label":"A","tool":{"label":"T","url":"https://a.example.org","icon":"data base"}}`, invalid: true},
		"icon that is a path":   {client: `{"clientId":"a","label":"A","tool":{"label":"T","url":"https://a.example.org","icon":"../x.svg"}}`, invalid: true},
		"icon that is too long": {client: `{"clientId":"a","label":"A","tool":{"label":"T","url":"https://a.example.org","icon":"` + strings.Repeat("a", 33) + `"}}`, invalid: true},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParsePolicy(policy(tc.client), func(string) string { return "" })
			if (err != nil) != tc.invalid {
				t.Fatalf("err = %v, invalid = %v", err, tc.invalid)
			}
		})
	}
}

func TestShippedConfigsAreValid(t *testing.T) {
	raw, err := os.ReadFile("../../config/dev.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParsePolicy(raw, func(string) string { return strings.Repeat("k", 16) })
	if err != nil {
		t.Fatal(err)
	}
	var tools int
	for _, a := range p.APIClients {
		if a.Tool != nil {
			tools++
		}
	}
	if tools == 0 {
		t.Error("dev.json lists no tool")
	}
}

func TestParsePolicyPreferences(t *testing.T) {
	policy := func(preferences string) []byte {
		return []byte(`{"apiClients":[{"clientId":"a","label":"A"}]` + preferences + `}`)
	}
	for name, tc := range map[string]struct {
		json    string
		want    []string
		invalid bool
	}{
		"absent means the defaults": {json: ``, want: DefaultLocales},
		"empty section":             {json: `,"preferences":{}`, want: DefaultLocales},
		"empty list":                {json: `,"preferences":{"locales":[]}`, want: DefaultLocales},
		"a list":                    {json: `,"preferences":{"locales":["en","fr","pt-br"]}`, want: []string{"en", "fr", "pt-br"}},
		"upper case":                {json: `,"preferences":{"locales":["EN"]}`, invalid: true},
		"underscore":                {json: `,"preferences":{"locales":["pt_br"]}`, invalid: true},
		"blank":                     {json: `,"preferences":{"locales":[""]}`, invalid: true},
		"a word":                    {json: `,"preferences":{"locales":["english"]}`, invalid: true},
		"duplicate":                 {json: `,"preferences":{"locales":["en","it","en"]}`, invalid: true},
	} {
		t.Run(name, func(t *testing.T) {
			p, err := ParsePolicy(policy(tc.json), func(string) string { return "" })
			if (err != nil) != tc.invalid {
				t.Fatalf("err = %v, invalid = %v", err, tc.invalid)
			}
			if !tc.invalid && !reflect.DeepEqual(p.Preferences.Locales, tc.want) {
				t.Errorf("got %v, want %v", p.Preferences.Locales, tc.want)
			}
		})
	}
}

func TestDefaultLocalesAreNotShared(t *testing.T) {
	p, err := ParsePolicy([]byte(`{"apiClients":[{"clientId":"a","label":"A"}]}`), func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	p.Preferences.Locales[0] = "xx"
	if DefaultLocales[0] != "en" {
		t.Errorf("DefaultLocales mutated: %v", DefaultLocales)
	}
}

func TestMailSettingsAreAllOrNone(t *testing.T) {
	full := map[string]string{
		"IAM_SMTP_HOST": "mailpit", "IAM_SMTP_PORT": "1025", "IAM_SMTP_TLS": "none",
		"IAM_SMTP_FROM":           "Open Data Hub <noreply@opendatahub.example>",
		"IAM_EMAIL_CHANGE_SECRET": strings.Repeat("s", 32),
		"IAM_CONSOLE_ORIGIN":      "https://console.example.org",
	}
	for name, tc := range map[string]struct {
		mute    func(map[string]string)
		off     bool
		problem string
	}{
		"complete":         {mute: func(map[string]string) {}},
		"no server":        {mute: func(e map[string]string) { clear(e) }, off: true},
		"no sender":        {mute: func(e map[string]string) { delete(e, "IAM_SMTP_FROM") }, problem: "IAM_SMTP_FROM"},
		"short secret":     {mute: func(e map[string]string) { e["IAM_EMAIL_CHANGE_SECRET"] = "short" }, problem: "IAM_EMAIL_CHANGE_SECRET"},
		"no console":       {mute: func(e map[string]string) { delete(e, "IAM_CONSOLE_ORIGIN") }, problem: "IAM_CONSOLE_ORIGIN"},
		"console is a url": {mute: func(e map[string]string) { e["IAM_CONSOLE_ORIGIN"] = "https://console.example.org/app" }, problem: "IAM_CONSOLE_ORIGIN"},
		"unknown tls":      {mute: func(e map[string]string) { e["IAM_SMTP_TLS"] = "ssl" }, problem: "IAM_SMTP_TLS"},
		"bad lifetime":     {mute: func(e map[string]string) { e["IAM_EMAIL_CHANGE_TTL"] = "0s" }, problem: "IAM_EMAIL_CHANGE_TTL"},
	} {
		t.Run(name, func(t *testing.T) {
			env := map[string]string{}
			for k, v := range full {
				env[k] = v
			}
			tc.mute(env)
			for k := range full {
				t.Setenv(k, env[k])
			}
			t.Setenv("IAM_EMAIL_CHANGE_TTL", env["IAM_EMAIL_CHANGE_TTL"])
			var c Config
			err := c.loadMail()
			switch {
			case tc.problem != "":
				if err == nil || !strings.Contains(err.Error(), tc.problem) {
					t.Fatalf("got %v", err)
				}
			case err != nil:
				t.Fatal(err)
			case tc.off && c.SMTP.Host != "":
				t.Errorf("mail is on: %+v", c.SMTP)
			case !tc.off && (c.SMTP.Port != 1025 || c.ConsoleOrigin != "https://console.example.org" || c.EmailChangeTTL.Hours() != 24):
				t.Errorf("got %+v", c)
			}
		})
	}
}
