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
