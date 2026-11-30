package config

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/noi-techpark/opendatahub-iam/internal/emailchange"
	"github.com/noi-techpark/opendatahub-iam/internal/mail"
)

// APIClient is a Keycloak client whose roles may be carried by an API token.
// Roles on any other client (realm-management, account, ...) never are.
type APIClient struct {
	ClientID string `json:"clientId"`
	Label    string `json:"label"`
	Tool     *Tool  `json:"tool,omitempty"`
}

// Tool is an application the console links to, drawn with the named icon. Behind an API client
// it is listed for users who hold a role on the client; in Policy.Tools it is open to every
// signed-in user.
type Tool struct {
	// ID names an open tool; a tool behind an API client is named by the client.
	ID    string `json:"id,omitempty"`
	Label string `json:"label"`
	URL   string `json:"url"`
	Icon  string `json:"icon,omitempty"`
	// Description per language tag, shown under the tool's name.
	Description map[string]string `json:"description,omitempty"`
}

type FlatRoleClaim struct {
	Claim  string `json:"claim"`
	Client string `json:"client"`
}

// Service is a resource server allowed to call /v1/resolve.
type Service struct {
	Name     string   `json:"name"`
	KeyEnv   string   `json:"keyEnv"`
	Audience string   `json:"audience"`
	Clients  []string `json:"clients"`
	// Mirrors a Keycloak "User Client Role" mapper for servers that read a flat claim.
	FlatRoleClaim *FlatRoleClaim `json:"flatRoleClaim,omitempty"`
	// Keycloak clients whose UMA permissions this service needs evaluated.
	UMA []string `json:"uma,omitempty"`

	Key string `json:"-"`
}

// Preferences configures the user settings the service validates itself.
type Preferences struct {
	// Languages a user may choose; each is a lower-case language tag such as
	// "en" or "pt-br". Empty means DefaultLocales.
	Locales []string `json:"locales"`
}

var DefaultLocales = []string{"en", "it", "de"}

type Policy struct {
	APIClients []APIClient `json:"apiClients"`
	// Tools every signed-in user may open, such as the databrowser; they need no role.
	Tools []Tool `json:"tools"`
	// Per API client, the roles every token inherits and cannot deselect.
	InheritedRoles map[string][]string `json:"inheritedRoles"`
	Services       []Service           `json:"services"`
	Preferences    Preferences         `json:"preferences"`
}

type Config struct {
	Listen      string
	PublicURL   string
	DatabaseURL string

	KeycloakURL          string
	KeycloakRealm        string
	KeycloakIssuer       string
	KeycloakClientID     string
	KeycloakClientSecret string

	SessionAudience string
	// Role on KeycloakClientID that admits a session to the operator routes.
	AdminRole  string
	UIClientID string
	// Directory of *.pem keys; the one sorting last signs, all are published.
	SigningKeysDir string
	DemoAPIURL     string
	// Exact browser origins that may call the self-service routes; empty
	// means no CORS.
	CORSOrigins []string

	// SMTP is where this service's own mail goes; an empty Host means mail is
	// not configured, and then so are the email change and its settings.
	SMTP mail.SMTPConfig
	// EmailChangeSecret signs the links mailed to a new address.
	EmailChangeSecret string
	EmailChangeTTL    time.Duration
	// ConsoleOrigin is where the links of those mails lead: the console.
	ConsoleOrigin string
	// HelpEmail, when set, is named in the notice to the old address.
	HelpEmail string

	CacheTTL       time.Duration
	PolicyTTL      time.Duration
	JWTTTL         time.Duration
	ClientTokenTTL time.Duration

	// Requests per minute one client address may send to the token endpoint
	// and the self-service routes; 0 disables the limit.
	RateLimitPerMinute int
	// Password checks one person may trigger per minute, across the routes
	// that need the current password; 0 disables the limit.
	AccountRateLimitPerMinute int
	DBMaxConns                int
	DBStatementTimeout        time.Duration

	Policy
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func integer(key string, fallback int) (int, error) {
	v := os.Getenv(key)
	if v == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	return n, nil
}

func duration(key string, fallback time.Duration) (time.Duration, error) {
	v := os.Getenv(key)
	if v == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	return d, nil
}

// origins reads a comma-separated list of exact origins (scheme, host and
// optional port), so a typo cannot silently open a wider set. Browsers send
// the origin lower-case and without a default port, and the match is exact,
// so a value in any other spelling would leave CORS closed without a sign;
// it is rejected instead.
func origins(key string) ([]string, error) {
	var out []string
	for _, raw := range strings.Split(os.Getenv(key), ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
			u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			return nil, fmt.Errorf("%s: %q is not an origin such as https://console.example.org", key, raw)
		}
		if raw != strings.ToLower(raw) {
			return nil, fmt.Errorf("%s: %q must be lower-case, as browsers send it", key, raw)
		}
		if p := u.Port(); (u.Scheme == "http" && p == "80") || (u.Scheme == "https" && p == "443") || strings.HasSuffix(u.Host, ":") {
			return nil, fmt.Errorf("%s: %q must omit the default port, as browsers send it", key, raw)
		}
		out = append(out, raw)
	}
	return out, nil
}

func Load() (Config, error) {
	c := Config{
		Listen:               env("IAM_LISTEN", ":4010"),
		PublicURL:            strings.TrimRight(env("IAM_PUBLIC_URL", "http://localhost:4010"), "/"),
		DatabaseURL:          os.Getenv("IAM_DATABASE_URL"),
		KeycloakURL:          strings.TrimRight(env("IAM_KEYCLOAK_URL", "http://localhost:8180"), "/"),
		KeycloakRealm:        env("IAM_KEYCLOAK_REALM", "noi"),
		KeycloakClientID:     env("IAM_KEYCLOAK_CLIENT_ID", "odh-iam"),
		KeycloakClientSecret: os.Getenv("IAM_KEYCLOAK_CLIENT_SECRET"),
		SessionAudience:      env("IAM_SESSION_AUDIENCE", "odh-iam"),
		AdminRole:            env("IAM_ADMIN_ROLE", "iam-admin"),
		UIClientID:           env("IAM_UI_CLIENT_ID", "odh-iam-ui"),
		SigningKeysDir:       env("IAM_SIGNING_KEYS_DIR", "data/keys"),
		DemoAPIURL:           strings.TrimRight(os.Getenv("IAM_DEMO_API_URL"), "/"),
	}
	c.KeycloakIssuer = strings.TrimRight(
		env("IAM_KEYCLOAK_ISSUER", c.KeycloakURL+"/realms/"+c.KeycloakRealm), "/")

	var err error
	if c.CORSOrigins, err = origins("IAM_CORS_ORIGINS"); err != nil {
		return c, err
	}
	if err = c.loadMail(); err != nil {
		return c, err
	}
	if c.CacheTTL, err = duration("IAM_CACHE_TTL", 15*time.Second); err != nil {
		return c, err
	}
	if c.PolicyTTL, err = duration("IAM_POLICY_TTL", 60*time.Second); err != nil {
		return c, err
	}
	if c.JWTTTL, err = duration("IAM_JWT_TTL", 60*time.Second); err != nil {
		return c, err
	}
	if c.ClientTokenTTL, err = duration("IAM_CLIENT_TOKEN_TTL", 5*time.Minute); err != nil {
		return c, err
	}
	if c.RateLimitPerMinute, err = integer("IAM_RATE_LIMIT_PER_MINUTE", 300); err != nil {
		return c, err
	}
	if c.AccountRateLimitPerMinute, err = integer("IAM_ACCOUNT_RATE_LIMIT_PER_MINUTE", 5); err != nil {
		return c, err
	}
	if c.DBMaxConns, err = integer("IAM_DB_MAX_CONNS", 10); err != nil {
		return c, err
	}
	if c.DBStatementTimeout, err = duration("IAM_DB_STATEMENT_TIMEOUT", 5*time.Second); err != nil {
		return c, err
	}
	if c.DatabaseURL == "" {
		return c, fmt.Errorf("IAM_DATABASE_URL is required")
	}
	if c.KeycloakClientSecret == "" {
		return c, fmt.Errorf("IAM_KEYCLOAK_CLIENT_SECRET is required")
	}

	raw, err := os.ReadFile(env("IAM_CONFIG", "config/dev.json"))
	if err != nil {
		return c, fmt.Errorf("policy config: %w", err)
	}
	if c.Policy, err = ParsePolicy(raw, os.Getenv); err != nil {
		return c, fmt.Errorf("policy config: %w", err)
	}
	return c, nil
}

// loadMail reads the mail settings, which are all or none: with a server set
// the rest is required, so a deployment cannot half-configure the email change.
func (c *Config) loadMail() error {
	c.SMTP.Host = os.Getenv("IAM_SMTP_HOST")
	if c.SMTP.Host == "" {
		return nil
	}
	var err error
	if c.SMTP.Port, err = integer("IAM_SMTP_PORT", 587); err != nil {
		return err
	}
	if c.SMTP.TLS, err = mail.ParseTLSMode(env("IAM_SMTP_TLS", string(mail.TLSStartTLS))); err != nil {
		return fmt.Errorf("IAM_SMTP_TLS: %w", err)
	}
	c.SMTP.From = os.Getenv("IAM_SMTP_FROM")
	c.SMTP.Username = os.Getenv("IAM_SMTP_USERNAME")
	c.SMTP.Password = os.Getenv("IAM_SMTP_PASSWORD")
	c.EmailChangeSecret = os.Getenv("IAM_EMAIL_CHANGE_SECRET")
	c.HelpEmail = os.Getenv("IAM_HELP_EMAIL")
	if c.EmailChangeTTL, err = duration("IAM_EMAIL_CHANGE_TTL", 24*time.Hour); err != nil {
		return err
	}
	if c.EmailChangeTTL <= 0 {
		return fmt.Errorf("IAM_EMAIL_CHANGE_TTL must be positive")
	}
	if len(c.EmailChangeSecret) < emailchange.MinKeyLength {
		return fmt.Errorf("IAM_EMAIL_CHANGE_SECRET is required with IAM_SMTP_HOST and needs at least %d characters", emailchange.MinKeyLength)
	}
	if c.SMTP.From == "" {
		return fmt.Errorf("IAM_SMTP_FROM is required with IAM_SMTP_HOST")
	}
	consoles, err := origins("IAM_CONSOLE_ORIGIN")
	if err != nil {
		return err
	}
	if len(consoles) != 1 {
		return fmt.Errorf("IAM_CONSOLE_ORIGIN is required with IAM_SMTP_HOST and names one origin")
	}
	c.ConsoleOrigin = consoles[0]
	return nil
}

func ParsePolicy(raw []byte, getenv func(string) string) (Policy, error) {
	var p Policy
	if err := json.Unmarshal(raw, &p); err != nil {
		return p, err
	}
	if len(p.APIClients) == 0 {
		return p, fmt.Errorf("apiClients is empty")
	}
	known := map[string]bool{}
	for _, a := range p.APIClients {
		if a.ClientID == "" || a.ClientID == "*" {
			return p, fmt.Errorf("invalid api client id %q", a.ClientID)
		}
		if a.Tool != nil {
			if err := validateTool("api client "+a.ClientID, *a.Tool); err != nil {
				return p, err
			}
		}
		known[a.ClientID] = true
	}
	for _, t := range p.Tools {
		if !toolIDPattern.MatchString(t.ID) || known[t.ID] {
			return p, fmt.Errorf("tools: id %q must be a kebab-case name used by no api client or other tool", t.ID)
		}
		if err := validateTool("tool "+t.ID, t); err != nil {
			return p, err
		}
		known[t.ID] = true
	}
	for c, roles := range p.InheritedRoles {
		if !known[c] {
			return p, fmt.Errorf("inheritedRoles: client %q is not in apiClients", c)
		}
		for _, r := range roles {
			if r == "" || r == "*" {
				return p, fmt.Errorf("inheritedRoles: invalid role %q on %q", r, c)
			}
		}
	}
	if err := p.Preferences.normalize(); err != nil {
		return p, err
	}
	names := map[string]bool{}
	for i := range p.Services {
		s := &p.Services[i]
		if s.Name == "" || names[s.Name] {
			return p, fmt.Errorf("service name %q is empty or duplicated", s.Name)
		}
		names[s.Name] = true
		if s.Audience == "" {
			return p, fmt.Errorf("service %s: audience is required", s.Name)
		}
		for _, c := range s.Clients {
			if !known[c] {
				return p, fmt.Errorf("service %s: client %q is not in apiClients", s.Name, c)
			}
		}
		if f := s.FlatRoleClaim; f != nil && (f.Claim == "" || !known[f.Client]) {
			return p, fmt.Errorf("service %s: invalid flatRoleClaim", s.Name)
		}
		if s.Key = getenv(s.KeyEnv); len(s.Key) < 16 {
			return p, fmt.Errorf("service %s: %s must hold a key of at least 16 characters", s.Name, s.KeyEnv)
		}
	}
	return p, nil
}

var localePattern = regexp.MustCompile(`^[a-z]{2,3}(-[a-z0-9]{2,8})*$`)

func (p *Preferences) normalize() error {
	if len(p.Locales) == 0 {
		p.Locales = slices.Clone(DefaultLocales)
		return nil
	}
	seen := map[string]bool{}
	for _, l := range p.Locales {
		if !localePattern.MatchString(l) {
			return fmt.Errorf("preferences.locales: %q is not a lower-case language tag such as \"en\" or \"pt-br\"", l)
		}
		if seen[l] {
			return fmt.Errorf("preferences.locales: %q is listed twice", l)
		}
		seen[l] = true
	}
	return nil
}

var iconPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

var toolIDPattern = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)

func validateTool(name string, t Tool) error {
	if strings.TrimSpace(t.Label) == "" {
		return fmt.Errorf("%s: tool label is required", name)
	}
	u, err := url.Parse(t.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return fmt.Errorf("%s: tool url %q must be an absolute http or https URL", name, t.URL)
	}
	if t.Icon != "" && !iconPattern.MatchString(t.Icon) {
		return fmt.Errorf("%s: tool icon %q must be a lower-case name of at most 32 characters (a-z, 0-9, '-')", name, t.Icon)
	}
	for lang, text := range t.Description {
		if !localePattern.MatchString(lang) || strings.TrimSpace(text) == "" {
			return fmt.Errorf("%s: description needs a language tag and a text, got %q", name, lang)
		}
	}
	return nil
}

func (p Policy) APIClientIDs() []string {
	ids := make([]string, len(p.APIClients))
	for i, a := range p.APIClients {
		ids[i] = a.ClientID
	}
	return ids
}
