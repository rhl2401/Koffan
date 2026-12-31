// Package oidc signs people in through an OpenID Connect identity provider
// (Authelia, Authentik, Keycloak, PocketID, Google, ...). It only produces a
// verified Identity; what that identity may do (an account with
// MULTI_USER=true, the shared workspace without) is the handlers' job.
package oidc

import (
	"net/url"
	"os"
	"strconv"
	"strings"
)

// Environment variables. OIDC_CLIENT_ID plus a way to find the provider
// switches single sign-on on: OIDC_ISSUER_URL (discovery at the issuer),
// OIDC_DISCOVERY_URL (discovery at another address), or the endpoints one by
// one (OIDC_AUTH_URL, OIDC_TOKEN_URL and OIDC_JWKS_URL, with OIDC_ISSUER_URL
// naming the issuer the id_token must carry). The rest tune it.
const (
	EnvEnabled              = "OIDC_ENABLED"
	EnvIssuerURL            = "OIDC_ISSUER_URL"
	EnvDiscoveryURL         = "OIDC_DISCOVERY_URL"
	EnvAuthURL              = "OIDC_AUTH_URL"
	EnvTokenURL             = "OIDC_TOKEN_URL"
	EnvUserInfoURL          = "OIDC_USERINFO_URL"
	EnvJWKSURL              = "OIDC_JWKS_URL"
	EnvClientID             = "OIDC_CLIENT_ID"
	EnvClientSecret         = "OIDC_CLIENT_SECRET"
	EnvScopes               = "OIDC_SCOPES"
	EnvRedirectURL          = "OIDC_REDIRECT_URL"
	EnvButtonLabel          = "OIDC_BUTTON_LABEL"
	EnvUsernameClaim        = "OIDC_USERNAME_CLAIM"
	EnvGroupsClaim          = "OIDC_GROUPS_CLAIM"
	EnvAdminGroup           = "OIDC_ADMIN_GROUP"
	EnvAllowedGroups        = "OIDC_ALLOWED_GROUPS"
	EnvAllowedEmails        = "OIDC_ALLOWED_EMAILS"
	EnvAllowAnyUser         = "OIDC_ALLOW_ANY_USER"
	EnvAutoCreateUsers      = "OIDC_AUTO_CREATE_USERS"
	EnvAutoLinkUsers        = "OIDC_AUTO_LINK_USERS"
	EnvDefaultWorkspaceID   = "OIDC_DEFAULT_WORKSPACE_ID"
	EnvDisablePasswordLogin = "OIDC_DISABLE_PASSWORD_LOGIN"
)

// DefaultProviderName is the route slug and registry key of the provider
// configured through the plain OIDC_* variables. It is what operators
// register at their identity provider: /auth/oidc/callback.
const DefaultProviderName = "oidc"

// Config describes one identity provider. Today exactly one is read from the
// environment (see Configs); the Name keeps room for more, each with its own
// routes and button, without changing the stored identity links, which are
// keyed by issuer rather than by this name.
type Config struct {
	// Name is the provider's slug in routes (/auth/{name}/start) and logs.
	Name string

	// IssuerURL is the issuer: where discovery happens when no
	// DiscoveryURL is set, and the "iss" every id_token must carry. With a
	// DiscoveryURL it may stay empty and is then taken from the document.
	IssuerURL string
	// DiscoveryURL is the OpenID configuration document, for providers
	// that Koffan reaches at another address than the browser does.
	DiscoveryURL string
	// AuthURL, TokenURL, UserInfoURL and JWKSURL replace the discovered
	// endpoints one by one. With AuthURL, TokenURL and JWKSURL all set (and
	// IssuerURL), no discovery happens at all.
	AuthURL     string
	TokenURL    string
	UserInfoURL string
	JWKSURL     string

	ClientID string
	// ClientSecret may be empty for a public client: PKCE protects the code.
	ClientSecret string
	Scopes       []string
	// RedirectURL is the callback registered at the identity provider. When
	// empty it is derived from the incoming request.
	RedirectURL string
	// ButtonLabel replaces the translated "Sign in with SSO" button text,
	// e.g. "Sign in with PocketID".
	ButtonLabel string
	// UsernameClaim names the claim that becomes the Koffan username
	// (default preferred_username, falling back to email).
	UsernameClaim string
	// GroupsClaim names the claim that lists the person's groups (default
	// groups). AdminGroup, when set, makes members of that group
	// administrators and everyone else a regular account on every login.
	GroupsClaim string
	AdminGroup  string
	// AllowedGroups and AllowedEmails, when set, restrict who may sign in at
	// all: a person needs one of the groups or a listed address (an entry
	// starting with @ allows a whole domain). Empty lists allow everyone the
	// provider authenticates.
	AllowedGroups []string
	AllowedEmails []string
	// AutoCreateUsers creates an account on the first login (default true).
	// With false, only accounts an administrator created, or that were linked
	// before, can sign in.
	AutoCreateUsers bool
	// AutoLinkUsers links a first login to an existing account with the
	// same username, or the same verified e-mail address (default true).
	// With false, people link their account themselves while signed in.
	AutoLinkUsers bool
	// DefaultWorkspaceID is the workspace newly created accounts join; 0
	// leaves them without a workspace until an administrator adds them.
	DefaultWorkspaceID int64
}

// Load reads the default provider's configuration from the environment. Use
// Configs or Lookup to find out whether it is complete and switched on.
func Load() Config {
	cfg := Config{
		Name:            DefaultProviderName,
		IssuerURL:       strings.TrimSpace(os.Getenv(EnvIssuerURL)),
		DiscoveryURL:    strings.TrimSpace(os.Getenv(EnvDiscoveryURL)),
		AuthURL:         strings.TrimSpace(os.Getenv(EnvAuthURL)),
		TokenURL:        strings.TrimSpace(os.Getenv(EnvTokenURL)),
		UserInfoURL:     strings.TrimSpace(os.Getenv(EnvUserInfoURL)),
		JWKSURL:         strings.TrimSpace(os.Getenv(EnvJWKSURL)),
		ClientID:        strings.TrimSpace(os.Getenv(EnvClientID)),
		ClientSecret:    os.Getenv(EnvClientSecret),
		Scopes:          strings.Fields(os.Getenv(EnvScopes)),
		RedirectURL:     strings.TrimSpace(os.Getenv(EnvRedirectURL)),
		ButtonLabel:     strings.TrimSpace(os.Getenv(EnvButtonLabel)),
		UsernameClaim:   strings.TrimSpace(os.Getenv(EnvUsernameClaim)),
		GroupsClaim:     strings.TrimSpace(os.Getenv(EnvGroupsClaim)),
		AdminGroup:      strings.TrimSpace(os.Getenv(EnvAdminGroup)),
		AllowedGroups:   splitList(os.Getenv(EnvAllowedGroups)),
		AllowedEmails:   splitList(os.Getenv(EnvAllowedEmails)),
		AutoCreateUsers: os.Getenv(EnvAutoCreateUsers) != "false",
		AutoLinkUsers:   os.Getenv(EnvAutoLinkUsers) != "false",
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{"openid", "profile", "email"}
	}
	if cfg.UsernameClaim == "" {
		cfg.UsernameClaim = "preferred_username"
	}
	if cfg.GroupsClaim == "" {
		cfg.GroupsClaim = "groups"
	}
	if v, err := strconv.ParseInt(os.Getenv(EnvDefaultWorkspaceID), 10, 64); err == nil && v > 0 {
		cfg.DefaultWorkspaceID = v
	}
	return cfg
}

// splitList reads a comma or whitespace separated list.
func splitList(value string) []string {
	return strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' })
}

// ManualEndpoints reports whether every endpoint is configured by hand, so
// no discovery document is fetched.
func (c Config) ManualEndpoints() bool {
	return c.AuthURL != "" && c.TokenURL != "" && c.JWKSURL != ""
}

// Configured reports whether the provider can be found: a client id and an
// issuer, a discovery document, or all endpoints together with the issuer.
func (c Config) Configured() bool {
	if c.ClientID == "" {
		return false
	}
	if c.ManualEndpoints() {
		return c.IssuerURL != ""
	}
	return c.IssuerURL != "" || c.DiscoveryURL != ""
}

// Problem explains, for the startup log, why a partly configured provider is
// not used. It is empty for a complete configuration and for none at all.
func (c Config) Problem() string {
	anything := c.IssuerURL != "" || c.DiscoveryURL != "" || c.AuthURL != "" || c.TokenURL != "" ||
		c.JWKSURL != "" || c.UserInfoURL != "" || c.ClientID != "" || c.ClientSecret != ""
	switch {
	case !anything || c.Configured():
		return ""
	case c.ClientID == "":
		return EnvClientID + " is not set"
	case c.ManualEndpoints():
		return EnvIssuerURL + " must name the issuer when the endpoints are set by hand"
	case c.AuthURL != "" || c.TokenURL != "" || c.JWKSURL != "":
		return "set " + EnvAuthURL + ", " + EnvTokenURL + " and " + EnvJWKSURL + " together (plus " + EnvIssuerURL + "), or use " + EnvIssuerURL + " or " + EnvDiscoveryURL + " for discovery"
	default:
		return "set " + EnvIssuerURL + " or " + EnvDiscoveryURL
	}
}

// Allows reports whether the allow-lists admit the identity. Without lists
// everyone the provider authenticated is admitted.
func (c Config) Allows(id *Identity) bool {
	if len(c.AllowedGroups) == 0 && len(c.AllowedEmails) == 0 {
		return true
	}
	for _, group := range c.AllowedGroups {
		if id.InGroup(group) {
			return true
		}
	}
	// An address only counts when the provider vouches for it: anyone can
	// type an unverified address into a profile.
	email := strings.ToLower(strings.TrimSpace(id.Email))
	if email == "" || !id.EmailVerified {
		return false
	}
	for _, allowed := range c.AllowedEmails {
		allowed = strings.ToLower(strings.TrimSpace(allowed))
		if allowed == email || (strings.HasPrefix(allowed, "@") && strings.HasSuffix(email, allowed)) {
			return true
		}
	}
	return false
}

// publicIssuers are sign-in services anyone can get an account at. Behind
// them "everyone the provider signs in" means everyone on the internet, so
// an allow-list is required (see AllowListRequired).
var publicIssuers = []struct{ host, pathPrefix string }{
	{"accounts.google.com", ""},
	{"login.microsoftonline.com", "/common"},
	{"login.microsoftonline.com", "/consumers"},
	{"login.microsoftonline.com", "/organizations"},
	{"login.microsoftonline.com", "/9188040d-6c67-4c5b-b112-36a304b66dad"}, // personal Microsoft accounts
	{"login.live.com", ""},
	{"appleid.apple.com", ""},
	{"gitlab.com", ""},
	{"www.facebook.com", ""},
	{"facebook.com", ""},
	{"id.twitch.tv", ""},
	{"discord.com", ""},
	{"slack.com", ""},
	{"login.yahoo.com", ""},
	{"api.login.yahoo.com", ""},
}

// PublicProvider reports whether an issuer (or discovery document) URL
// belongs to a public sign-in service such as Google or Microsoft.
func PublicProvider(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	path := strings.ToLower(u.Path)
	for _, p := range publicIssuers {
		if host == p.host && (p.pathPrefix == "" || path == p.pathPrefix || strings.HasPrefix(path, p.pathPrefix+"/")) {
			return true
		}
	}
	// Hosted identity services where anyone may sign up unless the tenant
	// was configured otherwise: treat them as public to be safe.
	for _, suffix := range []string{".auth0.com", ".okta.com", ".oktapreview.com", ".b2clogin.com"} {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}

// AllowListRequiredFor reports whether, for the given issuer, sign-in needs
// OIDC_ALLOWED_GROUPS or OIDC_ALLOWED_EMAILS. OIDC_ALLOW_ANY_USER=true
// waives it (and allows everyone even at a public provider); "false" demands
// a list for every provider; unset decides by the issuer: public services
// need a list, a provider you run yourself (PocketID, Authelia, ...) does not.
func (c Config) AllowListRequiredFor(issuer string) bool {
	switch os.Getenv(EnvAllowAnyUser) {
	case "true":
		return false
	case "false":
		return true
	}
	return PublicProvider(issuer)
}

// AllowListRequired is AllowListRequiredFor the configured issuer, or the
// discovery document's address when no issuer is set.
func (c Config) AllowListRequired() bool {
	where := c.IssuerURL
	if where == "" {
		where = c.DiscoveryURL
	}
	return c.AllowListRequiredFor(where)
}

// Closed reports whether nobody unknown may come in through this provider:
// an allow-list is required but none is set. Without accounts that switches
// single sign-on off; with accounts only already linked accounts sign in.
func (c Config) Closed() bool { return c.AllowListRequired() && !c.Restricted() }

// ClosedFor is Closed for the issuer discovery actually found.
func (c Config) ClosedFor(issuer string) bool {
	return c.AllowListRequiredFor(issuer) && !c.Restricted()
}

// Restricted reports whether an allow-list is configured.
func (c Config) Restricted() bool {
	return len(c.AllowedGroups) > 0 || len(c.AllowedEmails) > 0
}

// Enabled reports whether OIDC_ENABLED leaves single sign-on on. It defaults
// to on, so configuring a provider is enough; "false" keeps the settings but
// switches the button off.
func Enabled() bool {
	return os.Getenv(EnvEnabled) != "false"
}

// Configs lists every completely configured provider, in display order. It
// is the one place to extend when a second provider (another set of
// variables, or a fixed preset) is added.
func Configs() []Config {
	if !Enabled() {
		return nil
	}
	var out []Config
	if cfg := Load(); cfg.Configured() {
		out = append(out, cfg)
	}
	return out
}

// Lookup returns the configured provider with that name.
func Lookup(name string) (Config, bool) {
	for _, cfg := range Configs() {
		if cfg.Name == name {
			return cfg, true
		}
	}
	return Config{}, false
}

// Configured reports whether at least one provider is configured in the
// environment. It does not say whether that provider is reachable: see Get.
func Configured() bool {
	return len(Configs()) > 0
}

// PasswordLoginDisabled reports whether the environment asks to hide the
// password form. Callers only honour it while a provider is configured.
func PasswordLoginDisabled() bool {
	return os.Getenv(EnvDisablePasswordLogin) == "true"
}
