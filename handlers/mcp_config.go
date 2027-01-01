package handlers

import (
	"log"
	"os"
	"strings"
	"time"
)

// Settings for the MCP endpoint and the OAuth authorization server that
// protects it. Every part is switched separately:
//
//	MCP_ENABLED=true              the /mcp endpoint (off by default)
//	MCP_OAUTH_ENABLED=false       turn off sign-in through OAuth (on by default
//	                              with MCP_ENABLED); needed by claude.ai, the
//	                              Claude apps and other remote connectors
//	MCP_ALLOW_API_TOKEN=true      also accept API_TOKEN as a bearer token, for
//	                              clients that send a fixed header (Claude Code)
const (
	EnvMCPEnabled             = "MCP_ENABLED"
	EnvMCPOAuthEnabled        = "MCP_OAUTH_ENABLED"
	EnvMCPAllowAPIToken       = "MCP_ALLOW_API_TOKEN"
	EnvMCPAccessTokenTTL      = "MCP_OAUTH_ACCESS_TOKEN_TTL"
	EnvMCPRefreshTokenTTL     = "MCP_OAUTH_REFRESH_TOKEN_TTL"
	EnvMCPDynamicRegistration = "MCP_OAUTH_DYNAMIC_REGISTRATION"
	EnvMCPClientMetadataDocs  = "MCP_OAUTH_CLIENT_ID_METADATA_DOCUMENTS"
	EnvMCPRedirectAllowlist   = "MCP_OAUTH_REDIRECT_ALLOWLIST"
	// EnvAuthProxyUserHeader names the header an authenticating reverse
	// proxy sets with the signed-in user (DISABLE_AUTH setups).
	EnvAuthProxyUserHeader = "AUTH_PROXY_USER_HEADER"
)

const (
	defaultAccessTokenTTL  = time.Hour
	defaultRefreshTokenTTL = 30 * 24 * time.Hour
	// MCPPath is where the MCP endpoint answers.
	MCPPath = "/mcp"
	// MCPScope is the single scope Koffan's tokens carry: full use of the
	// lists in the approved workspace.
	MCPScope = "koffan"
)

// MCPEnabled reports whether the /mcp endpoint exists.
func MCPEnabled() bool {
	return os.Getenv(EnvMCPEnabled) == "true"
}

// MCPOAuthEnabled reports whether MCP clients can sign in through OAuth.
func MCPOAuthEnabled() bool {
	return MCPEnabled() && os.Getenv(EnvMCPOAuthEnabled) != "false"
}

// MCPAPITokenAllowed reports whether API_TOKEN opens the MCP endpoint too.
func MCPAPITokenAllowed() bool {
	return MCPEnabled() && os.Getenv(EnvMCPAllowAPIToken) == "true" && os.Getenv("API_TOKEN") != ""
}

// MCPDynamicRegistration reports whether clients may register themselves.
func MCPDynamicRegistration() bool {
	return os.Getenv(EnvMCPDynamicRegistration) != "false"
}

// MCPClientMetadataDocuments reports whether a client may be identified by
// the https URL of its metadata document instead of registering. Off by
// default: Claude registers itself, and this way Koffan never fetches
// addresses chosen by whoever crafts an authorization link.
func MCPClientMetadataDocuments() bool {
	return os.Getenv(EnvMCPClientMetadataDocs) == "true"
}

// MCPRedirectAllowlist lists the redirect URI prefixes clients may use, or
// nil for any (each one is still shown on the consent page).
func MCPRedirectAllowlist() []string {
	return strings.FieldsFunc(os.Getenv(EnvMCPRedirectAllowlist), func(r rune) bool { return r == ',' || r == ' ' })
}

func ttlFromEnv(name string, fallback time.Duration) time.Duration {
	v := os.Getenv(name)
	if v == "" {
		return fallback
	}
	d, err := parseSessionDuration(v)
	if err != nil {
		log.Printf("Invalid %s %q (%v), using %s", name, v, err, fallback)
		return fallback
	}
	return d
}

// MCPAccessTokenTTL is how long an access token works (default one hour).
func MCPAccessTokenTTL() time.Duration {
	return ttlFromEnv(EnvMCPAccessTokenTTL, defaultAccessTokenTTL)
}

// MCPRefreshTokenTTL is how long a connector stays signed in without being
// used (default 30 days); every refresh starts the period again.
func MCPRefreshTokenTTL() time.Duration {
	return ttlFromEnv(EnvMCPRefreshTokenTTL, defaultRefreshTokenTTL)
}

// LogMCPConfiguration explains the resolved settings at startup.
func LogMCPConfiguration() {
	if !MCPEnabled() {
		if os.Getenv(EnvMCPOAuthEnabled) != "" || os.Getenv(EnvMCPAllowAPIToken) != "" {
			log.Printf("MCP settings are ignored: set %s=true to enable the MCP endpoint", EnvMCPEnabled)
		}
		return
	}
	if isAuthDisabled() && MCPOAuthEnabled() {
		switch {
		case !TrustedProxiesConfigured():
			log.Printf("WARNING: DISABLE_AUTH=true: anyone who reaches the consent page (/oauth/authorize) can connect an app. Set %s to your authenticating proxy so the page only answers through it, and %s to the header carrying the signed-in user", EnvTrustedProxies, EnvAuthProxyUserHeader)
		case AuthProxyUserHeader() == "":
			log.Printf("DISABLE_AUTH=true: the consent page only answers through %s; set %s to also require the proxy's user header", EnvTrustedProxies, EnvAuthProxyUserHeader)
		default:
			log.Printf("DISABLE_AUTH=true: the consent page only answers through %s with the %s header", EnvTrustedProxies, AuthProxyUserHeader())
		}
	}
	methods := []string{}
	if MCPOAuthEnabled() {
		methods = append(methods, "OAuth")
	}
	if MCPAPITokenAllowed() {
		methods = append(methods, "API_TOKEN")
	} else if os.Getenv(EnvMCPAllowAPIToken) == "true" {
		log.Printf("%s=true has no effect without API_TOKEN", EnvMCPAllowAPIToken)
	}
	if len(methods) == 0 {
		log.Printf("WARNING: the MCP endpoint is enabled but nothing can sign in to it: enable %s or set %s=true with API_TOKEN", EnvMCPOAuthEnabled, EnvMCPAllowAPIToken)
		return
	}
	where := PublicURL()
	if where == "" {
		where = "(address derived from each request; set " + EnvPublicURL + " to fix it)"
		if os.Getenv(EnvPublicURL) != "" {
			log.Printf("%s=%q is not an http(s) URL and is ignored", EnvPublicURL, os.Getenv(EnvPublicURL))
		}
	}
	log.Printf("MCP endpoint enabled at %s%s, sign-in: %s", where, MCPPath, strings.Join(methods, " and "))
}

// AuthProxyUserHeader is AUTH_PROXY_USER_HEADER, or "".
func AuthProxyUserHeader() string { return strings.TrimSpace(os.Getenv(EnvAuthProxyUserHeader)) }
