package handlers

import (
	"net/url"
	"os"
	"strings"
)

// EnvPublicURL is the address people and connectors use to reach Koffan,
// e.g. https://koffan.example.com. Single sign-on callbacks and the MCP
// sign-in use it; without it the address is derived from each request.
const EnvPublicURL = "PUBLIC_URL"

// PublicURL is PUBLIC_URL without a trailing slash, or "" when unset (the
// address is then derived from each request).
func PublicURL() string {
	v := strings.TrimRight(strings.TrimSpace(os.Getenv(EnvPublicURL)), "/")
	if v == "" {
		return ""
	}
	if u, err := url.Parse(v); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	return v
}
