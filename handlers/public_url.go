package handlers

import (
	"net/url"
	"os"
	"strings"

	"github.com/gofiber/fiber/v2"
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

// publicOrigin is the scheme and host the browser uses for this site:
// PUBLIC_URL when set, otherwise derived from the request (honouring the
// X-Forwarded-Proto and X-Forwarded-Host headers of a reverse proxy).
func publicOrigin(c *fiber.Ctx) string {
	if configured := PublicURL(); configured != "" {
		return configured
	}
	scheme := "http"
	if isSecureConnection(c) {
		scheme = "https"
	}
	host := c.Hostname()
	if !forwardedHeadersTrusted(c) {
		host = string(c.Context().Host())
	}
	if forwarded, _, _ := strings.Cut(c.Get(fiber.HeaderXForwardedHost), ","); strings.TrimSpace(forwarded) != "" && forwardedHeadersTrusted(c) {
		host = strings.TrimSpace(forwarded)
	}
	return scheme + "://" + host
}
